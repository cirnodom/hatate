//! The right to send or receive one request's datagrams. A complete
//! stream end holds a share, even while it lends copies to other tasks.
//! Splitting transfers that share to the application. No share belongs
//! to the transport or to the queue of pending datagrams.
use alloc::sync::{Arc, Weak};
use hatate_connection::protocol::StreamSide;
use nitori_sync::IsExclusive;

/// One group for each direction. Allocate a group only on first use.
#[derive(Default)]
pub(crate) struct Attached {
    receive: Attachment,
    send: Attachment,
}

/// A split end still processes the HTTP stream. To issue another
/// datagram handle it must first reunite with an existing one.
#[derive(Default)]
enum Attachment {
    #[default]
    Unissued,
    Issued(Share),
    Split(Origin),
    Released(Origin),
}

// A weak reference can establish identity and observe that the last
// possible reader is gone. It is never upgraded.
impl Attachment {
    fn detach(&mut self) -> Origin {
        match core::mem::take(self) {
            Self::Unissued => Origin(Weak::new()),
            Self::Issued(share) => share.origin(),
            Self::Split(origin) | Self::Released(origin) => origin,
        }
    }

    fn released(&self) -> bool {
        matches!(self, Self::Released(origin) if origin.gone())
    }
}

/// Each strong reference is one independent holder of this capability.
/// The option is taken once, during the datagram handle's destructor.
#[derive(Clone)]
pub(crate) struct Share(Option<Arc<Group>>);

enum Group {
    Tracked,
    // A driver that lost its retained state cannot vouch for exclusivity.
    Untracked,
}

/// A split stream can recognize a matching share but cannot acquire one.
pub(crate) struct Origin(Weak<Group>);

impl Share {
    pub(crate) fn acquire(
        attached: Option<&mut Attached>,
        side: StreamSide,
        how: Acquisition,
    ) -> Self {
        let Some(attached) = attached else {
            return Self(Some(Arc::new(Group::Untracked)));
        };
        let slot = attached.side(side);
        let share = match core::mem::take(slot) {
            Attachment::Unissued => Self(Some(Arc::new(Group::Tracked))),
            Attachment::Issued(share) => share,
            // Only the complete end can issue or transfer its share.
            Attachment::Split(_) | Attachment::Released(_) => {
                unreachable!("a complete request end owns its share")
            }
        };
        *slot = match how {
            Acquisition::Copy => Attachment::Issued(share.clone()),
            Acquisition::Split => Attachment::Split(share.origin()),
        };
        share
    }

    fn group(&self) -> &Arc<Group> {
        self.0
            .as_ref()
            .expect("only a dropping handle takes its share")
    }

    pub(crate) fn origin(&self) -> Origin {
        Origin(Arc::downgrade(self.group()))
    }

    /// Release the strong reference before borrowing the connection.
    /// Only the final handle needs to reclaim the queue or the decision.
    /// If the attached end releases the last share instead, its release
    /// already performs the same cleanup under the connection borrow.
    pub(crate) fn release_last(&mut self) -> bool {
        matches!(
            self.0.take().and_then(Arc::into_inner),
            Some(Group::Tracked)
        )
    }
}

impl Origin {
    pub(crate) fn matches(&self, share: &Share) -> bool {
        self.0.ptr_eq(&share.origin().0)
    }

    fn gone(&self) -> bool {
        self.0.strong_count() == 0
    }
}

impl IsExclusive for Share {
    fn is_exclusive(&self) -> bool {
        // The only weak references are private Origins. They are never
        // upgraded. With one holder, only that holder can share again.
        let group = self.group();
        matches!(**group, Group::Tracked) && Arc::strong_count(group) == 1
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Acquisition {
    Copy,
    Split,
}

impl Attached {
    /// A complete end already owns this direction before its first use.
    /// Once a group exists, the attached share must be its only holder.
    pub(crate) fn is_exclusive(&self, side: StreamSide) -> bool {
        let share = match side {
            StreamSide::Receive => &self.receive,
            StreamSide::Send => &self.send,
        };
        match share {
            Attachment::Unissued => true,
            Attachment::Issued(share) => share.is_exclusive(),
            Attachment::Split(_) | Attachment::Released(_) => false,
        }
    }

    pub(crate) fn can_receive(&self) -> bool {
        match &self.receive {
            Attachment::Unissued | Attachment::Issued(_) => true,
            Attachment::Split(origin) | Attachment::Released(origin) => !origin.gone(),
        }
    }

    pub(crate) fn released(&self) -> bool {
        self.receive.released() && self.send.released()
    }

    fn side(&mut self, side: StreamSide) -> &mut Attachment {
        match side {
            StreamSide::Receive => &mut self.receive,
            StreamSide::Send => &mut self.send,
        }
    }

    pub(crate) fn reunite(&mut self, side: StreamSide, share: &Share) {
        *self.side(side) = Attachment::Issued(share.clone());
    }

    /// A DATA reader retains its HTTP direction but can issue no receivers.
    pub(crate) fn reader_converted(&mut self) {
        self.receive = Attachment::Split(self.receive.detach());
    }

    pub(crate) fn release(&mut self, side: StreamSide) {
        let slot = self.side(side);
        *slot = Attachment::Released(slot.detach());
    }
}

#[cfg(test)]
mod tests {
    use super::{Acquisition, Attached, Share, StreamSide};
    use std::{sync::Barrier, thread};

    #[test]
    fn the_last_of_two_dropping_copies_releases_a_detached_direction_once() {
        for side in [StreamSide::Receive, StreamSide::Send] {
            let mut attached = Attached::default();
            let mut first = Share::acquire(Some(&mut attached), side, Acquisition::Split);
            let mut second = first.clone();
            attached.release(StreamSide::Receive);
            attached.release(StreamSide::Send);
            assert!(!attached.released());
            let start = Barrier::new(2);
            thread::scope(|scope| {
                let other = scope.spawn(|| {
                    start.wait();
                    first.release_last()
                });
                start.wait();
                let last = second.release_last();
                assert_ne!(last, other.join().unwrap());
            });
            assert!(attached.released());
            assert!(!attached.can_receive());
        }
    }
}
