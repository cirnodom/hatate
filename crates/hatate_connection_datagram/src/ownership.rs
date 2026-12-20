//! The right to send or receive one request's datagrams. A complete
//! stream end holds a share, even while it lends copies to other tasks.
//! Splitting transfers that share to the application. No share belongs
//! to the transport or to the queue of pending datagrams.
use alloc::sync::{Arc, Weak};
use hatate_connection::{IsExclusive, protocol::StreamSide};

/// One group for each direction. Allocate a group only on first use.
#[derive(Default)]
pub(crate) struct Attached {
    receive: Option<Share>,
    send: Option<Share>,
}

/// Each strong reference is one independent holder of this capability.
#[derive(Clone, Default)]
pub(crate) struct Share(Arc<Group>);

#[derive(Default)]
enum Group {
    #[default]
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
            return Self(Arc::new(Group::Untracked));
        };
        let slot = attached.side(side);
        match how {
            Acquisition::Copy => slot.get_or_insert_default().clone(),
            Acquisition::Split => slot.take().unwrap_or_default(),
        }
    }

    pub(crate) fn origin(&self) -> Origin {
        Origin(Arc::downgrade(&self.0))
    }
}

impl Origin {
    pub(crate) fn matches(&self, share: &Share) -> bool {
        self.0.ptr_eq(&Arc::downgrade(&share.0))
    }
}

impl IsExclusive for Share {
    fn is_exclusive(&self) -> bool {
        // The only weak references are private Origins. They are never
        // upgraded. With one holder, only that holder can share again.
        matches!(*self.0, Group::Tracked) && Arc::strong_count(&self.0) == 1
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
        share.as_ref().is_none_or(IsExclusive::is_exclusive)
    }

    fn side(&mut self, side: StreamSide) -> &mut Option<Share> {
        match side {
            StreamSide::Receive => &mut self.receive,
            StreamSide::Send => &mut self.send,
        }
    }

    pub(crate) fn reunite(&mut self, side: StreamSide, share: &Share) {
        *self.side(side) = Some(share.clone());
    }

    pub(crate) fn release(&mut self, side: StreamSide) {
        *self.side(side) = None;
    }
}
