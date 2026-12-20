//! A declaration permits sending immediately. A protocol that needs a
//! successful response before delivery can hold back the receive queue.
use super::{
    Attached, DatagramLayer, NoDatagramSemanticsError, Side, StreamDatagrams,
    StreamDatagramsRemains, StreamId, StreamSide,
};

/// Whether the request has semantics for HTTP datagrams ([RFC 9297 §2]).
///
/// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
pub(super) enum Semantics<A = ()> {
    /// Neither a declaration nor a final response has been seen.
    Undecided,
    /// Shares are acquired only after a declaration.
    Declared {
        delivery: Delivery,
        attached: Attached,
    },
    /// Only a request without semantics can be stopped for a late datagram.
    Without(A),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Delivery {
    Immediate,
    Waiting,
    Final,
}

impl<A> Semantics<A> {
    pub(super) fn ended(self) -> Semantics {
        match self {
            Self::Undecided => Semantics::Undecided,
            Self::Declared { delivery, attached } => Semantics::Declared { delivery, attached },
            Self::Without(_) => Semantics::Without(()),
        }
    }

    pub(super) fn attached(&mut self) -> Option<&mut Attached> {
        match self {
            Self::Declared { attached, .. } => Some(attached),
            Self::Undecided | Self::Without(_) => None,
        }
    }

    pub(super) fn is_exclusive(&self, side: StreamSide) -> bool {
        match self {
            Self::Declared { attached, .. } => attached.is_exclusive(side),
            Self::Undecided | Self::Without(_) => true,
        }
    }

    pub(super) fn declare(&mut self) -> Result<(), NoDatagramSemanticsError> {
        match self {
            Self::Undecided => {
                *self = Self::Declared {
                    delivery: Delivery::Immediate,
                    attached: Attached::default(),
                }
            }
            Self::Declared { .. } => {}
            Self::Without(_) => return Err(NoDatagramSemanticsError),
        }
        Ok(())
    }

    pub(super) fn waiting(&self) -> bool {
        matches!(
            self,
            Self::Declared {
                delivery: Delivery::Waiting,
                ..
            }
        )
    }

    /// Only the transition out of Undecided can require an immediate abort.
    fn judge(&mut self, notify: impl FnOnce() -> A) -> bool {
        match self {
            Self::Undecided => {
                *self = Self::Without(notify());
                true
            }
            Self::Declared { delivery, .. } => {
                if *delivery == Delivery::Immediate {
                    *delivery = Delivery::Final;
                }
                false
            }
            Self::Without(_) => false,
        }
    }
}

impl<Y: DatagramLayer> StreamDatagrams<Y> {
    /// Hold back delivery for a declared request until its response.
    pub(crate) fn defer(&mut self, stream: StreamId) {
        if let Some(tracked) = self.streams.get_mut(&stream)
            && let Semantics::Declared { delivery, .. } = &mut tracked.semantics
            && *delivery == Delivery::Immediate
        {
            *delivery = Delivery::Waiting;
            if tracked.receive != Side::Open {
                tracked.queue.clear();
                self.forget_if_done(stream);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn awaits_response(&self, stream: StreamId) -> bool {
        self.streams
            .get(&stream)
            .is_some_and(|tracked| tracked.semantics.waiting() && tracked.receive == Side::Open)
    }

    /// Only the owner can release a deferred queue. A request without
    /// semantics is aborted if datagrams came for it ([RFC 9297 §2]).
    /// Returns whether this side must carry out the abort now.
    ///
    /// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
    pub(crate) fn judge(
        &mut self,
        stream: StreamId,
        side: StreamSide,
        notify: impl FnOnce() -> super::RequestAbortHandle,
    ) -> bool {
        let Some(tracked) = self.streams.get_mut(&stream) else {
            return false;
        };
        if tracked.semantics.judge(notify) && !tracked.queue.is_empty() {
            tracked.abort(Some(side));
            return true;
        }
        false
    }

    /// The protocol owning the request has accepted the response.
    pub(crate) fn deliver(&mut self, stream: StreamId) {
        if let Some(tracked) = self.streams.get_mut(&stream)
            && let Semantics::Declared { delivery, .. } = &mut tracked.semantics
            && *delivery == Delivery::Waiting
        {
            *delivery = Delivery::Final;
            if !tracked.queue.is_empty() {
                tracked.wake_receivers();
            }
        }
    }
}

impl<Y: DatagramLayer> StreamDatagramsRemains<Y> {
    /// The connection ended before delivery could be authorized.
    pub(crate) fn defer(&mut self, stream: StreamId) {
        if self.streams.get(&stream).is_some_and(|kept| {
            matches!(
                kept.semantics,
                Semantics::Declared {
                    delivery: Delivery::Immediate,
                    ..
                }
            )
        }) {
            self.discard(stream);
        }
    }

    /// The reader can have decoded the response just before teardown.
    pub(crate) fn final_response(&mut self, stream: StreamId) -> bool {
        let Some(kept) = self.streams.get_mut(&stream) else {
            return false;
        };
        if kept.semantics.judge(|| ()) && !kept.queue.is_empty() {
            self.discard(stream);
            return true;
        }
        false
    }
}
