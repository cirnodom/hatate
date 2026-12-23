//! The task of an operation that waits on one end of a request stream, left
//! with the protocol parts that may abort that end.
use core::task::Context;

use crate::{
    ConnectionComposition, ConnectionDriver, SharedConnection,
    protocol::{StreamSide, TrackRequestStreams},
    quic::StreamId,
    shared::Operate as _,
};

/// Whether the protocol parts keep the waker of one operation, and where.
///
/// An operation holds one while it runs. It takes the waker back once the
/// operation is over, completed or dropped, so that the connection does not
/// keep the memory of a task that does not wait.
pub(crate) struct Waiting<S: SharedConnection>(Option<(S, StreamId, StreamSide)>);

impl<S: SharedConnection> Waiting<S> {
    /// The parts keep nothing of the operation yet.
    pub(crate) const fn new() -> Self {
        Self(None)
    }

    /// The operation of the `side` end of `stream` waits: a part that
    /// aborts that side wakes its task. The operation looks for an abort
    /// after this, not only before: a part may have left one before it had
    /// the waker.
    pub(crate) fn on(&mut self, shared: &S, stream: StreamId, side: StreamSide, cx: &Context<'_>) {
        if !ConnectionDriver::<S::Composition>::TRACKS {
            return;
        }
        let kept = shared.operate(|driver| {
            <S::Composition as ConnectionComposition>::Protocol::waits(
                driver,
                stream,
                side,
                cx.waker(),
            )
        });
        if !kept {
            self.0 = None;
        } else if self.0.is_none() {
            self.0 = Some((shared.clone(), stream, side));
        }
    }

    /// The operation is over: the parts drop its waker, if they keep it.
    pub(crate) fn over(&mut self) {
        if let Some((shared, stream, side)) = self.0.take() {
            shared.operate(|driver| {
                <S::Composition as ConnectionComposition>::Protocol::waits_no_more(
                    driver, stream, side,
                );
            });
        }
    }
}

impl<S: SharedConnection> Drop for Waiting<S> {
    fn drop(&mut self) {
        self.over();
    }
}
