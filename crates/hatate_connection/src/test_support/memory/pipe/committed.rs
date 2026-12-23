//! What the receiving end acknowledges, and the sending end that waits for it.
use core::task::{Context, Poll, Waker};
use sakuya_var_int::VarInt;

use super::{End, MemoryReceiveStream, MemorySendStream, MemoryWriteError, lock};
use crate::quic::{Committed, CommittedEnd};

impl MemoryReceiveStream {
    /// How often the sender polled for acknowledgement.
    pub fn observations(&self) -> usize {
        lock(&self.pipe).observations
    }
    /// Request a wake during the next acknowledgement poll.
    pub fn wake_while_polling(&self) {
        lock(&self.pipe).wake_during_poll = true;
    }
    /// The waker currently registered for acknowledgement.
    pub fn commit_waker(&self) -> Option<Waker> {
        lock(&self.pipe).observer.clone()
    }
    /// The transport acknowledged the named reset plus its entire prefix.
    pub fn acknowledge_reset(&self, applies_to: VarInt) -> bool {
        let mut state = lock(&self.pipe);
        if state.write_layer_ended()
            || !matches!(state.visible_end(),End::Reliable{size,..} if size==applies_to)
        {
            return false;
        }
        state.acknowledged = true;
        let notify = state.observer.take();
        drop(state);
        if let Some(w) = notify {
            w.wake();
        }
        true
    }
    /// Acknowledge all bytes and FIN independently of reads.
    pub fn acknowledge_fin(&self) -> bool {
        let mut state = lock(&self.pipe);
        if state.visible_end() != End::Finished || state.write_layer_ended() {
            return false;
        }
        state.acknowledged = true;
        let notify = state.observer.take();
        drop(state);
        if let Some(w) = notify {
            w.wake();
        }
        true
    }
}

impl Committed for MemorySendStream {
    type Error = MemoryWriteError;
    fn poll_committed(&mut self, cx: &mut Context<'_>) -> Poll<Result<CommittedEnd, Self::Error>> {
        let mut state = lock(&self.pipe);
        state.observations += 1;
        if core::mem::take(&mut state.wake_during_poll) {
            cx.waker().wake_by_ref();
        }
        match state.end {
            End::Finished if state.acknowledged => return Poll::Ready(Ok(CommittedEnd::Fin)),
            End::Reliable { code, size, .. } if state.acknowledged => {
                return Poll::Ready(Ok(CommittedEnd::Reset {
                    code,
                    reliable_size: size,
                }));
            }
            End::Reset(code) => return Poll::Ready(Err(MemoryWriteError::Reset { code })),
            _ => {}
        }
        if state.write_layer_ended() {
            return Poll::Ready(Err(MemoryWriteError::LayerClosed));
        }
        if let Some(registered) = &mut state.observer {
            registered.clone_from(cx.waker());
        } else {
            state.observer = Some(cx.waker().clone());
        }
        Poll::Pending
    }
}
