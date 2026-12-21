//! Only opening a stream consumes an identifier. Waiting for credit does not.
use super::{
    CreditWaiter, MemoryLayer, MemoryLayerError, MemoryLayerFuture, Registration, World, lock, wake,
};
use crate::quic::{StreamCredit, StreamDirection};
use alloc::vec::Vec;
use core::task::{Context, Poll, Waker};

impl MemoryLayer {
    pub(super) fn poll_admission<T>(
        &self,
        cx: &mut Context<'_>,
        direction: StreamDirection,
        registered: &mut Option<Registration>,
        ready: impl FnOnce(&mut World, usize, &mut Vec<Waker>) -> T,
        ended: fn() -> T,
    ) -> Poll<T> {
        let waker = cx.waker().clone();
        let mut waiting = Vec::new();
        let mut world = lock(&self.world);
        let old = registered
            .as_ref()
            .and_then(|wait| world.remove_ticket(wait.ticket));
        let end = self.end;
        let polled = match world.can_open(end, direction) {
            Err(_) => Poll::Ready(ended()),
            Ok(true) => Poll::Ready(ready(&mut world, end, &mut waiting)),
            Ok(false) => {
                let wait = registered.get_or_insert_with(|| {
                    let ticket = world.next_ticket;
                    world.next_ticket += 1;
                    Registration {
                        layer: self.clone(),
                        ticket,
                    }
                });
                world.credit_waiters.push(CreditWaiter {
                    ticket: wait.ticket,
                    end,
                    direction,
                    waker,
                });
                Poll::Pending
            }
        };
        drop(world);
        drop(old);
        wake(&mut waiting);
        if polled.is_ready() {
            *registered = None;
        }
        polled
    }
}

impl StreamCredit for MemoryLayer {
    type WaitForCredit<'a> = MemoryLayerFuture<'a, Result<(), MemoryLayerError>>;

    fn can_open(&self, direction: StreamDirection) -> Result<bool, MemoryLayerError> {
        lock(&self.world).can_open(self.end, direction)
    }

    fn wait_for_credit(&self, direction: StreamDirection) -> Self::WaitForCredit<'_> {
        self.credit_future(direction, |_, _, _| Ok(()))
    }
}
