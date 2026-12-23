//! The waker of a poll that runs inside the connection.
use alloc::{sync::Arc, task::Wake};
use core::{
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Poll, Waker},
};

/// Stands for the waker of the task in what is polled inside the connection.
/// The layer may wake the waker it is given there and then, or drop the one of
/// the poll before; either may run or drop the task, which uses the
/// connection. This keeps both until the connection is no longer borrowed.
#[derive(Default)]
pub(super) struct Relay(Option<Arc<Relayed>>);

struct Relayed {
    task: Waker,
    /// Whether the poll runs, which wakes the task itself when it is over.
    polling: AtomicBool,
    woken: AtomicBool,
}

impl Wake for Relayed {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        // In this order, and the other way round in `Relay::poll`: one of the
        // two sees the other.
        self.woken.store(true, Ordering::SeqCst);
        if !self.polling.load(Ordering::SeqCst) {
            self.task.wake_by_ref();
        }
    }
}

impl Relay {
    /// Runs `poll`, which borrows the connection for as long as it runs.
    pub(super) fn poll<T>(
        &mut self,
        cx: &Context<'_>,
        poll: impl FnOnce(&mut Context<'_>) -> Poll<T>,
    ) -> Poll<T> {
        let kept = self.0.take();
        let relayed = match &kept {
            Some(relayed) if relayed.task.will_wake(cx.waker()) => relayed.clone(),
            _ => Arc::new(Relayed {
                task: cx.waker().clone(),
                polling: AtomicBool::new(false),
                woken: AtomicBool::new(false),
            }),
        };
        // The waker of the poll before wakes nobody from now on: this poll
        // sees what it was for, or leaves its own waker.
        if let Some(kept) = &kept {
            kept.polling.store(true, Ordering::SeqCst);
        }
        // Reads it too: this poll sees what an earlier wake was for.
        relayed.woken.swap(false, Ordering::SeqCst);
        relayed.polling.store(true, Ordering::SeqCst);
        let polled = poll(&mut Context::from_waker(&Waker::from(relayed.clone())));
        relayed.polling.store(false, Ordering::SeqCst);
        if polled.is_pending() && relayed.woken.load(Ordering::SeqCst) {
            relayed.task.wake_by_ref();
        }
        // The layer has let go of the one before.
        drop(kept);
        self.0 = Some(relayed);
        polled
    }
}

#[cfg(test)]
mod tests;
