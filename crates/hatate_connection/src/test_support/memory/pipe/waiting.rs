//! The copies of one end of a pipe, and which of them wait.
use alloc::{sync::Arc, vec::Vec};
use core::{
    sync::atomic::{AtomicU64, Ordering},
    task::{Context, Waker},
};

use super::super::locked::wake_each;

/// The copies of an end that wait, each with the task that polled it last.
pub(super) type Waiting = Vec<(u64, Waker)>;

pub(super) fn register(waiting: &mut Waiting, copy: &Copied, cx: &Context<'_>) {
    match waiting.iter_mut().find(|(id, _)| *id == copy.id) {
        Some((_, waker)) => waker.clone_from(cx.waker()),
        None => waiting.push((copy.id, cx.waker().clone())),
    }
}

pub(super) fn wake_all(waiting: Waiting) {
    wake_each(waiting.into_iter().map(|(_, waker)| waker));
}

/// One copy of an end. The copies of the same end share `owners`; the peer
/// shares the pipe but has a token of its own.
pub(super) struct Copied {
    owners: Arc<()>,
    id: u64,
}

impl Copied {
    pub(super) fn new(owners: Arc<()>) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self {
            owners,
            id: NEXT.fetch_add(1, Ordering::Relaxed),
        }
    }

    pub(super) fn is_only(&self) -> bool {
        Arc::strong_count(&self.owners) == 1
    }
}

impl Clone for Copied {
    fn clone(&self) -> Self {
        Self::new(self.owners.clone())
    }
}
