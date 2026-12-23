//! [`HeldWakes`] on several threads, with operations that unwind meanwhile.
use alloc::{boxed::Box, sync::Arc, task::Wake};
use core::{
    panic::AssertUnwindSafe,
    sync::atomic::{AtomicUsize, Ordering::SeqCst},
    task::Waker,
};
use std::{
    panic::{catch_unwind, resume_unwind},
    sync::{Mutex, PoisonError},
    thread,
};

use hatate_wire::Role;

use super::{Choices, ConnectionDriver, memory_layers};
use crate::{ConnectionHandle, SharedConnection, shared::HeldWakes};

/// How often each thread does its part.
const ROUNDS: usize = 20_000;

type Shared = Arc<Mutex<ConnectionDriver<Choices>>>;

/// A waker that counts when it is dropped.
struct Counting {
    all: Arc<AtomicUsize>,
    own: Arc<AtomicUsize>,
}

#[expect(clippy::manual_noop_waker, reason = "its drops are counted")]
impl Wake for Counting {
    fn wake(self: Arc<Self>) {}
}

impl Drop for Counting {
    fn drop(&mut self) {
        self.all.fetch_add(1, SeqCst);
        self.own.fetch_add(1, SeqCst);
    }
}

/// How many operations that unwind began, and how many are over.
#[derive(Default)]
struct Unwinding {
    begun: AtomicUsize,
    over: AtomicUsize,
}

impl Unwinding {
    /// The number of them, when none runs.
    fn none_runs(&self) -> Option<usize> {
        let over = self.over.load(SeqCst);
        (self.begun.load(SeqCst) == over).then_some(over)
    }
}

/// Leaves a waker to be dropped, and gives how often it was.
fn discard(shared: &Shared, all: &Arc<AtomicUsize>) -> Arc<AtomicUsize> {
    let own = Arc::<AtomicUsize>::default();
    let waker = Waker::from(Arc::new(Counting {
        all: all.clone(),
        own: own.clone(),
    }));
    shared.with(|driver| driver.released.wakes.discard(waker));
    own
}

fn hold_and_discard(shared: &Shared, all: &Arc<AtomicUsize>, unwinding: &Unwinding) {
    let handle = ConnectionHandle::new(shared.clone());
    for _ in 0..ROUNDS {
        let before = unwinding.none_runs();
        let held = HeldWakes::new(&handle);
        let dropped = discard(shared, all);
        // Another operation, which would take what is not kept.
        shared.with(|_| ());
        let kept = dropped.load(SeqCst) == 0;
        // An unwind ends what is kept.
        assert!(
            kept || before.is_none() || unwinding.none_runs() != before,
            "let go while another thread keeps it"
        );
        drop(held);
    }
}

/// Without the panic hook, which would print each.
fn panic_quietly() {
    resume_unwind(Box::new(()));
}

fn unwind(shared: &Shared, unwinding: &Unwinding) {
    for round in 0..ROUNDS {
        // The shared connection catches the first, which ends nothing. The
        // second is of a caller that has the driver itself.
        let caught = catch_unwind(AssertUnwindSafe(|| {
            SharedConnection::with(shared, |_| panic_quietly());
        }));
        assert!(caught.is_err());
        unwinding.begun.fetch_add(1, SeqCst);
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            let mut driver = shared.lock().unwrap_or_else(PoisonError::into_inner);
            driver.direct(|_| panic_quietly());
        }));
        assert!(unwound.is_err());
        unwinding.over.fetch_add(1, SeqCst);
        // Leaves rounds of the others without an unwind.
        for _ in 0..round % 300 {
            core::hint::spin_loop();
        }
    }
}

#[test]
fn wakers_are_kept_and_let_go_among_threads_that_unwind() {
    for (holders, unwinders) in [(4, 0), (4, 1), (3, 3)] {
        let (_peer, layer) = memory_layers();
        let shared: Shared = Arc::new(Mutex::new(ConnectionDriver::new(layer, Role::Server)));
        let all = Arc::<AtomicUsize>::default();
        let unwinding = Unwinding::default();
        thread::scope(|scope| {
            for _ in 0..holders {
                scope.spawn(|| hold_and_discard(&shared, &all, &unwinding));
            }
            for _ in 0..unwinders {
                scope.spawn(|| unwind(&shared, &unwinding));
            }
        });
        // Nothing keeps them any more: the next operation takes the last.
        shared.with(|_| ());
        assert_eq!(all.load(SeqCst), holders * ROUNDS, "kept for good");
    }
}
