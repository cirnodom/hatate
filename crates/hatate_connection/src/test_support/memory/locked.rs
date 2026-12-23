//! The state that the ends of the memory layer share. A waker may run its
//! task there and then, which uses the layer: it is woken after the lock.
use alloc::vec::Vec;
use core::{
    ops::{Deref, DerefMut},
    task::Waker,
};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// State behind a lock, with the tasks to wake once it is let go.
pub(super) trait Locked {
    fn woken(&mut self) -> &mut Vec<Waker>;
}

pub(super) struct Guard<'a, T: Locked>(Option<MutexGuard<'a, T>>);

pub(super) fn lock<T: Locked>(mutex: &Mutex<T>) -> Guard<'_, T> {
    Guard(Some(mutex.lock().unwrap_or_else(PoisonError::into_inner)))
}

impl<T: Locked> Deref for Guard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.0.as_ref().expect("locked until it is dropped")
    }
}

impl<T: Locked> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.0.as_mut().expect("locked until it is dropped")
    }
}

impl<T: Locked> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        let woken = core::mem::take(self.woken());
        self.0 = None;
        for waker in woken {
            waker.wake();
        }
    }
}
