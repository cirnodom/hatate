//! One registration per pending operation. Different operations may have
//! identical wakers, and the same operation may be polled by another task.
use alloc::collections::BTreeMap;
use core::{mem, ptr, task::Waker};

/// A nonzero-sized local in an operation future. Its exclusive loan lives
/// as long as the cancellation guard, including after a wake but before
/// the next poll. Keys only compare addresses, never dereference them.
#[derive(Default)]
pub(crate) struct Ticket {
    registered: bool,
}

pub(crate) struct Registration<'a>(&'a mut Ticket);

impl<'a> Registration<'a> {
    pub(crate) fn new(ticket: &'a mut Ticket) -> Self {
        debug_assert!(!ticket.registered);
        Self(ticket)
    }

    pub(crate) fn arm(&mut self) {
        self.0.registered = true;
    }

    pub(crate) fn take(&mut self) -> Option<Key> {
        mem::take(&mut self.0.registered).then(|| self.key())
    }

    fn key(&self) -> Key {
        Key(ptr::from_ref(&*self.0).addr())
    }
}

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct Key(usize);

#[derive(Default)]
pub(crate) struct Waiters(Tasks);

#[derive(Default)]
enum Tasks {
    #[default]
    Empty,
    One(Key, Waker),
    Many(BTreeMap<Key, Waker>),
}

impl Waiters {
    pub(crate) fn wait(&mut self, registration: &mut Registration<'_>, waker: &Waker) {
        let id = registration.key();
        registration.arm();
        match &mut self.0 {
            Tasks::Empty => self.0 = Tasks::One(id, waker.clone()),
            Tasks::One(previous, target) if *previous == id => target.clone_from(waker),
            Tasks::One(first_id, first) => {
                let mut tasks = BTreeMap::new();
                tasks.insert(id, waker.clone());
                tasks.insert(*first_id, mem::replace(first, Waker::noop().clone()));
                self.0 = Tasks::Many(tasks);
            }
            Tasks::Many(tasks) => {
                tasks
                    .entry(id)
                    .and_modify(|old| old.clone_from(waker))
                    .or_insert_with(|| waker.clone());
            }
        }
    }

    pub(crate) fn forget(&mut self, key: Option<Key>) {
        let Some(id) = key else { return };
        match &mut self.0 {
            Tasks::One(previous, _) if *previous == id => self.0 = Tasks::Empty,
            Tasks::Many(tasks) => {
                if tasks.remove(&id).is_some() && tasks.len() == 1 {
                    // Exactly one entry remains after a removal from two.
                    if let Some((remaining, target)) = tasks.pop_first() {
                        self.0 = Tasks::One(remaining, target);
                    }
                }
            }
            _ => {}
        }
    }

    pub(crate) fn wake(&mut self) {
        match mem::take(&mut self.0) {
            Tasks::Empty => {}
            Tasks::One(_, task) => task.wake(),
            Tasks::Many(tasks) => {
                for task in tasks.into_values() {
                    task.wake();
                }
            }
        }
    }
}

impl Drop for Waiters {
    fn drop(&mut self) {
        self.wake();
    }
}

#[cfg(test)]
mod tests;
