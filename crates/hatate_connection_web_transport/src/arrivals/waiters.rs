//! One registration per pending operation. Different operations may have
//! identical wakers, and the same operation may be polled by another task.
use alloc::collections::BTreeMap;
use core::{mem, ptr, task::Waker};

use hatate_connection::driver_declarations::Wakes;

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
pub(crate) struct Waiters {
    tasks: Tasks,
    wakes: Wakes,
}

#[derive(Default)]
enum Tasks {
    #[default]
    Empty,
    One(Key, Waker),
    Many(BTreeMap<Key, Waker>),
}

impl Waiters {
    pub(crate) fn new(wakes: Wakes) -> Self {
        Self {
            tasks: Tasks::Empty,
            wakes,
        }
    }

    pub(crate) const fn wakes_mut(&mut self) -> &mut Wakes {
        &mut self.wakes
    }

    pub(crate) fn wait(&mut self, registration: &mut Registration<'_>, waker: &Waker) {
        let id = registration.key();
        registration.arm();
        match &mut self.tasks {
            Tasks::Empty => self.tasks = Tasks::One(id, waker.clone()),
            Tasks::One(previous, target) if *previous == id => self.wakes.replace(target, waker),
            Tasks::One(first_id, first) => {
                let mut tasks = BTreeMap::new();
                tasks.insert(id, waker.clone());
                tasks.insert(*first_id, mem::replace(first, Waker::noop().clone()));
                self.tasks = Tasks::Many(tasks);
            }
            Tasks::Many(tasks) => {
                tasks
                    .entry(id)
                    .and_modify(|old| self.wakes.replace(old, waker))
                    .or_insert_with(|| waker.clone());
            }
        }
    }

    pub(crate) fn forget(&mut self, key: Option<Key>) {
        let Some(id) = key else { return };
        match &mut self.tasks {
            Tasks::One(previous, _) if *previous == id => {
                if let Tasks::One(_, waker) = mem::take(&mut self.tasks) {
                    self.wakes.discard(waker);
                }
            }
            Tasks::Many(tasks) => {
                if let Some(waker) = tasks.remove(&id) {
                    self.wakes.discard(waker);
                    // Exactly one entry remains after a removal from two.
                    if tasks.len() == 1
                        && let Some((remaining, target)) = tasks.pop_first()
                    {
                        self.tasks = Tasks::One(remaining, target);
                    }
                }
            }
            _ => {}
        }
    }

    pub(crate) fn wake(&mut self) {
        match mem::take(&mut self.tasks) {
            Tasks::Empty => {}
            Tasks::One(_, task) => self.wakes.wake(task),
            Tasks::Many(tasks) => self.wakes.wake_all(tasks.into_values()),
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
