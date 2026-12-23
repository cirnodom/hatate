use super::*;
use alloc::{sync::Arc, task::Wake};
use core::{
    array,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

#[derive(Default)]
struct Task(AtomicUsize);
impl Wake for Task {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Relaxed);
    }
}

fn check_layout(waiters: &Waiters, active: usize) {
    match (&waiters.tasks, active) {
        (Tasks::Empty, 0) | (Tasks::One(_, _), 1) => {}
        (Tasks::Many(tasks), n) if n >= 2 => assert_eq!(tasks.len(), n),
        _ => panic!("stored waiters don't match {active} live registrations"),
    }
}

#[test]
fn replacement_removal_notification_and_drop_match_an_operation_list() {
    // All length-five sequences from ten operations. The shared task is
    // intentionally reused for different registrations and across wakeups.
    let mut tickets: [Ticket; 3] = array::from_fn(|_| Ticket::default());
    let tasks = [Arc::new(Task::default()), Arc::new(Task::default())];
    let wakers = tasks.each_ref().map(|t| Waker::from(t.clone()));
    let mut expected = [0usize; 2];
    for mut sequence in 0usize..100_000 {
        let mut keys = tickets.each_mut().map(Registration::new);
        let mut owners: [Option<usize>; 3] = [None; 3];
        let mut waiters = Waiters::default();
        for _ in 0..5 {
            let action = sequence % 10;
            sequence /= 10;
            let i = action / 3;
            match action {
                9 => {
                    waiters.wake();
                    for owner in owners.iter_mut().filter_map(Option::take) {
                        expected[owner] += 1;
                    }
                }
                _ if action % 3 == 2 => {
                    owners[i] = None;
                    waiters.forget(keys[i].take());
                }
                _ => {
                    let which = action % 3;
                    owners[i] = Some(which);
                    waiters.wait(&mut keys[i], &wakers[which]);
                }
            }
            check_layout(&waiters, owners.iter().flatten().count());
            for (n, task) in tasks.iter().enumerate() {
                assert_eq!(task.0.load(Relaxed), expected[n]);
                let held = owners.iter().filter(|&&t| t == Some(n)).count();
                assert_eq!(Arc::strong_count(task), 2 + held);
            }
        }
        drop(waiters);
        for owner in owners.into_iter().flatten() {
            expected[owner] += 1;
        }
        for key in &mut keys {
            key.take();
        }
        for (n, task) in tasks.iter().enumerate() {
            assert_eq!(task.0.load(Relaxed), expected[n]);
            assert_eq!(Arc::strong_count(task), 2);
        }
    }
}

#[test]
fn a_large_table_shrinks_to_the_last_unmoved_waker() {
    let mut tickets: [Ticket; 257] = array::from_fn(|_| Ticket::default());
    let mut keys = tickets.each_mut().map(Registration::new);
    let mut waiters = Waiters::default();
    let cancelled = Arc::new(Task::default());
    let target = Arc::new(Task::default());
    for key in &mut keys {
        waiters.wait(key, &Waker::from(cancelled.clone()));
    }
    check_layout(&waiters, 257);
    let center = 128;
    waiters.wait(&mut keys[center], &Waker::from(target.clone()));
    for (i, key) in keys.iter_mut().enumerate() {
        if i != center {
            waiters.forget(key.take())
        }
    }
    assert_eq!(Arc::strong_count(&cancelled), 1);
    check_layout(&waiters, 1);
    waiters.wake();
    check_layout(&waiters, 0);
    assert_eq!(target.0.load(Relaxed), 1);
    assert_eq!(cancelled.0.load(Relaxed), 0);
}
