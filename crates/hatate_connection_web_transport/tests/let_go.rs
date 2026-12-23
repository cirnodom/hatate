//! The tasks that wait on the streams of a session are woken, and their wakers
//! dropped, when nothing borrows the connection: a waker may run its task at
//! once, or be all that keeps the task, and the handles in the task borrow
//! the connection.
mod common;

use std::{
    cell::{Cell, RefCell},
    pin::{Pin, pin},
    sync::Arc,
    task::{Context, Poll, Wake, Waker},
};

use common::{EstablishedPair, poll, var_int};
use hatate_connection::SharedConnectionDriver;

type Task = Pin<Box<dyn Future<Output = ()>>>;

thread_local! {
    /// The task of the test, which its [`Owner`] keeps.
    static TASK: RefCell<Option<Task>> = const { RefCell::new(None) };
    /// Whether the task completed or was dropped.
    static GONE: Cell<bool> = const { Cell::new(false) };
}

/// All that keeps the task. Its wakers are the only references to it.
struct Owner {
    /// Whether a wake runs the task there and then; if not, it does nothing,
    /// as for an executor that is gone.
    runs: bool,
}

impl Wake for Owner {
    fn wake(self: Arc<Self>) {
        if self.runs {
            run(self);
        }
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        if let Some(task) = TASK.take() {
            drop(task);
            GONE.set(true);
        }
    }
}

fn run(owner: Arc<Owner>) {
    // Empty when the task wakes itself.
    let Some(mut task) = TASK.take() else {
        return;
    };
    let waker = Waker::from(owner);
    match task.as_mut().poll(&mut Context::from_waker(&waker)) {
        Poll::Ready(()) => GONE.set(true),
        Poll::Pending => TASK.set(Some(task)),
    }
}

#[test]
fn an_arrival_and_the_end_wake_what_waits_for_a_stream_outside_the_connection() {
    for end in [false, true] {
        for runs in [false, true] {
            let pair = EstablishedPair::new();
            let mut driver = SharedConnectionDriver::new(pair.server.shared.clone());
            let session = pair.server_session.id();
            let streams = pair.server_session.share();
            GONE.set(false);
            TASK.set(Some(Box::pin(async move {
                assert_eq!(streams.accept_unidirectional().await.is_err(), end);
            })));
            run(Arc::new(Owner { runs }));
            assert!(!GONE.get(), "the task waits");
            if end {
                drop(driver);
            } else {
                let stream = pair.client.layer.open_unidirectional();
                stream.write(&[0x40, 0x54]);
                stream.write(&var_int(session.get().get()));
                assert!(poll(pin!(&mut driver)).is_pending());
            }
            assert!(GONE.get());
        }
    }
}
