//! The connection wakes the tasks of the application, and drops the wakers it
//! kept, when nothing borrows it: a waker may run its task at once, or be all
//! that keeps the task, and the handles in the task borrow the connection.
use std::{cell::Cell, pin::Pin, sync::Arc, task::Wake};

use super::{waiting::requesting, *};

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

/// Leaves `task` to the wakers it registers in its first poll.
fn leave(runs: bool, task: impl Future<Output = ()> + 'static) {
    GONE.set(false);
    TASK.set(Some(Box::pin(task)));
    run(Arc::new(Owner { runs }));
    assert!(!GONE.get(), "the task waits");
}

#[test]
fn an_abort_wakes_and_lets_go_of_a_read_outside_the_connection() {
    for runs in [false, true] {
        let (mut case, mut stream, peer) = requesting(OK);
        read_head(&mut case, &mut stream);
        leave(runs, async move {
            let read = stream.receive.next_frame::<RequestStreamFrame<_>>().await;
            assert!(read.is_err());
        });
        if !runs {
            // The stream drops its waker, and the connection has the last.
            peer.send.write(&[0]);
        }
        case.receive_datagram();
        assert!(GONE.get());
        assert_eq!(peer.send.stopped(), Some(H3_DATAGRAM_ERROR));
    }
}

#[test]
fn a_dropped_driver_lets_go_of_a_read_outside_the_connection() {
    let (mut case, mut stream, peer) = requesting(OK);
    read_head(&mut case, &mut stream);
    leave(false, async move {
        let _ = stream.receive.next_frame::<RequestStreamFrame<_>>().await;
    });
    peer.send.write(&[0]);
    drop(case.driver);
    assert!(GONE.get());
}

#[test]
fn a_datagram_wakes_its_receiver_outside_the_connection() {
    let mut case = Case::new(Role::Client);
    let shared = case.shared.clone();
    let (stream, _peer) = case.open(shared);
    let receiver = stream.receive.datagram_receiver().unwrap();
    receiver.declare(DatagramDeclaration::Use).unwrap();
    leave(true, async move {
        assert!(receiver.receive().await.unwrap().is_some());
    });
    case.receive_datagram();
    assert!(GONE.get());
}

#[test]
fn a_request_and_the_end_wake_what_waits_for_a_request_outside_the_connection() {
    for end in [false, true] {
        for runs in [false, true] {
            let mut case = Case::new(Role::Server);
            let handle = ConnectionHandle::<_>::new(case.shared.clone());
            leave(runs, async move {
                assert_eq!(handle.accept_request().await.is_err(), end);
            });
            if end {
                drop(case.driver);
            } else {
                // HEADERS with a static QPACK section for GET https://x/.
                let peer = case.peer.open_bidirectional();
                peer.send
                    .write(&[1, 8, 0, 0, 0xd1, 0xd7, 0xc1, 0x50, 1, b'x']);
                assert!(poll(&mut case.driver).is_pending());
            }
            assert!(GONE.get());
        }
    }
}

thread_local! {
    /// Borrows the connection of the test.
    static BORROW: RefCell<Option<Rc<dyn Fn()>>> = const { RefCell::new(None) };
    static WOKEN: Cell<usize> = const { Cell::new(0) };
    static DROPPED: Cell<usize> = const { Cell::new(0) };
}

/// A waker that needs the connection when it is woken and when it is dropped.
struct Probe;

impl Probe {
    fn borrow() {
        let borrow = BORROW.with_borrow(Clone::clone);
        if let Some(borrow) = borrow {
            borrow();
        }
    }
}

impl Wake for Probe {
    fn wake(self: Arc<Self>) {
        Self::borrow();
        WOKEN.set(WOKEN.get() + 1);
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        Self::borrow();
        DROPPED.set(DROPPED.get() + 1);
    }
}

/// Polls `future`, which waits, with a new [`Probe`].
fn wait<F: Future + ?Sized>(future: Pin<&mut F>) {
    let waker = Waker::from(Arc::new(Probe));
    assert!(future.poll(&mut Context::from_waker(&waker)).is_pending());
}

#[test]
fn a_read_that_is_given_up_lets_go_of_its_waker_outside_the_connection() {
    let (mut case, mut stream, peer) = requesting(OK);
    read_head(&mut case, &mut stream);
    let shared = case.shared.clone();
    BORROW.set(Some(Rc::new(move || shared.with(|_| ()))));
    let mut read = Box::pin(stream.receive.next_frame::<RequestStreamFrame<_>>());
    wait(read.as_mut());
    // The stream drops its waker, and the connection has the last.
    peer.send.write(&[0]);
    assert_eq!(DROPPED.get(), 0);
    drop(read);
    assert_eq!(DROPPED.get(), 1);
}
