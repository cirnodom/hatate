//! Every waker the connection wakes or drops for the application, and the
//! waker of its driving future, is woken and dropped when nothing borrows the
//! connection.
use std::{
    cell::{Cell, RefCell},
    pin::{Pin, pin},
    rc::Rc,
    sync::Arc,
    task::{Context, Poll, Wake, Waker},
};

use hatate_connection::{
    ConnectionDriver, ConnectionHandle, LayerChoices, SharedConnection, SharedConnectionDriver,
    test_support::{MemoryLayer, memory_layers},
};
use hatate_wire::{Role, error_code::ErrorCode, frame::GoawayId};
use sakuya_var_int::VarInt;

type Choices = LayerChoices<MemoryLayer>;
type Driver = ConnectionDriver<Choices>;

/// A wrapper of a host that keeps a borrow of its own around the one of the
/// connection.
#[derive(Clone)]
struct Wrapped {
    shared: Rc<RefCell<Driver>>,
    outer: Rc<RefCell<()>>,
}

impl SharedConnection for Wrapped {
    type Choices = Choices;

    fn with<R>(&self, op: impl FnOnce(&mut Driver) -> R) -> R {
        let _outer = self.outer.borrow_mut();
        self.shared.with(op)
    }
}

thread_local! {
    static CONNECTION: RefCell<Option<Wrapped>> = const { RefCell::new(None) };
    static WOKEN: Cell<usize> = const { Cell::new(0) };
}

/// A waker that needs the connection when it is woken and when it is dropped.
struct Probe;

impl Probe {
    fn borrow() {
        CONNECTION.with_borrow(|connection| {
            if let Some(connection) = connection {
                connection.with(|_| ());
            }
        });
    }
}

impl Wake for Probe {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        Self::borrow();
        WOKEN.set(WOKEN.get() + 1);
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        Self::borrow();
    }
}

fn probe<F: Future + ?Sized>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(&Waker::from(Arc::new(Probe))))
}

struct Case {
    handle: ConnectionHandle<Wrapped>,
    driver: SharedConnectionDriver<Wrapped>,
    peer: MemoryLayer,
}

impl Case {
    /// A server that waits for its peer, driven by a task with a [`Probe`].
    fn new() -> Self {
        let (peer, layer) = memory_layers();
        let connection = Wrapped {
            shared: Rc::new(RefCell::new(Driver::new(layer, Role::Server))),
            outer: Rc::default(),
        };
        CONNECTION.set(Some(connection.clone()));
        let mut case = Self {
            handle: ConnectionHandle::new(connection.clone()),
            driver: SharedConnectionDriver::new(connection),
            peer,
        };
        case.drive();
        case
    }

    fn drive(&mut self) {
        for _ in 0..4 {
            assert!(probe(pin!(&mut self.driver)).is_pending());
        }
        WOKEN.set(0);
    }
}

#[test]
fn an_operation_of_a_handle_wakes_the_driving_future_outside_the_connection() {
    let case = Case::new();
    case.handle
        .send_goaway(GoawayId::new(VarInt::from_u32(0)))
        .unwrap();
    assert_ne!(WOKEN.get(), 0);

    let case = Case::new();
    case.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
    assert_ne!(WOKEN.get(), 0);
}

#[test]
fn the_settings_wake_the_tasks_that_wait_for_them_outside_the_connection() {
    let mut case = Case::new();
    let handle = case.handle.clone();
    let mut settings = pin!(handle.peer_settings(|_| ()));
    // Another waker replaces nothing: each task that polled is woken.
    assert!(probe(settings.as_mut()).is_pending());
    assert!(probe(settings.as_mut()).is_pending());
    case.peer.open_unidirectional().write(&[0, 4, 0]);
    WOKEN.set(0);
    assert!(probe(pin!(&mut case.driver)).is_pending());
    assert!(WOKEN.get() >= 2);
    assert!(matches!(probe(settings), Poll::Ready(Ok(()))));
}

#[test]
fn a_dropped_driver_wakes_the_tasks_that_wait_outside_the_connection() {
    let case = Case::new();
    let handle = case.handle.clone();
    let mut settings = pin!(handle.peer_settings(|_| ()));
    let mut request = pin!(handle.accept_request());
    assert!(probe(settings.as_mut()).is_pending());
    assert!(probe(request.as_mut()).is_pending());
    drop(case.driver);
    // The driving future as well, which the layer wakes.
    assert!(WOKEN.get() >= 2);
    assert!(probe(settings).is_ready());
    assert!(probe(request).is_ready());
}
