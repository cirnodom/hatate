//! A stream header that the transport takes none of for now: what it then
//! refuses for good, and what the end of the session asks of it.
use super::super::*;
use hatate_connection_web_transport::Send;
use hatate_wire_web_transport::{StreamErrorCode, WT_SESSION_GONE};
use nitori_io::calls::WriteAllHostExt as _;
use sakuya_var_int::VarInt;

/// What a transport does with the next write that has bytes.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) enum Then {
    #[default]
    Waits,
    TakesNothing,
    Fails,
    Writes,
}

#[derive(Default)]
pub(crate) struct Script {
    then: Then,
    waiting: Option<Waker>,
    /// Runs inside the next write, as another thread could at that time.
    during: Option<Box<dyn FnOnce()>>,
    /// The sizes of the reliable resets asked for, refused ones too.
    pub(crate) resets: Vec<VarInt>,
}

impl Script {
    /// The result of a write, unless the stream decides it.
    pub(crate) fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        has_bytes: bool,
    ) -> Option<Poll<Result<Option<WriteSegment<()>>, MemoryWriteError>>> {
        if let Some(during) = self.during.take() {
            during();
        }
        match self.then {
            _ if !has_bytes => None,
            Then::Waits => {
                self.waiting = Some(cx.waker().clone());
                Some(Poll::Pending)
            }
            Then::TakesNothing => Some(Poll::Ready(Ok(None))),
            Then::Fails => Some(Poll::Ready(Err(MemoryWriteError::LayerClosed))),
            Then::Writes => None,
        }
    }
}

struct Stalled {
    rig: Rig,
    script: Rc<RefCell<Script>>,
    send: Send<Shared>,
    peer: MemoryReceiveStream,
}

impl Stalled {
    fn new() -> Self {
        let mut rig = Rig::declared();
        rig.window.borrow_mut().remaining = SUCCESS.len();
        complete(&rig.driver, rig.session.write_response(response(200))).unwrap();
        while rig.peer.accept_unidirectional().is_some() {}
        let script = Rc::new(RefCell::new(Script::default()));
        rig.window.borrow_mut().opened.script = Some(script.clone());
        let send = complete(&rig.driver, rig.session.share().open_unidirectional()).unwrap();
        let peer = rig.peer.accept_unidirectional().unwrap();
        assert!(script.borrow().waiting.is_some());
        Self {
            rig,
            script,
            send,
            peer,
        }
    }
}

/// The transport goes on with the header.
fn go_on(script: &RefCell<Script>, driver: &Shared, then: Then) {
    let waker = {
        let mut script = script.borrow_mut();
        script.then = then;
        script.waiting.take().expect("the header is waiting")
    };
    waker.wake();
    assert!(poll(Pin::new(&mut *driver.borrow_mut())).is_pending());
}

#[test]
fn a_header_that_the_transport_refuses_for_good_resets_the_stream() {
    #[derive(Clone, Copy, Debug)]
    enum Asked {
        Nothing,
        Finish,
        Reset,
    }
    for then in [Then::TakesNothing, Then::Fails] {
        for asked in [Asked::Nothing, Asked::Finish, Asked::Reset] {
            let mut stalled = Stalled::new();
            match asked {
                Asked::Nothing => {}
                Asked::Finish => stalled.send.finish().unwrap(),
                Asked::Reset => stalled
                    .send
                    .reset_at(StreamErrorCode::new(3), VarInt::ZERO)
                    .unwrap(),
            }
            go_on(&stalled.script, &stalled.rig.driver, then);
            let peer = &stalled.peer;
            assert_eq!(
                peer.reset_code(),
                Some(ErrorCode::H3_INTERNAL_ERROR),
                "{then:?} {asked:?}"
            );
            assert!(!peer.finished());
            // The stream takes no application data in place of the header.
            stalled.script.borrow_mut().then = Then::Writes;
            assert!(matches!(
                poll(pin!(stalled.send.write_all_unpin(b"data".as_slice(), ()))),
                Poll::Ready(Err(_))
            ));
            assert!(peer.read_available().is_empty());
            assert_eq!(stalled.rig.peer.closed(), None);
        }
    }
}

#[test]
fn the_end_of_the_session_asks_for_no_reset_before_the_header() {
    for during_an_empty_write in [false, true] {
        let Stalled {
            rig,
            script,
            mut send,
            peer,
        } = Stalled::new();
        let running = rig.session.start::<RefCellSynchronization>().unwrap();
        if during_an_empty_write {
            script.borrow_mut().during = Some(Box::new(move || drop(running.driver)));
            let view = Pin::new(&mut send).view();
            let written = <Send<Shared> as Write<()>>::poll_write(
                pin!(view),
                &mut Context::from_waker(Waker::noop()),
                &mut b"".as_slice(),
                &(),
            );
            assert!(matches!(written, Poll::Ready(Ok(None))));
            assert!(script.borrow().during.is_none());
        } else {
            drop(running.driver);
        }
        assert_eq!(script.borrow().resets, []);
        go_on(&script, &rig.driver, Then::Writes);
        let header = VarInt::from_u32(3);
        assert_eq!(script.borrow().resets, [header]);
        assert_eq!(peer.read_available(), [0x40, 0x54, 0]);
        assert_eq!(peer.reset_code(), Some(WT_SESSION_GONE));
        assert_eq!(peer.reliable_size(), Some(header));
    }
}
