//! The same for the start of a stream: the QUIC layer may wake the peer that
//! accepts or reads it, a task of the same thread, from the call that opens it
//! or writes its header.
use std::{
    any::Any,
    cell::RefCell,
    num::NonZeroUsize,
    pin::{Pin, pin},
    rc::Rc,
    sync::Arc,
    task::{Context, Poll, Wake, Waker},
};

use hatate_connection::{
    SharedConnection as _, SharedConnectionDriver, quic::QuicLayer,
    test_support::MemoryReceiveStream,
};
use hatate_connection_web_transport::{Commitment, OpenError, StreamAccessError};
use hatate_wire::error_code::ErrorCode;
use hatate_wire_web_transport::{StreamErrorCode, WT_SESSION_GONE};
use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
use sakuya_var_int::VarInt;

use super::{
    BORROW, GONE, WOKEN,
    common::{EstablishedPair, Shared, Wt, poll},
    quic::start,
    reset, wait,
};

type Sending = hatate_connection_web_transport::Send<Shared<Wt>>;

/// Does once what the test asks for, when it is woken.
struct Does;

thread_local! {
    static WHAT: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}

impl Wake for Does {
    fn wake(self: Arc<Self>) {
        if let Some(what) = WHAT.take() {
            what();
        }
    }
}

/// Has the peer do `what` when the client opens a stream.
fn when_it_opens<F: Future>(accepting: Pin<&mut F>, what: impl FnOnce() + 'static) {
    WHAT.set(Some(Box::new(what)));
    let waker = Waker::from(Arc::new(Does));
    let cx = &mut Context::from_waker(&waker);
    assert!(accepting.poll(cx).is_pending());
}

#[test]
fn the_header_of_a_stream_wakes_its_reader_outside_the_connection() {
    for taken in [1, 3] {
        let pair = EstablishedPair::new();
        let shared = pair.client.shared.clone();
        BORROW.set(Some(Rc::new(move || shared.with(|_| ()))));
        reset();
        let layer = pair.server.layer.clone();
        let mut accepting = pin!(QuicLayer::accept_unidirectional(&layer));
        let peer = layer.clone();
        when_it_opens(accepting.as_mut(), move || {
            let mut stream = peer.accept_unidirectional().expect("the client opened it");
            wait(0, pin!(stream.read_chunk_unpin(NonZeroUsize::MIN)));
            // The waker stays with the layer.
            core::mem::forget(stream);
        });
        pair.client.layer.limit_next_write(taken);
        let streams = pair.client_session.share();
        assert!(poll(pin!(streams.open_unidirectional())).is_ready());
        assert_eq!(WOKEN.get(), [1, 0, 0]);
    }
}

/// How the application ends a stream before its header is whole.
#[derive(Clone, Copy, Debug)]
enum Ends {
    Finish,
    Reset,
    Drop,
    /// The session ends.
    Session,
}

#[test]
fn what_follows_a_header_wakes_a_task_outside_the_connection() {
    for ends in [Ends::Finish, Ends::Reset, Ends::Drop, Ends::Session] {
        let pair = EstablishedPair::new();
        let streams = pair.client_session.share();
        pair.client.layer.limit_next_write(1);
        let Poll::Ready(Ok(mut send)) = poll(pin!(streams.open_unidirectional())) else {
            panic!("the peer allows the stream");
        };
        let peer = pair.server.layer.accept_unidirectional().unwrap();
        let (mut reading, shared) = (peer.clone(), pair.client.shared.clone());
        // The write of the header wakes it as well, as nothing but this layer
        // does: it uses the connection at the end only.
        start(
            Box::pin(async move {
                while let Ok(Some(_)) = reading.read_chunk_unpin(NonZeroUsize::MIN).await {}
                shared.with(|_| ());
            }),
            true,
        );
        match ends {
            Ends::Finish => send.finish().unwrap(),
            Ends::Reset => send
                .reset_at(StreamErrorCode::new(1), VarInt::ZERO)
                .unwrap(),
            Ends::Drop => drop(send),
            Ends::Session => drop(pair.client_session),
        }
        let mut driver = SharedConnectionDriver::new(pair.client.shared.clone());
        // With nothing left to do but the header.
        assert!(poll(pin!(&mut driver)).is_pending());
        peer.grant_write(2);
        assert!(!GONE.get(), "{ends:?}: the header is not whole");
        assert!(poll(pin!(&mut driver)).is_pending());
        assert!(GONE.get(), "{ends:?}: the stream ended");
    }
}

#[test]
fn a_session_that_ends_while_a_stream_opens_leaves_the_header_to_the_driver() {
    for bidirectional in [false, true] {
        for taken in 0..3 {
            let pair = EstablishedPair::new();
            let streams = pair.client_session.share();
            let mut session = Box::pin(pair.client_session);
            let end = move || {
                let session = session.as_mut();
                session.abort(ErrorCode::H3_REQUEST_CANCELLED).unwrap();
            };
            pair.client.layer.limit_next_write(taken);
            let layer = &pair.server.layer;
            let (ended, peer) = if bidirectional {
                let mut accepting = pin!(QuicLayer::accept_bidirectional(layer));
                when_it_opens(accepting.as_mut(), end);
                let ended = is_ended(poll(pin!(streams.open_bidirectional())));
                let Poll::Ready(Ok(stream)) = poll(accepting) else {
                    panic!("the stream opened");
                };
                assert_eq!(stream.send.stopped(), Some(WT_SESSION_GONE));
                (ended, stream.receive)
            } else {
                let mut accepting = pin!(QuicLayer::accept_unidirectional(layer));
                when_it_opens(accepting.as_mut(), end);
                let ended = is_ended(poll(pin!(streams.open_unidirectional())));
                let Poll::Ready(Ok(stream)) = poll(accepting) else {
                    panic!("the stream opened");
                };
                (ended, stream)
            };
            assert!(ended);
            assert_eq!(peer.reset_code(), None);
            peer.grant_write(3);
            pair.client.poll_driver();
            assert_eq!(peer.read_available().len(), 3);
            assert_eq!(peer.reset_code(), Some(WT_SESSION_GONE));
            assert_eq!(peer.sending_handles(), 0);
        }
    }
}

fn is_ended<T, L, H, P>(opened: Poll<Result<T, OpenError<L, H, P>>>) -> bool {
    matches!(
        opened,
        Poll::Ready(Err(OpenError::Access {
            source: StreamAccessError::Ended { .. }
        }))
    )
}

/// A stream after `then` came between its header and its end.
struct Overtaken {
    /// What `then` gave.
    result: String,
    send: Sending,
    peer: MemoryReceiveStream,
    /// The connections and the driver.
    _alive: Box<dyn Any>,
}

/// Has the application `end` a stream while its header is not whole, and do
/// `then` once it is, before the driver ends the stream: the driver ends the
/// streams one after the other, and the end of another one wakes the task that
/// does it.
fn before_its_end(
    end: impl FnOnce(&mut Sending),
    then: impl FnOnce(&mut Sending) -> String + 'static,
) -> Overtaken {
    let pair = EstablishedPair::new();
    let (mut first, first_peer) = open(&pair, 1);
    let (mut second, second_peer) = open(&pair, 1);
    first
        .reset_at(StreamErrorCode::new(1), VarInt::ZERO)
        .unwrap();
    end(&mut second);

    let second = Rc::new(RefCell::new(Some(second)));
    let result = Rc::new(RefCell::new(None));
    let mut reading = first_peer.clone();
    let mut reading = Box::pin(async move {
        while let Ok(Some(_)) = reading.read_chunk_unpin(NonZeroUsize::MIN).await {}
    });
    let then = {
        let (second, result, peer) = (second.clone(), result.clone(), second_peer.clone());
        move || {
            assert_eq!(peer.read_available(), [0x40, 0x54, 0]);
            assert!(!peer.finished() && peer.reset_code().is_none());
            *result.borrow_mut() = Some(then(second.borrow_mut().as_mut().unwrap()));
        }
    };
    let waker = Waker::from(Arc::new(Does));
    let cx = &mut Context::from_waker(&waker);
    assert!(reading.as_mut().poll(cx).is_pending());
    // The rest of the header wakes the reader as well, while the driver has
    // the connection. It reads on, and does `then` at the reset.
    let again = waker.clone();
    WHAT.set(Some(Box::new(move || {
        WHAT.set(Some(Box::new(then)));
        let cx = &mut Context::from_waker(&again);
        assert!(reading.as_mut().poll(cx).is_pending());
    })));
    let mut driver = Box::pin(SharedConnectionDriver::new(pair.client.shared.clone()));
    first_peer.grant_write(100);
    second_peer.grant_write(100);
    assert!(poll(driver.as_mut()).is_pending());
    Overtaken {
        result: result.take().expect("the first stream was reset"),
        send: second.take().unwrap(),
        peer: second_peer,
        _alive: Box::new((driver, pair)),
    }
}

/// Opens a stream whose transport takes `taken` bytes of the header.
fn open(pair: &EstablishedPair, taken: usize) -> (Sending, MemoryReceiveStream) {
    pair.client.layer.limit_next_write(taken);
    let streams = pair.client_session.share();
    let Poll::Ready(Ok(send)) = poll(pin!(streams.open_unidirectional())) else {
        panic!("the peer allows the stream");
    };
    (send, pair.server.layer.accept_unidirectional().unwrap())
}

fn finish(send: &mut Sending) {
    send.finish().unwrap();
}

fn reset_with_two(send: &mut Sending) {
    send.reset_at(StreamErrorCode::new(2), VarInt::ZERO)
        .unwrap();
}

/// What `then` gives on a stream that was ended with its header whole.
fn after_the_end(end: fn(&mut Sending), then: fn(&mut Sending) -> String) -> String {
    let pair = EstablishedPair::new();
    let (mut send, _peer) = open(&pair, 3);
    end(&mut send);
    then(&mut send)
}

#[test]
fn a_write_after_the_end_of_a_stream_does_not_go_before_that_end() {
    let write =
        |send: &mut Sending| format!("{:?}", poll(pin!(send.write_all_unpin(&b"late"[..], ()))));
    for (end, code) in [
        (finish as fn(&mut Sending), None),
        (reset_with_two, Some(StreamErrorCode::new(2).http_code())),
    ] {
        let refused = after_the_end(end, write);
        assert!(refused.starts_with("Ready(Err("), "{refused}");
        let overtaken = before_its_end(end, write);
        assert_eq!(overtaken.result, refused);
        assert!(overtaken.peer.read_available().is_empty());
        assert_eq!(overtaken.peer.finished(), code.is_none());
        assert_eq!(overtaken.peer.reset_code(), code);
    }
}

#[test]
fn a_finish_after_the_reset_of_a_stream_does_not_go_before_that_reset() {
    let finish = |send: &mut Sending| format!("{:?}", send.finish());
    let refused = after_the_end(reset_with_two, finish);
    assert!(refused.starts_with("Err("), "{refused}");
    let mut overtaken = before_its_end(reset_with_two, finish);
    assert_eq!(overtaken.result, refused);
    let code = StreamErrorCode::new(2);
    assert_eq!(overtaken.peer.reset_code(), Some(code.http_code()));
    assert!(overtaken.peer.acknowledge_reset(VarInt::from_u32(3)));
    assert!(matches!(
        poll(pin!(overtaken.send.all_data_committed())),
        Poll::Ready(Ok(Commitment::Reset { code: seen, .. })) if seen == code
    ));
}
