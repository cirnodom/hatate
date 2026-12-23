//! The same for the tasks that wait in the QUIC layer on the CONNECT stream:
//! the layer wakes them from the very call that ends the stream, which comes
//! after the borrow of the state of the session.
use std::{
    num::NonZeroUsize,
    pin::{Pin, pin},
    rc::Rc,
    task::Poll,
};

use hatate_connection::{Client, ConnectionHandle, Server, SharedConnection};
use hatate_connection_extended_connect::RequestStreamFrame;
use hatate_connection_web_transport::{
    ResponseHeaders, RunningSession, Session, SessionEnd, SessionEvent,
};
use hatate_wire::error_code::ErrorCode;
use nitori_call::DirectAccess;
use nitori_io::{ReadChunkHostExt as _, prelude::*};

use super::{
    BORROW, WOKEN,
    common::{End, Request, Wt, capsule, complete, connect, default_pair, poll, response, settle},
    reset,
    session::{BORROWED, Connection, DRIVING, Noting, READING},
    wait,
};

const WRITING: usize = 2;

/// A session of a client whose side of the CONNECT stream takes few bytes.
/// The peer writes the bytes of its side itself.
struct Case {
    client: End<Wt>,
    server: End<Wt>,
    request: Request<Wt, Server>,
    session: RunningSession<Connection, Client, Noting>,
}

impl Case {
    fn new() -> Self {
        let (client, server) = default_pair();
        let ends = [&client, &server];
        // The peer resets its side as soon as it is asked to stop.
        server.layer.enable_reliable_replies();
        settle(&client, &server);
        client.layer.limit_next_write(200);
        let handle = ConnectionHandle::new(Connection(client.shared.clone()));
        let mut request = complete(&ends, handle.open_request()).unwrap();
        complete(&ends, request.send.write_headers(connect("/session"))).unwrap();
        let mut accepted = complete(&ends, server.handle.accept_request()).unwrap();
        let head = complete(
            &ends,
            accepted.receive.next_frame::<RequestStreamFrame<_>>(),
        );
        assert!(matches!(head, Ok(Some(RequestStreamFrame::Headers(_)))));
        complete(&ends, accepted.send.write_headers(response(200))).unwrap();
        let mut session = Session::declare(request).unwrap();
        complete(&ends, session.read_response::<ResponseHeaders>()).unwrap();
        let shared = client.shared.clone();
        BORROW.set(Some(Rc::new(move || {
            assert!(!BORROWED.get(), "the state of the session is borrowed");
            SharedConnection::with(&shared, |_| ());
        })));
        Self {
            session: session.start().unwrap(),
            client,
            server,
            request: accepted,
        }
    }
}

/// What ends the session while a task waits to write.
#[derive(Clone, Copy, Debug)]
enum Ends {
    /// The peer finishes its side.
    Finish,
    /// The peer resets its side.
    Reset,
    /// The application drops the driver.
    Driver,
    /// The application gives up the write.
    Write,
}

#[test]
fn the_end_of_a_session_wakes_a_blocked_capsule_outside_its_state() {
    for ends in [Ends::Finish, Ends::Reset, Ends::Driver, Ends::Write] {
        let Case {
            client,
            server,
            request,
            session,
        } = Case::new();
        let RunningSession {
            mut driver,
            mut writer,
            ..
        } = session;
        let mut writing = Box::pin(async move { while writer.request_drain().await.is_ok() {} });
        wait(WRITING, writing.as_mut());
        // The task is woken by the layer only.
        reset();
        match ends {
            Ends::Finish | Ends::Reset => {
                if let Ends::Finish = ends {
                    request.send.finish().unwrap();
                } else {
                    request.send.reset(ErrorCode::H3_REQUEST_CANCELLED);
                }
                settle(&client, &server);
                assert!(poll(pin!(&mut driver)).is_ready());
            }
            Ends::Driver => drop(driver),
            Ends::Write => drop(writing),
        }
        let woken = WOKEN.get()[WRITING];
        assert_ne!(woken, 0, "{ends:?}");
        if let Ends::Write = ends {
            // By the layer, and not by the session.
            assert_eq!(woken, 1);
        }
    }
}

#[test]
fn stopping_the_connect_stream_wakes_a_read_outside_the_state_of_the_session() {
    let Case {
        client,
        server,
        mut request,
        mut session,
    } = Case::new();
    let ends = [&client, &server];
    let wire = capsule(5, b"abc");
    let (first, _) = wire.split_at(wire.len() - 2);
    // A DATA frame that is longer than what came of it.
    complete(&ends, request.send.write_data(DirectAccess(first))).unwrap();
    assert!(poll(pin!(&mut session.driver)).is_pending());
    let Poll::Ready(Ok(SessionEvent::UninterpretedCapsuleReceived(mut value))) =
        poll(pin!(session.reader.next_event()))
    else {
        panic!("the capsule arrived");
    };
    complete(&ends, value.payload.read_chunk_unpin(NonZeroUsize::MIN)).unwrap();
    let mut reading = pin!(value.payload.read_chunk_unpin(NonZeroUsize::MIN));
    wait(READING, reading.as_mut());
    wait(DRIVING, pin!(&mut session.driver));
    reset();
    session
        .writer
        .abort(ErrorCode::H3_REQUEST_CANCELLED)
        .unwrap();
    assert_ne!(WOKEN.get()[READING], 0);
    assert_eq!(
        poll(pin!(&mut session.driver)),
        Poll::Ready(SessionEnd::Aborted {
            code: ErrorCode::H3_REQUEST_CANCELLED
        })
    );
}

#[test]
fn an_abort_wakes_a_blocked_data_stream_outside_the_state_of_the_session() {
    let Case {
        client, session, ..
    } = &mut Case::new();
    client.layer.limit_next_write(3);
    let Poll::Ready(Ok(mut stream)) = poll(pin!(session.session.open_unidirectional())) else {
        panic!("the peer allows the stream");
    };
    let mut writing = pin!(Pin::new(&mut stream).write_all(b"data".as_slice(), ()));
    wait(WRITING, writing.as_mut());
    reset();
    session
        .writer
        .abort(ErrorCode::H3_REQUEST_CANCELLED)
        .unwrap();
    assert_ne!(WOKEN.get()[WRITING], 0);
}
