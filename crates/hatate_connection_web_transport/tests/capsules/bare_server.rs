use std::pin::{Pin, pin};

use hatate_connection::test_support::{MemoryBidirectionalStream, MemoryLayer, memory_layers};
use hatate_wire_web_transport::{WT_ALPN_ERROR, WT_SESSION_GONE};

use super::{
    End, Role, Session, SessionEvent, SessionState, Wt, WtSession, close_session, complete,
    connect, expect_closed, read_response_head, sends_no_datagrams, terminated,
};
use crate::common::{
    Locals, SERVER_CONTROL, capsule, close_capsule, data_frame, drain_capsule, frames,
    stays_pending, wire_headers,
};

/// A client of [`Wt`] and a bare server, which sent its SETTINGS: the client
/// declared a session on an extended CONNECT request, and the server
/// established it with a 200 response.
struct BareServer {
    client: End<Wt>,
    /// The server's layer.
    _peer: MemoryLayer,
    /// The CONNECT stream at the server.
    stream: MemoryBidirectionalStream,
    session: Pin<Box<WtSession>>,
}

impl BareServer {
    fn new() -> Self {
        let (layer, peer) = memory_layers();
        let client = End::<Wt>::new(layer, Role::Client, Locals::default().list());
        client.poll_driver();
        let control = peer.open_unidirectional();
        control.write(&SERVER_CONTROL);
        complete(&[&client], client.handle.peer_settings(|_| ())).unwrap();
        let mut request = complete(&[&client], client.handle.open_request()).unwrap();
        complete(&[&client], request.send.write_headers(connect("/session"))).unwrap();
        let mut session = Box::pin(Session::declare(request).unwrap());
        client.poll_driver();
        let stream = peer.accept_bidirectional().unwrap();
        stream.send.write(&wire_headers(&[(b":status", b"200")]));
        let head = read_response_head(&[&client], session.as_mut());
        assert!(matches!(
            head.pseudo,
            hatate_connection::PseudoHeaders::Response(_)
        ));
        assert_eq!(session.state(), SessionState::Established);
        Self {
            client,
            _peer: peer,
            stream,
            session,
        }
    }
}

#[test]
fn a_client_session_reads_the_capsules_of_the_server() {
    let mut bare = BareServer::new();
    let mut wire = capsule(0x1234, b"hi");
    wire.extend(drain_capsule());
    wire.extend(close_capsule(9, b"done"));
    bare.stream.send.write(&data_frame(&wire));
    bare.stream.send.end();
    let client = &bare.client;

    let event = complete(&[client], bare.session.as_mut().next_event());
    let Ok(SessionEvent::UninterpretedCapsuleReceived(capsule)) = event else {
        panic!("expected a capsule, got {event:?}");
    };
    assert_eq!(capsule.header.capsule_type().get().get(), 0x1234);
    let event = complete(&[client], bare.session.as_mut().next_event());
    assert!(matches!(event, Ok(SessionEvent::DrainRequested(_))));
    assert_eq!(
        expect_closed(&[client], bare.session.as_mut()),
        close_session(9, "done")
    );
    // The client finished its side in response, after its request head, and
    // did not stop the server.
    let request = frames(&bare.stream.receive.read_available());
    assert_eq!(request.len(), 1);
    assert!(bare.stream.receive.finished());
    assert_eq!(bare.stream.send.stopped(), None);
}

#[test]
fn a_client_session_is_terminated_by_a_close_before_the_end_of_the_stream() {
    let mut bare = BareServer::new();
    bare.stream
        .send
        .write(&data_frame(&close_capsule(9, b"done")));
    stays_pending(&[&bare.client], pin!(bare.session.as_mut().next_event()));
    assert!(bare.stream.receive.finished());
    assert_eq!(bare.stream.send.stopped(), None);
    sends_no_datagrams(&bare.session);
    bare.stream.send.end();
    assert_eq!(
        expect_closed(&[&bare.client], bare.session.as_mut()),
        close_session(9, "done")
    );
    terminated(&[&bare.client], bare.session.as_mut());
}

#[test]
fn a_client_aborts_an_established_session_with_wt_alpn_error() {
    let mut bare = BareServer::new();
    bare.session.as_mut().abort(WT_ALPN_ERROR).unwrap();
    assert_eq!(bare.stream.receive.reset_code(), Some(WT_ALPN_ERROR));
    assert_eq!(bare.stream.send.stopped(), Some(WT_ALPN_ERROR));
    assert_eq!(bare.session.state(), SessionState::Established);
    terminated(&[&bare.client], bare.session.as_mut());
}

#[test]
fn a_client_close_is_one_data_frame_then_the_end_of_the_stream_and_stop_sending() {
    let mut bare = BareServer::new();
    complete(
        &[&bare.client],
        bare.session.as_mut().close(&close_session(3, "x")),
    )
    .unwrap();
    let request = frames(&bare.stream.receive.read_available());
    assert_eq!(request[1..], [(0x00, close_capsule(3, b"x"))]);
    assert!(bare.stream.receive.finished());
    assert_eq!(bare.stream.send.stopped(), Some(WT_SESSION_GONE));
}
