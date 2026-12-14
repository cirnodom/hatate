//! The capsules of established WebTransport sessions, on the in-memory
//! layer: the negotiation fields of the request and the response, the
//! CONNECT stream that the session stops lending once established, its
//! events, closing and draining both ways, and what a bare peer makes of
//! them and makes them face (draft-ietf-webtrans-http3-17 §3.2, §3.3, §4.7,
//! §6; RFC 9297 §3).
mod common;

use std::{
    num::NonZeroUsize,
    pin::{Pin, pin},
};

use bytes::Bytes;
use common::{
    CLIENT_CONTROL, End, EstablishedPair, Locals, SERVER_CONTROL, Wt, WtSession, bytes, capsule,
    close_capsule, complete, connect, data_after_head, data_frame, default_pair, drain_capsule,
    establish, frames, read_response, read_response_head, request_streams,
    request_streams_with_head, response, stays_pending, wire_connect, wire_headers, write_response,
};
use hatate_connection::{
    quic::SendStream as _,
    test_support::{MemoryBidirectionalStream, MemoryLayer, MemoryReadError, memory_layers},
};
use hatate_connection_datagram::SendHttpDatagramError;
use hatate_connection_extended_connect::{
    RequestStreamFrame, headers_from_request, headers_from_response, into_request, into_response,
};
use hatate_connection_web_transport::{
    InactiveSessionError, NextEventError, Session, SessionEvent, SessionState,
};
use hatate_wire::{Role, error_code::ErrorCode};
use hatate_wire_web_transport::WT_SESSION_GONE;
use iku_semantics::field::{ReadField as _, SetField as _};
use iku_web_transport::{
    ApplicationErrorMessage, AvailableProtocols, AvailableProtocolsKey, CloseSession,
    SelectedProtocol, SelectedProtocolKey,
};
use nitori_io::prelude::*;

/// `text` as an sf-string.
fn sf_string(text: &'static str) -> iku_structured_fields::String {
    iku_structured_fields::String::from_static(text).unwrap()
}

/// A WT_CLOSE_SESSION value with `code` and `message`.
fn close_session(code: u32, message: &str) -> CloseSession {
    CloseSession::new(
        code,
        ApplicationErrorMessage::new(message.to_owned()).unwrap(),
    )
}

/// The next event of `session`, which must be [`SessionEvent::Closed`]: its
/// value.
fn expect_closed(ends: &[&End<Wt>], session: Pin<&mut WtSession>) -> CloseSession {
    match complete(ends, session.next_event()) {
        Ok(SessionEvent::Closed(close)) => close,
        other => panic!("expected the session to be closed, got {other:?}"),
    }
}

/// Whether the next event of `session` fails as inactive with `which`.
fn inactive(ends: &[&End<Wt>], session: Pin<&mut WtSession>, which: InactiveSessionError) {
    match complete(ends, session.next_event()) {
        Err(NextEventError::Inactive { source }) => assert_eq!(source, which),
        other => panic!("expected an inactive session, got {other:?}"),
    }
}

#[test]
fn the_negotiation_fields_go_in_the_request_and_the_response() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let mut request = into_request(connect("/session")).unwrap();
    let offered: AvailableProtocols = [sf_string("chat-v2"), sf_string("chat-v1")]
        .into_iter()
        .collect();
    let Ok(()) = request.set_field(AvailableProtocolsKey, offered);
    let (streams, head) =
        request_streams_with_head(&client, &server, headers_from_request(&request));

    // The server reads the protocols the client offers, in its order.
    let received = into_request(head.unwrap()).unwrap();
    let offered = received.read_field(AvailableProtocolsKey).unwrap().unwrap();
    assert_eq!(
        offered
            .protocols()
            .iter()
            .map(|protocol| protocol.as_str())
            .collect::<Vec<_>>(),
        ["chat-v2", "chat-v1"]
    );
    let mut server_session = pin!(Session::declare(streams.server).unwrap());
    let mut client_session = pin!(Session::declare(streams.client).unwrap());

    // It selects one in its response, which the client reads.
    let mut head = into_response(response(200)).unwrap();
    let Ok(()) = head.set_field(
        SelectedProtocolKey,
        SelectedProtocol::new(offered.protocols()[1].clone()),
    );
    write_response(&ends, server_session.as_mut(), headers_from_response(&head));
    let head = into_response(read_response_head(&ends, client_session.as_mut())).unwrap();
    let selected = head.read_field(SelectedProtocolKey).unwrap().unwrap();
    assert_eq!(selected.protocol().as_str(), "chat-v1");
    assert_eq!(client_session.state(), SessionState::Established);
    assert_eq!(server_session.state(), SessionState::Established);
}

#[test]
fn the_connect_stream_is_lent_until_the_session_is_established() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let streams = request_streams(&client, &server, connect("/session"));
    let mut server_session = pin!(Session::declare(streams.server).unwrap());
    let mut client_session = pin!(Session::declare(streams.client).unwrap());
    assert!(server_session.as_mut().connect_stream().is_some());
    assert!(client_session.as_mut().connect_stream().is_some());
    // Before it is established, a session has no events and writes no
    // capsules.
    inactive(
        &ends,
        server_session.as_mut(),
        InactiveSessionError::NotEstablished,
    );
    assert!(complete(&ends, client_session.as_mut().request_drain()).is_err());

    write_response(&ends, server_session.as_mut(), response(200));
    assert!(server_session.as_mut().connect_stream().is_none());
    // The client lends it until it read the response.
    assert!(client_session.as_mut().connect_stream().is_some());
    assert_eq!(
        read_response(&client, &server, client_session.as_mut()),
        200
    );
    assert!(client_session.as_mut().connect_stream().is_none());
}

#[test]
fn a_rejected_session_lends_the_connect_stream_to_finish_the_request() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let streams = request_streams(&client, &server, connect("/session"));
    let mut server_session = pin!(Session::declare(streams.server).unwrap());
    let mut client_session = pin!(Session::declare(streams.client).unwrap());
    write_response(&ends, server_session.as_mut(), response(404));
    assert_eq!(
        read_response(&client, &server, client_session.as_mut()),
        404
    );
    assert_eq!(server_session.state(), SessionState::Rejected);

    // A rejected session has no events, and its request is finished as any.
    inactive(
        &ends,
        client_session.as_mut(),
        InactiveSessionError::NotEstablished,
    );
    let stream = server_session.as_mut().connect_stream().unwrap();
    complete(&ends, stream.writer.write_data(&b"not here"[..])).unwrap();
    let stream = client_session.as_mut().connect_stream().unwrap();
    let frame = complete(&ends, stream.reader.next_frame::<RequestStreamFrame<_>>()).unwrap();
    let Some(RequestStreamFrame::Data(_)) = frame else {
        panic!("expected the content of the response");
    };
}

/// `closer` closes its session with code 7 and the message "bye", and the
/// other end gets it: the session is terminated at both ends.
fn closes(pair: &mut EstablishedPair, closer: Role) {
    let ends = [&pair.client, &pair.server];
    let (closing, closed) = match closer {
        Role::Client => (&mut pair.client_session, &mut pair.server_session),
        Role::Server => (&mut pair.server_session, &mut pair.client_session),
    };
    complete(&ends, closing.as_mut().close(&close_session(7, "bye"))).unwrap();
    assert_eq!(
        expect_closed(&ends, closed.as_mut()),
        close_session(7, "bye")
    );
    for session in [closing, closed] {
        // Terminated, and still established.
        assert_eq!(session.state(), SessionState::Established);
        assert!(session.as_mut().connect_stream().is_none());
        inactive(&ends, session.as_mut(), InactiveSessionError::Terminated);
        assert!(complete(&ends, session.as_mut().close(&close_session(1, ""))).is_err());
        assert!(complete(&ends, session.as_mut().request_drain()).is_err());
        // Its datagrams are no longer sent.
        assert_eq!(
            session.datagram_sender().send(Bytes::from_static(b"late")),
            Err(SendHttpDatagramError::SendSideClosed)
        );
    }
}

#[test]
fn a_client_closes_the_session_with_a_code_and_a_message() {
    let mut pair = EstablishedPair::new();
    closes(&mut pair, Role::Client);
    // A terminated session is not kept: another is declared, at both ends.
    let (client_session, server_session) = establish(&pair.client, &pair.server, "/again");
    assert_eq!(client_session.state(), SessionState::Established);
    assert_eq!(server_session.state(), SessionState::Established);
}

#[test]
fn a_server_closes_the_session_with_a_code_and_a_message() {
    let mut pair = EstablishedPair::new();
    closes(&mut pair, Role::Server);
    establish(&pair.client, &pair.server, "/again");
}

#[test]
fn drain_is_requested_both_ways_and_the_session_goes_on() {
    let mut pair = EstablishedPair::new();
    let ends = [&pair.client, &pair.server];
    complete(&ends, pair.client_session.as_mut().request_drain()).unwrap();
    let event = complete(&ends, pair.server_session.as_mut().next_event()).unwrap();
    assert!(matches!(event, SessionEvent::DrainRequested));
    complete(&ends, pair.server_session.as_mut().request_drain()).unwrap();
    complete(&ends, pair.server_session.as_mut().request_drain()).unwrap();
    for _ in 0..2 {
        let event = complete(&ends, pair.client_session.as_mut().next_event()).unwrap();
        assert!(matches!(event, SessionEvent::DrainRequested));
    }

    // The session goes on: datagrams, then a close.
    pair.client_session
        .datagram_sender()
        .send(Bytes::from_static(b"still"))
        .unwrap();
    let received = complete(&ends, pair.server_session.datagram_receiver().receive()).unwrap();
    assert_eq!(bytes(received), b"still");
    complete(
        &ends,
        pair.server_session.as_mut().close(&close_session(0, "")),
    )
    .unwrap();
    assert_eq!(
        expect_closed(&ends, pair.client_session.as_mut()),
        close_session(0, "")
    );
}

/// A server of [`Wt`] and a bare client, which sent its SETTINGS and an
/// extended CONNECT request: the server declared a session on it, and
/// established it with a 200 response.
struct BareClient {
    server: End<Wt>,
    /// The client's layer.
    _peer: MemoryLayer,
    /// The CONNECT stream at the client.
    stream: MemoryBidirectionalStream,
    session: Pin<Box<WtSession>>,
}

impl BareClient {
    fn new() -> Self {
        let (peer, layer) = memory_layers();
        let server = End::<Wt>::new(layer, Role::Server, Locals::default().list());
        server.poll_driver();
        let control = peer.open_unidirectional();
        control.write(&CLIENT_CONTROL);
        let stream = peer.open_bidirectional();
        stream.send.write(&wire_connect());
        let mut request = complete(&[&server], server.handle.accept_request()).unwrap();
        let head = complete(
            &[&server],
            request.receive.next_frame::<RequestStreamFrame<_>>(),
        )
        .unwrap();
        assert!(matches!(head, Some(RequestStreamFrame::Headers(_))));
        complete(&[&server], server.handle.peer_settings(|_| ())).unwrap();
        let mut session = Box::pin(Session::declare(request).unwrap());
        write_response(&[&server], session.as_mut(), response(200));
        Self {
            server,
            _peer: peer,
            stream,
            session,
        }
    }

    /// The client writes `capsules` in one DATA frame.
    fn send(&self, capsules: &[u8]) {
        self.stream.send.write(&data_frame(capsules));
    }

    /// The next event of the server's session.
    fn next_event(
        &mut self,
    ) -> Result<SessionEvent<'_, common::Shared<Wt>>, NextEventError<MemoryReadError>> {
        complete(&[&self.server], self.session.as_mut().next_event())
    }

    /// The server reset its side of the stream and stopped the client from
    /// sending on it, with H3_MESSAGE_ERROR, and the session is terminated.
    fn assert_reset(&mut self) {
        assert_eq!(
            self.stream.receive.reset_code(),
            Some(ErrorCode::H3_MESSAGE_ERROR)
        );
        assert_eq!(
            self.stream.send.stopped(),
            Some(ErrorCode::H3_MESSAGE_ERROR)
        );
        inactive(
            &[&self.server],
            self.session.as_mut(),
            InactiveSessionError::Terminated,
        );
    }

    /// The server reset its side of the stream with H3_MESSAGE_ERROR, after
    /// it read the client's side to its end, and the session is terminated.
    fn assert_reset_after_end(&mut self) {
        assert_eq!(
            self.stream.receive.reset_code(),
            Some(ErrorCode::H3_MESSAGE_ERROR)
        );
        inactive(
            &[&self.server],
            self.session.as_mut(),
            InactiveSessionError::Terminated,
        );
    }
}

#[test]
fn a_close_is_one_data_frame_then_the_end_of_the_stream_and_stop_sending() {
    let mut bare = BareClient::new();
    complete(
        &[&bare.server],
        bare.session
            .as_mut()
            .close(&close_session(0x0102_0304, "done")),
    )
    .unwrap();
    let data = data_after_head(&bare.stream.receive.read_available());
    assert_eq!(data, [(0x00, close_capsule(0x0102_0304, b"done"))]);
    assert!(bare.stream.receive.finished());
    assert_eq!(bare.stream.send.stopped(), Some(WT_SESSION_GONE));
}

#[test]
fn a_drain_is_one_data_frame() {
    let mut bare = BareClient::new();
    complete(&[&bare.server], bare.session.as_mut().request_drain()).unwrap();
    let data = data_after_head(&bare.stream.receive.read_available());
    assert_eq!(data, [(0x00, drain_capsule())]);
    assert!(!bare.stream.receive.finished());
}

#[test]
fn a_received_close_terminates_the_session_without_waiting_for_the_end_of_the_stream() {
    let mut bare = BareClient::new();
    // The client sends the close and neither finishes its side nor goes on.
    bare.send(&close_capsule(42, b"gone"));
    let close = expect_closed(&[&bare.server], bare.session.as_mut());
    assert_eq!(close, close_session(42, "gone"));
    // The session answered with the end of its side and with STOP_SENDING.
    assert!(bare.stream.receive.finished());
    assert_eq!(bare.stream.receive.reset_code(), None);
    assert_eq!(bare.stream.send.stopped(), Some(WT_SESSION_GONE));
    // It is terminated: its datagrams are no longer sent.
    assert_eq!(
        bare.session
            .datagram_sender()
            .send(Bytes::from_static(b"late")),
        Err(SendHttpDatagramError::SendSideClosed)
    );
    inactive(
        &[&bare.server],
        bare.session.as_mut(),
        InactiveSessionError::Terminated,
    );
    // The end of the client's side that comes later changes nothing.
    bare.stream.send.end();
    inactive(
        &[&bare.server],
        bare.session.as_mut(),
        InactiveSessionError::Terminated,
    );
}

#[test]
fn the_end_of_the_stream_between_capsules_closes_with_code_0() {
    let mut bare = BareClient::new();
    bare.send(&drain_capsule());
    bare.stream.send.end();
    assert!(matches!(
        bare.next_event(),
        Ok(SessionEvent::DrainRequested)
    ));
    let close = expect_closed(&[&bare.server], bare.session.as_mut());
    assert_eq!(close, close_session(0, ""));
    assert!(bare.stream.receive.finished());
}

#[test]
fn capsules_the_session_does_not_interpret_are_given_with_their_value() {
    let mut bare = BareClient::new();
    // One the application reads whole, one it reads in part, one that
    // WebTransport registers and the session does not interpret (PADDING)
    // and one that it does not register (the code point after the last
    // registered) which the application leaves, and one split across DATA
    // frames.
    let mut wire = capsule(0x1234, b"hello");
    wire.extend(capsule(0x29, b"partial"));
    wire.extend(capsule(0x190b_4d38, &[0, 0]));
    wire.extend(capsule(0x190b_4d45, &[0x80, 0, 0, 0x10]));
    bare.send(&wire);
    let split = capsule(0x4242, b"across");
    bare.send(&split[..2]);
    bare.send(&split[2..5]);
    bare.send(&split[5..]);
    bare.send(&drain_capsule());

    let server = &bare.server;
    let mut read_value = |length: usize| {
        let event = complete(&[server], bare.session.as_mut().next_event());
        let Ok(SessionEvent::UninterpretedCapsuleReceived(mut capsule)) = event else {
            panic!("expected a capsule, got {event:?}");
        };
        let header = capsule.header;
        let mut value = vec![0; length];
        complete(
            &[server],
            capsule
                .value
                .read_exact_unpin(&mut value.as_mut_slice(), length),
        )
        .unwrap();
        (
            header.capsule_type().get().get(),
            header.length().get(),
            value,
        )
    };
    assert_eq!(read_value(5), (0x1234, 5, b"hello".to_vec()));
    assert_eq!(read_value(3), (0x29, 7, b"par".to_vec()));
    assert_eq!(read_value(2), (0x190b_4d38, 2, vec![0, 0]));
    assert_eq!(read_value(0), (0x190b_4d45, 4, Vec::new()));
    assert_eq!(read_value(6), (0x4242, 6, b"across".to_vec()));
    assert!(matches!(
        bare.next_event(),
        Ok(SessionEvent::DrainRequested)
    ));
}

#[test]
fn flow_control_capsules_are_skipped_with_their_values() {
    let mut bare = BareClient::new();
    // WT_MAX_DATA, WT_MAX_STREAM_DATA, WT_MAX_STREAMS (both), WT_DATA_BLOCKED,
    // WT_STREAM_DATA_BLOCKED and WT_STREAMS_BLOCKED (both).
    let mut wire = Vec::new();
    for capsule_type in 0x190b_4d3d..=0x190b_4d44 {
        wire.extend(capsule(capsule_type, &[0x80, 0, 0, 0x10]));
    }
    wire.extend(drain_capsule());
    bare.send(&wire);
    assert!(matches!(
        bare.next_event(),
        Ok(SessionEvent::DrainRequested)
    ));

    // A read dropped in the value of one goes on skipping it.
    let split = capsule(0x190b_4d3d, &[0x80, 0, 0, 0x10]);
    bare.send(&split[..7]);
    stays_pending(&[&bare.server], pin!(bare.session.as_mut().next_event()));
    bare.send(&split[7..]);
    bare.send(&drain_capsule());
    assert!(matches!(
        bare.next_event(),
        Ok(SessionEvent::DrainRequested)
    ));

    // A close after them comes as ever.
    bare.send(&close_capsule(1, b"x"));
    assert_eq!(
        expect_closed(&[&bare.server], bare.session.as_mut()),
        close_session(1, "x")
    );
}

#[test]
fn a_capsule_value_reads_as_ended_at_its_end() {
    let mut bare = BareClient::new();
    let mut wire = capsule(0x1234, b"ab");
    wire.extend(drain_capsule());
    bare.send(&wire);
    let server = &bare.server;
    let event = complete(&[server], bare.session.as_mut().next_event());
    let Ok(SessionEvent::UninterpretedCapsuleReceived(mut capsule)) = event else {
        panic!("expected a capsule");
    };
    let most = NonZeroUsize::new(64).unwrap();
    let chunk = complete(&[server], capsule.value.read_chunk_unpin(most))
        .unwrap()
        .unwrap();
    assert_eq!(bytes(chunk.chunk), b"ab");
    assert!(
        complete(&[server], capsule.value.read_chunk_unpin(most))
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        bare.next_event(),
        Ok(SessionEvent::DrainRequested)
    ));
}

#[test]
fn a_close_message_longer_than_1024_bytes_resets_the_stream() {
    let mut bare = BareClient::new();
    bare.send(&close_capsule(1, &[b'x'; 1025]));
    assert!(matches!(
        bare.next_event(),
        Err(NextEventError::CloseMessageTooLong { .. })
    ));
    bare.assert_reset();
}

#[test]
fn a_close_message_that_is_not_utf8_resets_the_stream() {
    let mut bare = BareClient::new();
    bare.send(&close_capsule(1, &[0xff, 0xfe]));
    assert!(matches!(
        bare.next_event(),
        Err(NextEventError::CloseMessageNotUtf8 { .. })
    ));
    bare.assert_reset();
}

#[test]
fn what_follows_a_close_is_not_read() {
    let mut bare = BareClient::new();
    // The close and a capsule after it, in the same DATA frame, and more
    // data in another: the session is terminated at the close.
    let mut wire = close_capsule(1, b"");
    wire.extend(drain_capsule());
    bare.send(&wire);
    bare.send(&drain_capsule());
    let close = expect_closed(&[&bare.server], bare.session.as_mut());
    assert_eq!(close, close_session(1, ""));
    assert!(bare.stream.receive.finished());
    assert_eq!(bare.stream.receive.reset_code(), None);
    assert_eq!(bare.stream.send.stopped(), Some(WT_SESSION_GONE));
    inactive(
        &[&bare.server],
        bare.session.as_mut(),
        InactiveSessionError::Terminated,
    );
}

#[test]
fn malformed_capsules_reset_the_stream() {
    // A close too short for its code.
    let mut bare = BareClient::new();
    bare.send(&capsule(0x2843, &[0, 0]));
    assert!(matches!(
        bare.next_event(),
        Err(NextEventError::CloseSessionTooShort)
    ));
    bare.assert_reset();

    // A drain with a value.
    let mut bare = BareClient::new();
    bare.send(&capsule(0x78ae, b"x"));
    assert!(matches!(
        bare.next_event(),
        Err(NextEventError::DrainSessionNotEmpty)
    ));
    bare.assert_reset();

    // The stream ending inside a header, a value the session reads, a value
    // the session skips, and a value the application left.
    for (wire, skipped) in [
        (vec![0x40], false),
        // A flow-control capsule that is skipped, cut in its value.
        (
            capsule(0x190b_4d3d, &[0x80, 0, 0, 0x10])[..7].to_vec(),
            false,
        ),
        (close_capsule(1, b"cut")[..5].to_vec(), false),
        (capsule(0x1234, b"cut")[..4].to_vec(), true),
    ] {
        let mut bare = BareClient::new();
        bare.send(&wire);
        bare.stream.send.end();
        if skipped {
            assert!(matches!(
                bare.next_event(),
                Ok(SessionEvent::UninterpretedCapsuleReceived(_))
            ));
        }
        assert!(matches!(bare.next_event(), Err(NextEventError::Truncated)));
        // The stream was read to its end: there is nothing to stop.
        bare.assert_reset_after_end();
    }
}

#[test]
fn a_dropped_read_goes_on_where_it_stopped() {
    let mut bare = BareClient::new();
    // Nothing came: the read takes nothing.
    {
        let mut read = pin!(bare.session.as_mut().next_event());
        stays_pending(&[&bare.server], read.as_mut());
    }
    // A value is skipped in part, then in full.
    let wire = capsule(0x1234, b"0123456789");
    bare.send(&wire[..6]);
    assert!(matches!(
        bare.next_event(),
        Ok(SessionEvent::UninterpretedCapsuleReceived(_))
    ));
    {
        let mut read = pin!(bare.session.as_mut().next_event());
        stays_pending(&[&bare.server], read.as_mut());
    }
    let mut rest = wire[6..].to_vec();
    rest.extend(drain_capsule());
    bare.send(&rest);
    assert!(matches!(
        bare.next_event(),
        Ok(SessionEvent::DrainRequested)
    ));
}

#[test]
fn a_read_dropped_inside_a_header_leaves_no_more_events() {
    let mut bare = BareClient::new();
    // The first byte of a two-byte capsule type.
    bare.send(&[0x40]);
    {
        let mut read = pin!(bare.session.as_mut().next_event());
        stays_pending(&[&bare.server], read.as_mut());
    }
    bare.send(&[0x01, 0x00]);
    assert!(matches!(
        bare.next_event(),
        Err(NextEventError::Interrupted)
    ));
    assert!(matches!(
        bare.next_event(),
        Err(NextEventError::Interrupted)
    ));
    // The session may still be closed.
    complete(
        &[&bare.server],
        bare.session.as_mut().close(&close_session(5, "")),
    )
    .unwrap();
    assert!(bare.stream.receive.finished());
}

#[test]
fn a_reset_of_the_connect_stream_terminates_the_session() {
    let mut bare = BareClient::new();
    bare.stream.send.reset(ErrorCode::H3_REQUEST_CANCELLED);
    assert!(matches!(
        bare.next_event(),
        Err(NextEventError::Read { .. })
    ));
    assert_eq!(bare.stream.receive.reset_code(), Some(WT_SESSION_GONE));
    assert_eq!(
        bare.session
            .datagram_sender()
            .send(Bytes::from_static(b"late")),
        Err(SendHttpDatagramError::SendSideClosed)
    );
    inactive(
        &[&bare.server],
        bare.session.as_mut(),
        InactiveSessionError::Terminated,
    );
}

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
    assert!(matches!(event, Ok(SessionEvent::DrainRequested)));
    assert_eq!(
        expect_closed(&[client], bare.session.as_mut()),
        close_session(9, "done")
    );
    // The client finished its side in response, after its request head, and
    // stopped the server from sending.
    let request = frames(&bare.stream.receive.read_available());
    assert_eq!(request.len(), 1);
    assert!(bare.stream.receive.finished());
    assert_eq!(bare.stream.send.stopped(), Some(WT_SESSION_GONE));
}

#[test]
fn a_client_session_is_closed_by_a_close_without_the_end_of_the_stream() {
    let mut bare = BareServer::new();
    bare.stream
        .send
        .write(&data_frame(&close_capsule(9, b"done")));
    assert_eq!(
        expect_closed(&[&bare.client], bare.session.as_mut()),
        close_session(9, "done")
    );
    assert!(bare.stream.receive.finished());
    assert_eq!(bare.stream.send.stopped(), Some(WT_SESSION_GONE));
    assert_eq!(
        bare.session
            .datagram_sender()
            .send(Bytes::from_static(b"late")),
        Err(SendHttpDatagramError::SendSideClosed)
    );
    inactive(
        &[&bare.client],
        bare.session.as_mut(),
        InactiveSessionError::Terminated,
    );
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
