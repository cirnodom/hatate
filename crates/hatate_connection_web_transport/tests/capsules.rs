//! The capsules of established WebTransport sessions, on the in-memory
//! layer: the negotiation fields of the request and the response, the
//! CONNECT stream that the session stops lending once established, its
//! events, closing and draining both ways, the ending of the CONNECT stream
//! without a capsule, and what a bare peer makes of them and makes them face
//! (draft-ietf-webtrans-http3-17 §3.2, §3.3, §4.7, §5.4, §6; RFC 9297 §3).
#[path = "capsules/bare_client.rs"]
mod bare_client;
#[path = "capsules/bare_server.rs"]
mod bare_server;
mod common;

use std::pin::{Pin, pin};

use bytes::Bytes;
use common::{
    End, EstablishedPair, Wt, WtSession, bytes, complete, connect, default_pair, establish,
    read_response, read_response_head, request_streams, request_streams_with_head, response,
    write_response,
};
use hatate_connection_datagram::SendHttpDatagramError;
use hatate_connection_extended_connect::{
    RequestStreamFrame, headers_from_request, headers_from_response, into_request, into_response,
};
use hatate_connection_web_transport::{
    CloseSessionError, FinishSessionError, InactiveSessionError, NextEventError, ReceivedClose,
    RequestDrainError, Session, SessionEvent, SessionState, TerminatedSessionError,
};
use hatate_wire::{Role, error_code::ErrorCode};
use iku_semantics::field::{ReadField as _, SetField as _};
use iku_web_transport::{
    ApplicationErrorMessage, AvailableProtocols, AvailableProtocolsKey, CloseSession,
    SelectedProtocol, SelectedProtocolKey,
};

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

/// The next event must carry a WT_CLOSE_SESSION capsule. Return its value.
fn expect_closed(ends: &[&End<Wt>], session: Pin<&mut WtSession>) -> CloseSession {
    match complete(ends, session.next_event()) {
        Ok(SessionEvent::Closed(ReceivedClose::Capsule { value, .. })) => value,
        other => panic!("expected the session to be closed, got {other:?}"),
    }
}

/// That a session was terminated, as its events find it.
const TERMINATED: InactiveSessionError = InactiveSessionError::Terminated {
    source: TerminatedSessionError,
};

/// That the HTTP datagrams of `session` are no longer sent.
fn sends_no_datagrams(session: &WtSession) {
    assert_eq!(
        session.datagram_sender().send(Bytes::from_static(b"late")),
        Err(SendHttpDatagramError::SendSideClosed)
    );
}

/// That `session` was terminated: its events, its capsules and the ending
/// of its CONNECT stream fail, it lends no CONNECT stream, and its datagrams
/// are no longer sent.
fn terminated(ends: &[&End<Wt>], mut session: Pin<&mut WtSession>) {
    inactive(ends, session.as_mut(), TERMINATED);
    assert!(matches!(
        complete(ends, session.as_mut().close(&close_session(1, ""))),
        Err(CloseSessionError::Inactive { source: TERMINATED })
    ));
    assert!(matches!(
        complete(ends, session.as_mut().request_drain()),
        Err(RequestDrainError::Inactive { source: TERMINATED })
    ));
    assert!(matches!(
        session.as_mut().finish(),
        Err(FinishSessionError::Terminated {
            source: TerminatedSessionError
        })
    ));
    assert_eq!(
        session.as_mut().abort(ErrorCode::H3_REQUEST_CANCELLED),
        Err(TerminatedSessionError)
    );
    assert!(session.as_mut().connect_stream().is_none());
    sends_no_datagrams(&session);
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
fn a_rejected_session_is_finished_after_the_rest_of_the_response() {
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

    // A rejected session has no events; the server writes the rest of the
    // response, and finishes it.
    inactive(
        &ends,
        client_session.as_mut(),
        InactiveSessionError::NotEstablished,
    );
    let stream = server_session.as_mut().connect_stream().unwrap();
    complete(
        &ends,
        stream
            .writer
            .write_data(nitori_call::DirectAccess(&b"not here"[..])),
    )
    .unwrap();
    server_session.as_mut().finish().unwrap();
    // It is terminated, and stays rejected.
    assert_eq!(server_session.state(), SessionState::Rejected);
    terminated(&ends, server_session.as_mut());

    // The client reads the whole response, to the end of the stream.
    let stream = client_session.as_mut().connect_stream().unwrap();
    let frame = complete(&ends, stream.reader.next_frame::<RequestStreamFrame<_>>()).unwrap();
    let Some(RequestStreamFrame::Data(_)) = frame else {
        panic!("expected the content of the response");
    };
    let stream = client_session.as_mut().connect_stream().unwrap();
    let frame = complete(&ends, stream.reader.next_frame::<RequestStreamFrame<_>>()).unwrap();
    assert!(frame.is_none(), "expected the end of the response");
    client_session.as_mut().finish().unwrap();
    assert_eq!(client_session.state(), SessionState::Rejected);
}

#[test]
fn a_declared_session_is_aborted_with_a_code() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let streams = request_streams(&client, &server, connect("/session"));
    let mut server_session = pin!(Session::declare(streams.server).unwrap());
    let mut client_session = pin!(Session::declare(streams.client).unwrap());
    // The server rejects the session without a response.
    server_session
        .as_mut()
        .abort(ErrorCode::H3_REQUEST_REJECTED)
        .unwrap();
    assert_eq!(server_session.state(), SessionState::Declared);
    terminated(&ends, server_session.as_mut());
    // The connection no longer keeps it.
    let streams = request_streams(&client, &server, connect("/again"));
    let mut again = pin!(Session::declare(streams.server).unwrap());
    // The client finds its request reset.
    let stream = client_session.as_mut().connect_stream().unwrap();
    let frame = complete(&ends, stream.reader.next_frame::<RequestStreamFrame<_>>());
    assert_eq!(common::reset_code(frame), ErrorCode::H3_REQUEST_REJECTED);
    write_response(&ends, again.as_mut(), response(200));
}

#[test]
fn final_responses_204_205_and_206_reject_the_session() {
    for status in [204, 205, 206] {
        let (client, server) = default_pair();
        let ends = [&client, &server];
        let streams = request_streams(&client, &server, connect("/session"));
        let mut server_session = pin!(Session::declare(streams.server).unwrap());
        let mut client_session = pin!(Session::declare(streams.client).unwrap());
        // A server that writes one rejects the session.
        write_response(&ends, server_session.as_mut(), response(status));
        assert_eq!(server_session.state(), SessionState::Rejected);
        sends_no_datagrams(&server_session);
        // A client that reads one finds the session rejected, and aborts
        // it as malformed.
        assert_eq!(
            read_response(&client, &server, client_session.as_mut()),
            status
        );
        assert_eq!(client_session.state(), SessionState::Rejected);
        sends_no_datagrams(&client_session);
        client_session
            .as_mut()
            .abort(ErrorCode::H3_MESSAGE_ERROR)
            .unwrap();
        // Another session may be declared.
        establish(&client, &server, "/again");
    }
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
        terminated(&ends, session.as_mut());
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
    assert!(matches!(event, SessionEvent::DrainRequested(_)));
    complete(&ends, pair.server_session.as_mut().request_drain()).unwrap();
    complete(&ends, pair.server_session.as_mut().request_drain()).unwrap();
    for _ in 0..2 {
        let event = complete(&ends, pair.client_session.as_mut().next_event()).unwrap();
        assert!(matches!(event, SessionEvent::DrainRequested(_)));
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
