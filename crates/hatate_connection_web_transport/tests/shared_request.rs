//! Declaration can take over only a request with no external datagram handles.
mod common;

use std::mem::swap;

use bytes::Bytes;
use common::{
    CLIENT_CONTROL, End, Locals, Request, Wt, bytes, complete, connect, default_pair, get,
    read_response, request_streams, reset_code, response, settle, wire_connect, write_response,
};
use hatate_connection::{IsExclusive, test_support::memory_layers};
use hatate_connection_datagram::{DatagramReceiveExt as _, DatagramSendExt as _};
use hatate_connection_extended_connect::RequestStreamFrame;
use hatate_connection_web_transport::{
    ClientRequirement, DeclareSessionError, Session, SessionState,
};
use hatate_wire::{Role, error_code::ErrorCode};

fn shared<R: hatate_connection::RequestStreamRole>(request: Request<Wt, R>) -> Request<Wt, R> {
    let id = request.send.id();
    let Err(DeclareSessionError::SharedRequest { request }) = Session::declare(request) else {
        panic!("expected the shared request back")
    };
    assert_eq!(request.send.id(), id);
    assert!(request.send.is_paired_with(&request.receive));
    request
}

#[test]
fn direct_and_reunited_handles_keep_the_queue_and_allow_an_immediate_retry() {
    for reunite in [false, true] {
        let (client, server) = default_pair();
        let ends = [&client, &server];
        let mut streams = request_streams(&client, &server, connect("/session"));
        // Only the client sender and the server receiver have external users.
        let (sender, receiver) = if reunite {
            let send = streams.client.send.split_datagrams().unwrap();
            let receive = streams.server.receive.split_datagrams().unwrap();
            let sender = send.datagrams.clone();
            let receiver = receive.datagrams.clone();
            streams.client.send = send.stream.reunite(send.datagrams).unwrap();
            streams.server.receive = receive.stream.reunite(receive.datagrams).unwrap();
            (sender, receiver)
        } else {
            (
                streams.client.send.datagram_sender().unwrap(),
                streams.server.receive.datagram_receiver().unwrap(),
            )
        };
        sender.send(Bytes::from_static(b"queued")).unwrap();
        settle(&client, &server);
        assert!(streams.client.receive.is_exclusive());
        assert!(!streams.client.send.is_exclusive());
        assert!(!streams.server.receive.is_exclusive());
        assert!(streams.server.send.is_exclusive());
        let local = shared(streams.client);
        let remote = shared(streams.server);
        sender.send(Bytes::from_static(b"after")).unwrap();
        for expected in [b"queued".as_slice(), b"after"] {
            let received = complete(&ends, receiver.receive()).unwrap();
            assert_eq!(bytes(received), expected);
        }

        drop(sender);
        assert!(local.send.is_exclusive());
        let mut local = Session::declare(local).unwrap();
        drop(receiver);
        assert!(remote.receive.is_exclusive());
        let mut remote = Session::declare(remote).unwrap();
        write_response(&ends, &mut remote, response(200));
        assert_eq!(read_response(&client, &server, &mut local), 200);
        assert_eq!(remote.state(), SessionState::Established);
        assert_eq!(local.state(), SessionState::Established);
    }
}

#[test]
fn the_server_does_not_stop_or_reset_a_shared_request_for_missing_settings_or_support() {
    let (peer, layer) = memory_layers();
    layer.set_peer_advertises_reset_stream_at(false);
    let server = End::<Wt>::new(layer, Role::Server, Locals::default().list());
    server.poll_driver();
    let raw = peer.open_bidirectional();
    raw.send.write(&wire_connect());
    let mut request = complete(&[&server], server.handle.accept_request()).unwrap();
    assert!(matches!(
        complete(
            &[&server],
            request.receive.next_frame::<RequestStreamFrame<_>>()
        ),
        Ok(Some(RequestStreamFrame::Headers(_)))
    ));

    let sender = request.send.datagram_sender().unwrap();
    let request = shared(request);
    assert_eq!(raw.send.stopped(), None);
    assert_eq!(raw.receive.reset_code(), None);
    drop(sender);
    let Err(DeclareSessionError::SettingsPending { request }) = Session::declare(request) else {
        panic!("expected to wait for SETTINGS")
    };

    let control = peer.open_unidirectional();
    control.write(&CLIENT_CONTROL);
    complete(&[&server], server.handle.peer_settings(|_| ())).unwrap();
    let sender = request.send.datagram_sender().unwrap();
    let request = shared(request);
    assert_eq!(raw.send.stopped(), None);
    assert_eq!(raw.receive.reset_code(), None);
    drop(sender);
    assert!(matches!(
        Session::declare(request),
        Err(DeclareSessionError::ClientRequirementNotMet {
            requirement: ClientRequirement::ResetStreamAt
        })
    ));
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    assert_eq!(raw.receive.reset_code(), Some(ErrorCode::H3_MESSAGE_ERROR));
}

#[test]
fn a_shared_request_is_not_reset_for_exceeding_the_session_limit() {
    let (client, server) = default_pair();
    let first = request_streams(&client, &server, connect("/active"));
    let active = Session::declare(first.server).unwrap();
    let mut second = request_streams(&client, &server, connect("/second"));
    let receiver = second.server.receive.datagram_receiver().unwrap();
    let mut request = shared(second.server);
    let ends = [&client, &server];
    complete(&ends, request.send.write_headers(response(103))).unwrap();
    assert!(matches!(
        complete(
            &ends,
            second.client.receive.next_frame::<RequestStreamFrame<_>>()
        ),
        Ok(Some(RequestStreamFrame::Headers(_)))
    ));
    drop(receiver);
    assert!(matches!(
        Session::declare(request),
        Err(DeclareSessionError::ExcessiveSession)
    ));
    let read = complete(
        &ends,
        second.client.receive.next_frame::<RequestStreamFrame<_>>(),
    );
    assert_eq!(reset_code(read), ErrorCode::H3_REQUEST_REJECTED);
    assert_eq!(active.state(), SessionState::Declared);
}

#[test]
fn a_final_response_already_read_takes_precedence_over_a_shared_receiver() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server, connect("/late"));
    let receiver = streams.client.receive.datagram_receiver().unwrap();
    let ends = [&client, &server];
    complete(&ends, streams.server.send.write_headers(response(404))).unwrap();
    assert!(matches!(
        complete(
            &ends,
            streams.client.receive.next_frame::<RequestStreamFrame<_>>()
        ),
        Ok(Some(RequestStreamFrame::Headers(_)))
    ));
    assert!(matches!(
        Session::declare(streams.client),
        Err(DeclareSessionError::FinalResponseReached { .. })
    ));
    drop(receiver);
}

#[test]
fn a_mismatch_connection_end_and_wrong_request_form_all_precede_sharing() {
    let (client, server) = default_pair();
    let mut first = request_streams(&client, &server, get());
    let mut second = request_streams(&client, &server, get());
    let sender = first.client.send.datagram_sender().unwrap();
    let Err(DeclareSessionError::NotExtendedConnect { request }) = Session::declare(first.client)
    else {
        panic!("expected the wrong request form")
    };
    first.client = request;

    client.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
    settle(&client, &server);
    swap(&mut first.client.receive, &mut second.client.receive);
    let Err(DeclareSessionError::MismatchedRequest { mut request }) =
        Session::declare(first.client)
    else {
        panic!("expected mismatched ends")
    };
    swap(&mut request.receive, &mut second.client.receive);
    assert!(matches!(
        Session::declare(request),
        Err(DeclareSessionError::ConnectionEnded { .. })
    ));
    drop(sender);
}
