//! A declaration must leave mismatched ends available to their original requests.
mod common;

use common::{
    Request, Wt, complete, connect, default_pair, read_response, request_streams, response, settle,
    write_response,
};
use hatate_connection_web_transport::{DeclareSessionError, Session, SessionState};
use hatate_wire::error_code::ErrorCode;
use std::{mem::swap, pin::pin};

fn mismatched(request: Request<Wt>) -> Request<Wt> {
    assert!(!request.send.is_paired_with(&request.receive));
    let Err(DeclareSessionError::MismatchedRequest { request }) = Session::declare(request) else {
        panic!("expected a mismatched request")
    };
    request
}

// Both declarations must return the supplied ends, ready to pair again.
fn cross_and_restore(mut a: Request<Wt>, mut b: Request<Wt>) -> (Request<Wt>, Request<Wt>) {
    swap(&mut a.receive, &mut b.receive);
    a = mismatched(a);
    b = mismatched(b);
    swap(&mut a.receive, &mut b.receive);
    assert!(a.send.is_paired_with(&a.receive));
    assert!(b.send.is_paired_with(&b.receive));
    (a, b)
}

#[test]
fn equal_ids_and_methods_on_distinct_connections_do_not_pair() {
    let (client, server) = default_pair();
    let (other_client, other_server) = default_pair();
    let a = request_streams(&client, &server, connect("/first"));
    let b = request_streams(&other_client, &other_server, connect("/second"));
    assert_eq!(a.client.send.id(), b.client.receive.id());
    let (left, right) = cross_and_restore(a.client, b.client);
    let (first, second) = cross_and_restore(a.server, b.server);
    let mut left = pin!(Session::declare(left).unwrap());
    let mut right = pin!(Session::declare(right).unwrap());
    let mut first = pin!(Session::declare(first).unwrap());
    let mut second = pin!(Session::declare(second).unwrap());
    write_response(&[&client, &server], first.as_mut(), response(200));
    write_response(
        &[&other_client, &other_server],
        second.as_mut(),
        response(403),
    );
    assert_eq!(read_response(&client, &server, left.as_mut()), 200);
    assert_eq!(
        read_response(&other_client, &other_server, right.as_mut()),
        403
    );
    assert_eq!(left.state(), SessionState::Established);
    assert_eq!(right.state(), SessionState::Rejected);
}

#[test]
fn opposite_endpoints_of_the_same_stream_do_not_pair() {
    let (client, server) = default_pair();
    let stream = request_streams(&client, &server, connect("/session"));
    let (local, remote) = cross_and_restore(stream.client, stream.server);
    let _client = Session::declare(local).unwrap();
    let _server = Session::declare(remote).unwrap();
}

#[test]
fn a_mismatch_cannot_reset_other_requests_or_displace_the_declared_session() {
    let (client, server) = default_pair();
    let active = request_streams(&client, &server, connect("/active"));
    let mut local = pin!(Session::declare(active.client).unwrap());
    let mut remote = pin!(Session::declare(active.server).unwrap());
    let a = request_streams(&client, &server, connect("/a"));
    let b = request_streams(&client, &server, connect("/b"));
    assert_ne!(a.server.send.id(), b.server.receive.id());
    let (mut a, mut b) = cross_and_restore(a.server, b.server);
    let ends = [&client, &server];
    complete(&ends, a.send.write_headers(response(404))).unwrap();
    complete(&ends, b.send.write_headers(response(404))).unwrap();
    write_response(&ends, remote.as_mut(), response(200));
    assert_eq!(read_response(&client, &server, local.as_mut()), 200);
    assert_eq!(remote.state(), SessionState::Established);
}

#[test]
fn mismatched_ends_take_precedence_over_connection_end() {
    let (client, server) = default_pair();
    let a = request_streams(&client, &server, connect("/a"));
    let b = request_streams(&client, &server, connect("/b"));
    client.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
    settle(&client, &server);
    let (first, second) = cross_and_restore(a.client, b.client);
    for request in [first, second] {
        assert!(matches!(
            Session::declare(request),
            Err(DeclareSessionError::ConnectionEnded { .. })
        ));
    }
}
