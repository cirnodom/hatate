//! Tests that WebTransport operations after a connection panic return
//! structured `ConnectionEnd::Panicked` outcomes instead of cascading panics.
mod common;

use std::pin::pin;
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use common::{connect, default_pair, poll, request_streams};
use hatate_connection::{
    driver_declarations::Quic,
    error::{ConnectionEnd, ConnectionEndedError},
    test_support::MemoryLayer,
};
use hatate_connection_datagram::SendHttpDatagramError;
use hatate_connection_web_transport::{
    DeclareSessionError, InactiveSessionError, NextEventError, Session, SessionState,
};
use hatate_wire::error_code::ErrorCode;
use nitori_driver::need::Ref;

#[test]
fn declare_and_session_methods_after_panic_never_cascade() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, connect("/wt"));
    let mut session = pin!(Session::declare(streams.client).unwrap());
    assert_eq!(session.state(), SessionState::Declared);

    // Also keep a second extended CONNECT request to test Session::declare after panic.
    let second = request_streams(&client, &server, connect("/wt2"));

    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client
            .handle
            .lend_connection::<Ref<Quic<MemoryLayer>>, (), _>(|_| {
                panic!("boom on webtransport connection");
            });
    }));
    assert!(panicked.is_err());
    assert_eq!(client.handle.end(), Some(ConnectionEnd::Panicked));

    // Session::declare on an ended/panicked connection returns ConnectionEnded(Panicked).
    match Session::declare(second.client) {
        Err(DeclareSessionError::ConnectionEnded { source, .. }) => {
            assert_eq!(
                source,
                ConnectionEndedError {
                    end: ConnectionEnd::Panicked
                }
            );
        }
        Ok(_) => panic!("expected ConnectionEnded(Panicked), got Ok(session)"),
        Err(other) => panic!("expected ConnectionEnded(Panicked), got {other:?}"),
    }

    // Existing session methods return structured outcomes without panicking.
    assert_eq!(session.state(), SessionState::Rejected);
    assert!(session.as_mut().connect_stream().is_some());
    assert_eq!(
        session.datagram_sender().send(Bytes::from_static(b"hi")),
        Err(SendHttpDatagramError::ConnectionEnded {
            source: ConnectionEndedError {
                end: ConnectionEnd::Panicked
            }
        })
    );
    assert!(matches!(
        poll(pin!(session.datagram_receiver().receive())),
        Poll::Ready(None)
    ));
    assert!(matches!(
        poll(pin!(session.as_mut().next_event())),
        Poll::Ready(Err(NextEventError::Inactive {
            source: InactiveSessionError::NotEstablished
        }))
    ));
    let _ = session.as_mut().abort(ErrorCode::H3_REQUEST_CANCELLED);
    let _ = std::future::Future::poll(
        pin!(std::future::ready(())),
        &mut Context::from_waker(Waker::noop()),
    );
}
