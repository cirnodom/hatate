//! Tests that WebTransport operations after a connection end or panic
//! preserve `Declared`/`Established` state and return structured outcomes
//! instead of cascading panics or degrading to `Rejected`.
mod common;

use std::pin::pin;
use std::task::Poll;

use bytes::Bytes;
use common::{EstablishedPair, connect, default_pair, poll, request_streams, settle};
use hatate_connection::{
    ReadRequestStreamError, SharedConnectionDriver, WriteRequestStreamError,
    driver_declarations::LocalSide,
    error::{ConnectionEnd, ConnectionEndedError},
    quic::{LayerEnd, QuicLayer as _},
};
use hatate_connection_datagram::SendHttpDatagramError;
use hatate_connection_web_transport::{
    CloseSessionError, DeclareSessionError, FinishSessionError, InactiveSessionError,
    NextEventError, Session, SessionState,
};
use hatate_wire::error_code::ErrorCode;
use iku_web_transport::{ApplicationErrorMessage, CloseSession};
use nitori_driver::need::Ref;

#[derive(Clone, Copy)]
enum EndKind {
    Closed,
    LayerEnded,
    DriverDropped,
    Panicked,
}

impl EndKind {
    fn trigger(self, pair: &EstablishedPair) -> ConnectionEnd {
        match self {
            Self::Closed => {
                pair.client.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
                settle(&pair.client, &pair.server);
                ConnectionEnd::Closed {
                    code: ErrorCode::H3_NO_ERROR,
                }
            }
            Self::LayerEnded => {
                pair.client.layer.close(ErrorCode::H3_NO_ERROR);
                settle(&pair.client, &pair.server);
                ConnectionEnd::LayerEnded {
                    end: LayerEnd::ConnectionClosed,
                }
            }
            Self::DriverDropped => {
                let drv = SharedConnectionDriver::new(pair.client.shared.clone());
                drop(drv);
                ConnectionEnd::DriverDropped
            }
            Self::Panicked => {
                let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    pair.client
                        .handle
                        .lend_connection::<Ref<LocalSide>, (), _>(|_| {
                            panic!("boom on established webtransport connection");
                        });
                }));
                assert!(panicked.is_err());
                ConnectionEnd::Panicked
            }
        }
    }
}

#[test]
fn declare_and_session_methods_after_panic_never_cascade() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, connect("/wt"));
    let mut session = pin!(Session::declare(streams.client).unwrap());
    assert_eq!(session.state(), SessionState::Declared);

    // Also keep a second extended CONNECT request to test Session::declare after panic.
    let second = request_streams(&client, &server, connect("/wt2"));

    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.handle.lend_connection::<Ref<LocalSide>, (), _>(|_| {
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

    // Declared session keeps Declared state, never leaks connect_stream() after panic,
    // and reports NotEstablished for capsule operations without panicking.
    assert_eq!(session.state(), SessionState::Declared);
    assert!(session.as_mut().connect_stream().is_none());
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
    assert_eq!(session.state(), SessionState::Declared);
}

#[test]
fn established_session_preserves_state_and_reports_connection_end_across_all_end_modes() {
    for kind in [
        EndKind::Closed,
        EndKind::LayerEnded,
        EndKind::DriverDropped,
        EndKind::Panicked,
    ] {
        // Test next_event() without calling session.state() beforehand.
        let mut pair = EstablishedPair::new();
        let expected_end = kind.trigger(&pair);
        assert_eq!(pair.client.handle.end(), Some(expected_end.clone()));
        assert_eq!(pair.client_session.state(), SessionState::Established);
        assert!(pair.client_session.as_mut().connect_stream().is_none());
        match poll(pin!(pair.client_session.as_mut().next_event())) {
            Poll::Ready(Err(NextEventError::Read {
                source: ReadRequestStreamError::ConnectionEnded { source },
            })) => {
                assert_eq!(source.end, expected_end);
            }
            other => panic!("expected Read(ConnectionEnded({expected_end:?})), got {other:?}"),
        }
        assert_eq!(pair.client_session.state(), SessionState::Established);

        // Test close() on an established session after connection end.
        let mut pair = EstablishedPair::new();
        let expected_end = kind.trigger(&pair);
        let close = CloseSession::new(0, ApplicationErrorMessage::default());
        match poll(pin!(pair.client_session.as_mut().close(&close))) {
            Poll::Ready(Err(CloseSessionError::Write {
                source: WriteRequestStreamError::ConnectionEnded { source },
            })) => {
                assert_eq!(source.end, expected_end);
            }
            other => panic!("expected Write(ConnectionEnded({expected_end:?})), got {other:?}"),
        }
        assert_eq!(pair.client_session.state(), SessionState::Established);

        // Test finish() on an established session after connection end.
        let mut pair = EstablishedPair::new();
        let expected_end = kind.trigger(&pair);
        match pair.client_session.as_mut().finish() {
            Err(FinishSessionError::Finish {
                source:
                    hatate_connection::FinishRequestStreamError::ConnectionEnded {
                        source: ConnectionEndedError { end },
                    },
            }) => {
                assert_eq!(end, expected_end);
            }
            other => panic!("expected Finish(ConnectionEnded), got {other:?}"),
        }
        assert_eq!(pair.client_session.state(), SessionState::Established);
    }
}
