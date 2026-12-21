mod common;

use common::{EstablishedPair, complete, default_pair, establish, poll, settle};
use hatate_connection::quic::{ReceiveStream, ResetStreamAt};
use hatate_connection::test_support::{MemoryReadError, MemoryWriteError};
use hatate_connection_web_transport::StreamError;
use hatate_wire::error_code::ErrorCode;
use hatate_wire_web_transport::{StreamErrorCode, WT_SESSION_GONE};
use nitori_io::prelude::*;
use sakuya_var_int::VarInt;
use std::{
    error::Error,
    num::NonZeroUsize,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};

fn code(raw: u64) -> ErrorCode {
    ErrorCode::new(VarInt::new(raw).unwrap())
}

#[test]
fn both_directions_distinguish_peer_signals_from_transport_and_local_ones() {
    for (raw, application) in [
        (0x52e4_a40f_a8db, Some(0u32)),
        (0x52e4_a40f_a8f8, Some(29)),
        (0x52e4_a40f_a8f9, None),
        (0x52e4_a40f_a8fa, Some(30)),
        (0x52e5_ac98_3162, Some(u32::MAX)),
        (0x52e5_ac98_3163, None),
        (WT_SESSION_GONE.value().get(), None),
    ] {
        let http = code(raw);
        let pair = EstablishedPair::new();
        let local = pair.client_session.share();
        let mut app = complete(&[&pair.client], local.open_bidirectional())
            .ok()
            .unwrap();
        let mut opposite = pair.server.layer.accept_bidirectional().unwrap();
        opposite.send.write(b"bytes");
        opposite
            .send
            .reset_stream_at(http, VarInt::from_u32(1))
            .unwrap();
        let first = complete(
            &[&pair.client],
            app.receive.read_chunk_unpin(NonZeroUsize::MIN),
        )
        .unwrap()
        .unwrap();
        assert_eq!(first.chunk.as_ref(), b"b");
        for _ in 0..2 {
            let reset = complete(
                &[&pair.client],
                app.receive.read_chunk_unpin(NonZeroUsize::MIN),
            )
            .unwrap_err();
            assert_eq!(reset.peer_code(), Some(http));
            assert_eq!(
                reset.application_code().map(StreamErrorCode::get),
                application
            );
            assert_eq!(
                reset
                    .source()
                    .and_then(|e| e.downcast_ref::<MemoryReadError>()),
                Some(&MemoryReadError::Reset { code: http })
            );
        }
        opposite.receive.stop_sending(http);
        let mut data = b"z".as_slice();
        let Poll::Ready(Err(stop)) = Pin::new(&mut app.send).poll_write(
            &mut Context::from_waker(Waker::noop()),
            &mut data,
            &(),
        ) else {
            panic!()
        };
        assert_eq!(data, b"z");
        assert_eq!(stop.peer_code(), Some(http));
        assert_eq!(
            stop.application_code().map(StreamErrorCode::get),
            application
        );
        assert_eq!(
            stop.source()
                .and_then(|e| e.downcast_ref::<MemoryWriteError>()),
            Some(&MemoryWriteError::Stopped { code: http })
        );
        assert_eq!(app.send.finish().unwrap_err().peer_code(), Some(http));

        let mut another = complete(&[&pair.client], local.open_bidirectional())
            .ok()
            .unwrap();
        let raw = pair.server.layer.accept_bidirectional().unwrap();
        raw.send.fail_transport(http);
        let failed = complete(
            &[&pair.client],
            another.receive.read_chunk_unpin(NonZeroUsize::MIN),
        )
        .unwrap_err();
        assert_eq!(failed.peer_code(), None);
        assert_eq!(failed.application_code(), None);
        assert!(
            matches!(failed,StreamError::Stream{source:MemoryReadError::TransportFailed{code}} if code==http)
        );
        another
            .send
            .reset_at(StreamErrorCode::new(30), VarInt::ZERO)
            .unwrap();
        let Poll::Ready(Err(failed)) = Pin::new(&mut another.send).poll_write(
            &mut Context::from_waker(Waker::noop()),
            &mut data,
            &(),
        ) else {
            panic!()
        };
        assert!(matches!(
            failed,
            StreamError::Stream {
                source: MemoryWriteError::Reset { .. }
            }
        ));
        assert_eq!(failed.peer_code(), None);
    }
}

#[test]
fn error_codes_round_trip_at_group_edges_and_their_holes_do_not() {
    for group in [0, 1, 2, 3, 30, 31, 32, 119, 65535, 123456789, u32::MAX / 30] {
        for delta in 0..30 {
            let Some(app) = (group * 30).checked_add(delta) else {
                continue;
            };
            let code = StreamErrorCode::new(app);
            let wire = code.http_code();
            assert!(!wire.is_reserved());
            assert_eq!(StreamErrorCode::of(wire), Some(code));
        }
        let hole = code(0x52e4_a40f_a8db + 31 * group as u64 + 30);
        assert!(hole.is_reserved());
        assert_eq!(StreamErrorCode::of(hole), None);
    }
}

#[test]
fn a_nonzero_session_id_with_a_wider_encoding_survives_every_split() {
    let (c, s) = default_pair();
    // Delay the first sixteen lower-ID streams. Only the actual CONNECT
    // has bytes for the server to classify.
    let _other = (0..16)
        .map(|_| c.layer.open_bidirectional())
        .collect::<Vec<_>>();
    settle(&c, &s);
    let pair = establish(&c, &s, "/wide");
    let session = pair.client_session;
    assert_eq!(session.id().get().get(), 64);
    let streams = session.share();
    for cut in 0..4 {
        c.layer.limit_next_write(cut);
        let Poll::Ready(Ok(mut app)) = poll(pin!(streams.open_unidirectional())) else {
            panic!("the wider header must not delay the open");
        };
        let remote = s.layer.accept_unidirectional().unwrap();
        assert!(remote.read_available().is_empty());
        for _ in cut..3 {
            remote.grant_write(1);
            assert!(remote.read_available().is_empty());
        }
        remote.grant_write(9);
        let mut seen = remote.read_available();
        assert_eq!(seen, [0x40, 0x54, 0x40, 0x40]);
        assert!(
            app.reset_at(
                StreamErrorCode::new(0),
                VarInt::new((1u64 << 62) - 1).unwrap()
            )
            .is_err()
        );
        assert_eq!(remote.reset_code(), None);
        complete(&[&c], Pin::new(&mut app).write_all(b"abc".as_slice(), ())).unwrap();
        app.reset_at(StreamErrorCode::new(u32::MAX), VarInt::from_u32(1))
            .unwrap();
        seen.extend(remote.read_available());
        assert_eq!(seen, [0x40, 0x54, 0x40, 0x40, b'a']);
        assert_eq!(remote.reliable_size(), Some(VarInt::from_u32(5)));
        assert_eq!(remote.final_size(), Some(VarInt::from_u32(7)));
        assert_eq!(remote.reset_code(), Some(code(0x52e5_ac98_3162)));
    }
}
