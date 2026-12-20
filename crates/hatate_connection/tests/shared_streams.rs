//! HTTP/3 must check ownership before using a stream end from the layer.
mod common;

use common::spy::{SpyConn, SpyLayer};
use hatate_connection::{
    ConnectionConfig, NameListPolicy,
    error::{ConnectionEnd, ConnectionError},
    protocol::StreamSide,
    quic::{ReceiveStream, SendStream, StreamId},
    test_support::{MemoryLayer, memory_layers},
};
use hatate_wire::{Role, error_code::ErrorCode};
use sakuya_var_int::VarInt;

fn expect_failure(layer: MemoryLayer, role: Role, stream: StreamId, side: StreamSide) {
    let spy = SpyLayer::with_shared_end(layer.clone(), stream, side);
    let mut connection =
        SpyConn::<NameListPolicy>::new(spy.clone(), role, ConnectionConfig::default());
    for _ in 0..30 {
        connection.poll_step();
        if connection.end.is_some() {
            break;
        }
    }
    let expected = ConnectionEnd::Failed {
        error: ConnectionError::SharedStream { stream, side },
    };
    assert_eq!(connection.end, Some(expected.clone()));
    assert_eq!(connection.handle.end(), Some(expected));
    assert_eq!(layer.closed(), Some((true, ErrorCode::H3_INTERNAL_ERROR)));
    assert!(!spy.shared_end_used(), "{stream:?} {side:?}");
}

#[test]
fn a_shared_local_control_or_qpack_stream_never_gets_its_type() {
    // The client opens control, QPACK encoder and QPACK decoder, in order.
    for (index, id) in [2, 6, 10].into_iter().enumerate() {
        let (client, peer) = memory_layers();
        let stream = StreamId::new(VarInt::from_u32(id));
        expect_failure(client, Role::Client, stream, StreamSide::Send);
        for _ in 0..index {
            peer.accept_unidirectional().unwrap();
        }
        let end = peer.accept_unidirectional().unwrap();
        assert_eq!(end.stream_id(), stream);
        assert!(end.read_available().is_empty());
        assert!(!end.finished());
        assert_eq!(end.reset_code(), None);
    }
}

#[test]
fn a_shared_peer_stream_is_not_read_even_to_identify_its_type() {
    for wire in [b"".as_slice(), &[0, 4, 0], &[2], &[3]] {
        let (peer, server) = memory_layers();
        let end = peer.open_unidirectional();
        end.write(wire);
        expect_failure(server, Role::Server, end.stream_id(), StreamSide::Receive);
        assert_eq!(end.stopped(), None);
    }
}
