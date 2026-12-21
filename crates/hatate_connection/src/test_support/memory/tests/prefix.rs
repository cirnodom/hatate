//! Stream credit, write credit and the peer's delivery limit are independent.
use super::*;
use crate::quic::{Committed, CommittedEnd, ResetStreamAt, WriteReliablePrefix};

const PREFIX: &[u8] = b"head";
const SIZE: VarInt = VarInt::from_u32(4);
const CODE: ErrorCode = ErrorCode::H3_REQUEST_CANCELLED;

#[test]
fn opening_needs_no_write_credit_and_the_prefix_advances_without_a_writer_poll() {
    let (client, server) = memory_layers();
    client.limit_next_write(0);
    let Poll::Ready(Ok(mut local)) =
        poll(pin!(QuicLayer::open_bidirectional(&client)), Waker::noop())
    else {
        panic!("the stream has opening credit")
    };
    let mut peer = server.accept_bidirectional().unwrap();
    let mut header = *b"head";
    local.send.write_reliable_prefix(&header, ()).unwrap();
    header.fill(0);
    let (reader, rx) = counting();
    let (writer, tx) = counting();
    let mut out = Vec::new();
    assert!(
        Pin::new(&mut peer.receive)
            .poll_read(&mut Context::from_waker(&rx), &mut out)
            .is_pending()
    );
    let mut body = Bytes::from_static(b"xy");
    let mut cx = Context::from_waker(&tx);
    peer.receive.grant_write(PREFIX.len() - 1);
    assert!(peer.receive.read_available().is_empty());
    assert_eq!(reader.0.load(Ordering::SeqCst), 0);
    assert!(
        Pin::new(&mut local.send)
            .poll_write(&mut cx, &mut body, &())
            .is_pending()
    );
    assert_eq!(&body[..], b"xy");
    peer.receive.grant_write(1);
    assert_eq!(reader.0.load(Ordering::SeqCst), 1);
    assert_eq!(peer.receive.read_available(), PREFIX);
    assert_eq!(writer.0.load(Ordering::SeqCst), 0);
    peer.receive.grant_write(1);
    assert_eq!(writer.0.load(Ordering::SeqCst), 1);
    assert!(matches!(
        Pin::new(&mut local.send).poll_write(&mut cx, &mut body, &()),
        Poll::Ready(Ok(Some(segment))) if segment.count.get() == 1
    ));
    assert_eq!(peer.receive.read_available(), b"x");
    assert_eq!(&body[..], b"y");
}

#[test]
fn a_pending_prefix_precedes_fin_even_after_the_sender_is_dropped() {
    let (client, server) = memory_layers();
    client.limit_next_write(0);
    let mut send = client.open_unidirectional();
    let mut peer = server.accept_unidirectional().unwrap();
    send.write_reliable_prefix(PREFIX, ()).unwrap();
    send.finish().unwrap();
    assert_eq!(send.final_size(), Some(SIZE));
    assert!(!peer.acknowledge_fin());
    assert!(!peer.finished());
    assert_eq!(peer.final_size(), None);
    assert!(read(&mut peer).is_pending());
    drop(send);
    peer.allow_delivery_to(VarInt::from_u32(2));
    peer.grant_write(PREFIX.len());
    assert_eq!(peer.read_available(), b"he");
    assert!(!peer.acknowledge_fin());
    peer.allow_delivery_to(SIZE);
    assert!(peer.acknowledge_fin());
    assert_eq!(peer.read_available(), b"ad");
    assert_eq!(read(&mut peer), Poll::Ready(None));
}

#[test]
fn neither_reset_nor_stop_can_overtake_the_prefix() {
    enum Cause {
        Reliable,
        Reset,
        Stop,
        EarlyStop,
    }
    for cause in [Cause::Reliable, Cause::Reset, Cause::Stop, Cause::EarlyStop] {
        let (client, server) = memory_layers();
        client.limit_next_write(1);
        let mut send = client.open_unidirectional();
        let mut peer = server.accept_unidirectional().unwrap();
        if matches!(cause, Cause::EarlyStop) {
            peer.stop_sending(CODE);
            peer.stop_sending(ErrorCode::H3_NO_ERROR);
        }
        send.write_reliable_prefix(PREFIX, ()).unwrap();
        match cause {
            Cause::Reliable => {
                assert_eq!(
                    send.reset_stream_at(CODE, VarInt::from_u32(5)),
                    Err(MemoryResetError::PastFinalSize)
                );
                send.reset_stream_at(CODE, SIZE).unwrap();
            }
            Cause::Reset => send.reset(CODE),
            Cause::Stop => peer.stop_sending(CODE),
            Cause::EarlyStop => {}
        }
        assert_eq!(send.reset_code(), Some(CODE));
        assert_eq!(send.reliable_size(), Some(SIZE));
        assert_eq!(send.final_size(), Some(SIZE));
        assert_eq!(
            send.reset_stream_at(CODE, VarInt::ZERO),
            Err(MemoryResetError::BelowPrefix)
        );
        assert_eq!(
            send.reset_stream_at(ErrorCode::H3_NO_ERROR, SIZE),
            Err(MemoryResetError::CodeChanged)
        );
        assert_eq!(peer.reset_code(), None);
        assert_eq!(peer.reliable_size(), None);
        assert_eq!(peer.final_size(), None);
        assert!(!peer.acknowledge_reset(SIZE));
        assert!(read(&mut peer).is_pending());
        let (observer, waker) = counting();
        let mut cx = Context::from_waker(&waker);
        assert!(send.poll_committed(&mut cx).is_pending());
        peer.grant_write(PREFIX.len() - 1);
        assert_eq!(peer.reset_code(), Some(CODE));
        assert_eq!(peer.reliable_size(), Some(SIZE));
        assert_eq!(peer.final_size(), Some(SIZE));
        assert_eq!(peer.read_available(), PREFIX);
        assert!(send.poll_committed(&mut cx).is_pending());
        assert!(peer.acknowledge_reset(SIZE));
        assert_eq!(observer.0.load(Ordering::SeqCst), 1);
        assert_eq!(
            send.poll_committed(&mut cx),
            Poll::Ready(Ok(CommittedEnd::Reset {
                code: CODE,
                reliable_size: SIZE
            }))
        );
    }
}

#[test]
fn connection_loss_wakes_a_write_blocked_behind_the_prefix() {
    for reject in [false, true] {
        let (client, server) = memory_layers();
        client.limit_next_write(0);
        let mut send = client.open_unidirectional();
        let mut peer = server.accept_unidirectional().unwrap();
        send.write_reliable_prefix(PREFIX, ()).unwrap();
        let (writer, tx) = counting();
        let (reader, rx) = counting();
        let mut data = Bytes::from_static(b"blocked");
        let mut out = Vec::new();
        let mut cx = Context::from_waker(&tx);
        assert!(
            Pin::new(&mut send)
                .poll_write(&mut cx, &mut data, &())
                .is_pending()
        );
        assert!(
            Pin::new(&mut peer)
                .poll_read(&mut Context::from_waker(&rx), &mut out)
                .is_pending()
        );
        if reject {
            client.reject_zero_rtt();
        } else {
            client.close(CODE);
        }
        assert_eq!(writer.0.load(Ordering::SeqCst), 1);
        assert_eq!(reader.0.load(Ordering::SeqCst), 1);
        assert!(matches!(
            Pin::new(&mut send).poll_write(&mut cx, &mut data, &()),
            Poll::Ready(Err(MemoryWriteError::LayerClosed))
        ));
        assert_eq!(&data[..], b"blocked");
        peer.grant_write(PREFIX.len());
        assert!(peer.read_available().is_empty());
    }
}

#[test]
fn only_the_first_write_can_install_a_prefix() {
    let (client, server) = memory_layers();
    client.stop_streams_opened_from(0, CODE);
    let mut ordinary = client.open_bidirectional();
    let peer = server.accept_bidirectional().unwrap();
    write(&mut ordinary.send, b"data").unwrap();
    assert_eq!(peer.receive.read_available(), b"data");
    assert_eq!(
        ordinary.send.write_reliable_prefix(PREFIX, ()),
        Err(MemoryPrefixError::Started)
    );

    let mut prefixed = client.open_bidirectional();
    let peer = server.accept_bidirectional().unwrap();
    assert_eq!(
        prefixed.send.write_reliable_prefix(&[0; 17], ()),
        Err(MemoryPrefixError::TooLong)
    );
    prefixed.send.write_reliable_prefix(&[1; 16], ()).unwrap();
    assert_eq!(peer.receive.read_available(), [1; 16]);
    assert_eq!(peer.receive.reset_code(), Some(CODE));
    assert_eq!(peer.receive.reliable_size(), Some(VarInt::from_u32(16)));
    assert_eq!(
        write(&mut prefixed.send, b"blocked"),
        Err(MemoryWriteError::Stopped { code: CODE })
    );
}

#[test]
fn rejection_wakes_only_the_unconfirmed_end_of_the_rejected_sender() {
    for (reply_direction, reset) in [(true, false), (true, true), (false, false), (false, true)] {
        let (client, server) = memory_layers();
        let (mut local, mut peer) = if reply_direction {
            let stream = client.open_bidirectional();
            (stream, server.accept_bidirectional().unwrap())
        } else {
            let stream = server.open_bidirectional();
            (client.accept_bidirectional().unwrap(), stream)
        };
        local.send.finish().unwrap();
        write(&mut peer.send, PREFIX).unwrap();
        if reset {
            peer.send.reset_stream_at(CODE, SIZE).unwrap();
        } else {
            peer.send.finish().unwrap();
        }

        let (outbound, tx) = counting();
        let (rejected, rx) = counting();
        let mut local_cx = Context::from_waker(&tx);
        let mut peer_cx = Context::from_waker(&rx);
        assert!(local.send.poll_committed(&mut local_cx).is_pending());
        assert!(peer.send.poll_committed(&mut peer_cx).is_pending());
        server.reject_zero_rtt();
        assert_eq!(rejected.0.load(Ordering::SeqCst), 1);
        if reset {
            assert!(!local.receive.acknowledge_reset(SIZE));
        } else {
            assert!(!local.receive.acknowledge_fin());
        }
        assert_eq!(
            peer.send.poll_committed(&mut peer_cx),
            Poll::Ready(Err(MemoryWriteError::LayerClosed))
        );
        assert_eq!(outbound.0.load(Ordering::SeqCst), 0);
        assert!(peer.receive.acknowledge_fin());
        assert_eq!(outbound.0.load(Ordering::SeqCst), 1);
        client.reject_zero_rtt();
        assert_eq!(
            local.send.poll_committed(&mut local_cx),
            Poll::Ready(Ok(CommittedEnd::Fin))
        );
    }
}

#[test]
fn rejection_preserves_an_acknowledged_reliable_reset() {
    let (client, server) = memory_layers();
    let mut send = client.open_unidirectional();
    let peer = server.accept_unidirectional().unwrap();
    send.write_reliable_prefix(PREFIX, ()).unwrap();
    send.reset_stream_at(CODE, SIZE).unwrap();
    assert!(peer.acknowledge_reset(SIZE));
    client.reject_zero_rtt();
    assert_eq!(
        send.poll_committed(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Ok(CommittedEnd::Reset {
            code: CODE,
            reliable_size: SIZE,
        }))
    );
}
