//! Stream credit, write credit and the peer's delivery limit are independent.
use super::*;
use crate::quic::{Committed, CommittedEnd, RequirePrefix, ResetStreamAt};

const PREFIX: &[u8] = b"head";
const SIZE: VarInt = VarInt::from_u32(4);
const CODE: ErrorCode = ErrorCode::H3_REQUEST_CANCELLED;

#[test]
fn opening_needs_no_write_credit_and_the_prefix_is_written_as_it_fits() {
    let (client, server) = memory_layers();
    client.limit_next_write(0);
    let Poll::Ready(Ok(mut local)) =
        poll(pin!(QuicLayer::open_bidirectional(&client)), Waker::noop())
    else {
        panic!("the stream has opening credit")
    };
    let peer = server.accept_bidirectional().unwrap();
    local.send.require_prefix(SIZE).unwrap();
    let (writer, tx) = counting();
    let mut cx = Context::from_waker(&tx);
    let mut data = Bytes::from_static(b"headxy");
    assert!(
        Pin::new(&mut local.send)
            .poll_write(&mut cx, &mut data, &())
            .is_pending()
    );
    for (granted, expected) in [(3, &b"hea"[..]), (2, b"dx")] {
        let before = writer.0.load(Ordering::SeqCst);
        peer.receive.grant_write(granted);
        assert_eq!(writer.0.load(Ordering::SeqCst), before + 1);
        assert!(matches!(
            Pin::new(&mut local.send).poll_write(&mut cx, &mut data, &()),
            Poll::Ready(Ok(Some(segment))) if segment.count.get() == granted
        ));
        assert_eq!(peer.receive.read_available(), expected);
        assert!(
            Pin::new(&mut local.send)
                .poll_write(&mut cx, &mut data, &())
                .is_pending()
        );
    }
    assert_eq!(&data[..], b"y");
}

#[test]
fn a_stop_waits_for_the_whole_prefix_and_keeps_it() {
    enum When {
        BeforeAnyByte,
        Within,
        After,
    }
    for when in [When::BeforeAnyByte, When::Within, When::After] {
        let (client, server) = memory_layers();
        if matches!(when, When::BeforeAnyByte) {
            client.stop_streams_opened_from(0, CODE);
        }
        let mut send = client.open_bidirectional().send;
        let mut peer = server.accept_bidirectional().unwrap().receive;
        send.require_prefix(SIZE).unwrap();
        write(&mut send, b"he").unwrap();
        if matches!(when, When::Within) {
            peer.stop_sending(CODE);
            peer.stop_sending(ErrorCode::H3_NO_ERROR);
        }
        assert_eq!(peer.reset_code(), None);
        write(&mut send, b"ad+").unwrap();
        if matches!(when, When::After) {
            assert_eq!(peer.reset_code(), None);
            peer.stop_sending(CODE);
        }
        assert_eq!(peer.reset_code(), Some(CODE));
        assert_eq!(peer.reliable_size(), Some(SIZE));
        assert_eq!(peer.final_size(), Some(VarInt::from_u32(5)));
        assert_eq!(peer.read_available(), PREFIX);
        assert_eq!(
            write(&mut send, b"more"),
            Err(MemoryWriteError::Stopped { code: CODE })
        );
        assert!(peer.acknowledge_reset(SIZE));
        assert_eq!(
            send.poll_committed(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(CommittedEnd::Reset {
                code: CODE,
                reliable_size: SIZE
            }))
        );
    }
}

#[test]
fn a_stop_after_the_end_keeps_only_a_prefix_that_was_written() {
    for (written, reliable) in [(PREFIX, Some(SIZE)), (&PREFIX[..2], None)] {
        let (client, server) = memory_layers();
        let mut send = client.open_unidirectional();
        let mut peer = server.accept_unidirectional().unwrap();
        send.require_prefix(SIZE).unwrap();
        write(&mut send, written).unwrap();
        send.finish().unwrap();
        peer.stop_sending(CODE);
        assert_eq!(peer.reset_code(), Some(CODE));
        assert_eq!(peer.reliable_size(), reliable);
    }
}

#[test]
fn what_the_holder_asks_for_is_done_as_asked() {
    for reliable in [None, Some(VarInt::from_u32(2))] {
        let (client, server) = memory_layers();
        let mut send = client.open_unidirectional();
        let peer = server.accept_unidirectional().unwrap();
        send.require_prefix(SIZE).unwrap();
        write(&mut send, PREFIX).unwrap();
        match reliable {
            Some(size) => send.reset_stream_at(CODE, size).unwrap(),
            None => send.reset(CODE),
        }
        assert_eq!(peer.reset_code(), Some(CODE));
        assert_eq!(peer.reliable_size(), reliable);
    }
}

#[test]
fn a_prefix_is_refused_once_the_direction_ended_and_grows_until_then() {
    let (client, server) = memory_layers();
    let mut finished = client.open_unidirectional();
    finished.finish().unwrap();
    let mut reset = client.open_unidirectional();
    reset.reset(CODE);
    let mut stopped = client.open_unidirectional();
    while let Some(mut peer) = server.accept_unidirectional() {
        if peer.stream_id() == stopped.stream_id() {
            peer.stop_sending(CODE);
        }
    }
    for send in [&mut finished, &mut reset, &mut stopped] {
        assert_eq!(send.require_prefix(SIZE), Err(MemoryPrefixError::Ended));
    }
    let mut open = client.open_unidirectional();
    let mut peer = server.accept_unidirectional().unwrap();
    open.require_prefix(SIZE).unwrap();
    open.require_prefix(VarInt::from_u32(1)).unwrap();
    write(&mut open, b"he").unwrap();
    peer.stop_sending(CODE);
    assert_eq!(peer.reset_code(), None);
    client.close(CODE);
    assert_eq!(open.require_prefix(SIZE), Err(MemoryPrefixError::Closed));
}

#[test]
fn connection_loss_wakes_a_write_that_lacks_the_prefix() {
    for reject in [false, true] {
        let (client, server) = memory_layers();
        client.limit_next_write(1);
        let mut send = client.open_unidirectional();
        let peer = server.accept_unidirectional().unwrap();
        send.require_prefix(SIZE).unwrap();
        write(&mut send, PREFIX).unwrap();
        let (writer, tx) = counting();
        let mut data = Bytes::from_static(b"ead");
        let mut cx = Context::from_waker(&tx);
        assert!(
            Pin::new(&mut send)
                .poll_write(&mut cx, &mut data, &())
                .is_pending()
        );
        if reject {
            client.reject_zero_rtt();
        } else {
            client.close(CODE);
        }
        assert_eq!(writer.0.load(Ordering::SeqCst), 1);
        peer.grant_write(PREFIX.len());
        assert!(matches!(
            Pin::new(&mut send).poll_write(&mut cx, &mut data, &()),
            Poll::Ready(Err(MemoryWriteError::LayerClosed))
        ));
        assert_eq!(&data[..], b"ead");
    }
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
    write(&mut send, PREFIX).unwrap();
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
