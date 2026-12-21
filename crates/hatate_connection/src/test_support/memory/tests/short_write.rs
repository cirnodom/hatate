use super::*;
use crate::quic::ResetStreamAt;

fn attempt(
    stream: &mut MemorySendStream,
    bytes: &mut Bytes,
    waker: &Waker,
) -> Poll<Result<usize, MemoryWriteError>> {
    Pin::new(stream)
        .poll_write(&mut Context::from_waker(waker), bytes, &())
        .map_ok(|segment| segment.map_or(0, |segment| segment.count.get()))
}

#[test]
fn only_the_next_openers_sending_direction_waits_for_more_bytes() {
    let (client, server) = memory_layers();
    client.limit_bidirectional_streams(0);
    client.limit_next_write(2);
    let mut opening = pin!(QuicLayer::open_bidirectional(&client));
    assert!(poll(opening.as_mut(), Waker::noop()).is_pending());
    client.limit_bidirectional_streams(1);
    let Poll::Ready(Ok(mut stream)) = poll(opening.as_mut(), Waker::noop()) else {
        panic!("the stream should now open");
    };
    let mut peer = server.accept_bidirectional().unwrap();
    let (counter, waker) = counting();
    let mut data = Bytes::from_static(b"abcd");
    assert_eq!(
        attempt(&mut stream.send, &mut data, &waker),
        Poll::Ready(Ok(2))
    );
    assert_eq!(peer.receive.read_available(), b"ab");
    assert_eq!(
        attempt(&mut stream.send, &mut Bytes::new(), &waker),
        Poll::Ready(Ok(0))
    );
    assert!(attempt(&mut stream.send, &mut data, &waker).is_pending());
    assert!(attempt(&mut stream.send, &mut data, &waker).is_pending());
    assert_eq!(&data[..], b"cd");
    peer.receive.grant_write(0);
    assert_eq!(counter.0.load(Ordering::SeqCst), 0);

    stream.receive.grant_write(1);
    write(&mut peer.send, b"back").unwrap();
    assert_eq!(stream.receive.read_available(), b"back");
    write(&mut client.open_unidirectional(), b"next").unwrap();
    assert_eq!(
        server.accept_unidirectional().unwrap().read_available(),
        b"next"
    );

    peer.receive.grant_write(2);
    assert_eq!(counter.0.load(Ordering::SeqCst), 1);
    assert_eq!(
        attempt(&mut stream.send, &mut data, &waker),
        Poll::Ready(Ok(2))
    );
    assert!(data.is_empty());
    assert_eq!(peer.receive.read_available(), b"cd");
}

#[test]
fn a_blocked_write_wakes_to_observe_a_terminal_error() {
    let code = ErrorCode::H3_REQUEST_CANCELLED;
    for cause in 0..6 {
        let (client, server) = memory_layers();
        client.limit_next_write(0);
        let mut send = client.open_unidirectional();
        let mut peer = server.accept_unidirectional().unwrap();
        let (counter, waker) = counting();
        let mut data = Bytes::from_static(b"unsent");
        assert!(attempt(&mut send, &mut data, &waker).is_pending());
        let mut other = send.clone();
        let expected = match cause {
            0 => {
                peer.stop_sending(code);
                MemoryWriteError::Stopped { code }
            }
            1 => {
                other.reset(code);
                MemoryWriteError::Reset { code }
            }
            2 => {
                other.reset_stream_at(code, VarInt::ZERO).unwrap();
                MemoryWriteError::Reset { code }
            }
            3 => {
                other.finish().unwrap();
                MemoryWriteError::Finished
            }
            4 => {
                client.close(code);
                MemoryWriteError::LayerClosed
            }
            _ => {
                client.reject_zero_rtt();
                MemoryWriteError::LayerClosed
            }
        };
        assert_eq!(counter.0.load(Ordering::SeqCst), 1);
        assert_eq!(
            attempt(&mut send, &mut data, &waker),
            Poll::Ready(Err(expected))
        );
        assert_eq!(&data[..], b"unsent");
    }
}
