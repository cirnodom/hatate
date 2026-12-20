use alloc::{vec, vec::Vec};
use core::num::NonZeroUsize;

use bytes::Bytes;
use hatate_connection::{protocol::StreamSide, quic::StreamId, test_support::MemoryLayer};
use sakuya_var_int::VarInt;

use super::StreamDatagrams;
use crate::{DatagramDriverArgs, NoDatagramSemanticsError, QueueBounds};

type Datagrams = StreamDatagrams<MemoryLayer>;

impl StreamDatagrams<MemoryLayer> {
    fn final_response(&mut self, stream: StreamId, side: StreamSide) -> bool {
        self.judge(stream, side, super::RequestAbortHandle::for_test)
    }

    fn take_abort(&self, stream: StreamId, side: StreamSide) -> bool {
        if let super::Semantics::Without(signal) = &self.streams[&stream].semantics {
            return signal.test_take(side).is_some();
        }
        false
    }
}

fn bounds(datagrams: usize, bytes: usize) -> QueueBounds {
    QueueBounds {
        datagrams: NonZeroUsize::new(datagrams).unwrap(),
        bytes,
    }
}

fn kept(stream_queue: QueueBounds, unclaimed: QueueBounds) -> Datagrams {
    let (layer, _) = hatate_connection::test_support::memory_layers();
    StreamDatagrams::new(
        DatagramDriverArgs {
            stream_queue,
            unclaimed,
            sent_h3_datagram: true,
        },
        layer,
    )
}

fn default_kept() -> Datagrams {
    kept(QueueBounds::default(), QueueBounds::default())
}

/// The request stream with the Quarter Stream ID `quarter`.
fn stream(quarter: u32) -> StreamId {
    StreamId::new(VarInt::from_u32(4 * quarter))
}

/// A datagram for the stream with the Quarter Stream ID `quarter`, below 64,
/// carrying `payload`.
fn datagram(quarter: u8, payload: &[u8]) -> Bytes {
    assert!(quarter < 64, "one byte holds the Quarter Stream ID");
    let mut bytes = vec![quarter];
    bytes.extend_from_slice(payload);
    Bytes::from(bytes)
}

fn receive(datagrams: &mut Datagrams, quarter: u8, payload: &[u8]) {
    datagrams
        .received(datagram(quarter, payload), |_| false)
        .unwrap();
}

fn payloads(datagrams: &Datagrams, quarter: u32) -> Vec<Vec<u8>> {
    datagrams.payloads(stream(quarter))
}

#[test]
fn a_datagram_of_a_delivered_stream_is_queued_after_its_quarter_stream_id() {
    let mut datagrams = default_kept();
    datagrams.delivered(stream(1));
    receive(&mut datagrams, 1, b"one");
    receive(&mut datagrams, 1, b"");
    assert_eq!(payloads(&datagrams, 1), [b"one".to_vec(), Vec::new()]);
    assert_eq!(datagrams.queued(stream(1)), Some((2, 3)));
    assert_eq!(datagrams.unclaimed(), (Vec::new(), 0));
}

#[test]
fn a_datagram_up_to_the_last_delivered_stream_that_is_not_kept_is_dropped() {
    let mut datagrams = default_kept();
    datagrams.delivered(stream(2));
    // Stream 1 never reached the application, or is done with.
    receive(&mut datagrams, 1, b"late");
    assert_eq!(datagrams.queued(stream(1)), None);
    assert_eq!(datagrams.unclaimed(), (Vec::new(), 0));
}

#[test]
fn a_datagram_of_a_later_stream_waits_unclaimed_and_moves_when_the_stream_is_delivered() {
    let mut datagrams = default_kept();
    receive(&mut datagrams, 0, b"a");
    receive(&mut datagrams, 3, b"bc");
    receive(&mut datagrams, 0, b"d");
    assert_eq!(
        datagrams.unclaimed(),
        (vec![stream(0), stream(3), stream(0)], 4)
    );

    datagrams.delivered(stream(0));
    assert_eq!(payloads(&datagrams, 0), [b"a".to_vec(), b"d".to_vec()]);
    assert_eq!(datagrams.unclaimed(), (vec![stream(3)], 2));

    datagrams.delivered(stream(3));
    assert_eq!(payloads(&datagrams, 3), [b"bc".to_vec()]);
    assert_eq!(datagrams.unclaimed(), (Vec::new(), 0));
}

#[test]
fn a_closed_receiving_side_takes_no_more_and_keeps_its_queue() {
    let mut datagrams = default_kept();
    datagrams.delivered(stream(0));
    receive(&mut datagrams, 0, b"kept");
    datagrams.side_closed(stream(0), StreamSide::Receive);
    receive(&mut datagrams, 0, b"dropped");
    assert_eq!(payloads(&datagrams, 0), [b"kept".to_vec()]);
}

#[test]
fn a_full_stream_queue_drops_the_datagram_that_comes() {
    // By the count.
    let mut datagrams = kept(bounds(2, 100), QueueBounds::default());
    datagrams.delivered(stream(0));
    for payload in [b"1", b"2", b"3"] {
        receive(&mut datagrams, 0, payload);
    }
    assert_eq!(payloads(&datagrams, 0), [b"1".to_vec(), b"2".to_vec()]);

    // By the bytes.
    let mut datagrams = kept(bounds(10, 5), QueueBounds::default());
    datagrams.delivered(stream(0));
    for payload in [&b"abc"[..], b"def", b"gh"] {
        receive(&mut datagrams, 0, payload);
    }
    assert_eq!(payloads(&datagrams, 0), [b"abc".to_vec(), b"gh".to_vec()]);
}

#[test]
fn a_full_unclaimed_buffer_drops_the_oldest() {
    // By the count.
    let mut datagrams = kept(QueueBounds::default(), bounds(2, 100));
    for quarter in 1..=3 {
        receive(&mut datagrams, quarter, b"x");
    }
    assert_eq!(datagrams.unclaimed(), (vec![stream(2), stream(3)], 2));

    // By the bytes, and one larger than the bound is dropped itself.
    let mut datagrams = kept(QueueBounds::default(), bounds(10, 5));
    receive(&mut datagrams, 1, b"ab");
    receive(&mut datagrams, 2, b"cd");
    receive(&mut datagrams, 3, b"efg");
    assert_eq!(datagrams.unclaimed(), (vec![stream(2), stream(3)], 5));
    receive(&mut datagrams, 4, b"too long");
    assert_eq!(datagrams.unclaimed(), (vec![stream(2), stream(3)], 5));
}

#[test]
fn moving_unclaimed_datagrams_drops_those_over_the_stream_queue() {
    let mut datagrams = kept(bounds(2, 100), QueueBounds::default());
    for payload in [b"1", b"2", b"3"] {
        receive(&mut datagrams, 0, payload);
    }
    datagrams.delivered(stream(0));
    assert_eq!(payloads(&datagrams, 0), [b"1".to_vec(), b"2".to_vec()]);
    assert_eq!(datagrams.unclaimed(), (Vec::new(), 0));
}

#[test]
fn without_the_setting_sent_every_datagram_is_dropped() {
    let (layer, _) = hatate_connection::test_support::memory_layers();
    let mut datagrams = StreamDatagrams::<MemoryLayer>::new(
        DatagramDriverArgs {
            stream_queue: QueueBounds::default(),
            unclaimed: QueueBounds::default(),
            sent_h3_datagram: false,
        },
        layer,
    );
    datagrams.delivered(stream(0));
    receive(&mut datagrams, 0, b"a");
    receive(&mut datagrams, 1, b"b");
    assert_eq!(datagrams.queued(stream(0)), Some((0, 0)));
    assert_eq!(datagrams.unclaimed(), (Vec::new(), 0));
    // A datagram that cannot be read is still an error.
    assert!(
        datagrams
            .received(Bytes::from_static(&[0x40]), |_| false)
            .is_err()
    );
}

#[test]
fn a_datagram_that_cannot_be_read_is_an_error() {
    let mut datagrams = default_kept();
    // Too short for its Quarter Stream ID.
    assert!(datagrams.received(Bytes::new(), |_| false).is_err());
    assert!(
        datagrams
            .received(Bytes::from_static(&[0x40]), |_| false)
            .is_err()
    );
    // 2^60, one over the largest Quarter Stream ID.
    assert!(
        datagrams
            .received(Bytes::from_static(&[0xd0, 0, 0, 0, 0, 0, 0, 0]), |_| false)
            .is_err()
    );
    // 2^60 − 1 is read.
    assert!(
        datagrams
            .received(
                Bytes::from_static(&[0xcf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
                |_| false
            )
            .is_ok()
    );
}

#[test]
fn the_final_response_of_an_undeclared_request_with_datagrams_aborts_it() {
    let mut datagrams = default_kept();
    datagrams.delivered(stream(0));
    receive(&mut datagrams, 0, b"a");
    // A server writes it: its writer aborts the sending side now, and the
    // reader the receiving side at its next read.
    assert!(datagrams.final_response(stream(0), StreamSide::Send));
    assert_eq!(datagrams.queued(stream(0)), Some((0, 0)));
    assert!(!datagrams.take_abort(stream(0), StreamSide::Send));
    assert!(datagrams.take_abort(stream(0), StreamSide::Receive));
    assert!(!datagrams.take_abort(stream(0), StreamSide::Receive));
    // Both sides are closed, but the reader and the writer are held: the
    // judgement is kept for them.
    assert_eq!(datagrams.queued(stream(0)), Some((0, 0)));
    assert_eq!(datagrams.declare(stream(0)), Err(NoDatagramSemanticsError));
    datagrams.released(stream(0), StreamSide::Send);
    assert_eq!(datagrams.declare(stream(0)), Err(NoDatagramSemanticsError));
    datagrams.released(stream(0), StreamSide::Receive);
    assert_eq!(datagrams.queued(stream(0)), None);
}

#[test]
fn a_datagram_after_the_final_response_of_an_undeclared_request_aborts_it() {
    let mut datagrams = default_kept();
    datagrams.delivered(stream(0));
    assert!(!datagrams.final_response(stream(0), StreamSide::Receive));
    assert!(!datagrams.take_abort(stream(0), StreamSide::Send));
    receive(&mut datagrams, 0, b"a");
    assert_eq!(datagrams.queued(stream(0)), Some((0, 0)));
    assert!(datagrams.take_abort(stream(0), StreamSide::Send));
    assert!(datagrams.take_abort(stream(0), StreamSide::Receive));
}

#[test]
fn a_declared_request_is_not_aborted() {
    let mut datagrams = default_kept();
    datagrams.delivered(stream(0));
    receive(&mut datagrams, 0, b"a");
    assert_eq!(datagrams.declare(stream(0)), Ok(()));
    assert!(!datagrams.final_response(stream(0), StreamSide::Send));
    receive(&mut datagrams, 0, b"b");
    assert_eq!(payloads(&datagrams, 0), [b"a".to_vec(), b"b".to_vec()]);
    assert!(!datagrams.take_abort(stream(0), StreamSide::Receive));

    // Once judged without semantics, a request is not declared.
    datagrams.delivered(stream(1));
    assert!(!datagrams.final_response(stream(1), StreamSide::Send));
    assert_eq!(datagrams.declare(stream(1)), Err(NoDatagramSemanticsError));
}

#[test]
fn a_stream_is_kept_while_its_reader_or_writer_is_held() {
    let mut datagrams = default_kept();
    datagrams.delivered(stream(0));
    datagrams.side_closed(stream(0), StreamSide::Send);
    datagrams.side_closed(stream(0), StreamSide::Receive);
    assert_eq!(datagrams.queued(stream(0)), Some((0, 0)));
    datagrams.released(stream(0), StreamSide::Send);
    assert_eq!(datagrams.queued(stream(0)), Some((0, 0)));
    datagrams.released(stream(0), StreamSide::Receive);
    assert_eq!(datagrams.queued(stream(0)), None);
    // A datagram for it is dropped, not kept unclaimed.
    receive(&mut datagrams, 0, b"a");
    assert_eq!(datagrams.unclaimed(), (Vec::new(), 0));
}

#[test]
fn a_released_stream_is_forgotten_once_no_receiver_has_its_queue_to_take() {
    let mut datagrams = default_kept();
    // A receiver takes what is queued after the reader and the writer were
    // released.
    datagrams.delivered(stream(1));
    receive(&mut datagrams, 1, b"b");
    datagrams.receiver_held(stream(1));
    datagrams.released(stream(1), StreamSide::Send);
    datagrams.released(stream(1), StreamSide::Receive);
    assert_eq!(datagrams.queued(stream(1)), Some((1, 1)));
    datagrams.receiver_dropped(stream(1));
    assert_eq!(datagrams.queued(stream(1)), None);

    // Without one, the queue goes with them.
    datagrams.delivered(stream(2));
    receive(&mut datagrams, 2, b"c");
    datagrams.released(stream(2), StreamSide::Send);
    assert_eq!(datagrams.queued(stream(2)), Some((1, 1)));
    datagrams.released(stream(2), StreamSide::Receive);
    assert_eq!(datagrams.queued(stream(2)), None);
}

#[test]
fn a_datagram_after_the_receiving_side_closed_is_dropped_even_without_semantics() {
    let mut datagrams = default_kept();
    datagrams.delivered(stream(0));
    datagrams.side_closed(stream(0), StreamSide::Receive);
    assert!(!datagrams.final_response(stream(0), StreamSide::Send));
    receive(&mut datagrams, 0, b"a");
    assert!(!datagrams.take_abort(stream(0), StreamSide::Send));
    assert_eq!(datagrams.queued(stream(0)), Some((0, 0)));
}

#[test]
fn a_datagram_of_a_stream_waiting_to_be_accepted_waits_unclaimed() {
    let mut datagrams = default_kept();
    datagrams.delivered(stream(2));
    // The stream 1 waits in the queue of requests, behind the stream 2.
    datagrams
        .received(datagram(1, b"a"), |waiting| waiting == stream(1))
        .unwrap();
    assert_eq!(datagrams.unclaimed(), (vec![stream(1)], 1));
    datagrams.delivered(stream(1));
    assert_eq!(payloads(&datagrams, 1), [b"a".to_vec()]);
    // One that does not wait is dropped.
    datagrams
        .received(datagram(0, b"b"), |waiting| waiting == stream(1))
        .unwrap();
    assert_eq!(datagrams.unclaimed(), (Vec::new(), 0));
}

mod delivery;

#[test]
fn only_requests_judged_without_semantics_take_an_abort_handle() {
    let mut datagrams = default_kept();
    for (id, declared, deferred) in [(0, false, false), (1, true, false), (2, true, true)] {
        let stream = stream(id);
        datagrams.delivered(stream);
        if declared {
            datagrams.declare(stream).unwrap();
        }
        if deferred {
            datagrams.defer(stream);
        }
        let mut held = 0;
        assert!(!datagrams.judge(stream, StreamSide::Receive, || {
            held += 1;
            super::RequestAbortHandle::for_test()
        }));
        assert_eq!(held, usize::from(!declared));
    }
}
