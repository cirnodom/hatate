use alloc::{sync::Arc, task::Wake};
use core::{
    sync::atomic::{AtomicUsize, Ordering},
    task::{Poll, Waker},
};

use bytes::Bytes;
use hatate_connection::{
    IsExclusive,
    protocol::StreamSide::{Receive, Send},
    quic::StreamId,
};

use super::{Datagrams, default_kept, receive, stream};
use crate::ownership::{Acquisition, Share};

#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

impl Wakes {
    fn count(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

fn waiting() -> Datagrams {
    let mut datagrams = default_kept();
    let id = stream(0);
    datagrams.delivered(id);
    datagrams.declare(id).unwrap();
    datagrams.defer(id);
    datagrams.receiver_held(id);
    datagrams
}

#[test]
fn only_the_complete_response_releases_a_waiting_queue() {
    let mut datagrams = waiting();
    let id = stream(0);
    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(wakes.clone());
    assert!(datagrams.poll_receive(id, &waker).is_pending());
    receive(&mut datagrams, 0, b"a");
    datagrams.declare(id).unwrap();
    assert!(!datagrams.final_response(id, Send));
    assert!(datagrams.send_side_open(id));
    assert!(datagrams.awaits_response(id));
    assert!(datagrams.poll_receive(id, &waker).is_pending());
    receive(&mut datagrams, 0, b"b");
    assert_eq!(wakes.count(), 0);

    datagrams.deliver(id);
    assert_eq!(wakes.count(), 1);
    datagrams.defer(id);
    assert!(!datagrams.awaits_response(id));
    datagrams.end(id);
    assert!(!datagrams.send_side_open(id));
    receive(&mut datagrams, 0, b"late");
    datagrams.released(id, Receive);
    datagrams.released(id, Send);
    for payload in [b"a", b"b"] {
        assert_eq!(
            datagrams.poll_receive(id, &waker),
            Poll::Ready(Some(Bytes::from_static(payload)))
        );
    }
    assert_eq!(datagrams.queued(id), None);
    assert_eq!(datagrams.poll_receive(id, &waker), Poll::Ready(None));
}

#[test]
fn a_received_response_only_releases_its_own_queue() {
    let mut datagrams = waiting();
    let id = stream(1);
    receive(&mut datagrams, 1, b"early");
    datagrams.delivered(id);
    datagrams.declare(id).unwrap();
    datagrams.defer(id);
    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(wakes.clone());
    assert!(datagrams.poll_receive(id, &waker).is_pending());
    assert!(!datagrams.final_response(id, Receive));
    assert_eq!(wakes.count(), 0);
    assert!(datagrams.poll_receive(id, &waker).is_pending());
    datagrams.deliver(id);
    assert_eq!(wakes.count(), 1);
    assert!(datagrams.awaits_response(stream(0)));
    assert_eq!(
        datagrams.poll_receive(id, &waker),
        Poll::Ready(Some(Bytes::from_static(b"early")))
    );
    assert!(datagrams.poll_receive(id, &waker).is_pending());
}

#[test]
fn rejection_discards_early_datagrams_in_either_callback_order() {
    for discard_first in [false, true] {
        let mut datagrams = waiting();
        let id = stream(0);
        receive(&mut datagrams, 0, b"early");
        let wakes = Arc::new(Wakes::default());
        let waker = Waker::from(wakes.clone());
        assert!(datagrams.poll_receive(id, &waker).is_pending());
        if discard_first {
            datagrams.discard(id);
            assert!(!datagrams.final_response(id, Receive));
        } else {
            assert!(!datagrams.final_response(id, Receive));
            datagrams.discard(id);
        }
        assert_eq!(wakes.count(), 1);
        assert!(!datagrams.send_side_open(id));
        assert_eq!(datagrams.poll_receive(id, &waker), Poll::Ready(None));
    }
}

#[test]
fn closing_a_waiting_receiver_discards_its_queue_and_wakes_it() {
    let closures: [fn(&mut Datagrams, StreamId); 3] = [
        Datagrams::end,
        |d, id| d.side_closed(id, Receive),
        |d, id| d.released(id, Receive),
    ];
    for close in closures {
        let mut datagrams = waiting();
        let id = stream(0);
        receive(&mut datagrams, 0, b"early");
        let wakes = Arc::new(Wakes::default());
        let waker = Waker::from(wakes.clone());
        assert!(datagrams.poll_receive(id, &waker).is_pending());
        close(&mut datagrams, id);
        assert_eq!(wakes.count(), 1);
        assert!(!datagrams.awaits_response(id));
        assert_eq!(datagrams.queued(id), Some((0, 0)));
        assert_eq!(datagrams.poll_receive(id, &waker), Poll::Ready(None));
    }
}

#[test]
fn teardown_keeps_only_deliverable_queues_and_wakes_after_extraction() {
    let mut datagrams = waiting();
    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(wakes.clone());
    receive(&mut datagrams, 0, b"early");
    assert!(datagrams.poll_receive(stream(0), &waker).is_pending());
    for quarter in 1..=3 {
        let id = stream(quarter);
        datagrams.delivered(id);
        datagrams.declare(id).unwrap();
        datagrams.receiver_held(id);
    }
    receive(&mut datagrams, 1, b"ordinary");
    receive(&mut datagrams, 2, b"accepted");
    receive(&mut datagrams, 3, b"late declaration");
    datagrams.defer(stream(2));
    assert!(!datagrams.final_response(stream(2), Receive));
    assert!(
        datagrams
            .poll_receive(stream(2), Waker::noop())
            .is_pending()
    );
    datagrams.deliver(stream(2));
    datagrams.receiver_held(stream(2));
    datagrams.released(stream(2), Receive);
    datagrams.released(stream(2), Send);

    let mut remains = datagrams.take_remains();
    assert_eq!(wakes.count(), 0);
    drop(datagrams);
    assert_eq!(wakes.count(), 1);
    assert_eq!(remains.poll_receive(stream(0)), Poll::Ready(None));
    assert_eq!(
        remains.poll_receive(stream(1)),
        Poll::Ready(Some(Bytes::from_static(b"ordinary")))
    );
    remains.receiver_dropped(stream(2));
    remains.defer(stream(2));
    assert_eq!(
        remains.poll_receive(stream(2)),
        Poll::Ready(Some(Bytes::from_static(b"accepted")))
    );
    remains.defer(stream(3));
    assert_eq!(remains.poll_receive(stream(3)), Poll::Ready(None));
    for id in [stream(0), stream(1), stream(3)] {
        remains.released(id, Receive);
        remains.released(id, Send);
    }
    assert!(remains.is_empty());
}

#[test]
fn a_reunited_receiver_keeps_its_shared_queue_across_teardown() {
    let mut datagrams = waiting();
    let id = stream(0);
    let original = Share::acquire(datagrams.attached(id), Receive, Acquisition::Split);
    let copy = original.clone();
    datagrams.receiver_held(id);
    datagrams.attached(id).unwrap().reunite(Receive, &original);
    drop(original);
    datagrams.receiver_dropped(id);
    receive(&mut datagrams, 0, b"queued");
    assert!(!datagrams.final_response(id, Receive));
    assert!(datagrams.poll_receive(id, Waker::noop()).is_pending());
    datagrams.deliver(id);
    datagrams.end(id);

    let mut remains = datagrams.take_remains();
    drop(datagrams);
    assert!(!remains.attached(id).unwrap().is_exclusive(Receive));
    remains.released(id, Receive);
    remains.released(id, Send);
    assert!(copy.is_exclusive());
    assert_eq!(
        remains.poll_receive(id),
        Poll::Ready(Some(Bytes::from_static(b"queued")))
    );
    assert!(remains.is_empty());
}

#[test]
fn only_a_declaration_before_the_final_response_can_defer_delivery() {
    let mut datagrams = default_kept();
    let id = stream(0);
    datagrams.delivered(id);
    datagrams.defer(id);
    datagrams.declare(id).unwrap();
    assert!(!datagrams.awaits_response(id));
    assert!(!datagrams.final_response(id, Send));
    datagrams.declare(id).unwrap();
    datagrams.defer(id);
    receive(&mut datagrams, 0, b"ordinary");
    assert_eq!(
        datagrams.poll_receive(id, Waker::noop()),
        Poll::Ready(Some(Bytes::from_static(b"ordinary")))
    );
}
