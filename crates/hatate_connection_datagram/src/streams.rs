//! What the connection keeps of the HTTP datagrams of its request streams:
//! for each stream the application took over, the datagrams that came for
//! it, what became of its two sides, and whether the application still
//! holds its reader and writer; and the datagrams for streams that
//! have not reached the application.
use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};
use core::task::{Poll, Waker};

use bytes::Buf;
use hatate_connection::{
    RemainsOfPart,
    protocol::StreamSide,
    quic::{DatagramLayer, StreamId},
};
use hatate_wire_datagram::{ReadDatagramError, read_datagram};
use nitori_driver::{driver::ExternalAuthority, id::Numbered};

use crate::{DatagramDriverArgs, NoDatagramSemanticsError, QueueBounds, ownership::Attached};

/// Authority proof granting external mutable access to [`StreamDatagrams`] and
/// [`StreamDatagramsRemains`].
#[derive(Clone, Copy)]
pub struct DatagramAuthority(());

impl DatagramAuthority {
    pub(crate) const fn grant() -> Self {
        Self(())
    }
}

#[derive(Numbered)]
pub struct StreamDatagramsTag;

/// The HTTP datagrams of the request streams of a connection on the layer
/// `Y`, as the datagram part keeps them on the connection node. Not stable.
///
/// A datagram that comes is read for its Quarter Stream ID, and goes:
///
/// - to the queue of its stream, when the application took the stream over
///   and its receiving side is open; it is dropped when the queue is full,
///   or when the receiving side is closed;
/// - to the buffer of the unclaimed datagrams, when the stream waits in the
///   queue of requests for the application to accept it, or is further
///   than the last one the application took over; the oldest are dropped
///   to make room, and the datagrams of a stream move to its queue when the
///   application takes it over;
/// - nowhere otherwise: the application is done with the stream, or the
///   stream has not reached the queue of requests although a later one was
///   taken over.
///
/// When this endpoint did not send SETTINGS_H3_DATAGRAM with the value 1,
/// every datagram is dropped once read.
pub struct StreamDatagrams<Y: DatagramLayer> {
    /// The request streams the application took over and still holds the
    /// reader or the writer of, or whose queue a receiver may still take.
    streams: BTreeMap<StreamId, TrackedStream<Y::ReceivedDatagram>>,
    /// The last request stream the application took over, if any: a server
    /// accepted it, or a client opened it.
    delivered: Option<StreamId>,
    /// The datagrams of streams past [`delivered`](Self::delivered), oldest
    /// first.
    unclaimed: Queue<Unclaimed<Y::ReceivedDatagram>>,
    bounds: DatagramDriverArgs,
    /// Cloned QUIC layer stored on this component so `DatagramSender` can
    /// obtain it under `DatagramAuthority` without `Ref<Quic<Y>>` exposing it.
    layer: Y,
    /// Wakers transferred by `take_remains` to be woken in `Drop` once
    /// `Tree::Ended` has been settled.
    ended_wakers: Vec<Waker>,
}

impl<Y: DatagramLayer> Numbered for StreamDatagrams<Y> {
    type Number = <StreamDatagramsTag as Numbered>::Number;
}

impl<Y: DatagramLayer> ExternalAuthority for StreamDatagrams<Y> {
    type Authority = DatagramAuthority;
}

impl<Y: DatagramLayer> Drop for StreamDatagrams<Y> {
    fn drop(&mut self) {
        for waker in self.ended_wakers.drain(..) {
            waker.wake();
        }
        self.connection_ended();
    }
}

/// What [`StreamDatagrams`] keeps outside the connection tree once the
/// connection ends: queued datagrams for streams that still have active
/// [`DatagramReceiver`](crate::DatagramReceiver) handles or held stream ends,
/// and records of streams judged without datagram semantics.
pub struct StreamDatagramsRemains<Y: DatagramLayer> {
    streams: BTreeMap<StreamId, KeptStream<Y::ReceivedDatagram>>,
}

struct KeptStream<D> {
    attached: Attached,
    reader_held: bool,
    writer_held: bool,
    semantics: Semantics,
    queue: Queue<D>,
    receivers: usize,
}

impl<D> KeptStream<D> {
    fn done(&self) -> bool {
        !self.reader_held && !self.writer_held && (self.queue.is_empty() || self.receivers == 0)
    }
}

impl<Y: DatagramLayer> Default for StreamDatagramsRemains<Y> {
    fn default() -> Self {
        Self {
            streams: BTreeMap::new(),
        }
    }
}

impl<Y: DatagramLayer> ExternalAuthority for StreamDatagramsRemains<Y> {
    type Authority = DatagramAuthority;
}

impl<Y: DatagramLayer> RemainsOfPart for StreamDatagramsRemains<Y> {
    type Part = crate::Part;
}

impl<Y: DatagramLayer> StreamDatagramsRemains<Y> {
    pub(crate) fn attached(&mut self, stream: StreamId) -> Option<&mut Attached> {
        self.streams.get_mut(&stream).map(|kept| &mut kept.attached)
    }

    /// Checks whether the stream was already judged without datagram semantics
    /// before the connection ended, and marks undecided streams as declared.
    pub(crate) fn declare(&mut self, stream: StreamId) -> Result<(), NoDatagramSemanticsError> {
        let Some(kept) = self.streams.get_mut(&stream) else {
            return Ok(());
        };
        match kept.semantics {
            Semantics::Undecided | Semantics::Declared => {
                kept.semantics = Semantics::Declared;
                Ok(())
            }
            Semantics::Without => Err(NoDatagramSemanticsError),
        }
    }

    /// Increments the active receiver count for `stream` if retained outside
    /// the tree.
    pub(crate) fn receiver_held(&mut self, stream: StreamId) {
        if let Some(kept) = self.streams.get_mut(&stream) {
            kept.receivers += 1;
        }
    }

    /// Decrements the active receiver count for `stream` and forgets its
    /// retained queue once no receiver remains and neither end is held.
    pub(crate) fn receiver_dropped(&mut self, stream: StreamId) {
        if let Some(kept) = self.streams.get_mut(&stream) {
            kept.receivers = kept.receivers.saturating_sub(1);
            if kept.done() {
                self.streams.remove(&stream);
            }
        }
    }

    /// Records that the application released the reader or writer of `stream`,
    /// reclaiming the retained entry once no end or receiver remains.
    pub(crate) fn released(&mut self, stream: StreamId, side: StreamSide) {
        if let Some(kept) = self.streams.get_mut(&stream) {
            kept.attached.release(side);
            match side {
                StreamSide::Receive => kept.reader_held = false,
                StreamSide::Send => kept.writer_held = false,
            }
            if kept.done() {
                self.streams.remove(&stream);
            }
        }
    }

    /// Records a final response reached on `stream` after the connection ended
    /// (for instance from buffered stream bytes), judging undecided streams
    /// without semantics and dropping their queued datagrams.
    pub(crate) fn final_response(&mut self, stream: StreamId) -> bool {
        let Some(kept) = self.streams.get_mut(&stream) else {
            return false;
        };
        if kept.semantics != Semantics::Undecided {
            return false;
        }
        kept.semantics = Semantics::Without;
        let had_queued = !kept.queue.is_empty();
        kept.queue.clear();
        if kept.done() {
            self.streams.remove(&stream);
        }
        had_queued
    }

    /// Drops retained datagrams for a stream whose WebTransport session was
    /// rejected after connection end. Not stable.
    #[doc(hidden)]
    pub fn discard(&mut self, stream: StreamId) {
        if let Some(kept) = self.streams.get_mut(&stream) {
            kept.queue.clear();
            if kept.done() {
                self.streams.remove(&stream);
            }
        }
    }

    /// Whether no per-stream records remain retained outside the tree. Not
    /// stable.
    #[doc(hidden)]
    pub fn is_empty(&self) -> bool {
        self.streams.is_empty()
    }

    /// Drains the next queued datagram retained for `stream`, returning `None`
    /// once its queue is empty.
    pub(crate) fn poll_receive(&mut self, stream: StreamId) -> Poll<Option<Y::ReceivedDatagram>> {
        let Some(kept) = self.streams.get_mut(&stream) else {
            return Poll::Ready(None);
        };
        if let Some(payload) = kept.queue.pop_front() {
            if kept.done() {
                self.streams.remove(&stream);
            }
            return Poll::Ready(Some(payload));
        }
        Poll::Ready(None)
    }
}

/// What the connection keeps of one request stream the application took
/// over.
struct TrackedStream<D> {
    /// Shares held by the complete request ends, distinct from receiver
    /// counts used to keep a queue alive.
    attached: Attached,
    semantics: Semantics,
    receive: Side,
    send: Side,
    /// Whether the application holds the reader of the stream.
    reader_held: bool,
    /// Whether the application holds the writer of the stream.
    writer_held: bool,
    /// The datagrams that came for the stream, in the order they came.
    queue: Queue<D>,
    /// How many receivers of the application hold the stream
    /// ([`DatagramReceiver`](crate::DatagramReceiver)): once its reader and
    /// writer are released, the queue is kept only for them.
    receivers: usize,
    /// The tasks of the application waiting for a datagram of the stream.
    waiting: Vec<Waker>,
}

/// Whether the request has semantics for HTTP datagrams ([RFC 9297 §2]).
///
/// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Semantics {
    /// Not known yet: the application has not declared them, and the final
    /// response has not been reached.
    Undecided,
    /// The application declared them, by taking a sender or a receiver of
    /// datagrams for the stream.
    Declared,
    /// The final response was reached without them: a datagram that comes
    /// aborts the stream.
    Without,
}

/// What became of one side of a request stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    /// The application uses it.
    Open,
    /// The stream was aborted for a datagram without semantics: the next
    /// operation of the reader or writer of the side carries the abort out.
    AbortPending,
    /// The application is done with it.
    Closed,
}

/// A datagram for a stream that has not reached the application.
struct Unclaimed<D> {
    stream: StreamId,
    payload: D,
}

/// Datagrams in the order they came, with the bytes of their payloads.
struct Queue<E> {
    entries: VecDeque<Queued<E>>,
    bytes: usize,
}

struct Queued<E> {
    entry: E,
    /// The bytes of its payload.
    len: usize,
}

impl<E> Queue<E> {
    const fn new() -> Self {
        Self {
            entries: VecDeque::new(),
            bytes: 0,
        }
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Whether a payload of `len` bytes fits within `bounds` as well.
    fn fits(&self, bounds: QueueBounds, len: usize) -> bool {
        self.entries.len() < bounds.datagrams.get()
            && self
                .bytes
                .checked_add(len)
                .is_some_and(|bytes| bytes <= bounds.bytes)
    }

    /// Adds `entry` with `len` bytes of payload if it fits within `bounds`,
    /// and drops it otherwise: whether it was added.
    fn push_if_fits(&mut self, bounds: QueueBounds, entry: E, len: usize) -> bool {
        if !self.fits(bounds, len) {
            return false;
        }
        self.bytes += len;
        self.entries.push_back(Queued { entry, len });
        true
    }

    /// Adds `entry` with `len` bytes of payload, dropping the oldest until it
    /// fits within `bounds`; one that does not fit even alone is dropped.
    fn push_dropping_oldest(&mut self, bounds: QueueBounds, entry: E, len: usize) {
        if len > bounds.bytes {
            return;
        }
        while !self.fits(bounds, len) {
            self.pop_front();
        }
        self.bytes += len;
        self.entries.push_back(Queued { entry, len });
    }

    fn pop_front(&mut self) -> Option<E> {
        let Queued { entry, len } = self.entries.pop_front()?;
        self.bytes -= len;
        Some(entry)
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.bytes = 0;
    }
}

impl<D> TrackedStream<D> {
    fn new() -> Self {
        Self {
            attached: Attached::default(),
            semantics: Semantics::Undecided,
            receive: Side::Open,
            send: Side::Open,
            reader_held: true,
            writer_held: true,
            queue: Queue::new(),
            receivers: 0,
            waiting: Vec::new(),
        }
    }

    const fn side_mut(&mut self, side: StreamSide) -> &mut Side {
        match side {
            StreamSide::Receive => &mut self.receive,
            StreamSide::Send => &mut self.send,
        }
    }

    /// Aborts the stream, for a datagram without semantics: the datagrams
    /// that came are dropped, and the reader and writer that still use their
    /// sides carry the abort out.
    fn abort(&mut self) {
        self.queue.clear();
        for side in [&mut self.receive, &mut self.send] {
            if *side == Side::Open {
                *side = Side::AbortPending;
            }
        }
        self.wake_receivers();
    }

    fn wake_receivers(&mut self) {
        for waker in self.waiting.drain(..) {
            waker.wake();
        }
    }

    /// Whether the connection keeps nothing more of the stream: the
    /// application holds neither its reader nor its writer, whose sides are
    /// closed with them, and no datagram waits for a receiver to take it.
    ///
    /// The judgement of the semantics is kept as long as the reader or the
    /// writer is held, from which a sender or a receiver may be taken.
    fn done(&self) -> bool {
        !self.reader_held && !self.writer_held && (self.queue.is_empty() || self.receivers == 0)
    }
}

impl<Y: DatagramLayer> StreamDatagrams<Y> {
    pub(crate) fn attached(&mut self, stream: StreamId) -> Option<&mut Attached> {
        self.streams
            .get_mut(&stream)
            .map(|tracked| &mut tracked.attached)
    }

    /// Nothing kept yet, with the bounds and the setting of `bounds` and the
    /// cloned `layer`.
    pub(crate) const fn new(bounds: DatagramDriverArgs, layer: Y) -> Self {
        Self {
            streams: BTreeMap::new(),
            delivered: None,
            unclaimed: Queue::new(),
            bounds,
            layer,
            ended_wakers: Vec::new(),
        }
    }

    /// The cloned QUIC layer held by this component.
    pub(crate) const fn layer(&self) -> &Y {
        &self.layer
    }

    /// A datagram the peer sent, whole: kept for its stream, or dropped.
    /// `waits_for_accept` tells whether a request stream waits in the queue
    /// of requests for the application to accept it.
    ///
    /// # Errors
    ///
    /// [`ReadDatagramError`]: the datagram is too short for its Quarter
    /// Stream ID, or the Quarter Stream ID exceeds 2^60 − 1, which is a
    /// connection error of type H3_DATAGRAM_ERROR ([RFC 9297 §2.1]).
    ///
    /// [RFC 9297 §2.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1
    pub(crate) fn received(
        &mut self,
        datagram: Y::ReceivedDatagram,
        waits_for_accept: impl FnOnce(StreamId) -> bool,
    ) -> Result<(), ReadDatagramError> {
        let datagram = read_datagram(datagram)?;
        if !self.bounds.sent_h3_datagram {
            // The peer may not send any ([RFC 9297 §2.1.1]).
            //
            // [RFC 9297 §2.1.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1.1
            return Ok(());
        }
        let stream = StreamId::new(datagram.quarter_stream_id().get().stream_id());
        let payload = datagram.into_payload();
        let len = payload.remaining();
        if let Some(tracked) = self.streams.get_mut(&stream) {
            // [RFC 9297 §2.1]: a datagram that comes once the receiving side
            // is closed is dropped, silently. This comes first: a request
            // judged without semantics ([RFC 9297 §2]) is aborted only for
            // a datagram that comes while the side is open, as one that is
            // not judged yet keeps only those.
            //
            // [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
            // [RFC 9297 §2.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1
            if tracked.receive != Side::Open {
                return Ok(());
            }
            if tracked.semantics == Semantics::Without {
                // [RFC 9297 §2]: a request without semantics for datagrams
                // is aborted when one comes.
                tracked.abort();
            } else if tracked
                .queue
                .push_if_fits(self.bounds.stream_queue, payload, len)
            {
                tracked.wake_receivers();
            }
            return Ok(());
        }
        if self.delivered.is_some_and(|delivered| stream <= delivered) && !waits_for_accept(stream)
        {
            // The application is done with the stream, or the stream has
            // not reached the queue of requests: a later one did, and was
            // taken over first.
            return Ok(());
        }
        self.unclaimed.push_dropping_oldest(
            self.bounds.unclaimed,
            Unclaimed { stream, payload },
            len,
        );
        Ok(())
    }

    /// The application took over the request stream `stream`: its datagrams
    /// in the buffer of the unclaimed ones move to its queue, in the order
    /// they came, as many as fit.
    pub(crate) fn delivered(&mut self, stream: StreamId) {
        self.delivered = self.delivered.max(Some(stream));
        let mut tracked = TrackedStream::new();
        let mut kept = Queue::new();
        while let Some(Unclaimed {
            stream: of,
            payload,
        }) = self.unclaimed.pop_front()
        {
            let len = payload.remaining();
            if of == stream {
                tracked
                    .queue
                    .push_if_fits(self.bounds.stream_queue, payload, len);
            } else {
                // invariant: what was kept fits again in the same order.
                kept.push_dropping_oldest(
                    self.bounds.unclaimed,
                    Unclaimed {
                        stream: of,
                        payload,
                    },
                    len,
                );
            }
        }
        self.unclaimed = kept;
        self.streams.insert(stream, tracked);
    }

    /// `side` of the request stream `stream` closed: the receiving side
    /// takes no more datagrams, and its queue is still received.
    pub(crate) fn side_closed(&mut self, stream: StreamId, side: StreamSide) {
        let Some(tracked) = self.streams.get_mut(&stream) else {
            return;
        };
        *tracked.side_mut(side) = Side::Closed;
        if side == StreamSide::Receive {
            tracked.wake_receivers();
        }
    }

    /// The application no longer holds the reader or the writer of the
    /// request stream `stream`, as `side` names it: its side is closed, if
    /// it was not, and once neither is held, the stream is forgotten when
    /// no receiver has its queue to take.
    pub(crate) fn released(&mut self, stream: StreamId, side: StreamSide) {
        let Some(tracked) = self.streams.get_mut(&stream) else {
            return;
        };
        tracked.attached.release(side);
        match side {
            StreamSide::Receive => tracked.reader_held = false,
            StreamSide::Send => tracked.writer_held = false,
        }
        if *tracked.side_mut(side) != Side::Closed {
            *tracked.side_mut(side) = Side::Closed;
            if side == StreamSide::Receive {
                tracked.wake_receivers();
            }
        }
        self.forget_if_done(stream);
    }

    /// The application declared that the request on `stream` has semantics
    /// for HTTP datagrams, by taking a sender or a receiver: it is not
    /// aborted for the datagrams that come ([RFC 9297 §2]).
    ///
    /// A stream is kept while the application holds its reader or its
    /// writer, from which the sender or the receiver is taken: one that is
    /// not kept is not reached here, unless the driver could not be entered
    /// when the application took the stream over, after which the
    /// connection is not used.
    ///
    /// # Errors
    ///
    /// [`NoDatagramSemanticsError`]: the final response was reached without
    /// them.
    ///
    /// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
    pub(crate) fn declare(&mut self, stream: StreamId) -> Result<(), NoDatagramSemanticsError> {
        let Some(tracked) = self.streams.get_mut(&stream) else {
            return Ok(());
        };
        match tracked.semantics {
            Semantics::Undecided | Semantics::Declared => {
                tracked.semantics = Semantics::Declared;
                Ok(())
            }
            Semantics::Without => Err(NoDatagramSemanticsError),
        }
    }

    /// A receiver of the application holds the request stream `stream`
    /// ([`DatagramReceiver`](crate::DatagramReceiver)).
    pub(crate) fn receiver_held(&mut self, stream: StreamId) {
        if let Some(tracked) = self.streams.get_mut(&stream) {
            tracked.receivers += 1;
        }
    }

    /// A receiver of the request stream `stream` was dropped: once no
    /// receiver holds a stream whose reader and writer are released, its
    /// queue is dropped with it.
    pub(crate) fn receiver_dropped(&mut self, stream: StreamId) {
        if let Some(tracked) = self.streams.get_mut(&stream) {
            tracked.receivers = tracked.receivers.saturating_sub(1);
            self.forget_if_done(stream);
        }
    }

    /// The next datagram of the request stream `stream` for a receiver of
    /// the application, in the order they came: `None` once the receiving
    /// side is closed and the queue empty; or `Pending`, and `waker` is
    /// woken when that changes.
    pub(crate) fn poll_receive(
        &mut self,
        stream: StreamId,
        waker: &Waker,
    ) -> Poll<Option<Y::ReceivedDatagram>> {
        let Some(tracked) = self.streams.get_mut(&stream) else {
            return Poll::Ready(None);
        };
        if let Some(payload) = tracked.queue.pop_front() {
            self.forget_if_done(stream);
            return Poll::Ready(Some(payload));
        }
        if tracked.receive != Side::Open {
            return Poll::Ready(None);
        }
        if !tracked
            .waiting
            .iter()
            .any(|waiting| waiting.will_wake(waker))
        {
            tracked.waiting.push(waker.clone());
        }
        Poll::Pending
    }

    /// Whether the sending side of the request stream `stream` is open: the
    /// application may send datagrams for it ([RFC 9297 §2.1]).
    ///
    /// [RFC 9297 §2.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1
    pub(crate) fn send_side_open(&self, stream: StreamId) -> bool {
        self.streams
            .get(&stream)
            .is_some_and(|tracked| tracked.send == Side::Open)
    }

    /// `side` of the request stream `stream` reached the final response:
    /// a request whose semantics were not declared has none
    /// ([RFC 9297 §2]), and is aborted if datagrams came for it. `side`
    /// carries the abort out now, and is closed; the other side carries it
    /// out at its next operation. Whether the stream is aborted.
    ///
    /// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
    pub(crate) fn final_response(&mut self, stream: StreamId, side: StreamSide) -> bool {
        let Some(tracked) = self.streams.get_mut(&stream) else {
            return false;
        };
        if tracked.semantics != Semantics::Undecided {
            return false;
        }
        tracked.semantics = Semantics::Without;
        if tracked.queue.is_empty() {
            return false;
        }
        tracked.abort();
        *tracked.side_mut(side) = Side::Closed;
        true
    }

    /// Whether `side` of the request stream `stream` has an abort to carry
    /// out: the side is closed by it.
    pub(crate) fn take_abort(&mut self, stream: StreamId, side: StreamSide) -> bool {
        let Some(tracked) = self.streams.get_mut(&stream) else {
            return false;
        };
        let state = tracked.side_mut(side);
        if *state != Side::AbortPending {
            return false;
        }
        *state = Side::Closed;
        true
    }

    /// Another protocol part is done with the HTTP datagrams of the
    /// request stream `stream`, which the application declared semantics
    /// for: a WebTransport session whose request was answered with a
    /// status other than 2xx. The datagrams that came are dropped, and so
    /// are those that come; the senders and receivers of the application
    /// find both sides closed, as when its reader and writer are done with
    /// them. Not stable.
    #[doc(hidden)]
    pub fn discard(&mut self, stream: StreamId) {
        let Some(tracked) = self.streams.get_mut(&stream) else {
            return;
        };
        tracked.queue.clear();
        tracked.receive = Side::Closed;
        tracked.send = Side::Closed;
        tracked.wake_receivers();
        self.forget_if_done(stream);
    }

    /// Whether this endpoint sends SETTINGS_H3_DATAGRAM with the value 1.
    pub(crate) const fn sent_h3_datagram(&self) -> bool {
        self.bounds.sent_h3_datagram
    }

    /// The connection ended: the tasks waiting for datagrams are woken to
    /// find it.
    pub(crate) fn connection_ended(&mut self) {
        for tracked in self.streams.values_mut() {
            tracked.wake_receivers();
        }
    }

    /// Extracts streams with active receivers, held stream ends, or judged
    /// semantics into [`StreamDatagramsRemains`] just before the connection
    /// tree is dropped, deferring receiver wakeups until [`Drop`] runs after
    /// `Tree::Ended` is settled.
    pub(crate) fn take_remains(&mut self) -> StreamDatagramsRemains<Y> {
        let mut streams = BTreeMap::new();
        for (stream, mut tracked) in core::mem::take(&mut self.streams) {
            self.ended_wakers.append(&mut tracked.waiting);
            let keep_queue =
                (tracked.receivers > 0 || tracked.reader_held) && !tracked.queue.is_empty();
            let keep = tracked.reader_held || tracked.writer_held || keep_queue;
            if keep {
                streams.insert(
                    stream,
                    KeptStream {
                        attached: tracked.attached,
                        reader_held: tracked.reader_held,
                        writer_held: tracked.writer_held,
                        semantics: tracked.semantics,
                        queue: if keep_queue {
                            tracked.queue
                        } else {
                            Queue::new()
                        },
                        receivers: tracked.receivers,
                    },
                );
            }
        }
        StreamDatagramsRemains { streams }
    }

    fn forget_if_done(&mut self, stream: StreamId) {
        if self.streams.get(&stream).is_some_and(TrackedStream::done) {
            self.streams.remove(&stream);
        }
    }

    /// How many datagrams wait in the queue of the stream `stream`, and how
    /// many bytes; `None` when the stream is not kept.
    #[cfg(test)]
    pub(crate) fn queued(&self, stream: StreamId) -> Option<(usize, usize)> {
        self.streams
            .get(&stream)
            .map(|tracked| (tracked.queue.entries.len(), tracked.queue.bytes))
    }

    /// The streams of the unclaimed datagrams, oldest first, and their bytes.
    #[cfg(test)]
    pub(crate) fn unclaimed(&self) -> (Vec<StreamId>, usize) {
        (
            self.unclaimed
                .entries
                .iter()
                .map(|queued| queued.entry.stream)
                .collect(),
            self.unclaimed.bytes,
        )
    }

    /// The payloads that wait in the queue of `stream`, in order.
    #[cfg(test)]
    pub(crate) fn payloads(&self, stream: StreamId) -> Vec<Vec<u8>>
    where
        Y::ReceivedDatagram: Clone,
    {
        self.streams.get(&stream).map_or_else(Vec::new, |tracked| {
            tracked
                .queue
                .entries
                .iter()
                .map(|queued| {
                    let mut payload = queued.entry.clone();
                    let mut bytes = alloc::vec![0; payload.remaining()];
                    payload.copy_to_slice(&mut bytes);
                    bytes
                })
                .collect()
        })
    }
}

#[cfg(test)]
mod tests;
