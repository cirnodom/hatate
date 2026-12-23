//! Data streams tied to one WebTransport session. The application owns
//! each end. The session retains a QUIC handle to interrupt it at close.
use alloc::collections::BTreeMap;
use bytes::{Buf, BufMut};
use core::{
    future::poll_fn,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use hatate_connection::{
    ConnectionHandle, ConnectionLoan, LayerOf, SharedConnection, StreamShareOf,
    driver_declarations::Wakes,
    quic::{
        self, AbortReading, BidirectionalStream, Committed, Metadata, PeerResetCode, PeerStopCode,
        QuicLayer, ReceiveStream, ResetStreamAt, SendStream, SharedRead, SharedWrite, StreamId,
        WtLayer,
    },
};
use hatate_wire::error_code::ErrorCode;
use hatate_wire_web_transport::{SessionId, StreamErrorCode, StreamHeader, WT_SESSION_GONE};
use nitori_call::{Receiver, family_receiver};
use nitori_driver::nitori_hetero::list_pat;
use nitori_io::{ChunkResult, Min, Read, ReadChunk, ReadResult, Skip, Write, WriteResult};
use nitori_sync::IntoShared;
use sakuya_var_int::VarInt;
use snafu::Snafu;

use crate::{
    SessionState, WebTransportConnection,
    arrivals::{Registration, SessionStreams, Ticket, Waiters},
    connection::lend_sessions,
};
mod confirmed;
mod lend;
pub(crate) mod opening;
mod shared;
type Layer<S> = LayerOf<<S as SharedConnection>::Choices>;
type Share<S> = StreamShareOf<<S as SharedConnection>::Choices>;
type Meta<S> = Metadata<Layer<S>>;
type Reader<S> = SharedRead<Layer<S>, Share<S>>;
type Writer<S> = SharedWrite<Layer<S>, Share<S>>;

/// The session no longer admits operations on its data streams. This
/// includes a rejected CONNECT and a connection that has already ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("the WebTransport session no longer owns active streams"))]
pub struct StreamsEndedError;

/// A read or write on a WebTransport data stream failed.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum StreamError<E> {
    /// The session stopped this direction.
    #[snafu(transparent)]
    Ended {
        /// Why the stream no longer belongs to a live session.
        source: StreamsEndedError,
    },
    /// The QUIC implementation failed locally or the connection ended.
    #[snafu(display("the QUIC stream failed"))]
    Stream {
        /// The error of the underlying stream operation.
        source: E,
    },
    /// The peer reset its direction or asked this endpoint to stop sending.
    #[snafu(display("the peer aborted the stream ({code})"))]
    Peer {
        /// The complete HTTP/3 error code, including unmapped codes.
        code: ErrorCode,
        /// The original QUIC stream error.
        source: E,
    },
}

impl<E> StreamError<E> {
    /// The error code received from the peer, if this operation observed one.
    pub fn peer_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Peer { code, .. } => Some(*code),
            _ => None,
        }
    }
    /// The peer's application code if its HTTP/3 code encodes one.
    pub fn application_code(&self) -> Option<StreamErrorCode> {
        self.peer_code().and_then(StreamErrorCode::of)
    }
    fn classify(source: E, peer: fn(&E) -> Option<ErrorCode>) -> Self {
        match peer(&source) {
            Some(code) => Self::Peer { code, source },
            None => Self::Stream { source },
        }
    }
}

/// Why a reliable reset could not be requested.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum ResetError<E> {
    /// The session already stopped the sending direction.
    #[snafu(transparent)]
    Ended {
        /// The stream owner is no longer active.
        source: StreamsEndedError,
    },
    /// The offset plus the encoded WebTransport stream header cannot fit
    /// in a QUIC variable-length integer.
    #[snafu(display("the offset and header length exceed the QUIC limit"))]
    Offset,
    /// QUIC could not honor the requested code or reliable prefix.
    #[snafu(display("the reliable reset was rejected"))]
    Stream {
        /// The refusal from QUIC.
        source: E,
    },
}
pub use shared::SharedSession;

// A data stream refers to its session without retaining the application's
// datagram handles or the CONNECT stream.
pub(crate) struct SessionAddress<S: WebTransportConnection> {
    pub(crate) connection: ConnectionHandle<S>,
    pub(crate) session: StreamId,
}

impl<S: WebTransportConnection> Clone for SessionAddress<S> {
    fn clone(&self) -> Self {
        Self {
            connection: self.connection.clone(),
            session: self.session,
        }
    }
}

struct End<E> {
    quic: E,
    waiting: Option<Waker>,
}

impl<E> End<E> {
    fn new(quic: E) -> Self {
        Self {
            quic,
            waiting: None,
        }
    }
    fn observe<R>(&mut self, cx: &Context<'_>, result: Poll<R>, wakes: &mut Wakes) -> Poll<R> {
        match result {
            Poll::Pending => match &mut self.waiting {
                Some(w) => wakes.replace(w, cx.waker()),
                None => self.waiting = Some(cx.waker().clone()),
            },
            Poll::Ready(_) => self.waits_no_more(wakes),
        }
        result
    }
    fn waits_no_more(&mut self, wakes: &mut Wakes) {
        if let Some(w) = self.waiting.take() {
            wakes.discard(w);
        }
    }
    fn wake(&mut self, wakes: &mut Wakes) {
        if let Some(w) = self.waiting.take() {
            wakes.wake(w);
        }
    }
}
struct Sending<W> {
    end: End<W>,
    header_len: VarInt,
}

/// The session's copies of the live QUIC ends. A copy interrupts a
/// blocked application on termination without reading or writing data.
/// Confirmations of previously finished writers are polled by the
/// connection driver.
pub(crate) struct ActiveStreams<Y: WtLayer<R>, R> {
    reads: BTreeMap<StreamId, Option<End<SharedRead<Y, R>>>>,
    // A registered direction with a loan in progress leaves its slot empty
    // until the synchronous poll gives the session handle back.
    writes: BTreeMap<StreamId, Option<Sending<SharedWrite<Y, R>>>>,
    until_end: Waiters,
    // A nonexclusive unidirectional end is a local connection failure.
    // Only the driver part can request closure of the entire connection.
    shared_send: Option<StreamId>,
    driver: Option<Waker>,
    detached: confirmed::Detached<SharedWrite<Y, R>>,
    wakes: Wakes,
}

impl<Y: WtLayer<R>, R> ActiveStreams<Y, R> {
    pub(crate) fn new(wakes: impl Fn() -> Wakes) -> Self {
        Self {
            wakes: wakes(),
            reads: BTreeMap::new(),
            writes: BTreeMap::new(),
            until_end: Waiters::new(wakes()),
            shared_send: None,
            driver: None,
            detached: Default::default(),
        }
    }
    fn shared_unidirectional(&mut self, stream: StreamId) {
        self.shared_send.get_or_insert(stream);
        self.wake_driver();
    }

    fn wake_driver(&mut self) {
        if let Some(driver) = self.driver.take() {
            self.wakes.wake(driver);
        }
    }

    pub(crate) fn give_wakes(&mut self, wakes: &mut Wakes) {
        wakes.collect(&mut self.wakes);
        wakes.collect(self.until_end.wakes_mut());
    }

    /// Forgets the receiving end of `stream`. Whether it was live.
    fn remove_read(&mut self, stream: StreamId) -> bool {
        let Some(slot) = self.reads.remove(&stream) else {
            return false;
        };
        if let Some(mut end) = slot {
            end.waits_no_more(&mut self.wakes);
        }
        true
    }

    /// Takes the sending end of `stream` out, which no task waits on then.
    fn remove_write(&mut self, stream: StreamId) -> Option<Sending<SharedWrite<Y, R>>> {
        let mut sending = self.writes.remove(&stream)??;
        sending.end.waits_no_more(&mut self.wakes);
        Some(sending)
    }

    /// Return the offending stream to the connection on a shared send
    /// failure. Otherwise poll only newly detached or notified writers.
    pub(crate) fn poll_connection(&mut self, cx: &mut Context<'_>) -> Option<StreamId> {
        if let Some(stream) = self.shared_send.take() {
            return Some(stream);
        }
        if let Some(driver) = &mut self.driver {
            driver.clone_from(cx.waker())
        } else {
            self.driver = Some(cx.waker().clone())
        }
        self.detached.poll(cx);
        None
    }
    pub(crate) fn established(&mut self) {
        // Until establishment only locally opened bidirectional streams
        // can have a live read half. None has polled the transport yet.
        for end in self.reads.values_mut().flatten() {
            end.wake(&mut self.wakes);
        }
    }
    pub(crate) fn end(&mut self) {
        self.detached.end();
        for mut end in core::mem::take(&mut self.reads).into_values().flatten() {
            end.quic.abort_reading(WT_SESSION_GONE);
            end.wake(&mut self.wakes);
        }
        for Sending {
            mut end,
            header_len: head,
        } in core::mem::take(&mut self.writes).into_values().flatten()
        {
            let _ = end.quic.reset_stream_at(WT_SESSION_GONE, head);
            end.wake(&mut self.wakes);
        }
        self.until_end.wake();
    }
}

enum Operation {
    Uni,
    Bi,
    UntilEnd,
}
struct Waiting<'a, S: WebTransportConnection> {
    streams: &'a SessionAddress<S>,
    kind: Operation,
    key: Registration<'a>,
}

impl<'a, S: WebTransportConnection> Waiting<'a, S> {
    fn new(streams: &'a SessionAddress<S>, kind: Operation, ticket: &'a mut Ticket) -> Self {
        Self {
            streams,
            kind,
            key: Registration::new(ticket),
        }
    }
}

impl<S: WebTransportConnection> Drop for Waiting<'_, S> {
    fn drop(&mut self) {
        if let Some(n) = self.key.take() {
            let _ = self.streams.on(|b| {
                match self.kind {
                    Operation::Uni => &mut b.uni.tasks,
                    Operation::Bi => &mut b.bi.tasks,
                    Operation::UntilEnd => &mut b.live.until_end,
                }
                .forget(Some(n));
            });
        }
    }
}

impl<S: WebTransportConnection> SessionAddress<S> {
    fn on<R>(
        &self,
        op: impl FnOnce(&mut SessionStreams<Layer<S>, Share<S>>) -> R,
    ) -> Result<R, StreamsEndedError> {
        self.with_state(|b, _| op(b))
    }
    fn with_state<R>(
        &self,
        op: impl FnOnce(&mut SessionStreams<Layer<S>, Share<S>>, bool) -> R,
    ) -> Result<R, StreamsEndedError> {
        lend_sessions(&self.connection, |loan| {
            let ConnectionLoan::Live(list_pat![sessions, _, _]) = loan else {
                return Err(StreamsEndedError);
            };
            let active = match sessions.state(self.session) {
                SessionState::Declared => false,
                SessionState::Established => true,
                SessionState::Rejected => return Err(StreamsEndedError),
            };
            Ok(op(&mut sessions.streams, active))
        })
    }
    /// Wait for the next unidirectional stream from the peer. An early
    /// arrival waits for local establishment before it can be taken.
    /// Dropping this wait leaves the stream for another caller.
    ///
    /// # Errors
    ///
    /// [`StreamsEndedError`] if the session ended or was rejected.
    pub async fn accept_unidirectional(&self) -> Result<Receive<S>, StreamsEndedError> {
        let mut ticket = Ticket::default();
        let mut waiting = Waiting::new(self, Operation::Uni, &mut ticket);
        poll_fn(|cx| {
            let ready = self.with_state(|b, ready| {
                b.uni.accept(ready, &mut waiting.key, cx.waker()).map(|s| {
                    let header = s.header;
                    self.receive(b, s.io, Some(header))
                })
            })?;
            ready.map(Ok)
        })
        .await
    }
    /// Wait for a peer-initiated bidirectional stream. Both ends are
    /// returned together when the session is established. Cancelling
    /// the wait before delivery leaves the stream available.
    ///
    /// # Errors
    ///
    /// [`StreamsEndedError`] if the session ended or was rejected.
    pub async fn accept_bidirectional(
        &self,
    ) -> Result<BidirectionalStream<Receive<S>, Send<S>>, StreamsEndedError> {
        let mut ticket = Ticket::default();
        let mut waiting = Waiting::new(self, Operation::Bi, &mut ticket);
        poll_fn(|cx| {
            let ready = self.with_state(|b, ready| {
                b.bi.accept(ready, &mut waiting.key, cx.waker())
                    .map(|stream| {
                        let header = stream.receive.header;
                        BidirectionalStream {
                            receive: self.receive(b, stream.receive.io, Some(header)),
                            send: self.send(b, stream.send, VarInt::ZERO),
                        }
                    })
            })?;
            ready.map(Ok)
        })
        .await
    }
    fn receive(
        &self,
        b: &mut SessionStreams<Layer<S>, Share<S>>,
        io: <Layer<S> as QuicLayer>::ReceiveStream,
        header: Option<StreamHeader<Meta<S>>>,
    ) -> Receive<S> {
        let io = io.into_shared();
        let id = io.stream_id();
        b.live.reads.insert(id, Some(End::new(io.clone())));
        Receive {
            streams: self.clone(),
            io,
            header,
            phase: ReadPhase::Open,
        }
    }
    fn send(
        &self,
        b: &mut SessionStreams<Layer<S>, Share<S>>,
        io: <Layer<S> as QuicLayer>::SendStream,
        head: VarInt,
    ) -> Send<S> {
        let io = io.into_shared();
        let id = io.stream_id();
        b.live.writes.insert(
            id,
            Some(Sending {
                end: End::new(io.clone()),
                header_len: head,
            }),
        );
        Send {
            streams: self.clone(),
            io,
            head,
            phase: SendPhase::Open,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadPhase {
    Open,
    End,
    Failed,
}

/// The application reader of one WebTransport data stream. Reads on
/// a locally opened stream wait for local establishment. Dropping the
/// reader early requests that the peer stop sending with application code zero.
pub struct Receive<S: WebTransportConnection> {
    streams: SessionAddress<S>,
    io: Reader<S>,
    header: Option<StreamHeader<Meta<S>>>,
    phase: ReadPhase,
}

impl<S: WebTransportConnection> Unpin for Receive<S> {}
family_receiver!(impl [S:WebTransportConnection] for Receive<S>);
impl<S: WebTransportConnection> Receive<S> {
    /// The QUIC stream identifier.
    pub fn id(&self) -> StreamId {
        self.io.stream_id()
    }
    /// The peer's stream header, preserving each field's encoded width and
    /// metadata. The reply to a locally opened stream starts with payload.
    pub fn header(&self) -> Option<&StreamHeader<Meta<S>>> {
        self.header.as_ref()
    }
    /// Stop reading and request a stop with this application code.
    /// A direction that is already closed needs no further action.
    ///
    /// # Errors
    ///
    /// [`StreamsEndedError`] if the session ended before this request.
    pub fn stop_sending(&mut self, code: StreamErrorCode) -> Result<(), StreamsEndedError> {
        if self.phase != ReadPhase::Open {
            return Ok(());
        }
        let id = self.id();
        self.streams.on(|b| {
            if b.live.remove_read(id) {
                self.io.stop_sending(code.http_code());
            }
            self.phase = ReadPhase::End;
        })
    }
}

impl<S: WebTransportConnection> Read for Receive<S> {
    type Metadata = Meta<S>;
    type Error = StreamError<quic::ReceiveError<Layer<S>>>;
    fn poll_read<'v, B: BufMut + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        out: &mut B,
    ) -> Poll<ReadResult<Self>>
    where
        Self: 'v,
    {
        host.get_pin_mut()
            .get_mut()
            .with_read(cx, !out.has_remaining_mut(), |io, cx| {
                let view = Pin::new(io).view();
                <<Reader<S> as Receiver>::Family as Read>::poll_read(core::pin::pin!(view), cx, out)
            })
    }
}

impl<S: WebTransportConnection> nitori_io::AtEnd for Receive<S>
where
    <Reader<S> as Receiver>::Family:
        nitori_io::AtEnd<RemainderError = quic::ReceiveError<Layer<S>>>,
{
    type RemainderError = StreamError<quic::ReceiveError<Layer<S>>>;

    fn poll_at_end<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<bool, Self::RemainderError>>
    where
        Self: 'v,
    {
        host.get_pin_mut()
            .get_mut()
            .with_read(cx, false, |io, cx| {
                let view = Pin::new(io).view();
                <<Reader<S> as Receiver>::Family as nitori_io::AtEnd>::poll_at_end(
                    core::pin::pin!(view),
                    cx,
                )
                .map_ok(|eof| (!eof).then_some(()))
            })
            .map_ok(|ready| ready.is_none())
    }
}

impl<S: WebTransportConnection> ReadChunk for Receive<S>
where
    <Reader<S> as Receiver>::Family: ReadChunk,
{
    type Chunk = <<Reader<S> as Receiver>::Family as ReadChunk>::Chunk;
    fn poll_read_chunk<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        max: NonZeroUsize,
    ) -> Poll<ChunkResult<Self>>
    where
        Self: 'v,
    {
        host.get_pin_mut().get_mut().with_read(cx, false, |io, cx| {
            let view = Pin::new(io).view();
            <<Reader<S> as Receiver>::Family as ReadChunk>::poll_read_chunk(
                core::pin::pin!(view),
                cx,
                max,
            )
        })
    }
}

impl<S: WebTransportConnection> Skip for Receive<S> {
    type Count = usize;
    fn poll_skip<'v, M: Min<usize, Output = usize> + Clone>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        max: M,
    ) -> Poll<Result<Option<usize>, Self::Error>>
    where
        Self: 'v,
    {
        host.get_pin_mut().get_mut().with_read(cx, false, |io, cx| {
            let view = Pin::new(io).view();
            <<Reader<S> as Receiver>::Family as Skip>::poll_skip(core::pin::pin!(view), cx, max)
        })
    }
}

impl<S: WebTransportConnection> Drop for Receive<S> {
    fn drop(&mut self) {
        let _ = self.stop_sending(StreamErrorCode::new(0));
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SendPhase {
    Open,
    Finished,
    Reset,
}

/// Confirmation of the end actually chosen by this application.
/// The end of a sending direction acknowledged by the peer's transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Commitment {
    /// The peer acknowledged all sent data and FIN.
    Fin,
    /// The peer acknowledged the reset and the required data prefix.
    Reset {
        /// The WebTransport application error code.
        code: StreamErrorCode,
        /// The number of application bytes retained, excluding the stream header.
        offset: VarInt,
    },
}

/// Why an application could not confirm the end it requested.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum AwaitCommitError<E> {
    /// The application has requested neither FIN nor a reliable reset.
    #[snafu(display("the send direction is still open"))]
    StillOpen,
    /// QUIC observed a different end, for instance a reset replacing a FIN.
    #[snafu(display("the transport acknowledged another end ({observed:?})"))]
    Replaced {
        /// The end actually acknowledged, with any reliable size measured
        /// from the start of the QUIC stream.
        observed: quic::CommittedEnd,
    },
    /// The session ended before the transport could confirm the operation.
    #[snafu(transparent)]
    Ended {
        /// The stream owner is no longer active.
        source: StreamsEndedError,
    },
    /// The transport failed while awaiting confirmation.
    #[snafu(display("the transport could not confirm the end of the stream"))]
    Stream {
        /// The transport error.
        source: E,
    },
}
// Pending confirmations on a finished direction use its existing slot.
// A reset has no live write endpoint, so only that case uses until_end.
struct Confirmation<'a, S: WebTransportConnection> {
    streams: &'a SessionAddress<S>,
    id: StreamId,
    key: Registration<'a>,
}

impl<S: WebTransportConnection> Drop for Confirmation<'_, S> {
    fn drop(&mut self) {
        let Some(key) = self.key.take() else { return };
        let _ = self.streams.on(|b| {
            if let Some(Sending { end, .. }) =
                b.live.writes.get_mut(&self.id).and_then(Option::as_mut)
            {
                // This future borrows the only WT writer exclusively.
                end.waits_no_more(&mut b.live.wakes);
            } else {
                b.live.until_end.forget(Some(key));
            }
        });
    }
}

/// The application writer of a WebTransport data stream. Dropping it
/// before [`finish`](Self::finish) or [`reset_at`](Self::reset_at) requests
/// a reset with application code zero, keeping the header reliable.
pub struct Send<S: WebTransportConnection> {
    streams: SessionAddress<S>,
    io: Writer<S>,
    head: VarInt,
    phase: SendPhase,
}

impl<S: WebTransportConnection> Unpin for Send<S> {}
family_receiver!(impl [S:WebTransportConnection] for Send<S>);
impl<S: WebTransportConnection> Send<S> {
    /// The QUIC stream identifier.
    pub fn id(&self) -> StreamId {
        self.io.stream_id()
    }
    /// Wait for QUIC to confirm the requested FIN or reliable reset.
    /// This does not imply that the peer application consumed the bytes.
    /// Cancelling this wait leaves the writer and the requested end intact.
    ///
    /// # Errors
    ///
    /// [`AwaitCommitError`] distinguishes an open direction, an unexpected
    /// end, a terminated session and an error from the transport.
    pub async fn all_data_committed(
        &mut self,
    ) -> Result<Commitment, AwaitCommitError<<Writer<S> as Committed>::Error>> {
        if self.phase == SendPhase::Open {
            return Err(AwaitCommitError::StillOpen);
        }
        let id = self.id();
        let mut ticket = Ticket::default();
        let mut waiting = Confirmation {
            streams: &self.streams,
            id,
            key: Registration::new(&mut ticket),
        };
        let observed = poll_fn(|cx| {
            self.streams
                .on(|b| {
                    let status = self.io.poll_committed(cx);
                    if let Some(Sending { end, .. }) =
                        b.live.writes.get_mut(&id).and_then(Option::as_mut)
                    {
                        let status = end.observe(cx, status, &mut b.live.wakes);
                        if status.is_ready() {
                            waiting.key.take();
                            b.live.remove_write(id);
                        } else {
                            waiting.key.arm();
                        }
                        status.map_err(|source| AwaitCommitError::Stream { source })
                    } else {
                        // An explicit reset needs no session-owned QUIC endpoint.
                        match status {
                            Poll::Ready(result) => {
                                b.live.until_end.forget(waiting.key.take());
                                Poll::Ready(
                                    result.map_err(|source| AwaitCommitError::Stream { source }),
                                )
                            }
                            Poll::Pending => {
                                b.live.until_end.wait(&mut waiting.key, cx.waker());
                                Poll::Pending
                            }
                        }
                    }
                })
                .unwrap_or_else(|_| {
                    // Retain a completed result if the session ended before the
                    // task got scheduled. A different end cannot confirm a FIN.
                    match self
                        .io
                        .poll_committed(&mut Context::from_waker(Waker::noop()))
                    {
                        Poll::Ready(Ok(observed)) => Poll::Ready(Ok(observed)),
                        _ => Poll::Ready(Err(AwaitCommitError::Ended {
                            source: StreamsEndedError,
                        })),
                    }
                })
        })
        .await?;
        match (self.phase, observed) {
            (SendPhase::Finished, quic::CommittedEnd::Fin) => Ok(Commitment::Fin),
            (
                SendPhase::Reset,
                quic::CommittedEnd::Reset {
                    code,
                    reliable_size,
                },
            ) => {
                let Some(code) = StreamErrorCode::of(code) else {
                    return Err(AwaitCommitError::Replaced { observed });
                };
                let Some(offset) = reliable_size.checked_sub(self.head) else {
                    return Err(AwaitCommitError::Replaced { observed });
                };
                Ok(Commitment::Reset { code, offset })
            }
            _ => Err(AwaitCommitError::Replaced { observed }),
        }
    }
    /// Ask QUIC to finish the sending direction. The driver can keep
    /// observing this FIN if the application drops the writer.
    ///
    /// # Errors
    ///
    /// [`StreamError`] if the session ended or the stream could not finish.
    pub fn finish(&mut self) -> Result<(), StreamError<quic::SendError<Layer<S>>>> {
        let id = self.id();
        self.streams
            .on(|b| {
                self.io
                    .finish()
                    .map_err(|source| StreamError::classify(source, Layer::<S>::stop_code))?;
                if let Some(Sending { end, .. }) =
                    b.live.writes.get_mut(&id).and_then(Option::as_mut)
                {
                    end.waits_no_more(&mut b.live.wakes);
                }
                self.phase = SendPhase::Finished;
                Ok(())
            })
            .unwrap_or(Err(StreamError::Ended {
                source: StreamsEndedError,
            }))
    }
    /// Reset with this application code while retaining the first
    /// `offset` application bytes. The writer adds the size of any
    /// WebTransport header sent in this direction.
    ///
    /// # Errors
    ///
    /// [`ResetError`] if the session ended, the resulting reliable size
    /// overflows, or QUIC refuses the reset.
    pub fn reset_at(
        &mut self,
        code: StreamErrorCode,
        offset: VarInt,
    ) -> Result<(), ResetError<quic::ResetError<Layer<S>>>> {
        let reliable =
            VarInt::new(self.head.get() + offset.get()).map_err(|_| ResetError::Offset)?;
        let id = self.id();
        self.streams
            .on(|b| {
                self.io
                    .reset_stream_at(code.http_code(), reliable)
                    .map_err(|source| ResetError::Stream { source })?;
                b.live.remove_write(id);
                self.phase = SendPhase::Reset;
                Ok(())
            })
            .unwrap_or(Err(ResetError::Ended {
                source: StreamsEndedError,
            }))
    }
}
type WriteFamily<S> = <Writer<S> as Receiver>::Family;
type WriteFailure<S, O> = <WriteFamily<S> as Write<O>>::Error;

impl<S: WebTransportConnection, O> Write<O> for Send<S>
where
    WriteFamily<S>: Write<O>,
    Layer<S>: PeerStopCode<WriteFailure<S, O>>,
{
    type Error = StreamError<WriteFailure<S, O>>;
    type Report = <WriteFamily<S> as Write<O>>::Report;
    fn poll_write<'v, B: Buf + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        input: &mut B,
        options: &O,
    ) -> Poll<WriteResult<Self, O>>
    where
        Self: 'v,
    {
        host.get_pin_mut().get_mut().with_write(cx, |io, cx| {
            let view = Pin::new(io).view();
            <WriteFamily<S> as Write<O>>::poll_write(core::pin::pin!(view), cx, input, options)
        })
    }
}

impl<S: WebTransportConnection> Drop for Send<S> {
    fn drop(&mut self) {
        match self.phase {
            SendPhase::Open => {
                // A STOP can have caused QUIC to reset already, including
                // with a different code. Either way the app has let go.
                let id = self.id();
                let _ = self.streams.on(|b| {
                    if let Some(Sending {
                        mut end,
                        header_len: head,
                    }) = b.live.remove_write(id)
                    {
                        let _ = end
                            .quic
                            .reset_stream_at(StreamErrorCode::new(0).http_code(), head);
                    }
                });
            }
            SendPhase::Finished => {
                let id = self.id();
                let _ = self.streams.on(|b| {
                    if let Some(Sending {
                        end,
                        header_len: head,
                    }) = b.live.remove_write(id)
                    {
                        b.live.detached.push(id, end.quic, head);
                        b.live.wake_driver();
                    }
                });
            }
            SendPhase::Reset => {}
        }
    }
}
