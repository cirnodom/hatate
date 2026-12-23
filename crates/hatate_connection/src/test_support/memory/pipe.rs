//! The pipes of the in-memory streams: what one end writes and the other
//! reads, and the two ends of a stream.
mod prefix;
pub use prefix::MemoryPrefixError;
use prefix::Prefix;

use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use core::{
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use std::sync::{Mutex, MutexGuard};

use bytes::{BufMut, Bytes};
use hatate_wire::error_code::{ErrorCode, ErrorCodeOf};
use nitori_call::family_receiver;
use nitori_io::{ChunkSegment, Read, ReadChunk, ReadSegment, Skip, Write, WriteSegment};
use sakuya_var_int::VarInt;
use snafu::Snafu;

use crate::quic::{
    IntoSharedReceiveStream, IntoSharedSendStream, ReceiveStream, ResetStreamAt, SendStream,
    StreamId,
};
use nitori_sync::IsExclusive;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum End {
    #[default]
    Open,
    Finished,
    Reset(ErrorCode),
    Reliable {
        code: ErrorCode,
        final_size: VarInt,
        size: VarInt,
    },
}

/// A reliable reset the in-memory transport refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum MemoryResetError {
    /// The end has already been acknowledged.
    Committed,
    /// The connection is closed.
    Closed,
    /// An ordinary reset is already in effect.
    OrdinaryReset,
    /// A prior reset used another application code.
    CodeChanged,
    /// A prior reset kept fewer bytes.
    Increased,
    /// The reset would discard part of the mandatory opening prefix.
    BelowPrefix,
    /// The reliable prefix exceeds the bytes sent.
    PastFinalSize,
    /// The stream length exceeds the QUIC offset range.
    FinalSizeOverflow,
}

struct WriteBudget {
    left: usize,
    waiting: Option<Waker>,
}

/// A pipe: the bytes one end writes and the other reads.
#[derive(Default)]
pub(super) struct Pipe {
    pub(super) data: VecDeque<u8>,
    pub(super) end: End,
    consumed: u64,
    /// An artificial receive allowance, independent of local write budget.
    /// This is the smaller of the two limits for this one test direction.
    delivery_limit: Option<VarInt>,
    prefix: Prefix,
    /// Chosen by the responder before HTTP/3 knows the stream kind.
    pub(super) reset_reply_on_stop: bool,
    // Rejection applies to the sending side even without a write limit.
    sender: usize,
    rejected: bool,
    budget: Option<WriteBudget>,
    pub(super) reader: Option<Waker>,
    /// The code the reading end stopped the stream with.
    pub(super) stopped: Option<ErrorCode>,
    /// The code the transport failed the reading end with.
    pub(super) transport_failure: Option<ErrorCode>,
    /// The layer was closed: the stream is gone with it.
    pub(super) layer_closed: bool,
    acknowledged: bool,
    observations: usize,
    // Observe the lifetime of sending handles without holding one open.
    senders: alloc::sync::Weak<()>,
    wake_during_poll: bool,
    observer: Option<Waker>,
}

impl Pipe {
    pub(super) fn stop(&mut self, code: ErrorCode) {
        if let Some(floor) = self
            .prefix
            .floor()
            .or_else(|| self.reset_reply_on_stop.then_some(VarInt::ZERO))
        {
            let first = *self.stopped.get_or_insert(code);
            if !self.acknowledged && matches!(self.end, End::Open | End::Finished) {
                let _ = self.reset_at(first, floor);
            }
        } else {
            self.stopped.get_or_insert(code);
        }
        self.wake_writers();
    }

    /// The portion of the queued bytes visible to the receiver.
    fn deliverable(&self) -> usize {
        let Some(limit) = self.delivery_limit else {
            return self.data.len();
        };
        let available = limit.get().saturating_sub(self.consumed);
        self.data
            .len()
            .min(usize::try_from(available).unwrap_or(usize::MAX))
    }
    fn visible_end(&self) -> End {
        if self.prefix.pending() {
            return End::Open;
        }
        if let (Some(limit), Some(size)) = (self.delivery_limit, self.final_size())
            && size > limit
        {
            End::Open
        } else {
            self.end
        }
    }

    /// What a read of the stream meets, if it cannot go on.
    pub(super) fn read_failure(&self) -> Option<MemoryReadError> {
        if self.layer_closed {
            return Some(MemoryReadError::LayerClosed);
        }
        if let Some(code) = self.transport_failure {
            return Some(MemoryReadError::TransportFailed { code });
        }
        match self.visible_end() {
            End::Reset(code) => Some(MemoryReadError::Reset { code }),
            End::Reliable { code, .. } if self.data.is_empty() => {
                Some(MemoryReadError::Reset { code })
            }
            _ => None,
        }
    }

    pub(super) fn new(sender: usize) -> Self {
        Self {
            sender,
            ..Self::default()
        }
    }

    pub(super) fn limit_write(&mut self, left: usize) {
        self.budget = Some(WriteBudget {
            left,
            waiting: None,
        });
    }

    pub(super) fn reject_writer(&mut self, sender: usize) {
        if self.sender != sender || self.acknowledged {
            return;
        }
        self.rejected = true;
        if self.prefix.pending() {
            self.layer_closed = true;
            self.wake_reader();
        }
        self.wake_writers();
    }

    pub(super) fn wake_writers(&mut self) {
        if let Some(w) = self.observer.take() {
            w.wake();
        }
        if let Some(budget) = &mut self.budget
            && let Some(waker) = budget.waiting.take()
        {
            waker.wake();
        }
    }

    fn write_layer_ended(&self) -> bool {
        self.layer_closed || self.rejected
    }

    fn writable(&self) -> Result<(), MemoryWriteError> {
        if self.write_layer_ended() {
            return Err(MemoryWriteError::LayerClosed);
        }
        if let Some(code) = self.stopped {
            return Err(MemoryWriteError::Stopped { code });
        }
        match self.end {
            End::Finished => Err(MemoryWriteError::Finished),
            End::Reset(code) | End::Reliable { code, .. } => Err(MemoryWriteError::Reset { code }),
            End::Open => Ok(()),
        }
    }

    fn take(&mut self, count: usize) -> alloc::collections::vec_deque::Drain<'_, u8> {
        self.consumed += count as u64;
        self.data.drain(..count)
    }

    fn reset_code(&self) -> Option<ErrorCode> {
        match self.end {
            End::Reset(code) | End::Reliable { code, .. } => Some(code),
            _ => None,
        }
    }

    fn reliable_size(&self) -> Option<VarInt> {
        match self.end {
            End::Reliable { size, .. } => Some(size),
            _ => None,
        }
    }

    // The sender has committed the entire submitted prefix to this stream
    // even when the transport cannot put any of it in the send queue yet.
    fn submitted(&self) -> Option<VarInt> {
        if self.prefix.pending() {
            return self.prefix.floor();
        }
        self.consumed
            .checked_add(self.data.len() as u64)
            .and_then(|n| VarInt::new(n).ok())
    }

    fn final_size(&self) -> Option<VarInt> {
        match self.end {
            End::Reliable { final_size, .. } => Some(final_size),
            End::Open => None,
            End::Finished | End::Reset(_) => self.submitted(),
        }
    }

    fn reset_at(&mut self, code: ErrorCode, size: VarInt) -> Result<(), MemoryResetError> {
        if self.write_layer_ended() {
            return Err(MemoryResetError::Closed);
        }
        if self.acknowledged {
            return Err(MemoryResetError::Committed);
        }
        let final_size = match self.end {
            End::Open | End::Finished => self
                .submitted()
                .ok_or(MemoryResetError::FinalSizeOverflow)?,
            End::Reset(_) => return Err(MemoryResetError::OrdinaryReset),
            End::Reliable {
                code: old,
                final_size,
                size: current,
            } => {
                if code != old {
                    return Err(MemoryResetError::CodeChanged);
                }
                if size == current {
                    return Ok(());
                }
                if size > current {
                    return Err(MemoryResetError::Increased);
                }
                final_size
            }
        };
        if self.prefix.floor().is_some_and(|floor| size < floor) {
            return Err(MemoryResetError::BelowPrefix);
        }
        if size > final_size {
            return Err(MemoryResetError::PastFinalSize);
        }
        // An unsent opening prefix is kept separately. The floor check
        // above means the reset can truncate only the ordinary queue.
        let keep = size.get().saturating_sub(self.consumed);
        self.data
            .truncate(usize::try_from(keep).expect("remaining prefix fits the queue"));
        self.end = End::Reliable {
            code,
            final_size,
            size,
        };
        self.wake_reader();
        self.wake_writers();
        Ok(())
    }

    pub(super) fn wake_reader(&mut self) {
        if self.prefix.pending() && !self.layer_closed && self.transport_failure.is_none() {
            return;
        }
        if let Some(waker) = self.reader.take() {
            waker.wake();
        }
    }
}

pub(super) type SharedPipe = Arc<Mutex<Pipe>>;

pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Why a [`MemoryReceiveStream`] reads no more.
///
/// A reset by the peer is not a failure of the transport, so it has no code
/// of the kind [`ErrorCodeOf`] gives; the peer's own code is in the variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum MemoryReadError {
    /// The peer reset the stream (RESET_STREAM) with its application code.
    #[snafu(display("the peer reset the stream ({code})"))]
    Reset {
        /// The code of the peer.
        code: ErrorCode,
    },
    /// The transport failed the stream with the code it names.
    #[snafu(display("the transport failed the stream ({code})"))]
    TransportFailed {
        /// The code of the failure.
        code: ErrorCode,
    },
    /// The connection was closed, and the stream with it.
    #[snafu(display("the connection was closed"))]
    LayerClosed,
}

impl ErrorCodeOf<ErrorCode> for MemoryReadError {
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Reset { .. } | Self::LayerClosed => None,
            Self::TransportFailed { code } => Some(*code),
        }
    }
}

/// Why a [`MemorySendStream`] writes no more.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum MemoryWriteError {
    /// The local sending direction was finished.
    Finished,
    /// A local handle reset the sending direction.
    Reset {
        /// The code of the first reset.
        code: ErrorCode,
    },
    /// The peer stopped the stream (STOP_SENDING) with its application code.
    #[snafu(display("the peer stopped the stream ({code})"))]
    Stopped {
        /// The code of the peer.
        code: ErrorCode,
    },
    /// The connection was closed, and the stream with it.
    #[snafu(display("the connection was closed"))]
    LayerClosed,
}

/// The receiving end of an in-memory stream.
#[derive(Clone)]
pub struct MemoryReceiveStream {
    pub(super) id: StreamId,
    pub(super) pipe: SharedPipe,
    // Only copies of this end can operate its direction. The peer
    // shares the pipe but has a separate ownership token.
    owners: Arc<()>,
}

impl MemoryReceiveStream {
    pub(super) fn new(id: StreamId, pipe: SharedPipe) -> Self {
        Self {
            id,
            pipe,
            owners: Arc::new(()),
        }
    }
}

impl IsExclusive for MemoryReceiveStream {
    fn is_exclusive(&self) -> bool {
        Arc::strong_count(&self.owners) == 1
    }
}

impl core::fmt::Debug for MemoryReceiveStream {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MemoryReceiveStream")
            .field("id", &self.id)
            .finish()
    }
}

family_receiver!(impl [] for MemoryReceiveStream);

impl nitori_io::AtEnd for MemoryReceiveStream {
    type RemainderError = MemoryReadError;

    fn poll_at_end<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<bool, Self::RemainderError>>
    where
        Self: 'v,
    {
        let this = host.get_pin_mut().get_mut();
        let mut pipe = lock(&this.pipe);
        if let Some(error) = pipe.read_failure() {
            return Poll::Ready(Err(error));
        }
        if pipe.deliverable() > 0 {
            return Poll::Ready(Ok(false));
        }
        if pipe.visible_end() == End::Finished {
            return Poll::Ready(Ok(true));
        }
        pipe.reader = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl Read for MemoryReceiveStream {
    type Error = MemoryReadError;
    type Metadata = ();

    fn poll_read<'visit, B: BufMut + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        destination: &mut B,
    ) -> Poll<Result<Option<ReadSegment<()>>, MemoryReadError>>
    where
        Self: 'visit,
    {
        let this = host.get_pin_mut().get_mut();
        let mut pipe = lock(&this.pipe);
        if let Some(error) = pipe.read_failure() {
            return Poll::Ready(Err(error));
        }
        if pipe.deliverable() == 0 && destination.has_remaining_mut() {
            if pipe.visible_end() == End::Finished {
                return Poll::Ready(Ok(None));
            }
            pipe.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let count = pipe.deliverable().min(destination.remaining_mut());
        for byte in pipe.take(count) {
            destination.put_u8(byte);
        }
        Poll::Ready(Ok(NonZeroUsize::new(count).map(|count| ReadSegment {
            count,
            metadata: (),
        })))
    }
}

impl ReadChunk for MemoryReceiveStream {
    type Chunk = Bytes;

    fn poll_read_chunk<'visit>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<Result<Option<ChunkSegment<Bytes, ()>>, MemoryReadError>>
    where
        Self: 'visit,
    {
        let this = host.get_pin_mut().get_mut();
        let mut pipe = lock(&this.pipe);
        if let Some(error) = pipe.read_failure() {
            return Poll::Ready(Err(error));
        }
        if pipe.deliverable() == 0 {
            if pipe.visible_end() == End::Finished {
                return Poll::Ready(Ok(None));
            }
            pipe.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let count = pipe.deliverable().min(maximum.get());
        let chunk: Vec<u8> = pipe.take(count).collect();
        Poll::Ready(Ok(Some(ChunkSegment {
            chunk: Bytes::from(chunk),
            metadata: (),
        })))
    }
}

impl Skip for MemoryReceiveStream {
    type Count = usize;

    fn poll_skip<'visit, M: nitori_io::Min<usize, Output = usize> + Clone>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        maximum: M,
    ) -> Poll<Result<Option<usize>, MemoryReadError>>
    where
        Self: 'visit,
    {
        let this = host.get_pin_mut().get_mut();
        let mut pipe = lock(&this.pipe);
        if let Some(error) = pipe.read_failure() {
            return Poll::Ready(Err(error));
        }
        let allowed = nitori_io::Min::min(maximum, usize::MAX);
        if allowed != 0 && pipe.deliverable() == 0 {
            if pipe.visible_end() == End::Finished {
                return Poll::Ready(Ok(None));
            }
            pipe.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let count = allowed.min(pipe.deliverable());
        pipe.take(count);
        Poll::Ready(Ok(Some(count)))
    }
}

impl ReceiveStream for MemoryReceiveStream {
    fn stream_id(&self) -> StreamId {
        self.id
    }

    fn stop_sending(&mut self, code: ErrorCode) {
        lock(&self.pipe).stop(code);
    }
}

impl IntoSharedReceiveStream for MemoryReceiveStream {
    type Shared = Self;
    fn into_shared(self) -> Self {
        self
    }
}

impl MemoryReceiveStream {
    /// Grant more writes to this stream's sender. Once the entire pending
    /// prefix fits, it enters the queue before any further payload write.
    /// An unlimited stream remains unlimited.
    pub fn grant_write(&self, extra: usize) {
        let mut pipe = lock(&self.pipe);
        if let Some(budget) = &mut pipe.budget
            && extra != 0
        {
            budget.left = budget.left.saturating_add(extra);
            let reader = pipe.flush_prefix();
            let writer = if pipe.prefix.pending() {
                None
            } else {
                pipe.budget
                    .as_mut()
                    .filter(|b| b.left != 0)
                    .and_then(|b| b.waiting.take())
            };
            drop(pipe);
            if let Some(w) = reader {
                w.wake();
            }
            if let Some(w) = writer {
                w.wake();
            }
        }
    }

    /// Configure an initial delivery limit on a fresh direction or grant more.
    pub fn allow_delivery_to(&self, limit: VarInt) {
        let mut pipe = lock(&self.pipe);
        if pipe.delivery_limit.is_some_and(|old| old >= limit) {
            return;
        }
        assert!(limit.get() >= pipe.consumed);
        pipe.delivery_limit = Some(limit);
        let wake = if pipe.deliverable() != 0 || pipe.visible_end() != End::Open {
            pipe.reader.take()
        } else {
            None
        };
        drop(pipe);
        if let Some(w) = wake {
            w.wake();
        }
    }

    /// Takes the bytes that have arrived, without waiting.
    pub fn read_available(&self) -> Vec<u8> {
        let mut pipe = lock(&self.pipe);
        let count = pipe.deliverable();
        pipe.take(count).collect()
    }

    /// The code the reading end stopped the stream with, if it did.
    pub fn stopped(&self) -> Option<ErrorCode> {
        lock(&self.pipe).stopped
    }

    /// The code of the ordinary or reliable reset, if any.
    pub fn reset_code(&self) -> Option<ErrorCode> {
        let pipe = lock(&self.pipe);
        if pipe.visible_end() == End::Open {
            None
        } else {
            pipe.reset_code()
        }
    }

    /// The current reliable prefix, if RESET_STREAM_AT was accepted.
    pub fn reliable_size(&self) -> Option<VarInt> {
        let pipe = lock(&self.pipe);
        if pipe.visible_end() == End::Open {
            None
        } else {
            pipe.reliable_size()
        }
    }

    /// The original stream size at FIN or reset, before any truncation.
    pub fn final_size(&self) -> Option<VarInt> {
        let pipe = lock(&self.pipe);
        if pipe.visible_end() == End::Open {
            None
        } else {
            pipe.final_size()
        }
    }

    /// Whether the sending end finished the stream.
    pub fn finished(&self) -> bool {
        lock(&self.pipe).visible_end() == End::Finished
    }
}

/// The sending end of an in-memory stream.
#[derive(Clone)]
pub struct MemorySendStream {
    pub(super) id: StreamId,
    pub(super) pipe: SharedPipe,
    // Only copies of this end can operate its direction. The peer
    // shares the pipe but has a separate ownership token.
    owners: Arc<()>,
}

impl MemorySendStream {
    pub(super) fn new(id: StreamId, pipe: SharedPipe) -> Self {
        let owners = Arc::new(());
        lock(&pipe).senders = Arc::downgrade(&owners);
        Self { id, pipe, owners }
    }
}

impl IsExclusive for MemorySendStream {
    fn is_exclusive(&self) -> bool {
        Arc::strong_count(&self.owners) == 1
    }
}

impl core::fmt::Debug for MemorySendStream {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MemorySendStream")
            .field("id", &self.id)
            .finish()
    }
}

family_receiver!(impl [] for MemorySendStream);

impl Write<()> for MemorySendStream {
    type Error = MemoryWriteError;
    type Report = ();

    fn poll_write<'visit, B: bytes::Buf + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        input: &mut B,
        _: &(),
    ) -> Poll<Result<Option<WriteSegment<()>>, MemoryWriteError>>
    where
        Self: 'visit,
    {
        let this = host.get_pin_mut().get_mut();
        let count = input.remaining();
        if count == 0 {
            return Poll::Ready(Ok(None));
        }
        let mut pipe = lock(&this.pipe);
        pipe.writable()?;
        let Some(count) = pipe.write_allowance(cx, count) else {
            return Poll::Pending;
        };
        if let Some(budget) = &mut pipe.budget {
            budget.left -= count;
        }
        let mut left = count;
        while left != 0 {
            let chunk = input.chunk();
            let length = chunk.len().min(left);
            pipe.data.extend(&chunk[..length]);
            input.advance(length);
            left -= length;
        }
        pipe.wake_reader();
        let count = NonZeroUsize::new(count).expect("nonempty write with available credit");
        Poll::Ready(Ok(Some(WriteSegment { count, report: () })))
    }
}

impl SendStream for MemorySendStream {
    fn stream_id(&self) -> StreamId {
        self.id
    }

    fn finish(&mut self) -> Result<(), MemoryWriteError> {
        let mut pipe = lock(&self.pipe);
        pipe.writable()?;
        pipe.end = End::Finished;
        pipe.wake_reader();
        pipe.wake_writers();
        Ok(())
    }

    fn reset(&mut self, code: ErrorCode) {
        let mut pipe = lock(&self.pipe);
        if pipe.acknowledged {
            return;
        }
        if !matches!(pipe.end, End::Open | End::Finished) {
            return;
        }
        if let Some(floor) = pipe.prefix.floor() {
            let _ = pipe.reset_at(code, floor);
            return;
        }
        pipe.end = End::Reset(code);
        pipe.wake_reader();
        pipe.wake_writers();
    }
}

impl IntoSharedSendStream for MemorySendStream {
    type Shared = Self;
    fn into_shared(self) -> Self {
        self
    }
}

impl ResetStreamAt for MemorySendStream {
    type ResetError = MemoryResetError;
    fn reset_stream_at(
        &mut self,
        code: ErrorCode,
        reliable_size: VarInt,
    ) -> Result<(), Self::ResetError> {
        lock(&self.pipe).reset_at(code, reliable_size)
    }
}

impl MemorySendStream {
    /// The code of the ordinary or reliable reset, if any.
    pub fn reset_code(&self) -> Option<ErrorCode> {
        lock(&self.pipe).reset_code()
    }

    /// The current reliable prefix, if RESET_STREAM_AT was accepted.
    pub fn reliable_size(&self) -> Option<VarInt> {
        lock(&self.pipe).reliable_size()
    }

    /// The original stream size at FIN or reset, before any truncation.
    pub fn final_size(&self) -> Option<VarInt> {
        lock(&self.pipe).final_size()
    }

    /// Writes `bytes` to the stream without waiting, as the peer plays it in
    /// a test.
    pub fn write(&self, bytes: &[u8]) {
        let mut pipe = lock(&self.pipe);
        if pipe.end != End::Open || pipe.prefix.pending() {
            return;
        }
        pipe.data.extend(bytes);
        if let Some(waker) = pipe.reader.take() {
            waker.wake();
        }
    }

    /// Has the transport fail the reading end of the stream with `code`:
    /// a read fails with [`MemoryReadError::TransportFailed`].
    pub fn fail_transport(&self, code: ErrorCode) {
        let mut pipe = lock(&self.pipe);
        pipe.transport_failure = Some(code);
        pipe.wake_reader();
    }

    /// Ends the stream without waiting, as the peer plays it in a test: the
    /// reading end reads to its end. [`SendStream::finish`] does the same
    /// from the end a connection holds, and fails once the stream is
    /// stopped.
    pub fn end(&self) {
        let mut pipe = lock(&self.pipe);
        if pipe.end != End::Open {
            return;
        }
        pipe.end = End::Finished;
        pipe.wake_reader();
        pipe.wake_writers();
    }

    /// The code the reading end stopped the stream with, if it did.
    pub fn stopped(&self) -> Option<ErrorCode> {
        lock(&self.pipe).stopped
    }
}

impl MemoryReceiveStream {
    /// Set the initial write budget for the server's response on this request.
    pub fn limit_new_response(&self, bytes: usize) {
        assert_eq!(self.id.get().get() % 4, 0);
        lock(&self.pipe).limit_write(bytes);
    }
    /// Number of surviving handles on the opposite sending end of this
    /// direction. The transport's pending data does not count as a handle.
    pub fn sending_handles(&self) -> usize {
        lock(&self.pipe).senders.strong_count()
    }

    /// How often the sender polled for acknowledgement.
    pub fn observations(&self) -> usize {
        lock(&self.pipe).observations
    }
    /// Request a wake during the next acknowledgement poll.
    pub fn wake_while_polling(&self) {
        lock(&self.pipe).wake_during_poll = true;
    }
    /// The waker currently registered for acknowledgement.
    pub fn commit_waker(&self) -> Option<Waker> {
        lock(&self.pipe).observer.clone()
    }
    /// The transport acknowledged the named reset plus its entire prefix.
    pub fn acknowledge_reset(&self, applies_to: VarInt) -> bool {
        let mut state = lock(&self.pipe);
        if state.write_layer_ended()
            || !matches!(state.visible_end(),End::Reliable{size,..} if size==applies_to)
        {
            return false;
        }
        state.acknowledged = true;
        let notify = state.observer.take();
        drop(state);
        if let Some(w) = notify {
            w.wake();
        }
        true
    }
    /// Acknowledge all bytes and FIN independently of reads.
    pub fn acknowledge_fin(&self) -> bool {
        let mut state = lock(&self.pipe);
        if state.visible_end() != End::Finished || state.write_layer_ended() {
            return false;
        }
        state.acknowledged = true;
        let notify = state.observer.take();
        drop(state);
        if let Some(w) = notify {
            w.wake();
        }
        true
    }
}
impl crate::quic::Committed for MemorySendStream {
    type Error = MemoryWriteError;
    fn poll_committed(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<crate::quic::CommittedEnd, Self::Error>> {
        use crate::quic::CommittedEnd;
        let mut state = lock(&self.pipe);
        state.observations += 1;
        if core::mem::take(&mut state.wake_during_poll) {
            cx.waker().wake_by_ref();
        }
        match state.end {
            End::Finished if state.acknowledged => return Poll::Ready(Ok(CommittedEnd::Fin)),
            End::Reliable { code, size, .. } if state.acknowledged => {
                return Poll::Ready(Ok(CommittedEnd::Reset {
                    code,
                    reliable_size: size,
                }));
            }
            End::Reset(code) => return Poll::Ready(Err(MemoryWriteError::Reset { code })),
            _ => {}
        }
        if state.write_layer_ended() {
            return Poll::Ready(Err(MemoryWriteError::LayerClosed));
        }
        if let Some(registered) = &mut state.observer {
            registered.clone_from(cx.waker());
        } else {
            state.observer = Some(cx.waker().clone());
        }
        Poll::Pending
    }
}

impl MemorySendStream {
    /// A loan for the test adapter. The lock protects only this direction.
    pub fn poll_test_loan<T, A, F>(
        &mut self,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        fill: F,
    ) -> Poll<nitori_io::WriteLentResult<Self, (), T, A>>
    where
        F: for<'b> FnOnce(
            &mut nitori_io::LentBuffer<&'b mut [u8]>,
        ) -> Result<nitori_io::Filled<T, ()>, A>,
    {
        use nitori_io::{Filled, LentBuffer, LentOutcome, LentSegment};
        let mut pipe = lock(&self.pipe);
        pipe.writable()?;
        let mut storage = [0u8; 8];
        let Some(n) = pipe.write_allowance(cx, wanted.get().min(storage.len())) else {
            return Poll::Pending;
        };
        let granted = NonZeroUsize::new(n).expect("positive quota");
        let mut lent = LentBuffer::new(&mut storage[..n], granted).expect("exact grant");
        let outcome = match fill(&mut lent) {
            Err(value) => LentOutcome::GaveUp(value),
            Ok(Filled { value, options: () }) => {
                if let Some(count) = NonZeroUsize::new(lent.filled()) {
                    if let Some(budget) = &mut pipe.budget {
                        budget.left -= count.get();
                    }
                    pipe.data.extend(&storage[..count.get()]);
                    pipe.wake_reader();
                    LentOutcome::Kept(LentSegment {
                        count,
                        report: (),
                        value,
                    })
                } else {
                    LentOutcome::NotKept(value)
                }
            }
        };
        Poll::Ready(Ok(Some(outcome)))
    }
}
