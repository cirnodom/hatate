//! Select the state of a request stream, an encoder stream and a single
//! field section together. An ordinary HTTP connection carries none of it.

use alloc::vec::Vec;
use core::ops::Range;

use super::{DecoderOrigins, DecoderOriginsOf, EntryOf, FieldRead, LineOf, Meta, StreamId};

/// The choice of input for [`DecoderOrigins::field`]. Implementations can
/// select [`WithReadSegments`] or [`RangesOnly`]. The unit implementation
/// of [`DecoderOrigins`] uses `()` to omit the callbacks altogether.
pub trait FieldCapture<E, L>: Mode<E, L> {}

/// Keep the range and metadata of each read until the fields have been
/// decoded. Every field gets the reads that overlap it.
#[derive(Clone, Copy, Debug)]
pub struct WithReadSegments;

/// Give the decoder the range of each field without keeping the reads
/// that covered it. The encoder instructions still carry their metadata.
#[derive(Clone, Copy, Debug)]
pub struct RangesOnly;

impl<E, L> FieldCapture<E, L> for WithReadSegments {}
impl<E, L> FieldCapture<E, L> for RangesOnly {}
impl FieldCapture<(), ()> for () {}

// Sealed by this module. In particular, a disabled recorder can never
// produce a non-unit origin or need an offset to do it.
pub trait Mode<E, L> {
    type Counter: Position + super::lines::ReadFields<L>;
    type ReadList<M>: Reads<M>;
    type Instructions: Cursor;
    fn insertion(f: impl FnOnce() -> E) -> E;
}

impl Mode<(), ()> for () {
    type Counter = ();
    type ReadList<M> = ();
    type Instructions = ();

    fn insertion(_: impl FnOnce()) {}
}

impl<E, L> Mode<E, L> for WithReadSegments {
    type Counter = u64;
    type ReadList<M> = Vec<FieldRead<M>>;
    type Instructions = EncoderCursor;

    fn insertion(f: impl FnOnce() -> E) -> E {
        f()
    }
}

impl<E, L> Mode<E, L> for RangesOnly {
    type Counter = u64;
    type ReadList<M> = ();
    type Instructions = EncoderCursor;

    fn insertion(f: impl FnOnce() -> E) -> E {
        f()
    }
}

type CaptureOf<C> = <DecoderOriginsOf<C> as DecoderOrigins<Meta<C>>>::Capture;
pub(crate) type CounterOf<C> = <CaptureOf<C> as Mode<EntryOf<C>, LineOf<C>>>::Counter;
pub(crate) type ReadsOf<C> = <CaptureOf<C> as Mode<EntryOf<C>, LineOf<C>>>::ReadList<Meta<C>>;
pub(crate) type EncoderOf<C> = <CaptureOf<C> as Mode<EntryOf<C>, LineOf<C>>>::Instructions;

/// Position in a request stream. Its borrowed view too is empty when
/// tracking is disabled. A chunk's size need only be queried if counted.
pub trait Position: Unpin + 'static {
    const ZERO: Self;
    type View<'a>: Unpin;
    fn view(&mut self) -> Self::View<'_>;
    fn consumed(view: &mut Self::View<'_>, count: impl FnOnce() -> usize);
    fn offset(&self) -> Option<u64>;
}

impl Position for () {
    const ZERO: Self = ();
    type View<'a> = ();

    fn view(&mut self) {}
    fn consumed(_: &mut (), _: impl FnOnce() -> usize) {}
    fn offset(&self) -> Option<u64> {
        None
    }
}

impl Position for u64 {
    const ZERO: Self = 0;
    type View<'a> = &'a mut u64;

    fn view(&mut self) -> &mut u64 {
        self
    }
    fn consumed(view: &mut &mut u64, count: impl FnOnce() -> usize) {
        // A QUIC stream cannot reach 2^62 bytes (RFC 9000 §19.8).
        **view += count() as u64;
    }
    fn offset(&self) -> Option<u64> {
        Some(*self)
    }
}

pub struct Span {
    pub stream: StreamId,
    pub range: Range<u64>,
}

pub struct EncoderCursor {
    stream: StreamId,
    position: u64,
}

/// Count the initial type and every instruction, capacity changes included.
pub trait Cursor: Sized + 'static {
    fn start(id: impl FnOnce() -> StreamId) -> Self;
    fn take(&mut self, len: impl FnOnce() -> u64) -> Option<Span>;
}

impl Cursor for () {
    fn start(_: impl FnOnce() -> StreamId) {}
    fn take(&mut self, _: impl FnOnce() -> u64) -> Option<Span> {
        None
    }
}

impl Cursor for EncoderCursor {
    fn start(id: impl FnOnce() -> StreamId) -> Self {
        Self {
            stream: id(),
            position: 0,
        }
    }
    fn take(&mut self, len: impl FnOnce() -> u64) -> Option<Span> {
        let start = self.position;
        self.position += len();
        Some(Span {
            stream: self.stream,
            range: start..self.position,
        })
    }
}

/// The payload lends its source only once it has been consumed. Record
/// offsets relative to the compressed lines until the end is known.
pub trait Reads<M>: Default {
    fn observe(&mut self, end: usize, count: usize, metadata: M);
    fn absolute(&mut self, start: u64);
    fn marks(&self) -> Option<&[FieldRead<M>]>;
}

impl<M> Reads<M> for () {
    fn observe(&mut self, _: usize, _: usize, _: M) {}
    fn absolute(&mut self, _: u64) {}
    fn marks(&self) -> Option<&[FieldRead<M>]> {
        None
    }
}

impl<M> Reads<M> for Vec<FieldRead<M>> {
    fn observe(&mut self, end: usize, count: usize, metadata: M) {
        self.push(FieldRead {
            range: (end - count) as u64..end as u64,
            metadata,
        });
    }
    fn absolute(&mut self, start: u64) {
        for mark in self {
            mark.range.start += start;
            mark.range.end += start;
        }
    }
    fn marks(&self) -> Option<&[FieldRead<M>]> {
        Some(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LayerChoices, test_support::MemoryLayer};

    #[test]
    fn default_connection_omits_recording_state_and_measurements() {
        type Choices = LayerChoices<MemoryLayer>;
        assert_eq!(size_of::<CounterOf<Choices>>(), 0);
        assert_eq!(size_of::<<CounterOf<Choices> as Position>::View<'_>>(), 0);
        assert_eq!(size_of::<EncoderOf<Choices>>(), 0);
        assert_eq!(size_of::<ReadsOf<Choices>>(), 0);

        fn disabled<P: Position, C: Cursor>() {
            let mut position = P::ZERO;
            P::consumed(&mut position.view(), || panic!("measured a chunk"));
            assert_eq!(position.offset(), None);
            let mut encoder = C::start(|| panic!("queried the encoder stream ID"));
            assert!(encoder.take(|| panic!("measured an instruction")).is_none());
        }
        disabled::<CounterOf<Choices>, EncoderOf<Choices>>();
    }

    #[test]
    fn ranges_only_keeps_no_list_even_for_nonempty_metadata() {
        type Marks = <RangesOnly as Mode<u64, u64>>::ReadList<Vec<u8>>;
        assert_eq!(size_of::<Marks>(), 0);
    }
}
