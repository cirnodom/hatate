//! The origins a QPACK decoder keeps for its dynamic entries and the
//! fields it reads. The HTTP interpretation and the choice of how to
//! collect the fields belong to the reader.

use alloc::vec::Vec;
use core::ops::Range;

use bytes::Bytes;
use hatate_qpack::{
    encoder_instruction::EncoderInstruction, field_line::FieldLine, section::AbsoluteIndex,
};

use crate::{
    DecoderOriginsOf, LayerOf,
    quic::{Metadata, StreamId},
};

mod capture;
mod lines;
pub(crate) use capture::{CounterOf, Cursor, EncoderOf, Mode, Position, Reads, ReadsOf, Span};
pub use capture::{FieldCapture, RangesOnly, WithReadSegments};
pub(crate) use lines::{Line, ReadFields, WireSource};

/// How a connection's decoder attributes an insertion and a field line to
/// their sources. `M` is the metadata of reads on the QUIC layer.
///
/// The decoder takes one object from [`QpackConfig::decoder_origins`](crate::QpackConfig::decoder_origins)
/// when the connection starts. For example, it can keep a table of
/// instructions with a shared storage budget, returning just a key for each
/// entry. A field can carry a summary or a separately owned record that
/// outlives the table. The unit implementation records nothing.
///
/// The methods run synchronously while the connection is borrowed. They
/// must not reenter that connection. Their results do not change the
/// protocol's table capacity or the validity of a section. A recorder
/// with a storage limit can represent omissions in its own output types.
///
/// # Example
///
/// Count the duplicates along the chain of dynamic references. This keeps
/// one count per entry. An exact history would also need the location of
/// each instruction, available from [`Insertion`].
///
/// ```
/// use hatate_connection::{DecodedField, DecoderOrigins, Insertion, RangesOnly,
///                         ReceivedFieldLine};
/// use hatate_qpack::encoder_instruction::EncoderInstruction;
///
/// struct Counts;
///
/// impl<M> DecoderOrigins<M> for Counts {
///     type Entry = u64;
///     type Line = Option<u64>;
///     type Capture = RangesOnly;
///
///     fn insert<S: AsRef<[u8]>>(&mut self, input: Insertion<'_, S, M, u64>) -> u64 {
///         let prior = input.reference.map_or(0, |source| *source.entry);
///         prior + u64::from(matches!(input.instruction, EncoderInstruction::Duplicate(_)))
///     }
///
///     fn field(&mut self, input: DecodedField<'_, M, u64>) -> Option<u64> {
///         input.reference.map(|source| *source.entry)
///     }
/// }
///
/// // A builder can select this as BuildHeaders::Line to keep just the count.
/// struct Count(Option<u64>);
///
/// impl From<ReceivedFieldLine<Option<u64>>> for Count {
///     fn from(field: ReceivedFieldLine<Option<u64>>) -> Self {
///         Self(field.origin)
///     }
/// }
/// ```
pub trait DecoderOrigins<M> {
    /// The additional information stored with each dynamic entry until
    /// its eviction. The decoder never needs to clone it.
    type Entry: 'static;

    /// What the reader receives with one ordinary field or pseudo-header
    /// (see [`ReceivedFieldLine`](crate::ReceivedFieldLine) and
    /// [`ReceivedStart`](crate::ReceivedStart)).
    type Line;

    /// Whether to keep the individual reads of the compressed lines until
    /// they can be attributed to fields. Defaults to [`WithReadSegments`].
    type Capture: FieldCapture<Self::Entry, Self::Line> = WithReadSegments;

    /// Records an insertion or duplicate after the decoder checked its
    /// references and size, before the insertion can evict its source.
    /// A capacity update does not insert an entry.
    fn insert<S: AsRef<[u8]>>(&mut self, input: Insertion<'_, S, M, Self::Entry>) -> Self::Entry;

    /// Records a field as QPACK decodes it, before HTTP validation.
    /// A later field can still make the whole section invalid.
    fn field(&mut self, input: DecodedField<'_, M, Self::Entry>) -> Self::Line;
}

impl<M> DecoderOrigins<M> for () {
    type Entry = ();
    type Line = ();
    type Capture = ();

    fn insert<S: AsRef<[u8]>>(&mut self, _: Insertion<'_, S, M, ()>) {}

    fn field(&mut self, _: DecodedField<'_, M, ()>) {}
}

/// The origin attached to a dynamic entry used by an encoder instruction
/// or a field line. Only a name may have been used.
#[derive(Debug)]
pub struct ReferencedEntry<'a, E> {
    /// The absolute index the decoder resolved.
    pub index: AbsoluteIndex,
    /// The information returned when the decoder inserted that entry.
    pub entry: &'a E,
}

/// One entry about to be inserted in the QPACK decoder's dynamic table.
#[derive(Debug)]
pub struct Insertion<'a, S, M, E> {
    /// The peer's encoder stream.
    pub stream: StreamId,
    /// The instruction's octets from the start of that stream, including
    /// the stream type in the offset and excluding the upper bound.
    pub range: Range<u64>,
    /// The absolute index assigned to the new entry.
    pub index: AbsoluteIndex,
    /// The decoded instruction with each field's metadata. Its literal
    /// octets can be viewed through [`AsRef`].
    pub instruction: &'a EncoderInstruction<S, Vec<u8>, M>,
    /// The source of a duplicate or of a dynamic name reference. A
    /// literal name or a static name reference has no dynamic source.
    pub reference: Option<ReferencedEntry<'a, E>>,
}

/// One successful read of compressed field lines. A read may span more
/// than one field, and a field may span more than one read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldRead<M> {
    /// All the octets of the read, from the start of the request stream.
    pub range: Range<u64>,
    /// The metadata of the whole read, without splitting it at field
    /// boundaries.
    pub metadata: M,
}

/// The sources of one field as it was decoded, including pseudo-headers.
/// The request stream offsets are independent of those on the encoder
/// stream.
#[derive(Debug)]
pub struct DecodedField<'a, M, E> {
    /// The request stream carrying the field section.
    pub stream: StreamId,
    /// The field line's encoded octets from the start of this direction
    /// of the request stream, excluding the upper bound.
    pub range: Range<u64>,
    /// The original reads overlapping [`range`](Self::range), in order,
    /// or `None` for [`RangesOnly`]. Intersect each read's range with the
    /// line's to find the part used by this field.
    pub reads: Option<&'a [FieldRead<M>]>,
    /// The representation as read, distinguishing a reference to an
    /// entire field from a reference to its name alone.
    pub wire: &'a FieldLine<Bytes, Vec<u8>>,
    /// The decoded field name, including the colon of a pseudo-header.
    pub name: &'a [u8],
    /// The decoded field value.
    pub value: &'a [u8],
    /// The dynamic source of the whole field or its name, if any.
    pub reference: Option<ReferencedEntry<'a, E>>,
}

pub(crate) type Meta<C> = Metadata<LayerOf<C>>;
pub(crate) type EntryOf<C> = <DecoderOriginsOf<C> as DecoderOrigins<Meta<C>>>::Entry;
pub(crate) type LineOf<C> = <DecoderOriginsOf<C> as DecoderOrigins<Meta<C>>>::Line;
