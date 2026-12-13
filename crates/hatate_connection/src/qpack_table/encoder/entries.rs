//! What the encoder keeps with each dynamic table entry in its record queue,
//! and how an entry's bytes are compared without copying them out.

use bytes::Buf;
use nitori_buffer::record_queue::{IndexedRecordQueue, RecordQueue, WithByteCapacity};
use nitori_bytes::AsBuf;

/// What the encoder keeps with one entry of its dynamic table, beside the
/// entry's name and value, which the record queue holds: the length of the
/// name, the size of the entry ([RFC 9204 §3.2.1]) and how many field
/// sections that have not been acknowledged refer to it.
///
/// A host that chooses the storage of the table names this type, as the
/// metadata of the [`RecordQueue`] it gives; it neither builds the value nor
/// reads it.
///
/// [RFC 9204 §3.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-3.2.1
#[derive(Debug)]
pub struct EncoderEntryMeta {
    /// The record is the name, `name_len` bytes, then the value.
    pub(super) name_len: usize,
    /// The length of the name and of the value, and 32.
    pub(super) size: u64,
    pub(super) ref_count: usize,
}

impl EncoderEntryMeta {
    pub(super) const fn new(name_len: usize, size: u64) -> Self {
        Self {
            name_len,
            size,
            ref_count: 0,
        }
    }
}

/// A record queue the encoder can keep its dynamic table entries in: each
/// entry is one record, the name followed by the value.
pub(crate) trait EncoderStore:
    RecordQueue<Meta = EncoderEntryMeta> + IndexedRecordQueue + WithByteCapacity
{
}

impl<S> EncoderStore for S where
    S: RecordQueue<Meta = EncoderEntryMeta> + IndexedRecordQueue + WithByteCapacity
{
}

/// Whether the bytes of `name` are the name of the record that `meta` and
/// `bytes` give.
pub(super) fn name_eq(
    name: &(impl AsBuf + ?Sized),
    meta: &EncoderEntryMeta,
    bytes: impl Buf,
) -> bool {
    buf_eq(name.as_buf(), bytes.take(meta.name_len))
}

/// Whether the record that `meta` and `bytes` give is `name` followed by
/// `value`.
pub(super) fn entry_eq(
    name: &(impl AsBuf + ?Sized),
    value: &(impl AsBuf + ?Sized),
    meta: &EncoderEntryMeta,
    mut bytes: impl Buf,
) -> bool {
    let name = name.as_buf();
    let value = value.as_buf();
    if name.remaining().checked_add(value.remaining()) != Some(bytes.remaining()) {
        return false;
    }
    buf_eq(name, (&mut bytes).take(meta.name_len)) && buf_eq(value, bytes)
}

/// Whether `left` and `right` hold the same bytes, compared chunk against
/// chunk, without joining either.
fn buf_eq(mut left: impl Buf, mut right: impl Buf) -> bool {
    if left.remaining() != right.remaining() {
        return false;
    }
    while left.has_remaining() {
        let (left_chunk, right_chunk) = (left.chunk(), right.chunk());
        let len = left_chunk.len().min(right_chunk.len());
        // a `Buf` that reports bytes and gives none
        if len == 0 || left_chunk[..len] != right_chunk[..len] {
            return false;
        }
        left.advance(len);
        right.advance(len);
    }
    true
}
