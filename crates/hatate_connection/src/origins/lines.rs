//! An ordinary connection can run the same HTTP checks without asking
//! QPACK to measure each line or looking up an origin.

use alloc::vec::Vec;
use bytes::Bytes;
use hatate_qpack::section::{DynamicTable, Field, FieldWithSource, Fields, ReadError};

pub type WireField = Field<Bytes, Vec<u8>, Bytes>;
pub type WireSource = FieldWithSource<Bytes, Vec<u8>, Bytes>;

pub struct Line<O> {
    pub field: WireField,
    pub origin: O,
}

/// The field reader is selected with the counter. Only a connection that
/// counts the bytes of the request stream can report the absolute offsets.
pub trait ReadFields<O> {
    const KEEP_PSEUDO: bool;
    fn next<T: DynamicTable<Bytes = Bytes>>(
        fields: &mut Fields<'_, Bytes, Vec<u8>, T>,
        record: impl FnOnce(&WireSource) -> O,
    ) -> Option<Result<Line<O>, ReadError>>;
}

impl ReadFields<()> for () {
    const KEEP_PSEUDO: bool = false;
    fn next<T: DynamicTable<Bytes = Bytes>>(
        fields: &mut Fields<'_, Bytes, Vec<u8>, T>,
        _: impl FnOnce(&WireSource),
    ) -> Option<Result<Line<()>, ReadError>> {
        fields
            .next()
            .map(|result| result.map(|field| Line { field, origin: () }))
    }
}

impl<O> ReadFields<O> for u64 {
    const KEEP_PSEUDO: bool = true;
    fn next<T: DynamicTable<Bytes = Bytes>>(
        fields: &mut Fields<'_, Bytes, Vec<u8>, T>,
        record: impl FnOnce(&WireSource) -> O,
    ) -> Option<Result<Line<O>, ReadError>> {
        fields.next_with_source().map(|result| {
            result.map(|source| Line {
                origin: record(&source),
                field: source.field,
            })
        })
    }
}
