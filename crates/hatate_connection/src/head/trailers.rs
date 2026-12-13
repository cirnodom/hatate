//! Static fixtures for sections with no pseudo-headers.
use super::{DecodeHeadError, Decoded, read_section_after_prefix, section::read_prefix};
use crate::{Headers, HeadersKind};
use bytes::{Bytes, BytesMut};
use hatate_qpack::section::DynamicTable;
use iku_semantics::field::FieldSection;

pub(crate) fn decode_trailers(
    mut payload: Bytes,
    maximum_size: usize,
    table: &impl DynamicTable<Bytes = Bytes>,
) -> Result<Decoded<FieldSection>, DecodeHeadError> {
    let prefix = read_prefix(&mut payload)?;
    Ok(read_section_after_prefix::<Headers, crate::Http>(
        prefix,
        payload,
        maximum_size,
        HeadersKind::Trailers,
        false,
        table,
    )?
    .try_map(|received| {
        let Ok(headers) = received.result;
        Ok(headers.fields)
    }))
}

pub(crate) fn encode_trailers(fields: &FieldSection, output: &mut BytesMut) {
    crate::headers::encode_headers(&crate::headers::trailer_headers(fields.clone()), output);
}

mod tests;
