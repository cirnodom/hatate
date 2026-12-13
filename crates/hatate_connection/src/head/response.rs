//! Static response fixtures use the same field-section reader as the driver.
use super::{DecodeHeadError, Decoded, read_section_after_prefix, section::read_prefix};
use crate::{Headers, HeadersKind, PseudoHeaders, ResponseHead};
use bytes::{Bytes, BytesMut};
use hatate_qpack::section::DynamicTable;

pub(crate) fn decode_response_head(
    mut payload: Bytes,
    maximum_size: usize,
    table: &impl DynamicTable<Bytes = Bytes>,
) -> Result<Decoded<ResponseHead>, DecodeHeadError> {
    let prefix = read_prefix(&mut payload)?;
    Ok(read_section_after_prefix::<Headers, crate::Http>(
        prefix,
        payload,
        maximum_size,
        HeadersKind::Response,
        false,
        table,
    )?
    .try_map(|received| {
        let Ok(headers) = received.result;
        let PseudoHeaders::Response(control) = headers.pseudo else {
            unreachable!("the section was read as a response")
        };
        Ok(ResponseHead {
            control,
            fields: headers.fields,
        })
    }))
}

pub(crate) fn encode_response_head(head: &ResponseHead, output: &mut BytesMut) {
    crate::headers::encode_headers(&crate::headers::response_headers(head.clone()), output);
}

mod tests;
