//! What the head of a request, the head of a response and a trailer section
//! share: the field lines of a field section, with the pseudo-header fields
//! kept apart from the fields.

use super::{
    DecodeHeadError, Decoded, InvalidContentLengthSnafu, InvalidHostSnafu, MalformedMessageError,
    PrefixSnafu, request::check_host,
};
use crate::{
    BuildHeaders, HeadersKind, PseudoHeaders,
    method_slot::MethodClass,
    protocol::{AuthorityData, ReadRequest},
};
use iku_pseudo_headers::{PseudoHeaderCollector, PseudoHeaderKind, ReadPseudoHeaderError};
use iku_semantics::{
    content_length::{ContentLength, ContentLengthKey},
    field::{LowercaseFieldNameError, ParseField, WithIndexing, list},
    host::{HostField, HostFieldError},
    status::StatusCode,
    target::MissingAuthorityError,
};
use iku_uri::Authority;

use alloc::vec::Vec;
use bytes::Bytes;
#[cfg(any(test, feature = "test-support"))]
use bytes::BytesMut;
use hatate_qpack::field_line::FieldLine;
use hatate_qpack::section::{
    DynamicTable, Field, FieldBytes, ReadError, SectionPrefix, SectionStatus,
    read_section as read_qpack_section,
};
#[cfg(any(test, feature = "test-support"))]
use hatate_qpack::{
    field_line::TableIndex,
    integer::PrefixedField,
    section::FieldSectionPayload,
    static_table::{ENTRIES, Index},
    string_literal::StringLiteral,
};
use iku_semantics::connection::is_connection_specific;
use iku_semantics::field::{FieldIndexing, FieldLine as HttpFieldLine, FieldName, FieldValue};
use snafu::ResultExt;

/// Only these facts about the message are needed after the builder returns.
/// The stream reader must advance even when the local result is an error.
pub(crate) enum Message {
    Request(MethodClass),
    Response(StatusCode),
    Trailers,
}

pub(crate) struct Received<T> {
    pub(crate) message: Message,
    pub(crate) length: Option<ContentLength>,
    pub(crate) result: T,
}

type Built<B> = Received<Result<<B as BuildHeaders>::Output, <B as BuildHeaders>::Error>>;

enum State<B: BuildHeaders, P: ReadRequest<B::Storage, Request = B::Request>> {
    Pseudo(PseudoHeaderCollector<P::Fields, B::Storage>),
    Fields(Ordinary<B>),
    // A required pseudo-header may still turn up after an ordinary field.
    // Keep scanning to diagnose its position before reporting its absence.
    Incomplete(MalformedMessageError),
}

struct Ordinary<B: BuildHeaders> {
    message: Message,
    explicit: Option<Authority<AuthorityData<B::Storage>>>,
    needs_authority: bool,
    host: Option<WithIndexing<HostField<AuthorityData<B::Storage>>>>,
    lengths: Vec<FieldValue>,
    builder: Result<B, B::Error>,
}

impl<B: BuildHeaders, P: ReadRequest<B::Storage, Request = B::Request>> State<B, P> {
    fn ordinary(
        self,
        kind: HeadersKind,
        advertised: bool,
    ) -> Result<Ordinary<B>, MalformedMessageError> {
        let fields = match self {
            Self::Fields(ordinary) => return Ok(ordinary),
            Self::Incomplete(error) => return Err(error),
            Self::Pseudo(fields) => fields,
        };
        let (message, pseudo, explicit, needs_authority) = match kind {
            HeadersKind::Request => {
                let request = P::request(fields)?;
                let info = P::inspect(&request);
                if info.extended && !advertised {
                    return Err(MalformedMessageError::ProtocolNotEnabled);
                }
                (
                    Message::Request(info.class),
                    PseudoHeaders::Request(request),
                    info.explicit,
                    info.needs_authority,
                )
            }
            HeadersKind::Response => {
                let status = P::response(fields)?;
                if status.value.get() == 101 {
                    return Err(MalformedMessageError::SwitchingProtocols);
                }
                (
                    Message::Response(status.value),
                    PseudoHeaders::Response(status),
                    None,
                    false,
                )
            }
            HeadersKind::Trailers => (Message::Trailers, PseudoHeaders::Trailers, None, false),
        };
        Ok(Ordinary {
            message,
            explicit,
            needs_authority,
            host: None,
            lengths: Vec::new(),
            builder: B::begin(pseudo),
        })
    }
    fn accept(
        mut self,
        line: usize,
        field: Field<Bytes, Vec<u8>, Bytes>,
        kind: HeadersKind,
        advertised: bool,
    ) -> Result<Self, MalformedMessageError> {
        use MalformedMessageError as E;
        let never = matches!(
            field.line,
            FieldLine::LiteralWithNameReference {
                never_index: true,
                ..
            } | FieldLine::LiteralWithLiteralName {
                never_index: true,
                ..
            }
        );
        let name = octets(field.name);
        let value = octets(field.value);
        if name.starts_with(b":") {
            if kind == HeadersKind::Trailers {
                return Err(E::PseudoHeaderInTrailers { line });
            }
            let Self::Pseudo(ref mut collector) = self else {
                return Err(E::PseudoHeaderAfterField { line });
            };
            let empty = value.is_empty();
            let indexing = if never {
                FieldIndexing::Never
            } else {
                FieldIndexing::Allow
            };
            collector
                .read_field(line, &name, value, indexing)
                .map_err(|error| match error {
                    ReadPseudoHeaderError::Unknown { .. } => E::UnknownPseudoHeader { line },
                    ReadPseudoHeaderError::WrongKind { .. } if kind == HeadersKind::Request => {
                        E::ResponsePseudoHeaderInRequest { line }
                    }
                    ReadPseudoHeaderError::WrongKind { .. } => {
                        E::RequestPseudoHeaderInResponse { line }
                    }
                    ReadPseudoHeaderError::Duplicate { .. } => E::DuplicatePseudoHeader { line },
                    ReadPseudoHeaderError::InvalidValue { source, .. } => {
                        P::invalid(source.into_sum(), empty)
                    }
                })?;
            return Ok(self);
        }
        let mut ordinary = match self.ordinary(kind, advertised) {
            Ok(ordinary) => ordinary,
            Err(
                error @ (E::MissingMethod
                | E::MissingScheme
                | E::MissingPath
                | E::ConnectWithoutAuthority
                | E::MissingStatus),
            ) => return Ok(Self::Incomplete(error)),
            Err(error) => return Err(error),
        };
        let name = FieldName::from_lowercase(name).map_err(|error| match error {
            LowercaseFieldNameError::Uppercase { .. } => E::UppercaseFieldName { line },
            LowercaseFieldNameError::Invalid { source } => E::InvalidFieldName { line, source },
        })?;
        let value =
            FieldValue::new(value).map_err(|source| E::InvalidFieldValue { line, source })?;
        let indexing = if never {
            FieldIndexing::Never
        } else {
            FieldIndexing::default_for(&name)
        };
        if kind == HeadersKind::Request && name == FieldName::TE {
            if list::members(value.as_bytes())
                .any(|member| !member.eq_ignore_ascii_case(b"trailers"))
            {
                return Err(E::TeOtherThanTrailers);
            }
        } else if is_connection_specific(&name) {
            return Err(E::ConnectionSpecificField { line });
        }
        if kind == HeadersKind::Request && name == FieldName::HOST {
            if ordinary.host.is_some() {
                return Err(E::InvalidHost {
                    source: HostFieldError::Repeated,
                });
            }
            let host = HostField::from_data(AuthorityData::<B::Storage>::from(
                value.clone().into_bytes(),
            ))
            .context(InvalidHostSnafu)?;
            ordinary.host = Some(WithIndexing {
                value: host,
                indexing,
            });
        } else if kind != HeadersKind::Trailers && name == FieldName::CONTENT_LENGTH {
            // Retain only length values for the combined list parser, including
            // empty members and error offsets across multiple lines.
            ordinary.lengths.push(value.clone());
        }
        if let Ok(builder) = &mut ordinary.builder
            && let Err(error) = builder.push(HttpFieldLine {
                name,
                value,
                indexing,
            })
        {
            ordinary.builder = Err(error);
        }
        Ok(Self::Fields(ordinary))
    }
}

impl<B: BuildHeaders> Ordinary<B> {
    fn finish(self) -> Result<Built<B>, MalformedMessageError> {
        let length = ContentLengthKey::parse_field(self.lengths.into_iter())
            .context(InvalidContentLengthSnafu)?;
        let fallback = check_host(self.explicit.as_ref(), self.host)?;
        if self.needs_authority && self.explicit.is_none() && fallback.is_none() {
            return Err(MalformedMessageError::SchemeWithoutAuthority {
                source: MissingAuthorityError,
            });
        }
        Ok(Received {
            message: self.message,
            length,

            result: self.builder.and_then(|builder| builder.finish(fallback)),
        })
    }
}

/// Reads the prefix of the field section `payload`, which is a whole HEADERS
/// frame payload, and leaves the lines in it.
#[cfg(test)]
pub(super) fn read_prefix(payload: &mut Bytes) -> Result<SectionPrefix, DecodeHeadError> {
    use nitori_codec::host::DecodeHostExt as _;
    payload
        .sync_decode_unpin::<SectionPrefix>()
        .context(super::PrefixReadSnafu)
}

/// Reads the field section whose `prefix` was read already, as a reader of a
/// stream does to learn what the section waits for before it reads more, and
/// whose lines are `lines`, which is the rest of a HEADERS frame payload,
/// against `table`; and sorts its lines.
///
/// The whole section is read, also after a line breaks a rule of HTTP, so
/// that a failure of QPACK further on is the failure that is reported: it is
/// the more serious one. A section that QPACK read to its end and whose lines
/// break a rule of HTTP is [malformed](Decoded::Malformed), with the
/// Required Insert Count that the decoder acknowledges. A section that needs
/// entries the table has not received is [blocked](Decoded::Blocked), and no
/// line of it is read.
pub(crate) fn read_section_after_prefix<
    B: BuildHeaders,
    P: ReadRequest<B::Storage, Request = B::Request>,
>(
    prefix: SectionPrefix,
    lines: Bytes,
    maximum_size: usize,
    kind: HeadersKind,
    advertised: bool,
    table: &impl DynamicTable<Bytes = Bytes>,
) -> Result<Decoded<Built<B>>, DecodeHeadError> {
    let section =
        match read_qpack_section::<_, Vec<u8>, _>(prefix, lines, table, maximum_size, maximum_size)
            .context(PrefixSnafu)?
        {
            SectionStatus::Ready(section) => section,
            SectionStatus::Blocked {
                required_insert_count,
            } => {
                return Ok(Decoded::Blocked {
                    required_insert_count: required_insert_count.get(),
                });
            }
        };
    let required_insert_count = section.required_insert_count.get();
    let direction = if kind == HeadersKind::Response {
        PseudoHeaderKind::Response
    } else {
        PseudoHeaderKind::Request
    };
    // The built-in list has one declaration for each distinct HTTP name.
    let mut state = Ok(State::<B, P>::Pseudo(P::collector(direction)));
    for (line, field) in section.fields.enumerate() {
        let field = field.map_err(decode_error)?;
        state = state.and_then(|s| s.accept(line, field, kind, advertised));
    }
    Ok(
        match state.and_then(|s| s.ordinary(kind, advertised)?.finish()) {
            Ok(value) => Decoded::Ready {
                value,
                required_insert_count,
            },
            Err(source) => Decoded::Malformed {
                source,
                required_insert_count,
            },
        },
    )
}

/// The failure of reading one field line.
fn decode_error(error: ReadError) -> DecodeHeadError {
    match error {
        ReadError::Line { source } => DecodeHeadError::FieldLine { source },
        // A literal that is longer than the limit of the section is cut off
        // by the section limit first: each line has charged its 32 octets
        // before its literals are read, so the two limits never tie.
        ReadError::SectionTooLarge => DecodeHeadError::TooLarge,
        ReadError::Reference { source } => DecodeHeadError::InvalidReference { source },
    }
}

fn octets(bytes: FieldBytes<Bytes, Vec<u8>, Bytes>) -> Bytes {
    match bytes {
        FieldBytes::Static(bytes) => Bytes::from_static(bytes),
        FieldBytes::Input(bytes) => bytes,
        FieldBytes::Huffman(bytes) => Bytes::from(bytes),
        FieldBytes::Dynamic(bytes) => bytes,
    }
}

/// Static encoding for test fixtures, using the production field order and policies.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn encode_headers(headers: &crate::Headers, output: &mut BytesMut) {
    use nitori_codec::host::EncodeHostExt as _;
    let fields = crate::headers::flatten_headers(headers.clone());
    let lines = fields
        .iter()
        .map(|f| field_line(&f.name, &f.value, f.indexing));
    let payload = FieldSectionPayload::new(SectionPrefix::default(), lines)
        .expect("an in-memory field section fits u64");
    output
        .sync_encode_unpin(payload)
        .expect("BytesMut accepts every byte");
}

/// The shortest line that gives a field in static mode: its index in the static
/// table if the table has the name and the value (and `indexing` is not
/// [`FieldIndexing::Never`]), else a literal value after the index of the name
/// if the table has the name, else two literals.
#[cfg(any(test, feature = "test-support"))]
fn field_line<'a>(
    name: &'a [u8],
    value: &'a [u8],
    indexing: FieldIndexing,
) -> FieldLine<&'a [u8], &'a [u8]> {
    let mut named = None;
    for (position, (entry_name, entry_value)) in ENTRIES.iter().enumerate() {
        if *entry_name != name {
            continue;
        }
        if indexing != FieldIndexing::Never && *entry_value == value {
            return FieldLine::Indexed {
                index: static_index(position),
            };
        }
        named.get_or_insert(position);
    }
    let never_index = indexing == FieldIndexing::Never;
    match named {
        Some(position) => FieldLine::LiteralWithNameReference {
            never_index,
            name: static_index(position),
            value: literal(value),
        },
        None => FieldLine::LiteralWithLiteralName {
            never_index,
            name: literal(name),
            value: literal(value),
        },
    }
}

#[cfg(any(test, feature = "test-support"))]
fn static_index(position: usize) -> TableIndex {
    let index = Index::try_from(position as u64).expect("the position is in the table");
    TableIndex::Static {
        index: PrefixedField::shortest(index),
    }
}

#[cfg(any(test, feature = "test-support"))]
fn literal(octets: &[u8]) -> StringLiteral<&[u8], &[u8]> {
    StringLiteral::raw(octets).expect("the length of a slice is in the prefixed integer range")
}
