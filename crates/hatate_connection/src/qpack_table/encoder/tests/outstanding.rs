//! The bound on the field sections that are outstanding, and what the
//! encoder does at it.

use bytes::BytesMut;
use hatate_qpack::section::SectionPrefix;
use iku_semantics::field::{
    FieldIndexing, FieldLine as HttpFieldLine, FieldName, FieldSection, FieldValue,
};
use nitori_codec::host::EncodeHostExt as _;

use super::*;
use crate::{Headers, PseudoHeaders, qpack_table::QpackTables};

/// The most sections the encoder keeps outstanding.
const LIMIT: u32 = 1024;

/// The most cancelled streams the encoder remembers.
const CANCELLED: u32 = 256;

type Tables = QpackTables<NameListPolicy, Ring>;

/// Tables whose entry `x-known: one` is inserted and known received, so that
/// a section can refer to it.
fn seeded() -> Tables {
    let capacity = VarInt::from_u32(512);
    let policy = NameListPolicy::new([Bytes::from_static(b"x-known")]);
    let mut tables = Tables::new(capacity, policy, ());
    tables.apply_peer_settings(capacity);
    write_instructions(&mut tables);
    assert!(!refers(&mut tables, 0, "one", FieldIndexing::Allow));
    assert_eq!(tables.encoder.inserted(), InsertCount::new(1));
    write_instructions(&mut tables);
    tables.encoder.apply(&increment(1)).unwrap();
    tables
}

/// Takes what is queued for the encoder stream, as the writer of it does.
fn write_instructions(tables: &mut Tables) {
    let cx = core::task::Context::from_waker(core::task::Waker::noop());
    assert!(tables.poll_encoder_instruction_octets(&cx).is_ready());
    tables.finish_encoder_instruction_write();
}

/// Encodes the trailers `x-known: value` for `id`: the prefix and the line.
fn section(
    tables: &mut Tables,
    id: u32,
    value: &'static str,
    indexing: FieldIndexing,
) -> (SectionPrefix, Line, Option<SectionToken>) {
    let mut fields = FieldSection::new();
    fields.append(HttpFieldLine {
        name: FieldName::from_static("x-known").unwrap(),
        value: FieldValue::from_static(value).unwrap(),
        indexing,
    });
    let trailers: Headers = Headers {
        pseudo: PseudoHeaders::Trailers,
        fields,
    };
    let (frame, token) = tables.encode_headers(stream(id), trailers).unwrap();
    let payload = frame.into_payload();
    let prefix = payload.prefix();
    let mut wire = BytesMut::new();
    wire.sync_encode_unpin(payload).unwrap();
    // The prefix takes two octets here; the first bits of the line that
    // follows say which form it has ([RFC 9204 §4.5]).
    let line = match wire[2].leading_zeros() {
        0 => Line::Indexed,
        1 => Line::NameReference,
        2 => Line::Literal,
        _ => Line::PostBase,
    };
    (prefix, line, token)
}

/// The form of a field line.
#[derive(Debug, PartialEq)]
enum Line {
    Indexed,
    NameReference,
    Literal,
    PostBase,
}

/// Whether a section for `id` with the field `x-known: value` refers to the
/// dynamic table.
fn refers(tables: &mut Tables, id: u32, value: &'static str, indexing: FieldIndexing) -> bool {
    section(tables, id, value, indexing).0 != SectionPrefix::default()
}

/// The sections the ledger holds, which its count agrees with.
fn ledger(tables: &Tables) -> usize {
    let held = tables.encoder.outstanding.values().map(VecDeque::len).sum();
    assert_eq!(tables.encoder.outstanding_sections, held);
    held
}

/// Encodes sections on the streams from `first` until one does not refer to
/// the table, and says how many did.
fn room(tables: &mut Tables, first: u32) -> u32 {
    (0..=LIMIT)
        .find(|n| !refers(tables, first + n, "one", FieldIndexing::Allow))
        .unwrap_or(LIMIT + 1)
}

#[test]
fn the_ledger_stops_growing_at_the_limit() {
    let mut tables = seeded();
    for id in 0..LIMIT {
        assert!(refers(&mut tables, id, "one", FieldIndexing::Allow), "{id}");
    }
    assert_eq!(ledger(&tables), LIMIT as usize);
    for id in LIMIT..LIMIT + 300 {
        let (prefix, line, token) = section(&mut tables, id, "one", FieldIndexing::Allow);
        assert_eq!(prefix, SectionPrefix::default(), "{id}");
        assert_eq!(line, Line::Literal, "{id}");
        assert_eq!(token, None, "{id}");
    }
    assert_eq!(ledger(&tables), LIMIT as usize);
}

#[test]
fn an_acknowledgment_a_cancellation_and_a_rollback_give_back_what_they_release() {
    let mut tables = seeded();
    // Three sections on stream 0, one on each of the others.
    for id in [0, 0, 0].into_iter().chain(1..LIMIT - 3) {
        assert!(refers(&mut tables, id, "one", FieldIndexing::Allow), "{id}");
    }
    assert_eq!(room(&mut tables, 2000), 1);

    tables.encoder.apply(&ack(1)).unwrap();
    assert_eq!(room(&mut tables, 3000), 1);

    tables.encoder.apply(&cancel(0)).unwrap();
    assert_eq!(room(&mut tables, 4000), 3);

    tables.encoder.apply(&cancel(5000)).unwrap();
    assert_eq!(room(&mut tables, 6000), 0);

    tables.encoder.apply(&ack(2)).unwrap();
    let (.., token) = section(&mut tables, 7000, "one", FieldIndexing::Allow);
    let token = token.unwrap();
    assert_eq!(room(&mut tables, 8000), 0);
    tables.encoder.rollback_outstanding(stream(7000), token);
    // A second rollback of the same section gives nothing back.
    tables.encoder.rollback_outstanding(stream(7000), token);
    assert_eq!(room(&mut tables, 9000), 1);
    assert_eq!(ledger(&tables), LIMIT as usize);
}

#[test]
fn name_references_stop_at_the_limit_and_insertions_go_on() {
    let mut tables = seeded();
    let (_, line, _) = section(&mut tables, 0, "two", FieldIndexing::NoInsert);
    assert_eq!(line, Line::NameReference);
    for id in 1..LIMIT {
        assert!(refers(&mut tables, id, "one", FieldIndexing::Allow), "{id}");
    }
    let (prefix, line, _) = section(&mut tables, LIMIT, "two", FieldIndexing::NoInsert);
    assert_eq!(prefix, SectionPrefix::default());
    assert_eq!(line, Line::Literal);

    let inserted = tables.encoder.inserted();
    assert!(!refers(&mut tables, LIMIT + 1, "six", FieldIndexing::Allow));
    assert_eq!(tables.encoder.inserted(), inserted.next().unwrap());
}

#[test]
fn a_cancelled_stream_is_not_referred_for() {
    let mut tables = seeded();
    tables.encoder.apply(&cancel(8)).unwrap();
    assert!(!refers(&mut tables, 8, "one", FieldIndexing::Allow));
    let (prefix, line, _) = section(&mut tables, 8, "two", FieldIndexing::NoInsert);
    assert_eq!(prefix, SectionPrefix::default());
    assert_eq!(line, Line::Literal);
    assert_eq!(ledger(&tables), 0);
    assert!(refers(&mut tables, 12, "one", FieldIndexing::Allow));
}

#[test]
fn a_full_record_of_cancelled_streams_drops_the_lowest_identifier() {
    let mut tables = seeded();
    for n in 0..CANCELLED {
        tables.encoder.apply(&cancel(4 * n)).unwrap();
    }
    assert!(!refers(&mut tables, 0, "one", FieldIndexing::Allow));
    tables.encoder.apply(&cancel(4 * CANCELLED)).unwrap();
    assert!(refers(&mut tables, 0, "one", FieldIndexing::Allow));
    for n in 1..=CANCELLED {
        assert!(
            !refers(&mut tables, 4 * n, "one", FieldIndexing::Allow),
            "{n}"
        );
    }

    // Cancellations of high identifiers displace the low ones: the record
    // does not grow with them.
    for n in 0..10_000 {
        tables.encoder.apply(&cancel(1_000_000 + 4 * n)).unwrap();
    }
    assert_eq!(tables.encoder.cancelled.len(), CANCELLED as usize);
    assert!(refers(
        &mut tables,
        4 * CANCELLED,
        "one",
        FieldIndexing::Allow
    ));
    assert!(!refers(
        &mut tables,
        1_000_000 + 4 * 9_999,
        "one",
        FieldIndexing::Allow
    ));
}

#[test]
fn a_stream_cancelled_before_the_peer_settings_is_remembered() {
    let mut table = new_table(VarInt::from_u32(512), AllowAllPolicy);
    table.apply(&cancel(8)).unwrap();
    table.apply_peer_settings(VarInt::from_u32(512));
    assert!(!table.may_reference(stream(8)));
    assert!(table.may_reference(stream(12)));
}

#[test]
fn an_encoder_without_a_table_remembers_no_cancelled_stream() {
    let mut table = new_table(VarInt::from_u32(512), AllowAllPolicy);
    table.apply_peer_settings(VarInt::ZERO);
    table.apply(&cancel(8)).unwrap();
    assert!(table.cancelled.is_empty());
}
