//! What of the allocation a field arrived in the encoder holds on to. A field
//! the table inserts is copied into the table, so the allocation is released
//! once the section that carries the field is written or dropped, however
//! long the entry stays in the table.
//!
//! The allocations are `Bytes::from_owner` owners that count the bytes they
//! hold while they are alive.

use alloc::{boxed::Box, sync::Arc, vec};
use core::{
    num::NonZeroU64,
    sync::atomic::{AtomicUsize, Ordering},
};

use hatate_qpack::{
    field_line::write_field_line, section::DynamicTable as _, string_literal::StringLiteral,
};

use super::*;

/// An allocation whose bytes count as live until it is dropped.
struct Owner {
    data: Box<[u8]>,
    live: Arc<AtomicUsize>,
}

impl AsRef<[u8]> for Owner {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.live.fetch_sub(self.data.len(), Ordering::SeqCst);
    }
}

fn tracked(data: Vec<u8>, live: &Arc<AtomicUsize>) -> Bytes {
    live.fetch_add(data.len(), Ordering::SeqCst);
    Bytes::from_owner(Owner {
        data: data.into_boxed_slice(),
        live: live.clone(),
    })
}

fn assert_live(live: &Arc<AtomicUsize>, expected: usize, when: &str) {
    assert_eq!(live.load(Ordering::SeqCst), expected, "{when}");
}

/// A section of two literal fields read from one tracked allocation: `x` with
/// the one byte `value`, and `y` with `filler` bytes that the application
/// then drops, so that only the short field forwards from a long allocation.
/// Returns the headers and the length of the allocation.
fn forwarded(live: &Arc<AtomicUsize>, filler: usize, value: u8) -> (Headers, usize) {
    let mut section = vec![0, 0];
    write_field_line(
        &mut section,
        WireFieldLine::<Bytes, Bytes>::LiteralWithLiteralName {
            never_index: false,
            name: StringLiteral::raw(Bytes::from_static(b"x")).unwrap(),
            value: StringLiteral::raw(Bytes::from(vec![value])).unwrap(),
        },
    )
    .unwrap();
    write_field_line(
        &mut section,
        WireFieldLine::<Bytes, Bytes>::LiteralWithLiteralName {
            never_index: true,
            name: StringLiteral::raw(Bytes::from_static(b"y")).unwrap(),
            value: StringLiteral::raw(Bytes::from(vec![b'a'; filler])).unwrap(),
        },
    )
    .unwrap();
    let length = section.len();
    let HeadersOutcome::Ready { mut headers, .. } = decode_headers(
        HeadersKind::Trailers,
        tracked(section, live),
        16384,
        &DecoderTable::new(VarInt::ZERO),
    ) else {
        panic!("the section is valid");
    };
    headers.fields.retain(|line| line.name.as_bytes() == b"x");
    assert_eq!(headers.fields.len(), 1);
    (headers, length)
}

fn confirm(tables: &mut QpackTables<RecordingPolicy, Ring>, count: u64) {
    tables
        .encoder
        .apply(&DecoderInstruction::InsertCountIncrement(
            InsertCountIncrement {
                increment: Value {
                    value: PrefixedField::shortest(Increment::new(NonZeroU64::new(count).unwrap())),
                    metadata: (),
                },
            },
        ))
        .unwrap();
}

#[test]
fn a_forwarded_field_is_copied_into_the_table_and_its_allocation_released() {
    let live = Arc::new(AtomicUsize::new(0));
    let (mut tables, mut peer, _) = setup_tables(34);
    let (headers, length) = forwarded(&live, 8192, b'v');
    assert_live(&live, length, "only x: v remains of the section");

    let (frame, _) = tables.encode_headers(stream(0), headers).unwrap();
    assert_eq!(tables.encoder.size(), 34);
    assert_live(&live, length, "the pending literal shares the input");
    drop(encode_to_bytes(frame.into_payload()));
    assert_live(&live, 0, "the section is written");
    assert!(!flush_encoder_instructions(&mut tables, &mut peer, VarInt::from_u32(34)).is_empty());

    confirm(&mut tables, 1);
    assert!(tables.encoder.has_exact(b"x", b"v"));
    assert_live(&live, 0, "the entry is confirmed");

    // The entry that is still there is found, and is referred to.
    let hit = trailers_with(&[("x", "v", FieldIndexing::Allow)]);
    let (frame, token) = tables.encode_headers(stream(4), hit).unwrap();
    assert!(token.is_some());
    drop(encode_to_bytes(frame.into_payload()));
    assert_live(&live, 0, "the entry is referred to");
}

#[test]
fn a_table_holds_many_independent_allocations_without_holding_them() {
    let live = Arc::new(AtomicUsize::new(0));
    let capacity = 34 * 16;
    let (mut tables, mut peer, _) = setup_tables(capacity);
    for index in 0..16 {
        let (headers, _) = forwarded(&live, 8192, b'a' + index);
        drop(encode_to_bytes(
            tables
                .encode_headers(stream(u32::from(index) * 4), headers)
                .unwrap()
                .0
                .into_payload(),
        ));
        assert!(
            !flush_encoder_instructions(&mut tables, &mut peer, VarInt::from_u32(capacity))
                .is_empty()
        );
        confirm(&mut tables, 1);
    }
    assert_eq!(tables.encoder.size(), u64::from(capacity));
    for index in 0..16 {
        let entry = peer.entry(AbsoluteIndex::new(u64::from(index))).unwrap();
        assert_eq!(entry.value.as_ref(), [b'a' + index]);
    }
    assert_live(&live, 0, "16 entries are in the table");
    for index in 0..16 {
        assert!(tables.encoder.has_exact(b"x", &[b'a' + index]));
    }
}

#[test]
fn a_literal_holds_its_input_until_the_section_is_written_or_dropped() {
    // no insertion at capacity zero, nor for Never or NoInsert fields
    for (capacity, indexing, finish) in [
        (0, FieldIndexing::Allow, true),
        (0, FieldIndexing::Allow, false),
        (256, FieldIndexing::Never, true),
        (256, FieldIndexing::Never, false),
        (256, FieldIndexing::NoInsert, true),
        (256, FieldIndexing::NoInsert, false),
    ] {
        let live = Arc::new(AtomicUsize::new(0));
        let (mut tables, _, seen) = setup_tables(capacity);
        let (mut headers, length) = forwarded(&live, 8192, b'v');
        headers.fields.iter_mut().next().unwrap().indexing = indexing;

        let (frame, token) = tables.encode_headers(stream(0), headers).unwrap();
        assert!(token.is_none());
        assert!(seen.borrow().is_empty());
        assert_eq!(tables.encoder.size(), 0);
        assert_live(&live, length, "the field section is pending");
        if finish {
            drop(encode_to_bytes(frame.into_payload()));
        } else {
            drop(frame);
        }
        assert_live(&live, 0, "the field section is written or dropped");
    }
}

#[test]
fn a_pending_literal_is_not_held_by_the_entry_that_was_inserted_for_it() {
    let live = Arc::new(AtomicUsize::new(0));
    let (mut tables, mut peer, _) = setup_tables(34);
    let (headers, length) = forwarded(&live, 8192, b'v');
    let (held, _) = tables.encode_headers(stream(0), headers).unwrap();
    assert!(tables.encoder.has_exact(b"x", b"v"));
    assert_live(
        &live,
        length,
        "the literal of the inserting section is pending",
    );
    assert!(!flush_encoder_instructions(&mut tables, &mut peer, VarInt::from_u32(34)).is_empty());

    // evict the entry while the first section is still pending
    confirm(&mut tables, 1);
    let next = trailers_with(&[("z", "w", FieldIndexing::Allow)]);
    drop(encode_to_bytes(encode_payload(
        &mut tables,
        stream(4),
        &next,
    )));
    assert!(!tables.encoder.has_exact(b"x", b"v"));
    assert_live(&live, length, "the entry is evicted, the section pending");

    let wire = encode_to_bytes(held.into_payload());
    assert_live(&live, 0, "the pending literal is written");
    let HeadersOutcome::Ready { headers, .. } =
        decode_headers(HeadersKind::Trailers, wire, 16384, &peer)
    else {
        panic!("the literal is readable");
    };
    assert_eq!(headers.fields.iter().next().unwrap().value.as_bytes(), b"v");
}
