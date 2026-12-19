//! The section iterator reports the bytes it consumed and the dynamic
//! index it resolved, including when the input is split at every octet.
use bytes::Buf;
use hatate_qpack::field_line::{FieldLine, read_field_line};
use hatate_qpack::section::{
    AbsoluteIndex, DynamicEntry, DynamicTable, FieldBytes, InsertCount, ReadError, ReferenceError,
    SectionPrefix, SectionStatus, read_section,
};
use nitori_bytes::{SplitTo, SplitToError};
use nitori_codec::host::DecodeHostExt as _;
use sakuya_var_int::VarInt;
use std::cell::{Cell, RefCell};

#[derive(Clone, Debug)]
struct Segments<'a> {
    rest: &'a [u8],
    calls: &'a Cell<usize>,
}
impl Buf for Segments<'_> {
    fn chunk(&self) -> &[u8] {
        &self.rest[..self.rest.len().min(1)]
    }
    fn remaining(&self) -> usize {
        self.calls.set(self.calls.get() + 1);
        self.rest.len()
    }
    fn advance(&mut self, n: usize) {
        self.rest = &self.rest[n..]
    }
}
impl SplitTo for Segments<'_> {
    fn split_to(&mut self, n: usize) -> Result<Self, SplitToError> {
        let first = SplitTo::split_to(&mut self.rest, n)?;
        Ok(Self {
            rest: first,
            calls: self.calls,
        })
    }
}

#[derive(Default)]
struct Table {
    calls: RefCell<Vec<u64>>,
}
impl DynamicTable for Table {
    type Bytes = &'static [u8];
    fn max_capacity(&self) -> VarInt {
        VarInt::from_u32(256)
    }
    fn total_inserts(&self) -> InsertCount {
        InsertCount::new(4)
    }
    fn entry(&self, index: AbsoluteIndex) -> Option<DynamicEntry<Self::Bytes>> {
        self.calls.borrow_mut().push(index.get());
        let name: &[u8] = match index.get() {
            0 => b"a",
            1 => b"b",
            2 => b"c",
            3 => b"d",
            _ => return None,
        };
        Some(DynamicEntry {
            name,
            value: b"value",
        })
    }
}
fn prefix() -> SectionPrefix {
    // Required Insert Count 4, Base 2.
    (&[5, 0x81][..]).sync_decode_unpin().unwrap()
}
const LINES: &[u8] = &[
    0x81, 0xd1, 0x11, // relative, static and post-Base indexed fields
    0x40, 2, b'r', b'r', 0, 1, b'p', // relative and post-Base name references
    0xff, 0x80, 0, // static 63, with an extra continuation
    0x21, b'x', 0x85, 0, 0, 0, 0, 0, // Huffman value, eight zeroes
    0x51, 1, b's',
];

#[test]
fn ordinary_iteration_does_not_measure_lines() {
    let table = Table::default();
    let calls = Cell::default();
    let mut src = Segments {
        rest: LINES,
        calls: &calls,
    };
    // Count only the ordinary end checks and the reads needed to parse
    // the same lines, independently of the section iterator.
    while src.has_remaining() {
        read_field_line::<_, Vec<u8>>(&mut src, 1024).unwrap();
    }
    let parsing = calls.replace(0);
    let SectionStatus::Ready(section) = read_section::<_, Vec<u8>, _>(
        prefix(),
        Segments {
            rest: LINES,
            calls: &calls,
        },
        &table,
        1024,
        4096,
    )
    .unwrap() else {
        panic!("the table already has the required entries")
    };
    assert_eq!(section.base.get(), 2);
    let all = section.fields.collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(all.len(), 8);
    assert_eq!(calls.get(), parsing);
    assert_eq!(*table.calls.borrow(), [0, 3, 1, 2]);
}

#[test]
fn same_cursor_dynamic_sources_and_encoded_sizes() {
    let table = Table::default();
    let calls = Cell::default();
    let SectionStatus::Ready(section) = read_section::<_, Vec<u8>, _>(
        prefix(),
        Segments {
            rest: LINES,
            calls: &calls,
        },
        &table,
        1024,
        4096,
    )
    .unwrap() else {
        panic!("the table already has the required entries")
    };
    let mut fields = section.fields;
    let first = fields.next_with_source().unwrap().unwrap();
    assert_eq!(first.absolute_index, Some(AbsoluteIndex::ZERO));
    assert_eq!(first.encoded_len, 1);
    assert!(matches!(first.field.line, FieldLine::Indexed { .. }));
    assert!(matches!(
        fields.next().unwrap().unwrap().value,
        FieldBytes::Static(b"GET")
    ));
    let post = fields.next_with_source().unwrap().unwrap();
    assert_eq!(post.absolute_index, Some(AbsoluteIndex::new(3)));
    assert_eq!(post.encoded_len, 1);
    assert!(matches!(post.field.line, FieldLine::Indexed { .. }));
    for (absolute, encoded) in [(1, 4), (2, 3)] {
        let name = fields.next_with_source().unwrap().unwrap();
        assert_eq!(name.absolute_index, Some(AbsoluteIndex::new(absolute)));
        assert_eq!(name.encoded_len, encoded);
        assert!(matches!(
            name.field.line,
            FieldLine::LiteralWithNameReference { .. }
        ));
        assert!(matches!(name.field.value, FieldBytes::Input(_)));
    }
    let padded = fields.next_with_source().unwrap().unwrap();
    assert_eq!(padded.absolute_index, None);
    assert_eq!(padded.encoded_len, 3);
    let literal = fields.next_with_source().unwrap().unwrap();
    assert_eq!(literal.absolute_index, None);
    assert_eq!(literal.encoded_len, 8);
    assert!(matches!(literal.field.value, FieldBytes::Huffman(ref h) if h == b"00000000"));
    let static_name = fields.next_with_source().unwrap().unwrap();
    assert_eq!(static_name.encoded_len, 3);
    assert_eq!(static_name.absolute_index, None);
    assert!(fields.next().is_none());
    assert!(fields.next_with_source().is_none());
    assert_eq!(*table.calls.borrow(), [0, 3, 1, 2]);
}

#[test]
fn an_error_in_either_method_ends_both() {
    let table = Table::default();
    for source_first in [true, false] {
        for bytes in [&[0x12, 0xd1][..], &[0x21, b'x'][..], &[0x82, 0xd1][..]] {
            let SectionStatus::Ready(section) =
                read_section::<_, Vec<u8>, _>(prefix(), bytes, &table, 64, 4096).unwrap()
            else {
                panic!("the table already has the required entries")
            };
            let mut fields = section.fields;
            let err = if source_first {
                fields.next_with_source().unwrap().unwrap_err()
            } else {
                fields.next().unwrap().unwrap_err()
            };
            assert!(matches!(
                (bytes[0], err),
                (
                    0x12,
                    ReadError::Reference {
                        source: ReferenceError::NotRequired { .. }
                    }
                ) | (
                    0x82,
                    ReadError::Reference {
                        source: ReferenceError::RelativeIndexOutOfRange { .. }
                    }
                ) | (0x21, ReadError::Line { .. })
            ));
            assert!(fields.next_with_source().is_none());
            assert!(fields.next().is_none());
        }
    }
    assert!(table.calls.borrow().is_empty());
}

#[test]
fn blocked_before_touching_input() {
    let table = Table::default();
    let calls = Cell::default();
    let prefix = (&[6, 0][..]).sync_decode_unpin::<SectionPrefix>().unwrap();
    assert!(matches!(
        read_section::<_, Vec<u8>, _>(
            prefix,
            Segments {
                rest: LINES,
                calls: &calls
            },
            &table,
            1024,
            4096
        )
        .unwrap(),
        SectionStatus::Blocked { .. }
    ));
    assert!(table.calls.borrow().is_empty());
    assert_eq!(calls.get(), 0);
}

#[test]
fn both_methods_share_one_budget() {
    let table = Table::default();
    let SectionStatus::Ready(section) =
        read_section::<_, Vec<u8>, _>(prefix(), &[0xd1, 0xd1, 0xd1][..], &table, 64, 42).unwrap()
    else {
        panic!("the table already has the required entries")
    };
    let mut fields = section.fields;
    fields.next().unwrap().unwrap();
    assert!(matches!(
        fields.next_with_source(),
        Some(Err(ReadError::SectionTooLarge))
    ));
    assert!(fields.next().is_none());
}
