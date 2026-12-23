//! Which references the encoder offers to the policy, and what it writes when
//! the policy declines them.

use hatate_qpack::decoder_instruction::StreamCancellation;

use super::*;
use crate::policy::{ReferenceCandidate, ReferenceKind};

/// One reference offered to the policy.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Offer {
    name: Vec<u8>,
    value: Vec<u8>,
    kind: ReferenceKind,
    bytes_until_eviction: u64,
    outstanding_sections: usize,
    section_has_references: bool,
}

type Offers = Rc<RefCell<Vec<Offer>>>;

/// A policy that inserts everything, and makes the references `choose` says.
struct Choosing<F> {
    offers: Offers,
    choose: F,
}

impl<F: FnMut(&Offer) -> bool> DynamicTablePolicy for Choosing<F> {
    fn should_insert<N: AsBuf + ?Sized, V: AsBuf + ?Sized>(
        &mut self,
        _candidate: InsertCandidate<'_, N, V>,
    ) -> bool {
        true
    }

    fn should_reference<N: AsBuf + ?Sized, V: AsBuf + ?Sized>(
        &mut self,
        candidate: ReferenceCandidate<'_, N, V>,
    ) -> bool {
        assert_eq!(candidate.outstanding_limit(), 1024);
        let offer = Offer {
            name: IntoIter::new(candidate.name().as_buf()).collect(),
            value: IntoIter::new(candidate.value().as_buf()).collect(),
            kind: candidate.kind(),
            bytes_until_eviction: candidate.bytes_until_eviction().get(),
            outstanding_sections: candidate.outstanding_sections(),
            section_has_references: candidate.section_has_references(),
        };
        let chosen = (self.choose)(&offer);
        self.offers.borrow_mut().push(offer);
        chosen
    }
}

/// The form of a written field line, with the entry it refers to.
#[derive(Debug, PartialEq, Eq)]
enum Line {
    Entry(u64),
    Name(u64),
    Literal,
}

/// An encoder whose table holds the fields it was seeded with, all of them
/// known received, and the decoder that follows it.
struct Encoding<F> {
    tables: QpackTables<Choosing<F>, Ring>,
    decoder: DecoderTable,
    capacity: VarInt,
    offers: Offers,
}

impl<F: FnMut(&Offer) -> bool> Encoding<F> {
    fn seeded(capacity: u32, seed: &[(&'static str, &'static str)], choose: F) -> Self {
        let capacity = VarInt::from_u32(capacity);
        let offers = Offers::default();
        let policy = Choosing {
            offers: offers.clone(),
            choose,
        };
        let mut tables = QpackTables::new(capacity, policy, (), &crate::wakes::Wakes::default());
        tables.apply_peer_settings(capacity);
        let mut encoding = Self {
            tables,
            decoder: DecoderTable::new(capacity),
            capacity,
            offers,
        };
        encoding.deliver();
        for &(name, value) in seed {
            encoding.lines(0, &[(name, value, FieldIndexing::Allow)]);
            assert!(encoding.deliver(), "{name}: {value} is inserted");
        }
        // Seeding can refer to the name of an earlier seed.
        encoding.cancel(0);
        encoding.offers.borrow_mut().clear();
        encoding
    }

    /// The peer's decoder cancels the stream `id`.
    fn cancel(&mut self, id: u32) {
        self.tables
            .encoder
            .apply(&DecoderInstruction::StreamCancellation(
                StreamCancellation {
                    stream_id: Value {
                        value: PrefixedField::shortest(InstructionStreamId::new(VarInt::from_u32(
                            id,
                        ))),
                        metadata: (),
                    },
                },
            ))
            .unwrap();
    }

    /// Takes the encoder's instructions to the decoder, and tells the encoder
    /// that an insertion among them was received. Says whether one was.
    fn deliver(&mut self) -> bool {
        flush_encoder_instructions(&mut self.tables, &mut self.decoder, self.capacity);
        let encoder = &mut self.tables.encoder;
        let Some(count) = encoder
            .inserted()
            .get()
            .checked_sub(encoder.known_received().get())
            .and_then(core::num::NonZeroU64::new)
        else {
            return false;
        };
        encoder
            .apply(&DecoderInstruction::InsertCountIncrement(
                InsertCountIncrement {
                    increment: Value {
                        value: PrefixedField::shortest(Increment::new(count)),
                        metadata: (),
                    },
                },
            ))
            .unwrap();
        true
    }

    /// Encodes trailers with `fields` on the stream `id`, and reads the lines
    /// back.
    fn lines(
        &mut self,
        id: u32,
        fields: &[(&'static str, &'static str, FieldIndexing)],
    ) -> Vec<Line> {
        let payload = encode_payload(&mut self.tables, stream(id), &trailers_with(fields));
        let (_, required_insert_count, lines) =
            parse_wire_lines(encode_to_bytes(payload), &self.decoder);
        let entry = |index| match index {
            TableIndex::Relative { index } => required_insert_count.get() - 1 - index.value().get(),
            other => panic!("not an entry of the dynamic table: {other:?}"),
        };
        lines
            .into_iter()
            .map(|line| match line {
                WireFieldLine::Indexed { index } => Line::Entry(entry(index)),
                WireFieldLine::LiteralWithNameReference { name, .. } => Line::Name(entry(name)),
                WireFieldLine::LiteralWithLiteralName { .. } => Line::Literal,
            })
            .collect()
    }

    fn offers(&self) -> Vec<Offer> {
        self.offers.take()
    }
}

fn offer(name: &str, value: &str, kind: ReferenceKind, bytes_until_eviction: u64) -> Offer {
    Offer {
        name: name.into(),
        value: value.into(),
        kind,
        bytes_until_eviction,
        outstanding_sections: 0,
        section_has_references: false,
    }
}

// Each seed below is an entry of 38 octets: 3 of name, 3 of value and 32.

#[test]
fn every_match_is_offered_with_what_the_table_and_the_section_hold() {
    let mut encoding = Encoding::seeded(512, &[("x-a", "one"), ("x-b", "two")], |_| true);
    let lines = encoding.lines(
        4,
        &[
            ("x-a", "one", FieldIndexing::Allow),
            ("x-b", "new", FieldIndexing::NoInsert),
            ("x-c", "new", FieldIndexing::Never),
            ("x-b", "two", FieldIndexing::Never),
        ],
    );
    assert_eq!(
        lines,
        [Line::Entry(0), Line::Name(1), Line::Literal, Line::Name(1)]
    );
    let referring = |offer| Offer {
        section_has_references: true,
        ..offer
    };
    assert_eq!(
        encoding.offers(),
        [
            offer("x-a", "one", ReferenceKind::Entry, 436),
            referring(offer("x-b", "new", ReferenceKind::Name, 474)),
            referring(offer("x-b", "two", ReferenceKind::Name, 474)),
        ]
    );

    encoding.lines(8, &[("x-a", "one", FieldIndexing::Allow)]);
    assert_eq!(
        encoding.offers(),
        [Offer {
            outstanding_sections: 1,
            ..offer("x-a", "one", ReferenceKind::Entry, 436)
        }]
    );
}

#[test]
fn a_declined_entry_is_followed_by_the_newest_entry_with_the_name() {
    let mut encoding = Encoding::seeded(512, &[("x-a", "one"), ("x-a", "two")], |offer| {
        offer.kind == ReferenceKind::Name
    });
    let lines = encoding.lines(4, &[("x-a", "one", FieldIndexing::Allow)]);
    assert_eq!(lines, [Line::Name(1)]);
    assert_eq!(
        encoding.offers(),
        [
            offer("x-a", "one", ReferenceKind::Entry, 436),
            offer("x-a", "one", ReferenceKind::Name, 474),
        ]
    );
}

#[test]
fn a_section_whose_references_are_all_declined_is_not_outstanding() {
    let mut encoding = Encoding::seeded(512, &[("x-a", "one")], |_| false);
    let trailers = trailers_with(&[("x-a", "one", FieldIndexing::Allow)]);
    let (frame, token) = encoding.tables.encode_headers(stream(4), trailers).unwrap();
    assert_eq!(frame.into_payload().prefix(), SectionPrefix::default());
    assert_eq!(token, None);
    assert_eq!(encoding.offers().len(), 2);
    // The table still has the field, so it is not inserted again.
    assert_eq!(encoding.tables.encoder.inserted(), InsertCount::new(1));
}

#[test]
fn nothing_is_offered_on_a_cancelled_stream_or_at_the_limit() {
    let mut encoding = Encoding::seeded(512, &[("x-a", "one")], |_| true);
    let field = [("x-a", "one", FieldIndexing::Allow)];
    encoding.cancel(4);
    assert_eq!(encoding.lines(4, &field), [Line::Literal]);
    assert_eq!(encoding.offers(), []);

    for _ in 0..1024 {
        assert_eq!(encoding.lines(8, &field), [Line::Entry(0)]);
    }
    assert_eq!(encoding.offers().last().unwrap().outstanding_sections, 1023);
    assert_eq!(encoding.lines(8, &field), [Line::Literal]);
    assert_eq!(encoding.offers(), []);
}

#[test]
fn an_entry_survives_exactly_the_octets_it_is_offered_with() {
    for (field, index) in [(("x-a", "one"), 0), (("x-b", "two"), 1)] {
        for over in [0, 1] {
            let mut encoding = Encoding::seeded(128, &[("x-a", "one"), ("x-b", "two")], |_| false);
            encoding.lines(4, &[(field.0, field.1, FieldIndexing::NoInsert)]);
            let room = encoding.offers()[0].bytes_until_eviction;
            assert_eq!(room, 52 + 38 * index);

            let value = alloc::vec![b'v'; usize::try_from(room).unwrap() - 32 - 3 + over];
            assert!(
                encoding
                    .tables
                    .encoder
                    .try_insert(b"x-c", &value, true)
                    .is_some()
            );
            let kept = encoding
                .tables
                .encoder
                .has_exact(field.0.as_bytes(), field.1.as_bytes());
            assert_eq!(kept, over == 0, "{field:?}, {over} over");
        }
    }
}

#[test]
fn declining_entries_close_to_eviction_keeps_insertions_going() {
    // Three entries fill a table of 128 octets but for 14. Each section
    // repeats the field that was oldest at first and brings a new one, and
    // none is acknowledged.
    const NEW: [&str; 4] = ["x-d", "x-e", "x-f", "x-g"];
    let inserted = |choose: fn(&Offer) -> bool| {
        let seed = [("x-a", "one"), ("x-b", "two"), ("x-c", "six")];
        let mut encoding = Encoding::seeded(128, &seed, choose);
        NEW.into_iter()
            .filter(|name| {
                encoding.lines(
                    4,
                    &[
                        ("x-a", "one", FieldIndexing::NoInsert),
                        (name, "new", FieldIndexing::Allow),
                    ],
                );
                encoding.deliver()
            })
            .count()
    };
    assert_eq!(inserted(|_| true), 0);
    assert_eq!(inserted(|offer| offer.bytes_until_eviction >= 38), 4);
}
