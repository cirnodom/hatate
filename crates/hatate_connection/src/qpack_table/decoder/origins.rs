//! Decoder insertions lend the old entry to the recorder before evicting it.
use super::*;
use crate::{origins::DecodedField, quic::StreamId};
use hatate_qpack::encoder_instruction::{EncoderStream, EncoderStreamLimits};
use nitori_call::ReceiverAccess;
use nitori_io::{Read, ReadChunk};

/// Deliberately neither Clone nor Debug. A duplicate receives its own key.
struct Key(u64);

#[derive(Default)]
struct Recorder {
    insertions: Vec<(u64, Option<u64>)>,
}

impl DecoderOrigins<()> for Recorder {
    type Entry = Key;
    type Line = ();

    fn insert<S: AsRef<[u8]>>(&mut self, input: Insertion<'_, S, (), Key>) -> Key {
        let parent = input.reference.map(|reference| {
            assert_eq!(reference.entry.0, reference.index.get());
            reference.index.get()
        });
        self.insertions.push((input.index.get(), parent));
        Key(input.index.get())
    }

    fn field(&mut self, _: DecodedField<'_, (), Key>) {
        unreachable!("an encoder instruction is not a field line")
    }
}

#[nitori_call::call(sync)]
async fn read_instruction<F: ReadChunk<Metadata = ()>>(
    bytes: &mut impl ReceiverAccess<Family = F>,
) -> EncoderInstruction<EntryBytes, Vec<u8>>
where
    <F as Read>::Error: core::fmt::Debug,
{
    let limits = EncoderStreamLimits::for_table_capacity(VarInt::from_u32(256));
    EncoderStream::new(bytes, limits)
        .next_instruction::<EntryBytes, Vec<u8>, (), _>()
        .await
        .unwrap()
        .unwrap()
}

fn apply(
    table: &mut DecoderTable<Key>,
    recorder: &mut Recorder,
    wire: &'static [u8],
) -> Result<(), EncoderInstructionError> {
    let span = Span {
        stream: StreamId::new(VarInt::from_u32(2)),
        range: 1..1 + wire.len() as u64,
    };
    let mut bytes = Bytes::from_static(wire);
    let instruction = bytes.sync_read_instruction_unpin();
    assert!(bytes.is_empty());
    table.apply_with_origins(recorder, Some(span), instruction)
}

#[test]
fn only_successful_insertions_are_recorded() {
    let mut table = DecoderTable::empty(VarInt::from_u32(34));
    let mut recorder = Recorder::default();
    // Set capacity to 34 and insert x: a, filling it.
    apply(&mut table, &mut recorder, &[0x3f, 3]).unwrap();
    apply(&mut table, &mut recorder, &[0x41, b'x', 1, b'a']).unwrap();
    for wire in [&[1][..], &[0x81, 0][..]] {
        assert_eq!(
            apply(&mut table, &mut recorder, wire),
            Err(EncoderInstructionError::MissingEntry)
        );
    }
    // Reference the existing name but supply a value one octet too long.
    assert_eq!(
        apply(&mut table, &mut recorder, &[0x80, 2, b'b', b'c']),
        Err(EncoderInstructionError::EntryAboveCapacity {
            size: 35,
            capacity: 34
        })
    );
    assert_eq!(recorder.insertions, [(0, None)]);
    assert_eq!(table.total_inserts().get(), 1);
    assert_eq!(table.origin(AbsoluteIndex::ZERO).unwrap().0, 0);
}

#[test]
fn duplicate_and_name_reference_can_evict_their_own_source() {
    let mut table = DecoderTable::empty(VarInt::from_u32(34));
    let mut recorder = Recorder::default();
    table.set_capacity(34).unwrap();
    apply(&mut table, &mut recorder, &[0x41, b'x', 1, b'a']).unwrap();
    apply(&mut table, &mut recorder, &[0]).unwrap();
    assert!(table.origin(AbsoluteIndex::ZERO).is_none());
    let duplicate = table.entry(AbsoluteIndex::new(1)).unwrap();
    assert_eq!(duplicate.name.as_ref(), b"x");
    assert_eq!(duplicate.value.as_ref(), b"a");

    apply(&mut table, &mut recorder, &[0x80, 1, b'b']).unwrap();
    assert!(table.origin(AbsoluteIndex::new(1)).is_none());
    let named = table.entry(AbsoluteIndex::new(2)).unwrap();
    assert_eq!(named.name.as_ref(), b"x");
    assert_eq!(named.value.as_ref(), b"b");
    assert_eq!(table.origin(AbsoluteIndex::new(2)).unwrap().0, 2);
    assert_eq!(recorder.insertions, [(0, None), (1, Some(0)), (2, Some(1))]);
}

#[test]
fn static_names_do_not_borrow_a_dynamic_origin() {
    let mut table = DecoderTable::empty(VarInt::from_u32(128));
    let mut recorder = Recorder::default();
    table.set_capacity(128).unwrap();
    apply(&mut table, &mut recorder, &[0x41, b'x', 1, b'a']).unwrap();
    // Static index zero is :authority, not the entry just inserted.
    apply(&mut table, &mut recorder, &[0xc0, 0]).unwrap();
    let entry = table.entry(AbsoluteIndex::new(1)).unwrap();
    assert_eq!(entry.name.as_ref(), b":authority");
    assert!(entry.value.is_empty());
    assert_eq!(recorder.insertions, [(0, None), (1, None)]);
}
