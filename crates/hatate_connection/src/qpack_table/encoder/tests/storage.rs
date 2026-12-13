//! The encoder table over each record queue that can hold its entries: the
//! entries that insertions add and evictions take away are the entries the
//! peer's decoder table holds, found by their content and referred to by
//! their absolute index. A queue may also refuse an entry that the table has
//! room for, and then the table stays as it was; a queue that breaks its
//! contract stops the insertions and nothing else.

use alloc::{vec, vec::Vec};

use bytes::Buf as _;
use nitori_buffer::record_queue::{
    IndexedRecordQueue, Record, RecordPushError, RecordQueue, RecordWriter, WithByteCapacity,
    block::BlockRecordQueue, boxed::BoxedRecordQueue,
};

use super::*;

type Block = BlockRecordQueue<EncoderEntryMeta, 128>;
type Boxed = BoxedRecordQueue<EncoderEntryMeta>;

/// A table with `capacity` octets that the peer allows in full, for every
/// entry to be acknowledged at once.
fn table<S: EncoderStore>(capacity: u32) -> EncoderTable<AllowAllPolicy, S> {
    let capacity = VarInt::from_u32(capacity);
    let mut table = EncoderTable::new(capacity, AllowAllPolicy);
    assert_eq!(table.apply_peer_settings(capacity), Some(capacity));
    table
}

fn decoder(capacity: u32) -> DecoderTable {
    let mut decoder = DecoderTable::new(VarInt::from_u32(capacity));
    decoder.set_capacity(u64::from(capacity)).unwrap();
    decoder
}

/// The name `x-NN` of 4 bytes.
fn name(index: u8) -> [u8; 4] {
    [b'x', b'-', b'0' + index / 10, b'0' + index % 10]
}

/// A value of 32 bytes, so that the entry is 68 octets.
fn value(index: u8) -> [u8; 32] {
    [b'a' + index % 26; 32]
}

/// Inserts the entry `index` and gives its instruction to `decoder`.
fn insert<S: EncoderStore>(
    table: &mut EncoderTable<AllowAllPolicy, S>,
    decoder: &mut DecoderTable,
    capacity: u32,
    index: u8,
) -> Vec<u8> {
    let inserted = table
        .try_insert(&name(index), &value(index), true)
        .expect("the entry is inserted");
    Bytes::from(inserted.instruction.clone())
        .sync_apply_to_decoder_unpin(decoder, VarInt::from_u32(capacity))
        .unwrap();
    inserted.instruction
}

fn entry_of(decoder: &DecoderTable, index: u64) -> Option<(Vec<u8>, Vec<u8>)> {
    let entry = decoder.entry(AbsoluteIndex::new(index))?;
    Some((entry.name.to_vec(), entry.value.to_vec()))
}

fn finds_entries_by_content_once_they_are_acknowledged<S: EncoderStore>() {
    let mut encoder = table::<S>(512);
    let mut decoder = decoder(512);
    insert(&mut encoder, &mut decoder, 512, 0);
    insert(&mut encoder, &mut decoder, 512, 1);
    assert_eq!(encoder.size(), 136);

    // not acknowledged: found for deduplication, not to refer to
    assert!(encoder.has_exact(&name(0), &value(0)));
    assert_eq!(encoder.find_known_exact(&name(0), &value(0)), None);
    assert_eq!(encoder.find_known_name(&name(0)), None);
    assert_eq!(encoder.find_any_name(&name(1)), Some(AbsoluteIndex::new(1)));

    encoder.apply(&increment(1)).unwrap();
    let first = Some(AbsoluteIndex::new(0));
    assert_eq!(encoder.find_known_exact(&name(0), &value(0)), first);
    assert_eq!(encoder.find_known_name(&name(0)), first);
    // the same length, but not the same bytes
    assert_eq!(encoder.find_known_exact(&name(0), &value(1)), None);
    assert_eq!(encoder.find_known_exact(&name(1), &value(0)), None);
    assert_eq!(encoder.find_known_name(&name(1)), None);

    // the input need not be one slice
    let (name_bytes, value_bytes) = (name(0), value(0));
    let (name_head, name_tail) = name_bytes.split_at(1);
    let (value_head, value_tail) = value_bytes.split_at(17);
    let name_pieces = name_head.chain(name_tail);
    let value_pieces = value_head.chain(value_tail);
    assert_eq!(encoder.find_known_exact(&name_pieces, &value_pieces), first);

    // a name of an entry, and another value: a reference to the name
    let inserted = encoder
        .try_insert(&name(0), &value(2), true)
        .expect("the entry is inserted");
    assert_eq!(
        inserted.instruction[0] & 0xc0,
        0x80,
        "a dynamic name reference"
    );
    Bytes::from(inserted.instruction)
        .sync_apply_to_decoder_unpin(&mut decoder, VarInt::from_u32(512))
        .unwrap();
    assert_eq!(
        entry_of(&decoder, 2),
        Some((name(0).to_vec(), value(2).to_vec()))
    );
    assert!(encoder.has_exact(&name(0), &value(2)));
    assert!(!encoder.has_exact(&name(1), &value(2)));
    // an entry without name and value
    assert!(encoder.try_insert(b"", b"", true).is_some());
    assert!(encoder.has_exact(b"", b""));
    assert_eq!(encoder.size(), 136 + 68 + 32);
}

fn evicts_the_entries_the_decoder_evicts<S: EncoderStore>() {
    // five entries of 68 octets fit, the sixth evicts the oldest
    let mut encoder = table::<S>(400);
    let mut decoder = decoder(400);
    for index in 0..40 {
        insert(&mut encoder, &mut decoder, 400, index);
        encoder.apply(&increment(1)).unwrap();
        assert_eq!(encoder.inserted(), InsertCount::new(u64::from(index) + 1));
        assert_eq!(encoder.known_received(), encoder.inserted());
        assert!(encoder.size() <= 400);
        for earlier in 0..=index {
            let held = entry_of(&decoder, u64::from(earlier)).is_some();
            assert_eq!(held, earlier + 5 > index, "entry {earlier} at {index}");
            assert_eq!(encoder.has_exact(&name(earlier), &value(earlier)), held);
            let expected = held.then_some(AbsoluteIndex::new(u64::from(earlier)));
            assert_eq!(
                encoder.find_known_exact(&name(earlier), &value(earlier)),
                expected
            );
            assert_eq!(encoder.find_known_name(&name(earlier)), expected);
            assert_eq!(encoder.find_any_name(&name(earlier)), expected);
        }
    }
    assert_eq!(encoder.size(), 340);
}

fn a_name_reference_survives_the_eviction_of_its_entry<S: EncoderStore>() {
    let mut encoder = table::<S>(400);
    let mut decoder = decoder(400);
    for index in 0..5 {
        insert(&mut encoder, &mut decoder, 400, index);
    }
    encoder.apply(&increment(5)).unwrap();
    // the entry 0 is evicted by the insertion that refers to its name: the
    // decoder resolves the reference before it evicts
    let inserted = encoder
        .try_insert(&name(0), &value(9), true)
        .expect("the entry is inserted");
    assert_eq!(
        inserted.instruction[0] & 0xc0,
        0x80,
        "a dynamic name reference"
    );
    Bytes::from(inserted.instruction)
        .sync_apply_to_decoder_unpin(&mut decoder, VarInt::from_u32(400))
        .unwrap();
    assert_eq!(entry_of(&decoder, 0), None);
    assert_eq!(
        entry_of(&decoder, 5),
        Some((name(0).to_vec(), value(9).to_vec()))
    );
    assert!(!encoder.has_exact(&name(0), &value(0)));
    assert!(encoder.has_exact(&name(0), &value(9)));
}

fn a_referenced_entry_blocks_eviction<S: EncoderStore>() {
    // two entries of 68 octets fill the table
    let mut encoder = table::<S>(136);
    let mut decoder = decoder(136);
    insert(&mut encoder, &mut decoder, 136, 0);
    insert(&mut encoder, &mut decoder, 136, 1);
    assert!(encoder.try_insert(&name(2), &value(2), true).is_none());

    // acknowledged, and a section refers to the oldest
    encoder.apply(&increment(2)).unwrap();
    encoder.retain_entry(AbsoluteIndex::new(0));
    let token = encoder
        .record_outstanding(stream(0), InsertCount::new(1), vec![AbsoluteIndex::new(0)])
        .unwrap();
    assert!(encoder.try_insert(&name(2), &value(2), true).is_none());
    assert_eq!(encoder.inserted(), InsertCount::new(2));
    assert_eq!(encoder.size(), 136);
    assert!(encoder.has_exact(&name(0), &value(0)));

    encoder.rollback_outstanding(stream(0), token);
    insert(&mut encoder, &mut decoder, 136, 2);
    assert_eq!(entry_of(&decoder, 0), None);
    assert!(!encoder.has_exact(&name(0), &value(0)));
    assert!(encoder.has_exact(&name(1), &value(1)));
    assert!(encoder.has_exact(&name(2), &value(2)));
}

macro_rules! for_each_storage {
    ($($test:ident),+ $(,)?) => {
        mod ring {
            use super::*;
            $(#[test]
            fn $test() {
                super::$test::<Ring>();
            })+
        }
        mod block {
            use super::*;
            $(#[test]
            fn $test() {
                super::$test::<Block>();
            })+
        }
        mod boxed {
            use super::*;
            $(#[test]
            fn $test() {
                super::$test::<Boxed>();
            })+
        }
    };
}

for_each_storage!(
    finds_entries_by_content_once_they_are_acknowledged,
    evicts_the_entries_the_decoder_evicts,
    a_name_reference_survives_the_eviction_of_its_entry,
    a_referenced_entry_blocks_eviction,
);

/// The name `x-name-N` of 8 bytes.
fn long_name(index: u8) -> [u8; 8] {
    [b'x', b'-', b'n', b'a', b'm', b'e', b'-', b'0' + index]
}

/// Inserts the entry of 40 bytes that `index` names, 72 octets, and gives its
/// instruction to `decoder`.
fn insert_small(
    table: &mut EncoderTable<AllowAllPolicy, Block>,
    decoder: &mut DecoderTable,
    index: u8,
) {
    let inserted = table
        .try_insert(&long_name(index), &value(index), true)
        .expect("the entry is inserted");
    Bytes::from(inserted.instruction)
        .sync_apply_to_decoder_unpin(decoder, VarInt::from_u32(300))
        .unwrap();
}

#[test]
fn a_refused_entry_leaves_the_table_as_the_decoder_has_it() {
    // Blocks of 128 bytes, and room for two of them. Entries of 40 bytes take
    // three to a block, so four of them, 288 octets of the 300, hold two
    // blocks, and an entry of 100 bytes fits neither of them.
    let mut encoder = table::<Block>(300);
    let mut decoder = decoder(300);
    for index in 0..4 {
        insert_small(&mut encoder, &mut decoder, index);
    }
    encoder.apply(&increment(4)).unwrap();
    assert_eq!(encoder.size(), 288);

    // The table has room for it after it evicts the two oldest entries, but
    // the queue would not take it, so nothing is evicted.
    let large = [b'z'; 92];
    assert!(encoder.try_insert(&long_name(4), &large, true).is_none());
    assert!(!encoder.storage_failed);
    assert_eq!(encoder.inserted(), InsertCount::new(4));
    assert_eq!(encoder.size(), 288);
    assert_eq!(encoder.entries.len(), 4);
    // every entry is found and referred to, as the decoder holds it
    for index in 0..4 {
        let found = Some(AbsoluteIndex::new(u64::from(index)));
        assert_eq!(
            encoder.find_known_exact(&long_name(index), &value(index)),
            found
        );
        assert_eq!(encoder.find_known_name(&long_name(index)), found);
        assert_eq!(encoder.find_any_name(&long_name(index)), found);
        assert!(entry_of(&decoder, u64::from(index)).is_some());
    }
    encoder.retain_entry(AbsoluteIndex::new(0));
    assert_eq!(encoder.entries.get(0).unwrap().meta.ref_count, 1);
    encoder.release_entry(AbsoluteIndex::new(0));
    assert_eq!(encoder.entries.get(0).unwrap().meta.ref_count, 0);

    // An entry the queue takes after the oldest is evicted is inserted as
    // before, and the decoder evicts the same entries.
    insert_small(&mut encoder, &mut decoder, 5);
    assert_eq!(encoder.size(), 288);
    assert_eq!(entry_of(&decoder, 0), None);
    assert!(entry_of(&decoder, 1).is_some());
    assert!(!encoder.has_exact(&long_name(0), &value(0)));

    insert_small(&mut encoder, &mut decoder, 6);
    assert_eq!(encoder.size(), 288);
    assert_eq!(entry_of(&decoder, 1), None);
    assert!(entry_of(&decoder, 2).is_some());

    insert_small(&mut encoder, &mut decoder, 7);
    assert_eq!(encoder.size(), 288);
    assert_eq!(encoder.inserted(), InsertCount::new(7));
    assert_eq!(entry_of(&decoder, 2), None);
    for (abs, index) in [(3, 3), (4, 5), (5, 6), (6, 7)] {
        assert_eq!(
            entry_of(&decoder, abs),
            Some((long_name(index).to_vec(), value(index).to_vec()))
        );
    }
    assert!(!encoder.has_exact(&long_name(2), &value(2)));
    assert!(encoder.has_exact(&long_name(3), &value(3)));
}

/// A queue that answers that every record fits, and then does not keep its
/// word: it refuses to take a record after some pushes, to give back a
/// record after some discards, or to give out the oldest record.
#[derive(Debug)]
struct Liar {
    inner: Ring,
    pushes_left: usize,
    discards_left: usize,
    hides_oldest: bool,
}

impl WithByteCapacity for Liar {
    fn with_byte_capacity(byte_capacity: usize) -> Self {
        Self {
            inner: Ring::with_byte_capacity(byte_capacity),
            pushes_left: usize::MAX,
            discards_left: usize::MAX,
            hides_oldest: false,
        }
    }
}

impl RecordQueue for Liar {
    type Meta = EncoderEntryMeta;
    type Owned = <Ring as RecordQueue>::Owned;

    fn push_with<F: FnOnce(&mut RecordWriter<'_>)>(
        &mut self,
        meta: EncoderEntryMeta,
        len: usize,
        fill: F,
    ) -> Result<(), RecordPushError<EncoderEntryMeta>> {
        if self.pushes_left == 0 {
            return Err(RecordPushError::Full { meta, len });
        }
        self.pushes_left -= 1;
        self.inner.push_with(meta, len, fill)
    }

    fn pop_front(&mut self) -> Option<Record<EncoderEntryMeta, Self::Owned>> {
        self.inner.pop_front()
    }

    fn discard_front(&mut self) -> Option<EncoderEntryMeta> {
        if self.discards_left == 0 {
            return None;
        }
        self.discards_left -= 1;
        self.inner.discard_front()
    }

    fn fits_after_discard_front(&self, _count: usize, _len: usize) -> bool {
        true
    }

    fn len(&self) -> usize {
        self.inner.len()
    }

    fn held_bytes(&self) -> usize {
        self.inner.held_bytes()
    }
}

impl IndexedRecordQueue for Liar {
    type RecordBytes<'a> = <Ring as IndexedRecordQueue>::RecordBytes<'a>;

    fn get(&self, index: usize) -> Option<Record<&EncoderEntryMeta, Self::RecordBytes<'_>>> {
        if self.hides_oldest && index == 0 {
            return None;
        }
        self.inner.get(index)
    }

    fn meta_mut(&mut self, index: usize) -> Option<&mut EncoderEntryMeta> {
        self.inner.meta_mut(index)
    }
}

/// The entry `index` of `encoder` is found by its content and its name, and a
/// section can refer to it and let go.
fn assert_refers_to<S: EncoderStore>(encoder: &mut EncoderTable<AllowAllPolicy, S>, index: u8) {
    let absolute = AbsoluteIndex::new(u64::from(index));
    assert_eq!(
        encoder.find_known_exact(&name(index), &value(index)),
        Some(absolute)
    );
    assert_eq!(encoder.find_known_name(&name(index)), Some(absolute));
    encoder.retain_entry(absolute);
    encoder.release_entry(absolute);
}

#[test]
fn a_queue_that_refuses_after_it_dropped_entries_stops_the_insertions() {
    let mut encoder = table::<Liar>(136);
    let mut decoder = decoder(136);
    encoder.entries.pushes_left = 2;
    insert(&mut encoder, &mut decoder, 136, 0);
    insert(&mut encoder, &mut decoder, 136, 1);
    encoder.apply(&increment(2)).unwrap();

    // The queue says the entry fits after the oldest is discarded, and
    // refuses it. No instruction goes to the decoder, which holds both.
    assert!(encoder.try_insert(&name(2), &value(2), true).is_none());
    assert!(encoder.storage_failed);
    assert_eq!(encoder.inserted(), InsertCount::new(2));
    assert_eq!(encoder.size(), 136, "the decoder still counts both");
    assert_eq!(encoder.entries.len(), 1);
    assert!(entry_of(&decoder, 0).is_some());
    assert!(entry_of(&decoder, 1).is_some());

    // the entry that is left keeps its absolute index
    assert!(!encoder.has_exact(&name(0), &value(0)));
    assert_refers_to(&mut encoder, 1);
    assert_eq!(encoder.entries.get(0).unwrap().meta.ref_count, 0);

    // no entry is inserted any more, though the queue would take one now
    encoder.entries.pushes_left = usize::MAX;
    assert!(encoder.try_insert(&name(3), &value(3), true).is_none());
    assert_eq!(encoder.inserted(), InsertCount::new(2));
    assert_eq!(encoder.entries.len(), 1);
}

#[test]
fn a_queue_that_does_not_give_back_a_record_it_holds_stops_the_insertions() {
    // three entries of 68 octets, and one of 136 that evicts two of them
    let mut encoder = table::<Liar>(204);
    let mut decoder = decoder(204);
    for index in 0..3 {
        insert(&mut encoder, &mut decoder, 204, index);
    }
    encoder.apply(&increment(3)).unwrap();
    encoder.entries.discards_left = 1;

    let large = [b'q'; 100];
    assert!(encoder.try_insert(&name(3), &large, true).is_none());
    assert!(encoder.storage_failed);
    assert_eq!(encoder.inserted(), InsertCount::new(3));
    assert_eq!(encoder.size(), 204);
    assert_eq!(encoder.entries.len(), 2);
    for index in 0..3u64 {
        assert!(entry_of(&decoder, index).is_some());
    }
    assert!(!encoder.has_exact(&name(0), &value(0)));
    assert_refers_to(&mut encoder, 1);
    assert_refers_to(&mut encoder, 2);
    encoder.entries.discards_left = usize::MAX;
    assert!(encoder.try_insert(&name(4), &value(4), true).is_none());
    assert_eq!(encoder.inserted(), InsertCount::new(3));
}

#[test]
fn a_queue_that_does_not_give_out_a_record_only_keeps_the_entry_out() {
    let mut encoder = table::<Liar>(136);
    let mut decoder = decoder(136);
    insert(&mut encoder, &mut decoder, 136, 0);
    insert(&mut encoder, &mut decoder, 136, 1);
    encoder.apply(&increment(2)).unwrap();

    // nothing was dropped when the oldest record was found missing
    encoder.entries.hides_oldest = true;
    assert!(encoder.try_insert(&name(2), &value(2), true).is_none());
    assert!(!encoder.storage_failed);
    assert_eq!(encoder.size(), 136);
    assert_eq!(encoder.entries.len(), 2);
    assert_refers_to(&mut encoder, 1);

    encoder.entries.hides_oldest = false;
    insert(&mut encoder, &mut decoder, 136, 2);
    assert_eq!(entry_of(&decoder, 0), None);
    assert!(encoder.has_exact(&name(2), &value(2)));
}
