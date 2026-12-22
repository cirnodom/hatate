//! Which entries of the dynamic table a field line refers to: the encoder finds
//! the entry, and the policy says whether to use it.

use nitori_bytes::AsBuf;
use sakuya_var_int::VarInt;

use hatate_qpack::section::AbsoluteIndex;

use super::{EncoderStore, EncoderTable, MAX_OUTSTANDING_SECTIONS};
use crate::policy::{DynamicTablePolicy, ReferenceCandidate, ReferenceKind};

impl<P: DynamicTablePolicy, S: EncoderStore> EncoderTable<P, S> {
    /// The acknowledged entry a field line for `(name, value)` refers to as
    /// `kind` says, if there is one and the policy agrees.
    ///
    /// The caller has checked that the section
    /// [may refer](EncoderTable::may_reference) to entries;
    /// `section_has_references` says whether it already does.
    pub(in crate::qpack_table) fn choose_reference(
        &mut self,
        kind: ReferenceKind,
        name: &(impl AsBuf + ?Sized),
        value: &(impl AsBuf + ?Sized),
        section_has_references: bool,
    ) -> Option<AbsoluteIndex> {
        let index = match kind {
            ReferenceKind::Entry => self.find_known_exact(name, value),
            ReferenceKind::Name => self.find_known_name(name),
        }?;
        let candidate = ReferenceCandidate {
            name,
            value,
            kind,
            bytes_until_eviction: self.bytes_until_eviction(index),
            outstanding_sections: self.outstanding_sections,
            outstanding_limit: MAX_OUTSTANDING_SECTIONS,
            section_has_references,
        };
        self.policy.should_reference(candidate).then_some(index)
    }

    /// The room that is free, and that evicting every entry older than `index`
    /// frees: what can be inserted before `index` itself has to go.
    fn bytes_until_eviction(&self, index: AbsoluteIndex) -> VarInt {
        let free = self.capacity.get().saturating_sub(self.size);
        let older = index.get().saturating_sub(self.oldest_stored());
        let older = usize::try_from(older).unwrap_or(usize::MAX);
        let room = (0..self.entries.len().min(older))
            .filter_map(|position| self.entries.get(position))
            .fold(free, |room, record| room.saturating_add(record.meta.size));
        // The entries fit the capacity, unless the storage broke its contract.
        VarInt::try_from(room).map_or(self.capacity, |room| room.min(self.capacity))
    }
}
