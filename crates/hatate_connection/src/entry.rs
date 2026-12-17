//! The connection entry types for external lending
//! ([`ConnectionHandle::lend_connection`],
//! [`ConnectionHandle::lend_connection_with`]): [`ConnectionLoan`],
//! [`ConnectionEnded`], and the traits locating records kept outside the tree
//! once a connection ends ([`RemainsOfPart`], [`KeptOutside`]).

use nitori_driver::{
    call::RootOf,
    driver::{ExternalAuthority, Lend, Lent},
    need::Need,
};

#[cfg(doc)]
use crate::ConnectionHandle;
use crate::{
    ConnectionComposition,
    composition::EndedOutside,
    error::ConnectionEnd,
    protocol::{FindPartKept, PartKeeps},
};

/// What a connection entry lends an operation (`ConnectionLoan`): the needs
/// `N` at the connection root node while the tree is live, or how the
/// connection ended and the record `Kept` kept outside the tree once dropped.
pub enum ConnectionLoan<'a, C, N, Kept>
where
    C: ConnectionComposition,
    C::Driver: Lend<RootOf<C::Driver>, N>,
    N: Need,
{
    /// The connection tree is live: the needs `N` lent at the root node.
    Live(Lent<'a, C::Driver, RootOf<C::Driver>, N>),
    /// The connection ended and its tree was dropped.
    Ended(ConnectionEnded<Kept>),
}

/// How a connection ended and the record kept outside its tree
/// (`ConnectionEnded`).
///
/// Under [`ConnectionHandle::lend_connection`], `kept` is a shared reference
/// (`&K`); under [`ConnectionHandle::lend_connection_with`], it is an
/// exclusive reference (`&mut K`) gated by `K`'s authority proof.
///
/// A shared `kept` reference from `lend_connection` cannot be mutated:
///
/// ```compile_fail,E0594
/// use hatate_connection::ConnectionEnded;
///
/// fn clear<K: Default>(ended: ConnectionEnded<&'_ K>) {
///     *ended.kept = K::default();
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionEnded<Kept> {
    /// How the connection ended.
    pub end: ConnectionEnd,
    /// The record kept outside the tree (`&K` on `lend_connection`, `&mut K` on
    /// `lend_connection_with`).
    pub kept: Kept,
}

mod sealed {
    use crate::{ConnectionComposition, composition::EndedOutside};

    pub struct Records<'a, T: ConnectionComposition>(pub(crate) &'a EndedOutside<T>);
    pub struct RecordsMut<'a, T: ConnectionComposition>(pub(crate) &'a mut EndedOutside<T>);

    /// Locates `Self` inside the records kept outside the tree once the
    /// connection has ended.
    pub trait Outside<T: ConnectionComposition>: Default + 'static {
        /// Borrows `&Self` from the ended connection's outside storage.
        fn get_kept(records: Records<'_, T>) -> &Self;

        /// Mutably borrows `&mut Self` from the ended connection's outside
        /// storage.
        fn get_kept_mut(records: RecordsMut<'_, T>) -> &mut Self;
    }
}

/// A record that protocol parts keep outside the connection tree once the
/// connection has ended (`KeptOutside`).
///
/// Implemented automatically for `()` (which keeps nothing) and for any type
/// implementing [`RemainsOfPart`] whose owning part is in `T::Protocol`.
pub trait KeptOutside<T: ConnectionComposition>: sealed::Outside<T> {
    /// The proof type required to borrow `&mut Self` after the tree ended.
    type Authority: Copy + 'static;
}

impl<T: ConnectionComposition> KeptOutside<T> for () {
    type Authority = ();
}

impl<T, K> KeptOutside<T> for K
where
    T: ConnectionComposition<Protocol: FindPartKept<T, K::Part>>,
    K: RemainsOfPart,
    K::Part: PartKeeps<T, Kept = K>,
{
    type Authority = K::Authority;
}

/// Identifies the protocol part that owns this outside record
/// (`RemainsOfPart`), along with the [`ExternalAuthority`] proof required to
/// borrow it mutably after the tree has ended.
pub trait RemainsOfPart: ExternalAuthority + Default + 'static {
    /// The protocol part that extracts and owns this record ([`PartKeeps`]).
    type Part;
}

impl<T: ConnectionComposition> sealed::Outside<T> for () {
    fn get_kept(records: sealed::Records<'_, T>) -> &Self {
        &records.0.unit
    }

    fn get_kept_mut(records: sealed::RecordsMut<'_, T>) -> &mut Self {
        &mut records.0.unit
    }
}

impl<T, K> sealed::Outside<T> for K
where
    T: ConnectionComposition<Protocol: FindPartKept<T, K::Part>>,
    K: RemainsOfPart,
    K::Part: PartKeeps<T, Kept = K>,
{
    fn get_kept(records: sealed::Records<'_, T>) -> &Self {
        <T::Protocol as FindPartKept<T, K::Part>>::get(&records.0.parts)
    }

    fn get_kept_mut(records: sealed::RecordsMut<'_, T>) -> &mut Self {
        <T::Protocol as FindPartKept<T, K::Part>>::get_mut(&mut records.0.parts)
    }
}

pub(crate) fn get_kept<T: ConnectionComposition, K: KeptOutside<T>>(
    outside: &EndedOutside<T>,
) -> &K {
    K::get_kept(sealed::Records(outside))
}

pub(crate) fn get_kept_mut<T: ConnectionComposition, K: KeptOutside<T>>(
    outside: &mut EndedOutside<T>,
) -> &mut K {
    K::get_kept_mut(sealed::RecordsMut(outside))
}
