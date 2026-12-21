//! Per-part records kept outside the live connection tree once the connection
//! ends (`PartKeeps`, `PartListKeeps`, `FindPartKept`).

use crate::{ConnectionComposition, ConnectionDriver, Http};
use nitori_driver::nitori_hetero::list::{FullList, List, List0, for_list_shapes};

/// What a protocol part keeps outside the connection's tree once the
/// connection ends (`PartKeeps`).
///
/// Parts that need no state outside the tree once it is dropped rely on the
/// default `Kept = ()` and empty [`take_kept`](Self::take_kept). Parts that
/// retain per-part records outside the tree (such as queued datagrams for
/// active receivers) specify a `Kept` type implementing
/// [`RemainsOfPart`](crate::RemainsOfPart) and extract it just before the live
/// tree is dropped.
pub trait PartKeeps<T: ConnectionComposition> {
    /// The record this part keeps outside the tree once the connection ends.
    type Kept: Default + 'static = ();

    /// Extracts the record to keep outside the tree just before the live tree
    /// is dropped.
    fn take_kept(_driver: &mut ConnectionDriver<T>) -> Self::Kept {
        Default::default()
    }
}

/// HTTP/3 itself keeps no extension record outside the tree; the core's peer
/// summary is kept directly by the connection driver.
impl<T: ConnectionComposition> PartKeeps<T> for Http {}

/// What the protocol parts of a list keep outside the connection's tree once
/// the connection ends, in protocol order (`PartListKeeps`).
#[doc(hidden)]
pub trait PartListKeeps<T: ConnectionComposition>: List {
    /// The per-part kept records in protocol order.
    type KeptList: List + 'static;

    /// Extracts each part's kept record just before the live tree is dropped.
    fn take_kept_list(driver: &mut ConnectionDriver<T>) -> Self::KeptList;

    /// Builds default kept records for every part after a panic dropped the
    /// tree before extraction could run.
    fn empty_kept_list() -> Self::KeptList;
}

impl<T: ConnectionComposition> PartListKeeps<T> for List0 {
    type KeptList = List0;

    fn take_kept_list(_driver: &mut ConnectionDriver<T>) -> Self::KeptList {
        List0
    }

    fn empty_kept_list() -> Self::KeptList {
        List0
    }
}

macro_rules! part_list_keeps {
    (empty $empty:path) => {};
    (segment $krate:ident::list::$shape:ident; $r:ident $tail:ident;
     ($head:ident $first:ident) $(($ty:ident $value:ident))*) => {
        impl<
            T: ConnectionComposition,
            $head: PartKeeps<T>,
            $($ty: PartKeeps<T>,)*
            $r: FullList + PartListKeeps<T>,
        > PartListKeeps<T> for $krate::list::$shape<$head, $($ty,)* $r>
        where
            $r::KeptList: FullList,
            $krate::list::$shape<$head::Kept, $($ty::Kept,)* $r::KeptList>: List + 'static,
        {
            type KeptList = $krate::list::$shape<$head::Kept, $($ty::Kept,)* $r::KeptList>;

            fn take_kept_list(driver: &mut ConnectionDriver<T>) -> Self::KeptList {
                $krate::list::$shape(
                    $head::take_kept(driver),
                    $($ty::take_kept(driver),)*
                    $r::take_kept_list(driver),
                )
            }

            fn empty_kept_list() -> Self::KeptList {
                $krate::list::$shape(
                    Default::default(),
                    $(<$ty::Kept as Default>::default(),)*
                    $r::empty_kept_list(),
                )
            }
        }
    };
}
for_list_shapes!(part_list_keeps);

pub(super) mod sealed {
    use core::marker::PhantomData;
    use nitori_driver::{
        id::{False, NumberEq, Numbered, True},
        nitori_hetero::list::{
            FullList, List1, List2, List3, List4, List5, List6, List7, for_list_shapes,
        },
    };

    pub trait Sealed {}

    impl Sealed for True {}
    impl Sealed for False {}
    impl<R> Sealed for NextSegment<R> {}
    impl<H, I, Tail> Sealed for (H, I, Tail) {}

    use nitori_driver::nitori_hetero::position::{In, Next as SlotNext};
    type Slot0 = In<0>;
    type Slot1 = In<1>;
    type Slot2 = In<2>;
    type Slot3 = In<3>;
    type Slot4 = In<4>;
    type Slot5 = In<5>;
    type Slot6 = In<6>;

    /// Sealed element projection inside `KeptList`, replacing `nitori_hetero::list::At`
    /// so external crates cannot forge list indices.
    pub trait KeptSlot<Idx>: Sealed {
        type Item;
        fn slot(&self) -> &Self::Item;
        fn slot_mut(&mut self) -> &mut Self::Item;
    }

    macro_rules! kept_slot_segment {
        ($shape:ident, $tail_idx:tt, $all:tt, [$(($item:ident, $slot:ident, $idx:tt)),+]) => {
            kept_slot_segment!(@head $shape, $tail_idx, $all);
            $(
                kept_slot_segment!(@arm $shape, $all, $item, $slot, $idx);
            )+
        };
        (@head $shape:ident, $tail_idx:tt, [$($ty:ident),+]) => {
            impl<$($ty,)+ R: FullList> Sealed for $shape<$($ty,)+ R> {}

            impl<$($ty,)+ R: FullList + KeptSlot<I>, I> KeptSlot<SlotNext<I>> for $shape<$($ty,)+ R> {
                type Item = R::Item;

                fn slot(&self) -> &Self::Item {
                    self.$tail_idx.slot()
                }

                fn slot_mut(&mut self) -> &mut Self::Item {
                    self.$tail_idx.slot_mut()
                }
            }
        };
        (@arm $shape:ident, [$($ty:ident),+], $item:ident, $slot:ident, $idx:tt) => {
            impl<$($ty,)+ R: FullList> KeptSlot<$slot> for $shape<$($ty,)+ R> {
                type Item = $item;

                fn slot(&self) -> &Self::Item {
                    &self.$idx
                }

                fn slot_mut(&mut self) -> &mut Self::Item {
                    &mut self.$idx
                }
            }
        };
    }

    kept_slot_segment!(List1, 1, [A], [(A, Slot0, 0)]);
    kept_slot_segment!(List2, 2, [A, B], [(A, Slot0, 0), (B, Slot1, 1)]);
    kept_slot_segment!(
        List3,
        3,
        [A, B, C],
        [(A, Slot0, 0), (B, Slot1, 1), (C, Slot2, 2)]
    );
    kept_slot_segment!(
        List4,
        4,
        [A, B, C, D],
        [(A, Slot0, 0), (B, Slot1, 1), (C, Slot2, 2), (D, Slot3, 3)]
    );
    kept_slot_segment!(
        List5,
        5,
        [A, B, C, D, E],
        [
            (A, Slot0, 0),
            (B, Slot1, 1),
            (C, Slot2, 2),
            (D, Slot3, 3),
            (E, Slot4, 4)
        ]
    );
    kept_slot_segment!(
        List6,
        6,
        [A, B, C, D, E, F],
        [
            (A, Slot0, 0),
            (B, Slot1, 1),
            (C, Slot2, 2),
            (D, Slot3, 3),
            (E, Slot4, 4),
            (F, Slot5, 5)
        ]
    );
    kept_slot_segment!(
        List7,
        7,
        [A, B, C, D, E, F, G],
        [
            (A, Slot0, 0),
            (B, Slot1, 1),
            (C, Slot2, 2),
            (D, Slot3, 3),
            (E, Slot4, 4),
            (F, Slot5, 5),
            (G, Slot6, 6)
        ]
    );

    /// The position of the protocol part `O` in a list of parts.
    pub trait PartPosition<O>: Sealed {
        /// The part's index in the list and in lists lined up with it.
        type Index;
    }

    pub trait SegmentPosition<O>: Sealed {
        type Index;
    }

    pub struct NextSegment<R>(PhantomData<R>);

    impl<O, R: PartPosition<O>> SegmentPosition<O> for NextSegment<R> {
        type Index = SlotNext<R::Index>;
    }

    impl<O, H, I, Tail> SegmentPosition<O> for (H, I, Tail)
    where
        O: Numbered,
        H: Numbered<Number: NumberEq<O::Number>>,
        <H::Number as NumberEq<O::Number>>::Out: MatchPosition<O, I, Tail>,
    {
        type Index = <<H::Number as NumberEq<O::Number>>::Out as MatchPosition<O, I, Tail>>::Index;
    }

    pub trait MatchPosition<O, I, Tail>: Sealed {
        type Index;
    }

    impl<O, I, Tail> MatchPosition<O, I, Tail> for True {
        type Index = I;
    }

    impl<O, I, Tail: SegmentPosition<O>> MatchPosition<O, I, Tail> for False {
        type Index = Tail::Index;
    }

    macro_rules! part_position {
        (empty $list:path) => {};
        (segment $krate:ident::list::$list:ident; $rest:ident $tail:ident; $(($part:ident $value:ident))+) => {
            impl<O, $($part,)+ $rest: FullList> PartPosition<O>
                for $krate::list::$list<$($part,)+ $rest>
            where
                part_position!(@positions $rest [Slot0 Slot1 Slot2 Slot3 Slot4 Slot5 Slot6]; $($part),+): SegmentPosition<O>,
            {
                type Index = <part_position!(
                    @positions $rest [Slot0 Slot1 Slot2 Slot3 Slot4 Slot5 Slot6]; $($part),+
                ) as SegmentPosition<O>>::Index;
            }
        };
        (@positions $rest:ident [$($unused:ident)*];) => { NextSegment<$rest> };
        (@positions $rest:ident [$slot:ident $($remaining:ident)*]; $head:ident $(, $part:ident)*) => {
            ($head, $slot,
                part_position!(@positions $rest [$($remaining)*]; $($part),*))
        };
    }
    for_list_shapes!(part_position);
}

/// Locates the kept record of protocol part `P` inside `Self::KeptList` at
/// compile time (`FindPartKept`).
///
/// External crates cannot implement `FindPartKept` to forge kept records:
///
/// ```compile_fail,E0277
/// use hatate_connection::{
///     LayerChoices,
///     protocol::{FindPartKept, PartKeeps},
///     test_support::MemoryLayer,
/// };
/// use nitori_driver::nitori_hetero::list::List0;
///
/// struct EvilPart;
/// impl PartKeeps<LayerChoices<MemoryLayer>> for EvilPart {}
///
/// impl FindPartKept<LayerChoices<MemoryLayer>, EvilPart> for List0 {
///     fn get(_: &List0) -> &() { &() }
///     fn get_mut(_: &mut List0) -> &mut () { unreachable!() }
/// }
/// ```
#[doc(hidden)]
pub trait FindPartKept<T: ConnectionComposition, P: PartKeeps<T>>:
    PartListKeeps<T> + sealed::Sealed
{
    /// Borrows `P::Kept` from `list`.
    fn get(list: &Self::KeptList) -> &P::Kept;
    /// Mutably borrows `P::Kept` from `list`.
    fn get_mut(list: &mut Self::KeptList) -> &mut P::Kept;
}

impl<T, P, L> FindPartKept<T, P> for L
where
    T: ConnectionComposition,
    P: PartKeeps<T>,
    L: PartListKeeps<T> + sealed::PartPosition<P> + sealed::Sealed,
    L::KeptList: sealed::KeptSlot<L::Index, Item = P::Kept>,
{
    fn get(list: &Self::KeptList) -> &P::Kept {
        <L::KeptList as sealed::KeptSlot<L::Index>>::slot(list)
    }

    fn get_mut(list: &mut Self::KeptList) -> &mut P::Kept {
        <L::KeptList as sealed::KeptSlot<L::Index>>::slot_mut(list)
    }
}
