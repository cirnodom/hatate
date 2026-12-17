//! The protocol parts selected for the lifetime of a connection.
//!
//! The driver and all its handles use the same composition. A list folds
//! from left to right, starting with [`Http`]. A part implements [`Part`]
//! only for preceding selections it supports. The fold decides the request
//! forms; each part also implements [`PartStart`], which gives the settings
//! it puts in SETTINGS and takes the parameters the host gives it.

use crate::{ConnectionChoices, ConnectionDriver, Http, quic::StreamId};
use alloc::vec::Vec;
use core::ops::Add;
use frunk_core::{
    HList,
    hlist::{HList, HNil},
};
use hatate_wire::{
    Role,
    settings::{
        codec::SettingParameter,
        set::{SettingList as WireSettings, Settings, SettingsOf, SettingsPart},
    },
};
use iku_semantics::status::StatusCode;
use nitori_driver::{
    id::{False, NumberEq, Numbered, True},
    nitori_hetero::list::{FullList, List, List0, NonEmpty, for_list_shapes},
};
use nitori_io::Value;

/// A choice of implementations and a list of protocol parts.
///
/// A choice of implementations on its own is one: HTTP/3 without
/// extensions. A host that selects extensions declares its composition with
/// [`composition!`](crate::composition!), which lists the protocol parts.
pub trait ConnectionComposition: Sized + 'static {
    /// QUIC and QPACK implementations.
    type Choices: ConnectionChoices;
    /// The ordered protocol contributions.
    type Protocol: Fold<Self::Choices, (), Output: Selection>
        + PartListStart<
            Wires: SettingsOf<Settings: WireSettings<Setting: 'static, Slots: Unpin + 'static>>
                       + 'static,
        > + TrackRequestStreams<Self>
        + PartListKeeps<Self>
        + 'static;
    /// The composition of the driver: the driver parts of HTTP/3 and those
    /// the protocol parts bring, which [`composition!`](crate::composition!)
    /// writes.
    type Driver: crate::composition::DriverComposition<Self>;
}

/// A choice of implementations on its own selects HTTP/3 without extensions.
impl<C: ConnectionChoices> ConnectionComposition for C {
    type Choices = C;
    type Protocol = List![Http];
    type Driver = crate::composition::Http3<C>;
}

/// One protocol contribution after `Previous`. A part may constrain the host
/// choices `C` to the capabilities it needs.
pub trait Part<C: ConnectionChoices, Previous> {
    /// The combined protocol after this contribution.
    type Output;
}

/// The left fold of the selected protocol parts.
pub trait Fold<C: ConnectionChoices, Previous>: List {
    /// The result after applying every remaining contribution in order.
    type Output;
}

macro_rules! fold {
    (empty $empty:path) => {
        impl<Choices:ConnectionChoices,P> Fold<Choices,P> for $empty {type Output=P;}
    };
    (segment $krate:ident::list::$shape:ident; $r:ident $tail:ident;
     ($head:ident $first:ident) $(($ty:ident $value:ident))*) => {
        impl<Choices:ConnectionChoices,P,$head:Part<Choices,P>,$($ty,)*$r:FullList> Fold<Choices,P> for $krate::list::$shape<$head,$($ty,)*$r>
        where <Self as NonEmpty>::Tail:Fold<Choices,$head::Output> {
            type Output=<<Self as NonEmpty>::Tail as Fold<Choices,$head::Output>>::Output;
        }
    };
}
for_list_shapes!(fold);

impl<C: ConnectionChoices> Part<C, ()> for Http {
    type Output = Self;
}

/// The protocol selected by a composition.
pub type Selected<C> = <<C as ConnectionComposition>::Protocol as Fold<
    <C as ConnectionComposition>::Choices,
    (),
>>::Output;

/// What one protocol part puts in the SETTINGS frame of this endpoint, and
/// what the host gives it when the connection starts.
///
/// A part names the setting types it owns ([`Wire`](Self::Wire), the part of
/// `hatate_wire` that claims them) and fills one slot for each when the
/// connection starts, from the parameters the host gives it
/// ([`Local`](Self::Local)) and the role of this endpoint. A slot left empty
/// is not written. The SETTINGS frame is the settings of HTTP/3 itself
/// followed by the filled slots of the parts, in the order of the parts, and
/// the settings read from the peer are the types of every part joined in the
/// same order ([`SettingList`]).
///
/// A part that brings a driver part to the connection
/// ([`composition!`](crate::composition!)) takes what that driver part is
/// built from out of the same parameters: [`Local`](Self::Local) divides
/// into what the slots are filled from ([`SettingsLocal`](Self::SettingsLocal))
/// and the arguments of the driver part ([`DriverArgs`](Self::DriverArgs)),
/// as its [`DivideLocal`] says. By default, for a part without a driver part,
/// all of it is for the settings and the driver arguments are `()`.
pub trait PartStart {
    /// The part of `hatate_wire` that claims the setting types of this part,
    /// such as `hatate_wire_extended_connect::Part`.
    type Wire: SettingsPart;
    /// The parameters the host gives this part when the connection starts.
    type Local: Default + DivideLocal<Self::SettingsLocal, Self::DriverArgs>;
    /// The parameters of [`Local`](Self::Local) that the slots are filled
    /// from: all of them by default.
    type SettingsLocal = Self::Local;
    /// The arguments of the driver part this part brings, taken from
    /// [`Local`](Self::Local): `()` by default, for a part without one.
    type DriverArgs = ();
    /// The slots of the setting types of [`Wire`](Self::Wire) for an endpoint
    /// in `role`: a `None` slot is left out of SETTINGS.
    fn local_slots(
        local: Self::SettingsLocal,
        role: Role,
    ) -> <<Self::Wire as SettingsPart>::Settings as WireSettings>::Slots;
}

/// How the parameters the host gives a protocol part divide into what its
/// settings are filled from (`S`) and the arguments of its driver part (`D`):
/// see [`PartStart`]. Every type divides into all of itself for the
/// settings and `()` for the driver part.
pub trait DivideLocal<S, D> {
    /// The two shares of `self`.
    fn divide_local(self) -> DividedLocal<S, D>;
}

impl<A> DivideLocal<A, ()> for A {
    fn divide_local(self) -> DividedLocal<A, ()> {
        DividedLocal {
            settings: self,
            driver_args: (),
        }
    }
}

/// The parameters of a protocol part, divided ([`DivideLocal`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DividedLocal<S, D> {
    /// What the slots of its settings are filled from
    /// ([`PartStart::SettingsLocal`]).
    pub settings: S,
    /// The arguments of its driver part ([`PartStart::DriverArgs`]).
    pub driver_args: D,
}

/// HTTP/3 itself: `hatate_wire::Part` claims the settings of RFC 9114 and
/// RFC 9204. The connection fills its slots from its configuration when it
/// opens the control stream, so this part fills none.
impl PartStart for Http {
    type Wire = hatate_wire::Part;
    type Local = ();
    fn local_slots(
        (): (),
        _role: Role,
    ) -> <<hatate_wire::Part as SettingsPart>::Settings as WireSettings>::Slots {
        <<hatate_wire::Part as SettingsPart>::Settings as WireSettings>::empty()
    }
}

/// The [`PartStart`] of every part of a list, gathered. It is implemented
/// for every list of parts that all implement [`PartStart`].
pub trait PartListStart: List {
    /// The [`PartStart::Local`] of every part, in the order of the parts:
    /// the list the host gives to
    /// [`ConnectionDriver::with_settings`](crate::ConnectionDriver::with_settings).
    type Locals: List;
    /// The [`PartStart::Wire`] of every part, in the order of the parts.
    type Wires: HList;
    /// The [`PartStart::DriverArgs`] of every part, in the order of the
    /// parts.
    #[doc(hidden)]
    type DriverArgs: List;
    /// The default [`PartStart::Local`] of every part.
    fn default_locals() -> Self::Locals;
    /// Divides the parameters of every part, adds the filled slots of every
    /// part to `out`, in the order of the parts, and gives the arguments of
    /// their driver parts.
    #[doc(hidden)]
    fn local_parameters(
        locals: Self::Locals,
        role: Role,
        out: &mut Vec<SettingParameter>,
    ) -> Self::DriverArgs;
}

/// The settings of one part as parameters, and the arguments of its driver
/// part.
fn push_parameters<P: PartStart>(
    local: P::Local,
    role: Role,
    out: &mut Vec<SettingParameter>,
) -> P::DriverArgs {
    type Of<P> = <<P as PartStart>::Wire as SettingsPart>::Settings;
    let DividedLocal {
        settings,
        driver_args,
    } = local.divide_local();
    let slots = P::local_slots(settings, role);
    out.extend(
        <Of<P> as WireSettings>::present(&slots)
            .iter()
            .map(|setting| {
                let (identifier, value) = <Of<P> as WireSettings>::fields(setting);
                SettingParameter {
                    identifier: Value {
                        value: identifier,
                        metadata: (),
                    },
                    value: Value {
                        value,
                        metadata: (),
                    },
                }
            }),
    );
    driver_args
}

macro_rules! part_list_settings {
    (empty $empty:path) => {
        impl PartListStart for $empty {
            type Locals = $empty;
            type Wires = HNil;
            type DriverArgs = $empty;
            fn default_locals() -> $empty {
                $empty
            }
            fn local_parameters(_: $empty, _: Role, _: &mut Vec<SettingParameter>) -> $empty {
                $empty
            }
        }
    };
    (segment $krate:ident::list::$shape:ident; $r:ident $tail:ident;
     ($head:ident $first:ident) $(($ty:ident $value:ident))*) => {
        impl<$head: PartStart, $($ty: PartStart,)* $r: FullList + PartListStart>
            PartListStart for $krate::list::$shape<$head, $($ty,)* $r>
        where
            HList![$head::Wire $(, $ty::Wire)*]: Add<$r::Wires, Output: HList>,
            $r::Locals: FullList,
            $r::DriverArgs: FullList,
        {
            type Locals = $krate::list::$shape<$head::Local, $($ty::Local,)* $r::Locals>;
            type Wires = <HList![$head::Wire $(, $ty::Wire)*] as Add<$r::Wires>>::Output;
            type DriverArgs =
                $krate::list::$shape<$head::DriverArgs, $($ty::DriverArgs,)* $r::DriverArgs>;
            fn default_locals() -> Self::Locals {
                $krate::list::$shape(
                    $head::Local::default(),
                    $($ty::Local::default(),)*
                    $r::default_locals(),
                )
            }
            fn local_parameters(
                locals: Self::Locals,
                role: Role,
                out: &mut Vec<SettingParameter>,
            ) -> Self::DriverArgs {
                let $krate::list::$shape($first, $($value,)* $tail) = locals;
                $krate::list::$shape(
                    push_parameters::<$head>($first, role, out),
                    $(push_parameters::<$ty>($value, role, out),)*
                    $r::local_parameters($tail, role, out),
                )
            }
        }
    };
}
for_list_shapes!(part_list_settings);

/// The parameters of the parts of the composition `T`, in the order of the
/// parts: the type of the list the host gives to
/// [`ConnectionDriver::with_settings`](crate::ConnectionDriver::with_settings).
pub type PartLocals<T> = <<T as ConnectionComposition>::Protocol as PartListStart>::Locals;

/// A setting of the composition `T` as the SETTINGS frame holds it.
pub(crate) type FrameSetting<T> =
    hatate_wire::settings::Setting<<SettingList<T> as WireSettings>::Setting>;

/// The arguments of the driver parts the protocol parts of the composition
/// `T` bring, one for every protocol part, in the order of the parts
/// ([`PartStart::DriverArgs`]).
#[doc(hidden)]
pub type PartDriverArgs<T> = <<T as ConnectionComposition>::Protocol as PartListStart>::DriverArgs;

/// The settings the protocol parts put in this endpoint's SETTINGS: as the
/// frame holds them, and as slots to read them back.
pub(crate) struct LocalSettings<T: ConnectionComposition> {
    pub(crate) table: Settings<SettingList<T>>,
    pub(crate) frame: Vec<FrameSetting<T>>,
}

/// What the parameters the host gives the protocol parts of `T` start: the
/// settings of this endpoint, and the driver parts of the protocol parts.
pub(crate) struct StartedParts<T: ConnectionComposition> {
    pub(crate) settings: LocalSettings<T>,
    pub(crate) driver_args: PartDriverArgs<T>,
}

/// The settings every part of `T` fills from `locals` for an endpoint in
/// `role`, and the arguments of their driver parts.
pub(crate) fn start_parts<T: ConnectionComposition>(
    locals: PartLocals<T>,
    role: Role,
) -> StartedParts<T> {
    let mut parameters = Vec::new();
    let driver_args = T::Protocol::local_parameters(locals, role, &mut parameters);
    let mut table = Settings::new();
    let frame = parameters
        .into_iter()
        .map(|parameter| {
            table
                .insert(parameter)
                // invariant: `insert` fails only for an identifier that
                // occurs twice or a value the claiming type rejects. The
                // identifiers of the parts' types are distinct: the
                // `CLAIMS_VALID` check in `Settings::new` above is
                // evaluated when this function is instantiated. A slot's
                // value was built by its type, and `KeyedSetting` requires
                // that construction and reading apply the same rules, so
                // the type accepts it.
                .unwrap_or_else(|_| unreachable!("the slots hold valid settings of distinct types"))
        })
        .collect();
    StartedParts {
        settings: LocalSettings { table, frame },
        driver_args,
    }
}

/// A side of a request stream, as the protocol parts that track request
/// streams are told of it ([`TrackRequestStreams`]). Not stable.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StreamSide {
    /// The receiving part of the stream, which the application reads with
    /// the reader of the stream.
    Receive,
    /// The sending part, which it writes with the writer.
    Send,
}

/// What a protocol part is told of the request streams of the application:
/// for a part that keeps something of each stream, such as the HTTP
/// datagrams that come for it. Every part implements it; a part that keeps
/// nothing implements it empty, which is the default of every method. The
/// list of the parts of a composition tells each part in turn. Not stable.
///
/// The connection tells the parts from its handles and from the readers
/// and writers of the streams, while they borrow it
/// ([`SharedConnection::with`](crate::SharedConnection::with)): a method
/// reaches what its part keeps through
/// [`ConnectionDriver::lend`](crate::ConnectionDriver::lend), and does not
/// borrow the shared connection again.
#[doc(hidden)]
pub trait TrackRequestStreams<T: ConnectionComposition> {
    /// Whether telling the part does anything. The connection tells a list
    /// of parts only when one of them tracks, so that a composition without
    /// such a part does not borrow the connection to tell it.
    const TRACKS: bool = false;

    /// The application took over the request stream `stream`: a server
    /// accepted it, or a client opened it.
    fn delivered(_driver: &mut ConnectionDriver<T>, _stream: StreamId) {}

    /// The `side` of the request stream `stream` closed, as far as the
    /// application is concerned: its reader read it to its end, stopped it,
    /// gave it up or was dropped, or the peer reset it; its writer finished
    /// it, reset it, gave it up or was dropped.
    fn side_closed(_driver: &mut ConnectionDriver<T>, _stream: StreamId, _side: StreamSide) {}

    /// The application no longer holds the reader or the writer of the
    /// request stream `stream`, as `side` names it: it was dropped, or a
    /// method that consumes it is done with it, whatever the method did to
    /// the stream. Told after the side closed
    /// ([`side_closed`](Self::side_closed)); a side may close well before,
    /// while the application still holds its reader or writer.
    fn released(_driver: &mut ConnectionDriver<T>, _stream: StreamId, _side: StreamSide) {}

    /// The final response of the request on `stream` is reached, with the
    /// status code `status`: a server writes it, before it is encoded, and
    /// a client read it. `side` is the side that reached it, the sending
    /// side of a server and the receiving side of a client.
    ///
    /// `true` when the part aborts the stream: the caller aborts `side`
    /// now, and the other side is aborted by its next operation
    /// ([`take_abort`](Self::take_abort)).
    fn final_response(
        _driver: &mut ConnectionDriver<T>,
        _stream: StreamId,
        _side: StreamSide,
        _status: StatusCode,
    ) -> bool {
        false
    }

    /// Whether the part aborted `side` of the request stream `stream` since
    /// it was last asked, which the reader or writer that asks carries out:
    /// asked at the start of each operation that may fail.
    fn take_abort(_driver: &mut ConnectionDriver<T>, _stream: StreamId, _side: StreamSide) -> bool {
        false
    }

    /// The connection ended: the tasks of the application that wait on the
    /// part are woken to find it.
    fn connection_ended(_driver: &mut ConnectionDriver<T>) {}
}

/// HTTP/3 itself keeps nothing of the request streams beyond the core.
impl<T: ConnectionComposition> TrackRequestStreams<T> for Http {}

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

mod sealed {
    use core::marker::PhantomData;
    use nitori_driver::id::{False, True};
    use nitori_driver::nitori_hetero::list::{
        FullList, List1, List2, List3, List4, List5, List6, List7,
    };

    pub trait Sealed {}

    impl Sealed for True {}
    impl Sealed for False {}
    impl<R> Sealed for super::NextSegment<R> {}
    impl<H, I, Tail> Sealed for (H, I, Tail) {}

    pub struct Slot0;
    pub struct Slot1;
    pub struct Slot2;
    pub struct Slot3;
    pub struct Slot4;
    pub struct Slot5;
    pub struct Slot6;
    pub struct SlotNext<I>(PhantomData<I>);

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
}

/// The position of the protocol part `O` in a list of parts.
///
/// External crates cannot implement `PartPosition`:
///
/// ```compile_fail,E0277
/// use hatate_connection::protocol::PartPosition;
///
/// struct EvilList;
/// struct EvilPart;
///
/// impl PartPosition<EvilPart> for EvilList {
///     type Index = ();
/// }
/// ```
#[doc(hidden)]
pub trait PartPosition<O>: sealed::Sealed {
    /// The part's index in the list and in lists lined up with it.
    type Index;
}

#[doc(hidden)]
pub trait SegmentPosition<O>: sealed::Sealed {
    type Index;
}

#[doc(hidden)]
pub struct NextSegment<R>(core::marker::PhantomData<R>);

impl<O, R: PartPosition<O>> SegmentPosition<O> for NextSegment<R> {
    type Index = sealed::SlotNext<R::Index>;
}

impl<O, H, I, Tail> SegmentPosition<O> for (H, I, Tail)
where
    O: Numbered,
    H: Numbered<Number: NumberEq<O::Number>>,
    <H::Number as NumberEq<O::Number>>::Out: MatchPosition<O, I, Tail>,
{
    type Index = <<H::Number as NumberEq<O::Number>>::Out as MatchPosition<O, I, Tail>>::Index;
}

/// External crates cannot implement `MatchPosition`:
///
/// ```compile_fail,E0277
/// use hatate_connection::protocol::MatchPosition;
///
/// struct EvilBool;
///
/// impl<O, I, Tail> MatchPosition<O, I, Tail> for EvilBool {
///     type Index = I;
/// }
/// ```
#[doc(hidden)]
pub trait MatchPosition<O, I, Tail>: sealed::Sealed {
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
        ($head, sealed::$slot,
            part_position!(@positions $rest [$($remaining)*]; $($part),*))
    };
}
for_list_shapes!(part_position);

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
    L: PartListKeeps<T> + PartPosition<P> + sealed::Sealed,
    L::KeptList: sealed::KeptSlot<L::Index, Item = P::Kept>,
{
    fn get(list: &Self::KeptList) -> &P::Kept {
        <L::KeptList as sealed::KeptSlot<L::Index>>::slot(list)
    }

    fn get_mut(list: &mut Self::KeptList) -> &mut P::Kept {
        <L::KeptList as sealed::KeptSlot<L::Index>>::slot_mut(list)
    }
}

macro_rules! track_request_streams {
    (empty $empty:path) => {
        impl<T: ConnectionComposition> TrackRequestStreams<T> for $empty {}
    };
    (segment $krate:ident::list::$shape:ident; $r:ident $tail:ident;
     ($head:ident $first:ident) $(($ty:ident $value:ident))*) => {
        impl<
            T: ConnectionComposition,
            $head: TrackRequestStreams<T>,
            $($ty: TrackRequestStreams<T>,)*
            $r: FullList + TrackRequestStreams<T>,
        > TrackRequestStreams<T> for $krate::list::$shape<$head, $($ty,)* $r>
        {
            const TRACKS: bool = $head::TRACKS $(|| $ty::TRACKS)* || $r::TRACKS;
            fn delivered(driver: &mut ConnectionDriver<T>, stream: StreamId) {
                $head::delivered(driver, stream);
                $($ty::delivered(driver, stream);)*
                $r::delivered(driver, stream);
            }
            fn side_closed(driver: &mut ConnectionDriver<T>, stream: StreamId, side: StreamSide) {
                $head::side_closed(driver, stream, side);
                $($ty::side_closed(driver, stream, side);)*
                $r::side_closed(driver, stream, side);
            }
            fn released(driver: &mut ConnectionDriver<T>, stream: StreamId, side: StreamSide) {
                $head::released(driver, stream, side);
                $($ty::released(driver, stream, side);)*
                $r::released(driver, stream, side);
            }
            fn final_response(
                driver: &mut ConnectionDriver<T>,
                stream: StreamId,
                side: StreamSide,
                status: StatusCode,
            ) -> bool {
                // Every part is told, whichever aborts.
                $head::final_response(driver, stream, side, status)
                    $(| $ty::final_response(driver, stream, side, status))*
                    | $r::final_response(driver, stream, side, status)
            }
            fn take_abort(driver: &mut ConnectionDriver<T>, stream: StreamId, side: StreamSide) -> bool {
                $head::take_abort(driver, stream, side)
                    $(| $ty::take_abort(driver, stream, side))*
                    | $r::take_abort(driver, stream, side)
            }
            fn connection_ended(driver: &mut ConnectionDriver<T>) {
                $head::connection_ended(driver);
                $($ty::connection_ended(driver);)*
                $r::connection_ended(driver);
            }
        }
    };
}
for_list_shapes!(track_request_streams);

/// A completed selection of protocol parts: the request forms they add to
/// HTTP/3, and how the settings of the two endpoints gate them.
pub trait Selection: Sized + 'static {
    /// Whether the settings this endpoint sent allow the peer to send the
    /// request forms the selection adds, extended CONNECT ([RFC 9220]).
    ///
    /// [RFC 9220]: https://www.rfc-editor.org/rfc/rfc9220.html
    fn advertises_extended_connect<L: WireSettings>(_sent: &Settings<L>) -> bool {
        false
    }
    /// Whether the peer's settings allow this endpoint to send extended
    /// CONNECT requests.
    fn peer_permits_extended_connect<L: WireSettings>(_peer: &Settings<L>) -> bool {
        false
    }
}

impl Selection for Http {}

// The extension contributes no frame or stream kinds.
pub(crate) type WireParts = HList![hatate_wire::Part];
/// The setting types of the composition `T`: those of every part, joined in
/// the order of the parts, starting with HTTP/3's own.
pub type SettingList<T> =
    <<<T as ConnectionComposition>::Protocol as PartListStart>::Wires as SettingsOf>::Settings;

mod request;
pub(crate) use request::retain;
pub use request::{
    AuthorityData, ReadRequest, RequestInfo, SendRequest, Storage, ValueErrors, WireRequest,
};

/// Select the ordinary fields a semantic head can send over HTTP/3.
pub fn fields_for_http3(
    fields: &iku_semantics::field::FieldSection,
    request: bool,
    has_authority: bool,
) -> iku_semantics::field::FieldSection {
    use iku_semantics::{
        connection::remove_connection_specific, field::FieldName,
        te::has_member_other_than_trailers,
    };

    let mut filtered = fields.clone();
    remove_connection_specific(&mut filtered);
    if request && has_authority {
        filtered.remove_all(&FieldName::HOST);
    }
    if !request || !fields.contains(&FieldName::TE) || has_member_other_than_trailers(fields) {
        return filtered;
    }
    // Filtering removes every occurrence of a name or keeps all of them.
    // Merge permitted TE lines back at their original positions, preserving
    // the indexing policy of each occurrence.
    let mut kept = filtered.into_iter().peekable();
    fields
        .iter()
        .filter_map(|line| {
            if line.name == FieldName::TE {
                Some(line.clone())
            } else {
                kept.next_if(|next| next.name == line.name)
            }
        })
        .collect()
}
