//! The protocol parts selected for the lifetime of a connection.
//!
//! The driver and all its handles use the same composition. A list folds
//! from left to right, starting with [`Http`]. A part implements [`Part`]
//! only for preceding selections it supports. The fold decides the request
//! forms; each part also implements [`PartSettings`], which gives the settings
//! it puts in SETTINGS and takes the parameters the host gives it.

use crate::{ConnectionChoices, Http};
use alloc::vec::Vec;
use core::{marker::PhantomData, ops::Add};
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
use nitori_driver::nitori_hetero::list::{FullList, List, NonEmpty, for_list_shapes};
use nitori_io::Value;

/// A choice of implementations and a list of protocol parts.
pub trait ConnectionComposition: 'static {
    /// QUIC and QPACK implementations.
    type Choices: ConnectionChoices;
    /// The ordered protocol contributions.
    type Protocol: Fold<Self::Choices, (), Output: Selection>
        + PartListSettings<
            Wires: SettingsOf<Settings: WireSettings<Setting: 'static, Slots: Unpin + 'static>>
                       + 'static,
        > + 'static;
}

/// Pair the choices `C` with the protocol parts `P`.
pub struct Compose<C, P>(PhantomData<fn() -> (C, P)>);

impl<C: ConnectionChoices, P> ConnectionComposition for Compose<C, P>
where
    P: Fold<C, (), Output: Selection>
        + PartListSettings<
            Wires: SettingsOf<Settings: WireSettings<Setting: 'static, Slots: Unpin + 'static>>
                       + 'static,
        > + 'static,
{
    type Choices = C;
    type Protocol = P;
}

/// A choice of implementations on its own selects HTTP/3 without extensions.
impl<C: ConnectionChoices> ConnectionComposition for C {
    type Choices = C;
    type Protocol = List![Http];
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

/// What one protocol part puts in the SETTINGS frame of this endpoint.
///
/// A part names the setting types it owns ([`Wire`](Self::Wire), the part of
/// `hatate_wire` that claims them) and fills one slot for each when the
/// connection starts, from the parameters the host gives it
/// ([`Local`](Self::Local)) and the role of this endpoint. A slot left empty
/// is not written. The SETTINGS frame is the settings of HTTP/3 itself
/// followed by the filled slots of the parts, in the order of the parts, and
/// the settings read from the peer are the types of every part joined in the
/// same order ([`SettingList`]).
pub trait PartSettings {
    /// The part of `hatate_wire` that claims the setting types of this part,
    /// such as `hatate_wire_extended_connect::Part`.
    type Wire: SettingsPart;
    /// The parameters the host gives this part for the settings of this
    /// endpoint.
    type Local: Default;
    /// The slots of the setting types of [`Wire`](Self::Wire) for an endpoint
    /// in `role`: a `None` slot is left out of SETTINGS.
    fn local_slots(
        local: Self::Local,
        role: Role,
    ) -> <<Self::Wire as SettingsPart>::Settings as WireSettings>::Slots;
}

/// HTTP/3 itself: `hatate_wire::Part` claims the settings of RFC 9114 and
/// RFC 9204. The connection fills its slots from its configuration when it
/// opens the control stream, so this part fills none.
impl PartSettings for Http {
    type Wire = hatate_wire::Part;
    type Local = ();
    fn local_slots(
        (): (),
        _role: Role,
    ) -> <<hatate_wire::Part as SettingsPart>::Settings as WireSettings>::Slots {
        <<hatate_wire::Part as SettingsPart>::Settings as WireSettings>::empty()
    }
}

/// The [`PartSettings`] of every part of a list, gathered. It is implemented
/// for every list of parts that all implement [`PartSettings`].
pub trait PartListSettings: List {
    /// The [`PartSettings::Local`] of every part, in the order of the parts:
    /// the list the host gives to
    /// [`ConnectionDriver::with_settings`](crate::ConnectionDriver::with_settings).
    type Locals: List;
    /// The [`PartSettings::Wire`] of every part, in the order of the parts.
    type Wires: HList;
    /// The default [`PartSettings::Local`] of every part.
    fn default_locals() -> Self::Locals;
    /// Adds the filled slots of every part to `out`, in the order of the parts.
    #[doc(hidden)]
    fn local_parameters(locals: Self::Locals, role: Role, out: &mut Vec<SettingParameter>);
}

/// The settings of one part as parameters.
fn push_parameters<P: PartSettings>(local: P::Local, role: Role, out: &mut Vec<SettingParameter>) {
    type Of<P> = <<P as PartSettings>::Wire as SettingsPart>::Settings;
    let slots = P::local_slots(local, role);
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
}

macro_rules! part_list_settings {
    (empty $empty:path) => {
        impl PartListSettings for $empty {
            type Locals = $empty;
            type Wires = HNil;
            fn default_locals() -> $empty {
                $empty
            }
            fn local_parameters(_: $empty, _: Role, _: &mut Vec<SettingParameter>) {}
        }
    };
    (segment $krate:ident::list::$shape:ident; $r:ident $tail:ident;
     ($head:ident $first:ident) $(($ty:ident $value:ident))*) => {
        impl<$head: PartSettings, $($ty: PartSettings,)* $r: FullList + PartListSettings>
            PartListSettings for $krate::list::$shape<$head, $($ty,)* $r>
        where
            HList![$head::Wire $(, $ty::Wire)*]: Add<$r::Wires, Output: HList>,
            $r::Locals: FullList,
        {
            type Locals = $krate::list::$shape<$head::Local, $($ty::Local,)* $r::Locals>;
            type Wires = <HList![$head::Wire $(, $ty::Wire)*] as Add<$r::Wires>>::Output;
            fn default_locals() -> Self::Locals {
                $krate::list::$shape(
                    $head::Local::default(),
                    $($ty::Local::default(),)*
                    $r::default_locals(),
                )
            }
            fn local_parameters(locals: Self::Locals, role: Role, out: &mut Vec<SettingParameter>) {
                let $krate::list::$shape($first, $($value,)* $tail) = locals;
                push_parameters::<$head>($first, role, out);
                $(push_parameters::<$ty>($value, role, out);)*
                $r::local_parameters($tail, role, out);
            }
        }
    };
}
for_list_shapes!(part_list_settings);

/// The parameters of the parts of the composition `T`, in the order of the
/// parts: the type of the list the host gives to
/// [`ConnectionDriver::with_settings`](crate::ConnectionDriver::with_settings).
pub type PartLocals<T> = <<T as ConnectionComposition>::Protocol as PartListSettings>::Locals;

/// A setting of the composition `T` as the SETTINGS frame holds it.
pub(crate) type FrameSetting<T> =
    hatate_wire::settings::Setting<<SettingList<T> as WireSettings>::Setting>;

/// The settings the protocol parts put in this endpoint's SETTINGS: as the
/// frame holds them, and as slots to read them back.
pub(crate) struct LocalSettings<T: ConnectionComposition> {
    pub(crate) table: Settings<SettingList<T>>,
    pub(crate) frame: Vec<FrameSetting<T>>,
}

/// The settings every part of `T` fills from `locals` for an endpoint in
/// `role`.
pub(crate) fn local_settings<T: ConnectionComposition>(
    locals: PartLocals<T>,
    role: Role,
) -> LocalSettings<T> {
    let mut parameters = Vec::new();
    T::Protocol::local_parameters(locals, role, &mut parameters);
    let mut table = Settings::new();
    let frame = parameters
        .into_iter()
        .map(|parameter| {
            table
                .insert(parameter)
                // invariant: a slot holds a setting of its type, whose value
                // the type accepts, and the identifiers of the parts' types
                // are distinct, which the list checks when it is used.
                .unwrap_or_else(|_| unreachable!("the slots hold valid settings of distinct types"))
        })
        .collect();
    LocalSettings { table, frame }
}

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
    <<<T as ConnectionComposition>::Protocol as PartListSettings>::Wires as SettingsOf>::Settings;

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
