//! The protocol parts selected for the lifetime of a connection.
//!
//! The driver and all its handles use the same composition. A list folds
//! from left to right, starting with [`Http`]. A part implements [`Part`]
//! only for preceding selections it supports.

use crate::{ConnectionChoices, Http};
use core::marker::PhantomData;
use frunk_core::HList;
use hatate_wire::settings::set::{SettingList as WireSettings, SettingsOf};
use nitori_driver::nitori_hetero::list::{FullList, List, NonEmpty, for_list_shapes};

/// A choice of implementations and a list of protocol parts.
pub trait ConnectionComposition: 'static {
    /// QUIC and QPACK implementations.
    type Choices: ConnectionChoices;
    /// The ordered protocol contributions.
    type Protocol: Fold<Self::Choices, (), Output: Selection> + 'static;
}

/// Pair the choices `C` with the protocol parts `P`.
pub struct Compose<C, P>(PhantomData<fn() -> (C, P)>);

impl<C: ConnectionChoices, P: Fold<C, (), Output: Selection> + 'static> ConnectionComposition
    for Compose<C, P>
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

/// Settings contributed by the selected extensions.
pub type ExtraSettings<P> = <<P as Selection>::Extensions as SettingsOf>::Settings;
/// One offered extension setting.
pub type Offer<P> = <ExtraSettings<P> as WireSettings>::Setting;

/// A completed selection, including its extension settings.
pub trait Selection: Sized + 'static {
    /// Additional wire parts that contribute settings.
    type Extensions: SettingsOf<
            Settings: frunk_core::hlist::HList + WireSettings<Setting: 'static, Slots: 'static>,
        > + 'static;
    /// The local settings of this selection.
    type Local: Default;
    /// Select the server's setting, if any. A client sends no such setting.
    fn server_setting(local: Self::Local) -> Option<Offer<Self>>;
    /// Whether this setting enables extended CONNECT.
    fn enables_connect(setting: &Offer<Self>) -> bool;
    /// Whether the complete peer settings authorize extended CONNECT.
    fn peer_enabled(_settings: &hatate_wire::settings::set::Settings<SettingList<Self>>) -> bool {
        false
    }
}

impl Selection for Http {
    type Extensions = HList![];
    type Local = ();
    fn server_setting((): ()) -> Option<Offer<Self>> {
        None
    }
    fn enables_connect(setting: &Offer<Self>) -> bool {
        match *setting {}
    }
}

// The extension contributes no frame or stream kinds.
pub(crate) type WireParts = HList![hatate_wire::Part];
/// All setting types of the HTTP wire part followed by the extension settings.
pub type SettingList<P> = <frunk_core::hlist::HCons<hatate_wire::Part,<P as Selection>::Extensions> as SettingsOf>::Settings;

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
