//! The setting types of a list of parts, and the settings read with them.
use super::{Keyed, KeyedSetting, RESERVED_SETTING_IDENTIFIERS};
use crate::{Role, registry::is_reserved};
use alloc::vec::Vec;
use core::fmt;
use nitori_hetero::{
    for_list_sum_shapes,
    list::{Concat, FullList, List, List0, Lookup, NonEmpty},
    sum::{FullSum, Sum0},
};
use sakuya_var_int::{VarInt, VarIntField};

/// One part of the settings of a connection: those RFC 9114 and QPACK
/// define, or those of one extension.
///
/// It is implemented by the marker type of each part. A list of parts
/// implements [`SettingsOf`], which joins the lists of its parts.
pub trait SettingsPart {
    /// The setting types of the part, as a list used as a type only, such
    /// as `List![QpackMaxTableCapacity, MaxFieldSectionSize]`.
    type Settings: SettingList;
}

/// The setting types of a list of parts: the lists of the parts
/// ([`SettingsPart::Settings`]) joined in the order of the parts.
///
/// For example, `List![hatate_wire::Part, hatate_wire_datagram::Part]`
/// includes the HTTP/3 settings followed by the datagram setting.
pub trait SettingsOf {
    /// The joined list: one flat list of setting types.
    type Settings: SettingList;
}

impl SettingsOf for List0 {
    type Settings = List0;
}

/// The identifiers that the types of a [`SettingList`] claim, in the order
/// of the list.
#[derive(Debug)]
pub struct SettingIdentifiers(Option<(VarInt, &'static SettingIdentifiers)>);

impl SettingIdentifiers {
    /// No identifier.
    const EMPTY: Self = Self(None);

    /// `first`, then the identifiers of `rest`.
    const fn with(first: VarInt, rest: &'static Self) -> Self {
        Self(Some((first, rest)))
    }

    /// Whether `identifier` is one of the identifiers.
    pub const fn contains(&self, identifier: VarInt) -> bool {
        let mut identifiers = self;
        while let Some((first, rest)) = identifiers.0 {
            if first.get() == identifier.get() {
                return true;
            }
            identifiers = rest;
        }
        false
    }

    const fn valid(&self) -> bool {
        let mut identifiers = self;
        while let Some((first, rest)) = identifiers.0 {
            if rest.contains(first)
                || RESERVED_SETTING_IDENTIFIERS.contains(first)
                || is_reserved(first)
            {
                return false;
            }
            identifiers = rest;
        }
        true
    }
}

/// A flat list of setting types, such as
/// `List![MaxFieldSectionSize, H3Datagram]`. The list is used as a type
/// only. The values are in [`Settings`].
pub trait SettingList {
    /// One `Option<Keyed<T>>` per type `T`, in list order.
    type Slots;

    /// The sum of the [`Keyed`] types, in list order.
    type Setting;

    /// The sum of the [`KeyedSetting::ValueError`]s, in list order.
    type ValueErrors;

    /// The identifiers the types claim.
    const IDENTIFIERS: &'static SettingIdentifiers;

    /// Whether no two types claim the same identifier, and none claims a
    /// reserved one ([`is_reserved`]), 0x00,
    /// or one left by HTTP/2
    /// ([`Http2SettingIdentifier`](super::Http2SettingIdentifier)).
    const CLAIMS_VALID: bool;

    /// The slots with every slot empty.
    fn empty() -> Self::Slots;

    /// Whether the type that claims `identifier` is ignored when `sender`
    /// sent it ([`KeyedSetting::is_ignored_from`]); `false` if no type claims
    /// it.
    fn ignores(identifier: VarInt, sender: Role) -> bool;

    /// Whether the slot of the type that claims `identifier` holds a
    /// setting; `false` if no type claims it.
    fn is_taken(slots: &Self::Slots, identifier: VarInt) -> bool;

    /// The setting of `identifier` with `value`, as the type that claims
    /// the identifier checks it; `None` if no type claims it.
    ///
    /// # Errors
    ///
    /// The failure of the type if it rejects the value.
    fn setting_of(
        identifier: VarIntField<VarInt>,
        value: VarIntField<VarInt>,
    ) -> Option<Result<Self::Setting, Self::ValueErrors>>;

    /// Puts `setting` into the slot of its type.
    fn insert(slots: &mut Self::Slots, setting: &Self::Setting);

    /// The settings the slots hold, in the order of the list.
    fn present(slots: &Self::Slots) -> Vec<Self::Setting>;

    /// The value of the setting in the slot of the type that claims
    /// `identifier`; `None` if the slot is empty or no type claims it.
    fn value_of(slots: &Self::Slots, identifier: VarInt) -> Option<VarIntField<VarInt>>;

    /// The identifier and value of `setting` as they are on the wire.
    fn fields(setting: &Self::Setting) -> (VarIntField<VarInt>, VarIntField<VarInt>);
}

impl SettingList for List0 {
    type Slots = List0;
    type Setting = Sum0;
    type ValueErrors = Sum0;
    const IDENTIFIERS: &'static SettingIdentifiers = &SettingIdentifiers::EMPTY;
    const CLAIMS_VALID: bool = true;

    fn empty() -> List0 {
        List0
    }

    fn ignores(_identifier: VarInt, _sender: Role) -> bool {
        false
    }

    fn is_taken(_slots: &List0, _identifier: VarInt) -> bool {
        false
    }

    fn setting_of(
        _identifier: VarIntField<VarInt>,
        _value: VarIntField<VarInt>,
    ) -> Option<Result<Sum0, Sum0>> {
        None
    }

    fn insert(_slots: &mut List0, setting: &Sum0) {
        match *setting {}
    }

    fn present(_slots: &List0) -> Vec<Sum0> {
        Vec::new()
    }

    fn value_of(_slots: &List0, _identifier: VarInt) -> Option<VarIntField<VarInt>> {
        None
    }

    fn fields(setting: &Sum0) -> (VarIntField<VarInt>, VarIntField<VarInt>) {
        match *setting {}
    }
}

macro_rules! setting_segment {
    (empty $empty_list:path, $empty_sum:path) => {};
    (segment $kl:ident::list::$list:ident, $ks:ident::sum::$sum:ident;
        $rest:ident $tail:ident, $s:ident $next:ident;
        $(($ty:ident $st:ident $slot:ident $variant:ident $index:literal))+
    ) => {
        // A part can contribute any number of settings. Concat repacks
        // their first segment even when a part boundary splits a segment.
        impl<$($ty,)+ $rest: FullList, Part, Parts> SettingsOf
            for $kl::list::$list<$($ty,)+ $rest>
        where
            Self: NonEmpty<Head = Part, Tail = Parts>,
            Part: SettingsPart<Settings: Concat<Parts::Settings, Output: SettingList>>,
            Parts: SettingsOf<Settings: List>,
        {
            type Settings = <Part::Settings as Concat<Parts::Settings>>::Output;
        }

        impl<$($ty: KeyedSetting,)+ $rest> SettingList for $kl::list::$list<$($ty,)+ $rest>
        where
            $rest: FullList + SettingList<Slots: FullList, Setting: FullSum, ValueErrors: FullSum>,
        {
            type Slots = $kl::list::$list<$(Option<Keyed<$ty>>,)+ $rest::Slots>;
            type Setting = $ks::sum::$sum<$(Keyed<$ty>,)+ $rest::Setting>;
            type ValueErrors = $ks::sum::$sum<$($ty::ValueError,)+ $rest::ValueErrors>;
            const IDENTIFIERS: &'static SettingIdentifiers =
                setting_segment!(@ids $rest; $($ty,)+);
            const CLAIMS_VALID: bool = Self::IDENTIFIERS.valid();

            fn empty() -> Self::Slots {
                $kl::list::$list($(None::<Keyed<$ty>>,)+ $rest::empty())
            }

            fn ignores(identifier: VarInt, sender: Role) -> bool {
                $(if identifier == $ty::IDENTIFIER {
                    return $ty::is_ignored_from(sender);
                })+
                $rest::ignores(identifier, sender)
            }

            fn is_taken(slots: &Self::Slots, identifier: VarInt) -> bool {
                let $kl::list::$list($($slot,)+ $tail) = slots;
                $(if identifier == $ty::IDENTIFIER {
                    return $slot.is_some();
                })+
                $rest::is_taken($tail, identifier)
            }

            fn setting_of(
                identifier: VarIntField<VarInt>,
                value: VarIntField<VarInt>,
            ) -> Option<Result<Self::Setting, Self::ValueErrors>> {
                $(if identifier.get() == $ty::IDENTIFIER {
                    return Some($ty::from_value(value)
                        .map(|setting| $ks::sum::$sum::$variant(Keyed::read(identifier, setting)))
                        .map_err($ks::sum::$sum::$variant));
                })+
                $rest::setting_of(identifier, value).map(|result| {
                    result.map($ks::sum::$sum::$next).map_err($ks::sum::$sum::$next)
                })
            }

            fn insert(slots: &mut Self::Slots, setting: &Self::Setting) {
                let $kl::list::$list($($slot,)+ $tail) = slots;
                match setting {
                    $($ks::sum::$sum::$variant(value) => *$slot = Some(*value),)+
                    $ks::sum::$sum::$next(rest) => $rest::insert($tail, rest),
                }
            }

            fn present(slots: &Self::Slots) -> Vec<Self::Setting> {
                let $kl::list::$list($($slot,)+ $tail) = slots;
                let mut settings = Vec::new();
                $(if let Some(value) = $slot {
                    settings.push($ks::sum::$sum::$variant(*value));
                })+
                settings.extend($rest::present($tail).into_iter().map($ks::sum::$sum::$next));
                settings
            }

            fn value_of(slots: &Self::Slots, identifier: VarInt) -> Option<VarIntField<VarInt>> {
                let $kl::list::$list($($slot,)+ $tail) = slots;
                $(if identifier == $ty::IDENTIFIER {
                    return $slot.as_ref().map(|setting| setting.setting().value());
                })+
                $rest::value_of($tail, identifier)
            }

            fn fields(setting: &Self::Setting) -> (VarIntField<VarInt>, VarIntField<VarInt>) {
                match setting {
                    $($ks::sum::$sum::$variant(value) => (value.identifier(), value.setting().value()),)+
                    $ks::sum::$sum::$next(rest) => $rest::fields(rest),
                }
            }
        }
    };
    (@ids $rest:ident; ) => { $rest::IDENTIFIERS };
    (@ids $rest:ident; $head:ident, $($ty:ident,)*) => {
        &SettingIdentifiers::with($head::IDENTIFIER, setting_segment!(@ids $rest; $($ty,)*))
    };
}

for_list_sum_shapes!(setting_segment);

/// The settings of one SETTINGS frame for the list of setting types `L`: a
/// slot for each type, filled as the parameters of the frame are
/// [inserted](Settings::insert).
///
/// Settings whose identifier no type of `L` claims are not kept: the peer
/// may send any number of them, and they are handed to the caller as they
/// are read.
pub struct Settings<L: SettingList> {
    slots: L::Slots,
}

impl<L: SettingList> Settings<L> {
    /// No setting: every slot empty.
    pub fn new() -> Self {
        const {
            assert!(
                L::CLAIMS_VALID,
                "two setting types of the list claim the same identifier, or one claims a reserved one"
            );
        }
        Self { slots: L::empty() }
    }

    /// The setting of the type `T`, or `None` if it is absent.
    ///
    /// `I` is the position of the type in the list, which the compiler
    /// infers: `settings.get::<MaxFieldSectionSize, _>()`.
    pub fn get<T, I>(&self) -> Option<&T>
    where
        L::Slots: Lookup<Option<Keyed<T>>, I>,
        T: KeyedSetting,
    {
        self.slots.get().as_ref().map(Keyed::setting)
    }

    /// The setting of the type `T`, found by its identifier rather than by
    /// its position in the list: the setting that the type of the list
    /// claiming [`KeyedSetting::IDENTIFIER`] holds, read as `T`. It is `None`
    /// if the slot is empty or no type of the list claims the identifier.
    ///
    /// Use it where the list is not known, such as a generic connection
    /// whose parts the host chose; [`get`](Self::get) needs the position.
    ///
    /// A value that `T` does not accept is also `None`, and the caller
    /// cannot tell it from an absent setting. That happens only when the
    /// type of the list claiming the identifier is not `T` but another type
    /// whose rule for the value is wider than `T`'s: the slot then holds a
    /// value that type accepted. Call it with the type the list holds.
    pub fn find<T: KeyedSetting>(&self) -> Option<T> {
        // The type that claims the identifier checked the value when it was
        // read, and `T` is the type of that setting by the caller's choice,
        // so the value is one `T` accepts, except in the case above, where
        // `None` is the answer.
        L::value_of(&self.slots, T::IDENTIFIER).and_then(|value| T::from_value(value).ok())
    }

    pub(crate) fn slots(&self) -> &L::Slots {
        &self.slots
    }

    pub(crate) fn slots_mut(&mut self) -> &mut L::Slots {
        &mut self.slots
    }
}

impl<L: SettingList> Default for Settings<L> {
    fn default() -> Self {
        Self::new()
    }
}

impl<L: SettingList> Clone for Settings<L>
where
    L::Slots: Clone,
{
    fn clone(&self) -> Self {
        Self {
            slots: self.slots.clone(),
        }
    }
}

impl<L: SettingList> fmt::Debug for Settings<L>
where
    L::Slots: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Settings")
            .field("slots", &self.slots)
            .finish()
    }
}

impl<L: SettingList> PartialEq for Settings<L>
where
    L::Slots: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.slots == other.slots
    }
}

impl<L: SettingList> Eq for Settings<L> where L::Slots: Eq {}
