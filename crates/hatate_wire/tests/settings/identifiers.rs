use super::{
    HList, Keyed, KeyedSetting, List, MaxFieldSectionSize, Part, QpackBlockedStreams,
    QpackMaxTableCapacity, SettingList, SettingsOf, VarInt, VarIntField, VarIntWidth, value_field,
};
use hatate_wire::settings::set::SettingsPart;

/// A setting type with the identifier `IDENTIFIER` and any value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Probe<const IDENTIFIER: u32>(VarIntField<VarInt>);

impl<const IDENTIFIER: u32> KeyedSetting for Probe<IDENTIFIER> {
    type ValueError = !;
    const IDENTIFIER: VarInt = VarInt::from_u32(IDENTIFIER);

    fn from_value(value: VarIntField<VarInt>) -> Result<Self, !> {
        Ok(Self(value))
    }

    fn value(&self) -> VarIntField<VarInt> {
        self.0
    }
}

#[test]
fn an_identifier_width_must_hold_the_identifier() {
    let probe = Probe::<0x4000>(VarIntField::shortest(VarInt::ZERO));
    assert_eq!(Keyed::new(probe).identifier_width(), VarIntWidth::Four);
    for width in [VarIntWidth::One, VarIntWidth::Two] {
        let error = Keyed::with_identifier_width(probe, width).unwrap_err();
        assert_eq!(error.width(), width);
        assert_eq!(error.value().get(), 0x4000);
    }
    let keyed = Keyed::with_identifier_width(probe, VarIntWidth::Eight).unwrap();
    assert_eq!(keyed.identifier(), value_field(0x4000, VarIntWidth::Eight));
    assert_eq!(keyed.into_setting(), probe);
}

/// A part with one setting type, `Probe<IDENTIFIER>`.
struct ProbePart<const IDENTIFIER: u32>;

impl<const IDENTIFIER: u32> SettingsPart for ProbePart<IDENTIFIER> {
    type Settings = HList![Probe<IDENTIFIER>];
}

#[test]
fn the_lists_of_the_parts_are_joined_in_order_and_checked_for_repeats() {
    type Joined = <HList![Part, ProbePart<0x0a>, ProbePart<0x0b>] as SettingsOf>::Settings;
    let _: core::marker::PhantomData<Joined> = core::marker::PhantomData::<
        HList![
            QpackMaxTableCapacity,
            MaxFieldSectionSize,
            QpackBlockedStreams,
            Probe<0x0a>,
            Probe<0x0b>
        ],
    >;
    for identifier in [0x01, 0x06, 0x07, 0x0a, 0x0b] {
        assert!(Joined::IDENTIFIERS.contains(VarInt::from_u32(identifier)));
    }
    assert!(!Joined::IDENTIFIERS.contains(VarInt::from_u32(0x08)));
    const {
        assert!(Joined::CLAIMS_VALID);
        assert!(List::CLAIMS_VALID);
        // A repeat across parts, and within one list.
        assert!(
            !<<HList![Part, ProbePart<0x06>] as SettingsOf>::Settings as SettingList>::CLAIMS_VALID
        );
        assert!(!<<HList![ProbePart<0x0a>, ProbePart<0x0a>] as SettingsOf>::Settings as SettingList>::CLAIMS_VALID);
        assert!(!<HList![MaxFieldSectionSize, MaxFieldSectionSize] as SettingList>::CLAIMS_VALID);
        // Reserved identifiers: 0x00, those of HTTP/2, and 0x1f * N + 0x21.
        assert!(!<HList![Probe<0x00>] as SettingList>::CLAIMS_VALID);
        assert!(!<HList![Probe<0x02>] as SettingList>::CLAIMS_VALID);
        assert!(!<HList![Probe<0x03>] as SettingList>::CLAIMS_VALID);
        assert!(!<HList![Probe<0x04>] as SettingList>::CLAIMS_VALID);
        assert!(!<HList![Probe<0x05>] as SettingList>::CLAIMS_VALID);
        assert!(!<HList![Probe<0x21>] as SettingList>::CLAIMS_VALID);
        assert!(!<HList![Probe<0x40>] as SettingList>::CLAIMS_VALID);
        assert!(<HList![Probe<0x22>] as SettingList>::CLAIMS_VALID);
    }
}
