use super::{
    HttpSettings, Keyed, KeyedSetting, MaxFieldSectionSize, Part, QpackBlockedStreams,
    QpackMaxTableCapacity, SettingList, SettingsOf, VarInt, VarIntField, VarIntWidth, value_field,
};
use hatate_wire::settings::set::SettingsPart;
use nitori_hetero::List;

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
    type Settings = List![Probe<IDENTIFIER>];
}

#[test]
fn the_lists_of_the_parts_are_joined_in_order_and_checked_for_repeats() {
    type Joined = <List![Part, ProbePart<0x0a>, ProbePart<0x0b>] as SettingsOf>::Settings;
    let _: core::marker::PhantomData<Joined> = core::marker::PhantomData::<
        List![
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
        assert!(HttpSettings::CLAIMS_VALID);
        // A repeat across parts, and within one list.
        assert!(
            !<<List![Part, ProbePart<0x06>] as SettingsOf>::Settings as SettingList>::CLAIMS_VALID
        );
        assert!(!<<List![ProbePart<0x0a>, ProbePart<0x0a>] as SettingsOf>::Settings as SettingList>::CLAIMS_VALID);
        assert!(!<List![MaxFieldSectionSize, MaxFieldSectionSize] as SettingList>::CLAIMS_VALID);
        // Reserved identifiers: 0x00, those of HTTP/2, and 0x1f * N + 0x21.
        assert!(!<List![Probe<0x00>] as SettingList>::CLAIMS_VALID);
        assert!(!<List![Probe<0x02>] as SettingList>::CLAIMS_VALID);
        assert!(!<List![Probe<0x03>] as SettingList>::CLAIMS_VALID);
        assert!(!<List![Probe<0x04>] as SettingList>::CLAIMS_VALID);
        assert!(!<List![Probe<0x05>] as SettingList>::CLAIMS_VALID);
        assert!(!<List![Probe<0x21>] as SettingList>::CLAIMS_VALID);
        assert!(!<List![Probe<0x40>] as SettingList>::CLAIMS_VALID);
        assert!(<List![Probe<0x22>] as SettingList>::CLAIMS_VALID);
    }
}

/// A final setting whose numeric value must fit one byte. Its actual wire
/// encoding may be wider.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Small(VarIntField<VarInt>);

impl KeyedSetting for Small {
    type ValueError = sakuya_var_int::VarIntWidthError;
    const IDENTIFIER: VarInt = VarInt::from_u32(0x0e);

    fn from_value(value: VarIntField<VarInt>) -> Result<Self, Self::ValueError> {
        VarIntField::new(value.get(), VarIntWidth::One)?;
        Ok(Self(value))
    }

    fn value(&self) -> VarIntField<VarInt> {
        self.0
    }
}

struct Last;

impl SettingsPart for Last {
    type Settings = List![Small];
}

#[test]
fn settings_and_value_errors_follow_their_positions_across_segments() {
    use hatate_wire::settings::{
        Setting,
        codec::{InsertSettingError, SettingParameter},
        set::Settings,
    };
    use nitori_hetero::{
        position::{In, Next},
        sum,
    };
    use nitori_io::Value;

    // The first part supplies three settings. The other seven parts and
    // their settings form the full trailing segment of each list.
    type PartsWith<T> = List![
        Part,
        ProbePart<8>,
        ProbePart<9>,
        ProbePart<10>,
        ProbePart<11>,
        ProbePart<12>,
        ProbePart<13>,
        T,
    ];
    type Joined = <PartsWith<Last> as SettingsOf>::Settings;
    type Repeated = <PartsWith<ProbePart<1>> as SettingsOf>::Settings;
    const {
        assert!(Joined::CLAIMS_VALID);
        assert!(!Repeated::CLAIMS_VALID);
    }

    let parameter = |id, value| SettingParameter {
        identifier: Value {
            value: value_field(id, VarIntWidth::Two),
            metadata: (),
        },
        value: Value {
            value: value_field(value, VarIntWidth::Two),
            metadata: (),
        },
    };
    let mut settings = Settings::<Joined>::new();
    let Err(InsertSettingError::Rejected { source }) = settings.insert(parameter(14, 64)) else {
        panic!("the last setting must reject 64")
    };
    let error = sum::get::<sakuya_var_int::VarIntWidthError, Next<In<6>>, _>(source.get()).unwrap();
    assert_eq!(error.value().get(), 64);
    assert_eq!(error.width(), VarIntWidth::One);
    assert_eq!(settings.get::<Small, _>(), None);

    let mut slots = Joined::empty();
    for id in [14, 8, 7, 1] {
        let Setting::Known(setting) = settings.insert(parameter(id, id)).unwrap() else {
            panic!("expected a known setting")
        };
        Joined::insert(&mut slots, &setting);
        assert!(Joined::is_taken(&slots, VarInt::from_u32(id)));
    }
    let expected = Small(value_field(14, VarIntWidth::Two));
    assert_eq!(settings.get::<Small, _>(), Some(&expected));
    assert_eq!(settings.find::<Small>(), Some(expected));
    let present = Joined::present(&slots);
    assert_eq!(
        present.iter().map(Joined::fields).collect::<Vec<_>>(),
        [1, 7, 8, 14].map(|id| (
            value_field(id, VarIntWidth::Two),
            value_field(id, VarIntWidth::Two)
        ))
    );
    assert_eq!(
        sum::get::<Keyed<Small>, Next<In<6>>, _>(&present[3])
            .unwrap()
            .setting(),
        &expected
    );
    assert!(matches!(
        settings.insert(parameter(14, 64)),
        Err(InsertSettingError::Duplicate { source }) if source.identifier() == Small::IDENTIFIER
    ));
    assert_eq!(settings.find::<Small>(), Some(expected));
}
