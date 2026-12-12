//! The wire parts selected by the connection.

use frunk_core::HList;
use hatate_wire::settings::set::SettingsOf;

/// The parts shared by the control and request streams.
pub(crate) type WireParts = HList![hatate_wire::Part];

/// The settings contributed by the selected wire parts.
pub(crate) type SettingList = <WireParts as SettingsOf>::Settings;
