//! Extended CONNECT for HTTP/3 connections (RFC 9220).
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use hatate_wire_extended_connect::EnableConnectProtocol;

/// The connection part that contributes the extended CONNECT request form
/// and SETTINGS_ENABLE_CONNECT_PROTOCOL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part;

/// The setting a server sends when extended CONNECT is selected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    /// Omit the setting with `None`. An explicit zero disables the extension.
    pub enable_connect_protocol: Option<EnableConnectProtocol>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enable_connect_protocol: Some(EnableConnectProtocol::new(true)),
        }
    }
}

mod control;
mod request;
pub use control::*;

use frunk_core::hlist::{HCons, HNil};
use hatate_connection::{
    Compose, ConnectionHandle, Http, SharedConnection,
    protocol::{PartSettings, Selection},
};
use hatate_wire::{
    Role,
    settings::{
        Keyed,
        set::{SettingList, Settings as ReceivedSettings, SettingsPart},
    },
};
use nitori_driver::nitori_hetero::List;

/// HTTP/3 with extended CONNECT, using the host's choices `C`.
pub type Composition<C> = Compose<C, List![Http, Part]>;

impl<C: hatate_connection::ConnectionChoices> hatate_connection::protocol::Part<C, Http> for Part {
    type Output = Self;
}

/// A server fills the slot of SETTINGS_ENABLE_CONNECT_PROTOCOL from
/// [`Settings`]; a client leaves it empty, for a client's setting has no
/// effect ([RFC 8441 §3]).
///
/// [RFC 8441 §3]: https://www.rfc-editor.org/rfc/rfc8441.html#section-3
impl PartSettings for Part {
    type Wire = hatate_wire_extended_connect::Part;
    type Local = Settings;
    fn local_slots(
        local: Settings,
        role: Role,
    ) -> <<hatate_wire_extended_connect::Part as SettingsPart>::Settings as SettingList>::Slots
    {
        let setting = match role {
            Role::Server => local.enable_connect_protocol,
            Role::Client => None,
        };
        HCons {
            head: setting.map(Keyed::new),
            tail: HNil,
        }
    }
}

/// Whether the setting is present and 1.
fn enabled<L: SettingList>(settings: &ReceivedSettings<L>) -> bool {
    settings
        .find::<EnableConnectProtocol>()
        .is_some_and(|setting| setting.enabled())
}

/// A server accepts extended CONNECT once it has sent
/// SETTINGS_ENABLE_CONNECT_PROTOCOL 1, and a client sends it when the peer's
/// setting is 1.
impl Selection for Part {
    fn advertises_extended_connect<L: SettingList>(sent: &ReceivedSettings<L>) -> bool {
        enabled(sent)
    }
    fn peer_permits_extended_connect<L: SettingList>(peer: &ReceivedSettings<L>) -> bool {
        enabled(peer)
    }
}

/// Query the peer's permission without waiting for its control stream.
pub trait ConnectProtocolExt {
    /// The peer's setting, once the entire SETTINGS frame has arrived.
    /// Use [`ConnectionHandle::peer_settings_received`] to distinguish
    /// absence from a frame that has not finished arriving.
    fn peer_enable_connect_protocol(&self) -> Option<EnableConnectProtocol>;
}
impl<S: SharedConnection> ConnectProtocolExt for ConnectionHandle<S>
where
    <S::Composition as hatate_connection::ConnectionComposition>::Protocol:
        hatate_connection::protocol::Fold<S::Choices, (), Output = Part>,
{
    fn peer_enable_connect_protocol(&self) -> Option<EnableConnectProtocol> {
        self.with_peer_settings(
            |settings: &ReceivedSettings<
                hatate_connection::protocol::SettingList<S::Composition>,
            >| { settings.find::<EnableConnectProtocol>() },
        )
        .flatten()
    }
}
