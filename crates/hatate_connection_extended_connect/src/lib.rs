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

use frunk_core::{HList, coproduct::Coproduct};
use hatate_connection::{
    Compose, ConnectionHandle, Http, SharedConnection,
    protocol::{Offer, Selected, Selection, SettingList},
};
use hatate_wire::settings::{Keyed, set::Settings as ReceivedSettings};
use nitori_driver::nitori_hetero::List;

/// HTTP/3 with extended CONNECT, using the host's choices `C`.
pub type Composition<C> = Compose<C, List![Http, Part]>;

impl<C: hatate_connection::ConnectionChoices> hatate_connection::protocol::Part<C, Http> for Part {
    type Output = Self;
}

impl Selection for Part {
    type Extensions = HList![hatate_wire_extended_connect::Part];
    type Local = Settings;
    fn server_setting(local: Settings) -> Option<Offer<Self>> {
        local
            .enable_connect_protocol
            .map(|v| Coproduct::Inl(Keyed::new(v)))
    }
    fn enables_connect(setting: &Offer<Self>) -> bool {
        match setting {
            Coproduct::Inl(v) => v.setting().enabled(),
            Coproduct::Inr(rest) => match *rest {},
        }
    }
    fn peer_enabled(settings: &ReceivedSettings<SettingList<Self>>) -> bool {
        settings
            .get::<EnableConnectProtocol, _>()
            .is_some_and(EnableConnectProtocol::enabled)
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
            |settings: &ReceivedSettings<SettingList<Selected<S::Composition>>>| {
                settings.get::<EnableConnectProtocol, _>().copied()
            },
        )
        .flatten()
    }
}
