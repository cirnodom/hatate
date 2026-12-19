//! WebTransport over HTTP/3
//! ([draft-ietf-webtrans-http3-17][draft]): the wire part.
//!
//! The extension adds the setting SETTINGS_WT_ENABLED, with which an endpoint
//! states that it supports WebTransport over HTTP/3, and the error codes
//! [`WT_ALPN_ERROR`], [`WT_REQUIREMENTS_NOT_MET`],
//! [`WT_BUFFERED_STREAM_REJECTED`] and [`WT_SESSION_GONE`].
//! Put [`Part`] in a connection's list of parts to read the setting; without
//! it, the setting is unknown and ignored.
//!
//! # Draft versions
//!
//! The codepoint of SETTINGS_WT_ENABLED that [`WtEnabled`] has is the one of
//! draft-17 ([draft §9.2]). While WebTransport is a draft, versions that
//! change it incompatibly each have a codepoint of their own, an endpoint
//! that supports several sends the setting once for each, and the highest
//! version both support is the one in use ([draft §7.1]). One codepoint is
//! one type of this crate, and the part reads each of them as its own
//! setting.
//!
//! [draft]: https://datatracker.ietf.org/doc/draft-ietf-webtrans-http3/17/
//! [draft §7.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-7.1
//! [draft §9.2]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-9.2
#![no_std]
#![forbid(unsafe_code)]
#![warn(
    missing_docs,
    clippy::std_instead_of_core,
    clippy::std_instead_of_alloc,
    clippy::alloc_instead_of_core
)]

use frunk_core::{HList, coproduct::CNil};
use hatate_wire::{
    error_code::ErrorCode,
    frame::set::{FramePart, FramePartOn},
    registry::ClaimedValues,
    settings::{KeyedSetting, set::SettingsPart},
    stream::{
        class::StreamClass,
        kind::StreamKind,
        part::{StreamPart, StreamVerdict},
    },
    stream_type::StreamTypePart,
};
use nitori_call::ReceiverAccess;
use nitori_io::{Combine, Read, Value};
use sakuya_var_int::{VarInt, VarIntField};
use snafu::Snafu;

/// WT_ALPN_ERROR (0x0817b3dd): a WebTransport session was aborted because
/// the negotiation of the application protocol failed, which the endpoint
/// that finds it states by resetting the CONNECT stream with it
/// ([draft §3.3]).
///
/// [draft §3.3]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.3
pub const WT_ALPN_ERROR: ErrorCode = ErrorCode::new(VarInt::from_u32(0x0817_b3dd));

/// WT_REQUIREMENTS_NOT_MET (0x212c0d48): an HTTP/3 connection was closed
/// because the peer lacks what WebTransport requires of it, a setting or a
/// transport parameter. A client that does not wish to use the connection
/// for anything else may close it with this code when the server's SETTINGS
/// and transport parameters do not meet the requirements, to aid in
/// debugging ([draft §3.1]).
///
/// [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
pub const WT_REQUIREMENTS_NOT_MET: ErrorCode = ErrorCode::new(VarInt::from_u32(0x212c_0d48));

/// WT_BUFFERED_STREAM_REJECTED (0x3994bd84). A WebTransport data stream
/// was rejected because the number of streams waiting for an established
/// session exceeded the endpoint's limit. Its session is unaffected
/// ([draft §4.6], [draft §9.5]).
///
/// [draft §4.6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-4.6
/// [draft §9.5]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-9.5
pub const WT_BUFFERED_STREAM_REJECTED: ErrorCode = ErrorCode::new(VarInt::from_u32(0x3994_bd84));

/// WT_SESSION_GONE (0x170d7b68): a WebTransport data stream was aborted
/// because its session has closed. An endpoint that no longer reads the
/// CONNECT stream of a session also stops it with this code
/// ([draft §6]).
///
/// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
pub const WT_SESSION_GONE: ErrorCode = ErrorCode::new(VarInt::from_u32(0x170d_7b68));

/// The part of WebTransport over HTTP/3: one setting, no frame types or
/// stream types (the streams of WebTransport are not read by this part yet).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Part;

/// SETTINGS_WT_ENABLED of draft-17 (0x20b8933b): 0 or 1. 1 states that the
/// sender supports WebTransport over HTTP/3 ([draft §3.1], [draft §9.2]).
///
/// This codepoint is that of the version of the draft this crate follows;
/// another version of the draft has another codepoint, and so another type
/// ([draft §7.1]).
///
/// [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
/// [draft §7.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-7.1
/// [draft §9.2]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-9.2
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WtEnabled {
    value: VarIntField<VarInt>,
}

impl WtEnabled {
    /// The setting with value 1 if `enabled`, else 0, in its shortest
    /// encoding.
    pub fn new(enabled: bool) -> Self {
        Self {
            value: VarIntField::shortest(VarInt::from_u32(u32::from(enabled))),
        }
    }

    /// Whether the value is 1.
    pub fn enabled(&self) -> bool {
        self.value.get().get() == 1
    }

    /// The value as it is on the wire.
    pub const fn value(&self) -> VarIntField<VarInt> {
        self.value
    }
}

impl KeyedSetting for WtEnabled {
    type ValueError = WtEnabledValueError;
    const IDENTIFIER: VarInt = VarInt::from_u32(0x20b8_933b);

    fn from_value(value: VarIntField<VarInt>) -> Result<Self, WtEnabledValueError> {
        if value.get().get() > 1 {
            return Err(WtEnabledValueError { value: value.get() });
        }
        Ok(Self { value })
    }

    fn value(&self) -> VarIntField<VarInt> {
        self.value
    }
}

/// A SETTINGS_WT_ENABLED value other than 0 or 1.
///
/// The draft requires the value to be 0 or 1 ([draft §3.1]) and says nothing
/// of a receiver that gets another; this crate rejects it as a connection
/// error of type H3_SETTINGS_ERROR, which RFC 9114 defines for a SETTINGS
/// frame whose contents are invalid ([RFC 9114 §8.1]).
///
/// [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
/// [RFC 9114 §8.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8.1
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(display("SETTINGS_WT_ENABLED is {} rather than 0 or 1", value.get()))]
pub struct WtEnabledValueError {
    value: VarInt,
}

impl WtEnabledValueError {
    /// The value received.
    pub const fn value(&self) -> VarInt {
        self.value
    }
}

impl SettingsPart for Part {
    type Settings = HList![WtEnabled];
}

impl FramePart for Part {
    const FRAME_TYPES: &'static ClaimedValues = &ClaimedValues::NONE;
}

/// No frame types, on any kind of stream.
impl<K: StreamKind> FramePartOn<K> for Part {
    type FrameType = CNil;
}

impl StreamTypePart for Part {
    const STREAM_TYPES: &'static ClaimedValues = &ClaimedValues::NONE;
}

/// No streams of its own, in any class.
impl<C: StreamClass, L> StreamPart<C, L> for Part {
    type Claimed = CNil;
    type Rejection = CNil;
    type Stream<I, M> = CNil;
    type ReadError<E> = CNil;

    fn map_stream_io<I, U, M>(stream: CNil, _map: impl FnOnce(I) -> U) -> CNil {
        match stream {}
    }

    fn judge(_value: VarInt, _skipped: bool) -> StreamVerdict<CNil, CNil> {
        StreamVerdict::NotClaimed
    }

    async fn read<I: ReceiverAccess<Family: Read<Metadata = M>>, M: Combine + Unpin + Clone>(
        claimed: CNil,
        _field: Value<VarIntField<VarInt>, M>,
        _io: I,
    ) -> Result<CNil, CNil> {
        match claimed {}
    }
}
