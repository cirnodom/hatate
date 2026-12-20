//! WebTransport over HTTP/3 ([draft-ietf-webtrans-http3-17]) on an HTTP/3
//! connection: the connection part, and the sessions the application
//! declares on its request streams.
//!
//! A host selects it by listing [`Part`] in the protocol parts of its
//! composition after extended CONNECT
//! (`hatate_connection_extended_connect::Part`), with HTTP Datagrams
//! (`hatate_connection_datagram::Part`) listed too, and gives the part its
//! [`Settings`]. The layer of QUIC must send and receive datagrams
//! ([`DatagramLayer`]) and tell whether the peer takes RESET_STREAM_AT
//! frames ([`ResetStreamAtLayer`]): WebTransport requires extended CONNECT,
//! HTTP datagrams, QUIC datagrams and the `reset_stream_at` transport
//! parameter of both endpoints ([draft §3.1]).
//!
//! ```
//! use hatate_connection::{
//!     ConnectionConfig, ConnectionDriver, Http, LayerChoices,
//!     test_support::{MemoryLayer, memory_layers},
//! };
//! use hatate_wire::Role;
//! use nitori_driver::nitori_hetero::list::list;
//!
//! /// HTTP/3 with WebTransport.
//! struct Mine;
//! hatate_connection::composition!(
//!     impl for Mine: LayerChoices<MemoryLayer>,
//!     [
//!         Http,
//!         hatate_connection_extended_connect::Part,
//!         hatate_connection_datagram::Part,
//!         hatate_connection_web_transport::Part,
//!     ]
//! );
//!
//! let (_, layer) = memory_layers();
//! let driver = ConnectionDriver::<Mine>::with_settings(
//!     layer,
//!     Role::Server,
//!     ConnectionConfig::default(),
//!     list![
//!         (),
//!         hatate_connection_extended_connect::Settings::default(),
//!         hatate_connection_datagram::Config::default(),
//!         hatate_connection_web_transport::Settings::default(),
//!     ],
//! );
//! ```
//!
//! Both endpoints send SETTINGS_WT_ENABLED with the value 1 by default: the
//! server to say that it supports WebTransport ([draft §3.1]), and the
//! client too, as a client of a draft version does to name the version it
//! uses ([draft §7.1]). The settings of flow control are not sent, so flow
//! control is off ([draft §5.1]), and a connection has at most one session
//! at a time.
//!
//! # Sessions
//!
//! A session is an extended CONNECT request ([draft §3.2]) that the
//! application declares to be one, before the final response, with
//! [`Session::declare`]: a server once it read the head of the request, a
//! client once it wrote it. This part checks that the request is an
//! extended CONNECT request; what its `:protocol` names is the
//! application's to judge, and declaring the request a session is that
//! judgement. The session holds the two ends of the request stream, the
//! CONNECT stream, and the sender and the receiver of its HTTP datagrams.
//! Hand over a matching, complete reader and writer. If another task
//! still holds a datagram handle, release it before declaring the session.
//! [`DeclareSessionError::SharedRequest`] returns the pair for a retry.
//!
//! The session is established by a final response with a 2xx status
//! ([draft §3.2]) other than 204, 205 and 206 (RFC 9297 §3.2), which the
//! application writes (a server) or reads (a client) on the CONNECT stream
//! ([`Session::connect_stream`]). A final response with another status
//! rejects it: the HTTP datagrams of the request are dropped, those that
//! came and those that come, and its sender and receiver no longer send or
//! receive ([`SessionState`]). The application ends the CONNECT stream of
//! a session in any state, finishing it ([`Session::finish`]) or aborting
//! it with an HTTP/3 error code ([`Session::abort`]).
//!
//! Once established, the session no longer lends the CONNECT stream, whose
//! data stream carries capsules ([draft §3.2]): it reads them and gives
//! what they say as events ([`Session::next_event`], [`SessionEvent`]),
//! the peer closing the session, asking for it to drain, or a capsule that
//! the session does not interpret, with its value. The capsules of flow
//! control are skipped, as flow control is off. It closes the session
//! ([`Session::close`]) and asks the peer to drain it
//! ([`Session::request_drain`]) with capsules of its own. A session that
//! either endpoint closed or ended is terminated ([draft §6]), and the
//! connection may have another.
//!
//! [draft-ietf-webtrans-http3-17]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17
//! [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
//! [draft §3.2]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.2
//! [draft §5.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.1
//! [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
//! [draft §7.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-7.1
//! [`DatagramLayer`]: hatate_connection::quic::DatagramLayer
//! [`ResetStreamAtLayer`]: hatate_connection::quic::ResetStreamAtLayer
#![no_std]
#![forbid(unsafe_code)]
#![feature(impl_trait_in_assoc_type)]
#![warn(
    missing_docs,
    clippy::std_instead_of_core,
    clippy::std_instead_of_alloc,
    clippy::alloc_instead_of_core
)]

mod connection;
mod driver;
mod session;
mod sessions;

use frunk_core::hlist::{HCons, HNil};
use hatate_connection::{
    ConnectionChoices, LayerOf,
    protocol::PartStart,
    quic::{DatagramLayer, ResetStreamAtLayer},
};
use hatate_wire::{
    Role,
    settings::{
        Keyed,
        set::{SettingList, SettingsPart},
    },
};
use hatate_wire_web_transport::WtEnabled;
use nitori_driver::id::Numbered;

#[doc(hidden)]
pub use connection::{SessionNeeds, WebTransportConnection};
pub use session::{
    CapsuleValue, ClientRequirement, CloseSessionError, ConnectStream, ConnectStreamReader,
    ConnectStreamWriter, DeclareSessionError, FinishSessionError, InactiveSessionError,
    NextEventError, ReceivedClose, RequestDrainError, ServerRequirement, Session, SessionEvent,
    SessionState, TerminatedSessionError, UninterpretedCapsule, WriteCloseSessionCapsuleError,
};
#[doc(hidden)]
pub use sessions::{WebTransportAuthority, WebTransportSessionsRemains};

/// The connection part of WebTransport over HTTP/3: SETTINGS_WT_ENABLED,
/// and the session of the connection. It brings a driver part, which keeps
/// the session. It adds no request form, and follows extended CONNECT.
///
/// External callers cannot forge [`WebTransportAuthority`] to borrow
/// [`WebTransportSessions`](driver_declarations::WebTransportSessions) mutably
/// via
/// [`ConnectionHandle::lend_connection_with`](hatate_connection::ConnectionHandle::lend_connection_with):
///
/// ```compile_fail,E0423
/// use std::{cell::RefCell, rc::Rc};
/// use hatate_connection::{
///     ConnectionDriver, ConnectionHandle, Http, LayerChoices, test_support::MemoryLayer,
/// };
/// use hatate_connection_datagram as dg;
/// use hatate_connection_extended_connect as ext;
/// use hatate_connection_web_transport::{
///     Part, WebTransportAuthority, WebTransportSessionsRemains,
///     driver_declarations::WebTransportSessions,
/// };
/// use nitori_driver::need::Mut;
///
/// struct Mine;
/// hatate_connection::composition!(
///     impl for Mine: LayerChoices<MemoryLayer>,
///     [Http, ext::Part, dg::Part, Part]
/// );
/// type Shared = Rc<RefCell<ConnectionDriver<Mine>>>;
///
/// fn forge(handle: &ConnectionHandle<Shared>) {
///     handle.lend_connection_with::<Mut<WebTransportSessions>, WebTransportSessionsRemains, _>(
///         WebTransportAuthority(()),
///         WebTransportAuthority(()),
///         |_| (),
///     );
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Numbered)]
pub struct Part;

/// What `hatate_connection::composition!` writes for WebTransport: the
/// driver part, and its declarations. The hidden macro of [`Part`].
#[doc(hidden)]
#[macro_export]
macro_rules! __web_transport_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! {
            $($state)*
            [ext { use $crate::driver_declarations::*; } [WebTransportDriverPart<T>]]
        }
    };
}

/// What `hatate_connection::composition!` writes for WebTransport.
#[doc(hidden)]
pub use crate::__web_transport_part_entry as Part;

/// The declarations of the driver part of WebTransport, for what
/// `hatate_connection::composition!` writes. Not for use otherwise; nothing
/// here is stable.
///
/// WebTransport requires extended CONNECT.
///
/// ```compile_fail,E0277
/// use hatate_connection::{Http, LayerChoices, test_support::MemoryLayer};
/// use hatate_connection_datagram as dg;
/// use hatate_connection_web_transport as wt;
/// struct Host;
/// hatate_connection::composition!(
///     impl for Host: LayerChoices<MemoryLayer>, [Http, dg::Part, wt::Part]
/// );
/// ```
///
/// Extended CONNECT must precede WebTransport.
///
/// ```compile_fail,E0277
/// use hatate_connection::{Http, LayerChoices, test_support::MemoryLayer};
/// use hatate_connection_datagram as dg;
/// use hatate_connection_extended_connect as ext;
/// use hatate_connection_web_transport as wt;
/// struct Host;
/// hatate_connection::composition!(
///     impl for Host: LayerChoices<MemoryLayer>, [Http, dg::Part, wt::Part, ext::Part]
/// );
/// ```
///
/// WebTransport requires HTTP Datagrams.
///
/// ```compile_fail,E0277
/// use hatate_connection::{Http, LayerChoices, test_support::MemoryLayer};
/// use hatate_connection_extended_connect as ext;
/// use hatate_connection_web_transport as wt;
/// struct Host;
/// hatate_connection::composition!(
///     impl for Host: LayerChoices<MemoryLayer>, [Http, ext::Part, wt::Part]
/// );
/// ```
///
/// Without WebTransport the driver cannot track sessions.
///
/// ```compile_fail,E0277
/// use hatate_connection::{Http, LayerChoices, test_support::MemoryLayer};
/// use hatate_connection_datagram as dg;
/// use hatate_connection_extended_connect as ext;
/// struct Host;
/// hatate_connection::composition!(
///     impl for Host: LayerChoices<MemoryLayer>, [Http, ext::Part, dg::Part]
/// );
/// use hatate_connection::protocol::TrackRequestStreams;
/// use hatate_connection_web_transport as wt;
/// let _ = <wt::Part as TrackRequestStreams<Host>>::TRACKS;
/// ```
///
/// A loan cannot borrow the sessions exclusively twice.
///
/// ```compile_fail,E0277
/// use hatate_connection::{Http, LayerChoices, test_support::MemoryLayer};
/// use hatate_connection_datagram as dg;
/// use hatate_connection_extended_connect as ext;
/// use hatate_connection_web_transport as wt;
/// struct Host;
/// hatate_connection::composition!(
///     impl for Host: LayerChoices<MemoryLayer>, [Http, ext::Part, dg::Part, wt::Part]
/// );
/// use hatate_connection::ConnectionDriver;
/// use wt::driver_declarations::WebTransportSessions;
/// use nitori_driver::{need::Mut, nitori_hetero::List};
/// fn borrow(driver: &mut ConnectionDriver<Host>) {
///     driver.lend::<List![Mut<WebTransportSessions>, Mut<WebTransportSessions>], _>(|_| ());
/// }
/// ```
///
/// Plain HTTP/3 has no extended CONNECT setting to query.
///
/// ```compile_fail,E0277
/// use std::{cell::RefCell, rc::Rc};
/// use hatate_connection::{ConnectionDriver, ConnectionHandle, LayerChoices, test_support::MemoryLayer};
/// use hatate_connection_extended_connect::ConnectProtocolExt;
/// type Plain = Rc<RefCell<ConnectionDriver<LayerChoices<MemoryLayer>>>>;
/// fn query(handle: &ConnectionHandle<Plain>) {
///     let _ = ConnectProtocolExt::peer_enable_connect_protocol(handle);
/// }
/// ```
#[doc(hidden)]
pub mod driver_declarations {
    #[nitori_driver::reexport_declarations(part)]
    pub use crate::driver::WebTransportDriverPart;
    #[nitori_driver::reexport_declarations(Build, Component, from = crate::driver)]
    pub use crate::sessions::WebTransportSessions;
}

/// WebTransport follows extended CONNECT, on a layer that sends and
/// receives datagrams and tells whether the peer takes RESET_STREAM_AT
/// frames ([draft §3.1]), and leaves the request forms as extended CONNECT
/// made them. HTTP Datagrams are required as well, by the driver part
/// (`hatate_connection_datagram::Part` listed before or after it).
///
/// [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
impl<C: ConnectionChoices>
    hatate_connection::protocol::Part<C, hatate_connection_extended_connect::Part> for Part
where
    LayerOf<C>: DatagramLayer + ResetStreamAtLayer,
{
    type Output = hatate_connection_extended_connect::Part;
}

/// The setting this endpoint sends when WebTransport is selected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    /// SETTINGS_WT_ENABLED, which both endpoints send while WebTransport is
    /// a draft ([draft §7.1]): `None` leaves it out, and a value of 0 says
    /// that this endpoint does not support it.
    ///
    /// [draft §7.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-7.1
    pub wt_enabled: Option<WtEnabled>,
}

impl Default for Settings {
    /// SETTINGS_WT_ENABLED with the value 1.
    fn default() -> Self {
        Self {
            wt_enabled: Some(WtEnabled::new(true)),
        }
    }
}

/// Both roles fill the slot of SETTINGS_WT_ENABLED from
/// [`Settings::wt_enabled`]: a server to say that it supports WebTransport
/// ([draft §3.1]), and a client to name the version of the draft it uses
/// ([draft §7.1]).
///
/// [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
/// [draft §7.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-7.1
impl PartStart for Part {
    type Wire = hatate_wire_web_transport::Part;
    type Local = Settings;
    fn local_slots(
        local: Settings,
        _role: Role,
    ) -> <<hatate_wire_web_transport::Part as SettingsPart>::Settings as SettingList>::Slots {
        HCons {
            head: local.wt_enabled.map(Keyed::new),
            tail: HNil,
        }
    }
}
