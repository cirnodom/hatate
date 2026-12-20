//! HTTP Datagrams on the request streams of an HTTP/3 connection
//! ([RFC 9297]).
//!
//! A host selects them by listing [`Part`] in the protocol parts of its
//! composition, after `Http` and any other part, and gives the part its
//! [`Config`]. The layer of QUIC must send and receive datagrams
//! ([`DatagramLayer`]).
//!
//! ```
//! use hatate_connection::{
//!     ConnectionConfig, ConnectionDriver, Http, LayerChoices,
//!     test_support::{MemoryLayer, memory_layers},
//! };
//! use hatate_connection_datagram::{Config, Part};
//! use hatate_wire::Role;
//! use nitori_driver::nitori_hetero::list::list;
//!
//! /// HTTP/3 with HTTP Datagrams.
//! struct Mine;
//! hatate_connection::composition!(impl for Mine: LayerChoices<MemoryLayer>, [Http, Part]);
//!
//! let (_, layer) = memory_layers();
//! let driver = ConnectionDriver::<Mine>::with_settings(
//!     layer,
//!     Role::Server,
//!     ConnectionConfig::default(),
//!     list![(), Config::default()],
//! );
//! ```
//!
//! Both endpoints send SETTINGS_H3_DATAGRAM with the value 1 by default
//! ([RFC 9297 §2.1.1]); HTTP datagrams are sent once both did.
//!
//! # Sending and receiving
//!
//! The application sends and receives the HTTP datagrams of a request on its
//! request stream: [`DatagramSendExt::datagram_sender`] takes a
//! [`DatagramSender`] from the writer of the stream, and
//! [`DatagramReceiveExt::datagram_receiver`] a [`DatagramReceiver`] from its
//! reader. A sender hands each datagram to the layer with the Quarter Stream
//! ID of the stream, without waiting, while the writer has not closed the
//! sending side of the stream; a receiver gives the payloads that came for
//! the stream, in order, until its reader closed the receiving side and the
//! queue is empty.
//!
//! ```
//! # use std::{cell::RefCell, rc::Rc};
//! # use hatate_connection::{
//! #     ConnectionDriver, ConnectionHandle, Http, LayerChoices, quic::BidirectionalStream,
//! #     test_support::MemoryLayer,
//! # };
//! use hatate_connection_datagram::{DatagramReceiveExt as _, DatagramSendExt as _, Part};
//! # struct Mine;
//! # hatate_connection::composition!(impl for Mine: LayerChoices<MemoryLayer>, [Http, Part]);
//!
//! /// Sends back each HTTP datagram of the next request.
//! async fn echo(handle: ConnectionHandle<Rc<RefCell<ConnectionDriver<Mine>>>>) {
//!     let Ok(BidirectionalStream { receive, send }) = handle.accept_request().await else {
//!         return;
//!     };
//!     let (Ok(receiver), Ok(sender)) = (receive.datagram_receiver(), send.datagram_sender())
//!     else {
//!         return;
//!     };
//!     while let Some(payload) = receiver.receive().await {
//!         if sender.send(payload).is_err() {
//!             return;
//!         }
//!     }
//! }
//! ```
//!
//! The connection receives the datagrams of the peer and keeps each for the
//! request stream its Quarter Stream ID names ([RFC 9297 §2.1]), within the
//! bounds of [`Config`]: in the queue of a stream the application took over,
//! or, for a stream that has not reached the application yet, in a buffer
//! the connection shares among such streams, from which they move to the
//! stream when it does. A stream has not reached the application while it
//! waits to be accepted, or while it is further than the last one the
//! application took over. A datagram for a stream the application is done
//! with, or whose receiving side is closed, is dropped silently
//! ([RFC 9297 §2.1]), and so is every datagram while this endpoint has not
//! sent SETTINGS_H3_DATAGRAM with the value 1. So is one for a request
//! stream of a client that has not reached the queue of requests while a
//! later stream was accepted first: a server queues the requests in the
//! order their first frames are read, and does not tell such a stream from
//! one it is done with. A datagram
//! that is too short for its Quarter Stream ID, or whose Quarter Stream ID
//! exceeds 2^60 − 1, fails the connection with H3_DATAGRAM_ERROR
//! ([`ConnectionError::Datagram`](hatate_connection::error::ConnectionError::Datagram)).
//!
//! # Moving the stream and its datagrams separately
//!
//! A complete reader or writer can give out shared copies as above.
//! To transfer its own right to receive or send datagrams, call
//! [`DatagramReceiveExt::split_datagrams`] or [`DatagramSendExt::split_datagrams`].
//! This leaves a [`SplitStream`] that can still process frames but cannot
//! issue further datagram handles. Reuniting the two parts checks that
//! they came from the same request. A clone from that request works too.
//!
//! ```
//! # use std::{cell::RefCell, rc::Rc};
//! # use hatate_connection::{
//! #     ConnectionDriver, ConnectionHandle, Http, LayerChoices, test_support::MemoryLayer,
//! # };
//! # use hatate_connection_datagram::Part;
//! # struct Mine;
//! # hatate_connection::composition!(impl for Mine: LayerChoices<MemoryLayer>, [Http, Part]);
//! use hatate_connection::IsExclusive;
//! use hatate_connection_datagram::DatagramReceiveExt as _;
//!
//! async fn take_request(handle: ConnectionHandle<Rc<RefCell<ConnectionDriver<Mine>>>>) {
//!     let mut request = handle.accept_request().await.unwrap();
//!     let parts = request.receive.split_datagrams().unwrap();
//!     assert!(parts.datagrams.is_exclusive());
//!     let receiver = parts.datagrams.clone();
//!     request.receive = parts.stream.reunite(parts.datagrams).unwrap();
//!     assert!(!receiver.is_exclusive());
//! }
//! ```
//!
//! A split declares datagram semantics. Reuniting keeps that declaration,
//! any queued datagrams and every outstanding copy. A failed split returns
//! the supplied end, and a failed reunion returns both parts.
//!
//! # Requests without datagram semantics
//!
//! Taking a sender or a receiver declares that the request has semantics
//! for HTTP datagrams. A request whose final response is reached without
//! that has none ([RFC 9297 §2]): for a server, when its writer writes the
//! final response; for a client, when its reader reads it. Informational
//! responses do not count. Such a request that has datagrams, or receives
//! one later while its receiving side is open, is aborted with
//! H3_DATAGRAM_ERROR: the sending part of the
//! stream is reset, and the receiving part stopped. A server whose writer
//! finds datagrams at the final response does not write it, and the write
//! fails; otherwise the reader and the writer carry the abort out at their
//! next operation, which fails
//! ([`WriteRequestStreamError::DatagramWithoutSemantics`](hatate_connection::WriteRequestStreamError::DatagramWithoutSemantics),
//! [`ReadRequestStreamError::DatagramWithoutSemantics`](hatate_connection::ReadRequestStreamError::DatagramWithoutSemantics)),
//! or when they are reset, stopped, given up or dropped. No sender or
//! receiver is taken for such a request ([`NoDatagramSemanticsError`]), for
//! as long as the application holds its reader or its writer. An
//! application that serves only requests without datagram semantics does
//! nothing.
//!
//! [RFC 9297]: https://www.rfc-editor.org/rfc/rfc9297.html
//! [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
//! [RFC 9297 §2.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1
//! [RFC 9297 §2.1.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1.1
#![feature(impl_trait_in_assoc_type)]
#![no_std]
#![forbid(unsafe_code)]
#![warn(
    missing_docs,
    clippy::std_instead_of_core,
    clippy::std_instead_of_alloc,
    clippy::alloc_instead_of_core
)]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod connection;
mod driver;
mod ownership;
mod receiver;
mod sender;
mod split;
mod streams;

use core::num::NonZeroUsize;

use hatate_connection::{
    ConnectionChoices, LayerOf,
    protocol::{DivideLocal, DividedLocal, PartStart},
    quic::DatagramLayer,
};
use hatate_wire::{
    Role,
    settings::{
        Keyed,
        set::{SettingList, SettingsPart},
    },
};
use hatate_wire_datagram::H3Datagram;
use nitori_driver::id::Numbered;

pub use connection::NoDatagramSemanticsError;
#[doc(hidden)]
pub use connection::{DatagramConnection, DatagramNeeds};
#[doc(hidden)]
pub use driver::DatagramDriverArgs;
#[doc(hidden)]
pub use receiver::delivery::{DeferredDatagrams, Delivery, DeliveryNeeds};
pub use receiver::{DatagramReceiveExt, DatagramReceiver};
pub use sender::{DatagramLimits, DatagramSendExt, DatagramSender, SendHttpDatagramError};
pub use split::{DatagramParts, ReuniteDatagramsError, SplitDatagramsError, SplitStream};
#[doc(hidden)]
pub use streams::{DatagramAuthority, StreamDatagramsRemains};

/// The connection part of HTTP Datagrams: SETTINGS_H3_DATAGRAM, and the
/// datagrams of the request streams. It brings a driver part, which receives
/// the datagrams. It adds no request form: it may follow any part.
///
/// External callers cannot forge [`DatagramAuthority`] to borrow
/// [`StreamDatagrams`](driver_declarations::StreamDatagrams) or
/// [`StreamDatagramsRemains`] mutably via
/// [`ConnectionHandle::lend_connection_with`](hatate_connection::ConnectionHandle::lend_connection_with):
///
/// ```compile_fail,E0423
/// use std::{cell::RefCell, rc::Rc};
/// use hatate_connection::{
///     ConnectionDriver, ConnectionHandle, Http, LayerChoices, test_support::MemoryLayer,
/// };
/// use hatate_connection_datagram::{
///     DatagramAuthority, Part, StreamDatagramsRemains, driver_declarations::StreamDatagrams,
/// };
/// use nitori_driver::need::Mut;
///
/// struct Mine;
/// hatate_connection::composition!(impl for Mine: LayerChoices<MemoryLayer>, [Http, Part]);
/// type Shared = Rc<RefCell<ConnectionDriver<Mine>>>;
///
/// fn forge(handle: &ConnectionHandle<Shared>) {
///     handle.lend_connection_with::<Mut<StreamDatagrams<MemoryLayer>>, StreamDatagramsRemains<MemoryLayer>, _>(
///         DatagramAuthority(()),
///         DatagramAuthority(()),
///         |_| (),
///     );
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Numbered)]
pub struct Part;

/// What `hatate_connection::composition!` writes for HTTP Datagrams: the
/// driver part, and its declarations. The hidden macro of [`Part`].
#[doc(hidden)]
#[macro_export]
macro_rules! __datagram_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! {
            $($state)*
            [ext { use $crate::driver_declarations::*; } [DatagramDriverPart<T>]]
        }
    };
}

/// What `hatate_connection::composition!` writes for HTTP Datagrams.
#[doc(hidden)]
pub use crate::__datagram_part_entry as Part;

/// The declarations of the driver part of HTTP Datagrams, for what
/// `hatate_connection::composition!` writes. Not for use otherwise; nothing
/// here is stable.
///
/// A datagram-capable QUIC layer alone does not give the driver the
/// HTTP datagrams of the request streams.
///
/// ```compile_fail,E0277
/// use hatate_connection::{LayerChoices, protocol::TrackRequestStreams, test_support::MemoryLayer};
/// use hatate_connection_datagram::Part;
/// type Plain = LayerChoices<MemoryLayer>;
/// let _ = <Part as TrackRequestStreams<Plain>>::TRACKS;
/// ```
#[doc(hidden)]
pub mod driver_declarations {
    #[nitori_driver::reexport_declarations(part)]
    pub use crate::driver::DatagramDriverPart;
    #[nitori_driver::reexport_declarations(CallKind)]
    pub use crate::driver::ReceiveDatagrams;
    #[nitori_driver::reexport_declarations(Build, Component, from = crate::driver)]
    pub use crate::streams::StreamDatagrams;
}

/// HTTP Datagrams follow any part, and leave the request forms as they
/// were.
impl<C: ConnectionChoices, Previous> hatate_connection::protocol::Part<C, Previous> for Part
where
    LayerOf<C>: DatagramLayer,
{
    type Output = Previous;
}

/// What the host gives HTTP Datagrams when the connection starts: the
/// setting this endpoint sends, and the bounds of the datagrams the
/// connection keeps for the application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// SETTINGS_H3_DATAGRAM, which both endpoints send: `None` leaves it
    /// out. The connection keeps the datagrams of the peer only while this
    /// endpoint sends it with the value 1 ([RFC 9297 §2.1.1]); otherwise the
    /// peer may not send any, and those that come are dropped.
    ///
    /// [RFC 9297 §2.1.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1.1
    pub h3_datagram: Option<H3Datagram>,
    /// The bounds of the queue of each request stream the application took
    /// over: a datagram that does not fit is dropped.
    pub stream_queue: QueueBounds,
    /// The bounds of the buffer of the datagrams for request streams that
    /// have not reached the application: the oldest are dropped to make room
    /// for one that comes.
    pub unclaimed: QueueBounds,
}

impl Default for Config {
    /// SETTINGS_H3_DATAGRAM with the value 1, and the default bounds.
    fn default() -> Self {
        Self {
            h3_datagram: Some(H3Datagram::new(true)),
            stream_queue: QueueBounds::default(),
            unclaimed: QueueBounds::default(),
        }
    }
}

/// How many datagrams a queue holds, and how many bytes of payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueBounds {
    /// The most datagrams.
    pub datagrams: NonZeroUsize,
    /// The most bytes of their payloads together.
    pub bytes: usize,
}

impl Default for QueueBounds {
    /// 64 datagrams, and 64 KiB.
    fn default() -> Self {
        const DATAGRAMS: NonZeroUsize = NonZeroUsize::new(64).unwrap();
        Self {
            datagrams: DATAGRAMS,
            bytes: 64 * 1024,
        }
    }
}

/// The setting goes to SETTINGS, and the bounds to the driver part, with
/// whether the setting is 1.
impl DivideLocal<Option<H3Datagram>, DatagramDriverArgs> for Config {
    fn divide_local(self) -> DividedLocal<Option<H3Datagram>, DatagramDriverArgs> {
        DividedLocal {
            settings: self.h3_datagram,
            driver_args: DatagramDriverArgs {
                stream_queue: self.stream_queue,
                unclaimed: self.unclaimed,
                sent_h3_datagram: self.h3_datagram.is_some_and(|setting| setting.enabled()),
            },
        }
    }
}

/// Both roles fill the slot of SETTINGS_H3_DATAGRAM from
/// [`Config::h3_datagram`] ([RFC 9297 §2.1.1]).
///
/// [RFC 9297 §2.1.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1.1
impl PartStart for Part {
    type Wire = hatate_wire_datagram::Part;
    type Local = Config;
    type SettingsLocal = Option<H3Datagram>;
    type DriverArgs = DatagramDriverArgs;
    fn local_slots(
        h3_datagram: Option<H3Datagram>,
        _role: Role,
    ) -> <<hatate_wire_datagram::Part as SettingsPart>::Settings as SettingList>::Slots {
        nitori_driver::nitori_hetero::list![h3_datagram.map(Keyed::new)]
    }
}
