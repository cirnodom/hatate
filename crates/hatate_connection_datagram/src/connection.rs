//! What the senders and receivers of the application reach of their
//! connection: the datagrams of the request streams and the settings of the
//! two endpoints, lent through [`ConnectionHandle::lend_connection_with`]
//! ([`DatagramConnection`]); and the declaration that a request has semantics
//! for HTTP datagrams.
use hatate_connection::{
    ConnectionChoices, ConnectionComposition, ConnectionHandle, ConnectionLoan, LayerOf,
    SharedConnection,
    driver_declarations::{LocalSide, PeerSide},
    protocol::FindPartKept,
    quic::DatagramLayer,
};
use nitori_driver::{
    call::RootOf,
    driver::Lend,
    need::{Mut, Ref},
    nitori_hetero::{List, list},
};
use snafu::Snafu;

use crate::streams::{DatagramAuthority, StreamDatagrams, StreamDatagramsRemains};

/// The application declared that this request has no semantics for
/// HTTP datagrams ([RFC 9297 §2]).
///
/// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("the request has no semantics for HTTP datagrams"))]
pub struct NoDatagramSemanticsError;

/// A negotiation ended with both datagram directions closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("the application rejected datagram delivery"))]
pub struct DatagramsRejectedError;

/// Why a protocol cannot acquire datagrams when taking over a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum TakeDatagramsError {
    /// The application declared that the request does not support datagrams.
    #[snafu(transparent)]
    WithoutSemantics {
        /// The negative declaration.
        source: NoDatagramSemanticsError,
    },
    /// The application closed both directions by rejecting the negotiation.
    #[snafu(transparent)]
    Rejected {
        /// The decision.
        source: DatagramsRejectedError,
    },
}

/// The caller has no permission to send or receive datagrams on this request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum DatagramUseError {
    /// Neither direction has declared how the request uses datagrams.
    #[snafu(display("the request has not declared HTTP datagram semantics"))]
    Undeclared,
    /// The application explicitly opted out.
    #[snafu(transparent)]
    WithoutSemantics {
        /// The decision on this request.
        source: NoDatagramSemanticsError,
    },
}

/// What the driver lends the senders and receivers of a connection of the
/// composition `T`, together. Not stable.
#[doc(hidden)]
pub type DatagramNeeds<T> = List![
    Mut<StreamDatagrams<LayerOf<<T as ConnectionComposition>::Choices>>>,
    Ref<PeerSide<T>>,
    Ref<LocalSide>
];

/// A shared connection whose composition lists HTTP Datagrams
/// ([`Part`](crate::Part)): its layer sends and receives datagrams, its
/// protocol list retains [`StreamDatagramsRemains`] outside the tree, and its
/// driver has the driver part of HTTP Datagrams. Not stable.
#[doc(hidden)]
pub trait DatagramConnection:
    SharedConnection<
        Choices: ConnectionChoices<Layer: DatagramLayer>,
        Composition: ConnectionComposition<
            Protocol: FindPartKept<Self::Composition, crate::Part>,
            Driver: Lend<
                RootOf<<Self::Composition as ConnectionComposition>::Driver>,
                DatagramNeeds<Self::Composition>,
            >,
        >,
    >
{
}

impl<S> DatagramConnection for S
where
    S: SharedConnection<Choices: ConnectionChoices<Layer: DatagramLayer>>,
    <S::Composition as ConnectionComposition>::Protocol: FindPartKept<S::Composition, crate::Part>,
    <S::Composition as ConnectionComposition>::Driver: Lend<
            RootOf<<S::Composition as ConnectionComposition>::Driver>,
            DatagramNeeds<S::Composition>,
        >,
{
}

/// Borrows the datagrams and control state from `connection`, or the outside
/// [`StreamDatagramsRemains`] once the connection tree has ended.
pub(crate) fn lend_datagrams<S: DatagramConnection, R>(
    connection: &ConnectionHandle<S>,
    op: impl for<'a> FnOnce(
        ConnectionLoan<
            'a,
            S::Composition,
            DatagramNeeds<S::Composition>,
            &'a mut StreamDatagramsRemains<LayerOf<S::Choices>>,
        >,
    ) -> R,
) -> R {
    connection.lend_connection_with::<DatagramNeeds<S::Composition>, StreamDatagramsRemains<LayerOf<S::Choices>>, _>(
        list![DatagramAuthority::grant(), (), ()],
        DatagramAuthority::grant(),
        op,
    )
}

/// The last independent holder of a detached direction released its share.
pub(crate) fn forget_if_done<S: DatagramConnection>(
    connection: &ConnectionHandle<S>,
    stream: hatate_connection::quic::StreamId,
) {
    lend_datagrams(connection, |loan| match loan {
        ConnectionLoan::Live(nitori_driver::nitori_hetero::list_pat![datagrams, _, _]) => {
            datagrams.forget_if_done(stream)
        }
        ConnectionLoan::Ended(ended) => ended.kept.forget_if_done(stream),
    });
}
