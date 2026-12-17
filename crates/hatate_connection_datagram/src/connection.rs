//! What the senders and receivers of the application reach of their
//! connection: the datagrams of the request streams and the settings of the
//! two endpoints, lent through [`ConnectionHandle::lend_connection_with`]
//! ([`DatagramConnection`]); and the declaration that a request has semantics
//! for HTTP datagrams.
use hatate_connection::{
    ConnectionChoices, ConnectionComposition, ConnectionHandle, ConnectionLoan, LayerOf,
    SharedConnection,
    driver_declarations::{LocalSide, PeerSide, Quic},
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

/// The request has no semantics for HTTP datagrams: it reached its final
/// response without a sender or a receiver of datagrams taken for it
/// ([RFC 9297 §2]), and none may be taken after that.
///
/// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("the request has no semantics for HTTP datagrams"))]
pub struct NoDatagramSemanticsError;

/// What the driver lends the senders and receivers of a connection of the
/// composition `T`, together. Not stable.
#[doc(hidden)]
pub type DatagramNeeds<T> = List![
    Mut<StreamDatagrams<LayerOf<<T as ConnectionComposition>::Choices>>>,
    Ref<PeerSide<T>>,
    Ref<Quic<LayerOf<<T as ConnectionComposition>::Choices>>>,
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
            > + Lend<
                RootOf<<Self::Composition as ConnectionComposition>::Driver>,
                Mut<StreamDatagrams<LayerOf<Self::Choices>>>,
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
        > + Lend<
            RootOf<<S::Composition as ConnectionComposition>::Driver>,
            Mut<StreamDatagrams<LayerOf<S::Choices>>>,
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
        list![DatagramAuthority::grant(), (), (), ()],
        DatagramAuthority::grant(),
        op,
    )
}
