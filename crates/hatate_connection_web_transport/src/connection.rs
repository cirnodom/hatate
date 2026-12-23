//! What the sessions of the application reach of their connection: the
//! session kept on the connection node, the peer's SETTINGS and datagram state,
//! lent through [`ConnectionHandle::lend_connection_with`]
//! ([`WebTransportConnection`]).
use hatate_connection::{
    ConnectionChoices, ConnectionComposition, ConnectionHandle, ConnectionLoan, LayerOf,
    StreamShareOf, driver_declarations::PeerSide, protocol::FindPartKept, quic::WtLayer,
};
use hatate_connection_datagram::{
    DatagramConnection, DeliveryNeeds, driver_declarations::StreamDatagrams,
};
use nitori_driver::{
    call::RootOf,
    driver::Lend,
    need::{Mut, Ref},
    nitori_hetero::{List, list},
};

use crate::sessions::{WebTransportAuthority, WebTransportSessions, WebTransportSessionsRemains};

/// What the driver lends the sessions of a connection of the composition
/// `T`, together. Not stable.
#[doc(hidden)]
pub type SessionNeeds<T> = List![
    Mut<
        WebTransportSessions<
            LayerOf<<T as ConnectionComposition>::Choices>,
            StreamShareOf<<T as ConnectionComposition>::Choices>,
        >,
    >,
    Ref<PeerSide<T>>,
    Ref<StreamDatagrams<LayerOf<<T as ConnectionComposition>::Choices>>>
];

/// A shared connection whose composition lists WebTransport
/// ([`Part`](crate::Part)) and HTTP Datagrams: its layer sends and receives
/// datagrams and tells whether the peer takes RESET_STREAM_AT frames, and
/// its driver has the driver parts of both. Not stable.
#[doc(hidden)]
pub trait WebTransportConnection:
    DatagramConnection<
        Choices: ConnectionChoices<
            Layer: WtLayer<StreamShareOf<<Self as hatate_connection::SharedConnection>::Choices>>,
        >,
        Composition: ConnectionComposition<
            Protocol: FindPartKept<Self::Composition, crate::Part>,
            Driver: Lend<
                RootOf<<Self::Composition as ConnectionComposition>::Driver>,
                SessionNeeds<Self::Composition>,
            > + Lend<
                RootOf<<Self::Composition as ConnectionComposition>::Driver>,
                DeliveryNeeds<
                    Self::Composition,
                    WebTransportSessions<LayerOf<Self::Choices>, StreamShareOf<Self::Choices>>,
                >,
            >,
        >,
    >
{
}

impl<S> WebTransportConnection for S
where
    S: DatagramConnection,
    LayerOf<S::Choices>: WtLayer<StreamShareOf<S::Choices>>,
    <S::Composition as ConnectionComposition>::Protocol: FindPartKept<S::Composition, crate::Part>,
    <S::Composition as ConnectionComposition>::Driver: Lend<
            RootOf<<S::Composition as ConnectionComposition>::Driver>,
            SessionNeeds<S::Composition>,
        > + Lend<
            RootOf<<S::Composition as ConnectionComposition>::Driver>,
            DeliveryNeeds<
                S::Composition,
                WebTransportSessions<LayerOf<S::Choices>, StreamShareOf<S::Choices>>,
            >,
        >,
{
}

/// Borrows the WebTransport sessions and peer/datagram state from `connection`,
/// or the outside [`WebTransportSessionsRemains`] once the tree has been
/// dropped.
pub(crate) fn lend_sessions<S: WebTransportConnection, R>(
    connection: &ConnectionHandle<S>,
    op: impl for<'a> FnOnce(
        ConnectionLoan<
            'a,
            S::Composition,
            SessionNeeds<S::Composition>,
            &'a mut WebTransportSessionsRemains,
        >,
    ) -> R,
) -> R {
    connection.lend_connection_with::<SessionNeeds<S::Composition>, WebTransportSessionsRemains, _>(
        list![WebTransportAuthority::grant(), (), ()],
        WebTransportAuthority::grant(),
        op,
    )
}
