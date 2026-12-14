//! What the sessions of the application reach of their connection: the
//! session kept on the connection node, the peer's SETTINGS and the layer,
//! lent by the driver ([`WebTransportConnection`]).
use hatate_connection::{
    ConnectionChoices, ConnectionComposition, ConnectionDriver, LayerOf,
    driver_declarations::{PeerSide, Quic},
    quic::ResetStreamAtLayer,
};
use hatate_connection_datagram::DatagramConnection;
use nitori_driver::{
    call::RootOf,
    driver::Lend,
    need::{Mut, Ref},
    nitori_hetero::{List, list_pat},
};

use crate::sessions::WebTransportSessions;

/// What the driver lends the sessions of a connection of the composition
/// `T`, together.
type SessionNeeds<T> = List![
    Mut<WebTransportSessions>,
    Ref<PeerSide<T>>,
    Ref<Quic<LayerOf<<T as ConnectionComposition>::Choices>>>
];

/// A shared connection whose composition lists WebTransport
/// ([`Part`](crate::Part)) and HTTP Datagrams: its layer sends and receives
/// datagrams and tells whether the peer takes RESET_STREAM_AT frames, and
/// its driver has the driver parts of both. Not stable.
#[doc(hidden)]
pub trait WebTransportConnection:
    DatagramConnection<Choices: ConnectionChoices<Layer: ResetStreamAtLayer>>
{
    /// Lends `op` what the sessions reach of `driver`, or gives `None` when
    /// the driver cannot be entered: an earlier entry panicked, and the
    /// connection is not used after that.
    fn lend_sessions<R>(
        driver: &mut ConnectionDriver<Self::Composition>,
        op: impl FnOnce(SessionLoan<'_, Self::Composition>) -> R,
    ) -> Option<R>;
}

impl<S> WebTransportConnection for S
where
    S: DatagramConnection<Choices: ConnectionChoices<Layer: ResetStreamAtLayer>>,
    <S::Composition as ConnectionComposition>::Driver: Lend<
            RootOf<<S::Composition as ConnectionComposition>::Driver>,
            SessionNeeds<S::Composition>,
        >,
{
    fn lend_sessions<R>(
        driver: &mut ConnectionDriver<S::Composition>,
        op: impl FnOnce(SessionLoan<'_, S::Composition>) -> R,
    ) -> Option<R> {
        driver.lend::<SessionNeeds<S::Composition>, _>(|list_pat![sessions, peer, quic]| {
            op(SessionLoan {
                sessions,
                peer,
                quic,
            })
        })
    }
}

/// What the driver of a connection of the composition `T` lends its
/// sessions. Not stable.
#[doc(hidden)]
pub struct SessionLoan<'a, T: ConnectionComposition> {
    /// The session of the connection.
    pub(crate) sessions: &'a mut WebTransportSessions,
    /// The peer's control stream, with its SETTINGS.
    pub(crate) peer: &'a PeerSide<T>,
    /// The layer, and the role of this endpoint.
    pub(crate) quic: &'a Quic<LayerOf<T::Choices>>,
}

/// Runs `op` on what the driver of `shared` lends the sessions.
///
/// # Panics
///
/// When an earlier entry of the driver panicked: the connection is not used
/// after that, as for every operation of its handles.
pub(crate) fn with_sessions<S: WebTransportConnection, R>(
    shared: &S,
    op: impl FnOnce(SessionLoan<'_, S::Composition>) -> R,
) -> R {
    shared.with(|driver| {
        S::lend_sessions(driver, op)
            // invariant: the driver can be entered unless an earlier entry
            // panicked, which the handles leave the host to heed.
            .expect("the connection panicked earlier")
    })
}
