//! What the senders and receivers of the application reach of their
//! connection: the datagrams of the request streams and the settings of the
//! peer, lent by the driver ([`DatagramConnection`]); and the declaration
//! that a request has semantics for HTTP datagrams.
use hatate_connection::{
    ConnectionChoices, ConnectionComposition, ConnectionDriver, LayerOf, SharedConnection,
    driver_declarations::{PeerSide, Quic},
    error::ConnectionEnd,
    quic::{DatagramLayer, StreamId},
};
use hatate_wire_datagram::H3Datagram;
use nitori_driver::{
    call::RootOf,
    driver::Lend,
    need::{Mut, Ref},
    nitori_hetero::{List, list_pat},
};
use snafu::Snafu;

use crate::streams::StreamDatagrams;

/// The request has no semantics for HTTP datagrams: it reached its final
/// response without a sender or a receiver of datagrams taken for it
/// ([RFC 9297 §2]), and none may be taken after that.
///
/// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("the request has no semantics for HTTP datagrams"))]
pub struct NoDatagramSemanticsError;

/// What the driver lends the senders and receivers of a connection of the
/// composition `T`, together.
type DatagramNeeds<T> = List![
    Mut<StreamDatagrams<LayerOf<<T as ConnectionComposition>::Choices>>>,
    Ref<PeerSide<T>>,
    Ref<Quic<LayerOf<<T as ConnectionComposition>::Choices>>>
];

/// A shared connection whose composition lists HTTP Datagrams
/// ([`Part`](crate::Part)): its layer sends and receives datagrams, and its
/// driver has the driver part of HTTP Datagrams. Not stable.
#[doc(hidden)]
pub trait DatagramConnection:
    SharedConnection<Choices: ConnectionChoices<Layer: DatagramLayer>>
{
    /// Lends `op` what the senders and receivers reach of `driver`, or gives
    /// `None` when the driver cannot be entered: an earlier entry panicked,
    /// and the connection is not used after that.
    fn lend_datagrams<R>(
        driver: &mut ConnectionDriver<Self::Composition>,
        op: impl FnOnce(DatagramLoan<'_, Self::Composition>) -> R,
    ) -> Option<R>;
}

impl<S> DatagramConnection for S
where
    S: SharedConnection<Choices: ConnectionChoices<Layer: DatagramLayer>>,
    <S::Composition as ConnectionComposition>::Driver: Lend<
            RootOf<<S::Composition as ConnectionComposition>::Driver>,
            DatagramNeeds<S::Composition>,
        >,
{
    fn lend_datagrams<R>(
        driver: &mut ConnectionDriver<S::Composition>,
        op: impl FnOnce(DatagramLoan<'_, S::Composition>) -> R,
    ) -> Option<R> {
        driver.lend::<DatagramNeeds<S::Composition>, _>(|list_pat![datagrams, peer, quic]| {
            op(DatagramLoan {
                datagrams,
                peer,
                quic,
            })
        })
    }
}

/// What the driver of a connection of the composition `T` lends its senders
/// and receivers. Not stable.
#[doc(hidden)]
pub struct DatagramLoan<'a, T: ConnectionComposition>
where
    LayerOf<T::Choices>: DatagramLayer,
{
    /// The datagrams of the request streams.
    pub(crate) datagrams: &'a mut StreamDatagrams<LayerOf<T::Choices>>,
    /// The peer's control stream, with its SETTINGS.
    pub(crate) peer: &'a PeerSide<T>,
    /// The layer.
    pub(crate) quic: &'a Quic<LayerOf<T::Choices>>,
}

/// Runs `op` on what the driver of `shared` lends the senders and
/// receivers, with what they read of the driver itself.
///
/// # Panics
///
/// When an earlier entry of the driver panicked: the connection is not used
/// after that, as for every operation of its handles.
pub(crate) fn with_datagrams<S: DatagramConnection, R>(
    shared: &S,
    op: impl FnOnce(DriverState, DatagramLoan<'_, S::Composition>) -> R,
) -> R {
    shared.with(|driver| {
        let state = DriverState {
            end: driver.end().cloned(),
            sent_h3_datagram: driver
                .local_settings()
                .find::<H3Datagram>()
                .is_some_and(|setting| setting.enabled()),
        };
        S::lend_datagrams(driver, |loan| op(state, loan))
            // invariant: the driver can be entered unless an earlier entry
            // panicked, which the handles leave the host to heed.
            .expect("the connection panicked earlier")
    })
}

/// What a sender or receiver reads of the driver itself, besides its loan.
pub(crate) struct DriverState {
    /// How the connection ended, if it did.
    pub(crate) end: Option<ConnectionEnd>,
    /// Whether this endpoint sent SETTINGS_H3_DATAGRAM with the value 1.
    pub(crate) sent_h3_datagram: bool,
}

/// Declares that the request on `stream` has semantics for HTTP datagrams
/// ([`StreamDatagrams::declare`]), and runs `then` on the loan if it does.
pub(crate) fn declare<S: DatagramConnection, R>(
    shared: &S,
    stream: StreamId,
    then: impl FnOnce(DatagramLoan<'_, S::Composition>) -> R,
) -> Result<R, NoDatagramSemanticsError> {
    with_datagrams(shared, |_, loan| {
        loan.datagrams.declare(stream)?;
        Ok(then(loan))
    })
}
