//! The driver part of HTTP Datagrams: what it keeps on the connection node
//! ([`StreamDatagrams`]), the call that receives the datagrams of the peer,
//! and what it is told of the request streams. Not stable.
#![allow(
    missing_docs,
    reason = "its call is public for the hidden driver declarations only, and the fields of a call have no documentation"
)]

use core::marker::PhantomData;

use hatate_connection::{
    ConnectionChoices, ConnectionComposition, ConnectionDriver, LayerOf,
    driver_declarations::{Closing, Connection, ConnectionStart, Incoming, Quic},
    error::ConnectionError,
    protocol::{FindPartKept, PartKeeps, StreamSide, TrackRequestStreams},
    quic::{DatagramLayer, StreamId},
};
use iku_semantics::status::StatusCode;
use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, Declared, LoanNeeds as _, RootOf},
    component::{ArgsOf, Build, Component, Part, PartList},
    driver::Lend,
    export_needs,
    id::Numbered,
    need::{Mut, Pos, Ref, View},
    nitori_hetero::{List, list_pat},
    part,
};

use crate::{
    QueueBounds,
    connection::DatagramNeeds,
    streams::{StreamDatagrams, StreamDatagramsRemains},
};

#[cfg(test)]
mod tests;

/// The arguments of the driver part of HTTP Datagrams, from
/// [`Config`](crate::Config). Not stable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DatagramDriverArgs {
    /// [`Config::stream_queue`](crate::Config::stream_queue).
    pub(crate) stream_queue: QueueBounds,
    /// [`Config::unclaimed`](crate::Config::unclaimed).
    pub(crate) unclaimed: QueueBounds,
    /// Whether this endpoint sends SETTINGS_H3_DATAGRAM with the value 1.
    pub(crate) sent_h3_datagram: bool,
}

#[derive(Numbered)]
pub struct DatagramDriverPartTag;

/// The driver part of HTTP Datagrams: the datagrams of the request streams
/// on the connection node, and the call that receives them.
pub struct DatagramDriverPart<T>(PhantomData<fn() -> T>);

impl<T> Numbered for DatagramDriverPart<T> {
    type Number = <DatagramDriverPartTag as Numbered>::Number;
}

part! {
    pub impl<T: ConnectionComposition, L> Part<L> for DatagramDriverPart<T>
    where
        LayerOf<T::Choices>: DatagramLayer,
    {
        type Args = DatagramDriverArgs;
        components [Connection<T>: [StreamDatagrams<LayerOf<T::Choices>>]];
        calls [Connection<T>: [ReceiveDatagrams<T>]];
    }
}

#[export_needs(export)]
impl<T: ConnectionComposition, L: PartList<L>> Build<DatagramDriverPart<T>, L, Connection<T>>
    for StreamDatagrams<LayerOf<T::Choices>>
where
    LayerOf<T::Choices>: DatagramLayer,
{
    fn build<P: Pos>(
        start: &mut ConnectionStart<T>,
        own: &DatagramDriverArgs,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        Self::new(*own, start.layer_clone())
    }
}

#[export_needs(export)]
impl<T: ConnectionComposition, L: PartList<L>> Component<DatagramDriverPart<T>, L, Connection<T>>
    for StreamDatagrams<LayerOf<T::Choices>>
where
    LayerOf<T::Choices>: DatagramLayer,
{
}

#[export_needs(export)]
impl<T: ConnectionComposition, Q: Composition> CallKind<Q, Connection<T>> for ReceiveDatagrams<T>
where
    LayerOf<T::Choices>: DatagramLayer,
{
    type Needs = List![
        Mut<StreamDatagrams<LayerOf<T::Choices>>>,
        Mut<Quic<LayerOf<T::Choices>>>,
        Mut<Closing>,
        Ref<Incoming<T>>
    ];
    type Plan = Declared<Self>;
    type Op = Self;
    fn start(_: &mut ConnectionStart<T>) -> Self {
        ReceiveDatagrams::new()
    }
}

/// Receives the datagrams of the peer for as long as the layer lasts, and
/// keeps each for its request stream ([`StreamDatagrams`]), reading the
/// queue of requests for the streams that wait to be accepted. A datagram that
/// cannot be read fails the connection with H3_DATAGRAM_ERROR
/// ([RFC 9297 §2.1]), and the call ends; it ends as well when the layer
/// ends, which it does when the connection ends.
///
/// [RFC 9297 §2.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1
#[call]
pub async fn receive_datagrams<
    T: ConnectionComposition,
    W: CallFamily<C = ReceiveDatagrams<T>, K = Connection<T>>,
>(
    host: &mut impl LentAccess<Family = W>,
) where
    LayerOf<T::Choices>: DatagramLayer,
{
    let layer = host.with(|mut view| {
        let list_pat![_, quic, _, _] = view.needs();
        quic.layer_mut().clone()
    });
    while let Ok(datagram) = layer.receive_datagram().await {
        let failed = host.with(|mut view| {
            let list_pat![datagrams, _, closing, incoming] = view.needs();
            match datagrams.received(datagram, |stream| incoming.holds(stream)) {
                Ok(()) => false,
                Err(source) => {
                    closing.fail(ConnectionError::Datagram { source });
                    true
                }
            }
        });
        if failed {
            return;
        }
    }
}

hatate_connection::__composition! {
    @capability
    #[diagnostic::on_unimplemented(
        message = "connection `{Self}` cannot lend the HTTP datagrams of its request streams"
    )]
    trait LendsStreamDatagrams: ConnectionComposition<
        Choices: ConnectionChoices<Layer: DatagramLayer>,
        Driver: Lend<RootOf<Self::Driver>, DatagramNeeds<Self>>,
    >
}

/// The datagrams of a request stream follow the stream: the part keeps them
/// from when the application takes the stream over, and judges the request
/// at its final response.
impl<T: LendsStreamDatagrams> TrackRequestStreams<T> for crate::Part
where
    T::Protocol: FindPartKept<T, crate::Part>,
{
    const TRACKS: bool = true;

    fn is_exclusive(driver: &mut ConnectionDriver<T>, stream: StreamId, side: StreamSide) -> bool {
        // A missing stream record cannot establish exclusive ownership.
        let exclusive = |attached: Option<&mut crate::ownership::Attached>| {
            attached.is_some_and(|rights| rights.is_exclusive(side))
        };
        with_datagrams(driver, |datagrams| exclusive(datagrams.attached(stream)))
            .or_else(|| {
                driver.with_part_kept_mut::<crate::Part, _>(|remains| {
                    exclusive(remains.attached(stream))
                })
            })
            .unwrap_or(false)
    }

    fn delivered(driver: &mut ConnectionDriver<T>, stream: StreamId) {
        with_datagrams(driver, |datagrams| datagrams.delivered(stream));
    }

    fn side_closed(driver: &mut ConnectionDriver<T>, stream: StreamId, side: StreamSide) {
        with_datagrams(driver, |datagrams| datagrams.side_closed(stream, side));
    }

    fn released(driver: &mut ConnectionDriver<T>, stream: StreamId, side: StreamSide) {
        if with_datagrams(driver, |datagrams| datagrams.released(stream, side)).is_none() {
            driver.with_part_kept_mut::<crate::Part, _>(|remains| {
                remains.released(stream, side);
            });
        }
    }

    fn final_response(
        driver: &mut ConnectionDriver<T>,
        stream: StreamId,
        side: StreamSide,
        _status: StatusCode,
    ) -> bool {
        if let Some(aborted) =
            with_datagrams(driver, |datagrams| datagrams.final_response(stream, side))
        {
            return aborted;
        }
        driver
            .with_part_kept_mut::<crate::Part, _>(|remains| remains.final_response(stream))
            .unwrap_or(false)
    }

    fn take_abort(driver: &mut ConnectionDriver<T>, stream: StreamId, side: StreamSide) -> bool {
        with_datagrams(driver, |datagrams| datagrams.take_abort(stream, side)).unwrap_or(false)
    }
}

impl<T: LendsStreamDatagrams> PartKeeps<T> for crate::Part {
    type Kept = StreamDatagramsRemains<LayerOf<T::Choices>>;

    fn take_kept(driver: &mut ConnectionDriver<T>) -> Self::Kept {
        with_datagrams(driver, |datagrams| datagrams.take_remains()).unwrap_or_default()
    }
}

/// Runs `op` on the datagrams of the request streams of `driver`, or gives
/// `None` when the driver cannot be entered: an earlier entry panicked, and
/// the connection is not used after that.
fn with_datagrams<T: LendsStreamDatagrams, R>(
    driver: &mut ConnectionDriver<T>,
    op: impl FnOnce(&mut StreamDatagrams<LayerOf<T::Choices>>) -> R,
) -> Option<R> {
    driver.lend::<DatagramNeeds<T>, _>(|list_pat![datagrams, _, _]| op(datagrams))
}
