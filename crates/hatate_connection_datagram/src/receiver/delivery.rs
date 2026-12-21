//! An extension with the complete request can keep the datagrams from its
//! receiver until its own handshake is complete.
use hatate_connection::{
    ConnectionComposition, ConnectionEnded, ConnectionLoan, KeptOutside, LayerOf,
    RequestStreamReader, RequestStreamRole,
    quic::{DatagramLayer, StreamId},
};
use nitori_driver::{
    call::RootOf,
    driver::{ExternalAuthority, Lend},
    need::Mut,
    nitori_hetero::{List, list, list_pat},
};

use super::{
    DatagramConnection, DatagramReceiveExt, DatagramReceiver, NoDatagramSemanticsError,
    lend_datagrams,
};
use crate::streams::{DatagramAuthority, StreamDatagrams};

/// Held only by the protocol driving this request, never given to receivers.
pub struct DeferredDatagrams<S: DatagramConnection>(DatagramReceiver<S>);

/// A queue and the component that decides when to release it.
pub type DeliveryNeeds<T, C> = List![
    Mut<C>,
    Mut<StreamDatagrams<LayerOf<<T as ConnectionComposition>::Choices>>>
];

/// Only acts on the request from which it was taken.
pub struct Delivery<'a, Y: DatagramLayer, C> {
    /// The component whose owner supplied the authority to borrow it.
    pub owner: &'a mut C,
    stream: StreamId,
    queues: &'a mut StreamDatagrams<Y>,
}
impl<Y: DatagramLayer, C> Delivery<'_, Y, C> {
    /// Release queued datagrams for delivery and allow later ones.
    pub fn accept(self) {
        self.queues.deliver(self.stream);
    }
    /// Stop new datagrams and retain only an already released queue.
    pub fn end(self) {
        self.queues.end(self.stream);
    }
}

impl<S: DatagramConnection> DeferredDatagrams<S> {
    /// Delay delivery on this request while the extension handshakes.
    pub fn new(
        reader: &RequestStreamReader<S, impl RequestStreamRole>,
    ) -> Result<Self, NoDatagramSemanticsError> {
        let receiver = reader.datagram_receiver()?;
        let stream = receiver.stream;
        lend_datagrams(&receiver.connection, |loan| match loan {
            ConnectionLoan::Live(list_pat![queues, _, _]) => {
                queues.declare(stream).map(|()| queues.defer(stream))
            }
            ConnectionLoan::Ended(ended) => ended
                .kept
                .declare(stream)
                .map(|()| ended.kept.defer(stream)),
        })?;
        Ok(Self(receiver))
    }

    /// The ordinary receiver. Copies share the same queue.
    pub const fn receiver(&self) -> &DatagramReceiver<S> {
        &self.0
    }

    /// Update this request and its owner in one connection operation.
    pub fn with<C: ExternalAuthority + 'static, K: KeptOutside<S::Composition>, R>(
        &self,
        proof: C::Authority,
        kept: K::Authority,
        op: impl for<'a> FnOnce(
            Result<Delivery<'a, LayerOf<S::Choices>, C>, ConnectionEnded<&'a mut K>>,
        ) -> R,
    ) -> R
    where
        <S::Composition as ConnectionComposition>::Driver: Lend<
                RootOf<<S::Composition as ConnectionComposition>::Driver>,
                DeliveryNeeds<S::Composition, C>,
            >,
    {
        self.0
            .connection
            .lend_connection_with::<DeliveryNeeds<S::Composition, C>, K, _>(
                list![proof, DatagramAuthority::grant()],
                kept,
                |loan| match loan {
                    ConnectionLoan::Live(list_pat![component, queues]) => op(Ok(Delivery {
                        owner: component,
                        stream: self.0.stream,
                        queues,
                    })),
                    ConnectionLoan::Ended(ended) => op(Err(ended)),
                },
            )
    }
}

use hatate_connection::{
    BuildHeaders, Client, DecoderOrigins, DecoderOriginsOf, ReadRequestStreamError,
    ReceivedFieldLine, ReceivedStart, SharedConnection,
    protocol::{ReadRequest, Selected},
    quic::{Metadata, ReceiveError},
};
type OriginLine<S> = <DecoderOriginsOf<<S as SharedConnection>::Choices> as DecoderOrigins<
    Metadata<LayerOf<<S as SharedConnection>::Choices>>,
>>::Line;
type Head<'a, S, R> = ReceivedStart<
    R,
    Metadata<LayerOf<<S as SharedConnection>::Choices>>,
    OriginLine<S>,
    &'a Metadata<LayerOf<<S as SharedConnection>::Choices>>,
>;

/// Read one response for an extension that owns the client request.
/// Grant only the owning component and the queue of this exact request.
#[doc(hidden)]
pub async fn read_response_with<S, B, C>(
    reader: &mut RequestStreamReader<S, Client>,
    proof: C::Authority,
    mut settled: impl for<'a> FnMut(
        Delivery<'a, LayerOf<S::Choices>, C>,
        iku_semantics::status::StatusCode,
        Option<hatate_connection::protocol::ContentField>,
    ),
) -> Result<Result<B::Output, B::Error>, ReadRequestStreamError<ReceiveError<LayerOf<S::Choices>>>>
where
    S: DatagramConnection,
    B: BuildHeaders,
    C: ExternalAuthority + 'static,
    B::Start: for<'a> From<Head<'a, S, B::Request>>,
    B::Line: From<ReceivedFieldLine<OriginLine<S>>>,
    Selected<S::Composition>: ReadRequest<B::Storage, Request = B::Request>,
    <S::Composition as ConnectionComposition>::Driver: Lend<
            RootOf<<S::Composition as ConnectionComposition>::Driver>,
            DeliveryNeeds<S::Composition, C>,
        >,
{
    let stream = reader.id();
    hatate_connection::protocol::read_response_with::<S, B, DeliveryNeeds<S::Composition, C>>(
        reader,
        list![proof, DatagramAuthority::grant()],
        |list_pat![owner, queues], status, content| {
            settled(
                Delivery {
                    owner,
                    queues,
                    stream,
                },
                status,
                content,
            );
        },
    )
    .await
}
