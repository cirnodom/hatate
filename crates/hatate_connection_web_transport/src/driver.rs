//! The driver part of WebTransport: what it keeps on the connection node
//! ([`WebTransportSessions`]), and what it is told of the request streams.
//! Not stable.
#![allow(
    missing_docs,
    reason = "its declarations are public for the hidden driver declarations only"
)]

use core::marker::PhantomData;

use hatate_connection::{
    ConnectionChoices, ConnectionComposition, ConnectionDriver, LayerOf,
    driver_declarations::{Connection, ConnectionStart},
    protocol::{FindPartKept, PartKeeps, StreamSide, TrackRequestStreams},
    quic::{DatagramLayer, StreamId},
};
use hatate_connection_datagram::driver_declarations::StreamDatagrams;
use nitori_driver::{
    call::RootOf,
    component::{ArgsOf, Build, Component, Part, PartList},
    driver::Lend,
    export_needs,
    id::Numbered,
    need::{Mut, Pos, View},
    nitori_hetero::{List, list_pat},
    part,
};

use crate::{
    connection::SessionNeeds,
    sessions::{WebTransportSessions, WebTransportSessionsRemains},
};

#[derive(Numbered)]
pub struct WebTransportDriverPartTag;

/// The driver part of WebTransport: the session of the connection on the
/// connection node.
pub struct WebTransportDriverPart<T>(PhantomData<fn() -> T>);

impl<T> Numbered for WebTransportDriverPart<T> {
    type Number = <WebTransportDriverPartTag as Numbered>::Number;
}

part! {
    pub impl<T: ConnectionComposition, L> Part<L> for WebTransportDriverPart<T> {
        type Args = ();
        components [Connection<T>: [WebTransportSessions]];
    }
}

#[export_needs(export)]
impl<T: ConnectionComposition, L: PartList<L>> Build<WebTransportDriverPart<T>, L, Connection<T>>
    for WebTransportSessions
{
    fn build<P: Pos>(
        _: &mut ConnectionStart<T>,
        (): &(),
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        Self::new()
    }
}

#[export_needs(export)]
impl<T: ConnectionComposition, L: PartList<L>>
    Component<WebTransportDriverPart<T>, L, Connection<T>> for WebTransportSessions
{
}

/// What the driver lends the part when it is told of a request stream: the
/// session, and the HTTP datagrams of the request streams, which a rejected
/// session drops.
type TrackNeeds<T> = List![
    Mut<WebTransportSessions>,
    Mut<StreamDatagrams<LayerOf<<T as ConnectionComposition>::Choices>>>
];

hatate_connection::__composition! {
    @capability
    #[diagnostic::on_unimplemented(
        message = "connection `{Self}` cannot lend WebTransport sessions"
    )]
    trait LendsWebTransportSessions: ConnectionComposition<
        Choices: ConnectionChoices<Layer: crate::ResetStreamAtLayer + DatagramLayer>,
        Driver: Lend<RootOf<Self::Driver>, SessionNeeds<Self>>,
    >
}

hatate_connection::__composition! {
    @capability
    #[diagnostic::on_unimplemented(
        message = "connection `{Self}` cannot lend WebTransport sessions and HTTP datagrams together"
    )]
    trait LendsSessionAndDatagrams: ConnectionComposition<
        Choices: ConnectionChoices<Layer: DatagramLayer>,
        Driver: Lend<RootOf<Self::Driver>, TrackNeeds<Self>>
            + Lend<RootOf<Self::Driver>, hatate_connection_datagram::DatagramNeeds<Self>>,
    >
}

/// The connection forgets the request once neither end is held.
impl<T: LendsSessionAndDatagrams> TrackRequestStreams<T> for crate::Part
where
    T::Protocol: FindPartKept<T, crate::Part> + FindPartKept<T, hatate_connection_datagram::Part>,
    crate::Part: PartKeeps<T, Kept = WebTransportSessionsRemains>,
{
    const TRACKS: bool = true;

    fn released(driver: &mut ConnectionDriver<T>, stream: StreamId, side: StreamSide) {
        if driver
            .lend::<TrackNeeds<T>, _>(|list_pat![sessions, _]| sessions.released(stream, side))
            .is_none()
        {
            driver.with_part_kept_mut::<crate::Part, _>(|remains| remains.released(stream, side));
        }
    }
}

impl<T: LendsWebTransportSessions> PartKeeps<T> for crate::Part {
    type Kept = WebTransportSessionsRemains;

    fn take_kept(driver: &mut ConnectionDriver<T>) -> Self::Kept {
        driver
            .lend::<SessionNeeds<T>, _>(|list_pat![sessions, _peer, _quic, _datagrams]| {
                sessions.take_remains()
            })
            .unwrap_or_default()
    }
}
