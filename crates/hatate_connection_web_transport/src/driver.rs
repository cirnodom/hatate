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
use iku_semantics::status::StatusCode;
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

/// The session follows its CONNECT stream: its final response establishes
/// or rejects it, and it is forgotten once the application holds neither
/// end of the stream.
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

    /// A final response with a status other than 2xx, or with 204, 205 or
    /// 206 ([RFC 9297 §3.2]), rejects the session on the stream: its HTTP
    /// datagrams are dropped ([draft §3.2]). The stream itself is not
    /// aborted.
    ///
    /// [draft §3.2]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.2
    /// [RFC 9297 §3.2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-3.2
    fn final_response(
        driver: &mut ConnectionDriver<T>,
        stream: StreamId,
        _side: StreamSide,
        status: StatusCode,
    ) -> bool {
        if driver
            .lend::<TrackNeeds<T>, _>(|list_pat![sessions, datagrams]| {
                if sessions.final_response(stream, status) {
                    datagrams.discard(stream);
                }
            })
            .is_none()
        {
            let rejected = driver
                .with_part_kept_mut::<crate::Part, _>(|remains| {
                    remains.final_response(stream, status)
                })
                .unwrap_or(false);
            if rejected {
                driver.with_part_kept_mut::<hatate_connection_datagram::Part, _>(|datagrams| {
                    datagrams.discard(stream);
                });
            }
        }
        false
    }
}

impl<T: LendsWebTransportSessions> PartKeeps<T> for crate::Part {
    type Kept = WebTransportSessionsRemains;

    fn take_kept(driver: &mut ConnectionDriver<T>) -> Self::Kept {
        driver
            .lend::<SessionNeeds<T>, _>(|list_pat![sessions, _peer, _quic]| sessions.take_remains())
            .unwrap_or_default()
    }
}
