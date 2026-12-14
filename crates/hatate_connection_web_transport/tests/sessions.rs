//! WebTransport sessions between a client and a server that both list
//! WebTransport, on the in-memory layer: their declaration, the
//! requirements each role checks of the other, and their establishment or
//! rejection by the final response (draft-ietf-webtrans-http3-17 §3).
use std::{
    cell::{Cell, RefCell},
    future::Future,
    pin::{Pin, pin},
    rc::Rc,
    task::{Context, Poll, Waker},
};

use bytes::{Buf, Bytes};
use hatate_connection::{
    ConnectionComposition, ConnectionConfig, ConnectionDriver, ConnectionHandle, Http,
    LayerChoices, PseudoHeaders, ReadRequestStreamError, RequestPseudoHeaders, RequestStreamReader,
    RequestStreamWriter,
    error::StreamReadError,
    protocol::PartLocals,
    quic::{BidirectionalStream, DatagramFrameLimits},
    test_support::{MemoryLayer, MemoryReadError, memory_layers},
};
use hatate_connection_datagram::{Config as DatagramConfig, SendHttpDatagramError};
use hatate_connection_extended_connect::{Headers, RequestStreamFrame};
use hatate_connection_web_transport::{
    ClientRequirement, DeclareSessionError, ServerRequirement, Session, SessionState, Settings,
    WebTransportConnection,
};
use hatate_qpack::{
    field_line::FieldLine as WireFieldLine,
    integer::{PrefixedField, PrefixedInt},
    section::{FieldSectionPayload, SectionPrefix},
    string_literal::StringLiteral,
};
use hatate_wire::{
    Role,
    error_code::ErrorCode,
    frame::{Frame, HeadersFrameType},
};
use iku_pseudo_headers_extended_connect::ExtendedConnect;
use iku_semantics::{
    field::{FieldIndexing, FieldSection, WithIndexing},
    method::Method,
    protocol::Protocol,
    status::StatusCode,
};
use iku_uri::{Authority, PathAndQuery, Scheme};
use nitori_codec::host::EncodeHostExt as _;
use nitori_driver::nitori_hetero::{list::list, sum::Sum2};

/// HTTP/3 with extended CONNECT, HTTP Datagrams and WebTransport.
struct Wt;
hatate_connection::composition!(
    impl for Wt: LayerChoices<MemoryLayer>,
    [
        Http,
        hatate_connection_extended_connect::Part,
        hatate_connection_datagram::Part,
        hatate_connection_web_transport::Part,
    ]
);

/// HTTP/3 with extended CONNECT and HTTP Datagrams, without WebTransport.
struct NoWt;
hatate_connection::composition!(
    impl for NoWt: LayerChoices<MemoryLayer>,
    [
        Http,
        hatate_connection_extended_connect::Part,
        hatate_connection_datagram::Part,
    ]
);

type Shared<T> = Rc<RefCell<ConnectionDriver<T>>>;

/// One end of a connection: its driver, a handle on it, and its layer.
struct End<T: ConnectionComposition> {
    shared: Shared<T>,
    handle: ConnectionHandle<Shared<T>>,
    layer: MemoryLayer,
    /// Whether the driver completed, after which it is not polled.
    ended: Cell<bool>,
}

impl<T: ConnectionComposition<Choices = LayerChoices<MemoryLayer>>> End<T> {
    fn new(layer: MemoryLayer, role: Role, locals: PartLocals<T>) -> Self {
        let shared = Rc::new(RefCell::new(ConnectionDriver::<T>::with_settings(
            layer.clone(),
            role,
            ConnectionConfig::default(),
            locals,
        )));
        Self {
            handle: ConnectionHandle::new(shared.clone()),
            shared,
            layer,
            ended: Cell::new(false),
        }
    }

    fn poll_driver(&self) {
        if self.ended.get() {
            return;
        }
        let polled =
            Pin::new(&mut *self.shared.borrow_mut()).poll(&mut Context::from_waker(Waker::noop()));
        self.ended.set(polled.is_ready());
    }
}

/// The parameters of the parts of [`Wt`].
#[derive(Default)]
struct Locals {
    datagram: DatagramConfig,
    web_transport: Settings,
}

impl Locals {
    fn list(self) -> PartLocals<Wt> {
        list![
            (),
            hatate_connection_extended_connect::Settings::default(),
            self.datagram,
            self.web_transport,
        ]
    }
}

/// A client and a server of [`Wt`], with the parameters of their parts.
fn pair(client: Locals, server: Locals) -> (End<Wt>, End<Wt>) {
    let (client_layer, server_layer) = memory_layers();
    (
        End::new(client_layer, Role::Client, client.list()),
        End::new(server_layer, Role::Server, server.list()),
    )
}

fn default_pair() -> (End<Wt>, End<Wt>) {
    pair(Locals::default(), Locals::default())
}

/// Polls the drivers of `client` and `server` a few times.
fn settle<T: ConnectionComposition<Choices = LayerChoices<MemoryLayer>>>(
    client: &End<T>,
    server: &End<T>,
) {
    for _ in 0..20 {
        client.poll_driver();
        server.poll_driver();
    }
}

fn poll<F: Future + ?Sized>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

/// Polls `future` with the drivers of `ends` until it completes.
fn complete<T: ConnectionComposition<Choices = LayerChoices<MemoryLayer>>, F: Future>(
    ends: &[&End<T>],
    future: F,
) -> F::Output {
    let mut future = pin!(future);
    for _ in 0..50 {
        if let Poll::Ready(output) = poll(future.as_mut()) {
            return output;
        }
        for end in ends {
            end.poll_driver();
        }
    }
    panic!("the operation did not complete");
}

fn allow<T>(value: T) -> WithIndexing<T> {
    WithIndexing {
        value,
        indexing: FieldIndexing::Allow,
    }
}

/// An extended CONNECT request for a WebTransport session at `path`.
fn connect(path: &'static str) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Request(Sum2::V1(ExtendedConnect {
            method_indexing: FieldIndexing::Allow,
            protocol: allow(Protocol::from_static("webtransport-h3").unwrap()),
            scheme: allow(Scheme::HTTPS),
            authority: Some(allow(Authority::new(b"example.com").unwrap())),
            path: allow(PathAndQuery::from_static(path).unwrap()),
        })),
        fields: FieldSection::new(),
    }
}

/// `GET https://example.com/`.
fn get() -> Headers {
    Headers {
        pseudo: PseudoHeaders::Request(Sum2::V0(RequestPseudoHeaders::Standard {
            method: allow(Method::GET),
            scheme: allow(Scheme::HTTPS),
            authority: Some(allow(Authority::new(b"example.com").unwrap())),
            path: allow(PathAndQuery::ROOT),
        })),
        fields: FieldSection::new(),
    }
}

/// A response with `status`.
fn response(status: u16) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Response(allow(StatusCode::new(status).unwrap())),
        fields: FieldSection::new(),
    }
}

type Request<T> =
    BidirectionalStream<RequestStreamReader<Shared<T>>, RequestStreamWriter<Shared<T>>>;

/// The two ends of a request stream at a client and a server.
struct Streams<T: ConnectionComposition> {
    client: Request<T>,
    server: Request<T>,
}

/// The client opens a request stream and writes `request`, and the server
/// accepts it and reads its head.
fn request_streams(client: &End<Wt>, server: &End<Wt>, request: Headers) -> Streams<Wt> {
    settle(client, server);
    let mut client_request = complete(&[client, server], client.handle.open_request()).unwrap();
    complete(
        &[client, server],
        client_request.send.write_headers(request),
    )
    .unwrap();
    let mut server_request = complete(&[client, server], server.handle.accept_request()).unwrap();
    let head = complete(
        &[client, server],
        server_request.receive.next_frame::<RequestStreamFrame<_>>(),
    )
    .unwrap();
    assert!(matches!(head, Some(RequestStreamFrame::Headers(_))));
    Streams {
        client: client_request,
        server: server_request,
    }
}

/// The bytes of `payload`.
fn bytes(mut payload: impl Buf) -> Vec<u8> {
    payload.copy_to_bytes(payload.remaining()).to_vec()
}

/// The code of the reset that a read failed with.
fn reset_code<E: core::fmt::Debug>(
    read: Result<E, ReadRequestStreamError<MemoryReadError>>,
) -> ErrorCode {
    match read {
        Err(ReadRequestStreamError::Stream {
            source:
                StreamReadError {
                    source: MemoryReadError::Reset { code },
                },
        }) => code,
        other => panic!("expected a reset stream, got {other:?}"),
    }
}

/// Reads the final response on the CONNECT stream of the client's
/// `session`, and gives its status.
fn read_response(
    client: &End<Wt>,
    server: &End<Wt>,
    session: Pin<&mut Session<Shared<Wt>>>,
) -> u16 {
    let frame = complete(
        &[client, server],
        session
            .connect_stream()
            .reader
            .next_frame::<RequestStreamFrame<_>>(),
    )
    .unwrap();
    let Some(RequestStreamFrame::Headers(headers)) = frame else {
        panic!("expected the final response");
    };
    let PseudoHeaders::Response(status) = headers.pseudo else {
        panic!("expected a response");
    };
    status.value.get()
}

#[test]
fn both_roles_declare_and_a_2xx_response_establishes_the_session() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, connect("/session"));
    let mut server_session = pin!(Session::declare(streams.server).unwrap());
    let mut client_session = pin!(Session::declare(streams.client).unwrap());
    assert_eq!(server_session.id(), client_session.id());
    assert_eq!(server_session.state(), SessionState::Declared);
    assert_eq!(client_session.state(), SessionState::Declared);

    complete(
        &[&client, &server],
        server_session
            .as_mut()
            .connect_stream()
            .writer
            .write_headers(response(200)),
    )
    .unwrap();
    assert_eq!(server_session.state(), SessionState::Established);
    assert_eq!(
        read_response(&client, &server, client_session.as_mut()),
        200
    );
    assert_eq!(client_session.state(), SessionState::Established);

    // The HTTP datagrams of the session go both ways.
    client_session
        .datagram_sender()
        .send(Bytes::from_static(b"ping"))
        .unwrap();
    let received = complete(
        &[&client, &server],
        server_session.datagram_receiver().receive(),
    )
    .unwrap();
    assert_eq!(bytes(received), b"ping");
    server_session
        .datagram_sender()
        .clone()
        .send(Bytes::from_static(b"pong"))
        .unwrap();
    let received = complete(
        &[&client, &server],
        client_session.datagram_receiver().receive(),
    )
    .unwrap();
    assert_eq!(bytes(received), b"pong");
}

#[test]
fn a_final_response_other_than_2xx_rejects_the_session_and_drops_its_datagrams() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, connect("/session"));
    let mut server_session = pin!(Session::declare(streams.server).unwrap());
    let mut client_session = pin!(Session::declare(streams.client).unwrap());
    // A datagram the client sends before the response waits for the
    // server's session.
    client_session
        .datagram_sender()
        .send(Bytes::from_static(b"early"))
        .unwrap();
    settle(&client, &server);

    complete(
        &[&client, &server],
        server_session
            .as_mut()
            .connect_stream()
            .writer
            .write_headers(response(404)),
    )
    .unwrap();
    assert_eq!(server_session.state(), SessionState::Rejected);
    assert!(
        complete(
            &[&client, &server],
            server_session.datagram_receiver().receive()
        )
        .is_none()
    );
    assert_eq!(
        server_session
            .datagram_sender()
            .send(Bytes::from_static(b"x")),
        Err(SendHttpDatagramError::SendSideClosed)
    );

    assert_eq!(
        read_response(&client, &server, client_session.as_mut()),
        404
    );
    assert_eq!(client_session.state(), SessionState::Rejected);
    assert_eq!(
        client_session
            .datagram_sender()
            .send(Bytes::from_static(b"x")),
        Err(SendHttpDatagramError::SendSideClosed)
    );

    // The connection keeps no session: another is declared.
    let streams = request_streams(&client, &server, connect("/again"));
    let server_session = Session::declare(streams.server).unwrap();
    let client_session = Session::declare(streams.client).unwrap();
    assert_eq!(server_session.state(), SessionState::Declared);
    assert_eq!(client_session.state(), SessionState::Declared);
}

#[test]
fn a_server_resets_a_second_session_with_h3_request_rejected() {
    let (client, server) = default_pair();
    let first = request_streams(&client, &server, connect("/first"));
    let _first = Session::declare(first.server).unwrap();
    let mut second = request_streams(&client, &server, connect("/second"));
    assert!(matches!(
        Session::declare(second.server),
        Err(DeclareSessionError::ExcessiveSession)
    ));
    let read = complete(
        &[&client, &server],
        second.client.receive.next_frame::<RequestStreamFrame<_>>(),
    );
    assert_eq!(reset_code(read), ErrorCode::H3_REQUEST_REJECTED);
}

#[test]
fn a_client_declares_one_session_at_a_time() {
    let (client, server) = default_pair();
    let first = request_streams(&client, &server, connect("/first"));
    let first_session = Session::declare(first.client).unwrap();
    let second = request_streams(&client, &server, connect("/second"));
    let stream = second.client.send.id();
    let Err(DeclareSessionError::AnotherSession { request }) = Session::declare(second.client)
    else {
        panic!("expected another session");
    };
    // The two ends are given back as they were.
    assert_eq!(request.send.id(), stream);
    // Once the first session is dropped, the second is declared.
    drop(first_session);
    let session = Session::declare(request).unwrap();
    assert_eq!(session.state(), SessionState::Declared);
}

/// The client declares a session on a pair whose server is `server`, with
/// `prepare` run on the pair first, and gives the requirement it found
/// missing.
fn client_finds_missing(
    client: Locals,
    server: Locals,
    prepare: impl FnOnce(&End<Wt>),
) -> ServerRequirement {
    let (client, server) = pair(client, server);
    prepare(&client);
    let streams = request_streams(&client, &server, connect("/session"));
    let stream = streams.client.send.id();
    match Session::declare(streams.client) {
        Err(DeclareSessionError::ServerRequirementNotMet {
            requirement,
            request,
        }) => {
            assert_eq!(request.send.id(), stream);
            requirement
        }
        other => panic!("expected a missing requirement, got {:?}", other.err()),
    }
}

#[test]
fn a_client_checks_what_webtransport_requires_of_the_server() {
    assert_eq!(
        client_finds_missing(
            Locals::default(),
            Locals {
                web_transport: Settings { wt_enabled: None },
                ..Locals::default()
            },
            |_| {}
        ),
        ServerRequirement::WtEnabled
    );
    let without_h3_datagram = || Locals {
        datagram: DatagramConfig {
            h3_datagram: None,
            ..DatagramConfig::default()
        },
        ..Locals::default()
    };
    assert_eq!(
        client_finds_missing(Locals::default(), without_h3_datagram(), |_| {}),
        ServerRequirement::H3Datagram
    );
    // The client's own SETTINGS_H3_DATAGRAM counts too.
    assert_eq!(
        client_finds_missing(without_h3_datagram(), Locals::default(), |_| {}),
        ServerRequirement::H3Datagram
    );
    assert_eq!(
        client_finds_missing(Locals::default(), Locals::default(), |client| {
            client.layer.set_datagram_frame_limits(DatagramFrameLimits {
                guaranteed: 0,
                peer: 0,
            });
        }),
        ServerRequirement::MaxDatagramFrameSize
    );
    assert_eq!(
        client_finds_missing(Locals::default(), Locals::default(), |client| {
            client.layer.set_peer_advertises_reset_stream_at(false);
        }),
        ServerRequirement::ResetStreamAt
    );
}

/// The server declares a session on a pair whose client is `client`, with
/// `prepare` run on the server first, and gives the requirement it found
/// missing, after checking that the stream was reset with
/// H3_MESSAGE_ERROR.
fn server_finds_missing(client: Locals, prepare: impl FnOnce(&End<Wt>)) -> ClientRequirement {
    let (client, server) = pair(client, Locals::default());
    prepare(&server);
    let mut streams = request_streams(&client, &server, connect("/session"));
    let Err(DeclareSessionError::ClientRequirementNotMet { requirement }) =
        Session::declare(streams.server)
    else {
        panic!("expected a missing requirement");
    };
    let read = complete(
        &[&client, &server],
        streams.client.receive.next_frame::<RequestStreamFrame<_>>(),
    );
    assert_eq!(reset_code(read), ErrorCode::H3_MESSAGE_ERROR);
    requirement
}

#[test]
fn a_server_checks_what_webtransport_requires_of_the_client() {
    assert_eq!(
        server_finds_missing(
            Locals {
                web_transport: Settings { wt_enabled: None },
                ..Locals::default()
            },
            |_| {}
        ),
        ClientRequirement::WtEnabled
    );
    assert_eq!(
        server_finds_missing(
            Locals {
                datagram: DatagramConfig {
                    h3_datagram: None,
                    ..DatagramConfig::default()
                },
                ..Locals::default()
            },
            |_| {}
        ),
        ClientRequirement::H3Datagram
    );
    assert_eq!(
        server_finds_missing(Locals::default(), |server| {
            server.layer.set_datagram_frame_limits(DatagramFrameLimits {
                guaranteed: 0,
                peer: 0,
            });
        }),
        ClientRequirement::MaxDatagramFrameSize
    );
    assert_eq!(
        server_finds_missing(Locals::default(), |server| {
            server.layer.set_peer_advertises_reset_stream_at(false);
        }),
        ClientRequirement::ResetStreamAt
    );
}

/// A HEADERS frame with `lines` as literal field lines, in the static mode.
fn wire_headers(lines: &[(&[u8], &[u8])]) -> Vec<u8> {
    let zero = PrefixedField::shortest(PrefixedInt::from(0u8));
    let prefix = SectionPrefix::new(zero, false, zero).unwrap();
    let lines = lines
        .iter()
        .map(|&(name, value)| WireFieldLine::LiteralWithLiteralName {
            never_index: false,
            name: StringLiteral::<_, &[u8]>::raw(name).unwrap(),
            value: StringLiteral::<_, &[u8]>::raw(value).unwrap(),
        });
    let payload = FieldSectionPayload::new(prefix, lines).unwrap();
    let frame = Frame::new(HeadersFrameType, payload).unwrap();
    let mut wire = Vec::new();
    wire.sync_encode_unpin(frame).unwrap();
    wire
}

#[test]
fn a_server_declares_a_session_only_once_the_client_settings_arrived() {
    // The client is the bare layer, which sends the request before its
    // SETTINGS.
    let (peer, layer) = memory_layers();
    let server = End::<Wt>::new(layer, Role::Server, Locals::default().list());
    server.poll_driver();
    let raw = peer.open_bidirectional();
    raw.send.write(&wire_headers(&[
        (b":method", b"CONNECT"),
        (b":protocol", b"webtransport-h3"),
        (b":scheme", b"https"),
        (b":path", b"/session"),
        (b":authority", b"example.com"),
    ]));
    let mut request = complete(&[&server], server.handle.accept_request()).unwrap();
    let head = complete(
        &[&server],
        request.receive.next_frame::<RequestStreamFrame<_>>(),
    )
    .unwrap();
    assert!(matches!(head, Some(RequestStreamFrame::Headers(_))));

    let Err(DeclareSessionError::SettingsPending { request }) = Session::declare(request) else {
        panic!("expected the client's SETTINGS to be pending");
    };
    // The stream is as it was.
    assert_eq!(raw.send.stopped(), None);
    assert_eq!(raw.receive.reset_code(), None);

    // The control stream: SETTINGS_H3_DATAGRAM (0x33) = 1 and
    // SETTINGS_WT_ENABLED (0x20b8933b) = 1.
    let control = peer.open_unidirectional();
    control.write(&[0x00, 0x04, 0x07, 0x33, 0x01, 0xa0, 0xb8, 0x93, 0x3b, 0x01]);
    complete(&[&server], server.handle.peer_settings(|_| ())).unwrap();
    let session = Session::declare(request).unwrap();
    assert_eq!(session.state(), SessionState::Declared);
}

#[test]
fn a_request_that_is_not_extended_connect_is_not_a_session() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, get());
    let Err(DeclareSessionError::NotExtendedConnect { .. }) = Session::declare(streams.server)
    else {
        panic!("expected a request that is not extended CONNECT");
    };
    let Err(DeclareSessionError::NotExtendedConnect { .. }) = Session::declare(streams.client)
    else {
        panic!("expected a request that is not extended CONNECT");
    };
    // A client declares once it wrote the head.
    settle(&client, &server);
    let request = complete(&[&client, &server], client.handle.open_request()).unwrap();
    let Err(DeclareSessionError::NotExtendedConnect { .. }) = Session::declare(request) else {
        panic!("expected a request without a head");
    };
}

#[test]
fn a_session_is_declared_before_the_final_response() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server, connect("/session"));
    complete(
        &[&client, &server],
        streams.server.send.write_headers(response(200)),
    )
    .unwrap();
    // The server keeps the two ends it is given back, so that the client
    // reads the response.
    let Err(DeclareSessionError::FinalResponseReached {
        request: _server_request,
    }) = Session::declare(streams.server)
    else {
        panic!("expected the final response to be reached");
    };
    let read = complete(
        &[&client, &server],
        streams.client.receive.next_frame::<RequestStreamFrame<_>>(),
    )
    .unwrap();
    assert!(matches!(read, Some(RequestStreamFrame::Headers(_))));
    let Err(DeclareSessionError::FinalResponseReached { .. }) = Session::declare(streams.client)
    else {
        panic!("expected the final response to be reached");
    };
}

/// Ambiguous, and so a compile error, for a type that implements
/// [`WebTransportConnection`].
trait AmbiguousIfWebTransport<A> {
    fn some_item() {}
}
impl<T: ?Sized> AmbiguousIfWebTransport<()> for T {}
impl<T: WebTransportConnection> AmbiguousIfWebTransport<u8> for T {}

#[test]
fn a_connection_without_the_part_declares_no_session() {
    fn declares<S: WebTransportConnection>() {}
    declares::<Shared<Wt>>();
    // `Session::declare` needs the bound, which this connection lacks.
    <Shared<NoWt> as AmbiguousIfWebTransport<_>>::some_item();
}
