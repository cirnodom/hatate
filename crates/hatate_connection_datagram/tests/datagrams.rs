//! HTTP datagrams between a client and a server that both list HTTP
//! Datagrams, on the in-memory layer: what the application sends and
//! receives on its request streams, and the requests the connection aborts
//! for datagrams without semantics (RFC 9297 §2).
use std::{
    cell::{Cell, RefCell},
    future::Future,
    num::NonZeroUsize,
    pin::{Pin, pin},
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use bytes::{Buf, Bytes};
use hatate_connection::{
    ConnectionComposition, ConnectionConfig, ConnectionDriver, ConnectionHandle, Headers, Http,
    LayerChoices, PseudoHeaders, ReadRequestStreamError, RequestPseudoHeaders, RequestStreamFrame,
    RequestStreamReader, RequestStreamWriter, WriteRequestStreamError,
    error::{ConnectionEndedError, StreamReadError, StreamWriteError},
    frame::IntoHeaders,
    protocol::{PartLocals, Selected, SendRequest},
    quic::{BidirectionalStream, DatagramFrameLimits, DatagramLayer as _, SendDatagramError},
    test_support::{MemoryLayer, MemoryReadError, MemoryWriteError, memory_layers},
};
use hatate_connection_datagram::{
    Config, DatagramLimits, DatagramReceiveExt as _, DatagramSendExt as _,
    NoDatagramSemanticsError, Part, QueueBounds, SendHttpDatagramError,
};
use hatate_wire::{Role, error_code::ErrorCode};
use hatate_wire_datagram::H3_DATAGRAM_ERROR;
use iku_semantics::{
    field::{FieldIndexing, FieldSection, WithIndexing},
    method::Method,
    status::StatusCode,
};
use iku_uri::{Authority, PathAndQuery, Scheme};
use nitori_driver::nitori_hetero::{list::list, sum::Sum2};

/// HTTP/3 with HTTP Datagrams.
struct Datagrams;
hatate_connection::composition!(impl for Datagrams: LayerChoices<MemoryLayer>, [Http, Part]);

/// HTTP/3 with extended CONNECT and HTTP Datagrams.
struct Both;
hatate_connection::composition!(
    impl for Both: LayerChoices<MemoryLayer>,
    [Http, hatate_connection_extended_connect::Part, Part]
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

/// A client and a server of the composition `T`, with the parameters of
/// their parts.
fn pair<T: ConnectionComposition<Choices = LayerChoices<MemoryLayer>>>(
    client: PartLocals<T>,
    server: PartLocals<T>,
) -> (End<T>, End<T>) {
    let (client_layer, server_layer) = memory_layers();
    (
        End::new(client_layer, Role::Client, client),
        End::new(server_layer, Role::Server, server),
    )
}

/// A client and a server of [`Datagrams`] with the default parameters.
fn default_pair() -> (End<Datagrams>, End<Datagrams>) {
    pair(list![(), Config::default()], list![(), Config::default()])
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

/// A waker that counts how many times it was woken.
struct CountingWaker(AtomicUsize);

impl Wake for CountingWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

impl CountingWaker {
    /// A counter at 0, and a waker that counts on it.
    fn new() -> (Arc<Self>, Waker) {
        let counter = Arc::new(Self(AtomicUsize::new(0)));
        (counter.clone(), Waker::from(counter))
    }

    fn woken(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

fn poll_with<F: Future + ?Sized>(future: Pin<&mut F>, waker: &Waker) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(waker))
}

/// Polls `future` with the drivers of `client` and `server` until it
/// completes.
fn complete<T: ConnectionComposition<Choices = LayerChoices<MemoryLayer>>, F: Future>(
    client: &End<T>,
    server: &End<T>,
    future: F,
) -> F::Output {
    let mut future = pin!(future);
    for _ in 0..50 {
        if let Poll::Ready(output) = poll(future.as_mut()) {
            return output;
        }
        client.poll_driver();
        server.poll_driver();
    }
    panic!("the operation did not complete");
}

fn allow<T>(value: T) -> WithIndexing<T> {
    WithIndexing {
        value,
        indexing: FieldIndexing::Allow,
    }
}

/// `GET https://example.com/`.
fn request() -> Headers {
    Headers {
        pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Standard {
            method: allow(Method::GET),
            scheme: allow(Scheme::HTTPS),
            authority: Some(allow(Authority::new(b"example.com").unwrap())),
            path: allow(PathAndQuery::ROOT),
        }),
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

/// The two ends of a request stream at a client and a server.
struct Streams<T: ConnectionComposition> {
    client_reader: RequestStreamReader<Shared<T>>,
    client_writer: RequestStreamWriter<Shared<T>>,
    server_reader: RequestStreamReader<Shared<T>>,
    server_writer: RequestStreamWriter<Shared<T>>,
}

/// The client opens a request stream and writes `request`, and the server
/// accepts it.
fn request_streams<T, H>(client: &End<T>, server: &End<T>, request: H) -> Streams<T>
where
    T: ConnectionComposition<Choices = LayerChoices<MemoryLayer>>,
    H: IntoHeaders,
    Selected<T>: SendRequest<H::Request>,
{
    settle(client, server);
    let BidirectionalStream {
        receive: client_reader,
        send: mut client_writer,
    } = complete(client, server, client.handle.open_request()).unwrap();
    complete(client, server, client_writer.write_headers(request)).unwrap();
    let BidirectionalStream {
        receive: server_reader,
        send: server_writer,
    } = complete(client, server, server.handle.accept_request()).unwrap();
    Streams {
        client_reader,
        client_writer,
        server_reader,
        server_writer,
    }
}

/// The bytes of `payload`.
fn bytes(mut payload: impl Buf) -> Vec<u8> {
    payload.copy_to_bytes(payload.remaining()).to_vec()
}

/// Reads `reader` until a read fails, and gives the code of the reset it
/// failed with: the frames before it may not be read, as the layer drops
/// what a reset stream had not delivered.
fn reset_code_after_frames(
    client: &End<Datagrams>,
    server: &End<Datagrams>,
    reader: &mut RequestStreamReader<Shared<Datagrams>>,
) -> ErrorCode {
    loop {
        match complete(client, server, reader.next_frame::<RequestStreamFrame<_>>()) {
            Ok(Some(RequestStreamFrame::Headers(_))) => {}
            other => return reset_code(other),
        }
    }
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

/// The code of the STOP_SENDING that a write failed with.
fn stop_code<L: core::fmt::Debug, E: core::fmt::Debug>(
    written: Result<(), WriteRequestStreamError<MemoryWriteError, L, E>>,
) -> ErrorCode {
    match written {
        Err(WriteRequestStreamError::Stream {
            source:
                StreamWriteError {
                    source: MemoryWriteError::Stopped { code },
                },
        }) => code,
        other => panic!("expected a stopped stream, got {other:?}"),
    }
}

/// Both ends take a sender and a receiver, and each receives what the other
/// sends.
fn send_and_receive_both_ways<T, H>(client: End<T>, server: End<T>, request: H)
where
    T: ConnectionComposition<Choices = LayerChoices<MemoryLayer>>,
    H: IntoHeaders,
    Selected<T>: SendRequest<H::Request>,
    Shared<T>: hatate_connection_datagram::DatagramConnection,
{
    let streams = request_streams(&client, &server, request);
    let client_sender = streams.client_writer.datagram_sender().unwrap();
    let client_receiver = streams.client_reader.datagram_receiver().unwrap();
    let server_sender = streams.server_writer.datagram_sender().unwrap();
    let server_receiver = streams.server_reader.datagram_receiver().unwrap();

    client_sender.send(Bytes::from_static(b"ping")).unwrap();
    let received = complete(&client, &server, server_receiver.receive()).unwrap();
    assert_eq!(bytes(received), b"ping");
    server_sender.send(Bytes::from_static(b"pong")).unwrap();
    server_sender.send(Bytes::new()).unwrap();
    let received = complete(&client, &server, client_receiver.receive()).unwrap();
    assert_eq!(bytes(received), b"pong");
    let received = complete(&client, &server, client_receiver.receive()).unwrap();
    assert_eq!(bytes(received), b"");

    // The Quarter Stream ID of the stream 0 takes one byte.
    let DatagramFrameLimits { guaranteed, peer } = client.layer.datagram_frame_limits();
    assert_eq!(
        client_sender.limits(),
        DatagramLimits {
            guaranteed: guaranteed - 1,
            peer: peer - 1,
        }
    );
}

#[test]
fn both_roles_send_and_receive() {
    let (client, server) = default_pair();
    send_and_receive_both_ways(client, server, request());
}

#[test]
fn both_roles_send_and_receive_after_extended_connect() {
    let (client, server) = pair::<Both>(
        list![(), Default::default(), Config::default()],
        list![(), Default::default(), Config::default()],
    );
    let request: hatate_connection_extended_connect::Headers = Headers {
        pseudo: PseudoHeaders::Request(Sum2::V0(RequestPseudoHeaders::Standard {
            method: allow(Method::GET),
            scheme: allow(Scheme::HTTPS),
            authority: Some(allow(Authority::new(b"example.com").unwrap())),
            path: allow(PathAndQuery::ROOT),
        })),
        fields: FieldSection::new(),
    };
    send_and_receive_both_ways(client, server, request);
}

#[test]
fn a_datagram_that_comes_before_its_request_stream_is_received_once_the_stream_is_accepted() {
    let (client, server) = default_pair();
    settle(&client, &server);
    let BidirectionalStream {
        receive: _client_reader,
        send: mut client_writer,
    } = complete(&client, &server, client.handle.open_request()).unwrap();
    // The datagram leaves before the request does.
    let sender = client_writer.datagram_sender().unwrap();
    sender.send(Bytes::from_static(b"early")).unwrap();
    settle(&client, &server);
    complete(&client, &server, client_writer.write_headers(request())).unwrap();
    let BidirectionalStream {
        receive: server_reader,
        send: _server_writer,
    } = complete(&client, &server, server.handle.accept_request()).unwrap();
    let receiver = server_reader.datagram_receiver().unwrap();
    let Poll::Ready(Some(received)) = poll(pin!(receiver.receive())) else {
        panic!("the early datagram waits for the stream");
    };
    assert_eq!(bytes(received), b"early");
}

#[test]
fn a_full_stream_queue_drops_the_datagram_that_comes() {
    let two = Config {
        stream_queue: QueueBounds {
            datagrams: NonZeroUsize::new(2).unwrap(),
            bytes: 64 * 1024,
        },
        ..Config::default()
    };
    let (client, server) = pair::<Datagrams>(list![(), Config::default()], list![(), two]);
    let streams = request_streams(&client, &server, request());
    let receiver = streams.server_reader.datagram_receiver().unwrap();
    let sender = streams.client_writer.datagram_sender().unwrap();
    for payload in [&b"one"[..], b"two", b"three"] {
        sender.send(Bytes::from_static(payload)).unwrap();
    }
    settle(&client, &server);
    for expected in [&b"one"[..], b"two"] {
        let Poll::Ready(Some(received)) = poll(pin!(receiver.receive())) else {
            panic!("a datagram is queued");
        };
        assert_eq!(bytes(received), expected);
    }
    assert!(poll(pin!(receiver.receive())).is_pending());
}

#[test]
fn a_receiver_gives_none_once_the_receiving_side_closed_and_its_queue_is_empty() {
    let (client, server) = default_pair();
    let Streams {
        client_reader: _client_reader,
        client_writer,
        mut server_reader,
        server_writer: _server_writer,
    } = request_streams(&client, &server, request());
    let receiver = server_reader.datagram_receiver().unwrap();
    let clone = receiver.clone();
    client_writer
        .datagram_sender()
        .unwrap()
        .send(Bytes::from_static(b"last"))
        .unwrap();
    settle(&client, &server);
    client_writer.finish().unwrap();
    // The server reads the request to its end, which closes the receiving
    // side.
    let head = complete(
        &client,
        &server,
        server_reader.next_frame::<RequestStreamFrame<_>>(),
    );
    assert!(matches!(head, Ok(Some(RequestStreamFrame::Headers(_)))));
    let end = complete(
        &client,
        &server,
        server_reader.next_frame::<RequestStreamFrame<_>>(),
    );
    assert!(matches!(end, Ok(None)));
    let Poll::Ready(Some(received)) = poll(pin!(clone.receive())) else {
        panic!("the queue is still received");
    };
    assert_eq!(bytes(received), b"last");
    assert!(matches!(poll(pin!(receiver.receive())), Poll::Ready(None)));
    assert!(matches!(poll(pin!(clone.receive())), Poll::Ready(None)));
}

#[test]
fn clones_of_a_receiver_take_from_one_queue() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, request());
    let first = streams.server_reader.datagram_receiver().unwrap();
    let second = first.clone();
    let sender = streams.client_writer.datagram_sender().unwrap();
    sender.clone().send(Bytes::from_static(b"one")).unwrap();
    sender.send(Bytes::from_static(b"two")).unwrap();
    settle(&client, &server);
    let Poll::Ready(Some(one)) = poll(pin!(second.receive())) else {
        panic!("a datagram is queued");
    };
    let Poll::Ready(Some(two)) = poll(pin!(first.receive())) else {
        panic!("a datagram is queued");
    };
    assert_eq!((bytes(one), bytes(two)), (b"one".to_vec(), b"two".to_vec()));
    assert!(poll(pin!(first.receive())).is_pending());
}

#[test]
fn a_sender_whose_writer_finished_has_its_sending_side_closed() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, request());
    let sender = streams.client_writer.datagram_sender().unwrap();
    streams.client_writer.finish().unwrap();
    assert_eq!(
        sender.send(Bytes::from_static(b"late")),
        Err(SendHttpDatagramError::SendSideClosed)
    );
    assert_eq!(
        sender.clone().send(Bytes::from_static(b"late")),
        Err(SendHttpDatagramError::SendSideClosed)
    );
}

#[test]
fn a_server_that_did_not_declare_aborts_a_request_with_datagrams_at_its_final_response() {
    let (client, server) = default_pair();
    let Streams {
        mut client_reader,
        mut client_writer,
        mut server_reader,
        mut server_writer,
    } = request_streams(&client, &server, request());
    client_writer
        .datagram_sender()
        .unwrap()
        .send(Bytes::from_static(b"unwanted"))
        .unwrap();
    settle(&client, &server);
    let written = complete(&client, &server, server_writer.write_headers(response(200)));
    assert!(matches!(
        written,
        Err(WriteRequestStreamError::DatagramWithoutSemantics)
    ));
    // The response was not written: the client sees the reset.
    let read = complete(
        &client,
        &server,
        client_reader.next_frame::<RequestStreamFrame<_>>(),
    );
    assert_eq!(reset_code(read), H3_DATAGRAM_ERROR);
    // The reader of the server stops the request at its next read.
    let read = complete(
        &client,
        &server,
        server_reader.next_frame::<RequestStreamFrame<_>>(),
    );
    assert!(matches!(
        read,
        Err(ReadRequestStreamError::DatagramWithoutSemantics)
    ));
    settle(&client, &server);
    let written = complete(
        &client,
        &server,
        client_writer.write_data(nitori_call::DirectAccess(Bytes::from_static(b"body"))),
    );
    assert_eq!(stop_code(written), H3_DATAGRAM_ERROR);
}

#[test]
fn a_datagram_after_the_final_response_aborts_the_request_at_the_next_operation() {
    let (client, server) = default_pair();
    let Streams {
        mut client_reader,
        client_writer,
        server_reader: _server_reader,
        mut server_writer,
    } = request_streams(&client, &server, request());
    complete(&client, &server, server_writer.write_headers(response(200))).unwrap();
    client_writer
        .datagram_sender()
        .unwrap()
        .send(Bytes::from_static(b"late"))
        .unwrap();
    settle(&client, &server);
    let written = complete(
        &client,
        &server,
        server_writer.write_data(nitori_call::DirectAccess(Bytes::from_static(b"body"))),
    );
    assert!(matches!(
        written,
        Err(WriteRequestStreamError::DatagramWithoutSemantics)
    ));
    assert_eq!(
        reset_code_after_frames(&client, &server, &mut client_reader),
        H3_DATAGRAM_ERROR
    );
}

#[test]
fn a_client_that_did_not_declare_judges_the_request_at_its_final_response() {
    let (client, server) = default_pair();
    let Streams {
        mut client_reader,
        mut client_writer,
        mut server_reader,
        mut server_writer,
    } = request_streams(&client, &server, request());
    server_writer
        .datagram_sender()
        .unwrap()
        .send(Bytes::from_static(b"unwanted"))
        .unwrap();
    settle(&client, &server);
    // An informational response does not judge.
    complete(&client, &server, server_writer.write_headers(response(103))).unwrap();
    let read = complete(
        &client,
        &server,
        client_reader.next_frame::<RequestStreamFrame<_>>(),
    );
    assert!(matches!(read, Ok(Some(RequestStreamFrame::Headers(_)))));
    // The final one does.
    complete(&client, &server, server_writer.write_headers(response(200))).unwrap();
    let read = complete(
        &client,
        &server,
        client_reader.next_frame::<RequestStreamFrame<_>>(),
    );
    assert!(
        matches!(read, Err(ReadRequestStreamError::DatagramWithoutSemantics)),
        "{read:?}"
    );
    settle(&client, &server);
    let written = complete(
        &client,
        &server,
        server_writer.write_data(nitori_call::DirectAccess(Bytes::from_static(b"body"))),
    );
    assert_eq!(stop_code(written), H3_DATAGRAM_ERROR);
    // The writer of the client resets the request at its next operation.
    let written = complete(
        &client,
        &server,
        client_writer.write_data(nitori_call::DirectAccess(Bytes::from_static(b"body"))),
    );
    assert!(matches!(
        written,
        Err(WriteRequestStreamError::DatagramWithoutSemantics)
    ));
    assert_eq!(
        reset_code_after_frames(&client, &server, &mut server_reader),
        H3_DATAGRAM_ERROR
    );
}

#[test]
fn no_sender_or_receiver_is_taken_after_the_request_was_judged_without_semantics() {
    let (client, server) = default_pair();
    let Streams {
        client_reader: _client_reader,
        client_writer: _client_writer,
        server_reader,
        mut server_writer,
    } = request_streams(&client, &server, request());
    complete(&client, &server, server_writer.write_headers(response(200))).unwrap();
    assert!(matches!(
        server_writer.datagram_sender(),
        Err(NoDatagramSemanticsError)
    ));
    assert!(matches!(
        server_reader.datagram_receiver(),
        Err(NoDatagramSemanticsError)
    ));
}

#[test]
fn a_declared_request_is_not_aborted() {
    let (client, server) = default_pair();
    let Streams {
        client_reader: _client_reader,
        client_writer,
        server_reader,
        mut server_writer,
    } = request_streams(&client, &server, request());
    let receiver = server_reader.datagram_receiver().unwrap();
    let sender = client_writer.datagram_sender().unwrap();
    sender.send(Bytes::from_static(b"before")).unwrap();
    settle(&client, &server);
    complete(&client, &server, server_writer.write_headers(response(200))).unwrap();
    sender.send(Bytes::from_static(b"after")).unwrap();
    settle(&client, &server);
    complete(
        &client,
        &server,
        server_writer.write_data(nitori_call::DirectAccess(Bytes::from_static(b"body"))),
    )
    .unwrap();
    for expected in [&b"before"[..], b"after"] {
        let received = complete(&client, &server, receiver.receive()).unwrap();
        assert_eq!(bytes(received), expected);
    }
}

#[test]
fn neither_end_sends_when_one_did_not_enable_datagrams() {
    let none = Config {
        h3_datagram: None,
        ..Config::default()
    };
    let (client, server) = pair::<Datagrams>(list![(), Config::default()], list![(), none]);
    let streams = request_streams(&client, &server, request());
    assert_eq!(
        streams
            .client_writer
            .datagram_sender()
            .unwrap()
            .send(Bytes::from_static(b"x")),
        Err(SendHttpDatagramError::NotNegotiated)
    );
    assert_eq!(
        streams
            .server_writer
            .datagram_sender()
            .unwrap()
            .send(Bytes::from_static(b"x")),
        Err(SendHttpDatagramError::NotNegotiated)
    );
}

#[test]
fn nothing_is_sent_before_the_peer_settings_arrive() {
    let (client, _server) = default_pair();
    let Poll::Ready(Ok(BidirectionalStream {
        receive: _reader,
        send: writer,
    })) = poll(pin!(client.handle.open_request()))
    else {
        panic!("the request stream is opened");
    };
    assert_eq!(
        writer
            .datagram_sender()
            .unwrap()
            .send(Bytes::from_static(b"x")),
        Err(SendHttpDatagramError::SettingsPending)
    );
}

#[test]
fn a_payload_larger_than_the_peer_takes_is_not_sent() {
    let (client, server) = default_pair();
    client.layer.set_datagram_frame_limits(DatagramFrameLimits {
        guaranteed: 10,
        peer: 20,
    });
    let streams = request_streams(&client, &server, request());
    let sender = streams.client_writer.datagram_sender().unwrap();
    let receiver = streams.server_reader.datagram_receiver().unwrap();
    assert_eq!(
        sender.limits(),
        DatagramLimits {
            guaranteed: 9,
            peer: 19,
        }
    );
    assert_eq!(
        sender.send(Bytes::from_static(&[7; 20])),
        Err(SendHttpDatagramError::TooLarge { limit: 19 })
    );
    sender.send(Bytes::from_static(&[7; 19])).unwrap();
    let received = complete(&client, &server, receiver.receive()).unwrap();
    assert_eq!(bytes(received), [7; 19]);
}

#[test]
fn a_datagram_the_layer_does_not_take_is_reported() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, request());
    client.layer.set_datagram_send_queue_full(true);
    assert_eq!(
        streams
            .client_writer
            .datagram_sender()
            .unwrap()
            .send(Bytes::from_static(b"x")),
        Err(SendHttpDatagramError::Layer {
            source: SendDatagramError::QueueFull,
        })
    );
}

#[test]
fn once_the_connection_ended_nothing_is_sent_and_the_queue_is_received_to_none() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, request());
    let sender = streams.client_writer.datagram_sender().unwrap();
    let receiver = streams.client_reader.datagram_receiver().unwrap();
    streams
        .server_writer
        .datagram_sender()
        .unwrap()
        .send(Bytes::from_static(b"kept"))
        .unwrap();
    settle(&client, &server);
    let Poll::Ready(Some(kept)) = poll(pin!(receiver.receive())) else {
        panic!("the datagram is queued");
    };
    assert_eq!(bytes(kept), b"kept");
    let mut waiting = pin!(receiver.receive());
    assert!(poll(waiting.as_mut()).is_pending());

    client.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
    settle(&client, &server);
    assert!(client.ended.get());
    assert!(matches!(poll(waiting.as_mut()), Poll::Ready(None)));
    assert!(matches!(
        sender.send(Bytes::from_static(b"x")),
        Err(SendHttpDatagramError::ConnectionEnded {
            source: ConnectionEndedError { .. },
        })
    ));
}

/// Reads `reader` to the end of its stream, which closes the receiving
/// side.
fn read_to_end(
    client: &End<Datagrams>,
    server: &End<Datagrams>,
    reader: &mut RequestStreamReader<Shared<Datagrams>>,
) {
    loop {
        match complete(client, server, reader.next_frame::<RequestStreamFrame<_>>()) {
            Ok(Some(_)) => {}
            Ok(None) => return,
            Err(error) => panic!("the stream is read to its end: {error:?}"),
        }
    }
}

#[test]
fn a_judged_request_takes_no_sender_or_receiver_while_its_reader_or_writer_is_held() {
    let (client, server) = default_pair();
    let Streams {
        client_reader: _client_reader,
        client_writer,
        mut server_reader,
        mut server_writer,
    } = request_streams(&client, &server, request());
    client_writer
        .datagram_sender()
        .unwrap()
        .send(Bytes::from_static(b"unwanted"))
        .unwrap();
    settle(&client, &server);
    client_writer.finish().unwrap();
    // The receiving side closes with the datagram in its queue, and the
    // final response aborts the stream, which closes the sending side.
    read_to_end(&client, &server, &mut server_reader);
    let written = complete(&client, &server, server_writer.write_headers(response(200)));
    assert!(matches!(
        written,
        Err(WriteRequestStreamError::DatagramWithoutSemantics)
    ));
    assert!(matches!(
        server_writer.datagram_sender(),
        Err(NoDatagramSemanticsError)
    ));
    assert!(matches!(
        server_reader.datagram_receiver(),
        Err(NoDatagramSemanticsError)
    ));
}

#[test]
fn a_server_that_finished_its_response_takes_no_receiver_while_its_reader_is_held() {
    let (client, server) = default_pair();
    let Streams {
        client_reader: _client_reader,
        client_writer,
        mut server_reader,
        mut server_writer,
    } = request_streams(&client, &server, request());
    client_writer.finish().unwrap();
    read_to_end(&client, &server, &mut server_reader);
    complete(&client, &server, server_writer.write_headers(response(200))).unwrap();
    server_writer.finish().unwrap();
    assert!(matches!(
        server_reader.datagram_receiver(),
        Err(NoDatagramSemanticsError)
    ));
}

#[test]
fn a_client_that_read_its_response_takes_no_receiver_while_its_reader_is_held() {
    let (client, server) = default_pair();
    let Streams {
        mut client_reader,
        client_writer,
        server_reader: _server_reader,
        mut server_writer,
    } = request_streams(&client, &server, request());
    client_writer.finish().unwrap();
    complete(&client, &server, server_writer.write_headers(response(200))).unwrap();
    server_writer.finish().unwrap();
    read_to_end(&client, &server, &mut client_reader);
    assert!(matches!(
        client_reader.datagram_receiver(),
        Err(NoDatagramSemanticsError)
    ));
}

#[test]
fn a_datagram_after_the_receiving_side_closed_is_dropped_without_aborting() {
    let (client, server) = default_pair();
    let Streams {
        mut client_reader,
        client_writer,
        mut server_reader,
        mut server_writer,
    } = request_streams(&client, &server, request());
    client_writer.finish().unwrap();
    read_to_end(&client, &server, &mut server_reader);
    complete(&client, &server, server_writer.write_headers(response(200))).unwrap();
    // The peer sends one for the stream 0 although the request has no
    // datagram semantics, after the server read the request to its end.
    client
        .layer
        .send_datagram(Bytes::from_static(&[0, b'x']))
        .unwrap();
    settle(&client, &server);
    complete(
        &client,
        &server,
        server_writer.write_data(nitori_call::DirectAccess(Bytes::from_static(b"body"))),
    )
    .unwrap();
    server_writer.finish().unwrap();
    read_to_end(&client, &server, &mut client_reader);
}

#[test]
fn a_datagram_of_a_request_waiting_to_be_accepted_waits_for_it() {
    let (client, server) = default_pair();
    settle(&client, &server);
    let BidirectionalStream {
        receive: _first_reader,
        send: mut first,
    } = complete(&client, &server, client.handle.open_request()).unwrap();
    let BidirectionalStream {
        receive: _second_reader,
        send: mut second,
    } = complete(&client, &server, client.handle.open_request()).unwrap();
    // The later stream reaches the queue of requests first, and is accepted
    // first.
    complete(&client, &server, second.write_headers(request())).unwrap();
    settle(&client, &server);
    complete(&client, &server, first.write_headers(request())).unwrap();
    settle(&client, &server);
    let BidirectionalStream {
        receive: accepted,
        send: _accepted_writer,
    } = complete(&client, &server, server.handle.accept_request()).unwrap();
    assert_eq!(accepted.id(), second.id());
    first
        .datagram_sender()
        .unwrap()
        .send(Bytes::from_static(b"waiting"))
        .unwrap();
    settle(&client, &server);
    let BidirectionalStream {
        receive: accepted,
        send: _accepted_writer,
    } = complete(&client, &server, server.handle.accept_request()).unwrap();
    assert_eq!(accepted.id(), first.id());
    let receiver = accepted.datagram_receiver().unwrap();
    let Poll::Ready(Some(received)) = poll(pin!(receiver.receive())) else {
        panic!("the datagram waited for the stream");
    };
    assert_eq!(bytes(received), b"waiting");
}

#[test]
fn a_peer_that_takes_no_datagram_is_reported_by_the_layer_whatever_the_size() {
    let (client, server) = default_pair();
    client.layer.set_datagram_frame_limits(DatagramFrameLimits {
        guaranteed: 0,
        peer: 0,
    });
    let streams = request_streams(&client, &server, request());
    let sender = streams.client_writer.datagram_sender().unwrap();
    for payload in [&b"x"[..], b""] {
        assert_eq!(
            sender.send(Bytes::from_static(payload)),
            Err(SendHttpDatagramError::Layer {
                source: SendDatagramError::NotSupportedByPeer,
            })
        );
    }
}

#[test]
fn a_payload_that_does_not_fit_with_its_quarter_stream_id_is_too_large() {
    let (client, server) = default_pair();
    // Room for the Quarter Stream ID of the stream 0 alone.
    client.layer.set_datagram_frame_limits(DatagramFrameLimits {
        guaranteed: 1,
        peer: 1,
    });
    let streams = request_streams(&client, &server, request());
    let sender = streams.client_writer.datagram_sender().unwrap();
    let receiver = streams.server_reader.datagram_receiver().unwrap();
    assert_eq!(sender.limits().peer, 0);
    assert_eq!(
        sender.send(Bytes::from_static(b"x")),
        Err(SendHttpDatagramError::TooLarge { limit: 0 })
    );
    sender.send(Bytes::new()).unwrap();
    let received = complete(&client, &server, receiver.receive()).unwrap();
    assert_eq!(bytes(received), b"");
}

#[test]
fn a_waiting_receiver_and_its_clone_are_woken_when_a_datagram_comes() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, request());
    let first = streams.server_reader.datagram_receiver().unwrap();
    let second = first.clone();
    let (first_woken, first_waker) = CountingWaker::new();
    let (second_woken, second_waker) = CountingWaker::new();
    let mut first_waiting = pin!(first.receive());
    let mut second_waiting = pin!(second.receive());
    assert!(poll_with(first_waiting.as_mut(), &first_waker).is_pending());
    assert!(poll_with(second_waiting.as_mut(), &second_waker).is_pending());
    streams
        .client_writer
        .datagram_sender()
        .unwrap()
        .send(Bytes::from_static(b"one"))
        .unwrap();
    settle(&client, &server);
    assert_eq!((first_woken.woken(), second_woken.woken()), (1, 1));
    let Poll::Ready(Some(received)) = poll_with(first_waiting.as_mut(), &first_waker) else {
        panic!("the datagram is queued");
    };
    assert_eq!(bytes(received), b"one");
    assert!(poll_with(second_waiting.as_mut(), &second_waker).is_pending());
}

#[test]
fn a_waiting_receiver_is_woken_when_the_receiving_side_closes() {
    let (client, server) = default_pair();
    let Streams {
        client_reader: _client_reader,
        client_writer,
        mut server_reader,
        server_writer: _server_writer,
    } = request_streams(&client, &server, request());
    let receiver = server_reader.datagram_receiver().unwrap();
    let (woken, waker) = CountingWaker::new();
    let mut waiting = pin!(receiver.receive());
    assert!(poll_with(waiting.as_mut(), &waker).is_pending());
    client_writer.finish().unwrap();
    read_to_end(&client, &server, &mut server_reader);
    assert_eq!(woken.woken(), 1);
    assert!(matches!(
        poll_with(waiting.as_mut(), &waker),
        Poll::Ready(None)
    ));
}

#[test]
fn a_waiting_receiver_is_woken_when_the_connection_ends() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, request());
    let receiver = streams.client_reader.datagram_receiver().unwrap();
    let (woken, waker) = CountingWaker::new();
    let mut waiting = pin!(receiver.receive());
    assert!(poll_with(waiting.as_mut(), &waker).is_pending());
    client.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
    settle(&client, &server);
    assert!(client.ended.get());
    assert_eq!(woken.woken(), 1);
    assert!(matches!(
        poll_with(waiting.as_mut(), &waker),
        Poll::Ready(None)
    ));
}

#[test]
fn a_sender_whose_writer_was_reset_given_up_or_dropped_has_its_sending_side_closed() {
    let (client, server) = default_pair();
    let ways: [fn(RequestStreamWriter<Shared<Datagrams>>); 3] = [
        |writer| writer.reset(ErrorCode::H3_REQUEST_CANCELLED),
        |writer| {
            let _given_up = writer.into_send_stream();
        },
        drop,
    ];
    for give_up in ways {
        let streams = request_streams(&client, &server, request());
        let sender = streams.client_writer.datagram_sender().unwrap();
        give_up(streams.client_writer);
        assert_eq!(
            sender.send(Bytes::from_static(b"late")),
            Err(SendHttpDatagramError::SendSideClosed)
        );
    }
}
