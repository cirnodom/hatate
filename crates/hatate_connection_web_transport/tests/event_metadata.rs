//! Mark each byte on the receiving side of a real WebTransport session.
//! A field's metadata must reproduce exactly its own bytes, in wire order.
#![feature(impl_trait_in_assoc_type)]
mod common;

use std::{
    cell::RefCell,
    num::NonZeroUsize,
    pin::{Pin, pin},
    rc::Rc,
    task::{Context, Poll},
};

use bytes::{BufMut, Bytes};
use common::{CLIENT_CONTROL, data_frame, poll, response, wire_connect};
use hatate_connection::{
    ConnectionConfig, ConnectionDriver, ConnectionHandle, Http, LayerChoices,
    quic::{
        BidirectionalStream, DatagramFrameLimits, DatagramLayer, QuicLayer, ReceiveStream,
        ResetStreamAtLayer, SendDatagramError, StreamId,
    },
    test_support::{
        MemoryBidirectionalStream, MemoryLayer, MemoryReadError, MemoryReceiveStream,
        MemorySendStream, memory_layers,
    },
};
use hatate_connection_extended_connect::RequestStreamFrame;
use hatate_connection_web_transport::{NextEventError, ReceivedClose, Session, SessionEvent};
use hatate_wire::{Role, error_code::ErrorCode};
use nitori_call::{Receiver, family_receiver};
use nitori_driver::nitori_hetero::list::list;
use nitori_io::{
    ChunkResult, ChunkSegment, Combine, Min, Read, ReadChunk, ReadChunkHostExt as _, ReadResult,
    ReadSegment, Skip,
};
use sakuya_var_int::VarIntWidth;

#[derive(Default, Clone)]
struct Marks(Vec<u8>);

impl Combine for Marks {
    fn combine(mut self, next: Self) -> Self {
        self.0.extend(next.0);
        self
    }
}

struct Marked(MemoryReceiveStream);
family_receiver!(impl [] for Marked);

impl Read for Marked {
    type Error = MemoryReadError;
    type Metadata = Marks;
    fn poll_read<'v, B: BufMut + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        out: &mut B,
    ) -> Poll<ReadResult<Self>>
    where
        Self: 'v,
    {
        if !out.has_remaining_mut() {
            return Poll::Ready(Ok(None));
        }
        Self::poll_read_chunk(host, cx, NonZeroUsize::MIN).map_ok(|chunk| {
            chunk.map(|segment| {
                out.put_slice(&segment.chunk);
                ReadSegment {
                    count: NonZeroUsize::MIN,
                    metadata: segment.metadata,
                }
            })
        })
    }
}

impl ReadChunk for Marked {
    type Chunk = Bytes;
    fn poll_read_chunk<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        _: NonZeroUsize,
    ) -> Poll<ChunkResult<Self>>
    where
        Self: 'v,
    {
        let mut view = Pin::new(&mut host.get_pin_mut().get_mut().0).view();
        MemoryReceiveStream::poll_read_chunk(Pin::new(&mut view), cx, NonZeroUsize::MIN).map_ok(
            |chunk| {
                chunk.map(|segment| ChunkSegment {
                    metadata: Marks(segment.chunk.to_vec()),
                    chunk: segment.chunk,
                })
            },
        )
    }
}

impl Skip for Marked {
    type Count = usize;
    fn poll_skip<'v, M: Min<usize, Output = usize> + Clone>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        maximum: M,
    ) -> Poll<Result<Option<usize>, MemoryReadError>>
    where
        Self: 'v,
    {
        let mut view = Pin::new(&mut host.get_pin_mut().get_mut().0).view();
        MemoryReceiveStream::poll_skip(Pin::new(&mut view), cx, maximum)
    }
}

impl ReceiveStream for Marked {
    fn stream_id(&self) -> StreamId {
        self.0.stream_id()
    }
    fn stop_sending(&mut self, code: ErrorCode) {
        self.0.stop_sending(code)
    }
}

#[derive(Clone)]
struct MarkedLayer(MemoryLayer);

type Bidi = BidirectionalStream<Marked, MemorySendStream>;

impl QuicLayer for MarkedLayer {
    type Error = <MemoryLayer as QuicLayer>::Error;
    type SendStream = MemorySendStream;
    type ReceiveStream = Marked;
    type AcceptUnidirectional<'a> = impl Future<Output = Result<Marked, Self::Error>> + 'a;
    type OpenUnidirectional<'a> = <MemoryLayer as QuicLayer>::OpenUnidirectional<'a>;
    type AcceptBidirectional<'a> = impl Future<Output = Result<Bidi, Self::Error>> + 'a;
    type OpenBidirectional<'a> = impl Future<Output = Result<Bidi, Self::Error>> + 'a;
    type Ended<'a> = <MemoryLayer as QuicLayer>::Ended<'a>;

    fn accept_unidirectional(&self) -> Self::AcceptUnidirectional<'_> {
        async { QuicLayer::accept_unidirectional(&self.0).await.map(Marked) }
    }

    fn open_unidirectional(&self) -> Self::OpenUnidirectional<'_> {
        QuicLayer::open_unidirectional(&self.0)
    }

    fn accept_bidirectional(&self) -> Self::AcceptBidirectional<'_> {
        async {
            let stream = QuicLayer::accept_bidirectional(&self.0).await?;
            Ok(Bidi {
                receive: Marked(stream.receive),
                send: stream.send,
            })
        }
    }

    fn open_bidirectional(&self) -> Self::OpenBidirectional<'_> {
        async {
            let stream = QuicLayer::open_bidirectional(&self.0).await?;
            Ok(Bidi {
                receive: Marked(stream.receive),
                send: stream.send,
            })
        }
    }

    fn close(&self, code: ErrorCode) {
        self.0.close(code)
    }
    fn ended(&self) -> Self::Ended<'_> {
        self.0.ended()
    }
}

impl DatagramLayer for MarkedLayer {
    type ReceivedDatagram = Bytes;
    type ReceiveDatagram<'a> = <MemoryLayer as DatagramLayer>::ReceiveDatagram<'a>;
    fn datagram_frame_limits(&self) -> DatagramFrameLimits {
        self.0.datagram_frame_limits()
    }
    fn send_datagram(&self, payload: Bytes) -> Result<(), SendDatagramError<Self::Error>> {
        self.0.send_datagram(payload)
    }
    fn receive_datagram(&self) -> Self::ReceiveDatagram<'_> {
        self.0.receive_datagram()
    }
}
impl ResetStreamAtLayer for MarkedLayer {
    fn peer_advertises_reset_stream_at(&self) -> bool {
        self.0.peer_advertises_reset_stream_at()
    }
}

struct MarkedWt;
hatate_connection::composition!(
    impl for MarkedWt: LayerChoices<MarkedLayer>,
    [
        Http,
        hatate_connection_extended_connect::Part,
        hatate_connection_datagram::Part,
        hatate_connection_web_transport::Part,
    ]
);

type Shared = Rc<RefCell<ConnectionDriver<MarkedWt>>>;

/// A bare client and the established session of the marked server.
struct Rig {
    _peer: MemoryLayer,
    stream: MemoryBidirectionalStream,
    session: Pin<Box<Session<Shared>>>,
    driver: Shared,
}

fn complete<F: Future>(driver: &Shared, future: F) -> F::Output {
    let mut f = pin!(future);
    for _ in 0..100 {
        if let Poll::Ready(result) = poll(f.as_mut()) {
            return result;
        }
        assert!(poll(Pin::new(&mut *driver.borrow_mut())).is_pending());
    }
    panic!("the operation did not complete")
}

impl Rig {
    fn new() -> Self {
        let (peer, layer) = memory_layers();
        let driver = Rc::new(RefCell::new(ConnectionDriver::<MarkedWt>::with_settings(
            MarkedLayer(layer),
            Role::Server,
            ConnectionConfig::default(),
            list![
                (),
                hatate_connection_extended_connect::Settings::default(),
                hatate_connection_datagram::Config::default(),
                hatate_connection_web_transport::Settings::default()
            ],
        )));
        let handle = ConnectionHandle::new(driver.clone());
        assert!(poll(Pin::new(&mut *driver.borrow_mut())).is_pending());
        let control = peer.open_unidirectional();
        control.write(&CLIENT_CONTROL);
        let stream = peer.open_bidirectional();
        stream.send.write(&wire_connect());
        let mut request = complete(&driver, handle.accept_request()).unwrap();
        let head = complete(
            &driver,
            request.receive.next_frame::<RequestStreamFrame<_>>(),
        )
        .unwrap();
        assert!(matches!(head, Some(RequestStreamFrame::Headers(_))));
        complete(&driver, handle.peer_settings(|_| ())).unwrap();
        let mut session = Box::pin(Session::declare(request).unwrap());
        complete(
            &driver,
            session
                .as_mut()
                .connect_stream()
                .unwrap()
                .writer
                .write_headers(response(200)),
        )
        .unwrap();
        Self {
            _peer: peer,
            stream,
            session,
            driver,
        }
    }

    fn send(&self, capsules: &[u8]) {
        self.stream.send.write(&data_frame(capsules))
    }

    /// Poll the next event until it needs more input, then drop the read.
    fn cancel(&mut self) {
        let mut event = pin!(self.session.as_mut().next_event());
        assert!(poll(event.as_mut()).is_pending());
    }

    fn event(&mut self) -> SessionEvent<'_, Shared> {
        complete(&self.driver, self.session.as_mut().next_event()).unwrap()
    }

    fn close(&mut self) -> ReceivedClose<Marks> {
        match self.event() {
            SessionEvent::Closed(close) => close,
            other => panic!("expected a close, got {other:?}"),
        }
    }

    fn interrupted(&mut self) {
        assert!(matches!(
            complete(&self.driver, self.session.as_mut().next_event()),
            Err(NextEventError::Interrupted)
        ));
    }
}

// WT_CLOSE_SESSION in four bytes, length six in two bytes.
const CLOSE: &[u8] = &[0x80, 0, 0x28, 0x43, 0x40, 6, 1, 2, 3, 4, b'o', b'k'];

fn verify(close: ReceivedClose<Marks>) {
    assert_eq!(close.application_error_code(), 0x01020304);
    assert_eq!(close.application_error_message(), "ok");
    let ReceivedClose::Capsule { header, value } = close else {
        panic!("expected capsule")
    };
    let h = header.capsule_header();
    assert_eq!(h.capsule_type_field().width(), VarIntWidth::Four);
    assert_eq!(h.length_field().width(), VarIntWidth::Two);
    assert_eq!(h.capsule_type.metadata.0, &CLOSE[..4]);
    assert_eq!(h.length.metadata.0, &CLOSE[4..6]);
    assert_eq!(value.application_error_code.metadata.0, &CLOSE[6..10]);
    assert_eq!(value.application_error_message.metadata.0, b"ok");
}

#[test]
fn no_progress_then_after_close_then_fin() {
    let mut rig = Rig::new();
    rig.cancel();
    rig.send(&CLOSE[..6]);
    rig.cancel();
    rig.cancel();
    rig.send(&CLOSE[6..]);
    rig.cancel();
    assert!(rig.stream.receive.finished());
    rig.cancel();
    rig.stream.send.end();
    verify(rig.close());
    assert!(matches!(
        complete(&rig.driver, rig.session.as_mut().next_event()),
        Err(NextEventError::Inactive { .. })
    ));
}

#[test]
fn split_everywhere_and_finish_immediately() {
    for split in 1..CLOSE.len() {
        let mut rig = Rig::new();
        rig.send(&CLOSE[..split]);
        rig.send(&CLOSE[split..]);
        rig.stream.send.end();
        verify(rig.close());
    }
}

#[test]
fn partial_header_code_or_message_is_interrupted() {
    for split in [1, 4, 5, 7, 10, 11] {
        let mut rig = Rig::new();
        rig.send(&CLOSE[..split]);
        rig.cancel();
        rig.send(&CLOSE[split..]);
        rig.stream.send.end();
        rig.interrupted();
        rig.interrupted();
    }
}

#[test]
fn trailing_data_is_rejected_without_losing_close() {
    for wait in [false, true] {
        let mut rig = Rig::new();
        rig.send(CLOSE);
        if wait {
            rig.cancel();
        }
        rig.send(b"x");
        verify(rig.close());
        assert_eq!(rig.stream.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
        assert_eq!(
            rig.stream.receive.reset_code(),
            if wait {
                None
            } else {
                Some(ErrorCode::H3_MESSAGE_ERROR)
            }
        );
    }
}

#[test]
fn skipped_tail_does_not_leak_into_drain() {
    let mut rig = Rig::new();
    let driver = rig.driver.clone();
    rig.send(&[
        0x40, 5, 0x40, 3, b'a', b'b', b'c', 0x80, 0, 0x78, 0xae, 0x40, 0,
    ]);
    {
        let SessionEvent::UninterpretedCapsuleReceived(mut capsule) = rig.event() else {
            panic!("expected an uninterpreted capsule")
        };
        assert_eq!(capsule.header.capsule_type.metadata.0, [0x40, 5]);
        assert_eq!(capsule.header.length.metadata.0, [0x40, 3]);
        assert_eq!(
            capsule.header.capsule_type_field().width(),
            VarIntWidth::Two
        );
        let first = complete(&driver, capsule.value.read_chunk_unpin(NonZeroUsize::MIN))
            .unwrap()
            .unwrap();
        assert_eq!(&first.chunk[..], b"a");
        assert_eq!(first.metadata.0, b"a");
    }
    let SessionEvent::DrainRequested(header) = rig.event() else {
        panic!("expected WT_DRAIN_SESSION")
    };
    assert_eq!(header.capsule_type.metadata.0, [0x80, 0, 0x78, 0xae]);
    assert_eq!(header.length.metadata.0, [0x40, 0]);
    assert_eq!(header.length_field().width(), VarIntWidth::Two);
}

#[test]
fn fin_has_no_header_but_explicit_empty_close_has_one() {
    let mut rig = Rig::new();
    rig.stream.send.end();
    let close = rig.close();
    assert_eq!(close.application_error_code(), 0);
    assert_eq!(close.application_error_message(), "");
    assert!(matches!(close, ReceivedClose::Fin));
    let mut rig = Rig::new();
    rig.send(&[0x68, 0x43, 4, 0, 0, 0, 0]);
    rig.stream.send.end();
    let ReceivedClose::Capsule { header, value } = rig.close() else {
        panic!("expected an explicit close")
    };
    assert_eq!(header.capsule_header().length.metadata.0, [4]);
    assert_eq!(value.application_error_code.metadata.0, [0; 4]);
    assert!(value.application_error_message.metadata.0.is_empty());
}
