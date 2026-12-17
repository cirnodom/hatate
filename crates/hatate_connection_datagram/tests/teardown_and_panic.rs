//! Tests for HTTP Datagrams outside retention (`StreamDatagramsRemains`),
//! `DriverDropped` draining, and panic teardown without cascading panics.

use std::{
    cell::RefCell,
    future::Future,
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
    ConnectionConfig, ConnectionDriver, ConnectionHandle, Headers, Http, LayerChoices,
    PseudoHeaders, RequestPseudoHeaders, SharedConnectionDriver,
    driver_declarations::Quic,
    error::{ConnectionEnd, ConnectionEndedError},
    quic::BidirectionalStream,
    test_support::{MemoryLayer, memory_layers},
};
use hatate_connection_datagram::{
    Config, DatagramReceiveExt as _, DatagramSendExt as _, Part, SendHttpDatagramError,
};
use hatate_wire::{Role, error_code::ErrorCode};
use iku_semantics::{
    field::{FieldIndexing, FieldSection, WithIndexing},
    method::Method,
};
use iku_uri::{Authority, PathAndQuery, Scheme};
use nitori_driver::{need::Ref, nitori_hetero::list::list};

struct Datagrams;
hatate_connection::composition!(impl for Datagrams: LayerChoices<MemoryLayer>, [Http, Part]);

type Shared = Rc<RefCell<ConnectionDriver<Datagrams>>>;

struct CountingWaker(AtomicUsize);

impl CountingWaker {
    fn woken(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

impl Wake for CountingWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn counting_waker() -> (Arc<CountingWaker>, Waker) {
    let counter = Arc::new(CountingWaker(AtomicUsize::new(0)));
    (counter.clone(), Waker::from(counter))
}

fn marked<T>(value: T) -> WithIndexing<T> {
    WithIndexing {
        value,
        indexing: FieldIndexing::Allow,
    }
}

fn get_request() -> Headers {
    Headers {
        pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Standard {
            method: marked(Method::GET),
            scheme: marked(Scheme::HTTPS),
            authority: Some(marked(Authority::new(b"example.com").unwrap())),
            path: marked(PathAndQuery::from_static("/").unwrap()),
        }),
        fields: FieldSection::new(),
    }
}

fn payload_bytes(mut received: Bytes) -> Vec<u8> {
    let mut out = vec![0; received.remaining()];
    received.copy_to_slice(&mut out);
    out
}

fn setup_pair() -> (
    Shared,
    ConnectionHandle<Shared>,
    Shared,
    ConnectionHandle<Shared>,
) {
    let (client_layer, server_layer) = memory_layers();
    let client_shared = Rc::new(RefCell::new(ConnectionDriver::<Datagrams>::with_settings(
        client_layer,
        Role::Client,
        ConnectionConfig::default(),
        list![(), Config::default()],
    )));
    let server_shared = Rc::new(RefCell::new(ConnectionDriver::<Datagrams>::with_settings(
        server_layer,
        Role::Server,
        ConnectionConfig::default(),
        list![(), Config::default()],
    )));
    let client = ConnectionHandle::new(client_shared.clone());
    let server = ConnectionHandle::new(server_shared.clone());
    settle(&client_shared, &server_shared);
    (client_shared, client, server_shared, server)
}

fn settle(client: &Shared, server: &Shared) {
    let (mut c_done, mut s_done) = (false, false);
    for _ in 0..20 {
        if !c_done
            && Pin::new(&mut *client.borrow_mut())
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
        {
            c_done = true;
        }
        if !s_done
            && Pin::new(&mut *server.borrow_mut())
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
        {
            s_done = true;
        }
        if c_done && s_done {
            break;
        }
    }
}

#[test]
fn queued_datagrams_drain_after_clean_close_and_driver_dropped() {
    for driver_dropped in [false, true] {
        let (client_shared, client, server_shared, server) = setup_pair();

        let Poll::Ready(Ok(BidirectionalStream {
            receive: client_reader,
            send: mut client_writer,
        })) = pin!(client.open_request()).poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("client opens request");
        };
        assert!(matches!(
            pin!(client_writer.write_headers(&get_request()))
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(()))
        ));
        settle(&client_shared, &server_shared);
        let Poll::Ready(Ok(BidirectionalStream {
            receive: _server_reader,
            send: server_writer,
        })) = pin!(server.accept_request()).poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("server accepts request");
        };

        let receiver = client_reader.datagram_receiver().unwrap();
        let sender = server_writer.datagram_sender().unwrap();
        sender.send(Bytes::from_static(b"first")).unwrap();
        sender.send(Bytes::from_static(b"second")).unwrap();
        settle(&client_shared, &server_shared);

        if driver_dropped {
            let drv = SharedConnectionDriver::new(client_shared.clone());
            drop(drv);
            assert_eq!(client.end(), Some(ConnectionEnd::DriverDropped));
        } else {
            client.close(ErrorCode::H3_NO_ERROR).unwrap();
            settle(&client_shared, &server_shared);
            assert_eq!(
                client.end(),
                Some(ConnectionEnd::Closed {
                    code: ErrorCode::H3_NO_ERROR
                })
            );
        }

        // Retained outside the tree: both queued datagrams drain in order, then None.
        let cloned = receiver.clone();
        let Poll::Ready(Some(one)) =
            pin!(receiver.receive()).poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("first datagram retained");
        };
        assert_eq!(payload_bytes(one), b"first");
        let Poll::Ready(Some(two)) =
            pin!(cloned.receive()).poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("second datagram retained");
        };
        assert_eq!(payload_bytes(two), b"second");
        assert!(matches!(
            pin!(receiver.receive()).poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(None)
        ));
        drop(cloned);
        drop(receiver);
    }
}

#[test]
fn panic_teardown_wakes_receiver_and_returns_structured_errors_without_cascading() {
    let (client_shared, client, server_shared, server) = setup_pair();

    let Poll::Ready(Ok(BidirectionalStream {
        receive: client_reader,
        send: mut client_writer,
    })) = pin!(client.open_request()).poll(&mut Context::from_waker(Waker::noop()))
    else {
        panic!("client opens request");
    };
    assert!(matches!(
        pin!(client_writer.write_headers(&get_request()))
            .poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Ok(()))
    ));
    settle(&client_shared, &server_shared);

    let sender = client_writer.datagram_sender().unwrap();
    let receiver = client_reader.datagram_receiver().unwrap();
    let (rx_woken, rx_waker) = counting_waker();
    let mut rx_fut = pin!(receiver.receive());
    assert!(
        rx_fut
            .as_mut()
            .poll(&mut Context::from_waker(&rx_waker))
            .is_pending()
    );

    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.lend_connection::<Ref<Quic<MemoryLayer>>, (), _>(|_| {
            panic!("panic during datagram connection");
        });
    }));
    assert!(panicked.is_err());

    // Trigger teardown via handle.end(); StreamDatagrams::drop wakes waiting receiver!
    assert_eq!(client.end(), Some(ConnectionEnd::Panicked));
    assert!(rx_woken.woken() >= 1);
    assert!(matches!(
        rx_fut.as_mut().poll(&mut Context::from_waker(&rx_waker)),
        Poll::Ready(None)
    ));

    assert_eq!(
        sender.send(Bytes::from_static(b"after-panic")),
        Err(SendHttpDatagramError::ConnectionEnded {
            source: ConnectionEndedError {
                end: ConnectionEnd::Panicked
            }
        })
    );

    // Taking new sender/receiver after panic teardown does not panic either.
    let late_sender = client_writer.datagram_sender().unwrap();
    let late_receiver = client_reader.datagram_receiver().unwrap();
    assert_eq!(late_sender.limits().peer, 0);
    assert_eq!(
        late_sender.send(Bytes::from_static(b"late")),
        Err(SendHttpDatagramError::ConnectionEnded {
            source: ConnectionEndedError {
                end: ConnectionEnd::Panicked
            }
        })
    );
    assert!(matches!(
        pin!(late_receiver.receive()).poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(None)
    ));
    let _ = server;
}
