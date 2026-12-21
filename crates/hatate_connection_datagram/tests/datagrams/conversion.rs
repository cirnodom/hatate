//! Converting a reader gives up its right to issue datagram receivers.
//! It does not close the HTTP direction or revoke a handle already taken.
use std::{pin::pin, task::Poll};

use bytes::Bytes;
use hatate_connection::{ReadRequestStreamError, RequestStreamFrame};
use hatate_connection_datagram::{
    DatagramDeclaration, DatagramReceiveExt as _, DatagramSendExt as _,
};
use hatate_wire::error_code::ErrorCode;

use super::{
    Datagrams, complete, declared_sender, default_pair, poll, request, request_streams, settle,
};

#[test]
fn a_body_only_reader_cannot_displace_other_requests_early_datagrams() {
    use super::{Config, QueueBounds, pair};
    use nitori_driver::nitori_hetero::list::list;
    use std::num::NonZeroUsize;
    let one = Config {
        unclaimed: QueueBounds {
            datagrams: NonZeroUsize::MIN,
            bytes: 1024,
        },
        ..Config::default()
    };
    let (client, server) = pair::<Datagrams>(list![(), Config::default()], list![(), one]);
    let first = request_streams(&client, &server, request());
    let second = request_streams(&client, &server, request());
    let rx = first.server_reader.datagram_receiver().unwrap();
    let body = second.server_reader.into_data_stream_reader();
    let a = declared_sender(&first.client_writer);
    let b = declared_sender(&second.client_writer);
    a.send(Bytes::from_static(b"A")).unwrap();
    settle(&client, &server);
    b.send(Bytes::from_static(b"B")).unwrap();
    settle(&client, &server);
    rx.declare(DatagramDeclaration::Use).unwrap();
    assert_eq!(
        poll(pin!(rx.receive())),
        Poll::Ready(Ok(Some(Bytes::from_static(b"A"))))
    );
    drop(body);
}

#[test]
fn converting_a_reader_preserves_a_separate_receivers_backlog() {
    for split in [false, true] {
        for ended in [false, true] {
            let (client, server) = default_pair();
            let streams = request_streams(&client, &server, request());
            let tx = declared_sender(&streams.client_writer);
            tx.send(Bytes::from_static(b"before")).unwrap();
            settle(&client, &server);
            if ended {
                server.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
                settle(&client, &server);
                assert!(server.ended.get());
            }
            let (body, rx) = if split {
                let parts = streams.server_reader.split_datagrams().unwrap();
                (parts.stream.into_data_stream_reader(), parts.datagrams)
            } else {
                let rx = streams.server_reader.datagram_receiver().unwrap();
                (streams.server_reader.into_data_stream_reader(), rx)
            };
            rx.declare(DatagramDeclaration::Use).unwrap();
            assert_eq!(
                poll(pin!(rx.receive())),
                Poll::Ready(Ok(Some(Bytes::from_static(b"before"))))
            );
            if !ended {
                tx.send(Bytes::from_static(b"after")).unwrap();
                settle(&client, &server);
                assert_eq!(
                    poll(pin!(rx.receive())),
                    Poll::Ready(Ok(Some(Bytes::from_static(b"after"))))
                );
            }
            drop(body);
            assert_eq!(poll(pin!(rx.receive())), Poll::Ready(Ok(None)));
        }
    }
}

#[test]
fn a_converted_reader_still_aborts_for_a_datagram_without_semantics() {
    for early in [true, false] {
        let (client, server) = default_pair();
        let streams = request_streams(&client, &server, request());
        let tx = declared_sender(&streams.client_writer);
        if early {
            tx.send(Bytes::from_static(b"before")).unwrap();
            settle(&client, &server);
        }
        let mut body = pin!(streams.server_reader.into_data_stream_reader());
        streams
            .server_writer
            .datagram_sender()
            .unwrap()
            .declare(DatagramDeclaration::WithoutSemantics)
            .unwrap();
        if !early {
            tx.send(Bytes::from_static(b"after")).unwrap();
            settle(&client, &server);
        }
        let result = complete(
            &client,
            &server,
            body.as_mut().next_frame::<RequestStreamFrame<_>>(),
        );
        assert!(matches!(
            result,
            Err(ReadRequestStreamError::DatagramWithoutSemantics)
        ));
    }
}
