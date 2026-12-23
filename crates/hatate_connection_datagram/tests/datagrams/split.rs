//! Splitting off HTTP datagrams preserves the request and its queue.
use bytes::Bytes;
use hatate_connection::RequestStreamFrame;
use hatate_connection_datagram::{
    DatagramDeclaration, DatagramReceiveExt as _, DatagramSendExt as _, DatagramUseError,
    NoDatagramSemanticsError, SendHttpDatagramError,
};
use hatate_wire::error_code::ErrorCode;
use nitori_sync::IsExclusive;

use super::{
    bytes, complete, declared_sender, default_pair, read_to_end, request, request_streams,
    response, settle,
};

#[test]
fn shared_handles_survive_reuniting_and_splitting_again() {
    let (client, server) = default_pair();
    let mut request = request_streams(&client, &server, request());
    let send = request.client_writer.split_datagrams().unwrap();
    let receive = request.server_reader.split_datagrams().unwrap();
    assert!(send.datagrams.is_exclusive());
    assert!(receive.datagrams.is_exclusive());
    let sender = send.datagrams.clone();
    let receiver = receive.datagrams.clone();
    assert!(!send.datagrams.is_exclusive());
    assert!(!receive.datagrams.is_exclusive());

    assert_eq!(
        sender.send(Bytes::from_static(b"undeclared")),
        Err(SendHttpDatagramError::Declaration {
            source: DatagramUseError::Undeclared,
        })
    );
    assert_eq!(
        complete(&client, &server, receiver.receive()),
        Err(DatagramUseError::Undeclared)
    );
    send.datagrams.declare(DatagramDeclaration::Use).unwrap();
    receive.datagrams.declare(DatagramDeclaration::Use).unwrap();
    sender.send(Bytes::from_static(b"queued")).unwrap();
    settle(&client, &server);
    let writer = send.stream.reunite(send.datagrams).unwrap();
    let reader = receive.stream.reunite(receive.datagrams).unwrap();
    assert!(!sender.is_exclusive());
    assert!(!receiver.is_exclusive());
    assert!(!writer.is_exclusive());
    assert!(!reader.is_exclusive());
    // Reuniting does not withdraw the request's datagram semantics.
    complete(
        &client,
        &server,
        request.server_writer.write_headers(response(200)),
    )
    .unwrap();
    let send = writer.split_datagrams().unwrap();
    let mut receive = reader.split_datagrams().unwrap();
    assert!(!send.datagrams.is_exclusive());
    assert!(!receive.datagrams.is_exclusive());
    send.datagrams.send(Bytes::from_static(b"later")).unwrap();
    let queued = complete(&client, &server, receiver.receive())
        .unwrap()
        .unwrap();
    assert_eq!(bytes(queued), b"queued");
    drop(sender);
    drop(receiver);
    assert!(send.datagrams.is_exclusive());
    assert!(receive.datagrams.is_exclusive());
    let later = complete(&client, &server, receive.datagrams.receive())
        .unwrap()
        .unwrap();
    assert_eq!(bytes(later), b"later");

    let head = complete(
        &client,
        &server,
        receive.stream.next_frame::<RequestStreamFrame<_>>(),
    );
    assert!(matches!(head, Ok(Some(RequestStreamFrame::Headers(_)))));
    send.stream.finish().unwrap();
    let end = complete(
        &client,
        &server,
        receive.stream.next_frame::<RequestStreamFrame<_>>(),
    );
    assert!(matches!(end, Ok(None)));
}

#[test]
fn directly_acquired_handles_share_their_direction_with_the_complete_end() {
    let (client, server) = default_pair();
    let request = request_streams(&client, &server, request());
    let sender = request.server_writer.datagram_sender().unwrap();
    assert!(!request.server_writer.is_exclusive());
    assert!(request.server_reader.is_exclusive());
    let receiver = request.server_reader.datagram_receiver().unwrap();
    assert!(!request.server_reader.is_exclusive());
    assert!(!sender.is_exclusive());
    assert!(!receiver.is_exclusive());

    let mut send = request.server_writer.split_datagrams().unwrap();
    let receive = request.server_reader.split_datagrams().unwrap();
    assert!(!send.datagrams.is_exclusive());
    assert!(!receive.datagrams.is_exclusive());
    drop(sender);
    assert!(send.datagrams.is_exclusive());
    assert!(!receive.datagrams.is_exclusive());
    drop(receiver);
    assert!(receive.datagrams.is_exclusive());
    complete(&client, &server, send.stream.write_headers(response(200))).unwrap();
    send.stream.finish().unwrap();
}

#[test]
fn complete_ends_count_only_their_own_external_datagram_handles_after_teardown() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, request());
    let receiver = streams.client_reader.datagram_receiver().unwrap();
    let send = streams.client_writer.split_datagrams().unwrap();
    let sender = send.datagrams.clone();
    let writer = send.stream.reunite(send.datagrams).unwrap();
    assert!(!streams.client_reader.is_exclusive());
    assert!(!writer.is_exclusive());
    assert!(streams.server_reader.is_exclusive());
    assert!(streams.server_writer.is_exclusive());

    client.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
    settle(&client, &server);
    assert!(client.ended.get());
    assert!(!streams.client_reader.is_exclusive());
    assert!(!writer.is_exclusive());
    drop(receiver);
    assert!(streams.client_reader.is_exclusive());
    assert!(!writer.is_exclusive());
    drop(sender);
    assert!(writer.is_exclusive());
}

#[test]
fn a_matching_stream_id_on_another_connection_does_not_reunite() {
    let (client, server) = default_pair();
    let (other_client, other_server) = default_pair();
    let first = request_streams(&client, &server, request());
    let second = request_streams(&other_client, &other_server, request());
    let send = first.client_writer.split_datagrams().unwrap();
    let receive = first.server_reader.split_datagrams().unwrap();
    let other_send = second.client_writer.split_datagrams().unwrap();
    let other_receive = second.server_reader.split_datagrams().unwrap();
    assert_eq!(send.stream.id(), other_send.stream.id());
    assert_eq!(receive.stream.id(), other_receive.stream.id());

    let Err(wrong_send) = send.stream.reunite(other_send.datagrams) else {
        panic!("paired a sender from another connection")
    };
    let Err(wrong_receive) = receive.stream.reunite(other_receive.datagrams) else {
        panic!("paired a receiver from another connection")
    };
    let writer = wrong_send.parts.stream.reunite(send.datagrams).unwrap();
    let reader = wrong_receive
        .parts
        .stream
        .reunite(receive.datagrams)
        .unwrap();
    let other_writer = other_send
        .stream
        .reunite(wrong_send.parts.datagrams)
        .unwrap();
    let other_reader = other_receive
        .stream
        .reunite(wrong_receive.parts.datagrams)
        .unwrap();

    for (client, server, write, read, payload) in [
        (&client, &server, writer, reader, b"first".as_slice()),
        (
            &other_client,
            &other_server,
            other_writer,
            other_reader,
            b"second".as_slice(),
        ),
    ] {
        let sender = declared_sender(&write);
        let receiver = read.datagram_receiver().unwrap();
        assert_eq!(
            complete(client, server, receiver.receive()),
            Err(DatagramUseError::Undeclared)
        );
        receiver.declare(DatagramDeclaration::Use).unwrap();
        sender.send(Bytes::from_static(payload)).unwrap();
        let received = complete(client, server, receiver.receive())
            .unwrap()
            .unwrap();
        assert_eq!(bytes(received), payload);
    }
}

#[test]
fn splitting_after_declaring_no_datagrams_returns_both_usable_stream_ends() {
    let (client, server) = default_pair();
    let mut request = request_streams(&client, &server, request());
    // Checking ownership must not declare datagram semantics.
    assert!(request.server_reader.is_exclusive());
    assert!(request.server_writer.is_exclusive());
    complete(
        &client,
        &server,
        request.server_writer.write_headers(response(200)),
    )
    .unwrap();
    let receiver = request.server_reader.datagram_receiver().unwrap();
    assert_eq!(
        complete(&client, &server, receiver.receive()),
        Err(DatagramUseError::Undeclared)
    );
    receiver
        .declare(DatagramDeclaration::WithoutSemantics)
        .unwrap();
    drop(receiver);
    let Err(mut read) = request.server_reader.split_datagrams() else {
        panic!("split the receiver after declaring no datagrams")
    };
    let Err(write) = request.server_writer.split_datagrams() else {
        panic!("split the sender after declaring no datagrams")
    };
    assert_eq!(read.source, NoDatagramSemanticsError);
    assert_eq!(write.source, NoDatagramSemanticsError);
    assert!(read.end.is_exclusive());
    assert!(write.end.is_exclusive());
    assert!(write.end.is_paired_with(&read.end));
    request.client_writer.finish().unwrap();
    read_to_end(&client, &server, &mut read.end);
    write.end.finish().unwrap();
    read_to_end(&client, &server, &mut request.client_reader);
}

#[test]
fn the_last_copy_is_exclusive_when_the_original_end_is_released() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server, request());
    let receiver = streams.server_reader.datagram_receiver().unwrap();
    receiver.declare(DatagramDeclaration::Use).unwrap();
    let sender = declared_sender(&streams.client_writer);
    sender.send(Bytes::from_static(b"before fin")).unwrap();
    settle(&client, &server);
    streams.client_writer.finish().unwrap();
    assert!(sender.is_exclusive());
    read_to_end(&client, &server, &mut streams.server_reader);
    assert!(!receiver.is_exclusive());
    drop(streams.server_reader);
    assert!(receiver.is_exclusive());
    let queued = complete(&client, &server, receiver.receive())
        .unwrap()
        .unwrap();
    assert_eq!(bytes(queued), b"before fin");
    assert!(
        complete(&client, &server, receiver.receive())
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_split_end_keeps_its_identity_and_queue_across_connection_end() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, request());
    let receive = streams.client_reader.split_datagrams().unwrap();
    let receiver = receive.datagrams.clone();
    let sender = streams.client_writer.datagram_sender().unwrap();
    receiver.declare(DatagramDeclaration::Use).unwrap();
    declared_sender(&streams.server_writer)
        .send(Bytes::from_static(b"retained"))
        .unwrap();
    settle(&client, &server);
    client.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
    settle(&client, &server);
    assert!(client.ended.get());

    let reader = receive.stream.reunite(receiver).unwrap();
    assert!(!receive.datagrams.is_exclusive());
    let receive_again = reader.split_datagrams().unwrap();
    assert!(!receive_again.datagrams.is_exclusive());
    drop(receive.datagrams);
    assert!(receive_again.datagrams.is_exclusive());
    let payload = complete(&client, &server, receive_again.datagrams.receive())
        .unwrap()
        .unwrap();
    assert_eq!(bytes(payload), b"retained");
    assert!(
        complete(&client, &server, receive_again.datagrams.receive())
            .unwrap()
            .is_none()
    );

    let send = streams.client_writer.split_datagrams().unwrap();
    assert!(!sender.is_exclusive());
    drop(sender);
    assert!(send.datagrams.is_exclusive());
    let writer = send.stream.reunite(send.datagrams).unwrap();
    let sender = writer.datagram_sender().unwrap();
    assert!(!writer.is_exclusive());
    assert!(!sender.is_exclusive());
    assert!(matches!(
        sender.send(Bytes::from_static(b"after end")),
        Err(SendHttpDatagramError::ConnectionEnded { .. })
    ));
    drop(writer);
    assert!(sender.is_exclusive());
}
