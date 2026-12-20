use bytes::Bytes;
use hatate_connection::{
    ReadRequestStreamError, WriteRequestStreamError,
    error::{StreamReadError, StreamWriteError},
    quic::DatagramLayer as _,
    test_support::{MemoryReadError, MemoryWriteError},
};
use hatate_connection_datagram::{
    DatagramReceiveExt as _, DatagramSendExt as _, NoDatagramSemanticsError,
};
use hatate_wire_datagram::H3_DATAGRAM_ERROR;

use super::{
    Datagrams, End, ErrorCode, RequestStreamFrame, RequestStreamReader, Shared, Streams, bytes,
    complete, default_pair, read_to_end, request, request_streams, response, settle,
};

/// Reads `reader` until a read fails, and gives the code of the reset it
/// failed with: the frames before it may not be read, as the layer drops
/// what a reset stream had not delivered.
fn reset_code_after_frames(
    client: &End<Datagrams>,
    server: &End<Datagrams>,
    reader: &mut RequestStreamReader<Shared<Datagrams>, impl hatate_connection::RequestStreamRole>,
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
