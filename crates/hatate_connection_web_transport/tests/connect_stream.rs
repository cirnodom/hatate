//! The same borrowed CONNECT ends can carry an informational response,
//! the final response, and the body of a rejection.
mod common;

use common::{complete, connect, default_pair, poll, read_response, request_streams, response};
use hatate_connection::{Data, PseudoHeaders};
use hatate_connection_extended_connect::RequestStreamFrame;
use hatate_connection_web_transport::{Session, SessionState};
use nitori_io::{adapters::UnitWriteBuffer, prelude::*};
use std::pin::{Pin, pin};

#[test]
fn the_same_reader_and_writer_handle_early_hints_and_the_final_response() {
    for status in [200, 404] {
        let (client, server) = default_pair();
        let ends = [&client, &server];
        let request = request_streams(&client, &server, connect("/session"));
        let mut local = pin!(Session::declare(request.client).unwrap());
        let mut remote = pin!(Session::declare(request.server).unwrap());
        let id = local.id();
        let mut reader = local.as_mut().connect_stream().unwrap().reader;
        let mut writer = remote.as_mut().connect_stream().unwrap().writer;
        assert_eq!(reader.id(), id);
        assert_eq!(writer.id(), id);
        assert!(reader.connection_handle().peer_settings_received());
        assert!(writer.connection_handle().peer_settings_received());

        for expected in [103, status] {
            complete(&ends, writer.write_headers(response(expected))).unwrap();
            let Some(RequestStreamFrame::Headers(head)) =
                complete(&ends, reader.next_frame::<RequestStreamFrame<_>>()).unwrap()
            else {
                panic!("expected response headers")
            };
            let PseudoHeaders::Response(actual) = head.pseudo else {
                panic!("expected a response")
            };
            assert_eq!(actual.value.get(), expected);
        }

        if status == 200 {
            assert_eq!(local.state(), SessionState::Established);
            assert_eq!(remote.state(), SessionState::Established);
            assert!(local.as_mut().connect_stream().is_none());
            assert!(remote.as_mut().connect_stream().is_none());
            continue;
        }

        complete(&ends, writer.write_data(*b"not ")).unwrap();
        let Some(RequestStreamFrame::Data(Data(mut payload))) =
            complete(&ends, reader.next_frame::<RequestStreamFrame<_>>()).unwrap()
        else {
            panic!("expected the first DATA frame")
        };
        let mut body = Vec::new();
        complete(&ends, Pin::new(&mut payload).read_to_end(&mut body)).unwrap();
        assert_eq!(body, b"not ");

        {
            let mut buffered =
                pin!(UnitWriteBuffer::new(writer.data_frame_writer(), [0u8; 8]).unwrap());
            complete(&ends, buffered.as_mut().write_all(&b"found"[..], ())).unwrap();
            complete(&ends, buffered.as_mut().flush()).unwrap();
        }
        complete(&ends, writer.write_frame(Data(*b"!"))).unwrap();
        remote.as_mut().finish().unwrap();
        let mut data = reader.data_stream();
        complete(&ends, Pin::new(&mut data).read_to_end(&mut body)).unwrap();
        assert_eq!(body, b"not found!");
        assert_eq!(local.state(), SessionState::Rejected);
        assert_eq!(remote.state(), SessionState::Rejected);
    }
}

#[test]
fn a_pending_read_leaves_the_other_direction_available_after_rejection() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let request = request_streams(&client, &server, connect("/session"));
    let mut local = pin!(Session::declare(request.client).unwrap());
    let mut remote = pin!(Session::declare(request.server).unwrap());
    let mut stream = remote.as_mut().connect_stream().unwrap();
    complete(&ends, stream.writer.write_headers(response(404))).unwrap();
    assert_eq!(read_response(&client, &server, local.as_mut()), 404);

    {
        let mut end = pin!(stream.reader.next_frame::<RequestStreamFrame<_>>());
        assert!(poll(end.as_mut()).is_pending());
        complete(&ends, stream.writer.write_data(*b"missing")).unwrap();
        local.as_mut().finish().unwrap();
        assert!(complete(&ends, end).unwrap().is_none());
    }
    remote.as_mut().finish().unwrap();
}
