//! Sessions exchange response heads directly. Only a rejection makes
//! the two CONNECT ends available to the application.
mod common;

use common::{complete, connect, default_pair, poll, read_response, request_streams, response};
use hatate_connection::Data;
use hatate_connection_extended_connect::RequestStreamFrame;
use hatate_connection_web_transport::{Session, SessionState};
use nitori_io::{adapters::UnitWriteBuffer, prelude::*};
use std::pin::{Pin, pin};

#[test]
fn the_session_handles_early_hints_and_lends_the_stream_only_after_rejection() {
    for status in [200, 404] {
        let (client, server) = default_pair();
        let ends = [&client, &server];
        let request = request_streams(&client, &server, connect("/session"));
        let mut local = Session::declare(request.client).unwrap();
        let mut remote = Session::declare(request.server).unwrap();
        let id = local.id();
        assert_eq!(remote.id(), id);
        for expected in [103, status] {
            complete(&ends, remote.write_response(response(expected))).unwrap();
            assert_eq!(read_response(&client, &server, &mut local), expected);
        }

        let mut local = pin!(local);
        let mut remote = pin!(remote);
        if status == 200 {
            assert_eq!(local.state(), SessionState::Established);
            assert_eq!(remote.state(), SessionState::Established);
            assert!(local.as_mut().connect_stream().is_none());
            assert!(remote.as_mut().connect_stream().is_none());
            continue;
        }

        let mut reader = local.as_mut().connect_stream().unwrap().reader;
        let mut writer = remote.as_mut().connect_stream().unwrap().writer;
        assert_eq!(reader.id(), id);
        assert_eq!(writer.id(), id);
        assert!(reader.connection_handle().peer_settings_received());
        assert!(writer.connection_handle().peer_settings_received());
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
    let mut local = Session::declare(request.client).unwrap();
    let mut remote = Session::declare(request.server).unwrap();
    complete(&ends, remote.write_response(response(404))).unwrap();
    assert_eq!(read_response(&client, &server, &mut local), 404);
    let mut remote = pin!(remote);
    let mut local = pin!(local);
    let mut stream = remote.as_mut().connect_stream().unwrap();

    {
        let mut end = pin!(stream.reader.next_frame::<RequestStreamFrame<_>>());
        assert!(poll(end.as_mut()).is_pending());
        complete(&ends, stream.writer.write_data(*b"missing")).unwrap();
        local.as_mut().finish().unwrap();
        assert!(complete(&ends, end).unwrap().is_none());
    }
    remote.as_mut().finish().unwrap();
}

#[test]
fn pending_handshakes_do_not_lend_either_end() {
    let (client, server) = default_pair();
    let request = request_streams(&client, &server, connect("/pending"));
    let mut local = Session::declare(request.client).unwrap();
    let mut remote = Session::declare(request.server).unwrap();
    complete(&[&client, &server], remote.write_response(response(103))).unwrap();
    assert_eq!(read_response(&client, &server, &mut local), 103);
    assert!(pin!(local).connect_stream().is_none());
    assert!(pin!(remote).connect_stream().is_none());
}
