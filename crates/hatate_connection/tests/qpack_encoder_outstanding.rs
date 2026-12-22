//! What the encoder of a connection keeps of the field sections its peer has
//! not acknowledged: how many, and for how long the entries they refer to
//! stay in the dynamic table.
mod common;

use std::task::Poll;

use common::{
    Played, Seen, Writer, fields, marked, played,
    qpack::{accepted, read_step, static_get, step},
};
use hatate_connection::{
    Headers, PseudoHeaders, Server,
    quic::BidirectionalStream,
    test_support::{MemoryReceiveStream, MemorySendStream},
};
use hatate_wire::Role;
use iku_semantics::status::StatusCode;

/// A server whose peer offers a dynamic table and plays its decoder.
struct Encoding {
    p: Played,
    encoder: MemoryReceiveStream,
    decoder: MemorySendStream,
    /// Kept: these streams last as long as the connection.
    _kept: (MemorySendStream, [MemoryReceiveStream; 2]),
}

/// The connection of a server whose peer's control stream is `control`.
fn encoding(control: &[u8]) -> Encoding {
    let mut p = played(Role::Server);
    let control = p.peer_stream(control);
    let decoder = p.peer_stream(&[0x03]);
    p.settle();
    let own_control = p.peer.accept_unidirectional().unwrap();
    let encoder = p.peer.accept_unidirectional().unwrap();
    let own_decoder = p.peer.accept_unidirectional().unwrap();
    encoder.read_available();
    Encoding {
        p,
        encoder,
        decoder,
        _kept: (control, [own_control, own_decoder]),
    }
}

impl Encoding {
    /// A request of the peer, read to its end: the stream the response comes
    /// on and the writer of it.
    fn request(&mut self) -> (MemoryReceiveStream, Writer<Server>) {
        let BidirectionalStream { receive, send } = self.p.peer.open_bidirectional();
        send.write(&static_get());
        send.end();
        let (mut reader, writer) = accepted(&mut self.p).expect("accepted");
        for _ in 0..2 {
            assert!(matches!(
                read_step(&mut self.p, &mut reader),
                Poll::Ready(Ok(Seen::Headers(_) | Seen::End))
            ));
        }
        (receive, writer)
    }

    /// Writes a response head with `status` and the fields `list`.
    fn head(
        &mut self,
        writer: &mut Writer<Server>,
        status: u16,
        list: &[(&'static str, &'static str)],
    ) {
        let head = response(status, list);
        let mut write = Box::pin(writer.write_headers(&head));
        assert!(matches!(step(&mut self.p, &mut write), Poll::Ready(Ok(()))));
    }
}

fn response(status: u16, list: &[(&'static str, &'static str)]) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Response(marked(StatusCode::new(status).unwrap())),
        fields: fields(list),
    }
}

/// The encoded Required Insert Count of the section in `frame`, a HEADERS
/// frame whose payload is shorter than 64 octets.
fn required_insert_count(frame: &[u8]) -> u8 {
    assert_eq!(frame[0], 0x01, "{frame:02x?}");
    assert_eq!(usize::from(frame[1]), frame.len() - 2, "{frame:02x?}");
    frame[2]
}

#[test]
fn a_peer_that_never_acknowledges_stops_the_references_at_the_limit() {
    // SETTINGS_QPACK_MAX_TABLE_CAPACITY = 4096.
    let mut server = encoding(&[0x00, 0x04, 0x03, 0x01, 0x50, 0x00]);
    // One stream takes any number of informational responses, each of them a
    // field section of its own.
    let (receive, mut writer) = server.request();
    server.head(&mut writer, 103, &[("server", "x")]);
    assert_eq!(required_insert_count(&receive.read_available()), 0);
    // The peer has the insertion, and acknowledges no section after that.
    server.decoder.write(&[0x01]);
    assert!(!server.p.settle(), "{:?}", server.p.end);

    for n in 0..1024 {
        server.head(&mut writer, 103, &[("server", "x")]);
        assert_ne!(required_insert_count(&receive.read_available()), 0, "{n}");
    }
    for n in 0..8 {
        server.head(&mut writer, 103, &[("server", "x")]);
        assert_eq!(required_insert_count(&receive.read_available()), 0, "{n}");
    }
    // The bound is of the connection, not of the stream.
    let (receive, mut writer) = server.request();
    server.head(&mut writer, 200, &[("server", "x")]);
    assert_eq!(required_insert_count(&receive.read_available()), 0);
    assert!(server.p.end.is_none());
    server.encoder.read_available();
}
