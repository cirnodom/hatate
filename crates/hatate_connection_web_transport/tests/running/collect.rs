//! Collect a single response field, including its original representation.
use crate::common::{complete, connect, default_pair, request_streams, response};
use hatate_connection::{BuildHeaders, PseudoHeaders, ReceivedFieldLine};
use hatate_connection_extended_connect::RequestPseudoHeaders;
use hatate_connection_web_transport::{ReadResponseError, Session, SessionState};
use hatate_qpack::field_line::FieldLine as WireFieldLine;
use iku_semantics::{
    field::{FieldLine, FieldName, FieldValue, WithIndexing},
    head::ResponseControl,
    status::StatusCode,
};
use iku_uri::Authority;
use nitori_io::calls::ReadToEndHostExt as _;
use std::pin::{Pin, pin};

struct OneLine<const PROTOCOL_ONLY: bool> {
    status: StatusCode,
    field: Option<ReceivedFieldLine<()>>,
}

impl<const PROTOCOL_ONLY: bool> ResponseControl for OneLine<PROTOCOL_ONLY> {
    fn status(&self) -> StatusCode {
        self.status
    }
}

impl<const PROTOCOL_ONLY: bool> BuildHeaders for OneLine<PROTOCOL_ONLY> {
    type Request = RequestPseudoHeaders;
    type Line = ReceivedFieldLine<()>;
    type Output = Self;
    type Error = &'static str;

    fn begin(start: Self::Start) -> Result<Self, Self::Error> {
        let PseudoHeaders::Response(status) = start else {
            return Err("expected a response");
        };
        Ok(Self {
            status: status.value,
            field: None,
        })
    }

    fn push(&mut self, field: Self::Line) -> Result<(), Self::Error> {
        if PROTOCOL_ONLY && field.line.name.as_bytes() != b"wt-protocol" {
            return Ok(());
        }
        if self.field.is_some() {
            return Err("no room for another field");
        }
        self.field = Some(field);
        Ok(())
    }

    fn finish(self, _: Option<WithIndexing<Authority>>) -> Result<Self, Self::Error> {
        Ok(self)
    }
}

fn line(name: &'static str, value: &'static str) -> FieldLine {
    FieldLine::with_default_indexing(
        FieldName::from_static(name).unwrap(),
        FieldValue::from_static(value).unwrap(),
    )
}

#[test]
fn selecting_the_protocol_skips_fields_on_both_sides() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let mut offer = connect("/chat");
    offer
        .fields
        .append(line("wt-available-protocols", r#""chat-v1""#));
    let request = request_streams(&client, &server, offer);
    let mut local = Session::declare(request.client).unwrap();
    let mut remote = Session::declare(request.server).unwrap();
    let mut head = response(200);
    head.fields.append(line("x-before", "first"));
    head.fields.append(line("wt-protocol", r#""chat-v1""#));
    head.fields.append(line("x-after", "last"));
    complete(&ends, remote.write_response(head)).unwrap();

    let selected = complete(&ends, local.read_response::<OneLine<true>>()).unwrap();
    assert_eq!(selected.status().get(), 200);
    let field = selected.field.unwrap();
    assert_eq!(field.line.name.as_bytes(), b"wt-protocol");
    assert_eq!(field.line.value.as_bytes(), br#""chat-v1""#);
    assert!(matches!(
        field.wire,
        WireFieldLine::LiteralWithLiteralName { .. }
    ));
    assert_eq!(local.state(), SessionState::Established);
}

#[test]
fn running_out_of_room_during_push_preserves_the_rejection_body() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let request = request_streams(&client, &server, connect("/missing"));
    let mut local = Session::declare(request.client).unwrap();
    let mut remote = Session::declare(request.server).unwrap();
    let mut head = response(404);
    head.fields.append(line("x-first", "one"));
    head.fields.append(line("x-second", "two"));
    head.fields.append(line("content-length", "7"));
    complete(&ends, remote.write_response(head)).unwrap();
    let mut remote = pin!(remote);
    {
        let mut writer = remote.as_mut().connect_stream().unwrap().writer;
        complete(&ends, writer.write_data(*b"missing")).unwrap();
    }
    remote.as_mut().finish().unwrap();

    assert!(matches!(
        complete(&ends, local.read_response::<OneLine<false>>()),
        Err(ReadResponseError::Build {
            source: "no room for another field"
        })
    ));
    assert_eq!(local.state(), SessionState::Rejected);
    let mut local = pin!(local);
    let mut reader = local.as_mut().connect_stream().unwrap().reader;
    let mut data = reader.data_stream();
    let mut body = Vec::new();
    complete(&ends, Pin::new(&mut data).read_to_end(&mut body)).unwrap();
    assert_eq!(body, b"missing");
}
