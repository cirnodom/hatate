//! The role of this endpoint on a request stream. The direction that
//! carries the request publishes its method. The opposite direction uses
//! that method and records the final response.

use hatate_wire::Role;
use iku_semantics::status::StatusCode;

/// The endpoint that opens a request stream: it writes the request and
/// reads the response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Client;

/// The endpoint that accepts a request stream: it reads the request and
/// writes the response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Server;

/// The local role of both ends of one HTTP/3 request stream.
///
/// Only [`Client`] and [`Server`] implement this trait. The role is known
/// once [`open_request`](crate::ConnectionHandle::open_request) or
/// [`accept_request`](crate::ConnectionHandle::accept_request) succeeds.
/// The two ends can still be operated independently.
///
/// Only the direction carrying the response records its final status.
///
/// ```compile_fail,E0599
/// use hatate_connection::{Client, RequestStreamWriter, SharedConnection};
/// fn request<S: SharedConnection>(writer: &RequestStreamWriter<S, Client>) {
///     let _ = writer.final_response_status();
/// }
/// ```
///
/// ```compile_fail,E0599
/// use hatate_connection::{RequestStreamReader, Server, SharedConnection};
/// fn request<S: SharedConnection>(reader: &RequestStreamReader<S, Server>) {
///     let _ = reader.final_response_status();
/// }
/// ```
pub trait RequestStreamRole: Sealed + Copy + Send + Sync + Unpin + 'static {}

impl RequestStreamRole for Client {}
impl RequestStreamRole for Server {}

// The module is private. A role pairs opposite directions and determines
// which one can have a final status code.
pub trait Sealed {
    const ROLE: Role;
    type Incoming: Message;
    type Outgoing: Message;

    // The extension owning both ends checks their identity before asking.
    // The server sees a final status even when sending the frame later
    // failed. A client's reader may also have passed the head by failing.
    fn response_reached<S: crate::SharedConnection>(
        reader: &crate::RequestStreamReader<S, Self>,
        writer: &crate::RequestStreamWriter<S, Self>,
    ) -> bool
    where
        Self: RequestStreamRole;
}

impl Sealed for Client {
    const ROLE: Role = Role::Client;
    type Incoming = Response;
    type Outgoing = Request;

    fn response_reached<S: crate::SharedConnection>(
        reader: &crate::RequestStreamReader<S, Self>,
        _: &crate::RequestStreamWriter<S, Self>,
    ) -> bool {
        reader.past_head()
    }
}

impl Sealed for Server {
    const ROLE: Role = Role::Server;
    type Incoming = Request;
    type Outgoing = Response;

    fn response_reached<S: crate::SharedConnection>(
        _: &crate::RequestStreamReader<S, Self>,
        writer: &crate::RequestStreamWriter<S, Self>,
    ) -> bool {
        writer.final_response_status().is_some()
    }
}

pub trait Message: Default + Send + Sync + Unpin + 'static {
    fn head(&mut self) -> Head<'_>;
}

// The request direction has no additional state. Only the response
// direction can record a final status.
pub enum Head<'a> {
    Request,
    Response(&'a mut Response),
}

#[derive(Default)]
pub struct Request;

impl Message for Request {
    fn head(&mut self) -> Head<'_> {
        Head::Request
    }
}

#[derive(Default)]
pub struct Response {
    pub(crate) final_response: Option<StatusCode>,
}

impl Message for Response {
    fn head(&mut self) -> Head<'_> {
        Head::Response(self)
    }
}
