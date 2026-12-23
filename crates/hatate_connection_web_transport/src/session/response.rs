//! The session drives one response at a time until the final one.
mod relay;

use super::{
    ConnectWriter, MetadataOf, ReceiveErrorOf, SendErrorOf, Session, SessionState,
    TerminatedSessionError, WebTransportConnection,
};
use crate::sessions::{
    WebTransportAuthority, WebTransportSessions, WebTransportSessionsRemains,
    state_for_final_response,
};
use core::{future::poll_fn, pin::pin, task::Poll};
use hatate_connection::{
    BuildHeaders, Client, DecoderOrigins, DecoderOriginsOf, ReadRequestStreamError,
    ReceivedFieldLine, ReceivedStart, RequestStreamRole, Server, SharedConnection,
    WriteRequestStreamError,
    frame::IntoHeaders,
    protocol::{ReadRequest, Selected, SendRequest},
    quic::StreamId,
};
use hatate_connection_datagram::DeferredDatagrams;
use hatate_connection_extended_connect::{RequestPseudoHeaders, ResponseHead};
use hatate_wire::error_code::ErrorCode;
use hatate_wire_web_transport::WT_SESSION_GONE;
use iku_capsule::CapsuleMessageFieldError;
use iku_semantics::{
    field::{FieldLine, FieldSection, WithIndexing},
    status::{StatusClass, StatusCode},
};
use iku_uri::Authority;
use snafu::{ResultExt as _, Snafu};

/// Collects the response status and all ordinary fields, with their
/// indexing policies. Use it as the builder of [`Session::read_response`].
/// A custom builder may select fewer fields or keep their origins, and
/// its output must retain the checked status too.
pub struct ResponseHeaders(ResponseHead);

impl BuildHeaders for ResponseHeaders {
    type Request = RequestPseudoHeaders;
    type Output = ResponseHead;
    type Error = hatate_connection::WrongPseudoHeadersError;

    fn begin(pseudo: Self::Start) -> Result<Self, Self::Error> {
        let hatate_connection::PseudoHeaders::Response(control) = pseudo else {
            return Err(hatate_connection::WrongPseudoHeadersError {
                expected: hatate_connection::HeadersKind::Response,
                found: pseudo.kind(),
            });
        };
        Ok(Self(ResponseHead {
            control,
            fields: FieldSection::new(),
        }))
    }

    fn push(&mut self, line: FieldLine) -> Result<(), Self::Error> {
        self.0.fields.append(line);
        Ok(())
    }

    fn finish(self, _: Option<WithIndexing<Authority>>) -> Result<Self::Output, Self::Error> {
        Ok(self.0)
    }
}

/// Why the session can no longer exchange response heads.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum HandshakeError {
    /// The session was terminated.
    #[snafu(transparent)]
    Terminated {
        /// Why.
        source: TerminatedSessionError,
    },
    /// The final response already settled the handshake.
    #[snafu(display("the session has a final response"))]
    FinalResponseReached,
}

pub(super) fn prohibited(
    field: hatate_connection::protocol::ContentField,
) -> CapsuleMessageFieldError {
    use hatate_connection::protocol::ContentField;
    match field {
        ContentField::Length => CapsuleMessageFieldError::ContentLength,
        ContentField::Type => CapsuleMessageFieldError::ContentType,
    }
}

/// Why the session could not accept another response head from the server.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum ReadResponseError<E, B> {
    /// The session is no longer handshaking.
    #[snafu(transparent)]
    Inactive {
        /// Why.
        source: HandshakeError,
    },
    /// The reader failed.
    #[snafu(display("could not read the CONNECT response"))]
    Read {
        /// Why.
        source: ReadRequestStreamError<E>,
    },
    /// A successful response contained a field the Capsule Protocol
    /// forbids (RFC 9297 §3.2). The client aborted with H3_MESSAGE_ERROR.
    #[snafu(display("a WebTransport response carries a prohibited field"))]
    ForbiddenField {
        /// The offending field.
        source: CapsuleMessageFieldError,
    },
    /// A valid response was consumed but the collector could not represent it.
    #[snafu(display("could not collect the CONNECT response"))]
    Build {
        /// Why.
        source: B,
    },
}

/// A server tried to accept WebTransport with a status the Capsule
/// Protocol forbids (RFC 9297 §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("status {status} cannot accept WebTransport"))]
pub struct ForbiddenSessionStatusError {
    status: StatusCode,
}

impl ForbiddenSessionStatusError {
    /// The supplied status, one of 204, 205 and 206.
    pub const fn status(&self) -> StatusCode {
        self.status
    }
}

/// Why the server did not write the response.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum WriteResponseError<W> {
    /// The session is no longer handshaking.
    #[snafu(transparent)]
    Inactive {
        /// Why.
        source: HandshakeError,
    },
    /// The server cannot use this successful status (RFC 9297 §3.2).
    #[snafu(transparent)]
    ForbiddenStatus {
        /// The forbidden status.
        source: ForbiddenSessionStatusError,
    },
    /// A successful response would enable the Capsule Protocol with
    /// an incompatible field (RFC 9297 §3.2).
    #[snafu(display("a WebTransport response would carry a prohibited field"))]
    ForbiddenField {
        /// The offending field.
        source: CapsuleMessageFieldError,
    },
    /// The writer failed.
    #[snafu(context(false), display("could not write the CONNECT response"))]
    Write {
        /// Why.
        source: WriteRequestStreamError<W>,
    },
}

impl<S: WebTransportConnection, R: RequestStreamRole> Session<S, R> {
    fn check_handshake(&self) -> Result<(), HandshakeError> {
        self.check_not_terminated()?;
        if self.phase == SessionState::Declared {
            Ok(())
        } else {
            Err(HandshakeError::FinalResponseReached)
        }
    }
}

type LineOf<S> =
    <DecoderOriginsOf<<S as SharedConnection>::Choices> as DecoderOrigins<MetadataOf<S>>>::Line;
type StartOf<'a, R, S> = ReceivedStart<R, MetadataOf<S>, LineOf<S>, &'a MetadataOf<S>>;

/// May also be used while a queued write is under way. A pending poll
/// releases the loan before returning control to the caller.
fn commit<S: WebTransportConnection, T>(
    delivery: &DeferredDatagrams<S>,
    stream: StreamId,
    phase: &mut SessionState,
    status: StatusCode,
    action: impl FnOnce() -> T,
    done: impl FnOnce(&T) -> bool,
) -> T {
    delivery.with::<WebTransportSessions<
        hatate_connection::LayerOf<S::Choices>,
        hatate_connection::StreamShareOf<S::Choices>,
    >, WebTransportSessionsRemains, _>(
        WebTransportAuthority::grant(),
        WebTransportAuthority::grant(),
        |loan| {
            let result = action();
            if done(&result) {
                *phase = state_for_final_response(status);
                match loan {
                    Ok(queue) => {
                        if queue.owner.final_response(stream, status) {
                            queue.end();
                        } else {
                            queue.accept();
                        }
                    }
                    Err(ended) => {
                        ended.kept.final_response(stream, status);
                    }
                }
            }
            result
        },
    )
}

impl<S: WebTransportConnection> Session<S, Client> {
    /// Reads one informational or final response using the supplied builder.
    ///
    /// Choose [`ResponseHeaders`] for all fields. A custom builder may skip
    /// fields it does not need. Its output must still provide the response
    /// status through [`iku_semantics::head::ResponseControl`].
    ///
    /// # Errors
    ///
    /// [`ReadResponseError::Build`] means this head was valid and consumed
    /// but the builder could not represent it. No partial head is returned.
    /// Check [`Self::state`] before continuing. A final response still settles
    /// the handshake, including access to a rejected response's body through
    /// [`Self::connect_stream`]. A stream failure ends the session and
    /// revokes all early streams and datagrams before returning the
    /// original error. Later calls report an inactive handshake.
    ///
    /// [`ReadResponseError::ForbiddenField`] takes priority over local
    /// collection failure. A response that would enable the Capsule Protocol
    /// with Content-Length or Content-Type ends the session before it can
    /// release any early data. A rejecting HTTP response can describe its
    /// own content with these fields.
    pub async fn read_response<B: BuildHeaders>(
        &mut self,
    ) -> Result<B::Output, ReadResponseError<ReceiveErrorOf<S>, B::Error>>
    where
        B::Output: iku_semantics::head::ResponseControl,
        B::Start: for<'m> From<StartOf<'m, B::Request, S>>,
        B::Line: From<ReceivedFieldLine<LineOf<S>>>,
        Selected<S::Composition>: ReadRequest<B::Storage, Request = B::Request>,
    {
        self.check_handshake()?;
        let super::ConnectReader::Handshake {
            reader: Some(reader),
        } = &mut self.reader
        else {
            unreachable!("a response precedes rejection")
        };
        let stream = reader.id();
        let phase = &mut self.phase;
        let mut forbidden = None;
        let head = hatate_connection_datagram::read_response_with::<
            S,
            B,
            WebTransportSessions<
                hatate_connection::LayerOf<S::Choices>,
                hatate_connection::StreamShareOf<S::Choices>,
            >,
        >(
            reader,
            WebTransportAuthority::grant(),
            |delivery, status, field| {
                let next = state_for_final_response(status);
                if next == SessionState::Established
                    && let Some(field) = field
                {
                    // Act during the decode loan, before a receiver can
                    // obtain an early datagram or a pending stream.
                    forbidden = Some(prohibited(field));
                    delivery.owner.terminated(stream);
                    delivery.end();
                    return;
                }
                *phase = next;
                if delivery.owner.final_response(stream, status) {
                    delivery.end();
                } else {
                    delivery.accept();
                }
            },
        )
        .await
        .inspect_err(|error| {
            // The response reader cannot recover from a stream failure.
            // A local builder error is inside the Ok result.
            super::forget(&self.datagram_receiver, stream);
            self.end = Some(super::SessionEnd::ReadFailed);
            let code = match error {
                ReadRequestStreamError::Malformed { .. } => ErrorCode::H3_MESSAGE_ERROR,
                _ => WT_SESSION_GONE,
            };
            self.writer.reset(code);
        })
        .context(read_response_error::ReadSnafu)?;
        if let Some(source) = forbidden {
            self.end = Some(super::SessionEnd::ReadFailed);
            reader.stop_sending(ErrorCode::H3_MESSAGE_ERROR);
            self.writer.reset(ErrorCode::H3_MESSAGE_ERROR);
            return Err(ReadResponseError::ForbiddenField { source });
        }
        head.context(read_response_error::BuildSnafu)
    }
}

impl<S: WebTransportConnection> Session<S, Server> {
    /// Writes one informational or final response. A refusal is decided
    /// before encoding, an acceptance only on the last successful write.
    ///
    /// # Errors
    ///
    /// A successful status of 204, 205 or 206 or a success head with
    /// Content-Length or Content-Type is refused before accepting its status
    /// or writing any bytes. The application can correct the head and retry.
    /// Also reports an inactive handshake or the original response writer error.
    /// An interruption partway through the successful HEADERS frame leaves
    /// [`Self::state`] at [`SessionState::Declared`]. Use [`Self::abort`] to
    /// end that exchange. The request writer cannot restart a partial frame.
    pub async fn write_response<H: IntoHeaders>(
        &mut self,
        headers: H,
    ) -> Result<(), WriteResponseError<SendErrorOf<S>>>
    where
        Selected<S::Composition>: SendRequest<H::Request>,
    {
        use write_response_error::ForbiddenFieldSnafu;
        self.check_handshake()?;
        let ConnectWriter::Open(writer) = &mut self.writer else {
            unreachable!("a declared session holds the writer")
        };
        let stream = writer.id();
        let checked = writer.prepare_response(headers, |status, fields| {
            if status.class() == StatusClass::Successful {
                if state_for_final_response(status) == SessionState::Rejected {
                    return Err(WriteResponseError::from(ForbiddenSessionStatusError {
                        status,
                    }));
                }
                iku_capsule::check_capsule_message_fields(fields).context(ForbiddenFieldSnafu)?;
            }
            Ok(())
        })?;
        let Some(status) = checked.final_status() else {
            return checked.encode()?.await.into_result().map_err(Into::into);
        };
        if state_for_final_response(status) == SessionState::Rejected {
            commit(
                &self.datagram_receiver,
                stream,
                &mut self.phase,
                status,
                || (),
                |_| true,
            );
            return checked.encode()?.await.into_result().map_err(Into::into);
        }
        let write = checked.encode()?;
        let mut send = pin!(write);
        let mut relay = relay::Relay::default();
        // The last write and what it settles are one operation on the
        // connection: whoever sees the whole response finds it settled.
        let sent = poll_fn(|cx| {
            relay.poll(cx, |cx| {
                commit(
                    &self.datagram_receiver,
                    stream,
                    &mut self.phase,
                    status,
                    || send.as_mut().poll(cx),
                    |poll| matches!(poll, Poll::Ready(done) if done.complete()),
                )
            })
        })
        .await;
        sent.into_result().map_err(Into::into)
    }
}
