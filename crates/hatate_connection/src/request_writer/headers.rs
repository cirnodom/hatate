use core::{
    pin::{Pin, pin},
    task::{Context, Poll},
};
use hatate_qpack::section::EncodeFieldSectionError;
use hatate_wire::frame::codec::EncodeFrameError;
use iku_semantics::{
    field::{FieldLine, FieldSection},
    status::StatusCode,
};
use nitori_call::{Call, CallPoll, Lend, Receiver};
use nitori_codec::host::EncodeOperation;

use super::{
    Headers, PseudoHeaders, RequestStreamWriter, Stage, WriteAllError, WriteRequestStreamError,
    frame, method_class, var_int_failure,
};
use crate::{
    ConnectionDriver, LayerOf, RequestStreamRole, Server, SharedConnection,
    composition::EncodeHeadersError,
    error::ConnectionEndedError,
    message::SendFailure,
    protocol::WireRequest,
    protocol::{Selected, SendRequest, StreamSide},
    qpack_table::{HeadersFrame, SectionToken},
    quic::{QuicLayer, SendError},
    request_role::{Head, Message as _},
};

/// Roll back the outstanding QPACK section if the frame stays incomplete.
/// Once QUIC accepts the whole frame the writer must advance, even if
/// waking an application task unwinds the operation.
struct HeaderWrite<'a, S: SharedConnection> {
    writer: &'a mut super::MessageWriter<S>,
    progress: SectionProgress,
}

enum SectionProgress {
    Writing(Option<SectionToken>),
    Written(Stage),
}

impl<S: SharedConnection> Drop for HeaderWrite<'_, S> {
    fn drop(&mut self) {
        match self.progress {
            SectionProgress::Writing(Some(token)) => self
                .writer
                .connection
                .shared()
                .with(|driver| driver.rollback_headers(self.writer.id, token)),
            SectionProgress::Writing(None) => {}
            SectionProgress::Written(next) => {
                self.writer.send.complete();
                self.writer.stage = next;
            }
        }
    }
}

/// Why encoding a HEADERS frame whose payload is a [`FieldSectionPayload`]
/// failed, as a failure of writing to the sending end: the failure of the
/// layer is kept.
fn send_failure<W>(error: EncodeFrameError<W, EncodeFieldSectionError<W>>) -> SendFailure<W> {
    match error {
        EncodeFrameError::Type { source } | EncodeFrameError::Length { source } => {
            var_int_failure(source)
        }
        EncodeFrameError::Payload {
            source:
                EncodeFieldSectionError::Prefix { source }
                | EncodeFieldSectionError::Line { source, .. },
        } => match source {
            WriteAllError::Receiver { source, .. } => SendFailure::Stream(source),
            // The sending end accepted nothing from a nonempty remainder, which a
            // sending end does not do: the frame is cut short, and nothing is
            // known of the stream.
            WriteAllError::WriteZero { .. } => SendFailure::Abandoned,
        },
        // invariant: the field section writes as many bytes as the length it told.
        EncodeFrameError::ShortPayload { .. } => {
            unreachable!("a field section writes as many bytes as it is long")
        }
    }
}

impl<S: SharedConnection, R: RequestStreamRole> RequestStreamWriter<S, R> {
    /// Writes a HEADERS frame: the head of the message, an informational
    /// response before it, or its trailers. The field section is encoded
    /// with QPACK against the connection's encoder dynamic table, streaming
    /// the section payload directly into the frame without buffering an
    /// intermediate byte vector.
    ///
    /// # Errors
    ///
    /// [`WriteRequestStreamError`]: the frame breaks a rule and is not
    /// written, the connection has ended, the stream cannot be written, or the
    /// writer was abandoned.
    pub async fn write_headers<H: frame::IntoHeaders>(
        &mut self,
        headers: H,
    ) -> Result<(), WriteRequestStreamError<SendError<LayerOf<S::Choices>>>>
    where
        Selected<S::Composition>: SendRequest<H::Request>,
    {
        self.write_frame(frame::Headers(headers)).await
    }

    pub(super) async fn send_headers<H: frame::IntoHeaders>(
        &mut self,
        headers: H,
    ) -> Result<(), WriteRequestStreamError<SendError<LayerOf<S::Choices>>>>
    where
        Selected<S::Composition>: SendRequest<H::Request>,
    {
        let checked = self.prepare_headers(headers)?.accept()?;
        checked.encode()?.await.into_result()
    }

    fn prepare_headers<H: frame::IntoHeaders>(
        &mut self,
        headers: H,
    ) -> Result<CheckedHeaders<'_, S, R, H>, ErrorOf<S>>
    where
        Selected<S::Composition>: SendRequest<H::Request>,
    {
        if let Some(reason) = self.stream.aborted() {
            return Err(WriteRequestStreamError::aborted(reason));
        }
        if self.stream.send.abandoned() {
            return Err(WriteRequestStreamError::Interrupted);
        }
        // Do not consume an application's one-shot source after the
        // connection has ended. The driver checks again before encoding.
        if let Some(end) = self
            .stream
            .connection
            .shared()
            .with(|driver| driver.end_mut().cloned())
        {
            return Err(ConnectionEndedError { end }.into());
        }
        // Finish reading the source before checking the whole section.
        // A late invalid line must not cause an earlier QPACK insertion.
        let Headers { pseudo, fields } = headers.into_headers();
        let headers = Headers {
            pseudo: match pseudo {
                PseudoHeaders::Request(r) => {
                    PseudoHeaders::Request(Selected::<S::Composition>::prepare(r))
                }
                PseudoHeaders::Response(status) => PseudoHeaders::Response(status),
                PseudoHeaders::Trailers => PseudoHeaders::Trailers,
            },
            fields: fields.into_iter().collect::<FieldSection<_>>(),
        };
        let message = self.message.head();
        let next = super::checks::headers(
            self.stream.stage,
            &headers,
            &message,
            &self.stream.send.request,
        )?;
        Ok(CheckedHeaders {
            writer: self,
            headers,
            next,
        })
    }
}

type ErrorOf<S> = WriteRequestStreamError<SendError<LayerOf<<S as SharedConnection>::Choices>>>;

type CollectedHeaders<H> = Headers<
    FieldSection<
        FieldLine<<H as frame::IntoHeaders>::NameData, <H as frame::IntoHeaders>::ValueData>,
    >,
    WireRequest,
>;

impl<S: SharedConnection> RequestStreamWriter<S, Server> {
    /// Checks a response for a protocol that takes ownership of the whole
    /// exchange. The protocol checks the final status and fields before
    /// the writer accepts that status. It can then release its queues
    /// during the last successful QUIC write.
    /// Not stable. Use `write_headers` for ordinary HTTP.
    #[doc(hidden)]
    pub fn prepare_response<H: frame::IntoHeaders, E: From<ErrorOf<S>>>(
        &mut self,
        headers: H,
        validate: impl FnOnce(
            StatusCode,
            &FieldSection<FieldLine<H::NameData, H::ValueData>>,
        ) -> Result<(), E>,
    ) -> Result<CheckedHeaders<'_, S, Server, H>, E>
    where
        Selected<S::Composition>: SendRequest<H::Request>,
    {
        let checked = self.prepare_headers(headers)?;
        if let Some(status) = checked.final_status() {
            validate(status, &checked.headers.fields)?;
        }
        Ok(checked.accept()?)
    }
}

impl<S: SharedConnection, H: frame::IntoHeaders> CheckedHeaders<'_, S, Server, H> {
    /// The status of this final head. Informationals do not settle a request.
    pub fn final_status(&self) -> Option<StatusCode> {
        match (&self.headers.pseudo, self.writer.stream.stage, self.next) {
            (PseudoHeaders::Response(status), Stage::Head, next) if next != Stage::Head => {
                Some(status.value)
            }
            _ => None,
        }
    }
}

/// A section checked on the original writer, before QPACK encoding.
#[doc(hidden)]
pub struct CheckedHeaders<'a, S: SharedConnection, R: RequestStreamRole, H: frame::IntoHeaders> {
    writer: &'a mut RequestStreamWriter<S, R>,
    headers: CollectedHeaders<H>,
    next: Stage,
}

impl<'a, S: SharedConnection, R: RequestStreamRole, H: frame::IntoHeaders>
    CheckedHeaders<'a, S, R, H>
{
    fn accept(self) -> Result<Self, ErrorOf<S>> {
        let writer = &mut *self.writer;
        if let (Head::Response(state), Stage::Head, PseudoHeaders::Response(response)) = (
            writer.message.head(),
            writer.stream.stage,
            &self.headers.pseudo,
        ) && self.next != Stage::Head
        {
            // Notify tracking parts before encoding. A final status
            // prevents a later declaration of an extended session, even
            // if this section is never submitted to the transport.
            let id = writer.stream.id;
            state.final_response.get_or_insert(response.value);
            if ConnectionDriver::<S::Composition>::TRACKS
                && let Some(reason) = writer.stream.connection.shared().with(|driver| {
                    driver.final_response(
                        id,
                        StreamSide::Send,
                        response.value,
                        &writer.stream.send.request,
                    )
                })
            {
                writer.stream.send.abort(reason);
                return Err(WriteRequestStreamError::aborted(reason));
            }
        }
        Ok(self)
    }

    /// Encode a checked field section using this connection's QPACK tables.
    /// The returned future borrows the writer until resolved or dropped.
    pub fn encode(self) -> Result<EncodedHeaders<'a, S>, ErrorOf<S>> {
        let Self {
            writer: endpoint,
            headers,
            next,
            ..
        } = self;
        let class = match &headers.pseudo {
            PseudoHeaders::Request(pseudo) => Some(method_class(pseudo, &headers.fields)),
            _ => None,
        };
        let (frame, token) = endpoint
            .stream
            .connection
            .shared()
            .with(|driver| driver.encode_headers(endpoint.stream.id, headers))
            .map_err(|error| match error {
                EncodeHeadersError::SettingsPending => WriteRequestStreamError::SettingsPending,
                EncodeHeadersError::ExtendedConnectNotEnabled => {
                    WriteRequestStreamError::ExtendedConnectNotEnabled
                }
                EncodeHeadersError::ConnectionEnded(end) => ConnectionEndedError { end }.into(),
                EncodeHeadersError::PayloadTooLong(length) => {
                    WriteRequestStreamError::PayloadTooLong { length }
                }
            })?;
        let write = HeaderWrite {
            writer: &mut endpoint.stream,
            progress: SectionProgress::Writing(token),
        };
        let writer = &mut *write.writer;
        writer.send.begin().map_err(|failure| {
            failure.into_error::<_, WriteRequestStreamError<_>>(writer.connection.shared())
        })?;
        if let (Head::Request, Some(class)) = (endpoint.message.head(), class) {
            // The reader of the response needs it as soon as the response
            // comes, which may be before this write completes.
            writer.send.request.set_class(class);
        }
        Ok(EncodedHeaders {
            write: Some(write),
            call: Call::new(EncodeOperation::new(frame)),
            next,
        })
    }
}

type SendFamily<S> =
    <<LayerOf<<S as SharedConnection>::Choices> as QuicLayer>::SendStream as Receiver>::Family;

pin_project_lite::pin_project! {
    /// Writes an encoded HEADERS frame. During a poll only the sending end
    /// is touched. Keep the rollback guard in this future, outside the call:
    /// if QUIC unwinds, it must not reborrow a still-borrowed connection.
    #[doc(hidden)]
    #[must_use = "an encoded HEADERS frame still needs to be written"]
    pub struct EncodedHeaders<'a, S: SharedConnection> {
        write: Option<HeaderWrite<'a, S>>,
        #[pin]
        call: Call<SendFamily<S>, EncodeOperation<HeadersFrame>>,
        next: Stage,
    }
}

impl<'a, S: SharedConnection> Future for EncodedHeaders<'a, S> {
    type Output = HeadersWritten<'a, S>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        let write = this.write.as_mut().expect("polled after completion");
        let poll = {
            let stream = write
                .writer
                .send
                .begun()
                .expect("the encoder began this frame");
            let view = pin!(Pin::new(stream).view());
            this.call.poll_return_with(Some(Lend::Fixed(view)), cx)
        };
        let result = match poll {
            CallPoll::Pending => return Poll::Pending,
            CallPoll::NeedsView | CallPoll::Releasable => unreachable!("a fixed view was lent"),
            CallPoll::Ready(Ok(_)) => {
                write.progress = SectionProgress::Written(*this.next);
                Ok(())
            }
            CallPoll::Ready(Err(error)) => {
                let failure = send_failure(error);
                // WriteZero cut the frame short. Leave that writer abandoned.
                if !matches!(failure, SendFailure::Abandoned) {
                    write.writer.send.complete();
                }
                Err(failure)
            }
        };
        Poll::Ready(HeadersWritten {
            write: this.write.take().expect("the write is returned once"),
            result,
        })
    }
}

/// A completed poll. Translate failures and release the QPACK guard after
/// the caller has finished its connection operation.
#[doc(hidden)]
pub struct HeadersWritten<'a, S: SharedConnection> {
    write: HeaderWrite<'a, S>,
    result: Result<(), SendFailure<SendError<LayerOf<S::Choices>>>>,
}

impl<S: SharedConnection> HeadersWritten<'_, S> {
    pub fn complete(&self) -> bool {
        self.result.is_ok()
    }

    pub fn into_result(self) -> Result<(), ErrorOf<S>> {
        self.result
            .map_err(|failure| failure.into_error(self.write.writer.connection.shared()))
    }
}
