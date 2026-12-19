use hatate_qpack::section::EncodeFieldSectionError;
use hatate_wire::{Role, frame::codec::EncodeFrameError};
use nitori_codec::host::EncodeHostExt as _;

use super::{
    Headers, PseudoHeaders, RequestStreamWriter, Stage, WriteAllError, WriteRequestStreamError,
    frame, method_class, var_int_failure,
};
use crate::{
    ConnectionDriver, LayerOf, SharedConnection,
    composition::EncodeHeadersError,
    error::ConnectionEndedError,
    message::SendFailure,
    method_slot::MethodSlot,
    protocol::{Selected, SendRequest, StreamSide},
    qpack_table::SectionToken,
    quic::{SendError, StreamId},
};

/// Rolls back an outstanding dynamic-table section if `write_headers` fails or
/// its future is dropped before completing the frame write.
struct RollbackHeadersOnDrop<'a, S: SharedConnection> {
    shared: &'a S,
    stream: StreamId,
    token: Option<SectionToken>,
}

impl<'a, S: SharedConnection> RollbackHeadersOnDrop<'a, S> {
    const fn new(shared: &'a S, stream: StreamId, token: Option<SectionToken>) -> Self {
        Self {
            shared,
            stream,
            token,
        }
    }

    fn disarm(&mut self) {
        self.token = None;
    }
}

impl<S: SharedConnection> Drop for RollbackHeadersOnDrop<'_, S> {
    fn drop(&mut self) {
        if let Some(token) = self.token.take() {
            self.shared
                .with(|driver| driver.rollback_headers(self.stream, token));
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

impl<S: SharedConnection> RequestStreamWriter<S> {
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
        use iku_semantics::field::FieldSection;

        if self.aborted() {
            return Err(WriteRequestStreamError::DatagramWithoutSemantics);
        }
        if self.send.abandoned() {
            return Err(WriteRequestStreamError::Interrupted);
        }
        // Do not consume an application's one-shot source after the
        // connection has ended. The driver checks again before encoding.
        if let Some(end) = self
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
        let request = self.method.as_ref().and_then(MethodSlot::get);
        let next = self.checks.headers(self.stage, &headers, request)?;
        if let (Role::Server, Stage::Head, PseudoHeaders::Response(response)) =
            (self.role, self.stage, &headers.pseudo)
            && next != Stage::Head
        {
            // The final response, before it is encoded, which the parts
            // that track the request streams learn with its status: a
            // request without datagram semantics that has datagrams is
            // aborted ([RFC 9297 §2]), and the response is not written.
            //
            // [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
            let id = self.id;
            self.final_response.get_or_insert(response.value);
            if ConnectionDriver::<S::Composition>::TRACKS
                && self
                    .connection
                    .shared()
                    .with(|driver| driver.final_response(id, StreamSide::Send, response.value))
            {
                self.send.abort(hatate_wire_datagram::H3_DATAGRAM_ERROR);
                return Err(WriteRequestStreamError::DatagramWithoutSemantics);
            }
        }
        let class = match &headers.pseudo {
            PseudoHeaders::Request(pseudo) => Some(method_class(pseudo)),
            _ => None,
        };
        let (frame, token) = self
            .connection
            .shared()
            .with(|driver| driver.encode_headers(self.id, headers))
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
        let mut rollback = RollbackHeadersOnDrop::new(self.connection.shared(), self.id, token);
        let stream = self.send.begin().map_err(|failure| {
            failure.into_error::<_, WriteRequestStreamError<_>>(self.connection.shared())
        })?;
        if let (Role::Client, Some(class), Some(slot)) = (self.role, class, &self.method) {
            // The reader of the response needs it as soon as the response
            // comes, which may be before this write completes.
            slot.set_class(class);
        }
        match stream.encode_unpin(frame).await {
            Ok(_) => {
                rollback.disarm();
                // A section is written whole or not at all, as far as the
                // writer is concerned: a write that fails leaves the stream
                // unwritable, not the writer inside a frame.
                self.send.complete();
                self.stage = next;
                Ok(())
            }
            Err(error) => {
                let failure = send_failure(error);
                // Keep the writer abandoned when `WriteZero` cut the frame short.
                if !matches!(failure, SendFailure::Abandoned) {
                    self.send.complete();
                }
                Err(failure.into_error::<_, WriteRequestStreamError<_>>(self.connection.shared()))
            }
        }
    }
}
