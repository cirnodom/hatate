//! The sending end of a request stream, as the application holds it: the
//! frames of the message this endpoint sends on it, checked and encoded
//! ([`RequestStreamWriter`]).
//!
//! A writer takes HEADERS and DATA frames one at a time
//! ([`write_frame`](RequestStreamWriter::write_frame),
//! [`write_headers`](RequestStreamWriter::write_headers),
//! [`write_data`](RequestStreamWriter::write_data)). It writes what the
//! application cannot: it encodes the field section of a HEADERS frame with
//! QPACK, and holds what is written to the rules of HTTP/3 that its end of the
//! stream shows ([RFC 9114 §4.1], [RFC 9114 §4.2], [RFC 9114 §4.3]), so that
//! what it writes does not break those rules, or it writes nothing. The
//! rules that need more than the frames of the stream, the sizes that the
//! peer allows and the lengths of the content, are listed in
//! [`RequestStreamWriter`].
//!
//! - [`error`]: why a frame could not be written.
//! - `checks`: the rules a writer holds what it writes to.
//! - `data_frame_writer`: the sink a writer lends to write DATA frames from
//!   bytes the application buffers ([`DataFrameWriter`]).
//!
//! [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
//! [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
//! [RFC 9114 §4.3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3
mod checks;
mod data_frame_writer;
mod error;
pub mod frame;
#[cfg(test)]
mod tests;

use hatate_qpack::section::EncodeFieldSectionError;
use hatate_wire::{
    Role,
    error_code::ErrorCode,
    frame::{
        Frame, Http3FrameType, NewFrameError,
        codec::{
            EncodeFrameError,
            length_check::{FramePayloadSink, PayloadWriteLimit},
        },
    },
};
use nitori_call::{IntoReceiverAccess, ProvideAccess, Receiver, ReceiverAccess, ReceiverSlot};
use nitori_codec::{EncodeInto, Widen, host::EncodeHostExt as _};
use nitori_io::{AtEnd, ExactLen, calls::WriteAllError};
use sakuya_var_int::stream::WriteVarIntError;

pub(crate) use checks::method_class;
use checks::{Checks, Stage};
pub use data_frame_writer::{DataFrameWriter, DataFramesSink, WriteDataFrame};
pub use error::{ConnectionSpecificFieldName, FinishRequestStreamError, WriteRequestStreamError};

use crate::{
    ConnectionDriver, ConnectionHandle, Headers, LayerOf, PseudoHeaders, SharedConnection,
    composition::EncodeHeadersError,
    error::ConnectionEndedError,
    message::{SendEnd, SendFailure},
    method_slot::{MethodClass, MethodSlot},
    protocol::{Selected, SendRequest, StreamSide},
    qpack_table::SectionToken,
    quic::{QuicLayer, SendError, SendStream, StreamId},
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

/// Why writing an integer failed, as a failure of writing to the sending end.
fn var_int_failure<W>(error: WriteVarIntError<W>) -> SendFailure<W> {
    match error {
        WriteVarIntError::Receiver { source, .. } => SendFailure::Stream(source),
        // The sending end accepted nothing from a nonempty remainder, which a
        // sending end does not do: the frame is cut short, and nothing is
        // known of the stream.
        WriteVarIntError::WriteZero { .. } => SendFailure::Abandoned,
    }
}

/// What the payload of a DATA frame is written into: the sending end of the
/// stream of a writer, held to the length of the frame.
pub type DataPayloadSink<'s, 'a, S> = FramePayloadSink<
    &'a mut ReceiverSlot<
        's,
        <<LayerOf<<S as SharedConnection>::Choices> as QuicLayer>::SendStream as Receiver>::Family,
    >,
    &'a mut PayloadWriteLimit,
>;

/// The sending end of a request stream: what this endpoint sends on it, as
/// frames ([RFC 9114 §4.1]).
///
/// It is the writing end of a client's request and of a server's response.
/// It writes the frames of the message in order, each an encoding of one
/// frame made convenient: [`write_headers`](Self::write_headers) encodes a
/// HEADERS frame, whose field section is encoded from [`Headers`], and
/// [`write_data`](Self::write_data) a DATA frame, whose payload is written
/// as it is. A client writes the head of the request, the DATA
/// frames, and the trailers; a server writes the informational responses, the
/// final response, the DATA frames and the trailers. [`finish`](Self::finish)
/// ends the message.
///
/// # Checks
///
/// A frame that breaks a rule is not written, and the writer is as it was:
///
/// - the order of the frames: the head first, the DATA frames after it, the
///   trailers last; only DATA frames follow the head of a CONNECT request,
///   and the successful response to one ([RFC 9114 §4.1],
///   [RFC 9114 §4.4]). The writer of a server
///   learns whether the request was a CONNECT from the reader of the same
///   stream, which tells it when it reads the head of the request;
/// - the pseudo-header fields are of the kind the position has: the head of a
///   request for a client, the head of a response for a server, the trailers
///   after the content, with none ([RFC 9114 §4.3]);
/// - no field that HTTP/3 does not carry: the connection-specific fields,
///   except `TE` with the only value `trailers` in a request ([RFC 9114
///   §4.2]). A head that was converted from one of `iku_semantics` has them
///   removed;
/// - no `:protocol` in a request, unless the peer enabled the extended
///   CONNECT ([RFC 8441 §3], [RFC 9220 §3]);
/// - no 101 response, which HTTP/3 does not have ([RFC 9114 §4.5]);
/// - the head makes a message that is not malformed by the rules that the
///   reader of the peer holds a head to, which are the rules that
///   [`RequestStreamReader`](crate::RequestStreamReader) applies to what it
///   reads, so far as they can be broken by the headers that [`Headers`]
///   holds: a Host field that is not valid, or that differs from
///   `:authority`; no `:authority` and no Host field in a request with the
///   scheme `http` or `https`; an authority without a port in a CONNECT
///   request ([RFC 9114 §4.3.1], [RFC 9114 §4.4]); a Content-Length field
///   that is not valid, in a request or a response ([RFC 9110 §8.6]); the
///   trailers do not have it checked, as the reader does not
///   ([`WriteRequestStreamError::Malformed`]).
///
/// The head is not checked against the size the peer allows with
/// SETTINGS_MAX_FIELD_SECTION_SIZE, which an endpoint SHOULD NOT exceed
/// ([RFC 9114 §4.2.2]); the octets of the DATA frames are not counted
/// against a Content-Length field of the head, and a response that has no
/// content (to a HEAD request, 204, 304) may be written with DATA frames:
/// what does not fit the Content-Length is malformed to the peer ([RFC 9114
/// §4.1.2]), and the rest is semantics of HTTP that the application keeps.
///
/// # Buffered DATA frames
///
/// [`data_frame_writer`](Self::data_frame_writer) lends a sink
/// ([`DataFrameWriter`]) that writes each payload lent to it as one DATA
/// frame, with the checks of [`write_data`](Self::write_data). The
/// application gives it to
/// [`UnitWriteBuffer::new`](nitori_io::adapters::UnitWriteBuffer::new) with
/// storage it owns, such as `[u8; N]`, whose length is the most a DATA frame
/// holds, and pins the buffer. The buffer copies what is written to it into
/// the storage, and writes the storage out as one DATA frame when it is full
/// and a write needs room, or when it is flushed and holds a byte; a flush of
/// an empty buffer writes no frame. It allocates nothing. Its writes and
/// flushes fail with [`WriteRequestStreamError`].
///
/// The bytes the buffer holds when it is dropped are not written: flush it
/// before. A buffer keeps its bytes when writing them out fails, and writes
/// them out again as a new frame on its next write or flush; the writer
/// refuses that frame with [`WriteRequestStreamError::Interrupted`] when the
/// failed one put out a part of itself, so that no frame follows the part
/// ([`WriteDataFrame`]). A buffer dropped while it was writing a frame out,
/// which a write or a flush that was dropped before it completed leaves,
/// abandons the writer as a dropped [`write_data`](Self::write_data) does
/// (see [Cancellation](#cancellation)). While the buffer lives it borrows the
/// writer; the frames written around it, by
/// [`write_frame`](Self::write_frame) and the others, follow the frames it
/// wrote out, in the order they were written.
///
/// # Malformed messages
///
/// The writer of a stream does not stop when the reader of the same stream
/// found the message of the peer malformed ([RFC 9114 §4.1.2]): that stops
/// reading only. What the application does then is its own: a server may
/// still write an error response ([RFC 9114 §4.1.2]), or
/// [`reset`](Self::reset) the stream.
///
/// # Dropping
///
/// Dropped before [`finish`](Self::finish), the writer resets the stream
/// with H3_REQUEST_CANCELLED: the message is not complete ([RFC 9114
/// §4.1.1]). [`reset`](Self::reset) does it with the code the application
/// chooses. A stream that a protocol part aborted for an HTTP datagram, and
/// whose writer has not carried the abort out, is reset with
/// H3_DATAGRAM_ERROR instead, by both ([RFC 9297 §2]).
///
/// # Cancellation
///
/// A [`write_headers`](Self::write_headers) or
/// [`write_data`](Self::write_data) dropped before it completed may have
/// written part of a frame, and so may a [`WriteDataFrame`] dropped before it
/// completed: the writer is abandoned, and its later writes and flushes fail
/// with [`WriteRequestStreamError::Interrupted`]. It resets the stream when it
/// is dropped.
///
/// [RFC 8441 §3]: https://www.rfc-editor.org/rfc/rfc8441.html#section-3
/// [RFC 9110 §8.6]: https://www.rfc-editor.org/rfc/rfc9110.html#section-8.6
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
/// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
/// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
/// [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
/// [RFC 9114 §4.2.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2.2
/// [RFC 9114 §4.3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3
/// [RFC 9114 §4.3.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.1
/// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
/// [RFC 9114 §4.5]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.5
/// [RFC 9220 §3]: https://www.rfc-editor.org/rfc/rfc9220.html#section-3
/// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
pub struct RequestStreamWriter<S: SharedConnection> {
    connection: ConnectionHandle<S>,
    id: StreamId,
    role: Role,
    /// The sending end of the stream, until the stream is given up.
    send: SendEnd<S>,
    checks: Checks,
    stage: Stage,
    /// Where the method of the request is noted: a client notes it for the
    /// reader of the response, and a server learns it from the reader of the
    /// request.
    method: Option<MethodSlot>,
    /// The final response status code taken by this writer (server only), if any.
    final_response: Option<iku_semantics::status::StatusCode>,
}

impl<S: SharedConnection> RequestStreamWriter<S> {
    /// The writer of the stream `send` is the sending end of, for an
    /// endpoint in `role`.
    ///
    /// `method` is shared with the reader of the same stream, if it is
    /// built with one: a client's writer notes the method of the request in
    /// it, and a server's writer reads it.
    pub(crate) fn new(
        shared: S,
        send: <LayerOf<S::Choices> as QuicLayer>::SendStream,
        role: Role,
        method: Option<MethodSlot>,
    ) -> Self {
        let id = send.stream_id();
        Self {
            send: SendEnd::new(send, &shared),
            connection: ConnectionHandle::new(shared),
            id,
            role,
            checks: Checks::new(role),
            stage: Stage::Head,
            method,
            final_response: None,
        }
    }

    /// The identifier of the request stream ([RFC 9114 §6.1]).
    ///
    /// [RFC 9114 §6.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.1
    pub const fn id(&self) -> StreamId {
        self.id
    }

    /// The connection handle of this request stream.
    pub const fn connection_handle(&self) -> &ConnectionHandle<S> {
        &self.connection
    }

    /// Whether the writer is past the head of its message: a server's
    /// writer wrote the final response, and a client's the head of the
    /// request. For a protocol part that acts only before. Not stable.
    #[doc(hidden)]
    pub fn past_head(&self) -> bool {
        self.stage != Stage::Head
    }

    /// The final response status code taken by this writer, if a server writer
    /// has already reached one. For extensions; not stable.
    #[doc(hidden)]
    pub const fn final_response_status(&self) -> Option<iku_semantics::status::StatusCode> {
        self.final_response
    }

    /// Whether the request of the stream is an extended CONNECT request
    /// ([RFC 9220 §3]), as far as the two ends of the stream know: `false`
    /// until a server's reader read the head of the request, or a client's
    /// writer wrote it. For a protocol part that serves only extended
    /// CONNECT requests. Not stable.
    ///
    /// [RFC 9220 §3]: https://www.rfc-editor.org/rfc/rfc9220.html#section-3
    #[doc(hidden)]
    pub fn request_is_extended_connect(&self) -> bool {
        self.method.as_ref().and_then(MethodSlot::get) == Some(MethodClass::ExtendedConnect)
    }

    /// Whether the stream was aborted because an HTTP datagram came for a
    /// request without datagram semantics ([RFC 9297 §2]), which only a
    /// protocol part that tracks the request streams does: the sending part
    /// is reset with H3_DATAGRAM_ERROR now, if it was not before, and the
    /// operation that asks fails.
    ///
    /// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
    fn aborted(&mut self) -> bool {
        if self.send.aborted() {
            return true;
        }
        let id = self.id;
        if ConnectionDriver::<S::Composition>::TRACKS
            && self
                .connection
                .shared()
                .with(|driver| driver.take_stream_abort(id, StreamSide::Send))
        {
            self.send.abort(hatate_wire_datagram::H3_DATAGRAM_ERROR);
            return true;
        }
        false
    }

    /// Writes one [`frame::Headers`] or [`frame::Data`] on this stream.
    ///
    /// The adapter selects the checks, encoding and error type. The input
    /// is consumed even on error. Pass a reference to keep the original
    /// headers available for a retry.
    ///
    /// # Errors
    ///
    /// See [`write_headers`](Self::write_headers) and
    /// [`write_data`](Self::write_data). Rejection by the frame checks
    /// leaves the writer ready to accept a different frame.
    pub async fn write_frame<F: frame::WriteFrame<S>>(&mut self, frame: F) -> Result<(), F::Error> {
        frame.write_to(self).await
    }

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

    async fn send_headers<H: frame::IntoHeaders>(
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

    /// Writes one DATA frame ([RFC 9114 §7.2.1]). Pass bytes directly, for
    /// example `write_data(bytes)` for a slice, array, `Vec<u8>`, `Bytes` or
    /// `BytesMut`. An existing access passes through unchanged. For a source,
    /// choose how to read it with [`Chunks`](nitori_codec::payload::Chunks),
    /// [`Fill`](nitori_codec::payload::Fill) or
    /// [`Buffered`](nitori_codec::payload::Buffered).
    ///
    /// As with `write_frame(frame::Data(payload))`, [`IntoReceiverAccess`]
    /// consumes the payload before the writer checks the message order.
    /// After the checks, the writer waits for the access's exact remaining
    /// length and uses it as the frame length. For an encodable value with
    /// [`KnownLen`](nitori_io::KnownLen), pass
    /// [`DirectAccess(value)`](nitori_call::DirectAccess) to use its encoded
    /// length.
    ///
    /// The writer does not count the octets against a Content-Length field
    /// of the head, nor refuse DATA in a response that has no content (to a
    /// HEAD request, 204, 304): keeping to both is the application's
    /// ([RFC 9114 §4.1.2], [RFC 9110 §9.3.2]).
    ///
    /// # Errors
    ///
    /// [`WriteRequestStreamError`], as for
    /// [`write_headers`](Self::write_headers). If the length query fails,
    /// the writer has written no bytes and can be used again. A failure
    /// while writing the payload cuts the frame short and abandons the writer.
    ///
    /// [RFC 9110 §9.3.2]: https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.2
    /// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
    ///
    /// [RFC 9114 §7.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.1
    pub async fn write_data<P, O, E>(
        &mut self,
        payload: P,
    ) -> Result<
        (),
        WriteRequestStreamError<
            SendError<LayerOf<S::Choices>>,
            <<P::Access as ReceiverAccess>::Family as AtEnd>::RemainderError,
            E,
        >,
    >
    where
        P: IntoReceiverAccess,
        P::Access: ReceiverAccess<Family: ExactLen<Length: Widen<u64>>>,
        for<'s, 'a> P::Access: EncodeInto<DataPayloadSink<'s, 'a, S>, Output = O, Error = E>,
    {
        self.write_frame(frame::Data(payload)).await
    }

    async fn send_data<P, O, E>(
        &mut self,
        payload: P,
    ) -> Result<
        (),
        WriteRequestStreamError<
            SendError<LayerOf<S::Choices>>,
            <P::AccessFamily as AtEnd>::RemainderError,
            E,
        >,
    >
    where
        P: ProvideAccess<AccessFamily: ExactLen<Length: Widen<u64>>>,
        for<'s, 'a> P: EncodeInto<DataPayloadSink<'s, 'a, S>, Output = O, Error = E>,
    {
        if self.aborted() {
            return Err(WriteRequestStreamError::DatagramWithoutSemantics);
        }
        if self.send.abandoned() {
            return Err(WriteRequestStreamError::Interrupted);
        }
        if let Some(ended) = crate::message::connection_ended(self.connection.shared()) {
            return Err(ended.into());
        }
        self.checks.data(self.stage)?;
        let frame = Frame::new_async(Http3FrameType::Data, payload)
            .await
            .map_err(|error| match error {
                NewFrameError::Length { source } => {
                    WriteRequestStreamError::PayloadLengthUnknown { source }
                }
                NewFrameError::TooLong { length } => {
                    WriteRequestStreamError::PayloadTooLong { length }
                }
                // invariant: DATA is a type of HTTP/3, not of HTTP/2.
                NewFrameError::Http2Type { .. } => {
                    unreachable!("DATA is not a frame type of HTTP/2")
                }
            })?;
        let stream = self.send.begin().map_err(|failure| {
            failure.into_error::<_, WriteRequestStreamError<_, _, E>>(self.connection.shared())
        })?;
        match stream.encode_unpin(frame).await {
            Ok(_) => {
                self.send.complete();
                Ok(())
            }
            Err(EncodeFrameError::Type { source } | EncodeFrameError::Length { source }) => {
                // The stream cannot be written any more.
                self.send.complete();
                Err(var_int_failure(source)
                    .into_error::<_, WriteRequestStreamError<_, _, E>>(self.connection.shared()))
            }
            Err(EncodeFrameError::ShortPayload { source }) => {
                Err(WriteRequestStreamError::PayloadLength { source })
            }
            Err(EncodeFrameError::Payload { source }) => {
                Err(WriteRequestStreamError::Payload { source })
            }
        }
    }

    /// Ends the message: the stream is finished, and the peer reads it to its
    /// end ([RFC 9114 §4.1]).
    ///
    /// It is synchronous for now, as [`SendStream::finish`] is: it returns
    /// once the transport has taken the end of the stream, and not when the
    /// peer has read it.
    ///
    /// # Errors
    ///
    /// [`FinishRequestStreamError`]: the message is not complete, which is
    /// the case for a client that wrote no request head and a server that
    /// wrote no final response ([RFC 9114 §4.1]), the stream cannot be
    /// written, or the writer was abandoned. The stream is then reset with
    /// H3_REQUEST_CANCELLED. Or the stream was aborted for an HTTP datagram
    /// ([`FinishRequestStreamError::DatagramWithoutSemantics`]), and is
    /// reset with H3_DATAGRAM_ERROR.
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    pub fn finish(
        mut self,
    ) -> Result<(), FinishRequestStreamError<SendError<LayerOf<S::Choices>>>> {
        if self.aborted() {
            return Err(FinishRequestStreamError::DatagramWithoutSemantics);
        }
        let Self {
            connection,
            send,
            stage,
            ..
        } = self;
        if send.abandoned() {
            return Err(FinishRequestStreamError::Interrupted);
        }
        if stage == Stage::Head {
            return Err(FinishRequestStreamError::Incomplete);
        }
        if let Some(ended) = crate::message::connection_ended(connection.shared()) {
            return Err(ended.into());
        }
        send.finish()
            .map_err(|failure| failure.into_error(connection.shared()))
    }

    /// Abandons the sending end of the stream with `code` ([RFC 9000 §3.5]),
    /// or with H3_DATAGRAM_ERROR when a protocol part aborted the stream for
    /// an HTTP datagram ([RFC 9297 §2]).
    ///
    /// [RFC 9000 §3.5]: https://www.rfc-editor.org/rfc/rfc9000.html#section-3.5
    /// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
    pub fn reset(mut self, code: ErrorCode) {
        // An aborted end is reset already, and is not reset again.
        self.aborted();
        self.send.reset(code);
    }

    /// Gives the sending end up as it is, which the connection no longer
    /// checks: the rest is written to it as raw bytes, with the frames, and
    /// finished or reset by whoever holds it. The stream is not reset when
    /// it is dropped.
    ///
    /// A writer that was abandoned gives the stream up inside a frame. A
    /// stream that a protocol part aborted for an HTTP datagram is given up
    /// reset with H3_DATAGRAM_ERROR ([RFC 9297 §2]).
    ///
    /// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
    pub fn into_send_stream(mut self) -> <LayerOf<S::Choices> as QuicLayer>::SendStream {
        self.aborted();
        self.send
            .into_stream()
            // invariant: the stream is taken by the methods that consume the
            // writer, and this is another one.
            .expect("a writer that is not consumed has its stream")
    }
}
