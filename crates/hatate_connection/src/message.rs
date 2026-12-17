//! What the ends of a message on a request stream have in common: writing
//! frames to the sending end, reading a field section out of a HEADERS frame,
//! and what a head written to the peer may hold.
use bytes::BytesMut;
use core::future::poll_fn;
use hatate_wire::error_code::{ErrorCode, ErrorCodeOf};
use nitori_call::ReceiverAccess;
use nitori_codec::DecodeOn;
use nitori_io::{
    Read,
    calls::{ReadToEndError, ReadToEndExt as _},
};

use crate::{
    ConnectionDriver, LayerOf, SharedConnection,
    error::{ConnectionEnd, ConnectionEndedError, StreamWriteError},
    head::{DecodeHeadError, Decoded},
    protocol::StreamSide,
    qpack_table::{DecodeFailure, DecoderTable},
    quic::{QuicLayer, SendError, SendStream, StreamId},
};

/// Why writing to a sending end failed: `W` is the failure of the layer's
/// sending end ([`SendError`]).
#[derive(Debug)]
pub(crate) enum SendFailure<W> {
    /// An earlier write was dropped before it completed: the end is in the
    /// middle of a frame and is abandoned.
    Abandoned,
    /// The stream cannot be written any more: the peer stopped it, or the
    /// layer ended.
    Stream(W),
}

/// The sending end of a request stream, until it is finished or reset: what
/// is written to it, and what becomes of it when it is dropped.
///
/// A write that is dropped before it completes may have written part of a
/// frame, so the end is abandoned: later writes fail with
/// [`SendFailure::Abandoned`]. An end dropped neither finished nor reset is
/// reset with H3_REQUEST_CANCELLED ([RFC 9114 §4.1.1]), or with
/// H3_DATAGRAM_ERROR when a protocol part aborted the stream for an HTTP
/// datagram and the abort was not carried out yet ([RFC 9297 §2]). Dropped,
/// it tells the protocol parts that the sending side closed, whatever became
/// of the stream ([`CloseSendSideOnDrop`]).
///
/// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
/// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
pub(crate) struct SendEnd<S: SharedConnection> {
    stream: Option<<LayerOf<S::Choices> as QuicLayer>::SendStream>,
    state: SendEndState,
    /// Dropped after the stream, which the end resets first if it has it.
    side: CloseSendSideOnDrop<S>,
}

/// Where the writes of a [`SendEnd`] are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SendEndState {
    /// No write is under way.
    Ready,
    /// A write was begun and has not completed.
    Busy,
    /// The stream was reset for a protocol part ([`SendEnd::abort`]): it is
    /// written no more, and not reset again.
    Aborted,
}

/// How the connection ended, if it did, as the error of an operation that
/// read or wrote a stream that failed: the stream failed because of that.
pub(crate) fn connection_ended<S: SharedConnection>(shared: &S) -> Option<ConnectionEndedError> {
    shared
        .with(|driver| driver.end_mut().cloned())
        .map(|end| ConnectionEndedError { end })
}

/// An error of an operation on a writer that has the variant for a write that
/// was dropped before it completed: the one definition of that failure.
pub(crate) trait Interrupted {
    /// The error of an operation on a writer abandoned by an earlier write.
    fn interrupted() -> Self;
}

impl<W> SendFailure<W> {
    /// The error of an operation that wrote, which says the connection ended
    /// if it did: the stream could not be written because of that. If it did
    /// not, the failure of the layer is the source.
    pub(crate) fn into_error<S, E>(self, shared: &S) -> E
    where
        S: SharedConnection,
        E: From<ConnectionEndedError> + From<StreamWriteError<W>> + Interrupted,
    {
        match self {
            Self::Abandoned => E::interrupted(),
            Self::Stream(source) => match connection_ended(shared) {
                Some(ended) => ended.into(),
                None => StreamWriteError { source }.into(),
            },
        }
    }
}

/// The sending end of the layer of the connection `S`.
type SendStreamOf<S> = <LayerOf<<S as SharedConnection>::Choices> as QuicLayer>::SendStream;

/// The failure of writing to the sending end of the layer of the connection
/// `S`.
type SendErrorOf<S> = SendError<LayerOf<<S as SharedConnection>::Choices>>;

impl<S: SharedConnection> SendEnd<S> {
    /// The end of `stream`, a request stream of the connection `shared`.
    pub(crate) fn new(stream: SendStreamOf<S>, shared: &S) -> Self {
        let side = CloseSendSideOnDrop::new(shared, stream.stream_id());
        Self {
            stream: Some(stream),
            state: SendEndState::Ready,
            side,
        }
    }

    /// Begins a write: the end is busy until [`complete`](Self::complete) says
    /// the write left no frame half written. A write that is dropped, or that fails inside a frame,
    /// leaves it busy, which abandons the end.
    ///
    /// The writer asks whether the end was [`aborted`](Self::aborted) before
    /// it begins: an aborted end fails as one that is abandoned, which writes
    /// no more either.
    pub(crate) fn begin(&mut self) -> Result<&mut SendStreamOf<S>, SendFailure<SendErrorOf<S>>> {
        if self.state != SendEndState::Ready {
            return Err(SendFailure::Abandoned);
        }
        let stream = self
            .stream
            .as_mut()
            // invariant: the stream is taken by the methods that consume the
            // end, and this is another one.
            .expect("an end that is not consumed has its stream");
        self.state = SendEndState::Busy;
        Ok(stream)
    }

    /// The stream, to write on a write begun with [`begin`](Self::begin) that
    /// has not completed: `None` when no write is under way.
    pub(crate) fn begun(&mut self) -> Option<&mut SendStreamOf<S>> {
        if self.state != SendEndState::Busy {
            return None;
        }
        self.stream.as_mut()
    }

    /// Whether a write was dropped before it completed, or failed inside a
    /// frame: the end writes no more.
    pub(crate) fn abandoned(&self) -> bool {
        self.state == SendEndState::Busy
    }

    /// Whether the stream was reset for a protocol part
    /// ([`abort`](Self::abort)): the end writes no more.
    pub(crate) fn aborted(&self) -> bool {
        self.state == SendEndState::Aborted
    }

    /// The write begun with [`begin`](Self::begin) is over, and no frame is
    /// half written.
    pub(crate) fn complete(&mut self) {
        if self.state == SendEndState::Busy {
            self.state = SendEndState::Ready;
        }
    }

    /// Resets the stream with `code` for a protocol part that aborts it,
    /// while the writer that holds the end is not consumed: the end writes
    /// no more, and the stream is not reset again. A write that was under
    /// way is abandoned with it.
    pub(crate) fn abort(&mut self, code: ErrorCode) {
        if self.state == SendEndState::Aborted {
            return;
        }
        self.state = SendEndState::Aborted;
        if let Some(stream) = self.stream.as_mut() {
            stream.reset(code);
        }
    }

    /// Gives the stream up as it is, which is no longer the end's to reset
    /// when it is dropped: `None` if it was finished or reset.
    pub(crate) fn into_stream(mut self) -> Option<SendStreamOf<S>> {
        self.stream.take()
    }

    /// Ends what is written: the message is complete.
    pub(crate) fn finish(mut self) -> Result<(), SendFailure<SendErrorOf<S>>> {
        if self.state != SendEndState::Ready {
            return Err(SendFailure::Abandoned);
        }
        let stream = self
            .stream
            .as_mut()
            // invariant: the stream is taken by the methods that consume the
            // end, and this is one of them.
            .expect("an end that is not consumed has its stream");
        match stream.finish() {
            Ok(()) => {
                self.stream = None;
                Ok(())
            }
            // The stream is dropped reset.
            Err(source) => Err(SendFailure::Stream(source)),
        }
    }

    /// Abandons the stream with `code`, unless it was reset already
    /// ([`abort`](Self::abort)).
    pub(crate) fn reset(mut self, code: ErrorCode) {
        if let Some(mut stream) = self.stream.take()
            && self.state != SendEndState::Aborted
        {
            stream.reset(code);
        }
    }
}

impl<S: SharedConnection> Drop for SendEnd<S> {
    fn drop(&mut self) {
        if let Some(stream) = self.stream.as_mut()
            && self.state != SendEndState::Aborted
        {
            // An abort for an HTTP datagram that was not carried out is
            // carried out with its own code ([RFC 9297 §2]).
            //
            // [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
            let code = if self.side.take_abort() {
                hatate_wire_datagram::H3_DATAGRAM_ERROR
            } else {
                ErrorCode::H3_REQUEST_CANCELLED
            };
            stream.reset(code);
        }
    }
}

/// Tells the protocol parts that track request streams that the sending
/// side of a stream closed, and that the writer of the stream is released,
/// when it is dropped
/// ([`TrackRequestStreams::side_closed`](crate::protocol::TrackRequestStreams::side_closed),
/// [`TrackRequestStreams::released`](crate::protocol::TrackRequestStreams::released)):
/// the sending end of the stream holds one, and drops it with itself, which
/// the writer does when it is dropped, or when a method that consumes it is
/// done with it, whatever the method did to the stream. It holds the
/// connection only when a part tracks.
pub(crate) struct CloseSendSideOnDrop<S: SharedConnection> {
    shared: Option<S>,
    stream: StreamId,
}

impl<S: SharedConnection> CloseSendSideOnDrop<S> {
    /// For the sending side of the request stream `stream`, which is open.
    pub(crate) fn new(shared: &S, stream: StreamId) -> Self {
        Self {
            shared: ConnectionDriver::<S::Composition>::TRACKS.then(|| shared.clone()),
            stream,
        }
    }

    /// Whether a protocol part aborted the sending side for its writer to
    /// carry out
    /// ([`TrackRequestStreams::take_abort`](crate::protocol::TrackRequestStreams::take_abort)):
    /// the side is closed by it.
    fn take_abort(&self) -> bool {
        let stream = self.stream;
        self.shared.as_ref().is_some_and(|shared| {
            shared.with(|driver| driver.take_stream_abort(stream, StreamSide::Send))
        })
    }
}

impl<S: SharedConnection> Drop for CloseSendSideOnDrop<S> {
    fn drop(&mut self) {
        if let Some(shared) = self.shared.take() {
            let stream = self.stream;
            shared.with(|driver| {
                driver.request_side_closed(stream, StreamSide::Send);
                driver.request_released(stream, StreamSide::Send);
            });
        }
    }
}

/// The bytes of a field section: what is left of the payload of a HEADERS
/// frame.
pub(crate) struct FieldSectionBytes(pub(crate) BytesMut);

/// Why the bytes of a field section could not be read.
#[derive(Debug)]
pub(crate) struct FieldSectionBytesError<E>(pub(crate) ReadToEndError<E>);

/// The code of the failure of the payload, which is the failure of the
/// connection when the stream ended inside the frame ([RFC 9114 §7.1]).
///
/// [RFC 9114 §7.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
impl<E: ErrorCodeOf<ErrorCode>> ErrorCodeOf<ErrorCode> for FieldSectionBytesError<E> {
    fn error_code(&self) -> Option<ErrorCode> {
        self.0.host_error().and_then(ErrorCodeOf::error_code)
    }
}

impl<'x, S> DecodeOn<&'x mut S> for FieldSectionBytes
where
    S: ReceiverAccess<Family: Read<Metadata = ()>>,
{
    type Error = FieldSectionBytesError<<S::Family as Read>::Error>;

    type DecodingOn = impl Future<Output = Result<Self, Self::Error>>;
    fn decode_on(io: &'x mut S) -> Self::DecodingOn {
        async move {
            let mut bytes = BytesMut::new();
            io.read_to_end(&mut bytes)
                .await
                .map_err(FieldSectionBytesError)?;
            Ok(Self(bytes))
        }
    }
}

/// The largest field section this endpoint takes, as the decoders count it.
pub(crate) fn maximum_section_size() -> usize {
    usize::try_from(crate::MAXIMUM_FIELD_SECTION_SIZE).unwrap_or(usize::MAX)
}

/// The longest payload of a HEADERS frame this endpoint reads, as the
/// payloads of frames count it.
pub(crate) fn maximum_payload_length() -> u64 {
    u64::from(crate::MAXIMUM_FIELD_SECTION_PAYLOAD)
}

/// Reads a field section of the request stream `stream` with `decode` against
/// the decoder's dynamic table, for a reader of the application: it waits
/// while the table lacks the entries the section requires ([RFC 9204
/// §2.2.1]), and the section is acknowledged once it is read ([RFC 9204
/// §4.4.1]).
///
/// `decode` is called again, from the start of the section, each time the
/// table has received more.
///
/// # Errors
///
/// How the connection ended, if it did before the section was read; or why
/// the section could not be.
///
/// [RFC 9204 §2.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.1
/// [RFC 9204 §4.4.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.1
pub(crate) async fn decode_section<S: SharedConnection, T>(
    shared: &S,
    stream: StreamId,
    decode: impl Fn(&DecoderTable, bool) -> Result<Decoded<T>, DecodeHeadError>,
) -> Result<Result<T, DecodeFailure>, ConnectionEnd> {
    poll_fn(|cx| {
        shared.with(|driver| {
            let advertised = driver.connect_advertised();
            driver.poll_decode_section(cx, stream, |table| decode(table, advertised))
        })
    })
    .await
}

/// Tells the peer's QPACK encoder that this endpoint stopped reading a
/// request stream, or that the peer reset it ([RFC 9204 §2.2.2.2], [RFC 9204
/// §4.4.2]): the reader of the stream holds one until the stream ended, or the
/// connection is failing. The reader tells it with [`cancel_now`] when it
/// gives up reading; a reader that is dropped without that tells it when it
/// drops this. It also removes the stream from the blocked ones.
///
/// With that, and when the stream ended ([`ended`]), it tells the protocol
/// parts that track request streams that the receiving side of the stream
/// closed
/// ([`TrackRequestStreams::side_closed`](crate::protocol::TrackRequestStreams::side_closed)).
/// When it is dropped, which the reader does when it is dropped or given
/// up, it tells them that the reader is released
/// ([`TrackRequestStreams::released`](crate::protocol::TrackRequestStreams::released)),
/// even when the connection fails.
///
/// [`cancel_now`]: Self::cancel_now
/// [`ended`]: Self::ended
///
/// [RFC 9204 §2.2.2.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.2.2
/// [RFC 9204 §4.4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.2
pub(crate) struct CancelOnDrop<S: SharedConnection> {
    shared: S,
    stream: StreamId,
    /// Whether dropping it tells the encoder.
    armed: bool,
}

impl<S: SharedConnection> CancelOnDrop<S> {
    /// For the request stream `stream`, whose reading is yet to be done.
    pub(crate) const fn new(shared: S, stream: StreamId) -> Self {
        Self {
            shared,
            stream,
            armed: true,
        }
    }

    /// The connection fails: dropping this tells the encoder nothing, nor
    /// that the receiving side closed.
    pub(crate) const fn disarm(&mut self) {
        self.armed = false;
    }

    /// The stream was read to its end: the encoder is told nothing, and the
    /// protocol parts are told that the receiving side closed. Dropping this
    /// tells nothing more.
    pub(crate) fn ended(&mut self) {
        if self.armed {
            self.armed = false;
            if ConnectionDriver::<S::Composition>::TRACKS {
                let stream = self.stream;
                self.shared
                    .with(|driver| driver.request_side_closed(stream, StreamSide::Receive));
            }
        }
    }

    /// The reading of the stream is given up now, though the reader is not
    /// dropped yet: tells the encoder, and removes the stream from the
    /// blocked ones, and tells the protocol parts that the receiving side
    /// closed. Dropping this tells nothing more.
    pub(crate) fn cancel_now(&mut self) {
        if self.armed {
            self.armed = false;
            let stream = self.stream;
            self.shared.with(|driver| {
                driver.cancel_stream(stream);
                driver.request_side_closed(stream, StreamSide::Receive);
            });
        }
    }
}

impl<S: SharedConnection> Drop for CancelOnDrop<S> {
    fn drop(&mut self) {
        let cancel = core::mem::replace(&mut self.armed, false);
        if cancel || ConnectionDriver::<S::Composition>::TRACKS {
            let stream = self.stream;
            self.shared.with(|driver| {
                if cancel {
                    driver.cancel_stream(stream);
                    driver.request_side_closed(stream, StreamSide::Receive);
                }
                driver.request_released(stream, StreamSide::Receive);
            });
        }
    }
}
