//! What the capsules of the CONNECT stream say, as the session reads them
//! ([`Session::next_event`], [`SessionEvent`]).
use core::{fmt, pin::Pin, str::Utf8Error};

use hatate_connection::{DataStream, DataStreamReader, ReadRequestStreamError};
use hatate_wire::error_code::ErrorCode;
use hatate_wire_web_transport::WT_SESSION_GONE;
use iku_capsule::{
    CapsuleHeader, ReadCapsuleHeaderError, ReadCapsuleHeaderHostExt as _, SkipCapsuleValueError,
    SkipCapsuleValueHostExt as _,
};
use iku_web_transport::{
    ApplicationErrorMessage, ApplicationErrorMessageTooLongError, CloseSession, CloseSessionHeader,
    CloseSessionHeaderError, DrainSession, ReadCloseSessionError, ReadCloseSessionHostExt as _,
    WebTransportCapsuleType,
};
use nitori_call::{Receiver, ReceiverFamily};
#[cfg(doc)]
use nitori_io::prelude::*;
use nitori_io::{
    adapters::ReadLimit,
    calls::{ReadBeError, ReadExactError},
};
use sakuya_var_int::stream::ReadVarIntError;
use snafu::{ResultExt as _, Snafu};

use super::{ConnectWriter, InactiveSessionError, Reading, ReceiveErrorOf, Session, terminate};
use crate::connection::WebTransportConnection;

/// What the capsules of the CONNECT stream of an established [`Session`]
/// say ([`Session::next_event`]).
pub enum SessionEvent<'a, S: WebTransportConnection> {
    /// The peer closed the session ([draft §6]): with a WT_CLOSE_SESSION
    /// capsule, whose code and message this is, or by finishing the CONNECT
    /// stream after a whole capsule, which is the same as a WT_CLOSE_SESSION
    /// capsule with the code 0 and an empty message.
    ///
    /// The session is terminated as soon as it read the capsule: it does not
    /// wait for the peer to finish the stream, and it reads nothing more from
    /// it. The session finished its side of the stream in response (a stream
    /// that the peer stopped is reset instead), and, after a
    /// WT_CLOSE_SESSION capsule, stopped the peer from sending on the stream
    /// with WT_SESSION_GONE.
    ///
    /// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
    #[doc(alias = "WT_CLOSE_SESSION")]
    Closed(CloseSession),
    /// The peer sent a WT_DRAIN_SESSION capsule ([draft §4.7]): it asks the
    /// application to end the session as soon as it can. The session goes
    /// on as before.
    ///
    /// [draft §4.7]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-4.7
    #[doc(alias = "WT_DRAIN_SESSION")]
    DrainRequested,
    /// A capsule came that the session does not interpret: one of a type of
    /// [`WebTransportCapsuleType`] other than WT_CLOSE_SESSION,
    /// WT_DRAIN_SESSION and those of flow control, or of a type that is not
    /// one. The application reads its value, or leaves it
    /// ([`UninterpretedCapsule`]).
    ///
    /// The capsules of flow control (WT_MAX_DATA, WT_MAX_STREAM_DATA,
    /// WT_MAX_STREAMS, WT_DATA_BLOCKED, WT_STREAM_DATA_BLOCKED and
    /// WT_STREAMS_BLOCKED) are not given: the session does not enable flow
    /// control, and an endpoint without it ignores them ([draft §5.1]).
    ///
    /// [draft §5.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.1
    UninterpretedCapsuleReceived(UninterpretedCapsule<'a, S>),
}

/// A capsule that a [`Session`] does not interpret, given to the
/// application with its header and its value
/// ([`SessionEvent::UninterpretedCapsuleReceived`]).
///
/// An endpoint drops a capsule of a type it does not know ([RFC 9297 §3.2]);
/// the application may know it, or may drop it too. What it leaves of the
/// value is skipped when the session reads the next event.
///
/// [RFC 9297 §3.2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-3.2
pub struct UninterpretedCapsule<'a, S: WebTransportConnection> {
    /// The header: the type of the capsule, and the length of its value.
    pub header: CapsuleHeader,
    /// The value, borrowed from the session.
    pub value: CapsuleValue<'a, S>,
}

/// The value of an [`UninterpretedCapsule`]: the data stream of the CONNECT
/// stream, held to the length of the value.
///
/// It is a receiver of `nitori_io`, which gives [`Read`], [`ReadChunk`],
/// [`Skip`] and [`AtEnd`], and reads as at its end at the end of the value;
/// it is read with the extension traits of `nitori_io` that take a receiver
/// (such as `ReadChunkHostExt::read_chunk_unpin`). Its errors are
/// [`ReadRequestStreamError`]. What it reads is counted by the session,
/// across reads that are dropped too, so the session skips what is left of
/// the value and no more.
pub struct CapsuleValue<'a, S: WebTransportConnection>(ValueLimit<'a, S>);

/// The data stream held to what is left of a value, counted in the session.
type ValueLimit<'a, S> = ReadLimit<DataStream<'a, S>, u64, &'a mut u64>;

impl<'a, S: WebTransportConnection> Receiver for CapsuleValue<'a, S> {
    type Family = <ValueLimit<'a, S> as Receiver>::Family;

    fn view<'v>(self: Pin<&'v mut Self>) -> <Self::Family as ReceiverFamily>::ReceiverView<'v>
    where
        Self::Family: 'v,
    {
        Pin::new(&mut self.get_mut().0).view()
    }
}

impl<S: WebTransportConnection> fmt::Debug for CapsuleValue<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapsuleValue")
            .field("unread", self.0.quota())
            .finish_non_exhaustive()
    }
}

impl<S: WebTransportConnection> fmt::Debug for UninterpretedCapsule<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UninterpretedCapsule")
            .field("header", &self.header)
            .field("value", &self.value)
            .finish()
    }
}

impl<S: WebTransportConnection> fmt::Debug for SessionEvent<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed(close) => f.debug_tuple("Closed").field(close).finish(),
            Self::DrainRequested => f.write_str("DrainRequested"),
            Self::UninterpretedCapsuleReceived(capsule) => f
                .debug_tuple("UninterpretedCapsuleReceived")
                .field(capsule)
                .finish(),
        }
    }
}

/// Why [`Session::next_event`] gave no event. `E` is the failure of the
/// layer's receiving end of the CONNECT stream.
///
/// A variant that says the session reset the stream: the session reset its
/// side of the CONNECT stream and stopped the peer from sending on it, with
/// H3_MESSAGE_ERROR ([draft §6], RFC 9297 §3.3), and is terminated.
///
/// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum NextEventError<E> {
    /// The session is not established, or was terminated.
    #[snafu(display("the session reads no capsules"))]
    Inactive {
        /// Which.
        source: InactiveSessionError,
    },
    /// An earlier read of an event was dropped in the middle of a capsule
    /// header or of the value of a WT_CLOSE_SESSION capsule, whose bytes it
    /// took: the session does not read on from there, and reads no more
    /// events. It may still be closed.
    #[snafu(display("an earlier read of an event was dropped before it completed"))]
    Interrupted,
    /// Reading the data stream of the CONNECT stream failed, as
    /// [`DataStreamReader`] fails, the peer resetting the stream included:
    /// the session reset its side of the stream with WT_SESSION_GONE, and
    /// is terminated.
    #[snafu(display("could not read the CONNECT stream"))]
    Read {
        /// Why.
        source: ReadRequestStreamError<E>,
    },
    /// The CONNECT stream ended inside a capsule ([RFC 9297 §3.3]): the
    /// session reset the stream.
    ///
    /// [RFC 9297 §3.3]: https://www.rfc-editor.org/rfc/rfc9297.html#section-3.3
    #[snafu(display("the CONNECT stream ended inside a capsule"))]
    Truncated,
    /// A WT_CLOSE_SESSION capsule is shorter than its Application Error
    /// Code: the session reset the stream.
    #[snafu(display("a WT_CLOSE_SESSION capsule is shorter than its application error code"))]
    CloseSessionTooShort,
    /// The Application Error Message of a WT_CLOSE_SESSION capsule is
    /// longer than 1024 bytes ([draft §6]): the session reset the stream.
    ///
    /// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
    #[snafu(display("the application error message of a WT_CLOSE_SESSION capsule is too long"))]
    CloseMessageTooLong {
        /// How long it is.
        source: ApplicationErrorMessageTooLongError,
    },
    /// The Application Error Message of a WT_CLOSE_SESSION capsule is not
    /// UTF-8 ([draft §6]): the session reset the stream.
    ///
    /// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
    #[snafu(display("the application error message of a WT_CLOSE_SESSION capsule is not UTF-8"))]
    CloseMessageNotUtf8 {
        /// Where the text stops being UTF-8.
        source: Utf8Error,
    },
    /// A WT_DRAIN_SESSION capsule has a value ([draft §4.7]): the session
    /// reset the stream.
    ///
    /// [draft §4.7]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-4.7
    #[snafu(display("a WT_DRAIN_SESSION capsule is not empty"))]
    DrainSessionNotEmpty,
}

/// How reading a capsule failed, before the session acts on it.
enum Failure<E> {
    /// The data stream failed.
    Read(ReadRequestStreamError<E>),
    /// The capsule is malformed or ends the session wrongly: the stream is
    /// reset with H3_MESSAGE_ERROR.
    Malformed(NextEventError<E>),
}

impl<E> Failure<E> {
    fn truncated() -> Self {
        Self::Malformed(NextEventError::Truncated)
    }
}

impl<E> From<ReadVarIntError<ReadRequestStreamError<E>>> for Failure<E> {
    fn from(error: ReadVarIntError<ReadRequestStreamError<E>>) -> Self {
        match error {
            ReadVarIntError::Incomplete { .. } => Self::truncated(),
            ReadVarIntError::Receiver { source, .. } => Self::Read(source),
        }
    }
}

impl<E> From<ReadCapsuleHeaderError<ReadRequestStreamError<E>>> for Failure<E> {
    fn from(error: ReadCapsuleHeaderError<ReadRequestStreamError<E>>) -> Self {
        match error {
            ReadCapsuleHeaderError::Type { source } | ReadCapsuleHeaderError::Length { source } => {
                source.into()
            }
        }
    }
}

impl<E> From<SkipCapsuleValueError<ReadRequestStreamError<E>>> for Failure<E> {
    fn from(error: SkipCapsuleValueError<ReadRequestStreamError<E>>) -> Self {
        match error {
            SkipCapsuleValueError::Incomplete { .. } => Self::truncated(),
            SkipCapsuleValueError::Receiver { source, .. } => Self::Read(source),
        }
    }
}

impl<E> From<ReadCloseSessionError<ReadRequestStreamError<E>>> for Failure<E> {
    fn from(error: ReadCloseSessionError<ReadRequestStreamError<E>>) -> Self {
        match error {
            ReadCloseSessionError::Code {
                source: ReadBeError::Incomplete { .. },
            }
            | ReadCloseSessionError::Message {
                source: ReadExactError::Incomplete { .. },
            } => Self::truncated(),
            // The message is read into a vector, which grows to hold it.
            ReadCloseSessionError::Message {
                source: ReadExactError::InsufficientCapacity { .. },
            } => unreachable!("a vector holds every message"),
            ReadCloseSessionError::Code {
                source: ReadBeError::Receiver { source, .. },
            }
            | ReadCloseSessionError::Message {
                source: ReadExactError::Receiver { source, .. },
            } => Self::Read(source),
            ReadCloseSessionError::MessageNotUtf8 { source } => {
                Self::Malformed(NextEventError::CloseMessageNotUtf8 { source })
            }
        }
    }
}

/// The parts of a session that reading an event uses.
struct Parts<'a, S: WebTransportConnection> {
    reader: Pin<&'a mut DataStreamReader<S>>,
    writer: &'a mut ConnectWriter<S>,
    reading: &'a mut Reading,
}

impl<'a, S: WebTransportConnection> Parts<'a, S> {
    /// The session acts on `failure`, and gives the error it is.
    fn fail(&mut self, failure: Failure<ReceiveErrorOf<S>>) -> NextEventError<ReceiveErrorOf<S>> {
        match failure {
            Failure::Read(source) => {
                self.writer.reset(WT_SESSION_GONE);
                terminate(self.reading, &self.reader);
                NextEventError::Read { source }
            }
            Failure::Malformed(error) => {
                self.reader
                    .as_mut()
                    .stop_sending(ErrorCode::H3_MESSAGE_ERROR);
                self.writer.reset(ErrorCode::H3_MESSAGE_ERROR);
                terminate(self.reading, &self.reader);
                error
            }
        }
    }

    /// The peer ended the session with `close`: the session finishes its
    /// side of the stream in response ([draft §6]), and is terminated.
    ///
    /// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
    fn closed(&mut self, close: CloseSession) -> SessionEvent<'a, S> {
        // A stream that the peer stopped is not finished, and the writer
        // resets it instead: either is a response.
        let _ = self.writer.finish();
        terminate(self.reading, &self.reader);
        SessionEvent::Closed(close)
    }

    /// The peer sent a WT_CLOSE_SESSION capsule with `close`: the session
    /// is terminated without waiting for the end of the stream, finishes its
    /// side of the stream in response, and stops the peer from sending on it
    /// ([draft §6]).
    ///
    /// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
    fn closed_by_capsule(&mut self, close: CloseSession) -> SessionEvent<'a, S> {
        self.reader.as_mut().stop_sending(WT_SESSION_GONE);
        self.closed(close)
    }

    /// Skips what is left of the value of the last capsule given to the
    /// application, if anything is.
    async fn skip_value(&mut self) -> Result<(), Failure<ReceiveErrorOf<S>>> {
        let Reading::Value { left } = &mut *self.reading else {
            return Ok(());
        };
        if *left > 0 {
            let length = *left;
            ReadLimit::borrowing(self.reader.as_mut().data_stream(), left)
                .skip_capsule_value_unpin(length)
                .await?;
        }
        *self.reading = Reading::NEXT_HEADER;
        Ok(())
    }

    /// Reads the value of the peer's WT_CLOSE_SESSION capsule with `header`,
    /// and gives the event.
    async fn close_value(
        &mut self,
        header: CloseSessionHeader,
    ) -> Result<SessionEvent<'a, S>, NextEventError<ReceiveErrorOf<S>>> {
        let Reading::CloseValue { left, .. } = &mut *self.reading else {
            unreachable!("the caller is in the value")
        };
        if *left != close_value_len(header) {
            // A read that was dropped took part of the value.
            *self.reading = Reading::Interrupted;
            return Err(NextEventError::Interrupted);
        }
        let read = ReadLimit::borrowing(self.reader.as_mut().data_stream(), left)
            .read_close_session_unpin(header)
            .await;
        match read {
            Ok(close) => Ok(self.closed_by_capsule(close)),
            Err(error) => Err(self.fail(error.into())),
        }
    }
}

/// Whether the capsule with `header` is one of flow control ([draft §5.6]),
/// which the session ignores while it does not enable flow control.
///
/// [draft §5.6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.6
fn is_flow_control(header: &CapsuleHeader) -> bool {
    matches!(
        WebTransportCapsuleType::from_capsule_type(header.capsule_type()),
        Some(
            WebTransportCapsuleType::MaxData
                | WebTransportCapsuleType::MaxStreamData
                | WebTransportCapsuleType::MaxStreamsBidirectional
                | WebTransportCapsuleType::MaxStreamsUnidirectional
                | WebTransportCapsuleType::DataBlocked
                | WebTransportCapsuleType::StreamDataBlocked
                | WebTransportCapsuleType::StreamsBlockedBidirectional
                | WebTransportCapsuleType::StreamsBlockedUnidirectional
        )
    )
}

/// The length of the value of a WT_CLOSE_SESSION capsule with `header`.
fn close_value_len(header: CloseSessionHeader) -> u64 {
    header.capsule_header().length().get()
}

impl<S: WebTransportConnection> Session<S> {
    /// Reads the next event of the session: what the next capsule of the
    /// CONNECT stream says ([`SessionEvent`]), once the session is
    /// established.
    ///
    /// The session reads the data stream of the CONNECT stream
    /// ([`DataStreamReader::data_stream`]) capsule by capsule. It handles
    /// WT_CLOSE_SESSION as [draft §6] says: it reads the code and the
    /// message, and is terminated at once, without waiting for the stream to
    /// end: it finishes its own side of the stream, stops the peer from
    /// sending on it with WT_SESSION_GONE, and gives
    /// [`SessionEvent::Closed`]; the stream ending after a whole capsule
    /// gives the same, with the code 0 and an empty message. It gives
    /// WT_DRAIN_SESSION as [`SessionEvent::DrainRequested`]. It skips the
    /// capsules of flow control, with their values, as it does not enable
    /// flow control and an endpoint without it ignores them ([draft §5.1]):
    /// WT_MAX_DATA, WT_MAX_STREAM_DATA, WT_MAX_STREAMS,
    /// WT_DATA_BLOCKED, WT_STREAM_DATA_BLOCKED and WT_STREAMS_BLOCKED, which
    /// a later version that enables flow control will read. It gives every
    /// other capsule as [`SessionEvent::UninterpretedCapsuleReceived`],
    /// whose value borrows the session. What the application leaves of that
    /// value is skipped by the next read first.
    ///
    /// # Cancellation
    ///
    /// The read may be dropped. What it read of the data stream is counted,
    /// so a later read goes on from where it stopped: it skips the rest of
    /// a value, and reads a capsule header from the start when nothing of it
    /// was read. A read dropped after it took part of a capsule header, or of
    /// the value of WT_CLOSE_SESSION, took bytes that are gone, as reading
    /// them with `iku_capsule` and `iku_web_transport` takes them: the
    /// session does not read on from the middle of the capsule, and later
    /// reads fail with [`NextEventError::Interrupted`].
    ///
    /// # Errors
    ///
    /// [`NextEventError`]: the session is not established or was terminated,
    /// an earlier read was dropped in the middle of a capsule, reading the
    /// stream failed, or the stream is malformed, for which the session
    /// resets it.
    ///
    /// # Panics
    ///
    /// When an earlier entry of the driver of the connection panicked, as
    /// every operation of its handles does.
    ///
    /// [draft §5.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.1
    /// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
    pub async fn next_event(
        self: Pin<&mut Self>,
    ) -> Result<SessionEvent<'_, S>, NextEventError<ReceiveErrorOf<S>>> {
        self.check_active()
            .context(next_event_error::InactiveSnafu)?;
        let this = self.project();
        let mut parts = Parts {
            reader: this.reader,
            writer: this.writer,
            reading: this.reading,
        };
        let header = loop {
            if let Err(failure) = parts.skip_value().await {
                return Err(parts.fail(failure));
            }
            let header = match &mut *parts.reading {
                Reading::Header { quota } if *quota == u64::MAX => {
                    let read = ReadLimit::borrowing(parts.reader.as_mut().data_stream(), quota)
                        .read_capsule_header_unpin()
                        .await;
                    match read {
                        Ok(header) => header,
                        Err(error) => return Err(parts.fail(error.into())),
                    }
                }
                Reading::CloseValue { header, .. } => {
                    let header = *header;
                    return parts.close_value(header).await;
                }
                // A read that was dropped took part of the header.
                Reading::Header { .. } | Reading::Interrupted => {
                    *parts.reading = Reading::Interrupted;
                    return Err(NextEventError::Interrupted);
                }
                // invariant: `skip_value` left no value, and `check_active`
                // found the session not terminated.
                Reading::Value { .. } | Reading::Terminated => {
                    unreachable!("a value is skipped, and a terminated session reads nothing")
                }
            };
            let Some(header) = header else {
                break None;
            };
            if !is_flow_control(&header) {
                break Some(header);
            }
            // The value is skipped, by the next turn of the loop.
            *parts.reading = Reading::Value {
                left: header.length().get(),
            };
        };
        let Some(header) = header else {
            // The stream ended between two capsules ([draft §6]).
            let close = CloseSession::new(0, ApplicationErrorMessage::default());
            return Ok(parts.closed(close));
        };
        match WebTransportCapsuleType::from_capsule_type(header.capsule_type()) {
            Some(WebTransportCapsuleType::CloseSession) => {
                let header = match CloseSessionHeader::new(header) {
                    Ok(header) => header,
                    Err(CloseSessionHeaderError::TooShort { .. }) => {
                        let error = NextEventError::CloseSessionTooShort;
                        return Err(parts.fail(Failure::Malformed(error)));
                    }
                    Err(CloseSessionHeaderError::MessageTooLong { source }) => {
                        let error = NextEventError::CloseMessageTooLong { source };
                        return Err(parts.fail(Failure::Malformed(error)));
                    }
                    // invariant: the type was matched above.
                    Err(CloseSessionHeaderError::NotCloseSession { .. }) => {
                        unreachable!("the capsule is a WT_CLOSE_SESSION capsule")
                    }
                };
                *parts.reading = Reading::CloseValue {
                    header,
                    left: close_value_len(header),
                };
                parts.close_value(header).await
            }
            Some(WebTransportCapsuleType::DrainSession) => {
                if DrainSession::from_header(header).is_err() {
                    let error = NextEventError::DrainSessionNotEmpty;
                    return Err(parts.fail(Failure::Malformed(error)));
                }
                *parts.reading = Reading::NEXT_HEADER;
                Ok(SessionEvent::DrainRequested)
            }
            _ => {
                let Parts {
                    reader, reading, ..
                } = parts;
                *reading = Reading::Value {
                    left: header.length().get(),
                };
                let Reading::Value { left } = reading else {
                    unreachable!("the value was set above")
                };
                Ok(SessionEvent::UninterpretedCapsuleReceived(
                    UninterpretedCapsule {
                        header,
                        value: CapsuleValue(ReadLimit::borrowing(reader.data_stream(), left)),
                    },
                ))
            }
        }
    }
}
