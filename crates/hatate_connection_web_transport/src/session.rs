//! The WebTransport session the application declares on a request stream
//! ([`Session`]), and why a declaration failed ([`DeclareSessionError`]).
use core::pin::Pin;

use hatate_connection::{
    ConnectionLoan, DataStreamReader, FinishRequestStreamError, LayerOf, RequestStreamReader,
    RequestStreamWriter, SharedConnection,
    error::ConnectionEnd,
    quic::{BidirectionalStream, Metadata, ReceiveError, SendError, StreamId},
};
use hatate_connection_datagram::{DatagramReceiver, DatagramSender};
use hatate_wire::error_code::ErrorCode;
use hatate_wire_web_transport::WT_SESSION_GONE;
use iku_web_transport::{CloseSession, CloseSessionHeader};
use nitori_driver::nitori_hetero::list_pat;
use snafu::{ResultExt as _, Snafu};

use crate::connection::{WebTransportConnection, lend_sessions};
use crate::sessions::state_for_final_response;

mod close;
mod connect_stream;
mod declare;
mod event;

pub use close::{CloseSessionError, RequestDrainError, WriteCloseSessionCapsuleError};
pub use connect_stream::{ConnectStreamReader, ConnectStreamWriter};
pub use declare::{ClientRequirement, DeclareSessionError, ServerRequirement};
pub use event::{CapsuleValue, NextEventError, ReceivedClose, SessionEvent, UninterpretedCapsule};

/// The two ends of a request stream, as the connection hands them out.
type Request<S> = BidirectionalStream<RequestStreamReader<S>, RequestStreamWriter<S>>;

pin_project_lite::pin_project! {
    /// A WebTransport session ([draft-ietf-webtrans-http3-17]): an extended
    /// CONNECT request that the application declared to be one
    /// ([`declare`](Self::declare)).
    ///
    /// It holds the two ends of the request stream, the CONNECT stream, and
    /// the sender and the receiver of its HTTP datagrams
    /// ([`datagram_sender`](Self::datagram_sender),
    /// [`datagram_receiver`](Self::datagram_receiver)). The reader reads the
    /// DATA frames of the stream as one data stream
    /// ([`DataStreamReader`]), whose read in progress may not move: the
    /// session is `!Unpin`, and the application pins it, with `pin!` or
    /// `Box::pin`.
    ///
    /// # Establishment
    ///
    /// The session is declared before the final response of its request.
    /// The application writes that response (a server) or reads it (a
    /// client) on the CONNECT stream, which the session lends until then
    /// ([`connect_stream`](Self::connect_stream)): a 2xx status establishes
    /// the session, and any other rejects it ([draft §3.2],
    /// [`SessionState`]). So do 204, 205 and 206, which a response that
    /// uses the Capsule Protocol does not have (RFC 9297 §3.2): a server
    /// does not write them for a session, and a client that reads one
    /// treats the response as malformed, and aborts the session with
    /// H3_MESSAGE_ERROR ([`abort`](Self::abort)). A server's 2xx status
    /// establishes the session as its writer takes it, before it is
    /// written: a write that then fails, or is dropped, leaves the session
    /// established without the response sent, and the application ends it
    /// with [`abort`](Self::abort). The HTTP datagrams of a
    /// rejected session are dropped, those that came and those that come:
    /// its receiver gives no more, and its sender sends no more
    /// ([`SendHttpDatagramError::SendSideClosed`]). The application ends
    /// the CONNECT stream of a rejected session with
    /// [`finish`](Self::finish), after the rest of the response, or with
    /// [`abort`](Self::abort).
    ///
    /// # Capsules
    ///
    /// Once the session is established, the data stream of the CONNECT
    /// stream carries capsules only ([draft §3.2], RFC 9297 §3), and the
    /// session no longer lends the CONNECT stream: it reads the capsules
    /// itself and gives what they say as events
    /// ([`next_event`](Self::next_event)), and writes its own, each in a
    /// DATA frame of its own ([`close`](Self::close),
    /// [`request_drain`](Self::request_drain)). The session interprets
    /// WT_CLOSE_SESSION and WT_DRAIN_SESSION, skips those of flow control,
    /// which it does not enable ([draft §5.1]), finds WT_MAX_STREAM_DATA and
    /// WT_STREAM_DATA_BLOCKED malformed ([draft §5.4]), and gives every
    /// other capsule to the application, with its header and its value.
    ///
    /// Only [`next_event`](Self::next_event) reads the CONNECT stream:
    /// nothing else reads it in the background. The application keeps a
    /// read of an event under way, so that it learns of the end of the
    /// session as it comes, and the connection may have another session as
    /// soon as it can ([draft §5.1]).
    ///
    /// # Termination
    ///
    /// The session is terminated ([draft §6]) when this endpoint closes it
    /// ([`close`](Self::close)), ends its CONNECT stream
    /// ([`finish`](Self::finish), [`abort`](Self::abort)), or fails to write
    /// a capsule on it, when the peer closes it ([`SessionEvent::Closed`]),
    /// and when reading the CONNECT stream fails or finds it malformed
    /// ([`NextEventError`]). Its side of the CONNECT stream is then finished
    /// or reset, so its HTTP datagrams are no longer sent, and the
    /// connection no longer keeps it: another session may be declared. The
    /// terminated session stays in the [`SessionState`] it reached, and its
    /// events, its closing, its draining and the ending of its CONNECT
    /// stream fail with [`TerminatedSessionError`]; only a read of an event
    /// that waits for the end of the peer's side after its close goes on
    /// ([`SessionEvent::Closed`]).
    ///
    /// # Dropping
    ///
    /// Dropped, the session drops the two ends of the CONNECT stream that it
    /// holds, with what dropping them does to the stream, and the connection
    /// no longer keeps it: another session may be declared.
    ///
    /// [draft-ietf-webtrans-http3-17]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17
    /// [draft §3.2]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.2
    /// [draft §5.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.1
    /// [draft §5.4]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.4
    /// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
    /// [`SendHttpDatagramError::SendSideClosed`]: hatate_connection_datagram::SendHttpDatagramError::SendSideClosed
    pub struct Session<S: WebTransportConnection> {
        #[pin]
        reader: DataStreamReader<S>,
        writer: ConnectWriter<S>,
        reading: Reading<MetadataOf<S>>,
        datagram_sender: DatagramSender<S>,
        datagram_receiver: DatagramReceiver<S>,
    }
}

/// The sending end of the CONNECT stream, as a [`Session`] holds it.
enum ConnectWriter<S: WebTransportConnection> {
    /// The application writes the final response with it, and the session
    /// writes its capsules once established.
    Open(RequestStreamWriter<S>),
    /// The session finished the stream: after its WT_CLOSE_SESSION capsule,
    /// in response to the end of the session that the peer sent, or for the
    /// application ([`Session::finish`]).
    Finished,
    /// The stream was reset: the session found the CONNECT stream
    /// malformed, reading it failed, writing a capsule failed or was
    /// dropped, the session could not finish it, or the application aborted
    /// it ([`Session::abort`]).
    Reset,
}

impl<S: WebTransportConnection> ConnectWriter<S> {
    const fn final_response_status(&self) -> Option<iku_semantics::status::StatusCode> {
        match self {
            Self::Open(writer) => writer.final_response_status(),
            Self::Finished | Self::Reset => None,
        }
    }

    /// Finishes the stream, if it is open.
    ///
    /// # Errors
    ///
    /// [`FinishRequestStreamError`]: the stream could not be finished, and
    /// the writer reset it.
    fn finish(&mut self) -> Result<(), FinishRequestStreamError<SendErrorOf<S>>> {
        match core::mem::replace(self, Self::Finished) {
            Self::Open(writer) => writer.finish().inspect_err(|_| *self = Self::Reset),
            done => {
                *self = done;
                Ok(())
            }
        }
    }

    /// Resets the stream with `code`, if it is open.
    fn reset(&mut self, code: ErrorCode) {
        if let Self::Open(writer) = core::mem::replace(self, Self::Reset) {
            writer.reset(code);
        }
    }
}

/// Where a [`Session`] is in the capsules of the data stream of its
/// CONNECT stream ([RFC 9297 §3.2]).
///
/// [RFC 9297 §3.2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-3.2
#[derive(Debug)]
enum Reading<M> {
    /// Before the header of a capsule: `quota` is [`u64::MAX`] less what a
    /// read of the header that was dropped took of it, so the header is
    /// read from its start while `quota` is [`u64::MAX`].
    Header { quota: u64 },
    /// In the value of a capsule given to the application, `left` bytes of
    /// which are skipped before the next header.
    Value { left: u64 },
    /// In the value of the peer's WT_CLOSE_SESSION capsule, whose header is
    /// `header`, `left` bytes of which were not read.
    CloseValue {
        header: CloseSessionHeader<M>,
        left: u64,
    },
    /// The peer sent WT_CLOSE_SESSION. The session is terminated and has
    /// finished its side of the stream. Keep the header and value until
    /// the peer finishes its side ([draft §6]), even across cancelled reads.
    ///
    /// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
    AfterClose {
        header: CloseSessionHeader<M>,
        value: CloseSession<M>,
    },
    /// A read of an event was dropped in the middle of a capsule header or
    /// of the value of a WT_CLOSE_SESSION capsule, whose bytes are gone:
    /// the session reads no more events.
    Interrupted,
    /// The session was terminated ([draft §6]) in `state`, which it stays
    /// in.
    ///
    /// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
    Terminated { state: SessionState },
}

impl<M> Reading<M> {
    /// Before the header of the next capsule, of which nothing was read.
    const NEXT_HEADER: Self = Self::Header { quota: u64::MAX };

    /// Whether the session was terminated, and the state it was terminated
    /// in.
    const fn terminated(&self) -> Option<SessionState> {
        match self {
            Self::AfterClose { .. } => Some(SessionState::Established),
            Self::Terminated { state } => Some(*state),
            _ => None,
        }
    }
}

/// The two ends of the CONNECT stream of a [`Session`], borrowed
/// ([`Session::connect_stream`]), to write or read the final response, and
/// what follows it in a rejected request.
///
/// Keep the two handles together or use them independently. Each
/// operation borrows its handle again. For instance, a server can use
/// the same writer for informational responses and the final response.
/// Moving a handle leaves the underlying end in its session.
///
/// Let go of both handles as soon as the session is established. It no
/// longer lends the CONNECT stream then, but an earlier borrow can still
/// be live. Further reads or writes on it would break the boundaries of
/// the capsules that the session reads and writes ([draft §3.2]).
///
/// [draft §3.2]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.2
pub struct ConnectStream<'a, S: WebTransportConnection> {
    /// The reader, which reads the frames of the stream and the data stream
    /// of its DATA frames.
    pub reader: ConnectStreamReader<'a, S>,
    /// The writer.
    pub writer: ConnectStreamWriter<'a, S>,
}

/// Why a [`Session`] does not read or write capsules: it is not established,
/// or it was terminated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Snafu)]
pub enum InactiveSessionError {
    /// The session is not established: its final response was not reached,
    /// or rejected it ([`SessionState`]). The capsules of the CONNECT
    /// stream are read and written once it is established ([draft §3.2]).
    ///
    /// [draft §3.2]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.2
    #[snafu(display("the WebTransport session is not established"))]
    NotEstablished,
    /// The session was terminated.
    #[snafu(transparent)]
    Terminated {
        /// That it was.
        source: TerminatedSessionError,
    },
}

/// A [`Session`] was terminated ([draft §6]): this endpoint closed it,
/// finished or aborted its CONNECT stream, or failed to write a capsule on
/// it, the peer closed it, or reading its CONNECT stream failed or found it
/// malformed (see [the type](Session)). It writes no capsules, reads no
/// events, and its CONNECT stream is not ended again.
///
/// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Snafu)]
#[snafu(display("the WebTransport session was terminated"))]
pub struct TerminatedSessionError;

/// Why [`Session::finish`] did not finish the CONNECT stream. `W` is the
/// failure of the layer's sending end of the CONNECT stream.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum FinishSessionError<W> {
    /// The session was terminated, and its CONNECT stream was ended
    /// already.
    #[snafu(transparent)]
    Terminated {
        /// That it was.
        source: TerminatedSessionError,
    },
    /// The CONNECT stream could not be finished, as
    /// [`RequestStreamWriter::finish`] fails, and the writer reset it: the
    /// session is terminated.
    ///
    /// [`RequestStreamWriter::finish`]: hatate_connection::RequestStreamWriter::finish
    #[snafu(display("could not finish the CONNECT stream"))]
    Finish {
        /// Why.
        source: FinishRequestStreamError<W>,
    },
}

/// Where a [`Session`] is in its establishment ([draft §3.2]).
///
/// [draft §3.2]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.2
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SessionState {
    /// The application declared the session, and the final response of its
    /// request was not reached.
    Declared,
    /// The final response had a 2xx status other than 204, 205 and 206: a
    /// server wrote it, or a client read it.
    Established,
    /// The final response had another status, those three included, which
    /// a response that uses the Capsule Protocol does not have
    /// (RFC 9297 §3.2).
    Rejected,
}

impl<S: WebTransportConnection> Session<S> {
    /// The session ID: the identifier of the CONNECT stream ([draft §4]).
    ///
    /// [draft §4]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-4
    pub const fn id(&self) -> StreamId {
        self.reader.id()
    }

    /// Where the session is in its establishment. A session that was
    /// terminated stays where it was: established, or still declared or
    /// rejected when the application finished or aborted its CONNECT stream
    /// before or after a rejection ([`finish`](Self::finish),
    /// [`abort`](Self::abort)). Once the connection tree ends cleanly,
    /// retained state outside the tree preserves `Declared` / `Established` /
    /// `Rejected`; on `ConnectionEnd::Panicked`, the session falls back to
    /// its observed final response status rather than degrading to `Rejected`.
    pub fn state(&self) -> SessionState {
        if let Some(state) = self.reading.terminated() {
            return state;
        }
        let stream = self.id();
        lend_sessions(self.reader.connection_handle(), |loan| match loan {
            ConnectionLoan::Live(list_pat![sessions, _, _]) => sessions.state(stream),
            ConnectionLoan::Ended(ended) if ended.end == ConnectionEnd::Panicked => {
                panicked_state(&self.reader, &self.writer)
            }
            ConnectionLoan::Ended(ended) => ended.kept.state(stream),
        })
    }

    /// The two ends of the CONNECT stream, until the session is established:
    /// the application writes the final response of the request with them
    /// (a server) or reads it (a client), and what follows it in a rejected
    /// request, which it finishes or aborts with [`finish`](Self::finish)
    /// or [`abort`](Self::abort). The borrow is for that only
    /// ([`ConnectStream`]).
    ///
    /// `None` once the session is established ([`SessionState`]): the data
    /// stream of the CONNECT stream then carries capsules, which the session
    /// reads and writes itself ([`next_event`](Self::next_event),
    /// [`close`](Self::close), [`request_drain`](Self::request_drain)), so
    /// that their boundaries and the rules of their ending
    /// ([draft §6]) hold. `None` as well once the session is terminated or
    /// the connection panicked.
    ///
    /// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
    pub fn connect_stream(self: Pin<&mut Self>) -> Option<ConnectStream<'_, S>> {
        if self.reading.terminated().is_some() {
            return None;
        }
        let stream = self.id();
        let unavailable = lend_sessions(self.reader.connection_handle(), |loan| match loan {
            ConnectionLoan::Live(list_pat![sessions, _, _]) => {
                sessions.state(stream) == SessionState::Established
            }
            ConnectionLoan::Ended(ended) => {
                ended.end == ConnectionEnd::Panicked
                    || ended.kept.state(stream) == SessionState::Established
            }
        });
        if unavailable {
            return None;
        }
        let this = self.project();
        let ConnectWriter::Open(writer) = this.writer else {
            return None;
        };
        Some(ConnectStream {
            reader: ConnectStreamReader(this.reader),
            writer: ConnectStreamWriter(writer),
        })
    }

    /// Finishes this endpoint's side of the CONNECT stream, as
    /// [`RequestStreamWriter::finish`] does: the session is terminated, in
    /// any state ([draft §6]).
    ///
    /// Once the session is established, it is the same as closing it with
    /// the code 0 and an empty message ([`close`](Self::close)), without the
    /// capsule ([draft §6]): the session stops the peer from sending on the
    /// stream with WT_SESSION_GONE as well, and the peer finishes or resets
    /// its side. Before, it finishes the request of a client or the
    /// response of a server, which a rejected session ends with: the final
    /// response of a server is written first, and what follows it, through
    /// [`connect_stream`](Self::connect_stream).
    ///
    /// # Errors
    ///
    /// [`FinishSessionError`]: the session was terminated, or the stream
    /// could not be finished, which the writer reset, as
    /// [`RequestStreamWriter::finish`] does (a server that wrote no final
    /// response included); the session is terminated all the same.
    ///
    /// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
    pub fn finish(self: Pin<&mut Self>) -> Result<(), FinishSessionError<SendErrorOf<S>>> {
        self.check_not_terminated()?;
        let pre_state = self.state();
        let established = pre_state == SessionState::Established;
        let parts = self.parts();
        let finished = parts.writer.finish();
        let mut reader = parts.reader;
        if established {
            reader.as_mut().stop_sending(WT_SESSION_GONE);
        }
        terminate(parts.reading, &reader, pre_state);
        finished.context(finish_session_error::FinishSnafu)
    }

    /// Aborts the CONNECT stream with `code`, an HTTP/3 error code: resets
    /// this endpoint's side and stops the peer from sending on it. The
    /// session is terminated, in any state ([draft §6]). No capsule is
    /// written.
    ///
    /// A client that requires a protocol to be negotiated, whose server
    /// selected none in its 2xx response or one it did not offer, aborts
    /// with [`WT_ALPN_ERROR`] ([draft §3.3]); a server may reject a session
    /// with H3_REQUEST_REJECTED instead of a response, and a client that
    /// read 204, 205 or 206 aborts with H3_MESSAGE_ERROR (see
    /// [the type](Self)).
    ///
    /// # Errors
    ///
    /// [`TerminatedSessionError`]: the session was terminated, and its
    /// stream was ended already.
    ///
    /// [draft §3.3]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.3
    /// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
    /// [`WT_ALPN_ERROR`]: hatate_wire_web_transport::WT_ALPN_ERROR
    pub fn abort(self: Pin<&mut Self>, code: ErrorCode) -> Result<(), TerminatedSessionError> {
        self.check_not_terminated()?;
        let mut parts = self.parts();
        let fallback = panicked_state(&parts.reader, parts.writer);
        parts.reader.as_mut().stop_sending(code);
        parts.writer.reset(code);
        terminate(parts.reading, &parts.reader, fallback);
        Ok(())
    }

    /// Whether the session was not terminated.
    ///
    /// # Errors
    ///
    /// [`TerminatedSessionError`]: it was.
    fn check_not_terminated(&self) -> Result<(), TerminatedSessionError> {
        match self.reading.terminated() {
            Some(_) => Err(TerminatedSessionError),
            None => Ok(()),
        }
    }

    /// Whether the session reads and writes capsules: it is established,
    /// and was not terminated.
    ///
    /// # Errors
    ///
    /// [`InactiveSessionError`], checked in the order of its variants.
    fn check_active(&self) -> Result<(), InactiveSessionError> {
        self.check_not_terminated()?;
        if self.state() != SessionState::Established {
            return Err(InactiveSessionError::NotEstablished);
        }
        Ok(())
    }

    /// The parts of the session that read and write the CONNECT stream.
    fn parts(self: Pin<&mut Self>) -> Parts<'_, S> {
        let this = self.project();
        Parts {
            reader: this.reader,
            writer: this.writer,
            reading: this.reading,
        }
    }

    /// The sender of the HTTP datagrams of the session; a clone sends for
    /// the same session.
    pub const fn datagram_sender(&self) -> &DatagramSender<S> {
        &self.datagram_sender
    }

    /// The receiver of the HTTP datagrams of the session; a clone receives
    /// from the same queue.
    pub const fn datagram_receiver(&self) -> &DatagramReceiver<S> {
        &self.datagram_receiver
    }
}

/// The parts of a [`Session`] that read and write its CONNECT stream.
struct Parts<'a, S: WebTransportConnection> {
    reader: Pin<&'a mut DataStreamReader<S>>,
    writer: &'a mut ConnectWriter<S>,
    reading: &'a mut Reading<MetadataOf<S>>,
}

/// Determines the fallback [`SessionState`] after `ConnectionEnd::Panicked`
/// from the final response status observed on the stream ends, never
/// degrading an established or declared session to `Rejected`.
fn panicked_state<S: WebTransportConnection>(
    reader: &DataStreamReader<S>,
    writer: &ConnectWriter<S>,
) -> SessionState {
    reader
        .final_response_status()
        .or_else(|| writer.final_response_status())
        .map_or(SessionState::Declared, state_for_final_response)
}

/// The session that `reading` follows, on the CONNECT stream that `reader`
/// reads, is terminated ([draft §6]): the connection no longer keeps it, and
/// `reading` keeps the state it was terminated in.
///
/// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
fn terminate<S: WebTransportConnection>(
    reading: &mut Reading<MetadataOf<S>>,
    reader: &DataStreamReader<S>,
    panicked_fallback: SessionState,
) {
    let state = forget(reading, reader, panicked_fallback);
    *reading = Reading::Terminated { state };
}

/// The state of the session that `reading` follows, on the CONNECT stream
/// that `reader` reads, which the connection no longer keeps after this:
/// one that was terminated was forgotten already.
fn forget<S: WebTransportConnection>(
    reading: &Reading<MetadataOf<S>>,
    reader: &DataStreamReader<S>,
    panicked_fallback: SessionState,
) -> SessionState {
    if let Some(state) = reading.terminated() {
        return state;
    }
    let stream = reader.id();
    lend_sessions(reader.connection_handle(), |loan| match loan {
        ConnectionLoan::Live(list_pat![sessions, _, _]) => {
            let state = sessions.state(stream);
            sessions.terminated(stream);
            state
        }
        ConnectionLoan::Ended(ended) => {
            let state = if ended.end == ConnectionEnd::Panicked {
                panicked_fallback
            } else {
                ended.kept.state(stream)
            };
            ended.kept.terminated(stream);
            state
        }
    })
}

/// The failure of the sending end of a stream of the connection `S`.
type SendErrorOf<S> = SendError<LayerOf<<S as SharedConnection>::Choices>>;

/// The failure of the receiving end of a stream of the connection `S`.
type ReceiveErrorOf<S> = ReceiveError<LayerOf<<S as SharedConnection>::Choices>>;

/// The metadata of bytes read from the CONNECT stream.
type MetadataOf<S> = Metadata<LayerOf<<S as SharedConnection>::Choices>>;
