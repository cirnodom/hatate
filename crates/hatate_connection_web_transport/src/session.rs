//! The WebTransport session the application declares on a request stream
//! ([`Session`]), and why a declaration failed ([`DeclareSessionError`]).
use core::{fmt, pin::Pin};

use hatate_connection::{
    ConnectionLoan, DataStreamReader, FinishRequestStreamError, LayerOf, RequestStreamReader,
    RequestStreamWriter, SharedConnection,
    error::{ConnectionEnd, ConnectionEndedError},
    quic::{BidirectionalStream, ReceiveError, SendError, StreamId},
};
use hatate_connection_datagram::{
    DatagramReceiveExt as _, DatagramReceiver, DatagramSendExt as _, DatagramSender,
};
use hatate_wire::{Role, error_code::ErrorCode};
use hatate_wire_datagram::H3Datagram;
use hatate_wire_extended_connect::EnableConnectProtocol;
use hatate_wire_web_transport::{WT_SESSION_GONE, WtEnabled};
use iku_web_transport::{CloseSession, CloseSessionHeader};
use nitori_driver::nitori_hetero::list_pat;
use snafu::{IntoError as _, ResultExt as _, Snafu};

use crate::connection::{WebTransportConnection, lend_sessions};
use crate::sessions::state_for_final_response;

mod close;
mod event;

pub use close::{CloseSessionError, RequestDrainError, WriteCloseSessionCapsuleError};
pub use event::{CapsuleValue, NextEventError, SessionEvent, UninterpretedCapsule};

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
        reading: Reading,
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
enum Reading {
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
        header: CloseSessionHeader,
        left: u64,
    },
    /// After the peer's WT_CLOSE_SESSION capsule, which said `close`: the
    /// session is terminated, finished its side of the stream, and waits
    /// for the end of the peer's side to give `close`, which nothing may
    /// come before ([draft §6]). Kept across reads of an event that are
    /// dropped, as waiting takes nothing from the stream.
    ///
    /// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
    AfterClose { close: CloseSession },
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

impl Reading {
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
/// The borrow is for that only, and is let go once the session is
/// established: the session lends the stream no more then, but a borrow
/// made before goes on as Rust borrows do, and what is written or read
/// through it after the 2xx status breaks the boundaries of the capsules
/// that the session reads and writes ([draft §3.2]).
///
/// [draft §3.2]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.2
pub struct ConnectStream<'a, S: WebTransportConnection> {
    /// The reader, which reads the frames of the stream and the data stream
    /// of its DATA frames.
    pub reader: Pin<&'a mut DataStreamReader<S>>,
    /// The writer.
    pub writer: &'a mut RequestStreamWriter<S>,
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
    /// Declares that the request on `request`, an extended CONNECT request,
    /// is a WebTransport session, before its final response: a server once
    /// its reader read the head of the request, a client once its writer
    /// wrote it ([draft §3.2]). What the `:protocol` pseudo-header field of
    /// the request names is the application's to judge.
    ///
    /// The session takes the two ends of the stream, and the sender and the
    /// receiver of its HTTP datagrams, which declares that the request has
    /// semantics for them (RFC 9297 §2).
    ///
    /// The connection has at most one session at a time ([draft §5.1]); it
    /// keeps a session until a final response rejects it, the session is
    /// terminated, or it is dropped. A server declares a session only once
    /// the client's SETTINGS arrived ([draft §3.1]), which the application
    /// may wait for with [`ConnectionHandle::peer_settings`].
    ///
    /// A client declares the session once it wrote the request, which is
    /// then sent: what the declaration checks of the server and of the
    /// connection, it checks before it writes the head of the request,
    /// as a client does not attempt a session with a server that falls
    /// short, or while it has another ([draft §3.1], [draft §5.1]). It
    /// reads the server's SETTINGS with [`ConnectionHandle::peer_settings`];
    /// the transport parameters are the layer's to tell.
    ///
    /// # Errors
    ///
    /// [`DeclareSessionError`], checked in the order of its variants, of
    /// which those of the other role do not occur. The connection ended,
    /// the request is not an extended CONNECT request or its final response
    /// was reached, or the peer's SETTINGS have not arrived: the two ends
    /// are given back as they were. A client finds the server's SETTINGS or
    /// transport parameters short of what WebTransport requires, or the
    /// connection keeps another session: the two ends are given back as
    /// they were, and the client does not establish the session
    /// ([draft §3.1], [draft §5.1]); the request was sent already, and the
    /// application resets the stream. A server finds the client's short, or the
    /// connection keeps another session: the server resets the stream and
    /// stops the client from sending on it, with H3_MESSAGE_ERROR
    /// ([draft §3.1]) or with H3_REQUEST_REJECTED ([draft §5.1]).
    ///
    /// [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
    /// [draft §3.2]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.2
    /// [draft §5.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.1
    /// [`ConnectionHandle::peer_settings`]: hatate_connection::ConnectionHandle::peer_settings
    #[expect(
        clippy::result_large_err,
        reason = "the error gives the two ends of the stream back by value, without allocating"
    )]
    pub fn declare(request: Request<S>) -> Result<Self, DeclareSessionError<S>> {
        use declare_session_error as error;

        let stream = request.send.id();
        let extended_connect = request.send.request_is_extended_connect();
        let past_head = PastHead {
            reader: request.receive.past_head(),
            writer: request.send.past_head(),
        };
        let connection = request.send.connection_handle().clone();
        let sent_h3_datagram = connection.with_local_settings(|settings| {
            settings
                .find::<H3Datagram>()
                .is_some_and(|setting| setting.enabled())
        });
        let checked = lend_sessions(&connection, |loan| match loan {
            ConnectionLoan::Ended(ended) => Err(Refusal::ConnectionEnded(ConnectionEndedError {
                end: ended.end,
            })),
            ConnectionLoan::Live(list_pat![sessions, peer, quic]) => {
                let role = quic.role();
                if !extended_connect {
                    return Err(Refusal::NotExtendedConnect);
                }
                if past_head.final_response(role) {
                    return Err(Refusal::FinalResponseReached);
                }
                let Some(peer) = peer.settings() else {
                    return Err(Refusal::SettingsPending);
                };
                let wt_enabled = peer.find::<WtEnabled>().is_some_and(|s| s.enabled());
                let h3_datagram = peer.find::<H3Datagram>().is_some_and(|s| s.enabled());
                let max_datagram_frame_size = quic.datagram_frame_limits().peer > 0;
                let reset_stream_at = quic.peer_advertises_reset_stream_at();
                match role {
                    Role::Client => {
                        let enable_connect_protocol = peer
                            .find::<EnableConnectProtocol>()
                            .is_some_and(|s| s.enabled());
                        let missing = [
                            (wt_enabled, ServerRequirement::WtEnabled),
                            (
                                enable_connect_protocol,
                                ServerRequirement::EnableConnectProtocol,
                            ),
                            (
                                h3_datagram && sent_h3_datagram,
                                ServerRequirement::H3Datagram,
                            ),
                            (
                                max_datagram_frame_size,
                                ServerRequirement::MaxDatagramFrameSize,
                            ),
                            (reset_stream_at, ServerRequirement::ResetStreamAt),
                        ]
                        .into_iter()
                        .find_map(|(met, requirement)| (!met).then_some(requirement));
                        if let Some(requirement) = missing {
                            return Err(Refusal::ServerRequirementNotMet(requirement));
                        }
                    }
                    Role::Server => {
                        let missing = [
                            (wt_enabled, ClientRequirement::WtEnabled),
                            (h3_datagram, ClientRequirement::H3Datagram),
                            (
                                max_datagram_frame_size,
                                ClientRequirement::MaxDatagramFrameSize,
                            ),
                            (reset_stream_at, ClientRequirement::ResetStreamAt),
                        ]
                        .into_iter()
                        .find_map(|(met, requirement)| (!met).then_some(requirement));
                        if let Some(requirement) = missing {
                            return Err(Refusal::ClientRequirementNotMet(requirement));
                        }
                    }
                }
                sessions
                    .declare(stream)
                    .map_err(|_| Refusal::AnotherSession(role))
            }
        });
        if let Err(refusal) = checked {
            return Err(match refusal {
                Refusal::ConnectionEnded(source) => {
                    error::ConnectionEndedSnafu { request }.into_error(source)
                }
                Refusal::NotExtendedConnect => error::NotExtendedConnectSnafu { request }.build(),
                Refusal::FinalResponseReached => {
                    error::FinalResponseReachedSnafu { request }.build()
                }
                Refusal::SettingsPending => error::SettingsPendingSnafu { request }.build(),
                Refusal::ServerRequirementNotMet(requirement) => {
                    error::ServerRequirementNotMetSnafu {
                        requirement,
                        request,
                    }
                    .build()
                }
                Refusal::AnotherSession(Role::Client) => {
                    error::AnotherSessionSnafu { request }.build()
                }
                Refusal::ClientRequirementNotMet(requirement) => {
                    // [draft §3.1]: the server treats the session as
                    // malformed ([RFC 9114 §4.1.2]).
                    //
                    // [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
                    // [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
                    abort(request, ErrorCode::H3_MESSAGE_ERROR);
                    error::ClientRequirementNotMetSnafu { requirement }.build()
                }
                Refusal::AnotherSession(Role::Server) => {
                    // [draft §5.1]: a server without flow control resets the
                    // excessive CONNECT streams with H3_REQUEST_REJECTED.
                    //
                    // [draft §5.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.1
                    abort(request, ErrorCode::H3_REQUEST_REJECTED);
                    error::ExcessiveSessionSnafu.build()
                }
            });
        }
        // The final response was not reached, so the request may still be
        // given HTTP datagram semantics. A server whose writer tried to
        // write the final response and failed to has judged it, though: the
        // declaration does not complete.
        let BidirectionalStream {
            receive: reader,
            send: writer,
        } = request;
        let datagrams = writer.datagram_sender().and_then(|sender| {
            reader
                .datagram_receiver()
                .map(|receiver| (sender, receiver))
        });
        let Ok((datagram_sender, datagram_receiver)) = datagrams else {
            lend_sessions(&connection, |loan| {
                if let ConnectionLoan::Live(list_pat![sessions, _, _]) = loan {
                    sessions.withdraw(stream);
                }
            });
            return error::FinalResponseReachedSnafu {
                request: BidirectionalStream {
                    receive: reader,
                    send: writer,
                },
            }
            .fail();
        };
        Ok(Self {
            reader: reader.into_data_stream_reader(),
            writer: ConnectWriter::Open(writer),
            reading: Reading::NEXT_HEADER,
            datagram_sender,
            datagram_receiver,
        })
    }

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
            reader: this.reader,
            writer,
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
    reading: &'a mut Reading,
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
    reading: &mut Reading,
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
    reading: &Reading,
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

/// Resets the stream of `request` and stops the peer from sending on it,
/// with `code`.
fn abort<S: WebTransportConnection>(request: Request<S>, code: ErrorCode) {
    let BidirectionalStream {
        receive: mut reader,
        send: writer,
    } = request;
    reader.stop_sending(code);
    writer.reset(code);
}

/// Whether the two ends of a request stream are past the head of their
/// messages.
struct PastHead {
    reader: bool,
    writer: bool,
}

impl PastHead {
    /// Whether the final response was reached, for an endpoint in `role`:
    /// a server wrote it, or a client read it.
    const fn final_response(&self, role: Role) -> bool {
        match role {
            Role::Server => self.writer,
            Role::Client => self.reader,
        }
    }
}

/// Why a declaration failed, as the driver finds it.
enum Refusal {
    ConnectionEnded(ConnectionEndedError),
    NotExtendedConnect,
    FinalResponseReached,
    SettingsPending,
    ServerRequirementNotMet(ServerRequirement),
    ClientRequirementNotMet(ClientRequirement),
    AnotherSession(Role),
}

/// What WebTransport requires of a server, which a client checks before it
/// declares a session ([draft §3.1]).
///
/// [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ServerRequirement {
    /// SETTINGS_WT_ENABLED with the value 1.
    WtEnabled,
    /// SETTINGS_ENABLE_CONNECT_PROTOCOL with the value 1.
    EnableConnectProtocol,
    /// SETTINGS_H3_DATAGRAM with the value 1, which the client sent as
    /// well.
    H3Datagram,
    /// A `max_datagram_frame_size` transport parameter above 0.
    MaxDatagramFrameSize,
    /// The `reset_stream_at` transport parameter.
    ResetStreamAt,
}

/// What WebTransport requires of a client, which a server checks before it
/// declares a session ([draft §3.1], [draft §7.1]).
///
/// [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
/// [draft §7.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-7.1
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClientRequirement {
    /// SETTINGS_WT_ENABLED with the value 1, which a client of a draft
    /// version sends for the version it uses.
    WtEnabled,
    /// SETTINGS_H3_DATAGRAM with the value 1.
    H3Datagram,
    /// A `max_datagram_frame_size` transport parameter above 0.
    MaxDatagramFrameSize,
    /// The `reset_stream_at` transport parameter.
    ResetStreamAt,
}

impl fmt::Display for ServerRequirement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WtEnabled => "SETTINGS_WT_ENABLED with the value 1",
            Self::EnableConnectProtocol => "SETTINGS_ENABLE_CONNECT_PROTOCOL with the value 1",
            Self::H3Datagram => "SETTINGS_H3_DATAGRAM with the value 1 from both endpoints",
            Self::MaxDatagramFrameSize => "a max_datagram_frame_size transport parameter above 0",
            Self::ResetStreamAt => "the reset_stream_at transport parameter",
        })
    }
}

impl fmt::Display for ClientRequirement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WtEnabled => "SETTINGS_WT_ENABLED with the value 1",
            Self::H3Datagram => "SETTINGS_H3_DATAGRAM with the value 1",
            Self::MaxDatagramFrameSize => "a max_datagram_frame_size transport parameter above 0",
            Self::ResetStreamAt => "the reset_stream_at transport parameter",
        })
    }
}

/// Why [`Session::declare`] did not declare a session. A variant with a
/// `request` gives the two ends of the stream back as they were; the
/// others leave the stream reset.
#[derive(Snafu)]
#[snafu(module)]
pub enum DeclareSessionError<S: WebTransportConnection> {
    /// The connection has ended.
    #[snafu(display("the connection has ended"))]
    ConnectionEnded {
        /// That it ended, and how.
        source: ConnectionEndedError,
        /// The two ends of the stream.
        request: Request<S>,
    },
    /// The request is not an extended CONNECT request, or its head was not
    /// read (a server) or written (a client) yet. A WebTransport session is
    /// an extended CONNECT request ([draft §3.2]).
    ///
    /// [draft §3.2]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.2
    #[snafu(display("the request is not an extended CONNECT request"))]
    NotExtendedConnect {
        /// The two ends of the stream.
        request: Request<S>,
    },
    /// The final response of the request was reached: a server wrote it, or
    /// a client read it. A session is declared before.
    #[snafu(display("the final response of the request was reached"))]
    FinalResponseReached {
        /// The two ends of the stream.
        request: Request<S>,
    },
    /// The peer's SETTINGS have not arrived: whether it meets the
    /// requirements of WebTransport is not known. A server does not handle
    /// a WebTransport request before the client's SETTINGS arrived
    /// ([draft §3.1]). The application may wait for them with
    /// [`ConnectionHandle::peer_settings`] and declare the session again.
    ///
    /// [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
    /// [`ConnectionHandle::peer_settings`]: hatate_connection::ConnectionHandle::peer_settings
    #[snafu(display("the peer's SETTINGS have not arrived"))]
    SettingsPending {
        /// The two ends of the stream.
        request: Request<S>,
    },
    /// A client found the server's SETTINGS or transport parameters short
    /// of what WebTransport requires: it does not establish a session
    /// ([draft §3.1]), and may close the connection with
    /// [`WT_REQUIREMENTS_NOT_MET`](hatate_wire_web_transport::WT_REQUIREMENTS_NOT_MET).
    ///
    /// The request was sent already, which a client does not do with such a
    /// server: it checks them before it writes the head of the request
    /// ([`Session::declare`]). The application resets the stream it gets
    /// back, with H3_REQUEST_CANCELLED for one.
    ///
    /// [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
    #[snafu(display("the server did not send {requirement}"))]
    ServerRequirementNotMet {
        /// The first requirement it does not meet, in the order of
        /// [`ServerRequirement`].
        requirement: ServerRequirement,
        /// The two ends of the stream.
        request: Request<S>,
    },
    /// A client's connection keeps another session: a client establishes
    /// at most one at a time without flow control ([draft §5.1]).
    ///
    /// The request was sent already, which a client does not do while it
    /// has another session: it checks before it writes the head of the
    /// request ([`Session::declare`]). The application resets the stream it
    /// gets back, with H3_REQUEST_CANCELLED for one.
    ///
    /// [draft §5.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.1
    #[snafu(display("the connection has another WebTransport session"))]
    AnotherSession {
        /// The two ends of the stream.
        request: Request<S>,
    },
    /// A server found the client's SETTINGS or transport parameters short
    /// of what WebTransport requires: the session is malformed
    /// ([draft §3.1]), and the server reset the stream and stopped the
    /// client from sending on it, with H3_MESSAGE_ERROR.
    ///
    /// [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
    #[snafu(display("the client did not send {requirement}"))]
    ClientRequirementNotMet {
        /// The first requirement it does not meet, in the order of
        /// [`ClientRequirement`].
        requirement: ClientRequirement,
    },
    /// A server's connection keeps another session: the server reset the
    /// excessive CONNECT stream and stopped the client from sending on it,
    /// with H3_REQUEST_REJECTED ([draft §5.1]).
    ///
    /// [draft §5.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.1
    #[snafu(display("the connection has another WebTransport session"))]
    ExcessiveSession,
}

/// The variant and what it found, without the two ends of the stream.
impl<S: WebTransportConnection> fmt::Debug for DeclareSessionError<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConnectionEnded { source, .. } => f
                .debug_struct("ConnectionEnded")
                .field("source", source)
                .finish_non_exhaustive(),
            Self::NotExtendedConnect { .. } => {
                f.debug_struct("NotExtendedConnect").finish_non_exhaustive()
            }
            Self::FinalResponseReached { .. } => f
                .debug_struct("FinalResponseReached")
                .finish_non_exhaustive(),
            Self::SettingsPending { .. } => {
                f.debug_struct("SettingsPending").finish_non_exhaustive()
            }
            Self::ServerRequirementNotMet { requirement, .. } => f
                .debug_struct("ServerRequirementNotMet")
                .field("requirement", requirement)
                .finish_non_exhaustive(),
            Self::AnotherSession { .. } => f.debug_struct("AnotherSession").finish_non_exhaustive(),
            Self::ClientRequirementNotMet { requirement } => f
                .debug_struct("ClientRequirementNotMet")
                .field("requirement", requirement)
                .finish(),
            Self::ExcessiveSession => f.write_str("ExcessiveSession"),
        }
    }
}
