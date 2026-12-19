use core::fmt;

use hatate_connection::{ConnectionLoan, error::ConnectionEndedError, quic::BidirectionalStream};
use hatate_connection_datagram::{DatagramReceiveExt as _, DatagramSendExt as _};
use hatate_wire::{Role, error_code::ErrorCode};
use hatate_wire_datagram::H3Datagram;
use hatate_wire_extended_connect::EnableConnectProtocol;
use hatate_wire_web_transport::WtEnabled;
use nitori_driver::nitori_hetero::list_pat;
use snafu::{IntoError as _, Snafu};

use super::{ConnectWriter, Reading, Request, Session};
use crate::connection::{WebTransportConnection, lend_sessions};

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
}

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
