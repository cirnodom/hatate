//! The close delivered by [`SessionEvent::Closed`](super::SessionEvent::Closed).
use core::fmt;

use iku_web_transport::{CloseSession, CloseSessionHeader};

/// How the peer closed a WebTransport session ([draft §6]).
///
/// A FIN without a WT_CLOSE_SESSION capsule has the same application error
/// code and message as an explicit close with code zero and an empty message.
/// Only the capsule has fields on the wire. Each field carries the combined
/// metadata `M` of its own bytes.
///
/// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
pub enum ReceivedClose<M> {
    /// End of the CONNECT stream without a close capsule.
    Fin,
    /// The peer sent WT_CLOSE_SESSION.
    Capsule {
        /// The checked header, including the original type and length widths.
        header: CloseSessionHeader<M>,
        /// The application error code and UTF-8 message read from the capsule.
        value: CloseSession<M>,
    },
}

impl<M> ReceivedClose<M> {
    /// The application error code, or zero for [`Self::Fin`].
    pub const fn application_error_code(&self) -> u32 {
        match self {
            Self::Fin => 0,
            Self::Capsule { value, .. } => value.application_error_code(),
        }
    }

    /// The application error message, or an empty string for [`Self::Fin`].
    pub fn application_error_message(&self) -> &str {
        match self {
            Self::Fin => "",
            Self::Capsule { value, .. } => value.application_error_message().as_str(),
        }
    }
}

impl<M> fmt::Debug for ReceivedClose<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fin => f.write_str("Fin"),
            Self::Capsule { header, value } => f
                .debug_struct("Capsule")
                .field("header", &header.without_metadata())
                .field("application_error_code", &value.application_error_code())
                .field(
                    "application_error_message",
                    value.application_error_message(),
                )
                .finish_non_exhaustive(),
        }
    }
}
