//! The application decides how this request uses HTTP datagrams.
use hatate_connection::{
    ConnectionHandle, ConnectionLoan, error::ConnectionEndedError, quic::StreamId,
};
use nitori_driver::nitori_hetero::list_pat;
use snafu::Snafu;

use crate::{
    DatagramUseError, DatagramsRejectedError,
    connection::{DatagramConnection, lend_datagrams},
};

/// What the application declares about the datagrams of one request.
/// Either direction can declare this for both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatagramDeclaration {
    /// An associated datagram requires aborting the HTTP request (RFC 9297 §2).
    WithoutSemantics,
    /// Allow sending and delivery of received datagrams.
    Use,
    /// Allow sending, but withhold delivery until a [`DatagramDecision`].
    Defer,
}

/// The result of negotiating delivery after [`DatagramDeclaration::Defer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatagramDecision {
    /// Release the queue, including datagrams received during negotiation.
    Accept,
    /// Discard the queue and close both datagram directions, leaving the HTTP stream intact.
    Reject,
}

/// What prevented an application declaration or negotiation result from taking effect.
/// A repeated decision that already applies succeeds.
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum DatagramDecisionError {
    /// An attempted decision had no supporting declaration.
    #[snafu(transparent)]
    Declaration {
        /// The missing declaration or the request's lack of datagram semantics.
        source: DatagramUseError,
    },
    /// The request already permits delivery to the application.
    #[snafu(display("datagram delivery has already been authorized"))]
    Accepted,
    /// The application already requested deferred delivery.
    #[snafu(display("datagram delivery awaits an application decision"))]
    Deferred,
    /// The application has closed both datagram directions.
    #[snafu(transparent)]
    Rejected {
        /// The result of the negotiation.
        source: DatagramsRejectedError,
    },
    /// A protocol that took over the request now controls delivery.
    #[snafu(display("the request protocol controls datagram delivery"))]
    ProtocolControlled,
    /// The request ends and the datagram queue have been released.
    #[snafu(display("the request no longer retains datagram state"))]
    RequestReleased,
    /// The connection ended before an operation that requires a live negotiation.
    #[snafu(transparent)]
    ConnectionEnded {
        /// How the connection ended.
        source: ConnectionEndedError,
    },
}

#[derive(Clone, Copy)]
pub(crate) enum Action {
    Declare(DatagramDeclaration),
    Decide(DatagramDecision),
}

pub(crate) fn apply<S: DatagramConnection>(
    connection: &ConnectionHandle<S>,
    stream: StreamId,
    action: Action,
) -> Result<(), DatagramDecisionError> {
    lend_datagrams(connection, |loan| match loan {
        ConnectionLoan::Live(list_pat![datagrams, _, _]) => datagrams.apply(stream, action),
        ConnectionLoan::Ended(ended) => ended.kept.apply(stream, action, ended.end),
    })
}
