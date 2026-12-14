//! The capsules the session writes: WT_CLOSE_SESSION, which ends the
//! session ([`Session::close`]), and WT_DRAIN_SESSION
//! ([`Session::request_drain`]), each the payload of a DATA frame of its own.
use core::pin::Pin;

use hatate_connection::{FinishRequestStreamError, WriteRequestStreamError, frame::Data};
use hatate_wire_web_transport::WT_SESSION_GONE;
use iku_capsule::{CapsuleHeader, WriteCapsuleHeaderError, WriteCapsuleHeaderExt as _};
use iku_web_transport::{
    CloseSession, DrainSession, WriteCloseSessionValueError, WriteCloseSessionValueExt as _,
};
use nitori_call::ReceiverAccess;
use nitori_codec::{EncodeOn, EncodedLen, Widen};
use nitori_io::{Combine, Write};
use snafu::{ResultExt as _, Snafu};

use super::{ConnectWriter, InactiveSessionError, SendErrorOf, Session, terminate};
use crate::connection::WebTransportConnection;

/// A WT_CLOSE_SESSION capsule, written whole as the payload of one DATA
/// frame.
struct CloseSessionCapsule<'a>(&'a CloseSession);

/// A WT_DRAIN_SESSION capsule, written whole as the payload of one DATA
/// frame: its header, with no value.
struct DrainSessionCapsule;

/// The length of a capsule with `header`: the header and the value.
fn capsule_len(header: CapsuleHeader) -> u64 {
    let header_len =
        header.capsule_type_field().encoded_len() + header.length_field().encoded_len();
    Widen::<u64>::widen(header_len) + header.length().get()
}

impl EncodedLen for CloseSessionCapsule<'_> {
    type Length = u64;
    type LengthError = !;

    async fn encoded_len(&mut self) -> Result<u64, !> {
        Ok(capsule_len(self.0.header().capsule_header()))
    }
}

/// The header, then the code and the message.
impl<A> EncodeOn<A> for CloseSessionCapsule<'_>
where
    A: ReceiverAccess<Family: Write<(), Report: Combine>>,
{
    type Output = <A::Family as Write<()>>::Report;
    type Error = WriteCloseSessionCapsuleError<<A::Family as Write<()>>::Error>;

    async fn encode_on(self, io: &mut A) -> Result<Self::Output, Self::Error> {
        let header = io
            .write_capsule_header(self.0.header().capsule_header())
            .await
            .context(write_close_session_capsule_error::HeaderSnafu)?;
        let value = io
            .write_close_session_value(self.0)
            .await
            .context(write_close_session_capsule_error::ValueSnafu)?;
        Ok(header.combine(value))
    }
}

impl EncodedLen for DrainSessionCapsule {
    type Length = u64;
    type LengthError = !;

    async fn encoded_len(&mut self) -> Result<u64, !> {
        Ok(capsule_len(DrainSession::header()))
    }
}

/// The header alone: the value is empty.
impl<A> EncodeOn<A> for DrainSessionCapsule
where
    A: ReceiverAccess<Family: Write<(), Report: Combine>>,
{
    type Output = <A::Family as Write<()>>::Report;
    type Error = WriteCapsuleHeaderError<<A::Family as Write<()>>::Error>;

    async fn encode_on(self, io: &mut A) -> Result<Self::Output, Self::Error> {
        io.write_capsule_header(DrainSession::header()).await
    }
}

/// Why a WT_CLOSE_SESSION capsule could not be written as the payload of a
/// DATA frame. `E` is the failure of the sending end of the stream.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum WriteCloseSessionCapsuleError<E> {
    /// The header could not be written.
    #[snafu(display("could not write the header of the WT_CLOSE_SESSION capsule"))]
    Header {
        /// Why.
        source: WriteCapsuleHeaderError<E>,
    },
    /// The value, the code and the message, could not be written.
    #[snafu(display("could not write the value of the WT_CLOSE_SESSION capsule"))]
    Value {
        /// Why.
        source: WriteCloseSessionValueError<E>,
    },
}

/// Why [`Session::close`] did not close the session. `W` is the failure of
/// the layer's sending end of the CONNECT stream.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum CloseSessionError<W> {
    /// The session is not established, or was terminated: it is closed once
    /// at most.
    #[snafu(display("the session writes no capsules"))]
    Inactive {
        /// Which.
        source: InactiveSessionError,
    },
    /// The DATA frame of the WT_CLOSE_SESSION capsule could not be written,
    /// as [`RequestStreamWriter::write_frame`] fails: the capsule was not
    /// sent, and the session is as the writer left it.
    ///
    /// [`RequestStreamWriter::write_frame`]: hatate_connection::RequestStreamWriter::write_frame
    #[snafu(display("could not write the WT_CLOSE_SESSION capsule"))]
    Write {
        /// Why.
        source: WriteRequestStreamError<W, !, WriteCloseSessionCapsuleError<W>>,
    },
    /// The CONNECT stream could not be finished after the WT_CLOSE_SESSION
    /// capsule, and the writer reset it, as
    /// [`RequestStreamWriter::finish`] does: the capsule was written, and
    /// the session is terminated.
    ///
    /// [`RequestStreamWriter::finish`]: hatate_connection::RequestStreamWriter::finish
    #[snafu(display("could not finish the CONNECT stream after WT_CLOSE_SESSION"))]
    Finish {
        /// Why.
        source: FinishRequestStreamError<W>,
    },
}

/// Why [`Session::request_drain`] did not send WT_DRAIN_SESSION. `W` is the
/// failure of the layer's sending end of the CONNECT stream.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum RequestDrainError<W> {
    /// The session is not established, or was terminated.
    #[snafu(display("the session writes no capsules"))]
    Inactive {
        /// Which.
        source: InactiveSessionError,
    },
    /// The DATA frame of the WT_DRAIN_SESSION capsule could not be written,
    /// as [`RequestStreamWriter::write_frame`] fails.
    ///
    /// [`RequestStreamWriter::write_frame`]: hatate_connection::RequestStreamWriter::write_frame
    #[snafu(display("could not write the WT_DRAIN_SESSION capsule"))]
    Write {
        /// Why.
        source: WriteRequestStreamError<W, !, WriteCapsuleHeaderError<W>>,
    },
}

impl<S: WebTransportConnection> Session<S> {
    /// Closes the session with `close`, its code and message ([draft §6]):
    /// writes a WT_CLOSE_SESSION capsule in a DATA frame of its own,
    /// finishes the CONNECT stream, and stops the peer from sending on it
    /// with WT_SESSION_GONE. The session is then terminated, and the peer
    /// finishes or resets its side of the stream.
    ///
    /// The session is closed once: a terminated session, whichever endpoint
    /// ended it, is not closed again.
    ///
    /// # Cancellation
    ///
    /// Dropped while it writes the capsule, the close leaves the DATA frame
    /// cut short, as a dropped [`RequestStreamWriter::write_frame`] does;
    /// the session is not terminated, and a later close fails to write.
    ///
    /// # Errors
    ///
    /// [`CloseSessionError`]: the session is not established or was
    /// terminated, the capsule could not be written, or the stream could not
    /// be finished after it.
    ///
    /// # Panics
    ///
    /// When an earlier entry of the driver of the connection panicked, as
    /// every operation of its handles does.
    ///
    /// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
    /// [`RequestStreamWriter::write_frame`]: hatate_connection::RequestStreamWriter::write_frame
    #[doc(alias = "WT_CLOSE_SESSION")]
    pub async fn close(
        self: Pin<&mut Self>,
        close: &CloseSession,
    ) -> Result<(), CloseSessionError<SendErrorOf<S>>> {
        self.check_active()
            .context(close_session_error::InactiveSnafu)?;
        let this = self.project();
        let ConnectWriter::Open(writer) = this.writer else {
            // invariant: the session resets or finishes its writer only when
            // it is terminated.
            unreachable!("an active session holds its writer")
        };
        writer
            .write_frame(Data(CloseSessionCapsule(close)))
            .await
            .context(close_session_error::WriteSnafu)?;
        let finished = this.writer.finish();
        let mut reader = this.reader;
        reader.as_mut().stop_sending(WT_SESSION_GONE);
        terminate(this.reading, &reader);
        finished.context(close_session_error::FinishSnafu)
    }

    /// Asks the peer to end the session as soon as it can ([draft §4.7]):
    /// writes a WT_DRAIN_SESSION capsule in a DATA frame of its own. The
    /// session goes on as before.
    ///
    /// # Errors
    ///
    /// [`RequestDrainError`]: the session is not established or was
    /// terminated, or the capsule could not be written.
    ///
    /// # Panics
    ///
    /// When an earlier entry of the driver of the connection panicked, as
    /// every operation of its handles does.
    ///
    /// [draft §4.7]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-4.7
    #[doc(alias = "WT_DRAIN_SESSION")]
    pub async fn request_drain(
        self: Pin<&mut Self>,
    ) -> Result<(), RequestDrainError<SendErrorOf<S>>> {
        self.check_active()
            .context(request_drain_error::InactiveSnafu)?;
        let ConnectWriter::Open(writer) = self.project().writer else {
            // invariant: as for `close`.
            unreachable!("an active session holds its writer")
        };
        writer
            .write_frame(Data(DrainSessionCapsule))
            .await
            .context(request_drain_error::WriteSnafu)
    }
}
