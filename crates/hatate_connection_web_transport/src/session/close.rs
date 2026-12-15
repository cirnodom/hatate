//! The capsules the session writes: WT_CLOSE_SESSION, which ends the
//! session ([`Session::close`]), and WT_DRAIN_SESSION
//! ([`Session::request_drain`]), each the payload of a DATA frame of its own.
use core::{
    pin::Pin,
    task::{Context, Poll},
};

use hatate_connection::{
    FinishRequestStreamError, RequestStreamWriter, WriteRequestStreamError, frame::Data,
};
use hatate_wire_web_transport::WT_SESSION_GONE;
use iku_capsule::{CapsuleHeader, WriteCapsuleHeaderError, WriteCapsuleHeaderExt as _};
use iku_web_transport::{
    CloseSession, DrainSession, WriteCloseSessionValueError, WriteCloseSessionValueExt as _,
};
use nitori_call::{
    AccessPlan, BorrowedReceiver, Direct, DirectAccess, Lent, ProvideAccess, ReceiverAccess,
    ViewLoan, ViewProjection, project_access,
};
use nitori_codec::{EncodeOn, Widen};
use nitori_io::{AtEnd, Combine, ExactLen, Write};
use snafu::{ResultExt as _, Snafu};

use super::{ConnectWriter, InactiveSessionError, Parts, SendErrorOf, Session, terminate};
use crate::connection::WebTransportConnection;

/// A WT_CLOSE_SESSION capsule, written whole as the payload of one DATA
/// frame.
struct CloseSessionCapsule<'a>(&'a CloseSession);

/// A WT_DRAIN_SESSION capsule, written whole as the payload of one DATA
/// frame: its header, with no value.
struct DrainSessionCapsule;

/// A capsule that tells its length: the access it provides gives the length
/// of the capsule as its exact remaining length, at once, and the capsule is
/// written as `V` writes it. The frame states the length before the payload.
struct Measured<V> {
    value: V,
    /// What the access is taken from: nothing is read from it.
    gate: DirectAccess<()>,
    length: CapsuleLength,
}

impl<V> Measured<V> {
    fn new(value: V, header: CapsuleHeader) -> Self {
        Self {
            value,
            gate: DirectAccess(()),
            length: CapsuleLength(capsule_len(header)),
        }
    }
}

/// The family of the access of a [`Measured`] capsule, which is its own state:
/// the length of the capsule.
struct CapsuleLength(u64);
nitori_call::family_receiver!(impl [] for CapsuleLength);

impl AtEnd for CapsuleLength {
    type RemainderError = !;
    fn poll_at_end<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
    ) -> Poll<Result<bool, !>>
    where
        Self: 'v,
    {
        Poll::Ready(Ok(host.get_pin_mut().0 == 0))
    }
}

impl ExactLen for CapsuleLength {
    type Length = u64;
    fn poll_remaining_len<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
    ) -> Poll<Result<u64, !>>
    where
        Self: 'v,
    {
        Poll::Ready(Ok(host.get_pin_mut().0))
    }
}

/// The view of the capsule's length, in place of the gate's.
struct AsCapsuleLength;

impl ViewProjection<Lent<Direct<()>>> for AsCapsuleLength {
    type State = CapsuleLength;
    type Family = CapsuleLength;
    fn project<'v>(
        _: ViewLoan<'v, Direct<()>>,
        length: &'v mut CapsuleLength,
    ) -> BorrowedReceiver<'v, CapsuleLength>
    where
        Lent<Direct<()>>: 'v,
        CapsuleLength: 'v,
    {
        BorrowedReceiver(Pin::new(length))
    }
}

impl<V> ProvideAccess for Measured<V> {
    type AccessFamily = CapsuleLength;
    type Lentness = <DirectAccess<()> as ProvideAccess>::Lentness;
    fn access_plan<'a>(
        &'a mut self,
    ) -> impl AccessPlan<'a, Family = Self::AccessFamily, Lentness = Self::Lentness> {
        project_access::<_, AsCapsuleLength>(&mut self.gate, &mut self.length)
    }
}

/// The capsule is written as its value is.
impl<'x, A, V: EncodeOn<&'x mut A>> EncodeOn<&'x mut A> for Measured<V> {
    type Output = V::Output;
    type Error = V::Error;
    type Encoded = V::Encoded;
    type EncodingOn = V::EncodingOn;
    fn encode_on(self, io: &'x mut A) -> Self::EncodingOn {
        self.value.encode_on(io)
    }
}

/// The length of a capsule with `header`: the header and the value.
fn capsule_len(header: CapsuleHeader) -> u64 {
    let header_len =
        header.capsule_type_field().encoded_len() + header.length_field().encoded_len();
    Widen::<u64>::widen(header_len) + header.length().get()
}

/// The header, then the code and the message.
impl<'x, A> EncodeOn<&'x mut A> for CloseSessionCapsule<'_>
where
    A: ReceiverAccess<Family: Write<(), Report: Combine>>,
{
    type Output = <A::Family as Write<()>>::Report;
    type Error = WriteCloseSessionCapsuleError<<A::Family as Write<()>>::Error>;

    type EncodingOn = impl Future<Output = Result<Self::Output, Self::Error>>;
    fn encode_on(self, io: &'x mut A) -> Self::EncodingOn {
        async move {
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
}

/// The header alone: the value is empty.
impl<'x, A> EncodeOn<&'x mut A> for DrainSessionCapsule
where
    A: ReceiverAccess<Family: Write<(), Report: Combine>>,
{
    type Output = <A::Family as Write<()>>::Report;
    type Error = WriteCapsuleHeaderError<<A::Family as Write<()>>::Error>;

    type EncodingOn = impl Future<Output = Result<Self::Output, Self::Error>>;
    fn encode_on(self, io: &'x mut A) -> Self::EncodingOn {
        async move { io.write_capsule_header(DrainSession::header()).await }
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
    /// as [`RequestStreamWriter::write_frame`] fails: the session reset the
    /// CONNECT stream and stopped the peer from sending on it with
    /// WT_SESSION_GONE, and is terminated.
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
    /// as [`RequestStreamWriter::write_frame`] fails: the capsules of the
    /// CONNECT stream are broken off, and the session reset the stream and
    /// stopped the peer from sending on it with WT_SESSION_GONE, and is
    /// terminated.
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
    /// with WT_SESSION_GONE. The peer finishes or resets its side of the
    /// stream.
    ///
    /// The session is terminated by the close, from its start, whatever
    /// comes of the writing: a capsule that could not be written leaves the
    /// stream reset and the peer stopped, with WT_SESSION_GONE. Either way,
    /// once the close returns or is dropped, the HTTP datagrams of the
    /// session are no longer sent, and the connection no longer keeps it.
    /// The session is closed once: a terminated session, whichever endpoint
    /// ended it, is not closed again.
    ///
    /// # Cancellation
    ///
    /// Dropped while it writes the capsule, the close leaves the DATA frame
    /// cut short, as a dropped [`RequestStreamWriter::write_frame`] does,
    /// and resets the stream and stops the peer from sending on it, with
    /// WT_SESSION_GONE.
    ///
    /// # Errors
    ///
    /// [`CloseSessionError`]: the session is not established or was
    /// terminated, the capsule could not be written, or the stream could not
    /// be finished after it; the session is terminated by all but the
    /// first.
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
        let parts = self.parts();
        // [draft §6]: sending the capsule terminates the session; the close
        // does, from its start.
        terminate(parts.reading, &parts.reader);
        let mut write = CapsuleWrite::new(parts);
        write
            .writer()
            .write_frame(Data(Measured::new(
                CloseSessionCapsule(close),
                close.header().capsule_header(),
            )))
            .await
            .context(close_session_error::WriteSnafu)?;
        let mut parts = write.written();
        let finished = parts.writer.finish();
        parts.reader.as_mut().stop_sending(WT_SESSION_GONE);
        finished.context(close_session_error::FinishSnafu)
    }

    /// Asks the peer to end the session as soon as it can ([draft §4.7]):
    /// writes a WT_DRAIN_SESSION capsule in a DATA frame of its own. The
    /// session goes on as before.
    ///
    /// # Cancellation
    ///
    /// Dropped while it writes the capsule, the request leaves the DATA
    /// frame cut short, as a dropped [`RequestStreamWriter::write_frame`]
    /// does, and the capsules of the CONNECT stream broken off: the session
    /// resets the stream and stops the peer from sending on it, with
    /// WT_SESSION_GONE, and is terminated.
    ///
    /// # Errors
    ///
    /// [`RequestDrainError`]: the session is not established or was
    /// terminated, or the capsule could not be written, which terminates
    /// the session.
    ///
    /// # Panics
    ///
    /// When an earlier entry of the driver of the connection panicked, as
    /// every operation of its handles does.
    ///
    /// [draft §4.7]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-4.7
    /// [`RequestStreamWriter::write_frame`]: hatate_connection::RequestStreamWriter::write_frame
    #[doc(alias = "WT_DRAIN_SESSION")]
    pub async fn request_drain(
        self: Pin<&mut Self>,
    ) -> Result<(), RequestDrainError<SendErrorOf<S>>> {
        self.check_active()
            .context(request_drain_error::InactiveSnafu)?;
        let mut write = CapsuleWrite::new(self.parts());
        write
            .writer()
            .write_frame(Data(Measured::new(
                DrainSessionCapsule,
                DrainSession::header(),
            )))
            .await
            .context(request_drain_error::WriteSnafu)?;
        write.written();
        Ok(())
    }
}

/// The parts of a session while it writes a capsule on the CONNECT stream.
/// Dropped before the capsule is written, because the write failed or was
/// dropped, the write leaves the capsules of the stream broken off: the
/// session resets the stream and stops the peer from sending on it, with
/// WT_SESSION_GONE, and is terminated.
struct CapsuleWrite<'a, S: WebTransportConnection> {
    /// The parts, until the capsule is written.
    parts: Option<Parts<'a, S>>,
}

impl<'a, S: WebTransportConnection> CapsuleWrite<'a, S> {
    /// For an active session, whose writer is open.
    const fn new(parts: Parts<'a, S>) -> Self {
        Self { parts: Some(parts) }
    }

    /// The writer of the CONNECT stream.
    fn writer(&mut self) -> &mut RequestStreamWriter<S> {
        let Some(Parts {
            writer: ConnectWriter::Open(writer),
            ..
        }) = &mut self.parts
        else {
            // invariant: the session resets or finishes its writer only
            // when it is terminated, or after the capsule is written.
            unreachable!("an active session holds its writer")
        };
        writer
    }

    /// The capsule is written: the parts, given back.
    fn written(mut self) -> Parts<'a, S> {
        self.parts
            .take()
            // invariant: they are taken here only, which consumes the write.
            .expect("the parts are held until the capsule is written")
    }
}

impl<S: WebTransportConnection> Drop for CapsuleWrite<'_, S> {
    fn drop(&mut self) {
        if let Some(mut parts) = self.parts.take() {
            parts.writer.reset(WT_SESSION_GONE);
            parts.reader.as_mut().stop_sending(WT_SESSION_GONE);
            terminate(parts.reading, &parts.reader);
        }
    }
}
