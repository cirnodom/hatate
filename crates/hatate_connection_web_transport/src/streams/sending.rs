//! The application's end of a sending direction: writing, ending it and
//! waiting for the end to be acknowledged.
use super::*;

/// Why a reliable reset could not be requested.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum ResetError<E> {
    /// The session already stopped the sending direction.
    #[snafu(transparent)]
    Ended {
        /// The stream owner is no longer active.
        source: StreamsEndedError,
    },
    /// The offset plus the encoded WebTransport stream header cannot fit
    /// in a QUIC variable-length integer.
    #[snafu(display("the offset and header length exceed the QUIC limit"))]
    Offset,
    /// The offset is past the application data written so far, which is none:
    /// the transport has yet to take the whole stream header.
    #[snafu(display("no application data was written yet"))]
    Unwritten,
    /// QUIC could not honor the requested code or reliable prefix.
    #[snafu(display("the reliable reset was rejected"))]
    Stream {
        /// The refusal from QUIC.
        source: E,
    },
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SendPhase {
    Open,
    Finished,
    Reset,
}

/// Confirmation of the end actually chosen by this application.
/// The end of a sending direction acknowledged by the peer's transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Commitment {
    /// The peer acknowledged all sent data and FIN.
    Fin,
    /// The peer acknowledged the reset and the required data prefix.
    Reset {
        /// The WebTransport application error code.
        code: StreamErrorCode,
        /// The number of application bytes retained, excluding the stream header.
        offset: VarInt,
    },
}

/// Why an application could not confirm the end it requested.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum AwaitCommitError<E> {
    /// The application has requested neither FIN nor a reliable reset.
    #[snafu(display("the send direction is still open"))]
    StillOpen,
    /// QUIC observed a different end, for instance a reset replacing a FIN.
    #[snafu(display("the transport acknowledged another end ({observed:?})"))]
    Replaced {
        /// The end actually acknowledged, with any reliable size measured
        /// from the start of the QUIC stream.
        observed: quic::CommittedEnd,
    },
    /// The session ended before the transport could confirm the operation.
    #[snafu(transparent)]
    Ended {
        /// The stream owner is no longer active.
        source: StreamsEndedError,
    },
    /// The transport failed while awaiting confirmation.
    #[snafu(display("the transport could not confirm the end of the stream"))]
    Stream {
        /// The transport error.
        source: E,
    },
}
// Pending confirmations on a finished direction use its existing slot.
// A reset has no live write endpoint, so only that case uses until_end.
struct Confirmation<'a, S: WebTransportConnection> {
    streams: &'a SessionAddress<S>,
    id: StreamId,
    key: Registration<'a>,
}

impl<S: WebTransportConnection> Drop for Confirmation<'_, S> {
    fn drop(&mut self) {
        let Some(key) = self.key.take() else { return };
        let _ = self.streams.on(|b| {
            if let Some(Sending { end, .. }) =
                b.live.writes.get_mut(&self.id).and_then(Option::as_mut)
            {
                // This future borrows the only WT writer exclusively.
                end.waits_no_more(&mut b.live.wakes);
            } else {
                b.live.until_end.forget(Some(key));
            }
        });
    }
}

/// The application writer of a WebTransport data stream. Dropping it
/// before [`finish`](Self::finish) or [`reset_at`](Self::reset_at) requests
/// a reset with application code zero, keeping the header reliable.
pub struct Send<S: WebTransportConnection> {
    pub(super) streams: SessionAddress<S>,
    pub(super) io: Writer<S>,
    pub(super) head: VarInt,
    pub(super) phase: SendPhase,
    /// Whether the layer can have the waker of a wait for the acknowledgement.
    pub(super) awaited: bool,
}

impl<S: WebTransportConnection> Unpin for Send<S> {}
family_receiver!(impl [S:WebTransportConnection] for Send<S>);
impl<S: WebTransportConnection> Send<S> {
    /// The QUIC stream identifier.
    pub fn id(&self) -> StreamId {
        self.io.stream_id()
    }
    /// Wait for QUIC to confirm the requested FIN or reliable reset.
    /// This does not imply that the peer application consumed the bytes.
    /// Cancelling this wait leaves the writer and the requested end intact.
    ///
    /// # Errors
    ///
    /// [`AwaitCommitError`] distinguishes an open direction, an unexpected
    /// end, a terminated session and an error from the transport.
    pub async fn all_data_committed(
        &mut self,
    ) -> Result<Commitment, AwaitCommitError<<Writer<S> as Committed>::Error>> {
        if self.phase == SendPhase::Open {
            return Err(AwaitCommitError::StillOpen);
        }
        let id = self.id();
        let mut ticket = Ticket::default();
        let mut waiting = Confirmation {
            streams: &self.streams,
            id,
            key: Registration::new(&mut ticket),
        };
        let observed = poll_fn(|cx| {
            // The driver ends a direction whose header is not whole after it,
            // and wakes this task then. The transport has nothing to confirm
            // before.
            let after_header = self.streams.on(|b| {
                if b.live.headings.get_mut(id).is_none() {
                    return false;
                }
                if let Some(Sending { end, .. }) =
                    b.live.writes.get_mut(&id).and_then(Option::as_mut)
                {
                    let _ = end.observe(cx, Poll::<()>::Pending, &mut b.live.wakes);
                    waiting.key.arm();
                }
                true
            });
            // Outside the connection: a waker can be dropped at once.
            let status = match after_header {
                Ok(true) => return Poll::Pending,
                // The result of a session that ended may be there already.
                Ok(false) | Err(_) => self.io.poll_committed(cx),
            };
            self.awaited = status.is_pending();
            let ready = if status.is_ready() {
                Poll::Ready(())
            } else {
                Poll::Pending
            };
            let live = self.streams.on(|b| {
                if let Some(Sending { end, .. }) =
                    b.live.writes.get_mut(&id).and_then(Option::as_mut)
                {
                    if end.observe(cx, ready, &mut b.live.wakes).is_ready() {
                        waiting.key.take();
                        b.live.remove_write(id);
                    } else {
                        waiting.key.arm();
                    }
                } else if ready.is_ready() {
                    // An explicit reset needs no session-owned QUIC endpoint.
                    b.live.until_end.forget(waiting.key.take());
                } else {
                    b.live.until_end.wait(&mut waiting.key, cx.waker());
                }
            });
            match (status, live) {
                // Retain a completed result if the session ended before the
                // task got scheduled. A different end cannot confirm a FIN.
                (Poll::Ready(Ok(observed)), _) => Poll::Ready(Ok(observed)),
                (_, Err(source)) => Poll::Ready(Err(AwaitCommitError::Ended { source })),
                (Poll::Ready(Err(source)), Ok(())) => {
                    Poll::Ready(Err(AwaitCommitError::Stream { source }))
                }
                (Poll::Pending, Ok(())) => Poll::Pending,
            }
        })
        .await?;
        match (self.phase, observed) {
            (SendPhase::Finished, quic::CommittedEnd::Fin) => Ok(Commitment::Fin),
            (
                SendPhase::Reset,
                quic::CommittedEnd::Reset {
                    code,
                    reliable_size,
                },
            ) => {
                let Some(code) = StreamErrorCode::of(code) else {
                    return Err(AwaitCommitError::Replaced { observed });
                };
                let Some(offset) = reliable_size.checked_sub(self.head) else {
                    return Err(AwaitCommitError::Replaced { observed });
                };
                Ok(Commitment::Reset { code, offset })
            }
            _ => Err(AwaitCommitError::Replaced { observed }),
        }
    }
    /// Ask QUIC to finish the sending direction. The driver can keep
    /// observing this FIN if the application drops the writer.
    ///
    /// The FIN follows the stream header if QUIC has yet to take all of it.
    /// Until then a repeated call, or one after [`reset_at`](Self::reset_at),
    /// has no effect.
    ///
    /// # Errors
    ///
    /// [`StreamError`] if the session ended or the stream could not finish.
    pub fn finish(&mut self) -> Result<(), StreamError<quic::SendError<Layer<S>>>> {
        let id = self.id();
        let after_header = self.streams.on(|b| {
            let Some(heading) = b.live.headings.get_mut(id) else {
                return false;
            };
            heading.finish();
            if self.phase == SendPhase::Open
                && let Some(Sending { end, .. }) =
                    b.live.writes.get_mut(&id).and_then(Option::as_mut)
            {
                end.waits_no_more(&mut b.live.wakes);
            }
            true
        })?;
        if after_header {
            if self.phase == SendPhase::Open {
                self.phase = SendPhase::Finished;
            }
            return Ok(());
        }
        let ending = self.streams.on(|b| {
            let sending = b.live.writes.get_mut(&id).and_then(Option::as_mut);
            sending.and_then(|sending| sending.ending.take())
        })?;
        // Outside the connection: the layer can wake a task at once.
        if let Some(ending) = ending {
            ending.end(&mut self.io);
        }
        let finished = self.io.finish();
        let live = self.streams.on(|b| {
            if finished.is_ok()
                && let Some(Sending { end, .. }) =
                    b.live.writes.get_mut(&id).and_then(Option::as_mut)
            {
                end.waits_no_more(&mut b.live.wakes);
            }
        });
        if let Err(source) = finished {
            // The session can have ended, and reset the stream, meanwhile.
            live?;
            return Err(StreamError::classify(source, Layer::<S>::stop_code));
        }
        self.phase = SendPhase::Finished;
        Ok(())
    }
    /// Reset with this application code while retaining the first
    /// `offset` application bytes. The writer adds the size of any
    /// WebTransport header sent in this direction.
    ///
    /// The reset follows the stream header if QUIC has yet to take all of it.
    /// Until then it replaces an end asked for before.
    ///
    /// # Errors
    ///
    /// [`ResetError`] if the session ended, the resulting reliable size
    /// overflows or is past what was written, or QUIC refuses the reset.
    pub fn reset_at(
        &mut self,
        code: StreamErrorCode,
        offset: VarInt,
    ) -> Result<(), ResetError<quic::ResetError<Layer<S>>>> {
        let reliable =
            VarInt::new(self.head.get() + offset.get()).map_err(|_| ResetError::Offset)?;
        let id = self.id();
        let after_header = self.streams.on(|b| {
            let Some(heading) = b.live.headings.get_mut(id) else {
                return Ok(false);
            };
            if offset > VarInt::ZERO {
                return Err(ResetError::Unwritten);
            }
            heading.reset(code.http_code());
            Ok(true)
        })??;
        if after_header {
            self.phase = SendPhase::Reset;
            return Ok(());
        }
        // Outside the connection: the layer can wake a task at once.
        let reset = self.io.reset_stream_at(code.http_code(), reliable);
        let live = self.streams.on(|b| {
            if reset.is_ok() {
                b.live.remove_write(id);
            }
        });
        if let Err(source) = reset {
            // The session can have ended, and reset the stream, meanwhile.
            live?;
            return Err(ResetError::Stream { source });
        }
        self.phase = SendPhase::Reset;
        Ok(())
    }
}
pub(super) type WriteFamily<S> = <Writer<S> as Receiver>::Family;
pub(super) type WriteFailure<S, O> = <WriteFamily<S> as Write<O>>::Error;

impl<S: WebTransportConnection, O> Write<O> for Send<S>
where
    WriteFamily<S>: Write<O>,
    Layer<S>: PeerStopCode<WriteFailure<S, O>>,
{
    type Error = StreamError<WriteFailure<S, O>>;
    type Report = <WriteFamily<S> as Write<O>>::Report;
    fn poll_write<'v, B: Buf + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        input: &mut B,
        options: &O,
    ) -> Poll<WriteResult<Self, O>>
    where
        Self: 'v,
    {
        let empty = !input.has_remaining();
        host.get_pin_mut()
            .get_mut()
            .with_write(cx, empty, |io, cx| {
                let view = Pin::new(io).view();
                <WriteFamily<S> as Write<O>>::poll_write(core::pin::pin!(view), cx, input, options)
            })
    }
}

impl<S: WebTransportConnection> Drop for Send<S> {
    fn drop(&mut self) {
        let id = self.id();
        let after_header = self.streams.on(|b| {
            let Some(heading) = b.live.headings.get_mut(id) else {
                return false;
            };
            heading.let_go();
            b.live.remove_write(id);
            true
        });
        if !matches!(after_header, Ok(false)) {
            // The driver does the rest, or the end of the session did.
            return;
        }
        match self.phase {
            SendPhase::Open => {
                // A STOP can have caused QUIC to reset already, including
                // with a different code. Either way the app has let go.
                if let Ok(Some(Sending {
                    mut end,
                    header_len: head,
                    ..
                })) = self.streams.on(|b| b.live.remove_write(id))
                {
                    let _ = end
                        .quic
                        .reset_stream_at(StreamErrorCode::new(0).http_code(), head);
                }
            }
            SendPhase::Finished => {
                if self.awaited {
                    // Has the layer drop the waker now. It would do so when
                    // the driver takes over, inside the connection.
                    let noop = &mut Context::from_waker(Waker::noop());
                    let _ = self.io.poll_committed(noop);
                }
                let _ = self.streams.on(|b| {
                    if let Some(Sending {
                        end,
                        header_len: head,
                        ..
                    }) = b.live.remove_write(id)
                    {
                        b.live
                            .detached
                            .push(id, confirmed::Observer::new(end.quic, head));
                        b.live.wake_driver();
                    }
                });
            }
            SendPhase::Reset => {
                // It is still there if the driver reset it after its header.
                let _ = self.streams.on(|b| drop(b.live.remove_write(id)));
            }
        }
    }
}
