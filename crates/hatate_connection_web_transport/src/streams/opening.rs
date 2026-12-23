//! Open an ordinary QUIC stream, then submit the first reliable write.
//! Stream credit and admission of data into the send buffer are independent.
use super::*;
use hatate_connection::{
    error::SharedBidirectionalStreamError,
    quic::{StreamCredit, StreamDirection, WriteReliablePrefix},
};
use hatate_wire_web_transport::StreamStart;
use nitori_sync::IsExclusive;

/// The session or transport could not be used to query or acquire a stream.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum StreamAccessError<L> {
    /// The session was rejected, closed or lost its connection.
    #[snafu(transparent)]
    Ended {
        /// The stream owner is no longer active.
        source: StreamsEndedError,
    },
    /// QUIC could not complete the operation.
    #[snafu(display("the QUIC stream operation failed"))]
    Layer {
        /// The transport's original error.
        source: L,
    },
}

/// The local transport retained another sending handle to a newly opened
/// WebTransport data stream.
#[derive(Debug, Snafu)]
#[snafu(display("the QUIC layer shared the sending end of stream {stream:?}"))]
pub struct SharedUnidirectionalStreamError {
    /// The stream whose sending direction was already shared.
    pub stream: StreamId,
}

/// A data stream could not be opened. `L` describes a transport error and
/// `H` a failure to take exclusive ownership of this kind of stream.
/// `P` reports a permanent refusal of the reliable initial write.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum OpenError<L, H, P> {
    /// The session or transport would not admit the operation.
    #[snafu(transparent)]
    Access {
        /// Why the operation could not proceed.
        source: StreamAccessError<L>,
    },
    /// The two fields of the stream header could not be encoded.
    #[snafu(display("the initial prefix could not be written"))]
    Header {
        /// Failure from the WebTransport header encoder.
        source: EncodingError,
    },
    /// The fresh sending end refused the initial reliable write.
    #[snafu(display("the transport refused the WebTransport stream header"))]
    Prefix {
        /// The permanent write failure. Temporary backpressure leaves the
        /// prefix with the transport and permits the open to complete.
        source: P,
    },
    /// The transport published the stream with another holder of a local end.
    #[snafu(display("the opened stream is shared"))]
    Shared {
        /// The affected stream and direction.
        source: H,
    },
}
pub(super) type Access<S> = StreamAccessError<<Layer<S> as QuicLayer>::Error>;
pub(super) type RawSend<S> = <Layer<S> as QuicLayer>::SendStream;
pub(super) type Options<S> = <RawSend<S> as WriteReliablePrefix>::Options;
pub(super) type Failure<S, H> =
    OpenError<<Layer<S> as QuicLayer>::Error, H, <RawSend<S> as WriteReliablePrefix>::PrefixError>;

impl<S: WebTransportConnection> SessionAddress<S> {
    fn with_layer<R>(&self, f: impl FnOnce(&Layer<S>) -> R) -> Option<R> {
        lend_sessions(&self.connection, |loan| match loan {
            ConnectionLoan::Live(list_pat![sessions, _, _])
                if sessions.state(self.session) != SessionState::Rejected =>
            {
                Some(f(&sessions.layer))
            }
            _ => None,
        })
    }
    fn layer(&self) -> Result<Layer<S>, Access<S>> {
        self.with_layer(Clone::clone)
            .ok_or(StreamAccessError::Ended {
                source: StreamsEndedError,
            })
    }
    /// Waits for `op` of the layer while the session goes on. The session can
    /// have ended when this gives what `op` did.
    fn wait_layer<'a, R: 'a>(
        &'a self,
        ticket: &'a mut Ticket,
        mut op: Pin<&'a mut impl Future<Output = Result<R, <Layer<S> as QuicLayer>::Error>>>,
    ) -> impl Future<Output = Result<R, Access<S>>> + 'a {
        let mut waiting = Waiting::new(self, Operation::UntilEnd, ticket);
        poll_fn(move |cx| {
            // Capture the whole cancellation guard, not a copy of its key.
            let registration = &mut waiting;
            // Before the layer is asked, for the session can end meanwhile.
            self.on(|b| b.live.until_end.wait(&mut registration.key, cx.waker()))?;
            // Outside the connection: a waker can be dropped at once.
            let result = core::task::ready!(op.as_mut().poll(cx));
            let _ = self.on(|b| b.live.until_end.forget(registration.key.take()));
            Poll::Ready(result.map_err(|source| StreamAccessError::Layer { source }))
        })
    }

    /// Has the session keep the ends of `opened`, whose header was submitted.
    fn keep<T, V>(
        &self,
        opened: T,
        keep: impl FnOnce(&mut SessionStreams<Layer<S>, Share<S>>, T) -> V,
        give_up: impl FnOnce(T),
    ) -> Result<V, Access<S>> {
        let mut opened = Some(opened);
        let kept = self.on(|b| opened.take().map(|opened| keep(b, opened)));
        if let Some(opened) = opened {
            give_up(opened);
        }
        kept?.ok_or(StreamAccessError::Ended {
            source: StreamsEndedError,
        })
    }
}

impl<S: WebTransportConnection> SessionAddress<S>
where
    Layer<S>: StreamCredit,
{
    /// Whether QUIC currently has stream credit in `direction`. This does
    /// not reserve credit, prepare a header, or consume a stream identifier.
    ///
    /// # Errors
    ///
    /// [`StreamAccessError`] if the session ended or QUIC failed.
    pub fn can_open(&self, direction: StreamDirection) -> Result<bool, Access<S>> {
        self.with_layer(|layer| layer.can_open(direction))
            .ok_or(StreamAccessError::Ended {
                source: StreamsEndedError,
            })?
            .map_err(|source| StreamAccessError::Layer { source })
    }
    /// Wait for stream credit without reserving it. Other opens may use
    /// the credit before this task opens a stream. The amount that can be
    /// written is independent of this limit.
    ///
    /// # Errors
    ///
    /// [`StreamAccessError`] if the session ended or QUIC failed.
    pub async fn wait_for_credit(&self, direction: StreamDirection) -> Result<(), Access<S>> {
        let layer = self.layer()?;
        self.wait_layer(
            &mut Ticket::default(),
            core::pin::pin!(layer.wait_for_credit(direction)),
        )
        .await
    }
}

use nitori_codec::host::EncodeHostExt as _;
use nitori_io::KnownLen as _;
type EncodingError = hatate_wire_web_transport::WriteStreamHeaderError<
    <nitori_call::Direct<&'static mut [u8]> as Write<()>>::Error,
>;

/// Two QUIC variable-length integers take at most sixteen bytes. The
/// encoding lives on the stack only for the submission of the write.
struct Prefix {
    bytes: [u8; 16],
    length: usize,
}

impl Prefix {
    fn new(start: StreamStart, stream: StreamId) -> Result<Self, EncodingError> {
        // Only a checked CONNECT stream can own a session.
        let session =
            SessionId::try_from(stream.get()).expect("a CONNECT stream identifies its session");
        let header = StreamHeader::new(start, session);
        let length = header.known_len();
        let mut bytes = [0; 16];
        (&mut bytes[..length]).sync_encode_unpin(header)?;
        Ok(Self { bytes, length })
    }

    fn submit<W: WriteReliablePrefix>(
        &self,
        writer: &mut W,
        options: W::Options,
    ) -> Result<VarInt, W::PrefixError> {
        writer.write_reliable_prefix(&self.bytes[..self.length], options)?;
        Ok(VarInt::from_u32(u32::try_from(self.length).expect(
            "two variable-length integers fit in sixteen bytes",
        )))
    }
}

impl<S: WebTransportConnection> SessionAddress<S>
where
    RawSend<S>: WriteReliablePrefix,
{
    /// Obtain a sending direction and submit the mandatory stream header
    /// with these options. Only the peer's stream limit can delay the open.
    /// A pending header precedes every subsequent write, FIN or reset.
    ///
    /// # Errors
    ///
    /// [`OpenError`] if the session ends, the layer fails to open a stream,
    /// the initial write fails permanently or the local end is shared.
    pub async fn open_unidirectional_with(
        &self,
        options: Options<S>,
    ) -> Result<Send<S>, Failure<S, SharedUnidirectionalStreamError>> {
        let layer = self.layer()?;
        let header = Prefix::new(StreamStart::Unidirectional, self.session)
            .map_err(|source| OpenError::Header { source })?;
        let mut writer = self
            .wait_layer(
                &mut Ticket::default(),
                core::pin::pin!(layer.open_unidirectional()),
            )
            .await?;
        if !writer.is_exclusive() {
            let stream = writer.stream_id();
            let _ = self.on(|b| b.live.shared_unidirectional(stream));
            return Err(OpenError::Shared {
                source: SharedUnidirectionalStreamError { stream },
            });
        }
        let length = header.submit(&mut writer, options).map_err(|source| {
            writer.reset(ErrorCode::H3_INTERNAL_ERROR);
            OpenError::Prefix { source }
        })?;
        Ok(self.keep(
            writer,
            |b, writer| self.send(b, writer, length),
            |mut writer| drop(writer.reset_stream_at(WT_SESSION_GONE, length)),
        )?)
    }

    /// Open both directions using these options for the initiating header.
    /// The reply has no header and becomes readable on local establishment.
    /// The header can wait for send space after both ends are returned.
    ///
    /// # Errors
    ///
    /// [`OpenError`] if the session ends, the layer fails to open a stream,
    /// the initial write fails permanently or a local end is shared.
    pub async fn open_bidirectional_with(
        &self,
        options: Options<S>,
    ) -> Result<BidirectionalStream<Receive<S>, Send<S>>, Failure<S, SharedBidirectionalStreamError>>
    {
        let layer = self.layer()?;
        let header = Prefix::new(StreamStart::Bidirectional, self.session)
            .map_err(|source| OpenError::Header { source })?;
        let pair = self
            .wait_layer(
                &mut Ticket::default(),
                core::pin::pin!(layer.open_bidirectional()),
            )
            .await?;
        let mut pair = hatate_connection::protocol::take_bidirectional(pair)
            .map_err(|source| OpenError::Shared { source })?;
        let length = header.submit(&mut pair.send, options).map_err(|source| {
            pair.receive.stop_sending(ErrorCode::H3_INTERNAL_ERROR);
            pair.send.reset(ErrorCode::H3_INTERNAL_ERROR);
            OpenError::Prefix { source }
        })?;
        Ok(self.keep(
            pair,
            |b, pair| BidirectionalStream {
                receive: self.receive(b, pair.receive, None),
                send: self.send(b, pair.send, length),
            },
            |mut pair| {
                pair.receive.stop_sending(WT_SESSION_GONE);
                let _ = pair.send.reset_stream_at(WT_SESSION_GONE, length);
            },
        )?)
    }
}
