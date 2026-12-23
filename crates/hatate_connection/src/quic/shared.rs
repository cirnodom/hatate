//! Optional stream capabilities of a WebTransport layer.
use hatate_wire::error_code::ErrorCode;
use nitori_call::Receiver;
use nitori_io::{Read, Write};
use nitori_sync::IntoShared;
use sakuya_var_int::VarInt;

use super::{
    DatagramLayer, Metadata, QuicLayer, ReceiveError, ReceiveStream, ResetStreamAtLayer, SendError,
    SendStream,
};

/// Give up reading a receiving direction that other handles may still hold.
///
/// [`stop_sending`](ReceiveStream::stop_sending) only asks the peer to stop;
/// the bytes that arrived can still be read. This operation also ends the
/// reading at this endpoint, for a protocol that aborts a stream while the
/// application keeps a handle of it.
pub trait AbortReading: ReceiveStream {
    /// Gives up reading, for every handle of this direction.
    ///
    /// It asks the peer to stop sending with `code` if the peer may still
    /// send, discards the bytes that were not read, and wakes the reads that
    /// wait on any handle. Those reads and all later ones fail, with an error
    /// that says this endpoint gave the direction up.
    ///
    /// It does not wait and reports nothing, since a direction that is over
    /// needs nothing more: an end or a failure that a read already reported
    /// stays as it is, and nothing happens once the layer has ended. If the
    /// peer was asked to stop before, it is not asked again, so the code it
    /// sees can be another than `code`.
    fn abort_reading(&mut self, code: ErrorCode);
}

/// The receiving direction of the layer `Y` once shared as `R` requires.
/// Every clone reads and stops the same direction, and keeps the stream
/// identifier and the read progress of the end it was made of.
pub type SharedRead<Y, R> = <<Y as QuicLayer>::ReceiveStream as IntoShared<R>>::Shared;
/// The sending direction of the layer `Y` once shared as `R` requires.
/// Every clone writes, finishes and resets the same direction, and keeps the
/// stream identifier and the write progress of the end it was made of.
pub type SharedWrite<Y, R> = <<Y as QuicLayer>::SendStream as IntoShared<R>>::Shared;

/// What a write to a sending end of the layer `Y` reports.
type SendReport<Y> = <<<Y as QuicLayer>::SendStream as Receiver>::Family as Write<()>>::Report;

/// Reset a sending direction while keeping a reliable prefix.
pub trait ResetStreamAt: SendStream {
    /// Why the transport could not accept the reset.
    type ResetError: core::error::Error + 'static;

    /// Retain the first `reliable_size` octets measured from stream start.
    /// Success means the transport accepted the reset, without implying
    /// acknowledgement by the receiver.
    ///
    /// # Errors
    ///
    /// Returns the transport's refusal, including a change of code or an
    /// increase of a previously chosen reliable size.
    fn reset_stream_at(
        &mut self,
        code: ErrorCode,
        reliable_size: VarInt,
    ) -> Result<(), Self::ResetError>;
}

/// The same reset failure before and after sharing the sending direction.
pub type ResetError<Y> = <<Y as QuicLayer>::SendStream as ResetStreamAt>::ResetError;

/// Attribution of peer signals, independent of the HTTP/3 code of a
/// transport failure. Synchronous inspection of the operation error only.
pub trait PeerResetCode: QuicLayer {
    /// The reset the peer sent, if this read error reports one.
    fn reset_code(error: &ReceiveError<Self>) -> Option<ErrorCode>;
}

/// Classifies errors of a particular sending operation without changing them.
pub trait PeerStopCode<E>: QuicLayer {
    /// The actual STOP_SENDING code, if that is what this failure reports.
    fn stop_code(error: &E) -> Option<ErrorCode>;
}

/// The end that the peer acknowledged in full.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommittedEnd {
    /// The peer acknowledged the stream through FIN.
    Fin,
    /// The peer acknowledged the reset and its reliable prefix.
    Reset {
        /// The application error on the reset.
        code: ErrorCode,
        /// The number of bytes delivered reliably from the stream start.
        reliable_size: VarInt,
    },
}

/// The terminal result remains observable on every clone, even after
/// delivery of another peer signal. A pending observer may be replaced.
pub trait Committed: SendStream {
    /// Why the sending direction could not reach an acknowledged end.
    type Error: core::error::Error + 'static;
    /// Poll for acknowledgement of FIN or a reliable reset.
    fn poll_committed(
        &mut self,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Result<CommittedEnd, Self::Error>>;
}

/// Which peer limit controls creation of an outgoing stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamDirection {
    /// Only the initiator sends.
    Unidirectional,
    /// Either endpoint sends.
    Bidirectional,
}

/// A snapshot or a cancellable wait, neither of which creates a stream.
pub trait StreamCredit: QuicLayer {
    /// A wait for an opening opportunity in one direction.
    type WaitForCredit<'a>: Future<Output = Result<(), Self::Error>>
    where
        Self: 'a;
    /// Whether the peer currently permits opening another stream.
    ///
    /// # Errors
    ///
    /// Returns the layer failure if the connection ended.
    fn can_open(&self, direction: StreamDirection) -> Result<bool, Self::Error>;
    /// Wait for credit without reserving it.
    fn wait_for_credit(&self, direction: StreamDirection) -> Self::WaitForCredit<'_>;
}

/// Put one indivisible write before all application bytes on a fresh
/// sending direction. Opening the stream itself only waits for stream credit.
///
/// Accepting this request does not reserve byte credit. The transport owns
/// the pending operation and retains no borrow of the caller's bytes. It
/// admits the entire prefix when the write can make that much progress,
/// even if the caller is only waiting on the opposite direction.
///
/// A FIN, reset or peer stop during that wait cannot overtake the prefix.
/// A reliable reset includes at least these bytes. When a peer stop has
/// already reached the fresh stream, honor it after installing the prefix.
/// This operation and the other write operations share the same cursor.
pub trait WriteReliablePrefix: SendStream {
    /// Options for the opening write. No other write inherits them.
    type Options: Default;
    /// A permanent refusal to install the prefix.
    type PrefixError: core::error::Error + 'static;

    /// Submit an initial reliable write. All copies see the same request.
    /// The caller supplies a complete encoded prefix and owns this end
    /// exclusively. The operation does not wait for a writable buffer.
    ///
    /// # Errors
    ///
    /// Returns a permanent refusal, for instance if this direction has
    /// already accepted data. Temporary write pressure keeps the operation
    /// pending in the transport after this method succeeds.
    fn write_reliable_prefix(
        &mut self,
        bytes: &[u8],
        options: Self::Options,
    ) -> Result<(), Self::PrefixError>;
}

/// The layer capabilities used by WebTransport sessions, which share the ends
/// of data streams with the application as `R` requires
/// ([`ConnectionChoices::StreamShare`](crate::ConnectionChoices::StreamShare)).
///
/// The shared ends report the same errors and metadata as the ends they were
/// made of.
pub trait WtLayer<R>:
    PeerResetCode
    + PeerStopCode<SendError<Self>>
    + DatagramLayer
    + ResetStreamAtLayer<
        ReceiveStream: IntoShared<
            R,
            Shared: AbortReading<
                Family: Read<Error = ReceiveError<Self>, Metadata = Metadata<Self>>,
            >,
        >,
        SendStream: IntoShared<
            R,
            Shared: SendStream<
                Family: Write<(), Error = SendError<Self>, Report = SendReport<Self>>,
            > + Committed
                        + ResetStreamAt<ResetError = ResetError<Self>>,
        >,
    >
{
}

impl<Y, R> WtLayer<R> for Y where
    Y: PeerResetCode
        + PeerStopCode<SendError<Y>>
        + DatagramLayer
        + ResetStreamAtLayer<
            ReceiveStream: IntoShared<
                R,
                Shared: AbortReading<Family: Read<Error = ReceiveError<Y>, Metadata = Metadata<Y>>>,
            >,
            SendStream: IntoShared<
                R,
                Shared: SendStream<
                    Family: Write<(), Error = SendError<Y>, Report = SendReport<Y>>,
                > + Committed
                            + ResetStreamAt<ResetError = ResetError<Y>>,
            >,
        >
{
}
