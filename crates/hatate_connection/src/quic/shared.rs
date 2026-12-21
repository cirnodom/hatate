//! Optional stream capabilities of a WebTransport layer.
use hatate_wire::error_code::ErrorCode;
use nitori_io::{Read, Write};
use sakuya_var_int::VarInt;

use super::{DatagramLayer, QuicLayer, ReceiveStream, ResetStreamAtLayer, SendStream};

/// Hand off a receiving direction without copying its read cursor.
pub trait IntoSharedReceiveStream: ReceiveStream {
    /// Every clone reads and stops the same receiving direction.
    type Shared: ReceiveStream<
            Family: Read<
                Error = <Self::Family as Read>::Error,
                Metadata = <Self::Family as Read>::Metadata,
            >,
        > + Clone;

    /// Keeps the stream identifier and all read progress.
    fn into_shared(self) -> Self::Shared;
}

/// Hand off a sending direction without copying its write cursor.
pub trait IntoSharedSendStream: SendStream {
    /// Every clone writes, finishes and resets the same sending direction.
    type Shared: SendStream<
            Family: Write<
                (),
                Error = <Self::Family as Write<()>>::Error,
                Report = <Self::Family as Write<()>>::Report,
            >,
        > + Clone;

    /// Keeps the stream identifier and all write progress.
    fn into_shared(self) -> Self::Shared;
}

/// The shared receiving direction provided by a layer.
pub type SharedRead<Y> = <<Y as QuicLayer>::ReceiveStream as IntoSharedReceiveStream>::Shared;
/// The shared sending direction provided by a layer.
pub type SharedWrite<Y> = <<Y as QuicLayer>::SendStream as IntoSharedSendStream>::Shared;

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
    fn reset_code(error: &super::ReceiveError<Self>) -> Option<ErrorCode>;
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

/// The layer capabilities used by WebTransport sessions.
pub trait WtLayer:
    PeerResetCode
    + PeerStopCode<super::SendError<Self>>
    + DatagramLayer
    + ResetStreamAtLayer<
        ReceiveStream: IntoSharedReceiveStream,
        SendStream: IntoSharedSendStream<
            Shared: Committed + ResetStreamAt<ResetError = ResetError<Self>>,
        >,
    >
{
}

impl<Y> WtLayer for Y where
    Y: PeerResetCode
        + PeerStopCode<super::SendError<Y>>
        + DatagramLayer
        + ResetStreamAtLayer<
            ReceiveStream: IntoSharedReceiveStream,
            SendStream: IntoSharedSendStream<
                Shared: Committed + ResetStreamAt<ResetError = ResetError<Y>>,
            >,
        >
{
}
