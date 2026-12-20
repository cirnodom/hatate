use hatate_wire::error_code::ErrorCode;

use crate::{
    error::SharedBidirectionalStreamError,
    protocol::StreamSide,
    quic::{BidirectionalStream, ReceiveStream, SendStream},
};

/// Whether the holder alone can operate this end of a stream or its
/// datagrams.
///
/// A type can support both sharing and this check. For example, a handle
/// may be [`Clone`] and exclusive until its first clone, then exclusive
/// again once the last other handle is gone.
///
/// An operation requiring exclusive ownership takes its inputs by value
/// and checks them before using them. Earlier checks cannot substitute
/// for this one, since the caller could have shared an input since then.
pub trait IsExclusive {
    /// Returns `true` if there is no other handle that can operate the same
    /// end independently, and none can be acquired without this holder
    /// sharing it again.
    ///
    /// Check the ability to act on this end. The peer, the opposite
    /// direction and internal transport state do not count as other
    /// holders. For instance, a layer may keep the buffers of a sending
    /// end alive after the application releases it. A count of references
    /// to those buffers does not establish who can write to the stream.
    ///
    /// Exclusivity implies neither that the end is open nor that it
    /// belongs with any other end.
    fn is_exclusive(&self) -> bool;
}

/// HTTP/3 needs both directions before it can dispatch an incoming
/// stream or open a request. On failure it gives up its own ends.
/// STOP_SENDING does not revoke other readers.
pub(crate) fn take_bidirectional<R: ReceiveStream + IsExclusive, W: SendStream + IsExclusive>(
    mut ends: BidirectionalStream<R, W>,
) -> Result<BidirectionalStream<R, W>, SharedBidirectionalStreamError> {
    let side = if !ends.receive.is_exclusive() {
        StreamSide::Receive
    } else if !ends.send.is_exclusive() {
        StreamSide::Send
    } else {
        return Ok(ends);
    };
    let stream = ends.receive.stream_id();
    ends.receive.stop_sending(ErrorCode::H3_INTERNAL_ERROR);
    ends.send.reset(ErrorCode::H3_INTERNAL_ERROR);
    Err(SharedBidirectionalStreamError { stream, side })
}
