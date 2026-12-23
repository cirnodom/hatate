use hatate_wire::error_code::ErrorCode;
use nitori_sync::IsExclusive;

use crate::{
    error::SharedBidirectionalStreamError,
    protocol::StreamSide,
    quic::{BidirectionalStream, ReceiveStream, SendStream},
};

/// HTTP/3 needs both directions before it can dispatch an incoming
/// stream or open a request. On failure it gives up its own ends.
/// STOP_SENDING does not revoke other readers.
pub fn take_bidirectional<R: ReceiveStream + IsExclusive, W: SendStream + IsExclusive>(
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
