//! What a reader gives up: the receiving end of its stream, which the
//! connection no longer reads.
use hatate_wire::stream::{FrameStream, kind::RequestStreamKind};
use nitori_call::Receiver;
use nitori_io::Read;

use crate::protocol::WireParts;

/// The receiving end of a request stream that its reader gave up
/// ([`RequestStreamReader::into_stream`](crate::RequestStreamReader::into_stream)), over the stream `R` of the QUIC
/// layer. The list `L` preserves the original frame classification even
/// after the reader no longer owns this stream.
pub enum ReleasedReceiveStream<
    R: Receiver<Family: Read>,
    L: hatate_wire::frame::set::FrameSetOn<RequestStreamKind> = WireParts,
> {
    /// The reader had read nothing: the stream as the layer gave it.
    Unread(R),
    /// The reader was at a frame: the frames of the stream, read from the
    /// next head on with the poison state the heads are read on.
    Frames(FrameStream<L, RequestStreamKind, R, <R::Family as Read>::Metadata>),
}
