//! The frame types of a list of parts, and of the kinds of stream they are on.
//!
//! Each part claims numbers in the frame type registry ([`FramePart`]).
//! Some identify frames with a Length and others signal the start of a
//! bidirectional stream. Only the former can occur on a stream that
//! carries frames. Each part says which of them occur on each kind of
//! stream ([`FramePartOn`]). A list of parts combines the claims
//! ([`FrameSet`]) and the types on each kind of stream ([`FrameSetOn`]).
//! A frame on a stream of kind `K` has a type of the sum on `K`, or is
//! reserved or unknown ([`FrameType`](super::FrameType)). A value claimed
//! by the list but not on `K` is a connection error there.
use crate::{Role, registry::ClaimedValue, registry::ClaimedValues, stream::kind::StreamKind};
use frunk_core::{
    coproduct::{CNil, Coproduct},
    hlist::{HCons, HNil},
};
use sakuya_var_int::VarInt;

/// The properties of a frame type that the role rules of HTTP/3 ask about.
/// They hold without any connection state.
///
/// The frame types of each part on each kind of stream implement it, and so
/// do their sums.
pub trait FrameKind: Copy {
    /// Whether an endpoint of role `role` may receive a frame of this type;
    /// otherwise it is a connection error of type H3_FRAME_UNEXPECTED.
    fn receivable_by(self, role: Role) -> bool;
}

impl FrameKind for CNil {
    fn receivable_by(self, _role: Role) -> bool {
        match self {}
    }
}

impl<H: FrameKind, T: FrameKind> FrameKind for Coproduct<H, T> {
    fn receivable_by(self, role: Role) -> bool {
        match self {
            Coproduct::Inl(kind) => kind.receivable_by(role),
            Coproduct::Inr(kind) => kind.receivable_by(role),
        }
    }
}

/// One part of the frame types of a connection: the frame types defined by
/// RFC 9114, or those of one extension.
///
/// It is implemented by the marker type of each part. A list of parts
/// implements [`FrameSet`].
pub trait FramePart {
    /// The frame types this part claims that have a Length, across all
    /// kinds of stream.
    const FRAME_TYPES: &'static ClaimedValues;

    /// Values in the same registry that only signal the start of a
    /// bidirectional stream. Each is followed by the fields of that
    /// stream, with no Length. Leave these out of [`Self::FRAME_TYPES`].
    ///
    /// [`StreamPart`](crate::stream::part::StreamPart) decides whether to
    /// take a new stream. On a stream already carrying frames, a signal
    /// is rejected as soon as its Type has been read.
    const STREAM_SIGNALS: &'static ClaimedValues = &ClaimedValues::NONE;
}

/// The frame types a part has on streams of kind `K`.
///
/// Every part of a list implements it for each kind of stream that carries
/// frames, with [`CNil`] where it has none, so that the list can sum them.
#[diagnostic::on_unimplemented(
    message = "the part `{Self}` does not say which of its frame types appear on streams of kind `{K}`",
    label = "implement `FramePartOn<{K}>` for it, with `FrameType = CNil` if it has none there"
)]
pub trait FramePartOn<K: StreamKind>: FramePart {
    /// The frame types of this part that may appear on a stream of kind `K`,
    /// a subset of [`FRAME_TYPES`](FramePart::FRAME_TYPES).
    type FrameType: ClaimedValue + FrameKind;
}

/// The frame types of a list of parts, `HNil` or `HCons<P, Ps>` of a part
/// `P` and the list `Ps`.
pub trait FrameSet {
    /// All values claimed in the frame type registry, including the
    /// [`STREAM_SIGNALS`](Self::STREAM_SIGNALS) of this list.
    const FRAME_TYPES: &'static ClaimedValues;

    /// The union of the parts' [`FramePart::STREAM_SIGNALS`]. A list
    /// with no such parts may use the empty default.
    const STREAM_SIGNALS: &'static ClaimedValues = &ClaimedValues::NONE;

    /// Whether frame and signal claims are disjoint within and across
    /// parts, and none of the claimed values are
    /// reserved ([`is_reserved`](crate::registry::is_reserved)) or left
    /// by HTTP/2 ([`Http2FrameType`](super::Http2FrameType)).
    const CLAIMS_VALID: bool;
}

impl FrameSet for HNil {
    const FRAME_TYPES: &'static ClaimedValues = &ClaimedValues::NONE;
    const CLAIMS_VALID: bool = true;
}

impl<P: FramePart, Ps: FrameSet> FrameSet for HCons<P, Ps> {
    const FRAME_TYPES: &'static ClaimedValues = if P::STREAM_SIGNALS.is_empty() {
        &ClaimedValues::join(P::FRAME_TYPES, Ps::FRAME_TYPES)
    } else if P::FRAME_TYPES.is_empty() {
        &ClaimedValues::join(P::STREAM_SIGNALS, Ps::FRAME_TYPES)
    } else {
        &ClaimedValues::join(
            const { &ClaimedValues::join(P::FRAME_TYPES, P::STREAM_SIGNALS) },
            Ps::FRAME_TYPES,
        )
    };

    // Preserve a lone declaration so the common single-signal case is
    // one comparison, wherever the part occurs in the list.
    const STREAM_SIGNALS: &'static ClaimedValues = if P::STREAM_SIGNALS.is_empty() {
        Ps::STREAM_SIGNALS
    } else if Ps::STREAM_SIGNALS.is_empty() {
        P::STREAM_SIGNALS
    } else {
        &ClaimedValues::join(P::STREAM_SIGNALS, Ps::STREAM_SIGNALS)
    };

    const CLAIMS_VALID: bool = {
        let claims = ClaimedValues::join(P::FRAME_TYPES, P::STREAM_SIGNALS);
        Ps::CLAIMS_VALID
            && P::FRAME_TYPES.is_disjoint(P::STREAM_SIGNALS)
            && claims.is_disjoint(Ps::FRAME_TYPES)
            && claims.is_disjoint(&super::HTTP2_FRAME_TYPES)
            && claims.avoids_reserved()
    };
}

/// Test the syntax of a Type before attempting to read its Length.
#[inline]
pub(crate) fn is_stream_signal<L: FrameSet>(value: VarInt) -> bool {
    if const { L::STREAM_SIGNALS.is_empty() } {
        false
    } else if let Some(only) = const { L::STREAM_SIGNALS.single_point() } {
        value == only
    } else {
        L::STREAM_SIGNALS.contains(value)
    }
}

/// The frame types a list of parts has on streams of kind `K`: a
/// `Coproduct` of those of the parts ([`FramePartOn::FrameType`]), in the
/// order of the list, ending in `CNil`.
pub trait FrameSetOn<K: StreamKind>: FrameSet {
    /// A frame type a part of the list has on a stream of kind `K`.
    type FrameType: ClaimedValue + FrameKind;
}

impl<K: StreamKind> FrameSetOn<K> for HNil {
    type FrameType = CNil;
}

impl<K: StreamKind, P: FramePartOn<K>, Ps: FrameSetOn<K>> FrameSetOn<K> for HCons<P, Ps> {
    type FrameType = Coproduct<P::FrameType, Ps::FrameType>;
}
