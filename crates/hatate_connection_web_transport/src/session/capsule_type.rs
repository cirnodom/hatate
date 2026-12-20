//! What this HTTP/3 session handles, on both input and output.

use iku_capsule::CapsuleType;
use iku_web_transport::WebTransportCapsuleType;

/// The cases that require action by the session. The raw header always
/// retains the actual code point, including for the flow-control group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SessionCapsuleType {
    CloseSession,
    DrainSession,
    FlowControl,
    MaxStreamData,
    StreamDataBlocked,
}

impl SessionCapsuleType {
    pub(super) const fn of(value: CapsuleType) -> Option<Self> {
        use WebTransportCapsuleType as Type;
        Some(match Type::from_capsule_type(value) {
            Some(Type::CloseSession) => Self::CloseSession,
            Some(Type::DrainSession) => Self::DrainSession,
            Some(
                Type::MaxData
                | Type::MaxStreamsBidirectional
                | Type::MaxStreamsUnidirectional
                | Type::DataBlocked
                | Type::StreamsBlockedBidirectional
                | Type::StreamsBlockedUnidirectional,
            ) => Self::FlowControl,
            Some(Type::MaxStreamData) => Self::MaxStreamData,
            Some(Type::StreamDataBlocked) => Self::StreamDataBlocked,
            Some(
                Type::Padding
                | Type::ResetStream
                | Type::StopSending
                | Type::StreamFin
                | Type::Stream,
            )
            | None => return None,
        })
    }
}
