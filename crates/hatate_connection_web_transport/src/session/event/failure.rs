use hatate_connection::ReadRequestStreamError;
use iku_capsule::{ReadCapsuleHeaderError, SkipCapsuleValueError};
use iku_web_transport::ReadCloseSessionError;
use nitori_io::calls::ReadBeError;
use sakuya_var_int::stream::ReadVarIntError;

use super::NextEventError;

/// How reading a capsule failed, before the session acts on it.
pub(super) enum Failure<E> {
    /// The data stream failed.
    Read(ReadRequestStreamError<E>),
    /// The capsule is malformed or ends the session wrongly: the stream is
    /// reset with H3_MESSAGE_ERROR.
    Malformed(NextEventError<E>),
}

impl<E> Failure<E> {
    fn truncated() -> Self {
        Self::Malformed(NextEventError::Truncated)
    }
}

impl<E> From<ReadVarIntError<ReadRequestStreamError<E>>> for Failure<E> {
    fn from(error: ReadVarIntError<ReadRequestStreamError<E>>) -> Self {
        match error {
            ReadVarIntError::Incomplete { .. } => Self::truncated(),
            ReadVarIntError::Receiver { source, .. } => Self::Read(source),
        }
    }
}

impl<E> From<ReadCapsuleHeaderError<ReadRequestStreamError<E>>> for Failure<E> {
    fn from(error: ReadCapsuleHeaderError<ReadRequestStreamError<E>>) -> Self {
        match error {
            ReadCapsuleHeaderError::Type { source } | ReadCapsuleHeaderError::Length { source } => {
                source.into()
            }
        }
    }
}

impl<E> From<SkipCapsuleValueError<ReadRequestStreamError<E>>> for Failure<E> {
    fn from(error: SkipCapsuleValueError<ReadRequestStreamError<E>>) -> Self {
        match error {
            SkipCapsuleValueError::Incomplete { .. } => Self::truncated(),
            SkipCapsuleValueError::Receiver { source, .. } => Self::Read(source),
        }
    }
}

impl<E> From<ReadCloseSessionError<ReadRequestStreamError<E>>> for Failure<E> {
    fn from(error: ReadCloseSessionError<ReadRequestStreamError<E>>) -> Self {
        match error {
            ReadCloseSessionError::Code {
                source: ReadBeError::Incomplete { .. },
            }
            | ReadCloseSessionError::MessageIncomplete { .. } => Self::truncated(),
            ReadCloseSessionError::Code {
                source: ReadBeError::Receiver { source, .. },
            }
            | ReadCloseSessionError::MessageReceiver { source, .. } => Self::Read(source),
            ReadCloseSessionError::MessageNotUtf8 { source } => {
                Self::Malformed(NextEventError::CloseMessageNotUtf8 { source })
            }
        }
    }
}
