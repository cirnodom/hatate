//! The two fields that associate a data stream with its WebTransport session.
use hatate_wire::{
    error_code::{ErrorCode, ErrorCodeOf},
    registry::UnclaimedValueError,
};
use nitori_call::ReceiverAccess;
use nitori_codec::{DecodeFrom, EncodeInto, EncodeOn};
use nitori_io::{Combine, KnownLen, Value};
use sakuya_var_int::{
    VarInt, VarIntField,
    stream::{ReadVarIntError, WriteVarIntError},
};
use snafu::{ResultExt, Snafu};

/// The identifier of a client-initiated bidirectional CONNECT stream.
/// The identifier alone says nothing about whether the session is alive.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SessionId(VarInt);

impl SessionId {
    /// The complete stream identifier, including its two low zero bits.
    pub const fn get(self) -> VarInt {
        self.0
    }
}

impl TryFrom<VarInt> for SessionId {
    type Error = SessionIdError;
    fn try_from(value: VarInt) -> Result<Self, Self::Error> {
        if value.get().is_multiple_of(4) {
            Ok(Self(value))
        } else {
            Err(SessionIdError { value })
        }
    }
}

impl From<SessionId> for VarInt {
    fn from(id: SessionId) -> Self {
        id.0
    }
}

/// The value did not identify a client-initiated bidirectional stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("invalid WebTransport session ID {value}"))]
pub struct SessionIdError {
    value: VarInt,
}

impl SessionIdError {
    /// The identifier the peer sent.
    pub const fn value(&self) -> VarInt {
        self.value
    }
}

/// The stream type on a unidirectional stream, or the signal at the start of a
/// bidirectional stream. Each belongs to a different HTTP/3 registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StreamStart {
    /// The unidirectional stream type 0x54.
    Unidirectional,
    /// The bidirectional stream signal 0x41, with no Length.
    Bidirectional,
}

impl StreamStart {
    /// The integer on the wire.
    pub const fn value(self) -> VarInt {
        match self {
            Self::Unidirectional => super::STREAM,
            Self::Bidirectional => super::SIGNAL,
        }
    }
}

impl From<StreamStart> for VarInt {
    fn from(start: StreamStart) -> Self {
        start.value()
    }
}
impl TryFrom<VarInt> for StreamStart {
    type Error = UnclaimedValueError;
    fn try_from(value: VarInt) -> Result<Self, Self::Error> {
        match value {
            super::STREAM => Ok(Self::Unidirectional),
            super::SIGNAL => Ok(Self::Bidirectional),
            _ => Err(UnclaimedValueError::new(value)),
        }
    }
}

/// The start of a WebTransport data stream. Each field retains its encoded
/// width and carries the metadata read with it, or its own write options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamHeader<M = ()> {
    /// The stream type or bidirectional signal, at the start of the stream.
    pub signal: Value<VarIntField<StreamStart>, M>,
    /// The CONNECT stream this data stream belongs to.
    pub session: Value<VarIntField<SessionId>, M>,
}

impl StreamHeader {
    /// Encodes both fields at their shortest widths.
    pub fn new(signal: StreamStart, session: SessionId) -> Self {
        Self {
            signal: Value {
                value: VarIntField::shortest(signal),
                metadata: (),
            },
            session: Value {
                value: VarIntField::shortest(session),
                metadata: (),
            },
        }
    }
}

impl<M> KnownLen for StreamHeader<M> {
    type Length = usize;
    fn known_len(&self) -> usize {
        self.signal.value.encoded_len() + self.session.value.encoded_len()
    }
}

/// Failure to write a WebTransport stream header. The source counts
/// progress within the field that failed.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum WriteStreamHeaderError<E> {
    /// The first field was not accepted in full.
    #[snafu(display("writing the WebTransport stream type or signal failed"))]
    Signal {
        /// The write failure for the stream type or signal.
        source: WriteVarIntError<E>,
    },
    /// The first field was accepted, followed by an incomplete session ID.
    #[snafu(display("writing the WebTransport session ID failed"))]
    Session {
        /// The write failure for the session ID.
        source: WriteVarIntError<E>,
    },
}

impl<'a, S: ReceiverAccess, O, R: Combine, E> EncodeOn<&'a mut S> for StreamHeader<O>
where
    Value<VarIntField<StreamStart>, O>:
        for<'b> EncodeInto<&'b mut S, Output = R, Error = WriteVarIntError<E>>,
    Value<VarIntField<SessionId>, O>:
        for<'b> EncodeInto<&'b mut S, Output = R, Error = WriteVarIntError<E>>,
{
    type Error = WriteStreamHeaderError<E>;
    type Output = R;
    type EncodingOn = impl Future<Output = Result<R, Self::Error>>;
    fn encode_on(self, io: &'a mut S) -> Self::EncodingOn {
        async move {
            let first = self
                .signal
                .encode_into(&mut *io)
                .await
                .context(write_stream_header_error::SignalSnafu)?;
            let second = self
                .session
                .encode_into(io)
                .await
                .context(write_stream_header_error::SessionSnafu)?;
            Ok(first.combine(second))
        }
    }
}

/// Why a stream could not be associated with a WebTransport session.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum ReadStreamHeaderError<E> {
    /// The argument does not match the stream class whose start was claimed.
    #[snafu(display("the WebTransport stream start does not match its class"))]
    WrongStart {
        /// The integer outside the set of starts for this class.
        source: UnclaimedValueError,
    },
    /// The source ended or failed during the session ID.
    #[snafu(display("reading the WebTransport session ID failed"))]
    Read {
        /// The read failure and any progress.
        source: ReadVarIntError<E>,
    },
    /// A complete session ID has invalid low bits.
    #[snafu(transparent)]
    Invalid {
        /// The invalid session ID.
        source: SessionIdError,
    },
}

impl<E: ErrorCodeOf<ErrorCode>> ErrorCodeOf<ErrorCode> for ReadStreamHeaderError<E> {
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::WrongStart { .. } => None,
            Self::Read { source } => source.host_error().and_then(ErrorCodeOf::error_code),
            Self::Invalid { .. } => Some(ErrorCode::H3_ID_ERROR),
        }
    }
}

/// The classifier already read the first field. Decode only the session ID.
pub(super) async fn finish_header<I: ReceiverAccess, M, E>(
    kind: StreamStart,
    field: Value<VarIntField<VarInt>, M>,
    io: &mut I,
) -> Result<StreamHeader<M>, ReadStreamHeaderError<E>>
where
    Value<VarIntField<VarInt>, M>: for<'b> DecodeFrom<&'b mut I, Error = ReadVarIntError<E>>,
{
    if field.value.get() != kind.value() {
        return Err(ReadStreamHeaderError::WrongStart {
            source: UnclaimedValueError::new(field.value.get()),
        });
    }
    let id = Value::<VarIntField<VarInt>, M>::decode_from(io)
        .await
        .context(read_stream_header_error::ReadSnafu)?;
    let checked = SessionId::try_from(id.value.get())?;
    // Both conversions keep the exact integer at its original width.
    Ok(StreamHeader {
        signal: Value {
            value: VarIntField::new(kind, field.value.width())
                .expect("the same stream start fits its width"),
            metadata: field.metadata,
        },
        session: Value {
            value: VarIntField::new(checked, id.value.width())
                .expect("the same session ID fits its width"),
            metadata: id.metadata,
        },
    })
}
