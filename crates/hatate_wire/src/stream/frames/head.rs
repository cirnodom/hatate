use super::{Head, ReadFirstFrameError, StreamKind};
use crate::{
    Role,
    frame::{
        Frame,
        codec::{ReadFrameError, ReadFrameHeadError, check_frame_type, read_length, read_type},
        set::FrameSetOn,
    },
    poisonable::PoisonableError,
};
use nitori_call::ReceiverAccess;
use nitori_codec::{DecodeFrom, DecodeOn, Poison, Whole};
use nitori_io::{Combine, Read, Value};
use sakuya_var_int::{VarInt, VarIntField};

/// Reads the Length of the frame whose Type `r#type` was read, after
/// checking the type, or `None` at the end of the stream.
pub(super) async fn read_after_type<
    L: FrameSetOn<K>,
    K: StreamKind,
    I: ReceiverAccess<Family: Read<Metadata = M>>,
    M: Combine + Unpin,
>(
    io: &mut I,
    role: Role,
    r#type: Value<VarIntField<VarInt>, M>,
) -> Result<Head<L, K, M>, ReadFrameHeadError<<I::Family as Read>::Error>> {
    let frame_type = check_frame_type::<L, K>(r#type.value.get(), role)
        .map_err(|source| ReadFrameHeadError::Unexpected { source })?;
    let length = read_length(&mut *io)
        .await
        .map_err(|source| ReadFrameHeadError::Frame { source })?;
    // invariant: the frame type is the value that was read at this width.
    let value =
        VarIntField::new(frame_type, r#type.value.width()).expect("the width held the value");
    Ok(Frame::from_parts(
        Value {
            value,
            metadata: r#type.metadata,
        },
        length,
        (),
    ))
}

/// The Type and Length of a frame, as read and before the type is checked.
struct HeadBytes<M> {
    r#type: Value<VarIntField<VarInt>, M>,
    length: Value<VarIntField<VarInt>, M>,
}

/// The head of the next frame as one value, or `None` if the stream ends
/// before its first byte: the value that is read as a [`Whole`].
///
/// The type is checked after the value is read: the check needs the role of
/// the endpoint, which a [`DecodeOn`] value has no place for.
struct NextHeadBytes<M>(Option<HeadBytes<M>>);

impl<'x, S, M> DecodeOn<&'x mut S> for NextHeadBytes<M>
where
    S: ReceiverAccess<Family: Read<Metadata = M>>,
    M: Combine + Unpin,
{
    type Error = ReadFrameError<<S::Family as Read>::Error>;

    type DecodingOn = impl Future<Output = Result<Self, Self::Error>>;
    fn decode_on(io: &'x mut S) -> Self::DecodingOn {
        async move {
            let Some(r#type) = read_type(&mut *io).await? else {
                return Ok(Self(None));
            };
            let length = read_length(&mut *io).await?;
            Ok(Self(Some(HeadBytes { r#type, length })))
        }
    }
}

/// Reads the head of the next frame as a [`Whole`] value on the poisonable IO
/// that `io` reaches, and checks its type, or `None` at the end of the stream
/// before the first byte.
///
/// A call dropped before the first byte leaves `io` as it was; one dropped or
/// failing after it leaves the poison state refusing every read.
///
/// The family of `io` is that of a poisonable IO, or one that reaches such
/// an IO and its poison state (`lent`): its reads fail as the poisonable's
/// do ([`PoisonableError`]).
pub(super) async fn read_head<L, K, A, E, M>(
    io: &mut A,
    role: Role,
) -> Result<Option<Head<L, K, M>>, ReadFirstFrameError<E>>
where
    L: FrameSetOn<K>,
    K: StreamKind,
    A: ReceiverAccess<Family: Read<Error = PoisonableError<E>, Metadata = M> + Poison>,
    M: Combine + Unpin,
{
    let Whole(NextHeadBytes(bytes)) = match Whole::<NextHeadBytes<M>>::decode_from(&mut *io).await {
        Ok(whole) => whole,
        Err(source) => {
            return Err(match source.into_host() {
                Ok(source) => ReadFirstFrameError::Head {
                    source: ReadFrameHeadError::Frame { source },
                },
                Err(source) => ReadFirstFrameError::Refused { source },
            });
        }
    };
    let Some(HeadBytes { r#type, length }) = bytes else {
        return Ok(None);
    };
    let frame_type = check_frame_type::<L, K>(r#type.value.get(), role).map_err(|source| {
        ReadFirstFrameError::Head {
            source: ReadFrameHeadError::Unexpected { source },
        }
    })?;
    // invariant: the frame type is the value that was read at this width.
    let value =
        VarIntField::new(frame_type, r#type.value.width()).expect("the width held the value");
    Ok(Some(Frame::from_parts(
        Value {
            value,
            metadata: r#type.metadata,
        },
        length,
        (),
    )))
}
