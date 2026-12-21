//! The receiving end beneath a DATA payload lent to the application.
//! Keep the frame's original limit, including its poison state. Only an
//! operation that would touch the stream must first check request aborts.
use core::{
    marker::PhantomData,
    num::NonZeroUsize,
    pin::{Pin, pin},
    task::{Context, Poll},
};

use bytes::BufMut;
use nitori_call::{Receiver, ReceiverFamily};
use nitori_io::{ChunkResult, Min, Read, ReadChunk, ReadResult, Skip};

use super::{ReaderError, Stage};
use crate::{
    LayerOf, SharedConnection,
    codeless::Codeless,
    message::CancelOnDrop,
    quic::QuicLayer,
    request_record::RequestRecord,
    state::{PositionOf, RequestIo},
};

pub(super) type Source<S> = Codeless<
    <<LayerOf<<S as SharedConnection>::Choices> as QuicLayer>::ReceiveStream as Receiver>::Family,
    PositionOf<<S as SharedConnection>::Composition>,
>;

/// Receives bytes on behalf of one request, within a single frame.
pub struct DataSource<S>(PhantomData<fn(S) -> S>);

/// The fields of the request reader needed when reading the payload.
pub struct DataInput<'a, S: SharedConnection> {
    pub(super) stream: &'a mut RequestIo<S::Composition>,
    pub(super) stage: &'a mut Stage,
    pub(super) request: &'a RequestRecord,
    pub(super) cancellation: &'a mut CancelOnDrop<S>,
}

impl<S: SharedConnection> ReceiverFamily for DataSource<S> {
    type ReceiverView<'v>
        = DataInput<'v, S>
    where
        Self: 'v;
}

impl<S: SharedConnection> Receiver for DataInput<'_, S> {
    type Family = DataSource<S>;

    fn view<'v>(self: Pin<&'v mut Self>) -> DataInput<'v, S>
    where
        Self::Family: 'v,
    {
        let this = self.get_mut();
        DataInput {
            stream: this.stream,
            stage: this.stage,
            request: this.request,
            cancellation: this.cancellation,
        }
    }
}

impl<S: SharedConnection> DataInput<'_, S> {
    fn source(
        &mut self,
    ) -> Result<<Source<S> as ReceiverFamily>::ReceiverView<'_>, ReaderError<S>> {
        if *self.stage == Stage::Failed {
            return Err(ReaderError::<S>::Failed);
        }
        if let Some(reason) = self.cancellation.pending_abort(self.request) {
            // The frame still borrows the input. Stop it in place and
            // prevent release of its remaining bytes as a raw stream.
            *self.stage = Stage::Failed;
            self.stream.stop_borrowed(reason.code());
            self.cancellation.cancel_now();
            return Err(ReaderError::<S>::aborted(reason));
        }
        Ok(Pin::new(&mut *self.stream).view())
    }
}

impl<S: SharedConnection> Read for DataSource<S> {
    type Error = ReaderError<S>;
    type Metadata = <Source<S> as Read>::Metadata;

    fn poll_read<'v, B: BufMut + ?Sized>(
        view: Pin<&mut DataInput<'v, S>>,
        cx: &mut Context<'_>,
        destination: &mut B,
    ) -> Poll<ReadResult<Self>>
    where
        Self: 'v,
    {
        <Source<S> as Read>::poll_read(pin!(view.get_mut().source()?), cx, destination)
            .map_err(Into::into)
    }
}

impl<S: SharedConnection> ReadChunk for DataSource<S> {
    type Chunk = <Source<S> as ReadChunk>::Chunk;

    fn poll_read_chunk<'v>(
        view: Pin<&mut DataInput<'v, S>>,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<ChunkResult<Self>>
    where
        Self: 'v,
    {
        <Source<S> as ReadChunk>::poll_read_chunk(pin!(view.get_mut().source()?), cx, maximum)
            .map_err(Into::into)
    }
}

impl<S: SharedConnection> Skip for DataSource<S> {
    type Count = <Source<S> as Skip>::Count;

    fn poll_skip<'v, M>(
        view: Pin<&mut DataInput<'v, S>>,
        cx: &mut Context<'_>,
        maximum: M,
    ) -> Poll<Result<Option<Self::Count>, Self::Error>>
    where
        Self: 'v,
        M: Min<Self::Count, Output = Self::Count> + Clone,
    {
        <Source<S> as Skip>::poll_skip(pin!(view.get_mut().source()?), cx, maximum)
            .map_err(Into::into)
    }
}
