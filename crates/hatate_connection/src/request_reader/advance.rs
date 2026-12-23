//! Reading up to the head of the next frame the connection knows: through a
//! reader borrowed for the whole read, or through the views a data stream
//! lends anew on each poll. Both run the same operation.
use core::{
    future::{Future, poll_fn},
    marker::PhantomData,
    pin::{Pin, pin},
};

use hatate_wire::stream::{
    LendFrameStream, NextFrameError, kind::RequestStreamKind, next_known_frame_lent,
};
use nitori_call::{
    AccessOperation, AccessPlan, Lent, ProvideAccess, Receiver, ReceiverAccess, ReceiverFamily,
    ViewLoan, ViewProjection, project_access,
};

use super::{Input, MessageReader, data_stream::DataFramesSource};
use crate::{
    ConnectionDriver, LayerOf, SharedConnection,
    error::StreamReadError,
    protocol::{RequestAbort, StreamSide, streams::Wires},
    quic::{Metadata, ReceiveError, StreamId},
    request_record::RequestRecord,
    state::RequestFrames,
    waiting::Waiting,
};

/// The failure of a read of the next frame through the view of a reader of
/// the connection `S`.
pub(super) type NextError<S> =
    NextFrameError<StreamReadError<ReceiveError<LayerOf<<S as SharedConnection>::Choices>>>>;

/// Where a read that holds the reader through views only finds an abort, and
/// leaves its task to be woken by one. `None` when no protocol part aborts
/// requests.
pub(super) struct Aborts<S>(Option<(RequestRecord, S, StreamId)>);

impl<S: SharedConnection> Aborts<S> {
    pub(super) fn of(reader: &MessageReader<S>) -> Self {
        Self(ConnectionDriver::<S::Composition>::TRACKS.then(|| {
            let shared = reader.connection.shared().clone();
            (reader.request.clone(), shared, reader.id)
        }))
    }
}

/// Reads the next frame through the views of `io`, unless a protocol part
/// aborts the request, which the reader has then carried out.
pub(super) async fn advance_lent<S, A>(
    io: &mut A,
    Aborts(aborts): Aborts<S>,
) -> Result<Option<Result<bool, NextError<S>>>, RequestAbort>
where
    S: SharedConnection,
    A: ReceiverAccess<Family = DataFramesSource<S>>,
{
    let mut abort = None;
    let mut waiting = Waiting::new();
    let advanced = {
        let mut advance = pin!(Advance::<S>(PhantomData).run_on(ReaderFramesAccess {
            io,
            abort: &mut abort,
        }));
        poll_fn(|cx| {
            let polled = advance.as_mut().poll(cx);
            if polled.is_pending()
                && let Some((request, shared, id)) = &aborts
            {
                waiting.on(shared, *id, StreamSide::Receive, cx);
                if request.abort_is_due(StreamSide::Receive) {
                    // The next view carries it out.
                    return advance.as_mut().poll(cx);
                }
            }
            polled
        })
        .await
    };
    abort.map_or(Ok(advanced), Err)
}

/// The access through which the read of the next frame reaches the frames
/// of the reader: the views of `io`, projected to what the reader has of
/// its stream ([`ReaderFrames`]).
struct ReaderFramesAccess<'a, A> {
    io: &'a mut A,
    abort: &'a mut Option<RequestAbort>,
}

impl<S, A> ProvideAccess for ReaderFramesAccess<'_, A>
where
    S: SharedConnection,
    A: ReceiverAccess<Family = DataFramesSource<S>>,
{
    type AccessFamily = ReaderFrames<S>;
    type Lentness = A::Lentness;

    fn access_plan<'b>(
        &'b mut self,
    ) -> impl AccessPlan<'b, Family = Self::AccessFamily, Lentness = Self::Lentness> {
        project_access::<_, ToReaderFrames>(&mut *self.io, self.abort)
    }
}

/// The receiver family whose views lend the frames of a reader of `S` to the
/// read of the next frame. It is private, so that the frame stream of a
/// reader is not lent to the application.
struct ReaderFrames<S>(PhantomData<fn(S) -> S>);

/// The view of [`ReaderFrames`]: what the reader has of its stream.
struct ReaderFramesView<'v, S: SharedConnection> {
    input: &'v mut Input<S::Composition>,
}

impl<S: SharedConnection> ReceiverFamily for ReaderFrames<S> {
    type ReceiverView<'v>
        = ReaderFramesView<'v, S>
    where
        Self: 'v;
}

// A frame-by-frame read holds the reader directly. Lend its input to
// the same operation that advances the data stream through projected views.
impl<S: SharedConnection> Receiver for ReaderFramesView<'_, S> {
    type Family = ReaderFrames<S>;

    fn view<'v>(self: Pin<&'v mut Self>) -> ReaderFramesView<'v, S>
    where
        Self::Family: 'v,
    {
        ReaderFramesView {
            input: self.get_mut().input,
        }
    }
}

struct Advance<S>(PhantomData<fn(S) -> S>);

impl<S, A> AccessOperation<A> for Advance<S>
where
    S: SharedConnection,
    A: ReceiverAccess<Family = ReaderFrames<S>>,
{
    type Output = Option<Result<bool, NextError<S>>>;
    type RunningOn = impl Future<Output = Self::Output>;

    fn run_on(self, mut io: A) -> Self::RunningOn {
        async move { next_known_frame_lent(&mut io).await }
    }
}

/// Reads the next frame of a reader borrowed for the whole read.
pub(super) async fn advance<S: SharedConnection>(
    input: &mut Input<S::Composition>,
) -> Option<Result<bool, NextError<S>>> {
    Advance::<S>(PhantomData)
        .run_on(&mut ReaderFramesView::<S> { input })
        .await
}

/// Projects a view of [`DataFramesSource`] to a view of [`ReaderFrames`].
struct ToReaderFrames;

impl<S: SharedConnection> ViewProjection<Lent<DataFramesSource<S>>> for ToReaderFrames {
    type State = Option<RequestAbort>;
    type Family = ReaderFrames<S>;

    fn project<'v>(
        view: ViewLoan<'v, DataFramesSource<S>>,
        abort: &'v mut Self::State,
    ) -> ReaderFramesView<'v, S>
    where
        Lent<DataFramesSource<S>>: 'v,
        Self::Family: 'v,
    {
        let input = view.project(|access| {
            let reader = &mut *access.into_pin().get_mut().reader;
            // A new operation can resume an earlier call in mid-header.
            // Stop before lending it any more bytes and retain the cause.
            if let Some(reason) = reader.aborted() {
                *abort = Some(reason);
            }
            Pin::new(&mut reader.input)
        });
        ReaderFramesView {
            input: input.get_mut(),
        }
    }
}

/// The reader lends its frames to the read of the next one.
impl<S: SharedConnection> LendFrameStream for ReaderFrames<S> {
    type Parts = Wires<S::Composition>;
    type Kind = RequestStreamKind;
    type Io = crate::state::RequestIo<S::Composition>;
    type Metadata = Metadata<LayerOf<S::Choices>>;

    fn frame_stream<'a, 'v>(
        view: Pin<&'a mut ReaderFramesView<'v, S>>,
    ) -> Option<&'a mut RequestFrames<S::Composition>>
    where
        Self: 'v,
    {
        view.get_mut().input.frames_mut()
    }
}
