//! The application can operate on each end of the CONNECT stream while
//! the session keeps ownership of the pair.
use core::pin::Pin;

use hatate_connection::{
    BuildHeaders, ConnectionHandle, Data, DataFrameWriter, DataPayload, DataStream,
    DataStreamReader, DecoderOrigins, DecoderOriginsOf, ReadRequestStreamError, ReceiveFrame,
    ReceivedFieldLine, ReceivedStart, RequestStreamWriter, SharedConnection,
    WriteRequestStreamError,
    frame::{IntoHeaders, WriteFrame},
    protocol::{ReadRequest, Selected, SendRequest},
    quic::StreamId,
};

use super::{MetadataOf, ReceiveErrorOf, SendErrorOf, WebTransportConnection};

type LineOf<S> =
    <DecoderOriginsOf<<S as SharedConnection>::Choices> as DecoderOrigins<MetadataOf<S>>>::Line;
type StartOf<'a, R, S> = ReceivedStart<R, MetadataOf<S>, LineOf<S>, &'a MetadataOf<S>>;

/// The receiving end lent by [`Session::connect_stream`](super::Session::connect_stream).
///
/// A client reads the response here, including any informational responses.
/// After a rejection it can read the rest of the response as frames or as a
/// data stream. Release both handles when a successful response establishes
/// the session.
pub struct ConnectStreamReader<'a, S: WebTransportConnection>(
    pub(super) Pin<&'a mut DataStreamReader<S>>,
);

impl<S: WebTransportConnection> ConnectStreamReader<'_, S> {
    /// The identifier of the CONNECT stream.
    pub fn id(&self) -> StreamId {
        self.0.id()
    }

    /// The connection that carries the CONNECT stream.
    pub fn connection_handle(&self) -> &ConnectionHandle<S> {
        self.0.connection_handle()
    }

    /// Reads another frame as [`DataStreamReader::next_frame`] does.
    /// A DATA payload borrows this handle until the application releases it.
    ///
    /// # Errors
    ///
    /// [`ReadRequestStreamError`], as for [`DataStreamReader::next_frame`].
    pub fn next_frame<'a, F>(
        &'a mut self,
    ) -> impl Future<Output = Result<Option<F>, ReadRequestStreamError<ReceiveErrorOf<S>>>>
    where
        F: ReceiveFrame<DataPayload<'a, S>>,
        <F::Builder as BuildHeaders>::Start:
            for<'m> From<StartOf<'m, <F::Builder as BuildHeaders>::Request, S>>,
        <F::Builder as BuildHeaders>::Line: From<ReceivedFieldLine<LineOf<S>>>,
        Selected<S::Composition>: ReadRequest<
                <F::Builder as BuildHeaders>::Storage,
                Request = <F::Builder as BuildHeaders>::Request,
            >,
    {
        self.0.as_mut().next_frame::<F>()
    }

    /// Borrows the DATA payloads as one [`DataStream`]. When it is released,
    /// [`next_frame`](Self::next_frame) resumes as for [`DataStreamReader`].
    pub fn data_stream(&mut self) -> DataStream<'_, S> {
        self.0.as_mut().data_stream()
    }
}

/// The sending end lent by [`Session::connect_stream`](super::Session::connect_stream).
///
/// A server writes the response here. Release both handles when it
/// establishes the session. Use [`Session::finish`](super::Session::finish)
/// or [`Session::abort`](super::Session::abort) to end the CONNECT stream.
pub struct ConnectStreamWriter<'a, S: WebTransportConnection>(
    pub(super) &'a mut RequestStreamWriter<S>,
);

impl<S: WebTransportConnection> ConnectStreamWriter<'_, S> {
    /// The identifier of the CONNECT stream.
    pub const fn id(&self) -> StreamId {
        self.0.id()
    }

    /// The connection that carries the CONNECT stream.
    pub const fn connection_handle(&self) -> &ConnectionHandle<S> {
        self.0.connection_handle()
    }

    /// Writes one HEADERS or DATA frame.
    ///
    /// # Errors
    ///
    /// The frame's write error, as for [`RequestStreamWriter::write_frame`].
    pub async fn write_frame<F: WriteFrame<S>>(&mut self, frame: F) -> Result<(), F::Error> {
        self.0.write_frame(frame).await
    }

    /// Writes a response head or trailers.
    ///
    /// # Errors
    ///
    /// [`WriteRequestStreamError`], as for [`RequestStreamWriter::write_headers`].
    pub async fn write_headers<H: IntoHeaders>(
        &mut self,
        headers: H,
    ) -> Result<(), WriteRequestStreamError<SendErrorOf<S>>>
    where
        Selected<S::Composition>: SendRequest<H::Request>,
    {
        self.0.write_headers(headers).await
    }

    /// Writes the payload as one DATA frame.
    ///
    /// # Errors
    ///
    /// The DATA write error, as for [`RequestStreamWriter::write_data`].
    pub async fn write_data<P>(
        &mut self,
        payload: P,
    ) -> Result<(), <Data<P> as WriteFrame<S>>::Error>
    where
        Data<P>: WriteFrame<S>,
    {
        self.0.write_frame(Data(payload)).await
    }

    /// Borrows a writer that sends each unit in a separate DATA frame.
    pub fn data_frame_writer(&mut self) -> DataFrameWriter<'_, S> {
        self.0.data_frame_writer()
    }
}
