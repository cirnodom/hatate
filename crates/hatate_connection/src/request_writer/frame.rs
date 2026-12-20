//! Adapters for writing one request stream frame.
//!
//! [`RequestStreamWriter::write_frame`] takes the adapter by value. Only
//! [`Data`] needs a payload length. The writer determines the compressed
//! length of [`Headers`] using the connection's QPACK table.

use super::{DataPayloadSink, RequestStreamWriter, WriteRequestStreamError};
use crate::{LayerOf, RequestStreamRole, SharedConnection, quic::SendError};
use bytes::Bytes;
use core::future::Future;
use iku_semantics::field::{FieldLine, FieldSection};
use nitori_bytes::AsBuf;
use nitori_call::{IntoReceiverAccess, ReceiverAccess};
use nitori_codec::{EncodeInto, Widen};
use nitori_io::{AtEnd, ExactLen};

pub use crate::Data;

/// A HEADERS frame carrying the supplied head or trailers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Headers<H>(pub H);

/// Supplies typed pseudo-headers and the ordinary field lines of one
/// HEADERS frame, in section order. The writer consumes the source once.
/// The encoder may access and drop field storage under the shared connection
/// borrow. Its byte cursors and destructors must not reenter this connection.
pub trait IntoHeaders {
    /// The selected protocol's request pseudo-headers, owned or borrowed.
    type Request = crate::RequestPseudoHeaders;
    /// Storage of the names of ordinary field lines.
    type NameData: AsBuf = Bytes;
    /// Storage of the values of ordinary field lines.
    type ValueData: AsBuf = Bytes;
    /// A source that transfers each line with its indexing policy.
    type Fields: IntoIterator<Item = FieldLine<Self::NameData, Self::ValueData>>;

    /// Decomposes the input before the writer checks the section.
    fn into_headers(self) -> crate::Headers<Self::Fields, Self::Request>;
}

impl<R, N: AsBuf, V: AsBuf, F: IntoIterator<Item = FieldLine<N, V>>> IntoHeaders
    for crate::Headers<F, R>
{
    type Request = R;
    type NameData = N;
    type ValueData = V;
    type Fields = F;

    fn into_headers(self) -> Self {
        self
    }
}

impl<'a, R, N: AsBuf, V: AsBuf> IntoHeaders
    for &'a crate::Headers<FieldSection<FieldLine<N, V>>, R>
{
    type Request = &'a R;
    type NameData = &'a N;
    type ValueData = &'a V;
    type Fields = impl Iterator<Item = FieldLine<Self::NameData, Self::ValueData>>;

    fn into_headers(self) -> crate::Headers<Self::Fields, Self::Request> {
        crate::Headers {
            pseudo: match &self.pseudo {
                crate::PseudoHeaders::Request(r) => crate::PseudoHeaders::Request(r),
                crate::PseudoHeaders::Response(status) => crate::PseudoHeaders::Response(*status),
                crate::PseudoHeaders::Trailers => crate::PseudoHeaders::Trailers,
            },
            fields: self.fields.iter().map(|line| FieldLine {
                name: (&line.name).into(),
                value: (&line.value).into(),
                indexing: line.indexing,
            }),
        }
    }
}

mod private {
    pub trait Sealed {}

    impl<H> Sealed for super::Headers<H> {}
    impl<P> Sealed for super::Data<P> {}
}

/// A frame that the request stream writer can check and encode.
///
/// Implemented by [`Headers`] and [`Data`] so each requires only the
/// capabilities of its own input. The local role belongs to the writer
/// and the operation that uses it, so a frame bound can be shared by both roles.
pub trait WriteFrame<S: SharedConnection>: private::Sealed + Sized {
    /// The writer error with this frame's payload errors, if any.
    type Error;

    /// The future of one [`write_to`](Self::write_to); it owns the frame and
    /// borrows the writer.
    #[doc(hidden)]
    type WriteTo<'a, R: RequestStreamRole>: Future<Output = Result<(), Self::Error>>
    where
        S: 'a;

    #[doc(hidden)]
    fn write_to<R: RequestStreamRole>(
        self,
        writer: &mut RequestStreamWriter<S, R>,
    ) -> Self::WriteTo<'_, R>;
}

impl<S: SharedConnection, H: IntoHeaders> WriteFrame<S> for Headers<H>
where
    crate::protocol::Selected<S::Composition>: crate::protocol::SendRequest<H::Request>,
{
    type Error = WriteRequestStreamError<SendError<LayerOf<S::Choices>>>;

    type WriteTo<'a, R: RequestStreamRole>
        = impl Future<Output = Result<(), Self::Error>>
    where
        S: 'a;

    fn write_to<R: RequestStreamRole>(
        self,
        writer: &mut RequestStreamWriter<S, R>,
    ) -> Self::WriteTo<'_, R> {
        async move { writer.send_headers(self.0).await }
    }
}

impl<S, P, O, E> WriteFrame<S> for Data<P>
where
    S: SharedConnection,
    P: IntoReceiverAccess,
    P::Access: ReceiverAccess<Family: ExactLen<Length: Widen<u64>>>,
    for<'s, 'a> P::Access: EncodeInto<DataPayloadSink<'s, 'a, S>, Output = O, Error = E>,
{
    type Error = WriteRequestStreamError<
        SendError<LayerOf<S::Choices>>,
        <<P::Access as ReceiverAccess>::Family as AtEnd>::RemainderError,
        E,
    >;

    type WriteTo<'a, R: RequestStreamRole>
        = impl Future<Output = Result<(), Self::Error>>
    where
        S: 'a;

    fn write_to<R: RequestStreamRole>(
        self,
        writer: &mut RequestStreamWriter<S, R>,
    ) -> Self::WriteTo<'_, R> {
        async move { writer.stream.send_data(self.0.into_receiver_access()).await }
    }
}
