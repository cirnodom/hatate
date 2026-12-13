//! Adapters for writing one request stream frame.
//!
//! [`RequestStreamWriter::write_frame`] takes the adapter by value. Only
//! [`Data`] needs a payload length. The writer determines the compressed
//! length of [`Headers`] using the connection's QPACK table.

use super::{DataPayloadSink, RequestStreamWriter, WriteRequestStreamError};
use crate::{LayerOf, SharedConnection, quic::SendError};
use core::{future::Future, iter::Cloned};
use iku_semantics::field::{FieldLine, FieldSection};
use nitori_codec::{EncodeInto, EncodedLen, Widen};

pub use crate::Data;

/// A HEADERS frame carrying the supplied head or trailers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Headers<H>(pub H);

/// Supplies typed pseudo-headers and the ordinary field lines of one
/// HEADERS frame, in section order. The writer consumes the source once.
pub trait IntoHeaders {
    /// A source that transfers each line with its indexing policy.
    type Fields: IntoIterator<Item = FieldLine>;

    /// Decomposes the input before the writer checks the section.
    fn into_headers(self) -> crate::Headers<Self::Fields>;
}

impl<F: IntoIterator<Item = FieldLine>> IntoHeaders for crate::Headers<F> {
    type Fields = F;

    fn into_headers(self) -> Self {
        self
    }
}

impl<'a> IntoHeaders for &'a crate::Headers {
    type Fields = Cloned<<&'a FieldSection as IntoIterator>::IntoIter>;

    fn into_headers(self) -> crate::Headers<Self::Fields> {
        crate::Headers {
            pseudo: self.pseudo.clone(),
            fields: (&self.fields).into_iter().cloned(),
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
/// capabilities of its own input.
pub trait WriteFrame<S: SharedConnection>: private::Sealed + Sized {
    /// The writer error with this frame's payload errors, if any.
    type Error;

    #[doc(hidden)]
    fn write_to(
        self,
        writer: &mut RequestStreamWriter<S>,
    ) -> impl Future<Output = Result<(), Self::Error>>;
}

impl<S: SharedConnection, H: IntoHeaders> WriteFrame<S> for Headers<H> {
    type Error = WriteRequestStreamError<SendError<LayerOf<S::Choices>>>;

    async fn write_to(self, writer: &mut RequestStreamWriter<S>) -> Result<(), Self::Error> {
        writer.send_headers(self.0).await
    }
}

impl<S, P, O, E> WriteFrame<S> for Data<P>
where
    S: SharedConnection,
    P: EncodedLen<Length: Widen<u64>>,
    for<'s, 'a> P: EncodeInto<DataPayloadSink<'s, 'a, S>, Output = O, Error = E>,
{
    type Error = WriteRequestStreamError<SendError<LayerOf<S::Choices>>, P::LengthError, E>;

    async fn write_to(self, writer: &mut RequestStreamWriter<S>) -> Result<(), Self::Error> {
        writer.send_data(self.0).await
    }
}
