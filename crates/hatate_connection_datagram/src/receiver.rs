//! Receiving the HTTP datagrams of a request stream ([`DatagramReceiver`]).
use core::future::{Future, poll_fn};

use hatate_connection::{
    LayerOf, RequestStreamReader,
    quic::{DatagramLayer, StreamId},
};

use crate::connection::{DatagramConnection, NoDatagramSemanticsError, declare, with_datagrams};

/// Takes the receiver of HTTP datagrams of a request stream from its reader.
pub trait DatagramReceiveExt<S: DatagramConnection> {
    /// The receiver of HTTP datagrams of this request stream, which declares
    /// that the request has semantics for them ([RFC 9297 §2]): it is not
    /// aborted for the datagrams that come for it.
    ///
    /// # Errors
    ///
    /// [`NoDatagramSemanticsError`]: the request reached its final response
    /// without them.
    ///
    /// # Panics
    ///
    /// When an earlier entry of the driver of the connection panicked, as
    /// every operation of its handles does.
    ///
    /// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
    fn datagram_receiver(&self) -> Result<DatagramReceiver<S>, NoDatagramSemanticsError>;
}

impl<S: DatagramConnection> DatagramReceiveExt<S> for RequestStreamReader<S> {
    fn datagram_receiver(&self) -> Result<DatagramReceiver<S>, NoDatagramSemanticsError> {
        let shared = self.shared_connection();
        let stream = self.id();
        declare(shared, stream, |loan| loan.datagrams.receiver_held(stream))?;
        Ok(DatagramReceiver {
            shared: shared.clone(),
            stream,
        })
    }
}

/// The receiver of the HTTP datagrams of a request stream ([RFC 9297
/// §2.1]): the payloads the connection kept for the stream, in the order
/// they came.
///
/// It is cloned to receive from more than one task: the clones take from the
/// same queue, and each payload goes to one of them. The connection keeps
/// the datagrams within the bounds of [`Config`](crate::Config), and drops
/// those that come once the receiving side of the stream is closed: when
/// its reader read the stream to its end, was stopped, gave the stream up,
/// failed or was dropped.
///
/// [RFC 9297 §2.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1
pub struct DatagramReceiver<S: DatagramConnection> {
    shared: S,
    stream: StreamId,
}

impl<S: DatagramConnection> Clone for DatagramReceiver<S> {
    fn clone(&self) -> Self {
        let stream = self.stream;
        with_datagrams(&self.shared, |_, loan| loan.datagrams.receiver_held(stream));
        Self {
            shared: self.shared.clone(),
            stream,
        }
    }
}

/// Dropped, the receiver no longer holds the stream: once none does, and
/// the application no longer holds the reader and the writer of the
/// stream, what is left in the queue is dropped.
impl<S: DatagramConnection> Drop for DatagramReceiver<S> {
    fn drop(&mut self) {
        let stream = self.stream;
        self.shared.with(|driver| {
            // A driver that cannot be entered is not used any more.
            S::lend_datagrams(driver, |loan| loan.datagrams.receiver_dropped(stream))
        });
    }
}

impl<S: DatagramConnection> DatagramReceiver<S> {
    /// The payload of the next HTTP datagram of the stream: the datagram as
    /// the layer gave it, read past its Quarter Stream ID. `None` once the
    /// receiving side of the stream is closed and the queue is empty, or the
    /// connection ended and the queue is empty.
    ///
    /// The future is cancel safe: one dropped before it completed takes no
    /// datagram.
    ///
    /// # Panics
    ///
    /// When polled after an earlier entry of the driver of the connection
    /// panicked, as every operation of its handles does.
    pub fn receive(
        &self,
    ) -> impl Future<Output = Option<<LayerOf<S::Choices> as DatagramLayer>::ReceivedDatagram>> + '_
    {
        poll_fn(move |cx| {
            with_datagrams(&self.shared, |state, loan| {
                loan.datagrams
                    .poll_receive(self.stream, state.end.is_some(), cx.waker())
            })
        })
    }
}
