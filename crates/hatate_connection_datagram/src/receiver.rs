//! Receiving the HTTP datagrams of a request stream ([`DatagramReceiver`]).
use core::future::{Future, poll_fn};

use hatate_connection::{
    ConnectionHandle, ConnectionLoan, IsExclusive, LayerOf, RequestStreamReader, RequestStreamRole,
    protocol::StreamSide,
    quic::{DatagramLayer, StreamId},
};
use nitori_driver::nitori_hetero::list_pat;

use crate::{
    DatagramParts, SplitDatagramsError,
    connection::{DatagramConnection, NoDatagramSemanticsError, lend_datagrams},
    ownership::{Acquisition, Share},
};

pub mod delivery;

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
    /// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
    fn datagram_receiver(&self) -> Result<DatagramReceiver<S>, NoDatagramSemanticsError>;

    /// Separates this reader from the right to receive HTTP datagrams.
    /// The returned stream continues at the same position. A successful
    /// split declares datagram semantics, just like [`Self::datagram_receiver`].
    /// Any receivers already taken keep sharing the same queue.
    ///
    /// # Errors
    ///
    /// [`SplitDatagramsError`] returns the original reader if the final
    /// response was reached without datagram semantics.
    fn split_datagrams(
        self,
    ) -> Result<DatagramParts<Self, DatagramReceiver<S>>, SplitDatagramsError<Self>>
    where
        Self: Sized;
}

impl<S: DatagramConnection, R: RequestStreamRole> DatagramReceiveExt<S>
    for RequestStreamReader<S, R>
{
    fn datagram_receiver(&self) -> Result<DatagramReceiver<S>, NoDatagramSemanticsError> {
        DatagramReceiver::acquire(self, Acquisition::Copy)
    }

    fn split_datagrams(
        self,
    ) -> Result<DatagramParts<Self, DatagramReceiver<S>>, SplitDatagramsError<Self>> {
        match DatagramReceiver::acquire(&self, Acquisition::Split) {
            Ok(receiver) => Ok(DatagramParts::new(self, receiver.share.origin(), receiver)),
            Err(source) => Err(SplitDatagramsError { end: self, source }),
        }
    }
}

impl<S: DatagramConnection> DatagramReceiver<S> {
    fn acquire(
        reader: &RequestStreamReader<S, impl RequestStreamRole>,
        how: Acquisition,
    ) -> Result<Self, NoDatagramSemanticsError> {
        let connection = reader.connection_handle();
        let stream = reader.id();
        let share = lend_datagrams(connection, |loan| -> Result<_, NoDatagramSemanticsError> {
            let attached = match loan {
                ConnectionLoan::Live(list_pat![datagrams, _, _]) => {
                    datagrams.declare(stream)?;
                    datagrams.receiver_held(stream);
                    datagrams.attached(stream)
                }
                ConnectionLoan::Ended(ended) => {
                    ended.kept.declare(stream)?;
                    ended.kept.receiver_held(stream);
                    ended.kept.attached(stream)
                }
            };
            Ok(Share::acquire(attached, StreamSide::Receive, how))
        })?;
        Ok(Self {
            connection: connection.clone(),
            stream,
            share,
        })
    }
}

impl<S: DatagramConnection> IsExclusive for DatagramReceiver<S> {
    fn is_exclusive(&self) -> bool {
        self.share.is_exclusive()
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
    pub(crate) share: Share,
    connection: ConnectionHandle<S>,
    stream: StreamId,
}

impl<S: DatagramConnection> Clone for DatagramReceiver<S> {
    fn clone(&self) -> Self {
        let stream = self.stream;
        lend_datagrams(&self.connection, |loan| match loan {
            ConnectionLoan::Live(list_pat![datagrams, _, _]) => {
                datagrams.receiver_held(stream);
            }
            ConnectionLoan::Ended(ended) => {
                ended.kept.receiver_held(stream);
            }
        });
        Self {
            share: self.share.clone(),
            connection: self.connection.clone(),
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
        lend_datagrams(&self.connection, |loan| match loan {
            ConnectionLoan::Live(list_pat![datagrams, _, _]) => {
                datagrams.receiver_dropped(stream);
            }
            ConnectionLoan::Ended(ended) => {
                ended.kept.receiver_dropped(stream);
            }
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
    pub fn receive(
        &self,
    ) -> impl Future<Output = Option<<LayerOf<S::Choices> as DatagramLayer>::ReceivedDatagram>> + '_
    {
        poll_fn(move |cx| {
            let stream = self.stream;
            lend_datagrams(&self.connection, |loan| match loan {
                ConnectionLoan::Live(list_pat![datagrams, _, _]) => {
                    datagrams.poll_receive(stream, cx.waker())
                }
                ConnectionLoan::Ended(ended) => ended.kept.poll_receive(stream),
            })
        })
    }
}
