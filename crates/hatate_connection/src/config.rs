//! Type choices and configuration for an HTTP/3 connection.
use core::{fmt, marker::PhantomData};

use nitori_buffer::record_queue::{
    IndexedRecordQueue, RecordQueue, WithByteCapacity, ring::RingRecordQueue,
};
use nitori_call::Receiver;
use nitori_io::{Combine, Read};
use sakuya_var_int::VarInt;

use crate::{
    EncoderEntryMeta,
    policy::{DynamicTablePolicy, NameListPolicy},
    quic::QuicLayer,
};

/// Associated types that parameterize a [`ConnectionDriver`](crate::ConnectionDriver)
/// and its [`SharedConnection`](crate::SharedConnection).
///
/// Most callers can use [`LayerChoices<Y>`] for the default configuration,
/// [`LayerChoices<Y, P>`] to plug in a custom [`DynamicTablePolicy`], or
/// [`LayerChoices<Y, P, S>`] to also choose where the encoder's dynamic table
/// keeps the names and values of its entries.
pub trait ConnectionChoices: 'static {
    /// The underlying QUIC layer. The reader combines metadata within
    /// fields and lends frames while retaining their headers in the stream.
    type Layer: QuicLayer<ReceiveStream: Receiver<Family: Read<Metadata: Combine + Clone + Unpin>>>
        + 'static;
    /// The QPACK encoder dynamic table insertion policy.
    type EncoderPolicy: DynamicTablePolicy + 'static = NameListPolicy;
    /// Where the QPACK encoder dynamic table keeps its entries.
    ///
    /// The encoder copies the name and the value of a field it inserts into
    /// this queue, one record per entry, the name followed by the value, so
    /// that an entry holds nothing of the allocation its field arrived in. The
    /// queue is built for the table capacity negotiated with the peer, as its
    /// byte capacity, when the connection learns the capacity.
    ///
    /// Before an insertion evicts any entry, the encoder asks the queue,
    /// with [`fits_after_discard_front`](RecordQueue::fits_after_discard_front),
    /// whether the new entry fits once the entries to evict are discarded. If
    /// it does not, the encoder neither evicts nor inserts, leaves the table
    /// as it was, and writes the field as a literal.
    ///
    /// The default [`RingRecordQueue`] keeps the entries in one buffer that
    /// grows up to the table capacity; whenever the table has room for an
    /// entry, it takes the entry. A [`BlockRecordQueue`] counts each block in
    /// full, so its block size should not be larger than the table capacity
    /// (otherwise not even one entry is stored), and it reads a record by
    /// position in time linear in the number of its records, so that
    /// looking an entry up in the encoder slows down as the table holds more
    /// entries.
    ///
    /// A queue must answer `fits_after_discard_front` as
    /// [`push_with`](RecordQueue::push_with) would. One that does not can make
    /// the encoder stop inserting entries; it does not make it panic.
    ///
    /// [`BlockRecordQueue`]: nitori_buffer::record_queue::block::BlockRecordQueue
    type EncoderTableStorage: RecordQueue<Meta = EncoderEntryMeta>
        + IndexedRecordQueue
        + WithByteCapacity
        + 'static = RingRecordQueue<EncoderEntryMeta>;
}

/// A [`ConnectionChoices`] implementation pairing a QUIC layer `Y` with an
/// encoder dynamic table policy `P` (defaulting to [`NameListPolicy`]) and the
/// storage `S` of the entries of the table (defaulting to a
/// [`RingRecordQueue`]).
pub struct LayerChoices<Y, P = NameListPolicy, S = RingRecordQueue<EncoderEntryMeta>>(
    PhantomData<Choice<Y, P, S>>,
);

/// What a [`LayerChoices`] names, without owning any of it.
type Choice<Y, P, S> = fn() -> (Y, P, S);

impl<Y, P, S> ConnectionChoices for LayerChoices<Y, P, S>
where
    Y: QuicLayer + 'static,
    crate::quic::Metadata<Y>: Combine + Clone + Unpin,
    P: DynamicTablePolicy + 'static,
    S: RecordQueue<Meta = EncoderEntryMeta> + IndexedRecordQueue + WithByteCapacity + 'static,
{
    type Layer = Y;
    type EncoderPolicy = P;
    type EncoderTableStorage = S;
}

/// The QUIC layer selected by `T`.
pub type LayerOf<T> = <T as ConnectionChoices>::Layer;

/// The QPACK encoder dynamic table policy selected by `T`.
pub type EncoderPolicyOf<T> = <T as ConnectionChoices>::EncoderPolicy;

/// The storage of the QPACK encoder dynamic table's entries selected by `T`.
pub type EncoderTableStorageOf<T> = <T as ConnectionChoices>::EncoderTableStorage;

/// QPACK configuration for a connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QpackConfig<P = NameListPolicy> {
    /// Maximum dynamic table capacity the local encoder will negotiate,
    /// bounded further by the peer's `SETTINGS_QPACK_MAX_TABLE_CAPACITY`.
    pub encoder_table_capacity: VarInt,
    /// Policy controlling which fields the encoder inserts into its dynamic
    /// table.
    pub encoder_policy: P,
}

impl<P: Default> Default for QpackConfig<P> {
    fn default() -> Self {
        Self {
            encoder_table_capacity: crate::MAXIMUM_TABLE_CAPACITY,
            encoder_policy: P::default(),
        }
    }
}

/// Configuration for a [`ConnectionDriver`](crate::ConnectionDriver) whose
/// type choices are `T`.
pub struct ConnectionConfig<T: ConnectionChoices> {
    /// QPACK encoder configuration.
    pub qpack: QpackConfig<T::EncoderPolicy>,
}

impl<T: ConnectionChoices> Clone for ConnectionConfig<T>
where
    T::EncoderPolicy: Clone,
{
    fn clone(&self) -> Self {
        Self {
            qpack: self.qpack.clone(),
        }
    }
}

impl<T: ConnectionChoices> fmt::Debug for ConnectionConfig<T>
where
    T::EncoderPolicy: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionConfig")
            .field("qpack", &self.qpack)
            .finish()
    }
}

impl<T: ConnectionChoices> PartialEq for ConnectionConfig<T>
where
    T::EncoderPolicy: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.qpack == other.qpack
    }
}

impl<T: ConnectionChoices> Eq for ConnectionConfig<T> where T::EncoderPolicy: Eq {}

impl<T: ConnectionChoices> Default for ConnectionConfig<T>
where
    T::EncoderPolicy: Default,
{
    fn default() -> Self {
        Self {
            qpack: QpackConfig::default(),
        }
    }
}
