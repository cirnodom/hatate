//! The parts of a connection: what it is made of, declared for the driver,
//! and the driver they compose.
use alloc::vec::Vec;
use core::{
    future::Future,
    marker::PhantomData,
    pin::Pin,
    task::{Context, Poll, Waker},
};

use hatate_qpack::section::SectionPrefix;
use hatate_wire::{Role, error_code::ErrorCode, frame::GoawayId};

use nitori_driver::{
    call::{Composition, PartsOf, RootOf},
    component::{ArgsOf, Build, Component, Part, PartList},
    composition,
    driver::{Driver, Lend, Lent, OperateError},
    export_needs,
    id::Numbered,
    need::{Mut, Need, Pos, View},
    nitori_hetero::{List, list, list_pat},
    part,
    structure::{KeyAddress, NodeKind},
};

use crate::{
    ConnectionComposition, LayerOf,
    clock::StoppedClock,
    config::ConnectionConfig,
    error::{ConnectionEnd, ConnectionEndedError, ConnectionError, SendGoawayError},
    head::{DecodeHeadError, Decoded},
    headers::Headers,
    peer::{__nitori_CallKind_PeerStream, PeerStream},
    protocol::{
        PartDriverArgs, PartListKeeps, PartListStart, PartLocals, Selected, Selection, SettingList,
        StartedParts, StreamSide, TrackRequestStreams, start_parts,
    },
    qpack_table::{
        DecodeFailure, DecoderTable, HeadersFrame, QpackTables, QpackTablesOf, SectionToken,
    },
    quic::{QuicLayer, StreamId},
    request::{__nitori_CallKind_ReadRequestStart, ReadRequestStart},
    session::{
        __nitori_CallKind_Accept, __nitori_CallKind_AcceptRequests, __nitori_CallKind_Closer,
        __nitori_CallKind_LocalStreams, __nitori_CallKind_SendDecoderInstructions,
        __nitori_CallKind_SendEncoderInstructions, Accept, AcceptRequests, Closer, LocalStreams,
        SendDecoderInstructions, SendEncoderInstructions,
    },
    state::{
        Closing, DispatchedRequest, Incoming, LocalSide, PeerSide, PeerSummary, PeerView, Quic,
    },
    structure::{
        __nitori_HandleRequest_ConnectionHandler, __nitori_HandleRequest_PeerHandler,
        __nitori_HandleRequest_RequestHandler, Connection, ConnectionHandler, ConnectionStart,
        PeerHandler, PeerUnidirectional, RequestHandler, RequestStream, WakePriority,
    },
};

pub(crate) mod host;

#[derive(Numbered)]
pub struct CoreTag;

/// The part that holds the connection together: the layer, the streams of
/// both sides and how the connection ends. Every composition has it first.
pub struct Core<T>(PhantomData<fn() -> T>);

impl<T> Numbered for Core<T> {
    type Number = <CoreTag as Numbered>::Number;
}

#[derive(Numbered)]
pub struct QpackTag;

/// QPACK, as a part of the connection: the state of the encoder, and of the
/// decoder with its dynamic table. Every composition has it second.
pub struct Qpack<T>(PhantomData<fn() -> T>);

impl<T> Numbered for Qpack<T> {
    type Number = <QpackTag as Numbered>::Number;
}

part! {
    pub impl<T: ConnectionComposition, L> Part<L> for Core<T> {
        type Args = ();
        components [Connection<T>: [Quic<LayerOf<T::Choices>>, Closing, PeerSide<T>, LocalSide, Incoming<LayerOf<T::Choices>>]];
        calls [
            Connection<T>: [
                LocalStreams<T>,
                SendEncoderInstructions<T>,
                SendDecoderInstructions<T>,
                Accept<T>,
                AcceptRequests<T>,
                Closer<T>
            ],
            PeerUnidirectional<T>: [PeerStream<T>],
            RequestStream<T>: [ReadRequestStart<T>]
        ];
    }
}

part! {
    pub impl<T: ConnectionComposition, L> Part<L> for Qpack<T> {
        type Args = ();
        components [Connection<T>: [QpackTablesOf<T::Choices>]];
    }
}

#[export_needs(export)]
impl<T: ConnectionComposition, L: PartList<L>> Build<Core<T>, L, Connection<T>>
    for Quic<LayerOf<T::Choices>>
{
    fn build<P: Pos>(
        start: &mut ConnectionStart<T>,
        _: &(),
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        // invariant: a connection is started once, with its layer.
        let layer = start.layer.take().expect("the layer is taken once");
        Quic::new(layer, start.role)
    }
}

#[export_needs(export)]
impl<T: ConnectionComposition, L: PartList<L>> Component<Core<T>, L, Connection<T>>
    for Quic<LayerOf<T::Choices>>
{
}

#[export_needs(export)]
impl<T: ConnectionComposition, L: PartList<L>> Build<Qpack<T>, L, Connection<T>>
    for QpackTablesOf<T::Choices>
{
    fn build<P: Pos>(
        start: &mut ConnectionStart<T>,
        _: &(),
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        // invariant: a connection is started once, with its QPACK configuration.
        let qpack = start
            .qpack
            .take()
            .expect("the QPACK configuration is taken once");
        QpackTables::new(qpack.encoder_table_capacity, qpack.encoder_policy)
    }
}

#[export_needs(export)]
impl<T: ConnectionComposition, L: PartList<L>> Component<Qpack<T>, L, Connection<T>>
    for QpackTablesOf<T::Choices>
{
}

/// A component that starts empty, and has no behavior of its own.
macro_rules! empty_component {
    ($part:ident, $component:ty, $new:expr) => {
        #[export_needs(export)]
        impl<T: ConnectionComposition, L: PartList<L>> Build<$part<T>, L, Connection<T>>
            for $component
        {
            fn build<P: Pos>(
                _: &mut ConnectionStart<T>,
                _: &(),
                _: &ArgsOf<L>,
                _: View<'_, Self::BuildNeeds, P>,
            ) -> Self {
                $new
            }
        }

        #[export_needs(export)]
        impl<T: ConnectionComposition, L: PartList<L>> Component<$part<T>, L, Connection<T>>
            for $component
        {
        }
    };
}

empty_component!(Core, Closing, Closing::default());
empty_component!(Core, PeerSide<T>, PeerSide::new());
empty_component!(Core, LocalSide, LocalSide::default());
empty_component!(Core, Incoming<LayerOf<T::Choices>>, Incoming::new());

/// The composition of the driver of an HTTP/3 connection without extensions,
/// parameterized by `T`: what a choice of implementations on its own
/// composes ([`ConnectionComposition`]).
pub struct Http3<T>(PhantomData<fn() -> T>);

composition! {
    impl<T: ConnectionComposition> for Http3<T>: Connection<T>, StoppedClock, WakePriority;
    parts [Core<T>, Qpack<T>];
    views {
        pub ConnectionView for Connection<T>;
        pub PeerStreamView for PeerUnidirectional<T> under Connection<T> key StreamId;
        pub RequestStreamView for RequestStream<T> under Connection<T> key StreamId;
    }
    handlers [
        Connection<T>: ConnectionHandler<T>,
        PeerUnidirectional<T>: PeerHandler<T>,
        RequestStream<T>: RequestHandler<T>
    ];
    locators {}
    scoped {}
}

impl<C: crate::ConnectionChoices> DriverComposition<C> for Http3<C> {
    fn driver_args(list_pat![()]: PartDriverArgs<C>) -> ArgsOf<PartsOf<Self>> {
        list![(), ()]
    }
}

/// What the driver's own operations borrow of the connection node: the
/// components of [`Core`] and [`Qpack`].
#[doc(hidden)]
pub type CoreNeeds<T> = List![
    Mut<Quic<LayerOf<<T as ConnectionComposition>::Choices>>>,
    Mut<Closing>,
    Mut<PeerSide<T>>,
    Mut<LocalSide>,
    Mut<Incoming<LayerOf<<T as ConnectionComposition>::Choices>>>,
    Mut<QpackTablesOf<<T as ConnectionComposition>::Choices>>
];

/// The composition of the driver of a connection with the composition `T`
/// ([`ConnectionComposition::Driver`]): its root is the connection node
/// `Connection<T>`, its first parts are [`Core`] and [`Qpack`], and the
/// connection node lends what the driver's own operations borrow
/// ([`CoreNeeds`]). [`composition!`](crate::composition!) writes one with the
/// driver parts the protocol parts bring after those two.
///
/// The bound names the start of the root rather than the root itself: an
/// equality on the root would replace it by `Connection<T>` where the
/// composition is used, which loses what the composition proves of its root.
pub trait DriverComposition<T: ConnectionComposition>:
    Composition<
        Root: NodeKind<Start = ConnectionStart<T>>,
        Clock = StoppedClock,
        Priority = WakePriority,
    > + Lend<RootOf<Self>, CoreNeeds<T>>
{
    /// The arguments of the driver parts, in their order, from those of the
    /// protocol parts ([`PartDriverArgs`]): `()` for [`Core`] and [`Qpack`],
    /// then those of the protocol parts that bring a driver part.
    #[doc(hidden)]
    fn driver_args(args: PartDriverArgs<T>) -> ArgsOf<PartsOf<Self>>;
}

/// The components of the connection node that the driver's own operations
/// borrow ([`CoreNeeds`]).
struct CoreView<'a, T: ConnectionComposition> {
    quic: &'a mut Quic<LayerOf<T::Choices>>,
    closing: &'a mut Closing,
    peer: &'a mut PeerSide<T>,
    local: &'a mut LocalSide,
    incoming: &'a mut Incoming<LayerOf<T::Choices>>,
    tables: &'a mut QpackTablesOf<T::Choices>,
}

/// The state kept outside the live connection tree once the connection ends
/// and the tree has been dropped.
pub(crate) struct EndedOutside<T: ConnectionComposition> {
    pub(crate) end: ConnectionEnd,
    pub(crate) peer: PeerSummary<T>,
    pub(crate) parts: <T::Protocol as PartListKeeps<T>>::KeptList,
    pub(crate) unit: (),
}

impl<T: ConnectionComposition> EndedOutside<T> {
    fn panicked() -> Self {
        Self {
            end: ConnectionEnd::Panicked,
            peer: PeerSummary::empty(),
            parts: <T::Protocol as PartListKeeps<T>>::empty_kept_list(),
            unit: (),
        }
    }
}

/// Whether the connection tree is still running or has ended and been dropped.
enum Tree<T: ConnectionComposition> {
    Running(Driver<T::Driver>),
    Ended(EndedOutside<T>),
}

/// Wakes the driving future when dropped armed: an operation unwound through
/// the driver, so the driving future wakes on its next turn to finish with
/// [`ConnectionEnd::Panicked`] unless a handle entry tears down the tree first.
struct UnwindNotice<'a>(Option<&'a Waker>);

impl UnwindNotice<'_> {
    fn disarm(self) {
        core::mem::forget(self);
    }
}

impl Drop for UnwindNotice<'_> {
    fn drop(&mut self) {
        if let Some(outer) = self.0 {
            outer.wake_by_ref();
        }
    }
}

/// A connection: the driver of an HTTP/3 connection with type choices `T`,
/// which is a future that completes with how the connection ended.
///
/// The connection ends when its layer ends, which is
/// [`ConnectionEnd::LayerEnded`], or with an error: the layer is closed with
/// the code of the error ([RFC 9114 §8]), which is
/// [`ConnectionEnd::Failed`], when the application closes it
/// ([`ConnectionEnd::Closed`]), when the driving future is dropped
/// ([`ConnectionEnd::DriverDropped`]), or after a panic
/// ([`ConnectionEnd::Panicked`]). Once ended, the live connection tree is
/// dropped and only the end summary and per-part kept records remain outside
/// it. The future is not polled again once it completed.
///
/// The application reaches the connection through handles: the host puts
/// the driver in a [`SharedState`](nitori_sync::SharedState) wrapper it
/// chooses, spawns a [`SharedConnectionDriver`] on a clone of the wrapper, and
/// gives the application a [`ConnectionHandle`] on another clone.
///
/// With the `std` feature the driver is `Send` when the layer, its streams,
/// the encoder policy, and the futures the layer's methods return are: the
/// driver holds those futures across its awaits.
///
/// [`ConnectionHandle`]: crate::ConnectionHandle
/// [`SharedConnectionDriver`]: crate::SharedConnectionDriver
/// [RFC 9114 §8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8
pub struct ConnectionDriver<T: ConnectionComposition> {
    tree: Tree<T>,
    /// The settings the protocol parts put in this endpoint's SETTINGS.
    local_settings: hatate_wire::settings::set::Settings<SettingList<T>>,
    role: Role,
    /// The waker of the last poll of the driving future.
    outer: Option<Waker>,
    /// The wakers of the tasks of the application waiting for the connection
    /// to end, after the layer ended while they opened a request stream.
    opening: Vec<Waker>,
    /// Whether `Future::poll` has already returned `Poll::Ready(ConnectionEnd)`.
    completed: bool,
}

impl<T: ConnectionComposition> Unpin for ConnectionDriver<T> {}

impl<T: ConnectionComposition> Drop for ConnectionDriver<T> {
    fn drop(&mut self) {
        self.outer = None;
        self.wake_enders();
    }
}

impl<T: ConnectionComposition> ConnectionDriver<T> {
    /// A connection of an endpoint in `role` on `layer` with default
    /// [`ConnectionConfig`], which opens its control and QPACK streams and
    /// accepts the peer's when first polled.
    pub fn new(layer: LayerOf<T::Choices>, role: Role) -> Self
    where
        crate::EncoderPolicyOf<T::Choices>: Default,
    {
        Self::with_config(layer, role, ConnectionConfig::default())
    }

    /// A connection of an endpoint in `role` on `layer` with `config`.
    pub fn with_config(
        layer: LayerOf<T::Choices>,
        role: Role,
        config: ConnectionConfig<T::Choices>,
    ) -> Self {
        Self::with_settings(
            layer,
            role,
            config,
            <T::Protocol as PartListStart>::default_locals(),
        )
    }

    /// Start a connection with the parameters of its protocol parts.
    ///
    /// `local` holds the [`PartStart::Local`] of every part, in the order
    /// of the composition's parts, and `HTTP/3` itself takes `()`. Each part
    /// fills its settings from its parameters and the `role` of this
    /// endpoint; the SETTINGS frame holds the settings of HTTP/3 followed by
    /// those of the parts, in the order of the parts. A part that fills no
    /// slot, such as extended CONNECT on a client, adds no setting. A part
    /// that brings a driver part builds it from its share of its parameters
    /// ([`PartStart::DriverArgs`]).
    ///
    /// [`PartStart::Local`]: crate::protocol::PartStart::Local
    /// [`PartStart::DriverArgs`]: crate::protocol::PartStart::DriverArgs
    pub fn with_settings(
        layer: LayerOf<T::Choices>,
        role: Role,
        config: ConnectionConfig<T::Choices>,
        local: PartLocals<T>,
    ) -> Self {
        let StartedParts {
            settings,
            driver_args,
        } = start_parts::<T>(local, role);
        Self {
            local_settings: settings.table,
            tree: Tree::Running(Driver::new(
                StoppedClock,
                ConnectionStart::new(layer, role, config.qpack, settings.frame),
                T::Driver::driver_args(driver_args),
                WakePriority::Ordinary,
            )),
            role,
            outer: None,
            opening: Vec::new(),
            completed: false,
        }
    }

    /// The settings the protocol parts put in this endpoint's SETTINGS, as
    /// the parts filled them when the connection started. For the driver
    /// parts of extensions and their handles; not stable.
    #[doc(hidden)]
    pub const fn local_settings(&self) -> &hatate_wire::settings::set::Settings<SettingList<T>> {
        &self.local_settings
    }

    /// Whether a protocol part of the composition tracks the request streams
    /// ([`TrackRequestStreams`]): the handles, readers and writers borrow
    /// the connection to tell the parts only then.
    pub(crate) const TRACKS: bool = <T::Protocol as TrackRequestStreams<T>>::TRACKS;

    /// Tells the protocol parts that the application took over the request
    /// stream `stream` ([`TrackRequestStreams::delivered`]).
    pub(crate) fn request_delivered(&mut self, stream: StreamId) {
        if Self::TRACKS {
            <T::Protocol as TrackRequestStreams<T>>::delivered(self, stream);
        }
    }

    /// Tells the protocol parts that `side` of the request stream `stream`
    /// closed ([`TrackRequestStreams::side_closed`]).
    pub(crate) fn request_side_closed(&mut self, stream: StreamId, side: StreamSide) {
        if Self::TRACKS {
            <T::Protocol as TrackRequestStreams<T>>::side_closed(self, stream, side);
        }
    }

    /// Tells the protocol parts that the application no longer holds the
    /// reader or the writer of the request stream `stream`, as `side` names
    /// it ([`TrackRequestStreams::released`]).
    pub(crate) fn request_released(&mut self, stream: StreamId, side: StreamSide) {
        if Self::TRACKS {
            <T::Protocol as TrackRequestStreams<T>>::released(self, stream, side);
        }
    }

    /// Tells the protocol parts that `side` of the request stream `stream`
    /// reached the final response, with the status code `status`: whether
    /// one of them aborts the stream
    /// ([`TrackRequestStreams::final_response`]).
    pub(crate) fn final_response(
        &mut self,
        stream: StreamId,
        side: StreamSide,
        status: iku_semantics::status::StatusCode,
    ) -> bool {
        Self::TRACKS
            && <T::Protocol as TrackRequestStreams<T>>::final_response(self, stream, side, status)
    }

    /// Whether a protocol part aborted `side` of the request stream `stream`
    /// for its reader or writer to carry out
    /// ([`TrackRequestStreams::take_abort`]).
    pub(crate) fn take_stream_abort(&mut self, stream: StreamId, side: StreamSide) -> bool {
        Self::TRACKS && <T::Protocol as TrackRequestStreams<T>>::take_abort(self, stream, side)
    }

    /// The role of this endpoint.
    pub(crate) const fn role(&self) -> Role {
        self.role
    }

    /// How the connection ended, if its tree has already been torn down.
    ///
    /// Note that if an earlier driver entry panicked and no entry has run since,
    /// this returns `None` until the next `&mut` probe tears the tree down. For
    /// handle operations, prefer [`ConnectionHandle::end`](crate::ConnectionHandle::end).
    #[doc(hidden)]
    pub const fn end(&self) -> Option<&ConnectionEnd> {
        match &self.tree {
            Tree::Running(_) => None,
            Tree::Ended(outside) => Some(&outside.end),
        }
    }

    /// Probes liveness if the tree is still running, tearing it down on an
    /// earlier panic, and returns how the connection ended if it did.
    pub(crate) fn end_mut(&mut self) -> Option<&ConnectionEnd> {
        self.check_liveness();
        self.end()
    }

    fn check_liveness(&mut self) {
        if matches!(self.tree, Tree::Running(_)) {
            let _ = self.try_enter(|_| ());
        }
    }

    /// Enters the live driver with `op`, arming [`UnwindNotice`] so a panic in
    /// `op` wakes the driving future, and tears down the tree if the driver
    /// reports an earlier panic or end.
    fn enter_driver<R>(
        &mut self,
        op: impl FnOnce(&mut Driver<T::Driver>) -> Result<R, OperateError>,
    ) -> Option<R> {
        let Tree::Running(driver) = &mut self.tree else {
            return None;
        };
        let notice = UnwindNotice(self.outer.as_ref());
        let out = op(driver);
        notice.disarm();
        match out {
            Ok(value) => Some(value),
            Err(OperateError::Panicked | OperateError::Ended) => {
                self.teardown_panicked();
                None
            }
        }
    }

    /// Drops the live tree after an earlier panic and wakes any tasks waiting
    /// on the end of the connection. Component `Drop` implementations wake any
    /// remaining task wakers inside the tree.
    fn teardown_panicked(&mut self) {
        if matches!(self.tree, Tree::Ended(_)) {
            return;
        }
        self.outer = None;
        self.tree = Tree::Ended(EndedOutside::panicked());
        self.wake_enders();
    }

    /// Wakes all waiters, extracts the peer summary and per-part kept records,
    /// and drops the live tree cleanly.
    fn teardown_clean(&mut self, end: ConnectionEnd) {
        if !matches!(self.tree, Tree::Running(_)) {
            return;
        }
        let Some(peer) = self.try_enter(|core| {
            core.incoming.wake_all();
            core.tables.wake_blocked();
            core.peer.take_summary()
        }) else {
            return;
        };
        self.wake_enders();
        if Self::TRACKS {
            <T::Protocol as TrackRequestStreams<T>>::connection_ended(self);
        }
        if !matches!(self.tree, Tree::Running(_)) {
            return;
        }
        let parts = <T::Protocol as PartListKeeps<T>>::take_kept_list(self);
        if !matches!(self.tree, Tree::Running(_)) {
            return;
        }
        self.outer = None;
        self.tree = Tree::Ended(EndedOutside {
            end,
            peer,
            parts,
            unit: (),
        });
    }

    /// Ensures the tree has been torn down and returns mutable access to the
    /// outside state retained after ending.
    pub(crate) fn ended_outside_mut(&mut self) -> &mut EndedOutside<T> {
        if matches!(self.tree, Tree::Running(_)) {
            self.teardown_panicked();
        }
        match &mut self.tree {
            Tree::Ended(outside) => outside,
            Tree::Running(_) => unreachable!("teardown_panicked sets Tree::Ended"),
        }
    }

    /// Runs `op` on the components of the connection node the driver's own
    /// operations borrow, or gives `None` when the tree has ended or an earlier
    /// entry panicked (tearing down the tree in the latter case).
    fn try_enter<O>(&mut self, op: impl for<'a> FnOnce(CoreView<'a, T>) -> O) -> Option<O> {
        self.lend::<CoreNeeds<T>, _>(|list_pat![quic, closing, peer, local, incoming, tables]| {
            op(CoreView {
                quic,
                closing,
                peer,
                local,
                incoming,
                tables,
            })
        })
    }

    /// Low-level white-box entry for callers holding `&mut ConnectionDriver`
    /// directly, lending the needs `N` of the connection node to `f`.
    ///
    /// Application code and handles should use
    /// [`ConnectionHandle::lend_connection`](crate::ConnectionHandle::lend_connection)
    /// or [`ConnectionHandle::lend_connection_with`](crate::ConnectionHandle::lend_connection_with)
    /// instead. Returns `None` once the driver has ended or after an earlier
    /// entry panicked (tearing down the tree first).
    ///
    /// # Panics
    ///
    /// A panic in `f` unwinds through this call, wakes the driving future if it
    /// has polled, and leaves the driver to tear down its tree on the next
    /// entry.
    pub fn lend<N: Need, R>(
        &mut self,
        f: impl for<'a> FnOnce(Lent<'a, T::Driver, RootOf<T::Driver>, N>) -> R,
    ) -> Option<R>
    where
        T::Driver: Lend<RootOf<T::Driver>, N>,
    {
        self.enter_driver(|driver| driver.lend::<RootOf<T::Driver>, N, R>(&KeyAddress::here(), f))
            .flatten()
    }

    /// Reads the peer summary, whether from the live `PeerSide` component or
    /// from the `PeerSummary` retained outside the tree after ending.
    fn read_peer<R>(&mut self, read: impl FnOnce(PeerView<'_, T>) -> R) -> R {
        let mut read = Some(read);
        if let Some(res) = self.try_enter(|core| read.take().map(|f| f(core.peer.view()))) {
            return res.expect("read runs once");
        }
        let read = read.take().expect("read runs once");
        let Tree::Ended(outside) = &self.tree else {
            unreachable!("try_enter failed only by ending the tree");
        };
        read(outside.peer.view())
    }

    pub(crate) fn connect_advertised(&mut self) -> bool {
        // The table is read first: a client, and a server that does not
        // advertise, do not enter the driver.
        Selected::<T>::advertises_extended_connect(&self.local_settings)
            && self
                .try_enter(|core| core.local.settings_sent())
                .unwrap_or(false)
    }

    pub(crate) fn with_settings_received<R>(
        &mut self,
        read: impl FnOnce(Option<&hatate_wire::settings::set::Settings<SettingList<T>>>) -> R,
    ) -> R {
        self.read_peer(|peer| read(peer.settings))
    }

    /// Runs `read` on the peer's settings, for a task of the application, once
    /// its SETTINGS frame has arrived; until then the waker of `cx` is woken
    /// when it arrives or the connection ends. `read` is taken from its
    /// option when it runs, which is once.
    ///
    /// The settings are given after the connection ended too, if they had
    /// arrived.
    ///
    /// # Errors
    ///
    /// How the connection ended, if it did before the frame arrived.
    pub(crate) fn poll_settings_received<R>(
        &mut self,
        cx: &Context<'_>,
        read: &mut Option<impl FnOnce(&hatate_wire::settings::set::Settings<SettingList<T>>) -> R>,
    ) -> Poll<Result<R, ConnectionEnd>> {
        if let Some(res) = self.try_enter(|core| {
            if let Some(settings) = core.peer.settings.as_ref() {
                // invariant: a task that got `Ready` is not polled again.
                let read = read
                    .take()
                    .expect("the wait is not polled after it completed");
                return Poll::Ready(Ok(read(settings)));
            }
            core.peer.keep_settings_waker(cx.waker());
            Poll::Pending
        }) {
            return res;
        }
        let Tree::Ended(outside) = &self.tree else {
            unreachable!("try_enter failed only by ending the tree");
        };
        if let Some(settings) = outside.peer.view().settings {
            let read = read
                .take()
                .expect("the wait is not polled after it completed");
            Poll::Ready(Ok(read(settings)))
        } else {
            Poll::Ready(Err(outside.end.clone()))
        }
    }

    /// The identifier of the last GOAWAY frame the peer sent ([RFC 9114
    /// §5.2]), or `None` if it sent none.
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    pub(crate) fn peer_goaway(&mut self) -> Option<GoawayId> {
        self.read_peer(|peer| peer.goaway)
    }

    /// The highest Push ID the peer allowed with MAX_PUSH_ID ([RFC 9114
    /// §7.2.7]), or `None` if it sent none.
    ///
    /// [RFC 9114 §7.2.7]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.7
    pub(crate) fn peer_max_push_id(&mut self) -> Option<hatate_wire::frame::PushId> {
        self.read_peer(|peer| peer.max_push_id)
    }

    /// Whether the peer's SETTINGS frame arrived.
    pub(crate) fn peer_settings_received(&mut self) -> bool {
        self.read_peer(|peer| peer.settings.is_some())
    }

    // The next three settings are found by their identifiers, because the
    // list of the settings depends on the host's parts. The composition
    // always starts with `Http` (`composition!` and the blanket
    // implementation both ensure it), so the list holds `hatate_wire::Part`,
    // which claims these types: a setting is `None` only when the peer did
    // not send it.

    /// The peer's SETTINGS_MAX_FIELD_SECTION_SIZE, if its SETTINGS frame
    /// arrived and had one.
    pub(crate) fn peer_max_field_section_size(
        &mut self,
    ) -> Option<hatate_wire::settings::MaxFieldSectionSize> {
        self.read_peer(|peer| {
            peer.settings?
                .find::<hatate_wire::settings::MaxFieldSectionSize>()
        })
    }

    /// The peer's SETTINGS_QPACK_MAX_TABLE_CAPACITY, if its SETTINGS frame
    /// arrived and had one.
    pub(crate) fn peer_qpack_max_table_capacity(
        &mut self,
    ) -> Option<hatate_wire_qpack::QpackMaxTableCapacity> {
        self.read_peer(|peer| {
            peer.settings?
                .find::<hatate_wire_qpack::QpackMaxTableCapacity>()
        })
    }

    /// The peer's SETTINGS_QPACK_BLOCKED_STREAMS, if its SETTINGS frame
    /// arrived and had one.
    pub(crate) fn peer_qpack_blocked_streams(
        &mut self,
    ) -> Option<hatate_wire_qpack::QpackBlockedStreams> {
        self.read_peer(|peer| {
            peer.settings?
                .find::<hatate_wire_qpack::QpackBlockedStreams>()
        })
    }

    /// Has the connection send a GOAWAY frame with `id` on its control
    /// stream ([RFC 9114 §5.2]). A request on a stream the identifier names
    /// or lies below that is dispatched later is turned away when it is
    /// dispatched; one that was dispatched already may not be named.
    ///
    /// # Errors
    ///
    /// [`SendGoawayError`]: for the identifier, the requests dispatched to the
    /// application, or the connection having ended.
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    pub(crate) fn send_goaway(&mut self, id: GoawayId) -> Result<(), SendGoawayError> {
        if let Some(result) = self.try_enter(|core| {
            let CoreView {
                quic,
                local,
                incoming,
                ..
            } = core;
            let role = quic.role;
            // A client names a Push ID, and has no requests to turn away.
            let dispatched = if role == Role::Server {
                incoming.dispatched()
            } else {
                None
            };
            local.request_goaway(id, role, dispatched)?;
            Ok(())
        }) {
            return result;
        }
        let end = self.end().cloned().expect("ended after try_enter failed");
        Err(ConnectionEndedError { end }.into())
    }

    /// Records that the application closes the connection with `code`
    /// ([RFC 9114 §5.2], [RFC 9114 §8]): it ends with
    /// [`ConnectionEnd::Closed`] unless something else ended it first.
    ///
    /// # Errors
    ///
    /// How the connection ended, if it did.
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    /// [RFC 9114 §8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8
    pub(crate) fn close(&mut self, code: ErrorCode) -> Result<(), ConnectionEnd> {
        if self.try_enter(|core| core.closing.close(code)).is_some() {
            return Ok(());
        }
        Err(self.end().cloned().expect("ended after try_enter failed"))
    }

    /// Fails the connection with `error`, as a call of the driver does,
    /// unless it ended or failed before. The failure is a rule of HTTP/3
    /// that the peer broke on a stream the application reads.
    pub(crate) fn fail(&mut self, error: ConnectionError) {
        let _ = self.try_enter(|core| core.closing.fail(error));
    }

    /// Reads the field section of the stream `stream` with `decode` against
    /// the decoder's dynamic table, for a task of the application: the waker
    /// of `cx` is woken when the table has the entries the section
    /// requires, which it waits for, or when the connection ended.
    ///
    /// # Errors
    ///
    /// How the connection ended, if it did.
    pub(crate) fn poll_decode_section<R>(
        &mut self,
        cx: &Context<'_>,
        stream: StreamId,
        decode: impl FnOnce(&DecoderTable) -> Result<Decoded<R>, DecodeHeadError>,
    ) -> Poll<Result<Result<R, DecodeFailure>, ConnectionEnd>> {
        let mut decode = Some(decode);
        if let Some(polled) = self.try_enter(|core| {
            let decode = decode.take().expect("decode runs at most once");
            core.tables.poll_decode(core.closing, cx, stream, decode)
        }) {
            return polled.map(Ok);
        }
        let end = self.end().cloned().expect("ended after try_enter failed");
        Poll::Ready(Err(end))
    }

    /// Whether the dynamic table has the insertions that the section of the
    /// request stream `stream` with the prefix `prefix` requires: see
    /// [`QpackTables::poll_section_ready`]. A task waits for it without the
    /// rest of the section.
    ///
    /// # Errors
    ///
    /// How the connection ended, if it did.
    pub(crate) fn poll_section_ready(
        &mut self,
        cx: &Context<'_>,
        stream: StreamId,
        prefix: SectionPrefix,
    ) -> Poll<Result<Result<(), DecodeFailure>, ConnectionEnd>> {
        if let Some(polled) =
            self.try_enter(|core| core.tables.poll_section_ready(cx, stream, prefix))
        {
            return polled.map(Ok);
        }
        let end = self.end().cloned().expect("ended after try_enter failed");
        Poll::Ready(Err(end))
    }

    /// How many streams are blocked on the dynamic table now.
    #[cfg(test)]
    pub(crate) fn blocked_streams(&mut self) -> usize {
        self.try_enter(|core| core.tables.blocked_streams())
            .unwrap_or(0)
    }

    /// Tells the peer's encoder that the application stopped reading the
    /// request stream `stream` before the end of it, or that the peer reset
    /// it ([RFC 9204 §2.2.2.2]). It does nothing when the connection is
    /// ending or ended, which the peer's encoder is told of by the close; it
    /// is also called when the stream is dropped, so it does not panic when
    /// an earlier entry of the driver panicked.
    ///
    /// [RFC 9204 §2.2.2.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.2.2
    pub(crate) fn cancel_stream(&mut self, stream: StreamId) {
        if self.end().is_some() {
            return;
        }
        let _ = self.try_enter(|core| {
            if core.closing.reason.is_none() {
                core.tables.cancel_stream(core.closing, stream);
            }
        });
    }

    /// Encodes `headers` for `stream` into a HEADERS frame against the
    /// connection's QPACK encoder table, returning `ConnectionEnded` without
    /// touching the table if the connection has already ended, or
    /// `PayloadTooLong` if the section exceeds the QUIC frame length limit.
    pub(crate) fn encode_headers<N: nitori_bytes::AsBuf, V: nitori_bytes::AsBuf>(
        &mut self,
        stream: StreamId,
        headers: Headers<
            iku_semantics::field::FieldSection<iku_semantics::field::FieldLine<N, V>>,
            crate::protocol::WireRequest,
        >,
    ) -> Result<(HeadersFrame, Option<SectionToken>), EncodeHeadersError> {
        if let Some(end) = self.end_mut() {
            return Err(EncodeHeadersError::ConnectionEnded(end.clone()));
        }
        if matches!(
            &headers.pseudo,
            crate::PseudoHeaders::Request(crate::protocol::WireRequest::ExtendedConnect { .. })
        ) {
            match self
                .with_settings_received(|s| s.map(Selected::<T>::peer_permits_extended_connect))
            {
                None => return Err(EncodeHeadersError::SettingsPending),
                Some(false) => return Err(EncodeHeadersError::ExtendedConnectNotEnabled),
                Some(true) => {}
            }
        }
        let mut headers = Some(headers);
        if let Some(encoded) = self.try_enter(|core| {
            let headers = headers.take().expect("headers consumed once");
            core.tables.encode_headers(stream, headers)
        }) {
            return encoded.map_err(EncodeHeadersError::PayloadTooLong);
        }
        let end = self.end().cloned().expect("ended after try_enter failed");
        Err(EncodeHeadersError::ConnectionEnded(end))
    }

    /// Rolls back an unacknowledged HEADERS section registered by
    /// [`encode_headers`](Self::encode_headers) if writing the frame failed or
    /// was cancelled. Safe to call after an earlier driver panic.
    pub(crate) fn rollback_headers(&mut self, stream: StreamId, token: SectionToken) {
        let _ = self.try_enter(|core| {
            core.tables.encoder.rollback_outstanding(stream, token);
        });
    }

    /// The request stream queued first, waiting for one, for a task of the
    /// application: its waker is woken when a stream is queued or the
    /// connection ended.
    ///
    /// # Errors
    ///
    /// How the connection ended, if it did.
    pub(crate) fn poll_request(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<DispatchedRequest<LayerOf<T::Choices>>, ConnectionEnd>> {
        if let Some(polled) = self.try_enter(|core| core.incoming.poll_next(cx)) {
            return match polled {
                Poll::Ready(request) => {
                    // The application takes it over now.
                    self.request_delivered(request.id);
                    Poll::Ready(Ok(request))
                }
                Poll::Pending => Poll::Pending,
            };
        }
        let end = self.end().cloned().expect("ended after try_enter failed");
        Poll::Ready(Err(end))
    }

    /// The layer to open a bidirectional stream for a request on, for a task
    /// of the application, which waits for the stream outside the
    /// connection ([`QuicLayer::open_bidirectional`]).
    ///
    /// # Errors
    ///
    /// [`RequestLayerError`]: the connection ended, or the peer sent GOAWAY.
    pub(crate) fn request_layer(&mut self) -> Result<LayerOf<T::Choices>, RequestLayerError> {
        if let Some(result) = self.try_enter(|core| {
            if let Some(goaway) = core.peer.goaway {
                return Err(RequestLayerError::Goaway { goaway });
            }
            Ok(core.quic.layer.clone())
        }) {
            return result;
        }
        let end = self.end().cloned().expect("ended after try_enter failed");
        Err(RequestLayerError::Ended { end })
    }

    /// How the connection ended, for a task of the application whose layer
    /// ended: the connection completes soon, and the waker of `cx` is woken
    /// then.
    pub(crate) fn poll_end(&mut self, cx: &Context<'_>) -> Poll<ConnectionEnd> {
        if let Some(end) = self.end_mut() {
            return Poll::Ready(end.clone());
        }
        if !self.opening.iter().any(|waker| waker.will_wake(cx.waker())) {
            self.opening.push(cx.waker().clone());
        }
        Poll::Pending
    }

    /// Wakes the tasks waiting for the end of the connection ([`poll_end`]).
    ///
    /// [`poll_end`]: Self::poll_end
    pub(crate) fn wake_enders(&mut self) {
        for waker in self.opening.drain(..) {
            waker.wake();
        }
    }

    /// How the connection ended, once its closing call has settled it.
    fn take_end(&mut self) -> Option<ConnectionEnd> {
        self.try_enter(|core| core.closing.end.take()).flatten()
    }

    /// Ends the connection, which nothing drives any more:
    /// [`ConnectionEnd::DriverDropped`]. The layer is closed with
    /// H3_INTERNAL_ERROR, the live tree is dropped, and the tasks of the
    /// application that wait are woken to find the connection ended. Does
    /// nothing if the connection had ended; if an earlier entry panicked,
    /// tears down the tree with [`ConnectionEnd::Panicked`].
    pub(crate) fn abandon(&mut self) {
        if !matches!(self.tree, Tree::Running(_)) {
            return;
        }
        let closed = self.try_enter(|core| {
            core.quic.layer.close(ErrorCode::H3_INTERNAL_ERROR);
        });
        if closed.is_some() {
            self.teardown_clean(ConnectionEnd::DriverDropped);
        }
    }
}

/// Why encoding outgoing HEADERS into an HTTP/3 frame failed.
#[derive(Debug)]
pub(crate) enum EncodeHeadersError {
    SettingsPending,
    ExtendedConnectNotEnabled,
    /// The connection had already ended.
    ConnectionEnded(ConnectionEnd),
    /// The encoded section length exceeded the QUIC frame length limit.
    PayloadTooLong(u64),
}

/// Why a task of the application cannot open a request stream.
#[derive(Debug)]
pub(crate) enum RequestLayerError {
    /// The connection ended.
    Ended {
        /// How.
        end: ConnectionEnd,
    },
    /// The peer sent a GOAWAY frame.
    Goaway {
        /// The identifier of the last one.
        goaway: GoawayId,
    },
}

#[cfg(test)]
impl<T: ConnectionComposition> ConnectionDriver<T> {
    /// The request stream queued first, without waiting, as the application
    /// takes it over.
    pub(crate) fn take_request(&mut self) -> Option<DispatchedRequest<LayerOf<T::Choices>>> {
        match self.poll_request(&mut Context::from_waker(core::task::Waker::noop())) {
            Poll::Ready(Ok(request)) => Some(request),
            Poll::Ready(Err(_)) | Poll::Pending => None,
        }
    }

    /// Whether the node of the request stream `id` is in the tree.
    pub(crate) fn request_node_live(&mut self, id: StreamId) -> bool
    where
        T::Driver: Composition<Root = Connection<T>>
            + nitori_driver::driver::OperationView<RequestStream<T>>,
    {
        let at = KeyAddress::<Connection<T>, Connection<T>>::child::<RequestStream<T>, _>(id);
        self.enter_driver(|driver| driver.operate(&at, |_| ()))
            .flatten()
            .is_some()
    }
}

impl<T: ConnectionComposition> Future for ConnectionDriver<T> {
    type Output = ConnectionEnd;

    /// Drives the connection, and completes once it ended.
    ///
    /// # Panics
    ///
    /// When polled again after it completed.
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<ConnectionEnd> {
        let this = self.get_mut();
        assert!(!this.completed, "a connection is not polled after it ended");
        let driver = match &mut this.tree {
            Tree::Ended(outside) => {
                this.completed = true;
                this.outer = None;
                return Poll::Ready(outside.end.clone());
            }
            Tree::Running(driver) => driver,
        };
        match &mut this.outer {
            Some(outer) => outer.clone_from(cx.waker()),
            outer @ None => *outer = Some(cx.waker().clone()),
        }
        let polled = Pin::new(driver).poll(cx);
        match polled {
            Poll::Ready(()) => {
                this.teardown_panicked();
                this.completed = true;
                Poll::Ready(ConnectionEnd::Panicked)
            }
            Poll::Pending => match this.take_end() {
                Some(end) => {
                    this.teardown_clean(end.clone());
                    this.completed = true;
                    Poll::Ready(end)
                }
                None => Poll::Pending,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use core::{
        pin::Pin,
        task::{Context, Poll, Waker},
    };

    use hatate_wire::error_code::ErrorCode;

    use super::*;
    use crate::{
        config::LayerChoices,
        quic::SendStream,
        test_support::{MemoryLayer, MemorySendStream, memory_layers},
    };

    type Choices = LayerChoices<MemoryLayer>;

    fn settle(driver: &mut ConnectionDriver<Choices>) {
        for _ in 0..30 {
            let polled = Pin::new(&mut *driver).poll(&mut Context::from_waker(Waker::noop()));
            assert_eq!(polled, Poll::Pending, "the connection goes on");
        }
    }

    /// Whether the node of the peer's stream `stream` is in the tree.
    fn live(driver: &mut ConnectionDriver<Choices>, stream: &MemorySendStream) -> bool {
        let at = KeyAddress::<Connection<Choices>, Connection<Choices>>::child::<
            PeerUnidirectional<Choices>,
            _,
        >(stream.stream_id());
        driver
            .enter_driver(|driver| driver.operate(&at, |_| ()))
            .flatten()
            .is_some()
    }

    #[test]
    fn the_nodes_of_streams_that_are_done_with_end() {
        const STREAMS: usize = 64;
        let (client, server) = memory_layers();
        let mut driver = ConnectionDriver::<Choices>::new(server, Role::Server);
        // The control stream of the peer is read as long as the connection
        // lasts.
        let control = client.open_unidirectional();
        control.write(&[0x00, 0x04, 0x00]);
        let streams: Vec<MemorySendStream> =
            (0..STREAMS).map(|_| client.open_unidirectional()).collect();
        settle(&mut driver);
        // Nothing of a type has arrived: every stream keeps its node.
        assert!(streams.iter().all(|stream| live(&mut driver, stream)));

        // Unknown types are stopped, and a stream that ends before its type
        // is no error: each of them is done with.
        for (index, stream) in streams.iter().enumerate() {
            if index % 2 == 0 {
                stream.write(&[0x2a, b'a']);
            } else {
                stream.end();
            }
        }
        settle(&mut driver);
        for (index, stream) in streams.iter().enumerate() {
            assert!(
                !live(&mut driver, stream),
                "the node of stream {index} ended"
            );
            if index % 2 == 0 {
                assert_eq!(stream.stopped(), Some(ErrorCode::H3_STREAM_CREATION_ERROR));
            }
        }
        assert!(
            live(&mut driver, &control),
            "the control stream is still read"
        );
        assert!(driver.peer_settings_received());
    }
}
