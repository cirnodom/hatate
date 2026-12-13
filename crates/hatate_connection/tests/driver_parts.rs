//! A protocol part that brings a driver part to the connection, written
//! outside the crate as an extension writes one: `composition!` puts the
//! driver part after those of HTTP/3, builds it from the part's share of the
//! parameters the host gives, runs its call when the connection starts, and
//! a handle reaches its component through the connection.
#![feature(impl_trait_in_assoc_type)]

use std::{
    cell::RefCell,
    future::Future,
    marker::PhantomData,
    pin::Pin,
    rc::Rc,
    sync::{Arc, Mutex},
    task::{Context, Waker},
};

use frunk_core::hlist::HNil;
use hatate_connection::{
    ConnectionChoices, ConnectionComposition, ConnectionConfig, ConnectionDriver, ConnectionHandle,
    Http, LayerChoices,
    driver_declarations::{Connection, ConnectionStart},
    protocol::{DivideLocal, DividedLocal, PartSettings},
    test_support::{MemoryLayer, memory_layers},
};
use hatate_wire::{
    Role,
    settings::set::{SettingList, SettingsPart},
};
use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, Declared, LoanNeeds as _},
    component::{ArgsOf, Build, Component, Part, PartList},
    export_needs,
    id::Numbered,
    need::{Mut, Pos, Ref, View},
    nitori_hetero::{List, list::list, list_pat},
    part,
};

/// A protocol part that adds nothing to HTTP/3 but a driver part.
struct Probe;

/// The settings the probe claims: none.
struct ProbeWire;

impl SettingsPart for ProbeWire {
    type Settings = HNil;
}

impl<C: ConnectionChoices> hatate_connection::protocol::Part<C, Http> for Probe {
    type Output = Http;
}

/// What the host gives the probe: a value for its driver part, and nothing
/// for its settings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ProbeLocal {
    value: u32,
}

impl DivideLocal<(), u32> for ProbeLocal {
    fn divide_local(self) -> DividedLocal<(), u32> {
        DividedLocal {
            settings: (),
            driver_args: self.value,
        }
    }
}

impl PartSettings for Probe {
    type Wire = ProbeWire;
    type Local = ProbeLocal;
    type SettingsLocal = ();
    type DriverArgs = u32;
    fn local_slots((): (), _role: Role) -> <HNil as SettingList>::Slots {
        <HNil as SettingList>::empty()
    }
}

#[derive(Numbered)]
pub struct ProbeTag;

/// The driver part of the probe: a component built from its arguments, and a
/// call that marks it when the connection starts.
pub struct ProbeDriverPart<T>(PhantomData<fn() -> T>);

impl<T> Numbered for ProbeDriverPart<T> {
    type Number = <ProbeTag as Numbered>::Number;
}

/// The component of the probe on the connection node.
#[derive(Debug, Numbered)]
pub struct ProbeState {
    /// The arguments of the driver part.
    value: u32,
    /// Whether the call of the driver part ran.
    started: bool,
}

part! {
    pub impl<T: ConnectionComposition, L> Part<L> for ProbeDriverPart<T> {
        type Args = u32;
        components [Connection<T>: [ProbeState]];
        calls [Connection<T>: [MarkStarted<T>]];
    }
}

#[export_needs(export)]
impl<T: ConnectionComposition, L: PartList<L>> Build<ProbeDriverPart<T>, L, Connection<T>>
    for ProbeState
{
    fn build<P: Pos>(
        _: &mut ConnectionStart<T>,
        own: &u32,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        Self {
            value: *own,
            started: false,
        }
    }
}

#[export_needs(export)]
impl<T: ConnectionComposition, L: PartList<L>> Component<ProbeDriverPart<T>, L, Connection<T>>
    for ProbeState
{
}

/// Marks the probe's component as started.
#[call]
pub async fn mark_started<
    T: ConnectionComposition,
    W: CallFamily<C = MarkStarted<T>, K = Connection<T>>,
>(
    host: &mut impl LentAccess<Family = W>,
) {
    host.with(|mut view| {
        let list_pat![state] = view.needs();
        state.started = true;
    });
}

#[export_needs(export)]
impl<T: ConnectionComposition, Q: Composition> CallKind<Q, Connection<T>> for MarkStarted<T> {
    type Needs = List![Mut<ProbeState>];
    type Plan = Declared<Self>;
    type Op = Self;
    fn start(_: &mut ConnectionStart<T>) -> Self {
        MarkStarted::new()
    }
}

/// What `composition!` writes for the probe: its driver part.
macro_rules! probe_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [ext {} [ProbeDriverPart<T>]] }
    };
}
use probe_part_entry as Probe;

/// HTTP/3 with the probe.
struct Probed;
hatate_connection::composition!(impl for Probed: LayerChoices<MemoryLayer>, [Http, Probe]);

type Shared = Rc<RefCell<ConnectionDriver<Probed>>>;

/// What the handle reads of the probe's component.
fn probe(handle: &ConnectionHandle<Shared>) -> Option<(u32, bool)> {
    handle.with_driver(|driver| {
        driver.lend::<Ref<ProbeState>, _>(|state| (state.value, state.started))
    })
}

#[test]
fn a_driver_part_is_built_from_its_arguments_and_its_call_runs() {
    let (_, server) = memory_layers();
    let shared: Shared = Rc::new(RefCell::new(ConnectionDriver::with_settings(
        server,
        Role::Server,
        ConnectionConfig::default(),
        list![(), ProbeLocal { value: 7 }],
    )));
    let handle = ConnectionHandle::new(shared.clone());
    // Built when the connection is made, before it is polled.
    assert_eq!(probe(&handle), Some((7, false)));

    let polled = Pin::new(&mut *shared.borrow_mut()).poll(&mut Context::from_waker(Waker::noop()));
    assert!(polled.is_pending());
    assert_eq!(probe(&handle), Some((7, true)));
}

#[test]
fn with_config_gives_the_driver_part_the_default_arguments() {
    let (_, server) = memory_layers();
    let mut driver = ConnectionDriver::<Probed>::new(server, Role::Server);
    assert_eq!(
        driver.lend::<Ref<ProbeState>, _>(|state| state.value),
        Some(0)
    );
}

#[test]
fn the_driver_of_a_composition_with_a_driver_part_is_send() {
    fn assert_send<T: Send>(_: &T) {}
    let (_, server) = memory_layers();
    let driver = Arc::new(Mutex::new(ConnectionDriver::<Probed>::new(
        server,
        Role::Server,
    )));
    assert_send(&driver);
}
