//! Tree lifecycle, unwind detection, and clean or panicked teardown of a
//! [`ConnectionDriver`](super::ConnectionDriver).

use alloc::vec::Vec;
use core::{
    ops::{Deref, DerefMut},
    task::Waker,
};

use hatate_wire::error_code::ErrorCode;
use nitori_driver::driver::{Driver, OperateError};

use super::ConnectionDriver;
use crate::{
    ConnectionComposition,
    error::ConnectionEnd,
    protocol::{FindPartKept, PartKeeps, PartListKeeps, TrackRequestStreams},
    quic::QuicLayer as _,
    state::PeerSummary,
};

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
pub(super) enum Tree<T: ConnectionComposition> {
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

/// Forces panicked teardown if an unwind escapes clean teardown before
/// `Tree::Ended` is settled, preventing a half-dismantled `Tree::Running`.
struct CleanTeardownGuard<'a, T: ConnectionComposition> {
    driver: Option<&'a mut ConnectionDriver<T>>,
}

impl<'a, T: ConnectionComposition> CleanTeardownGuard<'a, T> {
    fn new(driver: &'a mut ConnectionDriver<T>) -> Self {
        Self {
            driver: Some(driver),
        }
    }

    fn disarm(mut self) {
        self.driver = None;
    }
}

impl<T: ConnectionComposition> Deref for CleanTeardownGuard<'_, T> {
    type Target = ConnectionDriver<T>;

    fn deref(&self) -> &Self::Target {
        self.driver
            .as_deref()
            // invariant: only disarmed when `self` is consumed.
            .expect("clean teardown guard is armed")
    }
}

impl<T: ConnectionComposition> DerefMut for CleanTeardownGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.driver
            .as_deref_mut()
            // invariant: only disarmed when `self` is consumed.
            .expect("clean teardown guard is armed")
    }
}

impl<T: ConnectionComposition> Drop for CleanTeardownGuard<'_, T> {
    fn drop(&mut self) {
        if let Some(driver) = self.driver.take() {
            driver.teardown_panicked();
        }
    }
}

/// Drains and wakes collected wakers on scope exit even if an earlier drop
/// unwinds.
struct WakeOnDrop(Vec<Waker>);

impl Drop for WakeOnDrop {
    fn drop(&mut self) {
        for waker in self.0.drain(..) {
            waker.wake();
        }
    }
}

impl<T: ConnectionComposition> ConnectionDriver<T> {
    /// How the connection ended, if its tree has already been torn down.
    ///
    /// Note that if an earlier driver entry panicked and no entry has run since,
    /// this returns `None` until the next `&mut` probe tears the tree down.
    pub(crate) const fn end(&self) -> Option<&ConnectionEnd> {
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
    pub(super) fn enter_driver<R>(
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

    /// Drops the live tree after an earlier panic, closes the underlying QUIC
    /// layer so in-flight `open_request()` futures wake and fail, and wakes any
    /// tasks waiting on the end of the connection.
    pub(super) fn teardown_panicked(&mut self) {
        if matches!(self.tree, Tree::Ended(_)) {
            return;
        }
        self.outer = None;
        self.tree = Tree::Ended(EndedOutside::panicked());
        if let Some(layer) = self.layer.take() {
            layer.close(ErrorCode::H3_INTERNAL_ERROR);
        }
        self.wake_enders();
    }

    /// Extracts the peer summary and per-part kept records, settles
    /// `Tree::Ended`, drops the live tree cleanly, and only then wakes all
    /// waiting tasks. Returns the actual settled [`ConnectionEnd`].
    pub(super) fn teardown_clean(&mut self, end: ConnectionEnd) -> ConnectionEnd {
        if let Tree::Ended(outside) = &self.tree {
            return outside.end.clone();
        }
        let mut guard = CleanTeardownGuard::new(self);
        let mut wakers = Vec::new();
        let Some(peer) = guard.try_enter(|core| {
            core.incoming.take_wakers(&mut wakers);
            core.tables.take_wakers(&mut wakers);
            core.peer.take_summary_and_wakers(&mut wakers)
        }) else {
            guard.disarm();
            return ConnectionEnd::Panicked;
        };
        if Self::TRACKS {
            <T::Protocol as TrackRequestStreams<T>>::connection_ended(&mut guard);
        }
        if let Tree::Ended(outside) = &guard.tree {
            let actual = outside.end.clone();
            guard.disarm();
            for waker in wakers {
                waker.wake();
            }
            return actual;
        }
        let parts = <T::Protocol as PartListKeeps<T>>::take_kept_list(&mut guard);
        if let Tree::Ended(outside) = &guard.tree {
            let actual = outside.end.clone();
            guard.disarm();
            for waker in wakers {
                waker.wake();
            }
            return actual;
        }
        guard.outer = None;
        guard.layer = None;
        wakers.append(&mut guard.opening);
        let old_tree = core::mem::replace(
            &mut guard.tree,
            Tree::Ended(EndedOutside {
                end: end.clone(),
                peer,
                parts,
                unit: (),
            }),
        );
        guard.disarm();
        let wake_on_drop = WakeOnDrop(wakers);
        drop(old_tree);
        drop(wake_on_drop);
        end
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

    /// Mutably borrows the outside kept record of protocol part `P` once the
    /// connection tree has ended; returns `None` while the tree is still live.
    /// Not stable.
    #[doc(hidden)]
    pub fn with_part_kept_mut<P, R>(&mut self, op: impl FnOnce(&mut P::Kept) -> R) -> Option<R>
    where
        T::Protocol: FindPartKept<T, P>,
        P: PartKeeps<T>,
    {
        let Tree::Ended(outside) = &mut self.tree else {
            return None;
        };
        Some(op(<T::Protocol as FindPartKept<T, P>>::get_mut(
            &mut outside.parts,
        )))
    }
}
