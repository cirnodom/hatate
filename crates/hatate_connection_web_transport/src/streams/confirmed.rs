//! FIN observers for endpoints no longer held by applications.
//! The driver is the sole consumer. A wake only queues a stream identifier.
//! The driver replaces the whole queue when changing its outer waker.
use super::*;
use alloc::{collections::btree_map::Entry, sync::Arc, task::Wake, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

// No stream ID uses either of the top two bits.
const EMPTY: u64 = u64::MAX;
const POLLING: u64 = EMPTY - 1;
const EARLY: u64 = EMPTY - 2;
const ARMED: u64 = EMPTY - 3;
const LINKING: u64 = EMPTY - 4;
struct Notifications {
    head: AtomicU64,
    outer: Waker,
}
struct Mark {
    notifications: Arc<Notifications>,
    id: StreamId,
    link: AtomicU64,
}
impl Mark {
    fn new(id: StreamId, notifications: &Arc<Notifications>) -> Arc<Self> {
        Arc::new(Self {
            id,
            notifications: notifications.clone(),
            link: AtomicU64::new(POLLING),
        })
    }

    // A completed poll never arms the mark. Even an old waker racing
    // with removal can only record EARLY, never a missing stream ID.
    fn arm(self: &Arc<Self>) {
        if self.link.swap(ARMED, SeqCst) == EARLY {
            self.wake_by_ref();
        }
    }
}
impl Wake for Mark {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        loop {
            match self.link.load(SeqCst) {
                POLLING => {
                    if self
                        .link
                        .compare_exchange(POLLING, EARLY, SeqCst, SeqCst)
                        .is_ok()
                    {
                        return;
                    }
                }
                ARMED => {
                    if self
                        .link
                        .compare_exchange(ARMED, LINKING, SeqCst, SeqCst)
                        .is_ok()
                    {
                        break;
                    }
                }
                _ => return,
            }
        }
        let queue = &self.notifications;
        let mut head = queue.head.load(SeqCst);
        loop {
            self.link.store(head, SeqCst);
            match queue
                .head
                .compare_exchange_weak(head, self.id.get().get(), SeqCst, SeqCst)
            {
                Ok(_) => break,
                Err(current) => head = current,
            }
        }
        if head == EMPTY {
            queue.outer.wake_by_ref();
        }
    }
}

struct Pending<W> {
    writer: W,
    head: VarInt,
}

struct Parked<W> {
    pending: Pending<W>,
    mark: Arc<Mark>,
}

impl<W: Committed> Parked<W> {
    // Only arm after a pending poll. A notification during the poll
    // survives in EARLY and is queued by arm for the next driver turn.
    fn still_pending(&mut self) -> bool {
        let wake = Waker::from(self.mark.clone());
        let mut cx = Context::from_waker(&wake);
        if self.pending.writer.poll_committed(&mut cx).is_ready() {
            return false;
        }
        self.mark.arm();
        true
    }
}

pub(super) struct Detached<W> {
    // The first poll may already see the FIN acknowledged. Only directions
    // still pending after that poll need an entry in the tree.
    fresh: Vec<(StreamId, Pending<W>)>,
    parked: BTreeMap<StreamId, Parked<W>>,
    current: Option<Arc<Notifications>>,
}

impl<W> Default for Detached<W> {
    fn default() -> Self {
        Self {
            fresh: Vec::new(),
            parked: BTreeMap::new(),
            current: None,
        }
    }
}

impl<W: Committed + ResetStreamAt> Detached<W> {
    pub(super) fn push(&mut self, id: StreamId, writer: W, head: VarInt) {
        self.fresh.push((id, Pending { writer, head }));
    }

    /// Gives the writers and the length of their stream headers, to reset.
    pub(super) fn end(&mut self) -> impl Iterator<Item = (W, VarInt)> + use<W> {
        // Retire the notification queue before resets can wake old marks.
        let Self { fresh, parked, .. } = core::mem::take(self);
        let fresh = fresh.into_iter().map(|(_, pending)| pending);
        let parked = parked.into_values().map(|entry| entry.pending);
        fresh
            .chain(parked)
            .map(|Pending { writer, head }| (writer, head))
    }

    pub(super) fn poll(&mut self, cx: &Context<'_>) {
        if self.parked.is_empty() && self.fresh.is_empty() {
            return;
        }
        if self
            .current
            .as_ref()
            .is_none_or(|q| !q.outer.will_wake(cx.waker()))
        {
            // A stale mark can only publish to its old queue. Re-register
            // the parked writers in place, without rebuilding their tree.
            let current = Arc::new(Notifications {
                head: AtomicU64::new(EMPTY),
                outer: cx.waker().clone(),
            });
            self.parked.retain(|&id, entry| {
                entry.mark = Mark::new(id, &current);
                entry.still_pending()
            });
            self.current = Some(current);
        } else {
            // Detach one batch before polling so an early wake never
            // causes a second poll of the same writer in this turn.
            let current = self
                .current
                .as_ref()
                .expect("the driver waker is unchanged");
            let mut top = current.head.swap(EMPTY, SeqCst);
            while top != EMPTY {
                let id = StreamId::new(VarInt::new(top).expect("stream ID"));
                let Entry::Occupied(mut slot) = self.parked.entry(id) else {
                    unreachable!("an armed writer stays parked until its notification is popped");
                };
                let entry = slot.get_mut();
                top = entry.mark.link.swap(POLLING, SeqCst);
                if !entry.still_pending() {
                    slot.remove();
                }
            }
        }
        let current = self.current.as_ref().expect("a driver waker is installed");
        // Drop the transient storage after this batch, including its capacity.
        for (id, pending) in core::mem::take(&mut self.fresh) {
            let mut entry = Parked {
                pending,
                mark: Mark::new(id, current),
            };
            if entry.still_pending() {
                self.parked.insert(id, entry);
            }
        }
        if self.parked.is_empty() {
            self.current = None;
        }
    }
}
