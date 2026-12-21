//! A pending reliable prefix belongs to the pipe, even after the last
//! sender is gone. Only the whole prefix can enter the byte queue.
use super::{End, MemorySendStream, Pipe, lock};
use crate::quic::WriteReliablePrefix;
use core::task::{Context, Waker};
use hatate_wire::error_code::ErrorCode;
use sakuya_var_int::VarInt;
use snafu::Snafu;

/// Why the memory layer could not take an opening prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum MemoryPrefixError {
    /// The layer already ended.
    Closed,
    /// This direction already has a prefix, data or an end.
    Started,
    /// The prefix exceeds the space for two maximum-width QUIC integers.
    TooLong,
}

const CAPACITY: usize = 16;

#[derive(Default)]
pub(super) enum Prefix {
    #[default]
    None,
    // Simulated STOP on prefixed bidirectional streams only. A normal
    // request on the same layer must still open and write normally.
    StopOnInstall(ErrorCode),
    Pending {
        bytes: [u8; CAPACITY],
        len: u8,
    },
    Sent(VarInt),
}

impl Prefix {
    pub(super) fn pending(&self) -> bool {
        matches!(self, Self::Pending { .. })
    }

    pub(super) fn floor(&self) -> Option<VarInt> {
        match self {
            Self::None | Self::StopOnInstall(_) => None,
            Self::Pending { len, .. } => Some(VarInt::from_u32(u32::from(*len))),
            Self::Sent(size) => Some(*size),
        }
    }
}

impl Pipe {
    pub(in crate::test_support::memory) fn stop_on_prefix(&mut self, code: ErrorCode) {
        self.prefix = Prefix::StopOnInstall(code);
    }

    pub(super) fn flush_prefix(&mut self) -> Option<Waker> {
        if self.write_layer_ended() {
            return None;
        }
        let Prefix::Pending { bytes, len } = &self.prefix else {
            return None;
        };
        let count = usize::from(*len);
        if let Some(budget) = &mut self.budget {
            if budget.left < count {
                return None;
            }
            budget.left -= count;
        }
        self.data.extend(&bytes[..count]);
        self.prefix = Prefix::Sent(VarInt::from_u32(u32::from(*len)));
        if self.deliverable() != 0 || self.visible_end() != End::Open {
            self.reader.take()
        } else {
            None
        }
    }

    // Both ordinary and lent writes must leave the caller's bytes alone
    // while the prefix is waiting for credit.
    pub(super) fn write_allowance(&mut self, cx: &Context<'_>, wanted: usize) -> Option<usize> {
        let Some(budget) = &mut self.budget else {
            return Some(wanted);
        };
        if self.prefix.pending() || budget.left == 0 {
            if let Some(waker) = &mut budget.waiting {
                waker.clone_from(cx.waker());
            } else {
                budget.waiting = Some(cx.waker().clone());
            }
            return None;
        }
        Some(wanted.min(budget.left))
    }
}

impl WriteReliablePrefix for MemorySendStream {
    type Options = ();
    type PrefixError = MemoryPrefixError;

    fn write_reliable_prefix(&mut self, bytes: &[u8], (): ()) -> Result<(), MemoryPrefixError> {
        let mut pipe = lock(&self.pipe);
        if pipe.write_layer_ended() {
            return Err(MemoryPrefixError::Closed);
        }
        if pipe.prefix.floor().is_some()
            || pipe.end != End::Open
            || pipe.consumed != 0
            || !pipe.data.is_empty()
        {
            return Err(MemoryPrefixError::Started);
        }
        let mut storage = [0; CAPACITY];
        storage
            .get_mut(..bytes.len())
            .ok_or(MemoryPrefixError::TooLong)?
            .copy_from_slice(bytes);
        let stopped = match pipe.prefix {
            Prefix::StopOnInstall(code) => Some(code),
            _ => pipe.stopped,
        };
        pipe.prefix = Prefix::Pending {
            bytes: storage,
            len: bytes.len() as u8,
        };
        if let Some(code) = stopped {
            pipe.stop(code);
        }
        let reader = pipe.flush_prefix();
        drop(pipe);
        if let Some(w) = reader {
            w.wake();
        }
        Ok(())
    }
}
