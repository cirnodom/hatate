//! Lets go of borrowed state before a panic goes on.
//!
//! An operation that unwinds while a lock is held poisons the lock, which the
//! host may then refuse to take, and what the operation leaves to do is done
//! while it unwinds, when a second panic aborts the process. With the `std`
//! feature, an operation catches the panic inside the borrow, and lets it go
//! on once nothing is borrowed and what it left is done.
use core::fmt;

/// A panic that was caught. Without the `std` feature there is none. Not
/// stable.
#[must_use = "the panic goes on only when it is resumed"]
pub struct Panic(
    #[cfg(feature = "std")] Payload,
    #[cfg(not(feature = "std"))] core::convert::Infallible,
);

#[cfg(feature = "std")]
type Payload = alloc::boxed::Box<dyn core::any::Any + Send>;

impl Panic {
    /// Lets the panic go on. The panic hook does not run again.
    pub fn resume(self) -> ! {
        #[cfg(feature = "std")]
        std::panic::resume_unwind(self.0);
        #[cfg(not(feature = "std"))]
        match self.0 {}
    }
}

impl fmt::Debug for Panic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Panic").finish_non_exhaustive()
    }
}

/// Runs `op`, and gives its panic to a caller that resumes it. Without the
/// `std` feature a panic unwinds through this. Not stable.
///
/// # Errors
///
/// The panic of `op`.
pub fn catch<R>(op: impl FnOnce() -> R) -> Result<R, Panic> {
    // Unwind safe: the caller resumes the panic, and what `op` borrowed notes
    // for itself that it unwound.
    #[cfg(feature = "std")]
    return std::panic::catch_unwind(core::panic::AssertUnwindSafe(op)).map_err(Panic);
    #[cfg(not(feature = "std"))]
    Ok(op())
}
