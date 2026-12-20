//! Failures that come from one part of a list of parts.
use crate::error_code::ErrorCodeOf;
use core::{error::Error, fmt};
use nitori_hetero::sum::{FullSum, Sum0, for_sum_shapes};

/// A failure that one part of a list reported, held as a sum of
/// the failures of the parts, in the order of the list, ending in `Sum0`.
///
/// A `Sum` does not implement [`Error`]; this wrapper does, and
/// gives the failure of the part as its source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartsError<C>(C);

impl<C> PartsError<C> {
    /// The failure of `part`.
    pub const fn new(part: C) -> Self {
        Self(part)
    }

    /// The sum of the failures of the parts.
    pub const fn get(&self) -> &C {
        &self.0
    }

    /// Takes the sum of the failures of the parts.
    pub fn into_inner(self) -> C {
        self.0
    }
}

impl<C: ErrorSum> fmt::Display for PartsError<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.0.error(), f)
    }
}

impl<C: ErrorSum> Error for PartsError<C> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.0.error().source()
    }
}

/// The code of the part's failure.
impl<X, C: ErrorCodeOf<X>> ErrorCodeOf<X> for PartsError<C> {
    fn error_code(&self) -> Option<X> {
        self.0.error_code()
    }
}

/// A `Sum` of failures, each an [`Error`].
pub trait ErrorSum: fmt::Debug {
    /// The failure this sum holds.
    fn error(&self) -> &(dyn Error + 'static);
}

impl ErrorSum for Sum0 {
    fn error(&self) -> &(dyn Error + 'static) {
        match *self {}
    }
}

macro_rules! error_sum {
    (empty $empty:path) => {};
    (segment $root:ident::sum::$shape:ident; $rest:ident $next:ident;
        $(($item:ident $value:ident $variant:ident))+) => {
        impl<$($item: Error + 'static,)+ $rest: FullSum + ErrorSum> ErrorSum
            for $root::sum::$shape<$($item,)+ $rest>
        {
            fn error(&self) -> &(dyn Error + 'static) {
                match self {
                    $(Self::$variant($value) => $value,)+
                    Self::$next(rest) => rest.error(),
                }
            }
        }
    };
}
for_sum_shapes!(error_sum);
