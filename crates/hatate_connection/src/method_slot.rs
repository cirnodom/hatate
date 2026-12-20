//! What the two ends of a request stream tell each other of the request: its
//! method, which the response depends on.
//!
//! The end that sends the request head ([`RequestStreamWriter`] of a client)
//! and the end that reads it ([`RequestStreamReader`] of a server) learn the
//! method of the request; the end that reads the response of a client, and
//! the end that sends the response of a server, need it: for a response to a
//! HEAD request has no content, and a successful response to a CONNECT
//! request starts a tunnel ([RFC 9114 §4.1.2], [RFC 9114 §4.4]). The two ends
//! of one stream are different values, held by different tasks, so they share
//! a small slot that holds what of the method they need.
//!
//! [`RequestStreamReader`]: crate::RequestStreamReader
//! [`RequestStreamWriter`]: crate::RequestStreamWriter
//! [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
//! [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU8, Ordering};

use iku_semantics::method::Method;

/// What a response depends on of the method of its request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MethodClass {
    /// CONNECT: a successful response starts a tunnel.
    Connect,
    /// CONNECT with the `:protocol` pseudo-header field, extended CONNECT
    /// ([RFC 9220 §3]): a successful response starts a tunnel, as for
    /// CONNECT.
    ///
    /// [RFC 9220 §3]: https://www.rfc-editor.org/rfc/rfc9220.html#section-3
    ExtendedConnect,
    /// HEAD: the response has no content.
    Head,
    /// Any other method.
    Other,
}

impl MethodClass {
    /// The class of `method`.
    pub(crate) fn of<D: nitori_bytes::AsBuf>(method: &Method<D>) -> Self {
        if method == &Method::CONNECT {
            Self::Connect
        } else if method == &Method::HEAD {
            Self::Head
        } else {
            Self::Other
        }
    }

    /// Whether a successful response to the request starts a tunnel: the
    /// request is CONNECT or extended CONNECT ([RFC 9114 §4.4]).
    ///
    /// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
    pub(crate) const fn starts_tunnel(self) -> bool {
        matches!(self, Self::Connect | Self::ExtendedConnect)
    }

    const fn code(self) -> u8 {
        match self {
            Self::Connect => 1,
            Self::Head => 2,
            Self::Other => 3,
            Self::ExtendedConnect => 4,
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Connect),
            2 => Some(Self::Head),
            3 => Some(Self::Other),
            4 => Some(Self::ExtendedConnect),
            _ => None,
        }
    }
}

/// The class of the method of the request on a stream, once the end that
/// sees the request head has seen it. A clone is the same slot.
#[derive(Clone, Debug, Default)]
pub(crate) struct MethodSlot(Arc<AtomicU8>);

impl MethodSlot {
    /// An empty slot.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Each request gets a fresh slot shared by its reader and writer.
    pub(crate) fn same_request(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Notes the method of the request.
    #[cfg(test)]
    pub(crate) fn set(&self, method: &Method) {
        self.set_class(MethodClass::of(method));
    }

    /// Notes the class of the method of the request.
    pub(crate) fn set_class(&self, class: MethodClass) {
        self.0.store(class.code(), Ordering::Release);
    }

    /// The class of the method of the request, or `None` while the request
    /// head has not been seen.
    pub(crate) fn get(&self) -> Option<MethodClass> {
        MethodClass::from_code(self.0.load(Ordering::Acquire))
    }
}
