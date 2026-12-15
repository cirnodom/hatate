//! Constructors for literals whose lengths are known without waiting.
use crate::string_literal::StringLiteral;
use bytes::Buf;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use nitori_codec::Widen;
use nitori_io::KnownLen;

/// Run a future that completes without waiting.
pub(crate) fn now<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("the future waited"),
    }
}

/// A raw literal with the shortest length prefix.
pub(crate) fn raw<S: KnownLen<Length: Widen<u128>>, H>(bytes: S) -> StringLiteral<S, H> {
    StringLiteral::raw(bytes).expect("a test literal has a length")
}

/// A Huffman literal with the shortest length prefix.
pub(crate) fn huffman<S, H: Buf + Clone>(decoded: H) -> StringLiteral<S, H> {
    StringLiteral::huffman(decoded).expect("a test literal has a length")
}

/// An access that tells the outcome of the exact remaining length it was
/// made with, `Ok(length)` or `Err(error)`, and reads nothing.
pub(crate) struct Told<L, E> {
    /// What the access is taken from: nothing is read from it.
    gate: nitori_call::DirectAccess<()>,
    outcome: Outcome<L, E>,
}

impl<L, E> Told<L, E> {
    pub(crate) const fn new(outcome: Result<L, E>) -> Self {
        Self {
            gate: nitori_call::DirectAccess(()),
            outcome: Outcome(outcome),
        }
    }
}

/// The family of the access of [`Told`], which is its own state.
pub(crate) struct Outcome<L, E>(Result<L, E>);
nitori_call::family_receiver!(impl [L, E] for Outcome<L, E>);

impl<L: Clone, E: Clone> nitori_io::AtEnd for Outcome<L, E> {
    type RemainderError = E;
    fn poll_at_end<'v>(
        host: core::pin::Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
    ) -> Poll<Result<bool, E>>
    where
        Self: 'v,
    {
        Poll::Ready(host.get_pin_mut().0.clone().map(|_| false))
    }
}

impl<L: Clone, E: Clone> nitori_io::ExactLen for Outcome<L, E> {
    type Length = L;
    fn poll_remaining_len<'v>(
        host: core::pin::Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
    ) -> Poll<Result<L, E>>
    where
        Self: 'v,
    {
        Poll::Ready(host.get_pin_mut().0.clone())
    }
}

/// The view of the outcome, in place of the gate's.
pub(crate) struct AsOutcome<L, E>(core::marker::PhantomData<fn() -> (L, E)>);

impl<L: Unpin, E: Unpin> nitori_call::ViewProjection<nitori_call::Lent<nitori_call::Direct<()>>>
    for AsOutcome<L, E>
{
    type State = Outcome<L, E>;
    type Family = Outcome<L, E>;
    fn project<'v>(
        _: nitori_call::ViewLoan<'v, nitori_call::Direct<()>>,
        outcome: &'v mut Outcome<L, E>,
    ) -> nitori_call::BorrowedReceiver<'v, Outcome<L, E>>
    where
        nitori_call::Lent<nitori_call::Direct<()>>: 'v,
        Outcome<L, E>: 'v,
    {
        nitori_call::BorrowedReceiver(core::pin::Pin::new(outcome))
    }
}

impl<L: Clone + Unpin, E: Clone + Unpin> nitori_call::ProvideAccess for Told<L, E> {
    type AccessFamily = Outcome<L, E>;
    type Lentness = nitori_call::AtHand;
    fn access_plan<'a>(
        &'a mut self,
    ) -> impl nitori_call::AccessPlan<'a, Family = Self::AccessFamily, Lentness = Self::Lentness>
    {
        nitori_call::project_access::<_, AsOutcome<L, E>>(&mut self.gate, &mut self.outcome)
    }
}
