//! Read from one WebTransport stream into another's loan on the same driver.
use super::{Marks, MemoryReceiveStream, MemorySendStream, Rig, Shared, Written, complete, poll};
use hatate_connection_web_transport::{Receive, Send};
use nitori_io::{
    adapters::{FixedOptions, MappedOptions, WriteLimit},
    calls::{CopyIntoLentError, CopyIntoLentHostExt as _, CopyTotal, ReadExactHostExt as _},
};
use std::{num::NonZeroUsize, pin::pin, task::Poll};

const CHUNK: NonZeroUsize = NonZeroUsize::new(4).unwrap();

fn endpoints(
    rig: &Rig,
    room: usize,
) -> (
    Receive<Shared>,
    Send<Shared>,
    MemorySendStream,
    MemoryReceiveStream,
) {
    let streams = rig.streams.clone();
    let source = complete(&rig.driver, streams.open_bidirectional()).unwrap();
    let input = rig.peer.accept_bidirectional().unwrap().send;
    rig.local.limit_next_write(3 + room);
    let sink = complete(&rig.driver, streams.open_bidirectional()).unwrap();
    let output = rig.peer.accept_bidirectional().unwrap().receive;
    assert_eq!(output.read_available(), [0x40, 0x41, 0]);
    (source.receive, sink.send, input, output)
}

fn copied(total: CopyTotal<Marks, Written>, data: &[u8]) {
    assert_eq!(total.count, data.len() as u64);
    assert_eq!(total.metadata.0, data);
    // The marked source returns one byte per read, even with a larger loan.
    assert_eq!(
        total.report,
        Written {
            bytes: data.len(),
            calls: data.len()
        }
    );
}

#[test]
fn cancelled_backpressure_and_a_waiting_source_lose_no_bytes() {
    let rig = Rig::new();
    let (source, sink, input, output) = endpoints(&rig, 0);
    let mut hosts = (source, MappedOptions::new(sink, FixedOptions(())));
    input.write(b"ab");
    {
        let mut cancelled = pin!(hosts.copy_into_lent_unpin(CHUNK));
        assert!(poll(cancelled.as_mut()).is_pending());
        assert!(output.read_available().is_empty());
    }
    // The cancelled loan could not consume even the first available byte.
    output.grant_write(2);
    let mut transfer = pin!(hosts.copy_into_lent_unpin(CHUNK));
    assert!(poll(transfer.as_mut()).is_pending());
    assert_eq!(output.read_available(), b"ab");
    output.grant_write(3);
    assert!(poll(transfer.as_mut()).is_pending());
    assert!(output.read_available().is_empty());
    input.write(b"cd");
    input.end();
    copied(complete(&rig.driver, transfer).unwrap(), b"abcd");
    assert_eq!(output.read_available(), b"cd");
}

#[test]
fn cancelling_an_empty_read_returns_the_entire_loan() {
    let rig = Rig::new();
    let (source, sink, input, output) = endpoints(&rig, 2);
    let mut hosts = (source, MappedOptions::new(sink, FixedOptions(())));
    assert!(poll(pin!(hosts.copy_into_lent_unpin(CHUNK))).is_pending());
    input.write(b"x");
    input.end();
    copied(
        complete(&rig.driver, hosts.copy_into_lent_unpin(CHUNK)).unwrap(),
        b"x",
    );
    assert_eq!(output.read_available(), b"x");
}

#[test]
fn a_full_sink_checks_for_fin_without_consuming_the_next_byte() {
    for eof in [true, false] {
        let rig = Rig::new();
        let (source, sink, input, output) = endpoints(&rig, 4);
        // A transport budget of zero waits. WriteLimit instead declines
        // the next loan, so the copy must consult the source's AtEnd.
        let sink = MappedOptions::new(WriteLimit::new(sink, 2usize), FixedOptions(()));
        let mut hosts = (source, sink);
        input.write(b"ab");
        let result = {
            let mut transfer = pin!(hosts.copy_into_lent_unpin(CHUNK));
            assert!(poll(transfer.as_mut()).is_pending());
            assert_eq!(output.read_available(), b"ab");
            if !eof {
                input.write(b"c");
            }
            input.end();
            complete(&rig.driver, transfer)
        };
        if eof {
            copied(result.unwrap(), b"ab");
        } else {
            let Err(error @ CopyIntoLentError::WriteZero { .. }) = result else {
                panic!("the full sink cannot accept the last byte")
            };
            assert_eq!(error.completed(), 2);
            let mut byte = Vec::new();
            let marks = complete(&rig.driver, hosts.0.read_exact_unpin(&mut byte, 1)).unwrap();
            assert_eq!(byte, b"c");
            assert_eq!(marks.0, byte);
        }
        assert!(output.read_available().is_empty());
    }
}

#[test]
fn ending_a_wait_for_eof_preserves_progress_and_wakes_the_current_copy() {
    use hatate_connection::quic::ResetStreamAt;
    use hatate_connection_web_transport::StreamError;
    use hatate_wire::error_code::ErrorCode;
    use hatate_wire_web_transport::StreamErrorCode;
    use sakuya_var_int::VarInt;
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::{Context, Wake, Waker},
    };
    #[derive(Default)]
    struct Signal(AtomicBool);
    impl Wake for Signal {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    for peer_reset in [true, false] {
        let mut rig = Rig::new();
        let (source, sink, mut input, output) = endpoints(&rig, 4);
        let sink = MappedOptions::new(WriteLimit::new(sink, 2usize), FixedOptions(()));
        let mut hosts = (source, sink);
        input.write(b"ab");
        let mut transfer = pin!(hosts.copy_into_lent_unpin(CHUNK));
        let prior = Arc::new(Signal::default());
        let current = Arc::new(Signal::default());
        for signal in [&prior, &current] {
            let waker = Waker::from(Arc::clone(signal));
            assert!(
                transfer
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            assert!(!signal.0.load(Ordering::Relaxed));
        }
        assert_eq!(output.read_available(), b"ab");
        let code = StreamErrorCode::new(37).http_code();
        if peer_reset {
            input.reset_stream_at(code, VarInt::from_u32(2)).unwrap();
        } else {
            rig.running
                .writer
                .abort(ErrorCode::H3_REQUEST_CANCELLED)
                .unwrap();
        }
        assert!(current.0.load(Ordering::Relaxed));
        assert!(!prior.0.load(Ordering::Relaxed));
        let Poll::Ready(Err(CopyIntoLentError::AtEnd { source, completed })) =
            poll(transfer.as_mut())
        else {
            panic!("waiting for EOF must end with its own error");
        };
        assert_eq!(completed, 2);
        if peer_reset {
            assert_eq!(source.peer_code(), Some(code));
            assert_eq!(source.application_code().unwrap().get(), 37);
        } else {
            assert!(matches!(source, StreamError::Ended { .. }));
        }
    }
}
