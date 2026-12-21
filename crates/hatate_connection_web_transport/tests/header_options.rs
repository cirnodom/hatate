//! The two stream-header fields retain their widths and own write options.
use std::{
    num::NonZeroUsize,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};

use bytes::Buf;
use hatate_wire_web_transport::{SessionId, StreamHeader, StreamStart, WriteStreamHeaderError};
use nitori_call::family_receiver;
use nitori_codec::host::EncodeHostExt as _;
use nitori_io::{Combine, KnownLen, Value, Write, WriteResult, WriteSegment};
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};

// Deliberately neither Clone nor Default.
struct OptionTag(u8);

fn header(start: StreamStart) -> StreamHeader<OptionTag> {
    let id = SessionId::try_from(VarInt::from_u32(12)).unwrap();
    StreamHeader {
        signal: Value {
            value: VarIntField::new(start, VarIntWidth::Four).unwrap(),
            metadata: OptionTag(b'S'),
        },
        session: Value {
            value: VarIntField::new(id, VarIntWidth::Eight).unwrap(),
            metadata: OptionTag(b'I'),
        },
    }
}

#[derive(Debug, Default)]
struct Report(Vec<(u8, u8)>);

impl Combine for Report {
    fn combine(mut self, next: Self) -> Self {
        self.0.extend(next.0);
        self
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Failed;

#[derive(Default)]
struct Sink {
    bytes: Vec<u8>,
    pause: bool,
    fail_at: Option<usize>,
}

family_receiver!(impl [] for Sink);

impl Write<OptionTag> for Sink {
    type Error = Failed;
    type Report = Report;

    fn poll_write<'v, B: Buf + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        input: &mut B,
        options: &OptionTag,
    ) -> Poll<WriteResult<Self, OptionTag>>
    where
        Self: 'v,
    {
        let sink = host.get_pin_mut().get_mut();
        if !input.has_remaining() {
            return Poll::Ready(Ok(None));
        }
        if sink.pause {
            sink.pause = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        if sink.fail_at == Some(sink.bytes.len()) {
            return Poll::Ready(Err(Failed));
        }
        let byte = input.get_u8();
        sink.bytes.push(byte);
        sink.pause = true;
        Poll::Ready(Ok(Some(WriteSegment {
            count: NonZeroUsize::MIN,
            report: Report(vec![(options.0, byte)]),
        })))
    }
}

const UNI: [u8; 12] = [0x80, 0, 0, 0x54, 0xc0, 0, 0, 0, 0, 0, 0, 12];

fn poll<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

#[test]
fn short_writes_merge_reports_in_wire_order_without_replaying_the_prefix() {
    for (start, signal) in [
        (StreamStart::Unidirectional, 0x54),
        (StreamStart::Bidirectional, 0x41),
    ] {
        let mut expected = UNI;
        expected[3] = signal;
        let value = header(start);
        assert_eq!(value.known_len(), expected.len());
        let mut sink = Sink::default();
        let report = {
            let mut writing = pin!(sink.encode_unpin(value));
            for _ in 1..expected.len() {
                assert!(poll(writing.as_mut()).is_pending());
            }
            let Poll::Ready(Ok(report)) = poll(writing.as_mut()) else {
                panic!("the last byte should finish the header")
            };
            report
        };
        assert_eq!(sink.bytes, expected);
        let tagged = b"SSSSIIIIIIII"
            .iter()
            .copied()
            .zip(expected)
            .collect::<Vec<_>>();
        assert_eq!(report.0, tagged);
    }
}

#[test]
fn cancellation_leaves_exactly_the_accepted_prefix() {
    for cut in 1..UNI.len() {
        let mut sink = Sink::default();
        {
            let mut writing = pin!(sink.encode_unpin(header(StreamStart::Unidirectional)));
            for _ in 0..cut {
                assert!(poll(writing.as_mut()).is_pending());
            }
        }
        assert_eq!(sink.bytes, UNI[..cut]);
    }
}

#[test]
fn failures_count_progress_from_the_start_of_the_failed_field() {
    for cut in 0..UNI.len() {
        let mut sink = Sink {
            fail_at: Some(cut),
            ..Sink::default()
        };
        {
            let mut writing = pin!(sink.encode_unpin(header(StreamStart::Unidirectional)));
            for _ in 0..cut {
                assert!(poll(writing.as_mut()).is_pending());
            }
            let Poll::Ready(Err(error)) = poll(writing.as_mut()) else {
                panic!("expected a failure at byte {cut}")
            };
            let (source, offset) = match error {
                WriteStreamHeaderError::Signal { source } if cut < 4 => (source, 0),
                WriteStreamHeaderError::Session { source } if cut >= 4 => (source, 4),
                _ => panic!("wrong field at byte {cut}"),
            };
            assert_eq!(source.completed(), cut - offset);
            assert_eq!(source.host_error(), Some(&Failed));
        }
        assert_eq!(sink.bytes, UNI[..cut]);
    }
}
