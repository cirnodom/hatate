//! Read one direction into a loan of a WT write end on the same connection.
use super::*;
use core::task::Waker;
use hatate_connection_web_transport::{Send as Outgoing, StreamError};
use nitori_io::{Filled, LentBuffer, LentOutcome, LentSegment, WriteLent, WriteLentResult};

impl WriteLent<()> for Tracked<SharedEnd> {
    type Buffer<'l> = &'l mut [u8];
    fn poll_write_lent<'v, T, A, F>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        fill: F,
    ) -> Poll<WriteLentResult<Self, (), T, A>>
    where
        Self: 'v,
        F: for<'l> FnOnce(&mut LentBuffer<Self::Buffer<'l>>) -> Result<Filled<T, ()>, A>,
    {
        host.get_pin_mut()
            .get_mut()
            .0
            .poll_test_loan(cx, wanted, fill)
            .map_ok(|part| {
                part.map(|outcome| match outcome {
                    LentOutcome::NotKept(t) => LentOutcome::NotKept(t),
                    LentOutcome::GaveUp(a) => LentOutcome::GaveUp(a),
                    LentOutcome::Kept(LentSegment { count, value, .. }) => {
                        LentOutcome::Kept(LentSegment {
                            count,
                            report: Written {
                                bytes: count.get(),
                                calls: 1,
                            },
                            value,
                        })
                    }
                })
            })
    }
}

type WtWriter = Outgoing<Shared>;
fn lend<T, A>(
    writer: &mut WtWriter,
    fill: impl for<'l> FnOnce(&mut LentBuffer<&'l mut [u8]>) -> Result<Filled<T, ()>, A>,
) -> Poll<WriteLentResult<WtWriter, (), T, A>> {
    let view = Pin::new(writer).view();
    <WtWriter as WriteLent<()>>::poll_write_lent(
        pin!(view),
        &mut Context::from_waker(Waker::noop()),
        NonZeroUsize::new(4).unwrap(),
        fill,
    )
}

#[test]
fn read_from_a_sibling_in_a_fill_on_the_same_connection() {
    let rig = Rig::new();
    let streams = rig.streams.clone();
    let mut first = complete(&rig.driver, streams.open_bidirectional()).unwrap();
    let mut second = complete(&rig.driver, streams.open_unidirectional()).unwrap();
    let source = rig.peer.accept_bidirectional().unwrap();
    let sink = core::iter::from_fn(|| rig.peer.accept_unidirectional())
        .find(|recv| recv.stream_id() == second.id())
        .unwrap();
    assert_eq!(sink.read_available(), [0x40, 0x54, 0]);
    let mut transfer = || {
        lend(&mut second, |loan| {
            let mut cx = Context::from_waker(Waker::noop());
            match Pin::new(&mut first.receive).poll_read(&mut cx, loan.buffer()) {
                Poll::Pending => Err(()),
                Poll::Ready(Ok(Some(read))) => Ok(Filled {
                    value: read.metadata.0,
                    options: (),
                }),
                _ => panic!("expected a pending read or a segment"),
            }
        })
    };
    assert!(matches!(
        transfer(),
        Poll::Ready(Ok(Some(LentOutcome::GaveUp(()))))
    ));
    source.send.write(b"yx");
    for byte in *b"yx" {
        let Poll::Ready(Ok(Some(LentOutcome::Kept(segment)))) = transfer() else {
            panic!("no segment")
        };
        assert_eq!(segment.count.get(), 1);
        assert_eq!(segment.value, [byte]);
        assert_eq!(segment.report, Written { bytes: 1, calls: 1 });
    }
    assert_eq!(sink.read_available(), b"yx");
}

#[test]
fn a_fill_runs_only_for_admitted_writes() {
    let mut rig = Rig::new();
    let streams = rig.streams.clone();
    rig.local.limit_next_write(3);
    let mut writer = complete(&rig.driver, streams.open_unidirectional()).unwrap();
    let sink = core::iter::from_fn(|| rig.peer.accept_unidirectional())
        .find(|recv| recv.stream_id() == writer.id())
        .unwrap();
    assert_eq!(sink.read_available(), [0x40, 0x54, 0]);
    assert!(lend::<(), ()>(&mut writer, |_| panic!("waiting")).is_pending());
    sink.grant_write(2);
    assert!(matches!(
        lend::<(), _>(&mut writer, |loan| {
            loan.buffer().put_slice(b"ab");
            Err(7)
        }),
        Poll::Ready(Ok(Some(LentOutcome::GaveUp(7))))
    ));
    assert!(sink.read_available().is_empty());
    assert!(matches!(
        lend::<_, ()>(&mut writer, |_| Ok(Filled {
            value: 42,
            options: ()
        })),
        Poll::Ready(Ok(Some(LentOutcome::NotKept(42))))
    ));
    let Poll::Ready(Ok(Some(LentOutcome::Kept(kept)))) = lend::<_, ()>(&mut writer, |loan| {
        assert_eq!(loan.granted().get(), 2);
        loan.buffer().put_slice(b"xy");
        Ok(Filled {
            value: 23,
            options: (),
        })
    }) else {
        panic!("not kept")
    };
    assert_eq!(kept.report, Written { bytes: 2, calls: 1 });
    assert_eq!(kept.value, 23);
    assert_eq!(sink.read_available(), b"xy");
    rig.running
        .writer
        .abort(ErrorCode::H3_REQUEST_CANCELLED)
        .unwrap();
    assert!(matches!(
        lend::<(), ()>(&mut writer, |_| panic!("ended")),
        Poll::Ready(Err(StreamError::Ended { .. }))
    ));
}

#[test]
fn a_session_ending_in_the_fill_resets_after_the_accepted_count_is_known() {
    for keep in [true, false] {
        let mut rig = Rig::new();
        let streams = rig.streams.clone();
        let mut writer = complete(&rig.driver, streams.open_unidirectional()).unwrap();
        let sink = core::iter::from_fn(|| rig.peer.accept_unidirectional())
            .find(|recv| recv.stream_id() == writer.id())
            .unwrap();
        let head = sink.read_available();
        assert_eq!(head, [0x40, 0x54, 0]);
        let result = lend(&mut writer, |loan| {
            loan.buffer().put_slice(b"ab");
            rig.running
                .writer
                .abort(ErrorCode::H3_REQUEST_CANCELLED)
                .unwrap();
            assert!(matches!(
                poll(pin!(streams.open_unidirectional())),
                Poll::Ready(Err(_))
            ));
            if keep {
                Ok(Filled {
                    value: 9,
                    options: (),
                })
            } else {
                Err(7)
            }
        });
        if keep {
            let Poll::Ready(Ok(Some(LentOutcome::Kept(written)))) = result else {
                panic!("lost accepted bytes")
            };
            assert_eq!(written.report, Written { bytes: 2, calls: 1 });
            assert_eq!(written.value, 9);
        } else {
            assert!(matches!(
                result,
                Poll::Ready(Ok(Some(LentOutcome::GaveUp(7))))
            ));
        }
        assert_eq!(
            sink.reset_code(),
            Some(hatate_wire_web_transport::WT_SESSION_GONE)
        );
        assert_eq!(
            sink.final_size(),
            Some(sakuya_var_int::VarInt::from_u32(if keep { 5 } else { 3 }))
        );
        assert_eq!(
            sink.reliable_size(),
            Some(sakuya_var_int::VarInt::from_u32(3))
        );
        assert!(sink.read_available().is_empty());
        assert!(matches!(
            lend::<(), ()>(&mut writer, |_| panic!("late fill")),
            Poll::Ready(Err(StreamError::Ended { .. }))
        ));
    }
}
