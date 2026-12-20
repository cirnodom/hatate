//! The application can end datagram reception independently of the HTTP exchange.
use std::{pin::pin, task::Poll};

use bytes::Bytes;
use hatate_connection::RequestStreamFrame;
use hatate_connection_datagram::{
    DatagramDecision, DatagramDecisionError, DatagramDeclaration, DatagramReceiveExt as _,
    DatagramReceiver, DatagramSendExt as _, DatagramSender, DatagramUseError,
};
use hatate_wire::error_code::ErrorCode;

use super::{
    CountingWaker, Datagrams, End, Shared, Streams, complete, default_pair, poll, poll_with,
    read_to_end, request, request_streams, response, settle,
};

type Receiver = DatagramReceiver<Shared<Datagrams>>;

fn queued(
    client: &End<Datagrams>,
    server: &End<Datagrams>,
    streams: &Streams<Datagrams>,
) -> (Receiver, DatagramSender<Shared<Datagrams>>) {
    let receiver = streams.server_reader.datagram_receiver().unwrap();
    receiver.declare(DatagramDeclaration::Use).unwrap();
    let sender = streams.client_writer.datagram_sender().unwrap();
    sender.declare(DatagramDeclaration::Use).unwrap();
    {
        let (signal, waker) = CountingWaker::new();
        let mut waiting = pin!(receiver.receive());
        assert!(poll_with(waiting.as_mut(), &waker).is_pending());
        sender.send(Bytes::from_static(b"first")).unwrap();
        settle(client, server);
        assert!(signal.woken() > 0);
        // Cancel after the arrival, before the waiting call takes its value.
    }
    sender.send(Bytes::from_static(b"second")).unwrap();
    settle(client, server);
    (receiver, sender)
}

fn expect(receiver: &Receiver, payload: Option<&'static [u8]>) {
    assert_eq!(
        poll(pin!(receiver.receive())),
        Poll::Ready(Ok(payload.map(Bytes::from_static)))
    );
}

#[derive(Clone, Copy)]
enum Stop {
    Keep,
    Discard,
}

impl Stop {
    fn apply(self, receiver: &Receiver) {
        match self {
            Self::Keep => {
                receiver.stop_receiving().unwrap();
            }
            Self::Discard => {
                receiver.drain().unwrap();
            }
        }
    }
}

#[test]
fn stopping_reception_affects_all_copies_but_leaves_sending_and_http_open() {
    for stop in [Stop::Keep, Stop::Discard] {
        let (client, server) = default_pair();
        let mut streams = request_streams(&client, &server, request());
        let (receiver, sender) = queued(&client, &server, &streams);
        let other = receiver.clone();
        let reply = streams.server_writer.datagram_sender().unwrap();
        let replies = streams.client_reader.datagram_receiver().unwrap();
        stop.apply(&other);

        sender.send(Bytes::from_static(b"late")).unwrap();
        reply.send(Bytes::from_static(b"reply")).unwrap();
        settle(&client, &server);
        if matches!(stop, Stop::Keep) {
            expect(&receiver, Some(b"first"));
            expect(&other, Some(b"second"));
        }
        expect(&other, None);
        expect(&receiver, None);
        expect(&replies, Some(b"reply"));

        // Both HTTP directions still carry their heads and FIN.
        assert!(matches!(
            complete(
                &client,
                &server,
                streams.server_reader.next_frame::<RequestStreamFrame<_>>()
            ),
            Ok(Some(RequestStreamFrame::Headers(_)))
        ));
        complete(
            &client,
            &server,
            streams.server_writer.write_headers(response(200)),
        )
        .unwrap();
        assert!(matches!(
            complete(
                &client,
                &server,
                streams.client_reader.next_frame::<RequestStreamFrame<_>>()
            ),
            Ok(Some(RequestStreamFrame::Headers(_)))
        ));
        streams.client_writer.finish().unwrap();
        streams.server_writer.finish().unwrap();
        read_to_end(&client, &server, &mut streams.server_reader);
        read_to_end(&client, &server, &mut streams.client_reader);
    }
}

#[test]
fn stopping_reception_wakes_waiters_on_all_copies() {
    for stop in [Stop::Keep, Stop::Discard] {
        let (client, server) = default_pair();
        let streams = request_streams(&client, &server, request());
        let receiver = streams.server_reader.datagram_receiver().unwrap();
        receiver.declare(DatagramDeclaration::Use).unwrap();
        let other = receiver.clone();
        let (one, first_waker) = CountingWaker::new();
        let (two, second_waker) = CountingWaker::new();
        let mut first = pin!(receiver.receive());
        let mut second = pin!(other.receive());
        assert!(poll_with(first.as_mut(), &first_waker).is_pending());
        assert!(poll_with(second.as_mut(), &second_waker).is_pending());
        assert_eq!((one.woken(), two.woken()), (0, 0));
        stop.apply(&receiver);
        assert!(one.woken() > 0 && two.woken() > 0);
        assert_eq!(
            poll_with(first.as_mut(), &first_waker),
            Poll::Ready(Ok(None))
        );
        assert_eq!(
            poll_with(second.as_mut(), &second_waker),
            Poll::Ready(Ok(None))
        );
    }
}

#[test]
fn drain_discards_the_remaining_queue_after_a_stop_or_a_clean_connection_end() {
    for close in [false, true] {
        let (client, server) = default_pair();
        let streams = request_streams(&client, &server, request());
        let (receiver, _sender) = queued(&client, &server, &streams);
        let other = receiver.clone();
        if close {
            server.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
            settle(&client, &server);
            assert!(server.ended.get());
        } else {
            receiver.stop_receiving().unwrap();
        }
        expect(&receiver, Some(b"first"));
        other.drain().unwrap();
        expect(&receiver, None);
        expect(&other, None);
    }
}

fn undecided_incoming(
    client: &End<Datagrams>,
    server: &End<Datagrams>,
    request: &Streams<Datagrams>,
) -> Receiver {
    let sender = super::declared_sender(&request.client_writer);
    let rx = request.server_reader.datagram_receiver().unwrap();
    sender.send(Bytes::from_static(b"A")).unwrap();
    sender.send(Bytes::from_static(b"B")).unwrap();
    settle(client, server);
    assert!(matches!(
        poll(pin!(rx.receive())),
        Poll::Ready(Err(
            hatate_connection_datagram::DatagramUseError::Undeclared
        ))
    ));
    rx
}

#[test]
fn a_receiver_alone_can_declare_and_take_the_early_datagrams() {
    for sender_declares in [false, true] {
        let (client, server) = default_pair();
        let streams = request_streams(&client, &server, request());
        let receiver = undecided_incoming(&client, &server, &streams);
        let sender = streams.server_writer.datagram_sender().unwrap();
        let copy = receiver.clone();
        drop(receiver);
        drop(streams.server_reader);
        drop(streams.server_writer);
        if sender_declares {
            sender.declare(DatagramDeclaration::Use).unwrap();
        } else {
            copy.declare(DatagramDeclaration::Use).unwrap();
        }
        expect(&copy, Some(b"A"));
        expect(&copy.clone(), Some(b"B"));
        expect(&copy, None);
    }
}

#[test]
fn a_receiver_can_still_declare_after_connection_end() {
    for dropped in [false, true] {
        let (client, server) = default_pair();
        let streams = request_streams(&client, &server, request());
        let receiver = undecided_incoming(&client, &server, &streams);
        if dropped {
            drop(hatate_connection::SharedConnectionDriver::new(
                server.shared.clone(),
            ));
            assert!(server.handle.end().is_some());
        } else {
            server.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
            settle(&client, &server);
            assert!(server.ended.get());
        }
        let other = receiver.clone();
        receiver.declare(DatagramDeclaration::Use).unwrap();
        expect(&other, Some(b"A"));
        other.drain().unwrap();
        expect(&receiver, None);
        expect(&other, None);
    }
}

#[test]
fn a_receiver_still_reports_a_missing_declaration_after_losing_both_request_ends() {
    for close in [true, false] {
        let (client, server) = default_pair();
        let streams = request_streams(&client, &server, request());
        let receiver = streams.server_reader.datagram_receiver().unwrap();
        if close {
            server.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
            settle(&client, &server);
            assert!(server.ended.get());
        }
        drop(streams.server_reader);
        drop(streams.server_writer);
        assert!(matches!(
            poll(pin!(receiver.receive())),
            Poll::Ready(Err(DatagramUseError::Undeclared))
        ));
        receiver.declare(DatagramDeclaration::Use).unwrap();
        expect(&receiver, None);
    }
}

#[test]
fn stopping_is_not_a_request_declaration() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, request());
    let receiver = undecided_incoming(&client, &server, &streams);
    let error = DatagramUseError::Undeclared;
    assert_eq!(receiver.stop_receiving(), Err(error));
    assert_eq!(receiver.drain(), Err(error));
    streams
        .server_writer
        .datagram_sender()
        .unwrap()
        .declare(DatagramDeclaration::Use)
        .unwrap();
    expect(&receiver, Some(b"A"));
    expect(&receiver, Some(b"B"));
}

fn extension_request() -> hatate_connection::Headers {
    let mut headers = request();
    if let hatate_connection::PseudoHeaders::Request(
        hatate_connection::RequestPseudoHeaders::Standard { method, .. },
    ) = &mut headers.pseudo
    {
        method.value =
            iku_semantics::method::Method::new(Bytes::from_static(b"ECHO-DATAGRAMS")).unwrap();
    }
    headers
}

#[test]
fn a_copy_can_complete_the_decision_even_after_the_first_holder_is_gone() {
    use hatate_connection_datagram::SendHttpDatagramError;
    for owner_is_sender in [false, true] {
        for accept in [false, true] {
            let (client, server) = default_pair();
            let mut streams = request_streams(&client, &server, extension_request());
            let early = streams.client_writer.datagram_sender().unwrap();
            early.declare(DatagramDeclaration::Use).unwrap();
            let responses = streams.client_reader.datagram_receiver().unwrap();
            let sender = streams.server_writer.datagram_sender().unwrap();
            let receiver = streams.server_reader.datagram_receiver().unwrap();
            early.send(Bytes::from_static(b"before")).unwrap();
            settle(&client, &server);
            let other = receiver.clone();
            let reply = sender.clone();
            if owner_is_sender {
                sender.declare(DatagramDeclaration::Defer)
            } else {
                receiver.declare(DatagramDeclaration::Defer)
            }
            .unwrap();
            drop((sender, receiver));
            let (signal, waker) = CountingWaker::new();
            let mut waiting = pin!(other.receive());
            assert!(poll_with(waiting.as_mut(), &waker).is_pending());
            early.send(Bytes::from_static(b"second")).unwrap();
            reply.send(Bytes::from_static(b"reply")).unwrap();
            settle(&client, &server);
            expect(&responses, Some(b"reply"));
            other.declare(DatagramDeclaration::Defer).unwrap();
            assert_eq!(
                reply.declare(DatagramDeclaration::WithoutSemantics),
                Err(DatagramDecisionError::Deferred)
            );
            assert_eq!(
                reply.declare(DatagramDeclaration::Use),
                Err(DatagramDecisionError::Deferred)
            );
            assert!(poll_with(waiting.as_mut(), &waker).is_pending());
            assert_eq!(signal.woken(), 0);
            if accept {
                if owner_is_sender {
                    other.decide(DatagramDecision::Accept)
                } else {
                    reply.decide(DatagramDecision::Accept)
                }
                .unwrap();
                assert_eq!(
                    reply.decide(DatagramDecision::Reject),
                    Err(DatagramDecisionError::Accepted)
                );
                assert_eq!(
                    reply.declare(DatagramDeclaration::Defer),
                    Err(DatagramDecisionError::Accepted)
                );
            } else {
                if owner_is_sender {
                    other.decide(DatagramDecision::Reject)
                } else {
                    reply.decide(DatagramDecision::Reject)
                }
                .unwrap();
                assert!(matches!(
                    reply.decide(DatagramDecision::Accept),
                    Err(DatagramDecisionError::Rejected { .. })
                ));
                assert!(matches!(
                    other.declare(DatagramDeclaration::Use),
                    Err(DatagramDecisionError::Rejected { .. })
                ));
            }
            assert!(signal.woken() > 0);
            early.send(Bytes::from_static(b"new")).unwrap();
            settle(&client, &server);
            if accept {
                assert_eq!(
                    poll(waiting.as_mut()),
                    Poll::Ready(Ok(Some(Bytes::from_static(b"before"))))
                );
                expect(&other, Some(b"second"));
                expect(&other, Some(b"new"));
            } else {
                assert_eq!(poll(waiting.as_mut()), Poll::Ready(Ok(None)));
                expect(&other, None);
                assert_eq!(
                    reply.send(Bytes::new()),
                    Err(SendHttpDatagramError::SendSideClosed)
                );
            }
            complete(
                &client,
                &server,
                streams
                    .server_writer
                    .write_headers(response(if accept { 200 } else { 403 })),
            )
            .unwrap();
            assert!(matches!(
                complete(
                    &client,
                    &server,
                    streams.client_reader.next_frame::<RequestStreamFrame<_>>()
                ),
                Ok(Some(RequestStreamFrame::Headers(_)))
            ));
        }
    }
}

#[test]
fn dropping_all_temporary_handles_does_not_complete_the_negotiation() {
    for accept in [false, true] {
        let (client, server) = default_pair();
        let streams = request_streams(&client, &server, extension_request());
        let early = streams.client_writer.datagram_sender().unwrap();
        early.declare(DatagramDeclaration::Use).unwrap();
        streams
            .server_reader
            .datagram_receiver()
            .unwrap()
            .declare(DatagramDeclaration::Defer)
            .unwrap();
        // The options are owned by the request, not the discarded copy.
        early.send(Bytes::from_static(b"while-away")).unwrap();
        settle(&client, &server);
        let receiver = streams.server_reader.datagram_receiver().unwrap();
        let mut incoming = pin!(receiver.receive());
        let (signal, waker) = CountingWaker::new();
        assert!(poll_with(incoming.as_mut(), &waker).is_pending());
        let sender = streams.server_writer.datagram_sender().unwrap();
        if accept {
            sender.decide(DatagramDecision::Accept).unwrap();
            assert!(signal.woken() > 0);
            assert_eq!(
                poll(incoming),
                Poll::Ready(Ok(Some(Bytes::from_static(b"while-away"))))
            );
        } else {
            sender.decide(DatagramDecision::Reject).unwrap();
            assert!(signal.woken() > 0);
            assert_eq!(poll(incoming), Poll::Ready(Ok(None)));
        }
    }
}

#[test]
fn a_stop_during_negotiation_never_releases_a_deferred_queue() {
    for stop in [Stop::Keep, Stop::Discard] {
        for accept in [false, true] {
            let (client, server) = default_pair();
            let mut streams = request_streams(&client, &server, extension_request());
            let first = streams.client_writer.datagram_sender().unwrap();
            first.declare(DatagramDeclaration::Use).unwrap();
            let reverse = streams.client_reader.datagram_receiver().unwrap();
            let rx = streams.server_reader.datagram_receiver().unwrap();
            let tx = streams.server_writer.datagram_sender().unwrap();
            tx.declare(DatagramDeclaration::Defer).unwrap();
            first.send(Bytes::from_static(b"A")).unwrap();
            settle(&client, &server);
            let other = rx.clone();
            let mut waiting = pin!(other.receive());
            let (signal, waker) = CountingWaker::new();
            assert!(poll_with(waiting.as_mut(), &waker).is_pending());
            stop.apply(&rx);
            tx.send(Bytes::from_static(b"reply")).unwrap();
            first.send(Bytes::from_static(b"B")).unwrap();
            settle(&client, &server);
            expect(&reverse, Some(b"reply"));
            match stop {
                Stop::Keep => assert!(poll_with(waiting.as_mut(), &waker).is_pending()),
                Stop::Discard => {
                    assert!(signal.woken() > 0);
                    assert_eq!(poll(waiting.as_mut()), Poll::Ready(Ok(None)));
                    expect(&rx, None);
                }
            }
            if accept {
                other.decide(DatagramDecision::Accept).unwrap();
            } else {
                tx.decide(DatagramDecision::Reject).unwrap();
            }
            if matches!(stop, Stop::Keep) {
                assert!(signal.woken() > 0);
                let expected = accept.then(|| Bytes::from_static(b"A"));
                assert_eq!(poll(waiting.as_mut()), Poll::Ready(Ok(expected)));
            }
            expect(&rx, None);
            first.send(Bytes::from_static(b"C")).unwrap();
            settle(&client, &server);
            expect(&other, None);
            complete(
                &client,
                &server,
                streams
                    .server_writer
                    .write_headers(response(if accept { 200 } else { 403 })),
            )
            .unwrap();
        }
    }
}

#[test]
fn drain_after_a_deferred_stop_wakes_the_receiver_before_the_decision() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, extension_request());
    let first = streams.client_writer.datagram_sender().unwrap();
    first.declare(DatagramDeclaration::Use).unwrap();
    let rx = streams.server_reader.datagram_receiver().unwrap();
    rx.declare(DatagramDeclaration::Defer).unwrap();
    first.send(Bytes::from_static(b"A")).unwrap();
    settle(&client, &server);
    rx.stop_receiving().unwrap();
    let (signal, waker) = CountingWaker::new();
    let mut waiting = pin!(rx.receive());
    assert!(poll_with(waiting.as_mut(), &waker).is_pending());
    rx.clone().drain().unwrap();
    assert!(signal.woken() > 0);
    assert_eq!(poll(waiting), Poll::Ready(Ok(None)));
    rx.decide(DatagramDecision::Accept).unwrap();
    expect(&rx, None);
}

#[test]
fn a_duplicate_decision_cannot_reopen_a_stopped_queue() {
    for accept in [false, true] {
        let (client, server) = default_pair();
        let streams = request_streams(&client, &server, extension_request());
        let source = streams.client_writer.datagram_sender().unwrap();
        source.declare(DatagramDeclaration::Use).unwrap();
        let rx = streams.server_reader.datagram_receiver().unwrap();
        let tx = streams.server_writer.datagram_sender().unwrap();
        rx.declare(DatagramDeclaration::Defer).unwrap();
        source.send(Bytes::from_static(b"initial")).unwrap();
        settle(&client, &server);
        rx.stop_receiving().unwrap();
        if accept {
            rx.decide(DatagramDecision::Accept).unwrap();
            tx.decide(DatagramDecision::Accept).unwrap();
            expect(&rx, Some(b"initial"));
        } else {
            tx.decide(DatagramDecision::Reject).unwrap();
            rx.decide(DatagramDecision::Reject).unwrap();
        }
        source.send(Bytes::from_static(b"new")).unwrap();
        settle(&client, &server);
        expect(&rx, None);
    }
}
#[test]
fn repeating_a_negative_declaration_on_an_existing_copy_is_not_a_conflict() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, request());
    let rx = streams.server_reader.datagram_receiver().unwrap();
    let tx = streams.server_writer.datagram_sender().unwrap();
    tx.declare(DatagramDeclaration::WithoutSemantics).unwrap();
    rx.declare(DatagramDeclaration::WithoutSemantics).unwrap();
}

#[test]
fn a_negotiation_cannot_be_resolved_without_a_declaration() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, extension_request());
    let rx = streams.server_reader.datagram_receiver().unwrap();
    let tx = streams.server_writer.datagram_sender().unwrap();
    for decision in [DatagramDecision::Accept, DatagramDecision::Reject] {
        assert_eq!(
            rx.decide(decision),
            Err(DatagramDecisionError::Declaration {
                source: DatagramUseError::Undeclared
            })
        );
    }
    assert_eq!(
        poll(pin!(rx.receive())),
        Poll::Ready(Err(DatagramUseError::Undeclared))
    );
    tx.declare(DatagramDeclaration::WithoutSemantics).unwrap();
    assert!(matches!(
        rx.declare(DatagramDeclaration::Defer),
        Err(DatagramDecisionError::Declaration {
            source: DatagramUseError::WithoutSemantics { .. }
        })
    ));
    assert!(matches!(
        rx.decide(DatagramDecision::Accept),
        Err(DatagramDecisionError::Declaration {
            source: DatagramUseError::WithoutSemantics { .. }
        })
    ));
}

#[test]
fn a_repeated_positive_declaration_leaves_a_drained_queue_empty() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, extension_request());
    let (rx, source) = queued(&client, &server, &streams);
    let tx = streams.server_writer.datagram_sender().unwrap();
    rx.drain().unwrap();
    tx.declare(DatagramDeclaration::Use).unwrap();
    source.send(Bytes::from_static(b"later")).unwrap();
    settle(&client, &server);
    expect(&rx, None);
    assert_eq!(
        tx.declare(DatagramDeclaration::Defer),
        Err(DatagramDecisionError::Accepted)
    );
    tx.send(Bytes::from_static(b"still sending")).unwrap();
    settle(&client, &server);
    expect(
        &streams.client_reader.datagram_receiver().unwrap(),
        Some(b"still sending"),
    );
}

#[test]
fn receiving_checks_the_declaration_when_first_polled() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, extension_request());
    let rx = undecided_incoming(&client, &server, &streams);
    let first = rx.receive();
    let writer = streams.server_writer.datagram_sender().unwrap();
    writer.declare(DatagramDeclaration::Use).unwrap();
    assert_eq!(
        poll(pin!(first)),
        Poll::Ready(Ok(Some(Bytes::from_static(b"A"))))
    );
    expect(&rx, Some(b"B"));
}

#[test]
fn a_receiver_can_finish_negotiating_after_the_http_reader_is_gone() {
    for release_writer in [false, true] {
        let (client, server) = default_pair();
        let streams = request_streams(&client, &server, extension_request());
        let source = super::declared_sender(&streams.client_writer);
        let rx = streams.server_reader.datagram_receiver().unwrap();
        let tx = streams.server_writer.datagram_sender().unwrap();
        rx.declare(DatagramDeclaration::Defer).unwrap();
        source.send(Bytes::from_static(b"A")).unwrap();
        settle(&client, &server);
        rx.stop_receiving().unwrap();
        let (signal, waker) = CountingWaker::new();
        let mut waiting = pin!(rx.receive());
        assert!(poll_with(waiting.as_mut(), &waker).is_pending());
        drop(streams.server_reader);
        if release_writer {
            drop(streams.server_writer);
        }
        assert!(poll_with(waiting.as_mut(), &waker).is_pending());
        let before = signal.woken();
        tx.decide(DatagramDecision::Accept).unwrap();
        assert!(signal.woken() > before);
        assert_eq!(
            poll(waiting),
            Poll::Ready(Ok(Some(Bytes::from_static(b"A"))))
        );
        expect(&rx, None);
        rx.decide(DatagramDecision::Accept).unwrap();
    }
}

#[test]
fn a_receiver_with_no_remaining_backlog_keeps_its_decision() {
    for deferred in [false, true] {
        let (client, server) = default_pair();
        let streams = request_streams(&client, &server, extension_request());
        let rx = streams.server_reader.datagram_receiver().unwrap();
        drop(streams.server_reader);
        drop(streams.server_writer);
        let choice = if deferred {
            DatagramDeclaration::Defer
        } else {
            DatagramDeclaration::Use
        };
        rx.declare(choice).unwrap();
        rx.clone().declare(choice).unwrap();
        if deferred {
            rx.decide(DatagramDecision::Accept).unwrap();
        }
        expect(&rx, None);
        assert_eq!(
            rx.declare(DatagramDeclaration::WithoutSemantics),
            Err(DatagramDecisionError::Accepted)
        );
    }
}

#[test]
fn a_sender_alone_can_still_distinguish_an_existing_decision() {
    for rejected in [false, true] {
        let (client, server) = default_pair();
        let streams = request_streams(&client, &server, extension_request());
        let tx = streams.server_writer.datagram_sender().unwrap();
        tx.declare(DatagramDeclaration::Defer).unwrap();
        let last = tx.clone();
        drop((streams.server_reader, streams.server_writer, tx));
        let decision = if rejected {
            DatagramDecision::Reject
        } else {
            DatagramDecision::Accept
        };
        last.decide(decision).unwrap();
        last.decide(decision).unwrap();
        let conflict = last
            .declare(DatagramDeclaration::WithoutSemantics)
            .unwrap_err();
        assert!(matches!(
            (rejected, conflict),
            (true, DatagramDecisionError::Rejected { .. })
                | (false, DatagramDecisionError::Accepted)
        ));
        assert_eq!(
            last.send(Bytes::new()),
            Err(hatate_connection_datagram::SendHttpDatagramError::SendSideClosed)
        );
    }
}
