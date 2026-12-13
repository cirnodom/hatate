//! An application-defined representation for a complete request stream frame.
use super::*;
use iku_semantics::field::{FieldIndexing, FieldLine};
use snafu::Snafu;

#[derive(Debug, Snafu)]
#[snafu(display("the application accepts only one field line"))]
struct FullError;

struct OneLine {
    kind: crate::HeadersKind,
    line: Option<FieldLine>,
}

impl BuildHeaders for OneLine {
    type Output = Self;
    type Error = FullError;

    fn begin(pseudo: PseudoHeaders) -> Result<Self, FullError> {
        Ok(Self {
            kind: pseudo.kind(),
            line: None,
        })
    }

    fn push(&mut self, line: FieldLine) -> Result<(), FullError> {
        if self.line.is_some() {
            return Err(FullError);
        }
        self.line = Some(line);
        Ok(())
    }

    fn finish(self) -> Result<Self, FullError> {
        Ok(self)
    }
}

enum Selected<P> {
    Head(Result<OneLine, FullError>),
    Body(P),
}

impl<P> ReceiveFrame<P> for Selected<P> {
    type Builder = OneLine;

    fn headers(result: Result<OneLine, FullError>) -> Self {
        Self::Head(result)
    }

    fn data(Data(payload): Data<P>) -> Self {
        Self::Body(payload)
    }
}

#[test]
fn local_failure_is_delivered_with_the_frame_and_data_is_still_streamed() {
    let mut rig = Rig::new();
    let bytes = [
        request_with(&[("content-length", "4"), ("x-more", "b")]),
        data_frame(b"body"),
        trailers(&[("x-last", "done")]),
    ]
    .concat();
    let (mut reader, peer) = rig.reader_on(Role::Server, &bytes);
    peer.end();
    let first: Selected<_> = rig.run(reader.next_frame()).unwrap().unwrap();
    assert!(matches!(first, Selected::Head(Err(FullError))));
    let Some(Selected::Body(mut body)) = rig.run(reader.next_frame::<Selected<_>>()).unwrap()
    else {
        panic!("expected a streaming DATA payload")
    };
    assert_eq!(body.remaining(), 4);
    let first = rig
        .run(body.read_chunk_unpin(NonZeroUsize::new(2).unwrap()))
        .unwrap()
        .unwrap();
    assert_eq!(first.chunk.chunk(), b"bo");
    assert_eq!(body.remaining(), 2);
    let Some(Selected::Head(Ok(tail))) = rig.run(reader.next_frame::<Selected<_>>()).unwrap()
    else {
        panic!("expected trailers after skipping the remaining DATA")
    };
    assert_eq!(tail.kind, crate::HeadersKind::Trailers);
    assert!(
        rig.run(reader.next_frame::<RequestStreamFrame<_>>())
            .unwrap()
            .is_none()
    );
    assert_eq!(tail.line.unwrap().value.as_bytes(), b"done");
    assert!(rig.end.is_none());
}

#[test]
fn selected_representation_keeps_the_actual_line_and_its_policy() {
    let mut rig = Rig::new();
    let (mut reader, peer) = rig.reader_on(Role::Server, &request_with(&[("cookie", "a=b")]));
    peer.end();
    let Some(Selected::Head(Ok(head))) = rig.run(reader.next_frame::<Selected<_>>()).unwrap()
    else {
        panic!("expected one ordinary field")
    };
    assert_eq!(head.kind, crate::HeadersKind::Request);
    let line = head.line.unwrap();
    assert_eq!(line.name, FieldName::COOKIE);
    assert_eq!(line.value.as_bytes(), b"a=b");
    assert_eq!(line.indexing, FieldIndexing::Never);
}

#[test]
fn local_limits_do_not_hide_protocol_failures_or_length_checks() {
    let mut rig = Rig::new();
    let bad = request_with(&[("x-first", "a"), ("x-second", "b"), ("connection", "close")]);
    let (mut reader, peer) = rig.reader_on(Role::Server, &bad);
    peer.end();
    assert!(matches!(
        rig.run(reader.next_frame::<Selected<_>>()),
        Err(ReadRequestStreamError::Malformed { .. })
    ));

    let short = request_with(&[("x-first", "a"), ("x-second", "b"), ("content-length", "1")]);
    let (mut reader, peer) = rig.reader_on(Role::Server, &short);
    peer.end();
    assert!(matches!(
        rig.run(reader.next_frame::<Selected<_>>()),
        Ok(Some(Selected::Head(Err(FullError))))
    ));
    assert!(matches!(
        rig.run(reader.next_frame::<Selected<_>>()),
        Err(ReadRequestStreamError::Malformed { .. })
    ));
}
