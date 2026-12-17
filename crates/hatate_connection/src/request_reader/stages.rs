//! The steps of a reader through the stages of a message: reading the next
//! frame, checking it against the stage the reader is in, and moving the
//! stage on.
use bytes::Bytes;
use hatate_wire::{
    Role,
    stream::{FrameStream, FrameStreamParts, ReadFirstFrameError},
};
use iku_semantics::status::StatusClass;
use nitori_call::OnReceiver;

use super::{
    Breach, Content, Head, Input, ReaderError, RequestStreamReader, Stage, Step, next_head,
    read_section, request_content, response_content,
};
use crate::{
    BuildHeaders, ConnectionDriver, HeadersKind, LayerOf, ReadRequestStreamError, SharedConnection,
    error::FrameOrderError,
    head::{self, MalformedMessageError},
    message::maximum_section_size,
    method_slot::{MethodClass, MethodSlot},
    protocol::{ReadRequest, Selected, StreamSide},
    state::RequestFrames,
};

impl<S: SharedConnection> RequestStreamReader<S> {
    pub(super) async fn step<B: BuildHeaders>(
        &mut self,
    ) -> Result<Step<Result<B::Output, B::Error>>, ReaderError<S>>
    where
        Selected<S::Composition>: ReadRequest<B::Storage, Request = B::Request>,
    {
        match self.stage {
            Stage::Ended => return Ok(Step::End),
            Stage::Failed => return Err(ReadRequestStreamError::Failed),
            _ => {}
        }
        if self.aborted() {
            return Err(ReadRequestStreamError::DatagramWithoutSemantics);
        }
        if self.payload_truncated() {
            return Err(self.fail_connection(Breach::Truncated));
        }
        if self.reading_section {
            // A read was dropped in the middle of a field section.
            return Err(self.interrupted());
        }
        if matches!(self.input, Input::Unread(_)) && !self.read_first_frame().await? {
            return self.end();
        }
        let at_first_frame = matches!(self.input, Input::First(_));
        let Some(frames) = self.input.frames_mut() else {
            return Err(ReadRequestStreamError::Failed);
        };
        let head = next_head::<LayerOf<S::Choices>>(frames, at_first_frame).await;
        self.input.looked_at();
        match head {
            Ok(Head::Data { length }) => self.data(length),
            Ok(Head::Headers) => self.headers::<B>().await,
            Ok(Head::PushPromise) => Err(self.fail_connection(Breach::PushNotAllowed)),
            Ok(Head::End) => self.end(),
            Err(fault) => Err(self.read_failed(fault)),
        }
    }

    /// Reads the first frame of a stream that was not read: whether there is
    /// one, or the stream ended before it.
    ///
    /// The receiving end is borrowed by the read, as it is by the reads that
    /// follow: one dropped before the first byte of the frame leaves it as it
    /// was, and one dropped after it leaves the stream refusing the next read.
    async fn read_first_frame(&mut self) -> Result<bool, ReaderError<S>> {
        let Input::Unread(io) = &mut self.input else {
            return Ok(true);
        };
        match RequestFrames::<LayerOf<S::Choices>>::read::<OnReceiver, _>(io, self.role).await {
            Ok(Some(state)) => {
                let Input::Unread(io) = core::mem::replace(&mut self.input, Input::Gone) else {
                    unreachable!("the input was unread above")
                };
                self.input = Input::First(FrameStream::from_parts(FrameStreamParts { io, state }));
                Ok(true)
            }
            // The stream ended: `end` gives the stream up as one that is done.
            Ok(None) => Ok(false),
            Err(ReadFirstFrameError::Refused { .. }) => Err(self.interrupted()),
            // The receiving end stays with the reader until the failure is
            // handled, which gives it up as done: it is not dropped here,
            // which would stop a peer that may have reset the stream
            // ([RFC 9000 §3.5]).
            //
            // [RFC 9000 §3.5]: https://www.rfc-editor.org/rfc/rfc9000.html#section-3.5
            Err(error) => Err(self.read_failed(error.into())),
        }
    }

    /// Whether the application read the payload of a DATA frame to the end
    /// of a stream that ended inside it: a frame cut short, which the reader
    /// answers by failing the connection, as it does when it finds the cut
    /// itself ([RFC 9114 §7.1]). Looked at by the next read, and when the
    /// reader is dropped or its stream is given up.
    ///
    /// [RFC 9114 §7.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
    pub(super) fn payload_truncated(&mut self) -> bool {
        self.input
            .frames_mut()
            .is_some_and(|frames| frames.frame().into_payload().truncated())
    }

    /// A DATA frame of `length` octets came.
    pub(super) fn data<T>(&mut self, length: u64) -> Result<Step<T>, ReaderError<S>> {
        match self.stage {
            // A server's reader is not at a DATA frame first when the stream
            // came from the dispatch, which fails the connection for one
            // ([RFC 9114 §4.1]); the reader checks all the same, as a client's
            // does for a response, and as one that did not come from it needs.
            //
            // [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
            Stage::Head => Err(self.fail_connection(Breach::FrameOrder(match self.role {
                Role::Server => FrameOrderError::RequestWithoutHeaders,
                Role::Client => FrameOrderError::ResponseWithoutHeaders,
            }))),
            Stage::Trailers => {
                Err(self.fail_connection(Breach::FrameOrder(FrameOrderError::FrameAfterTrailers)))
            }
            _ => {
                let received = self.received.saturating_add(length);
                if let Content::Message {
                    announced: Some(announced),
                } = self.content
                    && received > announced
                {
                    return Err(
                        self.stop_stream(MalformedMessageError::ContentLengthMismatch {
                            announced,
                            received,
                        }),
                    );
                }
                self.received = received;
                Ok(Step::Data { length })
            }
        }
    }

    /// A HEADERS frame came: the head of the request or of a response, or
    /// trailers.
    async fn headers<B: BuildHeaders>(
        &mut self,
    ) -> Result<Step<Result<B::Output, B::Error>>, ReaderError<S>>
    where
        Selected<S::Composition>: ReadRequest<B::Storage, Request = B::Request>,
    {
        let kind = self.headers_kind()?;
        let section = self
            .read_section(|prefix, lines, table, advertised| {
                head::read_section_after_prefix::<B, Selected<S::Composition>>(
                    prefix,
                    lines,
                    maximum_section_size(),
                    kind,
                    advertised,
                    table,
                )
            })
            .await?;
        match section.message {
            head::Message::Request(method) => {
                if let Some(slot) = &self.method_slot {
                    slot.set_class(method);
                }
                self.content = request_content(method, section.length);
                self.stage = Stage::Content;
            }
            head::Message::Response(status) if status.class() == StatusClass::Informational => {
                // An informational response leaves the reader waiting for a final one.
            }
            head::Message::Response(status) => {
                let method = self
                    .request_method
                    .as_ref()
                    .map(MethodClass::of)
                    .or_else(|| self.method_slot.as_ref().and_then(MethodSlot::get))
                    .unwrap_or(MethodClass::Other);
                self.content = response_content(method, status, section.length);
                self.stage = Stage::Content;
                self.final_response = Some(status);
                // The final response, which the parts that track the
                // request streams learn with its status: a request without
                // datagram semantics that has datagrams is aborted ([RFC
                // 9297 §2]), and the response is not given.
                //
                // [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
                let id = self.id;
                if ConnectionDriver::<S::Composition>::TRACKS
                    && self
                        .connection
                        .shared()
                        .with(|driver| driver.final_response(id, StreamSide::Receive, status))
                {
                    self.stop_sending(hatate_wire_datagram::H3_DATAGRAM_ERROR);
                    return Err(ReadRequestStreamError::DatagramWithoutSemantics);
                }
            }
            head::Message::Trailers => self.stage = Stage::Trailers,
        }
        Ok(Step::Headers(section.result))
    }

    /// What the HEADERS frame that came is, by the stage the reader is in:
    /// a head, or the trailers, whose coming ends the content; or a frame
    /// out of order, which fails the connection.
    pub(super) fn headers_kind(&mut self) -> Result<HeadersKind, ReaderError<S>> {
        match self.stage {
            Stage::Trailers => {
                Err(self.fail_connection(Breach::FrameOrder(FrameOrderError::FrameAfterTrailers)))
            }
            Stage::Content if self.content == Content::Tunnel => {
                Err(self.fail_connection(Breach::FrameOrder(FrameOrderError::FrameInTunnel)))
            }
            Stage::Content => {
                self.content_complete()?;
                Ok(HeadersKind::Trailers)
            }
            _ => Ok(match self.role {
                Role::Server => HeadersKind::Request,
                Role::Client => HeadersKind::Response,
            }),
        }
    }

    /// The trailers came: the DATA frames before them are all of the content,
    /// whose length must be the Content-Length of the head ([RFC 9114
    /// §4.1.2]). The DATA frames were checked not to exceed it as they came;
    /// fewer octets make the message malformed, and the peer is stopped with
    /// H3_MESSAGE_ERROR.
    ///
    /// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
    fn content_complete(&mut self) -> Result<(), ReaderError<S>> {
        if let Content::Message {
            announced: Some(announced),
        } = self.content
            && announced != self.received
        {
            return Err(
                self.stop_stream(MalformedMessageError::ContentLengthMismatch {
                    announced,
                    received: self.received,
                }),
            );
        }
        Ok(())
    }

    /// Reads the field section of the frame the stream is at, as `decode`
    /// reads it.
    async fn read_section<T>(
        &mut self,
        decode: impl Fn(
            hatate_qpack::section::SectionPrefix,
            Bytes,
            &crate::qpack_table::DecoderTable,
            bool,
        ) -> Result<crate::head::Decoded<T>, crate::head::DecodeHeadError>,
    ) -> Result<T, ReaderError<S>> {
        let Some(frames) = self.input.frames_mut() else {
            return Err(ReadRequestStreamError::Failed);
        };
        self.reading_section = true;
        let read = read_section(self.connection.shared(), self.id, frames, decode).await;
        self.reading_section = false;
        read.map_err(|fault| self.section_failed(fault))
    }

    /// The stream ended at a frame boundary: all was well after the head of
    /// the message, and the message is incomplete before it.
    pub(super) fn end<T>(&mut self) -> Result<Step<T>, ReaderError<S>> {
        self.cancellation.ended();
        if let Some(io) = self.input.take_io() {
            io.done();
        }
        let content = self.content;
        let received = self.received;
        let was = self.stage;
        if was == Stage::Head {
            // The stream ended before the head of the message: nothing is
            // sent to the peer, and the sending end is left to the
            // application.
            self.stage = Stage::Failed;
            return Err(ReadRequestStreamError::Incomplete);
        }
        self.stage = Stage::Ended;
        match content {
            Content::Message {
                announced: Some(announced),
            } if announced != received => {
                self.stage = Stage::Failed;
                Err(ReadRequestStreamError::Malformed {
                    source: MalformedMessageError::ContentLengthMismatch {
                        announced,
                        received,
                    },
                })
            }
            _ => Ok(Step::End),
        }
    }
}
