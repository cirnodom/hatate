//! The ends of the CONNECT stream that a session is done with, for when nothing
//! borrows its state.
use hatate_connection::{
    RequestStreamReader, RequestStreamRole, RequestStreamWriter, driver_declarations::Steps,
};
use hatate_wire::error_code::ErrorCode;

use super::{BodyReader, Work};
use crate::{WebTransportConnection, session::ConnectWriter};

/// How the sending end is given up.
#[derive(Clone, Copy)]
pub(in super::super) enum WriterEnd {
    Finish,
    Reset(ErrorCode),
}

/// The directions to end, which dropping it does. The QUIC layer may wake the
/// tasks that wait on the stream from the very call that ends it, and they
/// use the session. Each ends by itself: such a task may panic, and the other
/// direction ends all the same.
pub(super) struct GivenUpConnect<S: WebTransportConnection, R: RequestStreamRole> {
    reader: Option<StoppedReader<S, R>>,
    writer: Option<EndedWriter<S, R>>,
}

impl<S: WebTransportConnection, R: RequestStreamRole> Drop for GivenUpConnect<S, R> {
    fn drop(&mut self) {
        let (reader, writer) = (self.reader.take(), self.writer.take());
        let mut steps = Steps::new();
        steps.run(|| drop(reader));
        steps.run(|| drop(writer));
        steps.finish();
    }
}

/// Stops the peer when it is dropped.
struct StoppedReader<S: WebTransportConnection, R: RequestStreamRole> {
    reader: RequestStreamReader<S, R>,
    code: ErrorCode,
}

impl<S: WebTransportConnection, R: RequestStreamRole> Drop for StoppedReader<S, R> {
    fn drop(&mut self) {
        self.reader.stop_sending(self.code);
    }
}

/// Finishes or resets the stream when it is dropped.
struct EndedWriter<S: WebTransportConnection, R: RequestStreamRole> {
    /// Ending it takes it.
    writer: Option<RequestStreamWriter<S, R>>,
    end: WriterEnd,
}

impl<S: WebTransportConnection, R: RequestStreamRole> Drop for EndedWriter<S, R> {
    fn drop(&mut self) {
        let Some(writer) = self.writer.take() else {
            return;
        };
        match self.end {
            // The writer resets the stream if it cannot finish it.
            WriterEnd::Finish => drop(writer.finish()),
            WriterEnd::Reset(code) => writer.reset(code),
        }
    }
}

impl<S: WebTransportConnection, R: RequestStreamRole> GivenUpConnect<S, R> {
    pub(super) const fn new() -> Self {
        Self {
            reader: None,
            writer: None,
        }
    }

    /// Takes the ends that `work` is done with. It gives up each once.
    pub(super) fn take_from(&mut self, work: &mut Work<S, R>) {
        if let BodyReader::Stopping { .. } = work.reader {
            let stopped = BodyReader::Stopped {
                id: work.reader.id(),
            };
            if let BodyReader::Stopping { reader, code } =
                core::mem::replace(&mut work.reader, stopped)
            {
                self.reader = Some(StoppedReader { reader, code });
            }
        }
        if let ConnectWriter::Ending(_, end) = &work.writer {
            let ended = match end {
                WriterEnd::Finish => ConnectWriter::Finished,
                WriterEnd::Reset(_) => ConnectWriter::Reset,
            };
            if let ConnectWriter::Ending(writer, end) = core::mem::replace(&mut work.writer, ended)
            {
                let writer = Some(writer);
                self.writer = Some(EndedWriter { writer, end });
            }
        }
    }
}
