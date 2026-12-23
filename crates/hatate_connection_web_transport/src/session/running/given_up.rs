//! The ends of the CONNECT stream that a session is done with, for when nothing
//! borrows its state.
use hatate_connection::{RequestStreamReader, RequestStreamRole, RequestStreamWriter};
use hatate_wire::error_code::ErrorCode;

use super::{BodyReader, Work};
use crate::{WebTransportConnection, session::ConnectWriter};

/// How the sending end is given up.
#[derive(Clone, Copy)]
pub(in super::super) enum WriterEnd {
    Finish,
    Reset(ErrorCode),
}

/// Ends the directions it has when it is dropped. The QUIC layer may wake the
/// tasks that wait on the stream from the very call that ends it, and they
/// use the session.
pub(super) struct GivenUpConnect<S: WebTransportConnection, R: RequestStreamRole> {
    /// With the code to stop the peer with.
    reader: Option<(RequestStreamReader<S, R>, ErrorCode)>,
    writer: Option<(RequestStreamWriter<S, R>, WriterEnd)>,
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
                self.reader = Some((reader, code));
            }
        }
        if let ConnectWriter::Ending(_, end) = &work.writer {
            let ended = match end {
                WriterEnd::Finish => ConnectWriter::Finished,
                WriterEnd::Reset(_) => ConnectWriter::Reset,
            };
            if let ConnectWriter::Ending(writer, end) = core::mem::replace(&mut work.writer, ended)
            {
                self.writer = Some((writer, end));
            }
        }
    }
}

impl<S: WebTransportConnection, R: RequestStreamRole> Drop for GivenUpConnect<S, R> {
    fn drop(&mut self) {
        if let Some((mut reader, code)) = self.reader.take() {
            reader.stop_sending(code);
        }
        match self.writer.take() {
            // The writer resets the stream if it cannot finish it.
            Some((writer, WriterEnd::Finish)) => drop(writer.finish()),
            Some((writer, WriterEnd::Reset(code))) => writer.reset(code),
            None => {}
        }
    }
}
