//! What HTTP/3 asks of QUIC (RFC 9114 section 2): streams of bytes in order, each ended or
//! aborted with an error code, and a connection that closes with one.
//!
//! The layer is written against [`Quic`], [`RecvStream`] and [`SendStream`], which `quinn` implements
//! here. The fuzz harness implements them over memory, so it drives the same code.

use bytes::Bytes;

/// The error codes this side sends (RFC 9114 section 8.1, RFC 9204 section 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Code {
    NoError = 0x100,
    InternalError = 0x102,
    StreamCreationError = 0x103,
    ClosedCriticalStream = 0x104,
    FrameUnexpected = 0x105,
    FrameError = 0x106,
    ExcessiveLoad = 0x107,
    IdError = 0x108,
    SettingsError = 0x109,
    MissingSettings = 0x10a,
    RequestRejected = 0x10b,
    RequestIncomplete = 0x10d,
    MessageError = 0x10e,
    QpackDecompressionFailed = 0x200,
    QpackEncoderStreamError = 0x201,
    QpackDecoderStreamError = 0x202,
}

impl From<Code> for quinn::VarInt {
    fn from(code: Code) -> quinn::VarInt {
        quinn::VarInt::from_u32(code as u32)
    }
}

/// The stream or its connection is over: the peer reset or stopped the stream, or the
/// connection closed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Gone;

/// The receiving side of a stream.
pub(crate) trait RecvStream {
    /// Up to two chunks in order, once any arrive. The second may be empty.
    /// Returns `None` at the end of the stream.
    async fn read(&mut self) -> Result<Option<[Bytes; 2]>, Gone>;
    /// Asks the peer to send no more (STOP_SENDING, RFC 9000 section 3.5) and gives up what
    /// has arrived unread.
    fn stop(&mut self, code: Code);
}

/// The sending side of a stream.
pub(crate) trait SendStream {
    /// Hands `bytes` to the stream, once the peer's flow control lets them in.
    async fn write(&mut self, bytes: Bytes) -> Result<(), Gone>;
    /// Writes at least the head, returning any of the last `body` bytes still waiting
    /// for credit. The body gets its own timeout once the head is out.
    async fn write_head(&mut self, bytes: Bytes, _body: usize) -> Result<Bytes, Gone> {
        self.write(bytes).await?;
        Ok(Bytes::new())
    }
    /// Ends the stream after what was written.
    fn finish(&mut self) -> Result<(), Gone>;
    /// Abandons the stream and what of it is not delivered (RESET_STREAM, RFC 9000
    /// section 3.2).
    fn reset(&mut self, code: Code);
}

/// A QUIC connection, as its server.
pub(crate) trait Quic: 'static {
    type RecvStream: RecvStream + 'static;
    type SendStream: SendStream + 'static;
    /// The next bidirectional stream the client opens. The streams come in the order of
    /// their ids, each once.
    async fn accept_bi(&self) -> Result<(Self::SendStream, Self::RecvStream), Gone>;
    /// The next unidirectional stream the client opens.
    async fn accept_uni(&self) -> Result<Self::RecvStream, Gone>;
    async fn open_uni(&self) -> Result<Self::SendStream, Gone>;
    /// Closes the connection with `code`, unless it is closed already.
    fn close(&self, code: Code);
    /// Whether the connection is closed: by either side, or by its idle timeout.
    fn is_closed(&self) -> bool;
}

impl RecvStream for quinn::RecvStream {
    async fn read(&mut self) -> Result<Option<[Bytes; 2]>, Gone> {
        // With room past the first chunk Quinn can see its FIN, too. A head
        // that ends the request then takes just one connection lock.
        let mut chunks = [Bytes::new(), Bytes::new()];
        match self.read_chunks(&mut chunks).await {
            Ok(Some(_)) => Ok(Some(chunks)),
            Ok(None) => Ok(None),
            Err(_) => Err(Gone),
        }
    }

    fn stop(&mut self, code: Code) {
        // An error says the stream is stopped or over already.
        let _ = quinn::RecvStream::stop(self, code.into());
    }
}

impl SendStream for quinn::SendStream {
    async fn write(&mut self, bytes: Bytes) -> Result<(), Gone> {
        self.write_chunk(bytes).await.map_err(|_| Gone)
    }

    async fn write_head(&mut self, mut bytes: Bytes, body: usize) -> Result<Bytes, Gone> {
        while bytes.len() > body {
            self.write_chunks(std::slice::from_mut(&mut bytes))
                .await
                .map_err(|_| Gone)?;
        }
        Ok(bytes)
    }

    fn finish(&mut self) -> Result<(), Gone> {
        quinn::SendStream::finish(self).map_err(|_| Gone)
    }

    fn reset(&mut self, code: Code) {
        // An error says the stream is finished or reset already.
        let _ = quinn::SendStream::reset(self, code.into());
    }
}

impl Quic for quinn::Connection {
    type RecvStream = quinn::RecvStream;
    type SendStream = quinn::SendStream;

    async fn accept_bi(&self) -> Result<(Self::SendStream, Self::RecvStream), Gone> {
        quinn::Connection::accept_bi(self).await.map_err(|_| Gone)
    }

    async fn accept_uni(&self) -> Result<Self::RecvStream, Gone> {
        quinn::Connection::accept_uni(self).await.map_err(|_| Gone)
    }

    async fn open_uni(&self) -> Result<Self::SendStream, Gone> {
        quinn::Connection::open_uni(self).await.map_err(|_| Gone)
    }

    fn close(&self, code: Code) {
        quinn::Connection::close(self, code.into(), &[]);
    }

    fn is_closed(&self) -> bool {
        self.close_reason().is_some()
    }
}

/// The receiving side of a stream this layer reads. Dropped before the stream's end, it
/// stops the stream with H3_NO_ERROR: QUIC has no code of its own for "no longer wanted",
/// and 0 is none of HTTP/3's (RFC 9114 section 8.1).
pub(crate) struct Receiving<R: RecvStream> {
    recv: R,
    next: Bytes,
    /// The stream ended, or was reset or stopped: nothing is left to stop.
    over: bool,
}

impl<R: RecvStream> Receiving<R> {
    pub fn new(recv: R) -> Receiving<R> {
        Receiving {
            recv,
            next: Bytes::new(),
            over: false,
        }
    }

    pub async fn read(&mut self) -> Result<Option<Bytes>, Gone> {
        if self.over {
            return Err(Gone);
        }
        if !self.next.is_empty() {
            return Ok(Some(std::mem::take(&mut self.next)));
        }
        match self.recv.read().await {
            Ok(Some([first, next])) => {
                self.next = next;
                Ok(Some(first))
            }
            end => {
                self.over = true;
                end.map(|_| None)
            }
        }
    }

    /// Stops the stream with `code`, unless it is over.
    pub fn stop(&mut self, code: Code) {
        if !self.over {
            self.over = true;
            self.recv.stop(code);
        }
    }
}

impl<R: RecvStream> Drop for Receiving<R> {
    fn drop(&mut self) {
        self.stop(Code::NoError);
    }
}

/// The sending side of a stream this layer writes. Dropped before it is finished, it resets
/// the stream: a response cut short must not look complete.
pub(crate) struct Sending<S: SendStream> {
    send: S,
    /// Finished or reset.
    over: bool,
}

impl<S: SendStream> Sending<S> {
    pub fn new(send: S) -> Sending<S> {
        Sending { send, over: false }
    }

    pub async fn write(&mut self, bytes: Bytes) -> Result<(), Gone> {
        if self.over {
            return Err(Gone);
        }
        self.send.write(bytes).await
    }

    pub async fn write_head(&mut self, bytes: Bytes, body: usize) -> Result<Bytes, Gone> {
        if self.over {
            return Err(Gone);
        }
        self.send.write_head(bytes, body).await
    }

    pub fn finish(&mut self) -> Result<(), Gone> {
        if self.over {
            return Err(Gone);
        }
        self.send.finish()?;
        self.over = true;
        Ok(())
    }

    /// Resets the stream with `code`, unless it is finished or reset.
    pub fn reset(&mut self, code: Code) {
        if !self.over {
            self.over = true;
            self.send.reset(code);
        }
    }
}

impl<S: SendStream> Drop for Sending<S> {
    fn drop(&mut self) {
        self.reset(Code::InternalError);
    }
}
