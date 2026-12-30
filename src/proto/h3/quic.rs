use crate::net::quic;
pub(crate) use crate::net::quic::Gone;
use bytes::Bytes;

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

impl From<Code> for quinn_proto::VarInt {
    fn from(code: Code) -> quinn_proto::VarInt {
        quinn_proto::VarInt::from_u32(code as u32)
    }
}

pub(crate) trait RecvStream {
    async fn read(&mut self) -> Result<Option<[Bytes; 2]>, Gone>;
    fn stop(&mut self, code: Code);
}

pub(crate) trait SendStream {
    async fn write(&mut self, bytes: Bytes) -> Result<(), Gone>;
    async fn write_head(&mut self, bytes: Bytes, _body: usize) -> Result<Bytes, Gone> {
        self.write(bytes).await?;
        Ok(Bytes::new())
    }
    fn given_up(&self) -> impl Future<Output = ()> + use<Self>;
    fn finish(&mut self) -> Result<(), Gone>;
    fn reset(&mut self, code: Code);
}

pub(crate) trait Quic: 'static {
    type RecvStream: RecvStream + 'static;
    type SendStream: SendStream + 'static;
    async fn accept_bi(&self) -> Result<(Self::SendStream, Self::RecvStream), Gone>;
    async fn accept_uni(&self) -> Result<Self::RecvStream, Gone>;
    async fn open_uni(&self) -> Result<Self::SendStream, Gone>;
    fn close(&self, code: Code);
    fn is_closed(&self) -> bool;
}

impl RecvStream for quic::RecvStream {
    async fn read(&mut self) -> Result<Option<[Bytes; 2]>, Gone> {
        quic::RecvStream::read(self).await
    }

    fn stop(&mut self, code: Code) {
        quic::RecvStream::stop(self, code.into());
    }
}

impl SendStream for quic::SendStream {
    async fn write(&mut self, bytes: Bytes) -> Result<(), Gone> {
        self.write_until(bytes, 0).await.map(drop)
    }

    async fn write_head(&mut self, bytes: Bytes, body: usize) -> Result<Bytes, Gone> {
        self.write_until(bytes, body).await
    }

    fn given_up(&self) -> impl Future<Output = ()> + use<> {
        quic::SendStream::given_up(self)
    }

    fn finish(&mut self) -> Result<(), Gone> {
        quic::SendStream::finish(self)
    }

    fn reset(&mut self, code: Code) {
        quic::SendStream::reset(self, code.into());
    }
}

impl Quic for quic::Connection {
    type RecvStream = quic::RecvStream;
    type SendStream = quic::SendStream;

    async fn accept_bi(&self) -> Result<(Self::SendStream, Self::RecvStream), Gone> {
        quic::Connection::accept_bi(self).await
    }

    async fn accept_uni(&self) -> Result<Self::RecvStream, Gone> {
        quic::Connection::accept_uni(self).await
    }

    async fn open_uni(&self) -> Result<Self::SendStream, Gone> {
        quic::Connection::open_uni(self).await
    }

    fn close(&self, code: Code) {
        quic::Connection::close(self, code.into(), &[]);
    }

    fn is_closed(&self) -> bool {
        quic::Connection::is_closed(self)
    }
}

/// The receiving side of a stream this layer reads. Dropped before the stream's end, it
/// stops the stream with H3_NO_ERROR: QUIC has no code of its own for "no longer wanted",
/// and 0 is none of HTTP/3's (RFC 9114 section 8.1).
pub(crate) struct Receiving<R: RecvStream> {
    recv: R,
    next: Bytes,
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

    pub fn given_up(&self) -> impl Future<Output = ()> + use<S> {
        self.send.given_up()
    }

    pub fn finish(&mut self) -> Result<(), Gone> {
        if self.over {
            return Err(Gone);
        }
        self.send.finish()?;
        self.over = true;
        Ok(())
    }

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
