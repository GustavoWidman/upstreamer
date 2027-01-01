use crate::net::quic;
pub(crate) use crate::net::quic::Gone;
use bytes::Bytes;
use std::future::poll_fn;
use std::task::{Context, Poll, ready};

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

pub(super) type Read<T> = Poll<Result<Option<T>, Gone>>;
pub(super) type Accepted<T> = Poll<Result<T, Gone>>;

pub(crate) trait RecvStream {
    fn poll_read(&mut self, cx: &mut Context<'_>) -> Read<[Bytes; 2]>;
    fn stop(&mut self, code: Code);
}

pub(crate) trait SendStream {
    /// Tells how long the body of the answer is, before the answer is written.
    fn line_up(&mut self, _length: Option<u64>) {}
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
    fn poll_accept_bi(
        &self,
        cx: &mut Context<'_>,
    ) -> Accepted<(Self::SendStream, Self::RecvStream)>;
    fn poll_accept_uni(&self, cx: &mut Context<'_>) -> Accepted<Self::RecvStream>;
    /// Whether the client opened a unidirectional stream, or one has more to read, since the last
    /// call.
    fn unidirectional_news(&self) -> bool;
    async fn open_uni(&self) -> Result<Self::SendStream, Gone>;
    fn close(&self, code: Code);
    fn is_closed(&self) -> bool;
}

impl RecvStream for quic::RecvStream {
    fn poll_read(&mut self, cx: &mut Context<'_>) -> Read<[Bytes; 2]> {
        quic::RecvStream::poll_read(self, cx)
    }

    fn stop(&mut self, code: Code) {
        quic::RecvStream::stop(self, code.into());
    }
}

impl SendStream for quic::SendStream {
    fn line_up(&mut self, length: Option<u64>) {
        quic::SendStream::line_up(self, length);
    }

    async fn write(&mut self, bytes: Bytes) -> Result<(), Gone> {
        quic::SendStream::write(self, bytes).await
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

    fn poll_accept_bi(
        &self,
        cx: &mut Context<'_>,
    ) -> Accepted<(Self::SendStream, Self::RecvStream)> {
        quic::Connection::poll_accept_bi(self, cx)
    }

    fn poll_accept_uni(&self, cx: &mut Context<'_>) -> Accepted<Self::RecvStream> {
        quic::Connection::poll_accept_uni(self, cx)
    }

    fn unidirectional_news(&self) -> bool {
        quic::Connection::unidirectional_news(self)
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
        poll_fn(|cx| self.poll_read(cx)).await
    }

    pub fn poll_read(&mut self, cx: &mut Context<'_>) -> Read<Bytes> {
        if self.over {
            return Poll::Ready(Err(Gone));
        }
        if !self.next.is_empty() {
            return Poll::Ready(Ok(Some(std::mem::take(&mut self.next))));
        }
        Poll::Ready(match ready!(self.recv.poll_read(cx)) {
            Ok(Some([first, next])) => {
                self.next = next;
                Ok(Some(first))
            }
            end => {
                self.over = true;
                end.map(|_| None)
            }
        })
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

    pub fn line_up(&mut self, length: Option<u64>) {
        if !self.over {
            self.send.line_up(length);
        }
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
