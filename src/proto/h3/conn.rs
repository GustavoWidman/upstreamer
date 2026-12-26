//! An HTTP/3 connection: this side's control stream, the client's unidirectional streams and
//! the rules each is held to (RFC 9114 sections 6.2 and 7.2), and the request streams it
//! opens.
//!
//! A fault on a stream every request depends on is a connection error: the connection closes
//! with its code, which ends every stream of it.

use super::frame::{self, Frame, Frames, Stop, Take, put_varint, varint};
use super::quic::{Code, Gone, Quic, Receiving, RecvStream, SendStream};
use super::request::Request;
use crate::proto::qpack::{Instructions, Role};
use bytes::{Buf, Bytes};
use std::cell::Cell;
use std::rc::Rc;
use tokio::task::JoinSet;

/// Unidirectional stream types (RFC 9114 section 6.2, RFC 9204 section 4.2).
const CONTROL_STREAM: u64 = 0x00;
const PUSH_STREAM: u64 = 0x01;
const QPACK_ENCODER_STREAM: u64 = 0x02;
const QPACK_DECODER_STREAM: u64 = 0x03;

/// Setting identifiers (RFC 9114 section 7.2.4.1).
const SETTINGS_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
/// An identifier reserved to be ignored (section 7.2.4.1), sent so that a client which
/// fails on a setting it does not know shows it at once.
const SETTINGS_RESERVED: u64 = 0x21;

/// The settings a SETTINGS frame may hold. There are fewer than twenty registered; a frame
/// of more is not a peer stating its settings.
const MAX_SETTINGS: usize = 64;
/// The longest payload held of a frame on the control stream: [`MAX_SETTINGS`] settings in
/// their longest form. The other frames a client sends there carry one integer.
const MAX_CONTROL_FRAME: usize = MAX_SETTINGS * 16;

/// What the client's SETTINGS frame said that this side acts on.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct PeerSettings {
    /// SETTINGS_MAX_FIELD_SECTION_SIZE: the largest field section the client takes, names
    /// and values plus 32 bytes per field. Unlimited unless it says so.
    pub max_field_section: u64,
}

/// Reads the payload of a SETTINGS frame (RFC 9114 section 7.2.4).
fn settings(mut payload: &[u8]) -> Result<PeerSettings, Code> {
    let mut seen = [0u64; MAX_SETTINGS];
    let mut count = 0;
    let mut peer = PeerSettings {
        max_field_section: u64::MAX,
    };
    while !payload.is_empty() {
        // A frame that ends inside a setting has no valid length.
        let (id, at) = varint(payload).ok_or(Code::FrameError)?;
        let (value, more) = varint(&payload[at..]).ok_or(Code::FrameError)?;
        payload = &payload[at + more..];
        // Settings of HTTP/2 that HTTP/3 has no use for are reserved, and an error to send
        // (section 7.2.4.1).
        if matches!(id, 0x00 | 0x02 | 0x03 | 0x04 | 0x05) || seen[..count].contains(&id) {
            return Err(Code::SettingsError);
        }
        if count == MAX_SETTINGS {
            return Err(Code::ExcessiveLoad);
        }
        seen[count] = id;
        count += 1;
        if id == SETTINGS_MAX_FIELD_SECTION_SIZE {
            peer.max_field_section = value;
        }
    }
    Ok(peer)
}

/// The one integer a CANCEL_PUSH, GOAWAY or MAX_PUSH_ID frame carries. A payload that ends
/// inside it or goes on past it has no valid length (RFC 9114 section 7.1).
fn identifier(payload: &[u8]) -> Result<u64, Code> {
    match varint(payload) {
        Some((id, len)) if len == payload.len() => Ok(id),
        _ => Err(Code::FrameError),
    }
}

/// The client's control stream (RFC 9114 section 6.2.1), by what it has carried.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Control {
    /// Nothing yet: its first frame is SETTINGS.
    Opening,
    /// Past its SETTINGS frame.
    Open {
        /// The identifier of the client's last GOAWAY: the pushes it still takes.
        goaway: Option<u64>,
        /// The client's last MAX_PUSH_ID.
        max_push: Option<u64>,
    },
}

impl Control {
    /// What to do with a frame of type `ty`, judged before its length: a frame out of place
    /// is refused as that, however long it says it is.
    pub fn judge(&self, ty: u64) -> Result<Take, Code> {
        let whole = Take::Whole {
            max: MAX_CONTROL_FRAME,
        };
        match (self, ty) {
            (Control::Opening, frame::SETTINGS) => Ok(whole),
            (Control::Opening, _) => Err(Code::MissingSettings),
            (Control::Open { .. }, frame::SETTINGS) => Err(Code::FrameUnexpected),
            // Frames of request streams, and a PUSH_PROMISE no client sends.
            (Control::Open { .. }, frame::DATA | frame::HEADERS | frame::PUSH_PROMISE) => {
                Err(Code::FrameUnexpected)
            }
            (Control::Open { .. }, ty) if frame::reserved(ty) => Err(Code::FrameUnexpected),
            (Control::Open { .. }, frame::CANCEL_PUSH | frame::GOAWAY | frame::MAX_PUSH_ID) => {
                Ok(whole)
            }
            (Control::Open { .. }, _) => Ok(Take::Skip),
        }
    }

    /// Takes a frame [`judge`](Control::judge) asked for whole. The settings of a SETTINGS
    /// frame are returned.
    pub fn frame(&mut self, ty: u64, payload: &[u8]) -> Result<Option<PeerSettings>, Code> {
        match self {
            Control::Opening => {
                let peer = settings(payload)?;
                *self = Control::Open {
                    goaway: None,
                    max_push: None,
                };
                Ok(Some(peer))
            }
            Control::Open { goaway, max_push } => {
                let id = identifier(payload)?;
                match ty {
                    // This side promises no push, so there is none to cancel (section
                    // 7.2.3).
                    frame::CANCEL_PUSH => return Err(Code::IdError),
                    // The identifier of a GOAWAY never grows (section 5.2), and the push
                    // limit never shrinks (section 7.2.7).
                    frame::GOAWAY if goaway.is_some_and(|last| id > last) => {
                        return Err(Code::IdError);
                    }
                    frame::GOAWAY => *goaway = Some(id),
                    frame::MAX_PUSH_ID if max_push.is_some_and(|last| id < last) => {
                        return Err(Code::IdError);
                    }
                    frame::MAX_PUSH_ID => *max_push = Some(id),
                    // `judge` asks for no other frame whole.
                    _ => return Err(Code::InternalError),
                }
                Ok(None)
            }
        }
    }
}

/// The client's streams that exist once per connection (RFC 9114 section 6.2.1, RFC 9204
/// section 4.2).
#[derive(Clone, Copy)]
enum Critical {
    Control = 1,
    QpackEncoder = 2,
    QpackDecoder = 4,
}

/// What the streams of a connection share.
pub(super) struct Shared<Q: Quic> {
    quic: Q,
    /// The critical streams the client has opened, as a set of [`Critical`].
    opened: Cell<u8>,
    /// The client's SETTINGS_MAX_FIELD_SECTION_SIZE, unlimited until its SETTINGS arrive.
    max_field_section: Cell<u64>,
    /// The code this side closed the connection with, for a fault.
    fault: Cell<Option<Code>>,
}

impl<Q: Quic> Shared<Q> {
    /// Closes the connection for a connection error (RFC 9114 section 8). A connection
    /// closed already, by either side or by its idle timeout, is past faults: its streams
    /// read as gone because it is, and record nothing.
    pub fn fail(&self, code: Code) {
        if self.quic.is_closed() {
            return;
        }
        self.fault.set(Some(code));
        self.quic.close(code);
    }

    /// The code of the fault this side closed the connection for, if it did.
    pub fn fault(&self) -> Option<Code> {
        self.fault.get()
    }

    /// The largest field section the client takes.
    pub fn max_field_section(&self) -> u64 {
        self.max_field_section.get()
    }

    /// Whether the client had not opened this critical stream before.
    fn claim(&self, stream: Critical) -> bool {
        let opened = self.opened.get();
        self.opened.set(opened | stream as u8);
        opened & stream as u8 == 0
    }
}

/// An HTTP/3 connection, from the server's side. Dropping it closes the QUIC connection
/// with H3_NO_ERROR, unless a fault closed it before.
pub(super) struct Connection<Q: Quic> {
    shared: Rc<Shared<Q>>,
    /// This side's control stream, open for as long as the connection (RFC 9114 section
    /// 6.2.1). Handed to a task of [`tasks`](Connection::tasks) by the GOAWAY.
    control: Option<Q::SendStream>,
    /// This side's QPACK streams. Nothing is written past their types: no section refers to
    /// the dynamic table.
    _qpack: [Q::SendStream; 2],
    /// The task that takes the client's unidirectional streams, and the one that writes the
    /// GOAWAY; aborted with the connection.
    tasks: JoinSet<()>,
    /// Request streams accepted. The client's bidirectional streams have the ids 0, 4, 8
    /// and so on (RFC 9000 section 2.1) and are accepted in that order.
    accepted: u64,
}

impl<Q: Quic> Connection<Q> {
    /// Opens this side's streams on `quic` and sends its settings. `max_field_section` is
    /// the largest field section this side takes.
    pub async fn open(quic: Q, max_field_section: u64) -> Result<Connection<Q>, Gone> {
        let mut control = quic.open_uni().await?;
        let mut settings = Vec::with_capacity(16);
        put_varint(&mut settings, SETTINGS_MAX_FIELD_SECTION_SIZE);
        put_varint(&mut settings, max_field_section);
        put_varint(&mut settings, SETTINGS_RESERVED);
        put_varint(&mut settings, 0);
        let mut opening = Vec::with_capacity(4 + settings.len());
        put_varint(&mut opening, CONTROL_STREAM);
        put_varint(&mut opening, frame::SETTINGS);
        put_varint(&mut opening, settings.len() as u64);
        opening.extend_from_slice(&settings);
        control.write(opening.into()).await?;
        let mut encoder = quic.open_uni().await?;
        encoder
            .write(Bytes::from_static(&[QPACK_ENCODER_STREAM as u8]))
            .await?;
        let mut decoder = quic.open_uni().await?;
        decoder
            .write(Bytes::from_static(&[QPACK_DECODER_STREAM as u8]))
            .await?;
        let shared = Rc::new(Shared {
            quic,
            opened: Cell::new(0),
            max_field_section: Cell::new(u64::MAX),
            fault: Cell::new(None),
        });
        let mut tasks = JoinSet::new();
        tasks.spawn_local(peer_streams_of(shared.clone()));
        Ok(Connection {
            shared,
            control: Some(control),
            _qpack: [encoder, decoder],
            tasks,
            accepted: 0,
        })
    }

    /// The next request stream; `None` once the connection is over.
    pub async fn accept(&mut self) -> Option<Request<Q>> {
        let (send, recv) = self.shared.quic.accept_bi().await.ok()?;
        self.accepted += 1;
        Some(Request::new(send, recv, self.shared.clone()))
    }

    /// Tells the client that no request stream past the ones accepted will be processed
    /// (GOAWAY, RFC 9114 section 5.2), so it retries those elsewhere; once only. The frame
    /// waits for the control stream's flow-control credit in a task of its own, so a client
    /// that gives none holds back the GOAWAY and nothing else: the connection goes on to
    /// finish its streams and close.
    pub fn goaway(&mut self) {
        let Some(mut control) = self.control.take() else {
            return;
        };
        let mut id = Vec::with_capacity(8);
        put_varint(&mut id, self.accepted * 4);
        let mut frame = Vec::with_capacity(2 + id.len());
        put_varint(&mut frame, frame::GOAWAY);
        put_varint(&mut frame, id.len() as u64);
        frame.extend_from_slice(&id);
        self.tasks.spawn_local(async move {
            if control.write(frame.into()).await.is_ok() {
                // The control stream stays open until the connection closes, which aborts
                // this task.
                std::future::pending::<()>().await;
            }
        });
    }

    /// The code of the fault this side closed the connection for, if it did.
    pub fn fault(&self) -> Option<Code> {
        self.shared.fault()
    }
}

impl<Q: Quic> Drop for Connection<Q> {
    fn drop(&mut self) {
        self.shared.quic.close(Code::NoError);
    }
}

/// Takes the client's unidirectional streams as it opens them, each in a task of its own.
async fn peer_streams_of<Q: Quic>(shared: Rc<Shared<Q>>) {
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            accepted = shared.quic.accept_uni() => match accepted {
                Ok(recv) => {
                    streams.spawn_local(peer_stream(shared.clone(), recv));
                }
                Err(Gone) => return,
            },
            Some(ended) = streams.join_next() => {
                if ended.is_err_and(|e| e.is_panic()) {
                    shared.fail(Code::InternalError);
                }
            }
        }
    }
}

/// One unidirectional stream of the client's, by the type it starts with (RFC 9114 section
/// 6.2). A critical stream is read for as long as the connection lasts, and what ends the
/// reading is what the connection closes with.
async fn peer_stream<Q: Quic>(shared: Rc<Shared<Q>>, recv: Q::RecvStream) {
    let mut recv = Receiving::new(recv);
    // A stream that ends or is reset before its type is none to hold to anything.
    let Some((ty, rest)) = stream_type(&mut recv).await else {
        return;
    };
    let code = match ty {
        CONTROL_STREAM if shared.claim(Critical::Control) => control(&shared, recv, rest).await,
        QPACK_ENCODER_STREAM if shared.claim(Critical::QpackEncoder) => {
            instructions(recv, rest, Role::Encoder).await
        }
        QPACK_DECODER_STREAM if shared.claim(Critical::QpackDecoder) => {
            instructions(recv, rest, Role::Decoder).await
        }
        // A second stream of a type there is one of, or a push stream, which only a server
        // opens (section 6.2.2).
        CONTROL_STREAM | QPACK_ENCODER_STREAM | QPACK_DECODER_STREAM | PUSH_STREAM => {
            Code::StreamCreationError
        }
        // A type this side does not know: its reading is aborted, and the connection goes
        // on (section 6.2.3).
        _ => return recv.stop(Code::StreamCreationError),
    };
    shared.fail(code);
}

/// The type a unidirectional stream starts with, and the bytes that came after it.
async fn stream_type<R: RecvStream>(recv: &mut Receiving<R>) -> Option<(u64, Bytes)> {
    let mut start = [0u8; 8];
    let mut len = 0;
    loop {
        let mut bytes = recv.read().await.ok()??;
        while bytes.has_remaining() {
            start[len] = bytes.get_u8();
            len += 1;
            if let Some((ty, _)) = varint(&start[..len]) {
                return Some((ty, bytes));
            }
        }
    }
}

/// Reads the client's control stream. Returns the code its reading ends with.
async fn control<Q: Quic>(shared: &Shared<Q>, recv: Receiving<Q::RecvStream>, rest: Bytes) -> Code {
    let mut frames = Frames::new(recv, rest);
    let mut state = Control::Opening;
    loop {
        let taken = match frames.next(|ty| state.judge(ty)).await {
            Ok(Some(Frame::Whole { ty, payload })) => state.frame(ty, payload),
            // No frame of the control stream is taken in pieces.
            Ok(Some(Frame::Piece(_))) => Err(Code::InternalError),
            // The control stream stays open for as long as the connection (section 6.2.1).
            Ok(None) | Err(Stop::Gone) => Err(Code::ClosedCriticalStream),
            Err(Stop::Truncated) => Err(Code::FrameError),
            Err(Stop::TooLong(_)) => Err(Code::ExcessiveLoad),
            Err(Stop::Refused(code)) => Err(code),
        };
        match taken {
            Ok(Some(peer)) => shared.max_field_section.set(peer.max_field_section),
            Ok(None) => {}
            Err(code) => return code,
        }
    }
}

/// Reads one of the client's QPACK streams. Returns the code its reading ends with.
async fn instructions<R: RecvStream>(mut recv: Receiving<R>, rest: Bytes, role: Role) -> Code {
    let mut instructions = Instructions::new(role);
    let mut bytes = rest;
    loop {
        if instructions.take(&bytes).is_err() {
            return match role {
                Role::Encoder => Code::QpackEncoderStreamError,
                Role::Decoder => Code::QpackDecoderStreamError,
            };
        }
        match recv.read().await {
            Ok(Some(next)) => bytes = next,
            // Either stream stays open for as long as the connection (RFC 9204 section
            // 4.2).
            Ok(None) | Err(Gone) => return Code::ClosedCriticalStream,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A frame a client sends: its type and its payload.
    type Sent = (u64, Vec<u8>);

    fn frame(ty: u64, payload: &[u8]) -> Sent {
        (ty, payload.to_vec())
    }

    /// What the control stream makes of `frames` in order: the code it refuses one with.
    /// Each frame is judged by its type and then, unless skipped, taken.
    fn refused(frames: &[Sent]) -> Option<Code> {
        let mut control = Control::Opening;
        for (ty, payload) in frames {
            let taken = match control.judge(*ty) {
                Ok(Take::Whole { max }) if payload.len() <= max => {
                    control.frame(*ty, payload).map(drop)
                }
                Ok(Take::Whole { .. }) => Err(Code::ExcessiveLoad),
                Ok(Take::Skip) => Ok(()),
                Ok(Take::Pieces) => panic!("a control frame in pieces"),
                Err(code) => Err(code),
            };
            if let Err(code) = taken {
                return Some(code);
            }
        }
        None
    }

    const EMPTY_SETTINGS: Sent = (frame::SETTINGS, Vec::new());

    /// RFC 9114 section 6.2.1: SETTINGS first, and section 7.2.4: once.
    #[test]
    fn the_control_stream_starts_with_settings_and_carries_them_once() {
        assert_eq!(refused(&[EMPTY_SETTINGS]), None);
        for first in [
            frame::DATA,
            frame::HEADERS,
            frame::CANCEL_PUSH,
            frame::GOAWAY,
            frame::MAX_PUSH_ID,
            0x02,
            0x21,
        ] {
            assert_eq!(
                refused(&[frame(first, &[0])]),
                Some(Code::MissingSettings),
                "{first:#x} first"
            );
        }
        assert_eq!(
            refused(&[EMPTY_SETTINGS, EMPTY_SETTINGS]),
            Some(Code::FrameUnexpected)
        );
    }

    /// Sections 7.2.1, 7.2.2, 7.2.5 and 7.2.8: frames of request streams, a PUSH_PROMISE,
    /// and the frames HTTP/2 has and HTTP/3 does not. Frames of unknown types are skipped.
    #[test]
    fn the_control_stream_refuses_frames_that_belong_elsewhere() {
        for ty in [
            frame::DATA,
            frame::HEADERS,
            frame::PUSH_PROMISE,
            0x02,
            0x06,
            0x08,
            0x09,
        ] {
            assert_eq!(
                refused(&[EMPTY_SETTINGS, frame(ty, &[])]),
                Some(Code::FrameUnexpected),
                "{ty:#x}"
            );
        }
        let unknown = [EMPTY_SETTINGS, frame(0x21, &[1, 2, 3]), frame(0x40, &[])];
        assert_eq!(refused(&unknown), None);
    }

    /// Section 7.2.4: the payload is pairs of integers, and section 7.2.4.1 names what a
    /// pair may not be.
    #[test]
    fn settings_are_read_by_the_rfc() {
        // SETTINGS_MAX_FIELD_SECTION_SIZE 16384, between two settings to ignore, one of
        // them with a four-byte identifier.
        let payload = [
            0x21, 0x07, 0x06, 0x80, 0x00, 0x40, 0x00, 0x80, 0x01, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            settings(&payload),
            Ok(PeerSettings {
                max_field_section: 16_384
            })
        );
        assert_eq!(
            settings(&[]),
            Ok(PeerSettings {
                max_field_section: u64::MAX
            })
        );
        let cases: &[(&[u8], Code, &str)] = &[
            (&[0x01], Code::FrameError, "an identifier without a value"),
            (&[0x06, 0x40], Code::FrameError, "a value cut short"),
            (&[0x40], Code::FrameError, "an identifier cut short"),
            (&[0x02, 0x00], Code::SettingsError, "HTTP/2's ENABLE_PUSH"),
            (
                &[0x03, 0x20],
                Code::SettingsError,
                "HTTP/2's MAX_CONCURRENT_STREAMS",
            ),
            (
                &[0x04, 0x00],
                Code::SettingsError,
                "HTTP/2's INITIAL_WINDOW_SIZE",
            ),
            (
                &[0x05, 0x00],
                Code::SettingsError,
                "HTTP/2's MAX_FRAME_SIZE",
            ),
            (&[0x00, 0x00], Code::SettingsError, "identifier 0"),
            (
                &[0x21, 0x00, 0x02, 0x00],
                Code::SettingsError,
                "an HTTP/2 setting after one to ignore",
            ),
            (
                &[0x06, 0x01, 0x06, 0x01],
                Code::SettingsError,
                "a setting twice",
            ),
            (
                &[0x40, 0x40, 0x00, 0x40, 0x40, 0x00],
                Code::SettingsError,
                "an unknown setting twice",
            ),
            (
                &[0x21, 0x00, 0x40, 0x21, 0x00],
                Code::SettingsError,
                "a setting twice, in two forms of its identifier",
            ),
        ];
        for (payload, code, why) in cases {
            assert_eq!(settings(payload), Err(*code), "{why}");
        }
    }

    /// A frame of as many settings as are taken is read, and one more is too many.
    #[test]
    fn a_settings_frame_holds_a_bounded_number_of_settings() {
        let many = |count: u64| {
            let mut payload = Vec::new();
            for id in 0..count {
                put_varint(&mut payload, 0x1000 + id);
                put_varint(&mut payload, 1 << 40);
            }
            payload
        };
        let full = many(MAX_SETTINGS as u64);
        assert!(full.len() <= MAX_CONTROL_FRAME);
        assert_eq!(refused(&[frame(frame::SETTINGS, &full)]), None);
        assert_eq!(
            settings(&many(MAX_SETTINGS as u64 + 1)),
            Err(Code::ExcessiveLoad)
        );
        let long = vec![0; MAX_CONTROL_FRAME + 1];
        assert_eq!(
            refused(&[frame(frame::SETTINGS, &long)]),
            Some(Code::ExcessiveLoad)
        );
        assert_eq!(
            refused(&[EMPTY_SETTINGS, frame(frame::GOAWAY, &long)]),
            Some(Code::ExcessiveLoad)
        );
    }

    /// A connection whose client opens its control stream, sends SETTINGS on it, and then
    /// is gone: with `lost`, the whole connection, closed by the client or by its idle
    /// timeout; otherwise the control stream alone, reset while the connection stays.
    struct Ending {
        lost: bool,
        control: Cell<bool>,
        closed: Rc<Cell<Option<Code>>>,
    }

    /// The client's control stream: its bytes in one read, then gone.
    struct Opening(Option<Bytes>);

    impl RecvStream for Opening {
        async fn read(&mut self) -> Result<Option<[Bytes; 2]>, Gone> {
            self.0
                .take()
                .map(|bytes| Some([bytes, Bytes::new()]))
                .ok_or(Gone)
        }

        fn stop(&mut self, _: Code) {}
    }

    struct Sink;

    impl SendStream for Sink {
        async fn write(&mut self, _: Bytes) -> Result<(), Gone> {
            Ok(())
        }

        fn given_up(&self) -> impl Future<Output = ()> + use<> {
            std::future::pending()
        }

        fn finish(&mut self) -> Result<(), Gone> {
            Ok(())
        }

        fn reset(&mut self, _: Code) {}
    }

    impl Quic for Ending {
        type RecvStream = Opening;
        type SendStream = Sink;

        async fn accept_bi(&self) -> Result<(Sink, Opening), Gone> {
            std::future::pending().await
        }

        async fn accept_uni(&self) -> Result<Opening, Gone> {
            if self.control.replace(false) {
                Ok(Opening(Some(Bytes::from_static(&[
                    CONTROL_STREAM as u8,
                    frame::SETTINGS as u8,
                    0,
                ]))))
            } else {
                std::future::pending().await
            }
        }

        async fn open_uni(&self) -> Result<Sink, Gone> {
            Ok(Sink)
        }

        fn close(&self, code: Code) {
            if self.closed.get().is_none() {
                self.closed.set(Some(code));
            }
        }

        fn is_closed(&self) -> bool {
            self.lost || self.closed.get().is_some()
        }
    }

    /// RFC 9114 section 6.2.1: the client's control stream closing is a connection error of
    /// type H3_CLOSED_CRITICAL_STREAM. Its reading also ends when the whole connection does,
    /// which is no fault of the stream's.
    #[test]
    fn a_control_stream_gone_with_its_connection_is_no_fault() {
        let fault = |lost: bool| {
            let closed = Rc::new(Cell::new(None));
            let quic = Ending {
                lost,
                control: Cell::new(true),
                closed: closed.clone(),
            };
            let rt = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            let tasks = tokio::task::LocalSet::new();
            rt.block_on(tasks.run_until(async {
                let conn = Connection::open(quic, 1024).await.unwrap();
                for _ in 0..16 {
                    tokio::task::yield_now().await;
                }
                (conn.fault(), closed.get())
            }))
        };
        assert_eq!(
            fault(false),
            (
                Some(Code::ClosedCriticalStream),
                Some(Code::ClosedCriticalStream)
            ),
            "the control stream reset"
        );
        assert_eq!(fault(true), (None, None), "the connection lost");
    }

    /// Sections 5.2, 7.2.3, 7.2.6 and 7.2.7: what the frames that carry an identifier may
    /// say to a server that pushes nothing.
    #[test]
    fn push_and_goaway_identifiers_are_held_to_their_rules() {
        let after_settings =
            |frames: &[(u64, Vec<u8>)]| refused(&[&[EMPTY_SETTINGS][..], frames].concat());
        assert_eq!(
            after_settings(&[
                frame(frame::MAX_PUSH_ID, &[3]),
                frame(frame::MAX_PUSH_ID, &[3]),
                frame(frame::MAX_PUSH_ID, &[0x40, 0x05]),
                frame(frame::GOAWAY, &[8]),
                frame(frame::GOAWAY, &[8]),
                frame(frame::GOAWAY, &[0]),
            ]),
            None
        );
        let cases: &[(&[Sent], Code, &str)] = &[
            (
                &[frame(frame::CANCEL_PUSH, &[1])],
                Code::IdError,
                "CANCEL_PUSH for a push never promised",
            ),
            (
                &[
                    frame(frame::MAX_PUSH_ID, &[5]),
                    frame(frame::MAX_PUSH_ID, &[3]),
                ],
                Code::IdError,
                "MAX_PUSH_ID 5, then 3",
            ),
            (
                &[frame(frame::GOAWAY, &[4]), frame(frame::GOAWAY, &[8])],
                Code::IdError,
                "GOAWAY 4, then 8",
            ),
            (
                &[frame(frame::MAX_PUSH_ID, &[5, 0])],
                Code::FrameError,
                "MAX_PUSH_ID with a byte after its identifier",
            ),
            (
                &[frame(frame::GOAWAY, &[0x40])],
                Code::FrameError,
                "GOAWAY that ends inside its identifier",
            ),
            (
                &[frame(frame::GOAWAY, &[])],
                Code::FrameError,
                "GOAWAY without an identifier",
            ),
            (
                &[frame(frame::CANCEL_PUSH, &[])],
                Code::FrameError,
                "CANCEL_PUSH without an identifier",
            ),
            (
                &[frame(frame::CANCEL_PUSH, &[1, 2])],
                Code::FrameError,
                "CANCEL_PUSH with a byte after its identifier",
            ),
        ];
        for (frames, code, why) in cases {
            assert_eq!(after_settings(frames), Some(*code), "{why}");
        }
    }
}
