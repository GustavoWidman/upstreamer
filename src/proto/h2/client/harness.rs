use super::super::engine::SHARE_MIN;
use super::*;
use bytes::{Buf, BytesMut};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Wake;

const MAX_HEAD: usize = 512;
const MAX_FIELDS: u32 = 4;
const REQUESTS: usize = 4;
const BODY: &[u8] = &[b'x'; 40_000];
const NOT_READING: u8 = 1;
const EARLY_HINTS: u8 = 2;
const SLOW: u8 = 4;
const GIVES_UP: u8 = 8;
const UNGREETED: u8 = 16;
const CROWDED: u8 = 32;

type Lines = Vec<(Vec<u8>, Vec<u8>, bool)>;
type Table = (usize, usize, usize);

#[derive(Default)]
struct Woken(AtomicBool);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

#[derive(Default)]
struct Told {
    window: u64,
    granted: u64,
    data: u64,
    begun: bool,
    ended: bool,
    reset: bool,
}

struct Origin {
    decoder: Decoder,
    wire: Vec<u8>,
    block: Vec<u8>,
    blocks: VecDeque<(u32, Lines, Table)>,
    streams: Vec<Told>,
    connection: u64,
    data: u64,
    initial: u64,
    greeted: bool,
    gone: bool,
}

impl Origin {
    fn new() -> Origin {
        Origin {
            decoder: Decoder::new(),
            wire: Vec::new(),
            block: Vec::new(),
            blocks: VecDeque::new(),
            streams: Vec::new(),
            connection: DEFAULT_WINDOW as u64,
            data: 0,
            initial: DEFAULT_WINDOW as u64,
            greeted: false,
            gone: false,
        }
    }

    fn stream(&mut self, id: u32) -> &mut Told {
        let index = (id as usize).wrapping_sub(1) / 2;
        assert!(id % 2 == 1 && index < self.streams.len(), "stream {id}");
        &mut self.streams[index]
    }

    fn opened(&mut self, id: u32, head: Lines, table: Table) {
        assert_eq!(id as usize, self.streams.len() * 2 + 1);
        self.blocks.push_back((id, head, table));
        self.streams.push(Told {
            window: self.initial,
            ..Told::default()
        });
    }

    fn granted(&mut self, taken: &[u8]) {
        let head = Head::parse(taken).expect("a frame that was taken");
        let payload = &taken[frame::HEADER_LEN..];
        match head.kind {
            frame::WINDOW_UPDATE => {
                let by = u64::from(frame::u32_at(payload) & frame::MAX_STREAM_ID);
                if head.stream == 0 {
                    self.connection += by;
                } else {
                    let initial = self.initial;
                    let stream = self.stream(head.stream);
                    stream.granted += by;
                    stream.window = stream.window.max(initial + stream.granted);
                }
            }
            frame::SETTINGS if !head.has(frame::ACK) => {
                for setting in payload.as_chunks::<6>().0 {
                    let id = u16::from_be_bytes([setting[0], setting[1]]);
                    if id == frame::SETTINGS_INITIAL_WINDOW_SIZE {
                        self.initial = frame::u32_at(&setting[2..]).into();
                        for stream in &mut self.streams {
                            stream.window = stream.window.max(self.initial + stream.granted);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn read(&mut self, client: &mut Client) {
        while !client.out.is_empty() {
            let mut slices = smallvec::SmallVec::new();
            client.out.slices(&mut slices);
            let before = self.wire.len();
            for slice in &slices {
                self.wire.extend_from_slice(slice);
            }
            drop(slices);
            client.out.advance(self.wire.len() - before);
        }
        client.written();
        let wire = std::mem::take(&mut self.wire);
        let mut rest = match self.greeted {
            true => &wire[..],
            false => wire.strip_prefix(frame::PREFACE).expect("the preface"),
        };
        self.greeted = true;
        while !rest.is_empty() {
            let head = Head::parse(rest).expect("a whole frame header");
            assert!(head.len <= frame::MAX_FRAME, "{head:?}");
            let (taken, left) = rest.split_at(frame::HEADER_LEN + head.len);
            rest = left;
            self.frame(head, &taken[frame::HEADER_LEN..]);
        }
    }

    fn frame(&mut self, head: Head, payload: &[u8]) {
        assert!(!self.gone, "{head:?} after GOAWAY");
        assert!(
            self.block.is_empty() || head.kind == frame::CONTINUATION,
            "{head:?} inside a field block"
        );
        match head.kind {
            frame::HEADERS => {
                let stream = self.stream(head.stream);
                assert!(
                    !stream.ended && !stream.reset,
                    "{head:?} on a closed stream"
                );
                let ends = head.has(frame::END_STREAM);
                assert!(ends || !stream.begun, "trailers without an end");
                stream.begun = true;
                stream.ended = ends;
                self.fragment(head, payload);
            }
            frame::CONTINUATION => self.fragment(head, payload),
            frame::DATA => {
                self.data += payload.len() as u64;
                assert!(self.data <= self.connection, "past the connection's window");
                let stream = self.stream(head.stream);
                assert!(stream.begun && !stream.ended && !stream.reset, "{head:?}");
                stream.data += payload.len() as u64;
                assert!(stream.data <= stream.window, "past the stream's window");
                stream.ended = head.has(frame::END_STREAM);
            }
            frame::RST_STREAM => {
                let stream = self.stream(head.stream);
                assert!(stream.begun && !stream.reset, "{head:?}");
                stream.reset = true;
            }
            frame::WINDOW_UPDATE if head.stream != 0 => {
                assert!(!self.stream(head.stream).reset, "{head:?} after a reset");
            }
            frame::WINDOW_UPDATE | frame::SETTINGS | frame::PING => assert_eq!(head.stream, 0),
            frame::GOAWAY => self.gone = true,
            _ => panic!("{head:?}"),
        }
    }

    fn fragment(&mut self, head: Head, payload: &[u8]) {
        self.block.extend_from_slice(payload);
        if !head.has(frame::END_HEADERS) {
            return;
        }
        let mut decoded = Lines::new();
        self.decoder
            .decode_forms(&self.block, |name, value, form| {
                let guarded = matches!(form, Form::NeverIndexed);
                decoded.push((name.to_vec(), value.to_vec(), guarded));
            })
            .expect("a block that decodes");
        self.block.clear();
        let sent = self.blocks.pop_front().expect("a block that was sent");
        assert_eq!((head.stream, decoded, self.decoder.table_state()), sent);
    }
}

struct Request {
    slot: u32,
    id: u32,
    woken: Arc<Woken>,
    waker: Waker,
    expect: Expect,
    body: Bytes,
    trailers: Option<Fields>,
    sending: bool,
    turns: u32,
    slow: bool,
    more: bool,
    gives_up: bool,
    hints: usize,
    length: Option<Option<u64>>,
    received: u64,
}

impl Request {
    fn open(client: &mut Client, origin: &mut Origin, options: u8) -> Request {
        let number = origin.streams.len();
        let (method, body, trailers) = match number % 4 {
            0 => ("GET", None, None),
            1 => (
                "POST",
                Some(BODY),
                Some([("x-sum", false), ("x-key", true)]),
            ),
            2 => ("HEAD", None, None),
            _ => ("POST", Some(&BODY[..number % 3]), None),
        };
        let https = number % 8 < 4;
        let scheme = if https { "https" } else { "http" };
        let path = format!("/{}", number % 5);
        let mut lines = Vec::new();
        let mut head = vec![(b":scheme".to_vec(), scheme.into(), false)];
        for (name, value, guarded) in [
            (":method", method, false),
            (":authority", "a.example", false),
            (":path", &*path, false),
            ("cookie", "id=1", true),
            ("x-key", "secret", true),
            ("accept", "*/*", false),
        ] {
            put_line(&mut lines, name.as_bytes(), guarded, |out| {
                out.extend_from_slice(value.as_bytes())
            });
            head.push((name.into(), value.into(), guarded));
        }
        let expect = Expect {
            max_head: MAX_HEAD,
            max_fields: MAX_FIELDS,
            early_hints: options & EARLY_HINTS != 0,
            head_only: method == "HEAD",
        };
        let blank = ResponseHead::new(Status::OK);
        let id = client.next_id;
        let slot = client.open(https, &lines, body.is_none(), expect, blank);
        origin.opened(id, head, client.encoder.table_state());
        let woken = Arc::new(Woken(AtomicBool::new(true)));
        Request {
            slot,
            id,
            waker: woken.clone().into(),
            woken,
            expect,
            body: Bytes::from_static(body.unwrap_or_default()),
            trailers: trailers.map(|names| {
                let mut fields = Fields::default();
                for (name, guarded) in names {
                    fields.push(name.as_bytes(), b"abc");
                    if guarded {
                        fields.guard_last();
                    }
                }
                fields
            }),
            sending: body.is_some(),
            turns: 0,
            slow: options & SLOW != 0,
            more: false,
            gives_up: options & GIVES_UP != 0 && number.is_multiple_of(3),
            hints: 0,
            length: None,
            received: 0,
        }
    }

    fn turn(&mut self, client: &mut Client, origin: &mut Origin) -> bool {
        self.turns += 1;
        self.more = false;
        if self.gives_up && self.turns > 1 {
            return true;
        }
        if self.sending
            && let Poll::Ready(open) = client.poll_send(self.slot, &mut self.body, &self.waker)
        {
            self.sending = false;
            if open {
                let trailers = self.trailers.as_ref();
                client.finish(self.slot, trailers);
                if let Some(trailers) = trailers {
                    let line = |(name, value, _, guarded): (&[u8], &[u8], _, _)| {
                        (name.to_vec(), value.to_vec(), guarded)
                    };
                    let sent = trailers.live_guarded().map(line).collect();
                    let table = client.encoder.table_state();
                    origin.blocks.push_back((self.id, sent, table));
                }
            }
        }
        while self.length.is_none() {
            match client.poll_head(self.slot, &self.waker) {
                Poll::Pending => return false,
                Poll::Ready(Err(_)) => return true,
                Poll::Ready(Ok(Answer::EarlyHints(head))) => {
                    assert!(self.expect.early_hints);
                    assert_eq!(head.status, Status::EARLY_HINTS);
                    check_fields(&head.fields, false);
                    self.hints += 1;
                }
                Poll::Ready(Ok(Answer::Final { head, length })) => {
                    assert!(head.status.code() >= 200, "{:?}", head.status);
                    check_fields(&head.fields, false);
                    let bodiless = self.expect.head_only || !head.status.has_body();
                    let stated = head.fields.get(Known::ContentLength);
                    let stated = stated.map(|value| parse_length(value).expect("a length"));
                    assert_eq!(length, stated.filter(|_| !bodiless));
                    self.length = Some(length);
                }
            }
        }
        let length = self.length.flatten();
        loop {
            match client.poll_data(self.slot, &self.waker) {
                Poll::Pending => return false,
                Poll::Ready(Err(_)) => return true,
                Poll::Ready(Ok(Some(piece))) => {
                    self.received += piece.len() as u64;
                    assert!(length.is_none_or(|length| self.received <= length));
                    if self.slow {
                        self.more = true;
                        return false;
                    }
                }
                Poll::Ready(Ok(None)) => {
                    assert!(length.is_none_or(|length| self.received == length));
                    if let Some(trailers) = client.take_trailers(self.slot) {
                        check_fields(&trailers, true);
                    }
                    assert!(client.at_end(self.slot));
                    return true;
                }
            }
        }
    }
}

fn check_fields(fields: &Fields, trailers: bool) {
    let (mut size, mut count) = (0, 0);
    for (name, value, tag) in fields.live() {
        size += name.len() + value.len() + 32;
        count += 1;
        let shown = name.escape_ascii();
        assert!(head::token(name), "{shown}");
        assert!(head::clean(Wire::H2, value), "{shown}");
        assert!(!head::connection_specific(name, value), "{shown}");
        match tag {
            Known::ContentLength => assert!(!trailers, "a length after the body"),
            _ => assert!(!framing_alias(name), "{shown}"),
        }
    }
    assert!(size <= MAX_HEAD, "{size} bytes of fields");
    assert!(count <= MAX_FIELDS, "{count} fields");
}

struct Proxy {
    client: Client,
    origin: Origin,
    requests: [Option<Request>; REQUESTS],
    options: u8,
}

impl Proxy {
    fn feed(&mut self, rx: &mut BytesMut) -> Result<(), Reason> {
        let client = &mut self.client;
        while !client.congested() {
            let step = client.step(rx)?;
            if let Step::Done(len) | Step::Data { len, .. } = step {
                self.origin.granted(&rx[..len]);
            }
            match step {
                Step::More => break,
                Step::Done(len) => rx.advance(len),
                Step::Data {
                    len,
                    slot,
                    start,
                    end,
                } if end - start >= SHARE_MIN => {
                    rx.advance(start);
                    let data = rx.split_to(end - start).freeze();
                    rx.advance(len - end);
                    client.deliver(slot, data);
                }
                Step::Data {
                    len,
                    slot,
                    start,
                    end,
                } => {
                    client.deliver_copy(slot, &rx[start..end]);
                    rx.advance(len);
                }
            }
        }
        Ok(())
    }

    fn run(&mut self) {
        if self.options & CROWDED != 0 {
            let lean = &self.client.crowd.lean;
            lean.set(!lean.get());
        }
        for request in &mut self.requests {
            if request.is_none() && self.client.has_room() {
                *request = Some(Request::open(
                    &mut self.client,
                    &mut self.origin,
                    self.options,
                ));
            }
        }
        for request in self.requests.iter().flatten().filter(|r| r.more) {
            request.waker.wake_by_ref();
        }
        loop {
            while self.turns() {}
            let (queued, heads) = (self.client.out.len(), self.origin.blocks.len());
            let most = OUT_FULL + REQUESTS * frame::MAX_FRAME + heads * 1024;
            assert!(queued <= most, "{queued} bytes queued with {heads} heads");
            if self.options & NOT_READING != 0 || self.client.out.is_empty() {
                break;
            }
            self.origin.read(&mut self.client);
        }
        for stream in &self.client.streams {
            let held = i64::from(stream.recv_unacked + stream.lent) + stream.recv.len() as i64;
            assert!(stream.id == 0 || stream.recv_window >= 0);
            assert!(stream.recv_window + held <= STREAM_WINDOW.into());
            let given_back = stream.recv_unacked < self.client.window / 2;
            assert!(stream.receiving != Receiving::Body || given_back);
        }
    }

    fn turns(&mut self) -> bool {
        let mut any = false;
        for place in &mut self.requests {
            if let Some(request) = place
                && request.woken.0.swap(false, Ordering::Relaxed)
            {
                any = true;
                if request.turn(&mut self.client, &mut self.origin) {
                    self.client.release(request.slot);
                    *place = None;
                }
            }
        }
        any
    }

    fn check_that_none_was_forgotten(&mut self) {
        let waits = |request: &&mut Request| !request.more && !request.gives_up;
        for request in self.requests.iter_mut().flatten().filter(waits) {
            let before = (request.body.len(), self.client.out.len());
            let over = request.turn(&mut self.client, &mut self.origin);
            let after = (request.body.len(), self.client.out.len());
            assert!(!over && before == after, "stream {} waits", request.id);
        }
    }
}

pub fn origin_input(data: &[u8]) {
    let Some((&options, mut data)) = data.split_first() else {
        return;
    };
    let mut proxy = Proxy {
        client: Client::new(MAX_HEAD, Rc::default(), Rc::default()),
        origin: Origin::new(),
        requests: [const { None }; REQUESTS],
        options,
    };
    let mut rx = BytesMut::new();
    if options & UNGREETED == 0 {
        let mut settings = Vec::new();
        frame::put_settings(&mut settings, &[]);
        rx.extend_from_slice(&settings);
        proxy.feed(&mut rx).expect("an origin's first frame");
        proxy.run();
    }
    let mut failed = None;
    while failed.is_none() && !data.is_empty() {
        let len = usize::from(data[0]).min(data.len() - 1);
        let (read, rest) = data[1..].split_at(len);
        data = rest;
        rx.extend_from_slice(read);
        failed = proxy.feed(&mut rx).err();
        if failed.is_none() {
            proxy.run();
        }
    }
    if failed.is_none() {
        proxy.check_that_none_was_forgotten();
    }
    proxy.client.close();
    if let Some(reason) = failed {
        proxy.client.say_goodbye(reason);
    }
    for mut request in std::mem::take(&mut proxy.requests).into_iter().flatten() {
        while !request.turn(&mut proxy.client, &mut proxy.origin) {
            assert!(request.more, "a request waits on a closed connection");
        }
        proxy.client.release(request.slot);
    }
    assert_eq!(proxy.client.streams(), 0);
    assert_eq!(proxy.client.crowd.open.get(), 0);
    proxy.origin.read(&mut proxy.client);
    assert!(proxy.origin.blocks.is_empty(), "every block was written");
}
