use super::super::tests::{data, frame, guarded, headers, settings, window_update};
use super::*;
use smallvec::SmallVec;

const OK: [(&str, &str); 1] = [(":status", "200")];

struct Origin {
    client: Client,
}

impl Origin {
    fn new() -> Origin {
        Origin {
            client: Client::new(16 * 1024, Rc::default(), Rc::default()),
        }
    }

    fn started(values: &[(u16, u32)]) -> Origin {
        let mut origin = Origin::new();
        origin.sends(&settings(values)).unwrap();
        origin.received();
        origin
    }

    fn sends(&mut self, mut bytes: &[u8]) -> Result<(), Reason> {
        while !bytes.is_empty() {
            let len = match self.client.step(bytes)? {
                Step::More => panic!("a frame is not whole"),
                Step::Done(len) => len,
                Step::Data {
                    len,
                    slot,
                    start,
                    end,
                } => {
                    self.client.deliver_copy(slot, &bytes[start..end]);
                    len
                }
            };
            bytes = &bytes[len..];
        }
        Ok(())
    }

    fn bytes(&mut self) -> Vec<u8> {
        let mut all = Vec::new();
        while !self.client.out.is_empty() {
            let mut slices = SmallVec::new();
            self.client.out.slices(&mut slices);
            let from = all.len();
            for slice in &slices {
                all.extend_from_slice(slice);
            }
            drop(slices);
            self.client.out.advance(all.len() - from);
            self.client.written();
        }
        all
    }

    fn received(&mut self) -> Vec<(Head, Vec<u8>)> {
        let bytes = self.bytes();
        frames(bytes.strip_prefix(frame::PREFACE).unwrap_or(&bytes))
    }

    fn open(&mut self, ends: bool) -> u32 {
        let mut lines = Vec::new();
        put_line(&mut lines, b":method", false, |out| {
            out.extend_from_slice(b"POST")
        });
        put_line(&mut lines, b":path", false, |out| {
            out.extend_from_slice(b"/")
        });
        let expect = Expect {
            max_head: 16 * 1024,
            max_fields: 100,
            early_hints: false,
            head_only: false,
        };
        self.client
            .open(false, &lines, ends, expect, ResponseHead::new(Status::OK))
    }

    fn sent(&mut self, slot: u32, body: &mut Bytes) -> usize {
        let before = body.len();
        let _ = self.client.poll_send(slot, body, Waker::noop());
        before - body.len()
    }

    fn answer(&mut self, slot: u32) -> Poll<Result<u16, Broken>> {
        self.client
            .poll_head(slot, Waker::noop())
            .map_ok(|answer| match answer {
                Answer::Final { head, .. } | Answer::EarlyHints(head) => head.status.code(),
            })
    }
}

fn frames(mut bytes: &[u8]) -> Vec<(Head, Vec<u8>)> {
    let mut frames = Vec::new();
    while let Some(head) = Head::parse(bytes) {
        let end = frame::HEADER_LEN + head.len;
        frames.push((head, bytes[frame::HEADER_LEN..end].to_vec()));
        bytes = &bytes[end..];
    }
    assert!(bytes.is_empty());
    frames
}

#[test]
fn a_connection_starts_with_the_preface_and_waits_for_settings() {
    let mut origin = Origin::new();
    let bytes = origin.bytes();
    let first = frames(bytes.strip_prefix(frame::PREFACE).unwrap());
    assert_eq!((first[0].0.kind, first[0].0.flags), (frame::SETTINGS, 0));
    assert!(!origin.client.has_room());
    assert!(origin.client.poll_started(Waker::noop()).is_pending());

    origin.sends(&settings(&[])).unwrap();
    assert_eq!(origin.client.poll_started(Waker::noop()), Poll::Ready(true));
    assert!(origin.client.has_room());
    let replies = origin.received();
    assert_eq!(replies.len(), 1);
    assert_eq!(
        (replies[0].0.kind, replies[0].0.flags),
        (frame::SETTINGS, frame::ACK)
    );

    for first in [
        frame(frame::PING, 0, 0, &[0; 8]),
        frame(frame::SETTINGS, frame::ACK, 0, &[]),
        frame(frame::GOAWAY, 0, 0, &[0; 8]),
    ] {
        assert_eq!(Origin::new().sends(&first), Err(Reason::Protocol));
    }
}

#[test]
fn streams_have_ascending_odd_ids() {
    let mut origin = Origin::started(&[]);
    let first = origin.open(true);
    origin.open(true);
    origin.client.release(first);
    origin.open(true);
    let opened: Vec<u32> = origin
        .received()
        .iter()
        .filter(|(head, _)| head.kind == frame::HEADERS)
        .map(|(head, _)| head.stream)
        .collect();
    assert_eq!(opened, [1, 3, 5]);
}

#[test]
fn requests_an_origin_does_not_read_are_queued_up_to_a_limit() {
    let mut origin = Origin::started(&[]);
    let mut last = None;
    while origin.client.has_room() {
        let slot = origin.open(true);
        if let Some(given_up) = last.replace(slot) {
            origin.client.release(given_up);
        }
        assert!(origin.client.out.len() < OUT_FULL + 1024);
    }
    assert!(origin.client.congested() && !origin.client.abandoned());
    origin.client.release(last.unwrap());
    assert!(origin.client.abandoned());

    origin.received();
    assert!(origin.client.has_room() && !origin.client.abandoned());
}

#[test]
fn an_origin_bounds_the_streams_open_at_once() {
    let mut origin = Origin::started(&[(frame::SETTINGS_MAX_CONCURRENT_STREAMS, 2)]);
    origin.open(true);
    assert!(origin.client.has_room());
    origin.open(true);
    assert!(!origin.client.has_room());
    origin.sends(&headers(1, &OK, true)).unwrap();
    assert!(origin.client.has_room());
}

#[test]
fn data_waits_for_both_windows() {
    let mut origin = Origin::started(&[(frame::SETTINGS_INITIAL_WINDOW_SIZE, 40_000)]);
    let (a, b) = (origin.open(false), origin.open(false));
    let mut to_a = Bytes::from(vec![b'a'; 100_000]);
    let mut to_b = to_a.clone();
    assert_eq!(origin.sent(a, &mut to_a), 40_000);
    assert_eq!(origin.sent(b, &mut to_b), 25_535);
    origin.received();

    origin.sends(&window_update(1, 10)).unwrap();
    assert_eq!(origin.sent(a, &mut to_a), 0);
    origin.sends(&window_update(0, 20_000)).unwrap();
    assert_eq!(origin.sent(b, &mut to_b), 40_000 - 25_535);
    assert_eq!(origin.sent(a, &mut to_a), 10);
    let data = origin.received();
    assert!(data.iter().all(|(head, _)| head.len <= frame::MAX_FRAME));
}

#[test]
fn a_window_can_become_negative() {
    let mut origin = Origin::started(&[(frame::SETTINGS_INITIAL_WINDOW_SIZE, 1_000)]);
    let slot = origin.open(false);
    let mut body = Bytes::from(vec![b'a'; 5_000]);
    assert_eq!(origin.sent(slot, &mut body), 1_000);
    origin
        .sends(&settings(&[(frame::SETTINGS_INITIAL_WINDOW_SIZE, 200)]))
        .unwrap();
    origin.sends(&window_update(1, 800)).unwrap();
    assert_eq!(origin.sent(slot, &mut body), 0);
    origin.sends(&window_update(1, 5)).unwrap();
    assert_eq!(origin.sent(slot, &mut body), 5);
}

#[test]
fn connection_errors() {
    let most = frame::MAX_STREAM_ID;
    let table: [(&str, Vec<u8>, Reason); 15] = [
        (
            "PUSH_PROMISE",
            frame(frame::PUSH_PROMISE, frame::END_HEADERS, 1, &[0, 0, 0, 2]),
            Reason::Protocol,
        ),
        (
            "a stream that never began",
            headers(3, &OK, true),
            Reason::Protocol,
        ),
        (
            "a stream of the origin's",
            data(2, 1, false),
            Reason::Protocol,
        ),
        (
            "HEADERS without a stream",
            headers(0, &OK, true),
            Reason::Protocol,
        ),
        (
            "a frame above the limit",
            vec![0x00, 0x40, 0x01, frame::DATA, 0, 0, 0, 0, 1],
            Reason::FrameSize,
        ),
        (
            "HPACK that cannot be decoded",
            frame(frame::HEADERS, frame::END_HEADERS, 1, &[0x80]),
            Reason::Compression,
        ),
        (
            "a field block cut by another frame",
            [frame(frame::HEADERS, 0, 1, &[0x88]), window_update(1, 1)].concat(),
            Reason::Protocol,
        ),
        (
            "CONTINUATION on its own",
            frame(frame::CONTINUATION, frame::END_HEADERS, 1, &[]),
            Reason::Protocol,
        ),
        (
            "ENABLE_PUSH from a server",
            settings(&[(frame::SETTINGS_ENABLE_PUSH, 1)]),
            Reason::Protocol,
        ),
        (
            "an initial window above the largest",
            settings(&[(frame::SETTINGS_INITIAL_WINDOW_SIZE, most + 1)]),
            Reason::FlowControl,
        ),
        (
            "a frame size below the smallest",
            settings(&[(frame::SETTINGS_MAX_FRAME_SIZE, 100)]),
            Reason::Protocol,
        ),
        (
            "a connection window above the largest",
            window_update(0, most),
            Reason::FlowControl,
        ),
        (
            "an empty connection window update",
            window_update(0, 0),
            Reason::Protocol,
        ),
        (
            "a short RST_STREAM",
            frame(frame::RST_STREAM, 0, 1, &[0; 3]),
            Reason::FrameSize,
        ),
        (
            "PING on a stream",
            frame(frame::PING, 0, 1, &[0; 8]),
            Reason::Protocol,
        ),
    ];
    for (what, bytes, reason) in table {
        let mut origin = Origin::started(&[]);
        origin.open(true);
        assert_eq!(origin.sends(&bytes), Err(reason), "{what}");
    }
}

#[test]
fn malformed_responses_are_stream_errors() {
    let table: [(&str, Vec<u8>); 15] = [
        (
            "a spelling of a framing field",
            headers(
                1,
                &[(":status", "200"), ("transfer_encoding", "chunked")],
                true,
            ),
        ),
        ("no status", headers(1, &[("a", "b")], true)),
        (
            "a status that is no number",
            headers(1, &[(":status", "2x0")], true),
        ),
        (
            "two statuses",
            headers(1, &[(":status", "200"), (":status", "200")], true),
        ),
        (
            "a status that is none and one that is",
            headers(1, &[(":status", "2x0"), (":status", "200")], true),
        ),
        (
            "a status after a field",
            headers(1, &[("a", "b"), (":status", "200")], true),
        ),
        (
            "a pseudo-header field of a request",
            headers(1, &[(":status", "200"), (":path", "/")], true),
        ),
        (
            "an uppercase name",
            headers(1, &[(":status", "200"), ("Name", "b")], true),
        ),
        (
            "a line break in a value",
            headers(1, &[(":status", "200"), ("a", "b\r\nc: d")], true),
        ),
        (
            "a connection-specific field",
            headers(1, &[(":status", "200"), ("connection", "close")], true),
        ),
        ("101", headers(1, &[(":status", "101")], false)),
        (
            "an interim response that ends the stream",
            headers(1, &[(":status", "103")], true),
        ),
        ("DATA before the head", data(1, 1, false)),
        (
            "two lengths",
            headers(
                1,
                &[
                    (":status", "200"),
                    ("content-length", "1"),
                    ("content-length", "2"),
                ],
                false,
            ),
        ),
        (
            "an end short of the length",
            headers(1, &[(":status", "200"), ("content-length", "1")], true),
        ),
    ];
    for (what, bytes) in table {
        let mut origin = Origin::started(&[]);
        let (bad, good) = (origin.open(true), origin.open(true));
        origin.received();
        origin.sends(&bytes).unwrap();
        assert_eq!(
            origin.answer(bad),
            Poll::Ready(Err(Broken::Malformed)),
            "{what}"
        );
        let replies = origin.received();
        assert_eq!(replies.len(), 1, "{what}");
        assert_eq!(
            (replies[0].0.kind, replies[0].0.stream),
            (frame::RST_STREAM, 1),
            "{what}"
        );
        origin.sends(&headers(3, &OK, true)).unwrap();
        assert_eq!(origin.answer(good), Poll::Ready(Ok(200)), "{what}");
    }
}

#[test]
fn a_body_has_the_declared_length() {
    for (len, ends) in [(4, false), (2, true)] {
        let mut origin = Origin::started(&[]);
        let slot = origin.open(true);
        let head = [(":status", "200"), ("content-length", "3")];
        origin.sends(&headers(1, &head, false)).unwrap();
        origin.sends(&data(1, len, ends)).unwrap();
        assert_eq!(
            origin.client.poll_data(slot, Waker::noop()),
            Poll::Ready(Err(Broken::Malformed))
        );
    }
}

fn updates(received: &[(Head, Vec<u8>)]) -> Vec<(u32, u32)> {
    let updates = received
        .iter()
        .filter(|(head, _)| head.kind == frame::WINDOW_UPDATE);
    updates
        .map(|(head, by)| (head.stream, frame::u32_at(by)))
        .collect()
}

fn full_frames(stream: u32, bytes: u32) -> Vec<u8> {
    data(stream, frame::MAX_FRAME, false).repeat(bytes as usize / frame::MAX_FRAME)
}

#[test]
fn an_origin_may_send_more_once_the_client_has_taken_what_came() {
    let mut origin = Origin::started(&[]);
    let slot = origin.open(true);
    origin.sends(&headers(1, &OK, false)).unwrap();
    origin.sends(&full_frames(1, STREAM_WINDOW / 2)).unwrap();
    origin.received();
    let Poll::Ready(Ok(Some(piece))) = origin.client.poll_data(slot, Waker::noop()) else {
        panic!("a piece");
    };
    assert_eq!(piece.len() as u32, STREAM_WINDOW / 2);
    assert_eq!(
        updates(&origin.received()),
        [],
        "the client is being sent it"
    );
    assert!(origin.client.poll_data(slot, Waker::noop()).is_pending());
    assert_eq!(updates(&origin.received()), [(1, STREAM_WINDOW / 2)]);
}

#[test]
fn a_crowd_has_smaller_windows_until_a_second_passes_without_one() {
    let mut origin = Origin::started(&[]);
    let told = |origin: &mut Origin| {
        let received = origin.received();
        let about = |(head, value): &(Head, Vec<u8>)| match head.kind {
            frame::SETTINGS => Some((0, frame::u32_at(&value[2..]))),
            frame::HEADERS => Some((head.stream, 0)),
            _ => None,
        };
        received.iter().filter_map(about).collect::<Vec<_>>()
    };
    let mut slots: Vec<_> = (0..CROWD).map(|_| origin.open(true)).collect();
    assert_eq!(told(&mut origin).len(), CROWD, "no word of a window");
    slots.push(origin.open(true));
    let id = 2 * CROWD as u32 + 1;
    let expected = [(0, LEAN_WINDOW), (id, 0)];
    assert_eq!(told(&mut origin), expected, "before the request");

    for slot in slots.drain(1..) {
        origin.client.release(slot);
    }
    origin.received();
    origin.client.crowd.tick();
    origin.open(true);
    assert_eq!(told(&mut origin), [(id + 2, 0)], "there was a crowd");
    origin.client.crowd.tick();
    origin.open(true);
    assert_eq!(told(&mut origin), [(0, STREAM_WINDOW), (id + 4, 0)]);
}

#[test]
fn a_download_that_waits_goes_on_when_its_window_shrinks() {
    let mut origin = Origin::started(&[]);
    let slot = origin.open(true);
    origin.sends(&headers(1, &OK, false)).unwrap();
    origin.sends(&full_frames(1, LEAN_WINDOW)).unwrap();
    while origin.client.poll_data(slot, Waker::noop()).is_ready() {}
    assert_eq!(updates(&origin.received()), [], "little of its window");
    origin.client.crowd.lean.set(true);
    origin.open(true);
    let all = [(1, LEAN_WINDOW)];
    assert_eq!(updates(&origin.received()), all, "all of a small one");
}

#[test]
fn a_reset_after_the_whole_response_only_stops_the_request() {
    let mut origin = Origin::started(&[]);
    let slot = origin.open(false);
    let no_error = frame(frame::RST_STREAM, 0, 1, &0u32.to_be_bytes());
    let response = [headers(1, &OK, false), data(1, 5, true), no_error].concat();
    origin.sends(&response).unwrap();
    assert_eq!(origin.answer(slot), Poll::Ready(Ok(200)));
    assert_eq!(
        origin.client.poll_data(slot, Waker::noop()),
        Poll::Ready(Ok(Some(Bytes::from_static(b"ddddd"))))
    );
    assert_eq!(
        origin.client.poll_data(slot, Waker::noop()),
        Poll::Ready(Ok(None))
    );
    let mut body = Bytes::from_static(b"more");
    assert_eq!(
        origin.client.poll_send(slot, &mut body, Waker::noop()),
        Poll::Ready(false)
    );
}

#[test]
fn a_goaway_and_a_refusal_name_the_unprocessed_requests() {
    let mut origin = Origin::started(&[]);
    let slots = [(); 3].map(|()| origin.open(true));
    let refused = (Reason::RefusedStream as u32).to_be_bytes();
    origin
        .sends(&frame(frame::RST_STREAM, 0, 1, &refused))
        .unwrap();
    origin
        .sends(&frame(frame::GOAWAY, 0, 0, &[0, 0, 0, 3, 0, 0, 0, 0]))
        .unwrap();
    assert!(!origin.client.has_room());
    assert_eq!(
        origin.answer(slots[0]),
        Poll::Ready(Err(Broken::Unprocessed))
    );
    assert_eq!(origin.answer(slots[1]), Poll::Pending);
    assert_eq!(
        origin.answer(slots[2]),
        Poll::Ready(Err(Broken::Unprocessed))
    );
    assert!(!origin.client.finished());
    origin.sends(&headers(3, &OK, true)).unwrap();
    assert_eq!(origin.answer(slots[1]), Poll::Ready(Ok(200)));
    assert!(origin.client.finished());
}

#[test]
fn a_field_that_no_table_may_hold_stays_out_of_them() {
    let mut origin = Origin::started(&[]);
    let expect = Expect {
        max_head: 1024,
        max_fields: 10,
        early_hints: false,
        head_only: false,
    };
    let mut lines = Vec::new();
    for (name, guarded) in [("x-key", true), ("x-open", false)] {
        put_line(&mut lines, name.as_bytes(), guarded, |out| {
            out.extend_from_slice(b"value")
        });
    }
    let mut decoder = Decoder::new();
    let mut marks = |block: &[u8]| {
        let mut marks = Vec::new();
        let decoded = decoder.decode_forms(block, |name, _, form| {
            if name.starts_with(b"x-") {
                marks.push(matches!(form, Form::NeverIndexed));
            }
        });
        decoded.unwrap();
        marks
    };
    let fields = |begin: &[u8]| [begin, &guarded(&[("x-key", "value")])].concat();
    let ends = frame::END_HEADERS | frame::END_STREAM;
    for id in [1, 3, 5] {
        let blank = ResponseHead::new(Status::OK);
        let slot = origin.client.open(false, &lines, false, expect, blank);
        let head = frame(frame::HEADERS, frame::END_HEADERS, id, &fields(&[0x88]));
        origin.sends(&head).unwrap();
        origin
            .sends(&frame(frame::HEADERS, ends, id, &fields(&[])))
            .unwrap();
        let Poll::Ready(Ok(Answer::Final { head, .. })) =
            origin.client.poll_head(slot, Waker::noop())
        else {
            panic!("a response");
        };
        assert!(head.fields.live_guarded().all(|(.., guarded)| guarded));
        let trailers = origin.client.take_trailers(slot).unwrap();
        origin.client.finish(slot, Some(&trailers));
        let sent = origin.received();
        assert_eq!(marks(&sent[0].1), [true, false], "request {id}");
        assert_eq!(marks(&sent[1].1), [true], "trailers {id}");
    }
}

#[test]
fn a_response_has_no_more_trailers_than_header_fields() {
    let expect = Expect {
        max_head: 1024,
        max_fields: 3,
        early_hints: false,
        head_only: false,
    };
    let trailers: Vec<_> = ["a", "b", "c", "d"].map(|name| (name, "1")).into();
    let mut origin = Origin::started(&[]);
    for (id, sent, kept) in [(1, &trailers[..3], Some(3)), (3, &trailers[..], None)] {
        let blank = ResponseHead::new(Status::OK);
        let slot = origin.client.open(false, &[], true, expect, blank);
        origin.sends(&headers(id, &OK, false)).unwrap();
        origin.sends(&headers(id, sent, true)).unwrap();
        let end = match kept {
            Some(_) => Ok(None),
            None => Err(Broken::Malformed),
        };
        assert_eq!(
            origin.client.poll_data(slot, Waker::noop()),
            Poll::Ready(end)
        );
        let fields = origin.client.take_trailers(slot);
        assert_eq!(fields.map(|fields| fields.live().count()), kept);
    }
}

mod any_origin {
    use super::super::super::tests::{block, rst_stream};
    use super::super::harness;
    use super::{data, frame, settings, window_update};
    use proptest::prelude::*;

    fn a_frame() -> impl Strategy<Value = Vec<u8>> {
        let stream = prop_oneof![60 => (0u32..4).prop_map(|n| 2 * n + 1), 1 => 0u32..20];
        let block = prop_oneof![
            4 => Just(block(&[(":status", "200")])),
            1 => Just(block(&[(":status", "200"), ("content-length", "900")])),
            1 => Just(block(&[(":status", "204")])),
            1 => Just(block(&[(":status", "103"), ("link", "</a>")])),
            2 => Just(block(&[("x-end", "yes")])),
            2 => (3usize..7).prop_map(|n| block(&vec![("x-end", "yes"); n])),
            1 => proptest::collection::vec(any::<u8>(), 0..24),
        ];
        let increment = prop_oneof![Just(1u32), Just(70_000), Just(1 << 20)];
        let window = prop_oneof![Just(0u32), Just(1), Just(65_535), Just(1 << 20)];
        prop_oneof![
            6 => (stream.clone(), block, any::<bool>()).prop_map(|(stream, block, end)| {
                let ends = if end { frame::END_STREAM } else { 0 };
                frame(frame::HEADERS, frame::END_HEADERS | ends, stream, &block)
            }),
            6 => (stream.clone(), 0usize..4, any::<bool>())
                .prop_map(|(stream, len, end)| data(stream, len * 300, end)),
            2 => (stream.clone(), increment.clone()).prop_map(|(on, by)| window_update(on, by)),
            2 => increment.prop_map(|by| window_update(0, by)),
            1 => stream.clone().prop_map(rst_stream),
            1 => window.prop_map(|size| settings(&[(4, size)])),
            1 => (0u32..5).prop_map(|streams| settings(&[(3, streams)])),
            1 => (0u32..5000).prop_map(|size| settings(&[(1, size)])),
            1 => stream.prop_map(|last| {
                frame(frame::GOAWAY, 0, 0, &[last.to_be_bytes(), [0; 4]].concat())
            }),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1000))]

        #[test]
        fn frames_in_any_order_leave_no_request_waiting_and_none_past_its_limits(
            frames in proptest::collection::vec(a_frame(), 0..40),
            cut in 1usize..200,
            options in 0u8..64,
        ) {
            let mut input = vec![options];
            for read in frames.concat().chunks(cut) {
                input.push(read.len() as u8);
                input.extend_from_slice(read);
            }
            harness::origin_input(&input);
        }
    }
}
