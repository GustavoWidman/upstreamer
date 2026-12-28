//! The properties that hold for every request, response, 304 and clock, for the fuzz target
//! and the property tests.

use super::*;
use crate::files::negotiate::pick_encoding;
use crate::msg::{Version, is_tchar};

/// The statuses an input picks from: the stored ones, and some of each kind that is not.
const STATUSES: [u16; 24] = [
    200, 200, 200, 200, 203, 204, 206, 300, 301, 302, 303, 304, 307, 308, 401, 404, 405, 410, 412,
    414, 416, 500, 501, 503,
];

const METHODS: [&[u8]; 4] = [b"GET", b"GET", b"HEAD", b"POST"];

/// Bytes before the text of an input: the options, the status, the method, the config's three
/// times, and the clocks.
pub const PREFIX: usize = 18;

/// One response to one request, a second request, and a 304, at some time.
///
/// Byte 0 holds options, byte 1 the status, byte 2 the method; bytes 3 to 5 are the config's
/// lifetime, `staleWhileRevalidate` and `staleIfError` in units of 20 s; then little-endian,
/// an `i32` of seconds from 2024 to the receipt of the response, a `u16` from the request to
/// it, and an `i32` and a `u16` from it to two later looks at the clock. The rest is field
/// lines in four blocks with a line `--` between them: the response's, the request's, the
/// second request's and the 304's.
pub fn input(data: &[u8]) {
    let Some((prefix, text)) = data.split_first_chunk::<PREFIX>() else {
        return;
    };
    let options = prefix[0];
    let time = |at: usize| i64::from(i32::from_le_bytes(prefix[at..at + 4].try_into().unwrap()));
    let short = |at: usize| i64::from(u16::from_le_bytes([prefix[at], prefix[at + 1]]));
    let received = match options & 0x80 {
        0 => 1_704_067_200 + time(6),
        // The ends of the range, which no arithmetic may leave.
        _ => i64::MAX.wrapping_add(time(6)),
    };
    let delay = short(10);
    let arrival = Arrival {
        requested: received.saturating_sub(delay),
        received,
        // The clock's second changes as often as a second passes, or once more.
        delay: (delay - i64::from(options >> 6 & 1)).max(0) as u32,
        until_close: options & 1 != 0,
    };
    let units = |at: usize| u32::from(prefix[at]) * 20;
    let defaults = Defaults {
        ttl: (options & 2 != 0).then(|| units(3)),
        stale_while_revalidate: units(4),
        stale_if_error: units(5),
    };
    let first = received.saturating_add(time(12));
    let nows = [first, first.saturating_add(short(16))];

    let mut blocks = text.split(|&b| b == b'\n').collect::<Vec<_>>();
    let mut block = || -> Fields {
        let end = blocks.iter().position(|line| line == b"--");
        let rest = blocks.split_off(end.map_or(blocks.len(), |at| at + 1));
        let lines = std::mem::replace(&mut blocks, rest);
        let mut fields = Fields::default();
        for line in &lines[..end.unwrap_or(lines.len())] {
            push_line(&mut fields, line);
        }
        fields
    };
    let mut response = ResponseHead::new(Status::OK);
    response.status = Status::new(STATUSES[usize::from(prefix[1]) % STATUSES.len()]).unwrap();
    response.fields = block();
    let method = METHODS[usize::from(prefix[2]) % METHODS.len()];
    let mut requests = [RequestHead::new(), RequestHead::new()];
    for request in &mut requests {
        request.set_line(method, b"/", Version::Http11).unwrap();
        let fields = block();
        for (name, value, _) in fields.live() {
            request.push_field(name, value);
        }
    }
    let mut not_modified = ResponseHead::new(Status::NOT_MODIFIED);
    not_modified.fields = block();

    let asked = check_class(&requests[0], options & 4 != 0);
    check_storable(asked, &response, &defaults, arrival, nows);
    check_freshen(asked, &response, &not_modified, &defaults, arrival, nows);
    check_vary(&response.fields, &requests);
    for request in &requests {
        check_accept_encoding(&request.fields);
    }
}

/// Adds a field line that a parser of messages would accept.
fn push_line(fields: &mut Fields, line: &[u8]) {
    let Some(colon) = line.iter().position(|&b| b == b':') else {
        return;
    };
    let (name, value) = (&line[..colon], &line[colon + 1..]);
    let field_byte = |b: &u8| *b == b'\t' || (*b >= 0x20 && *b != 0x7f);
    if !name.is_empty() && name.iter().all(|&b| is_tchar(b)) && value.iter().all(field_byte) {
        fields.push(name, value);
    }
}

fn check_class(request: &RequestHead, has_body: bool) -> Asked {
    let class = classify(request, has_body);
    let any = Asked {
        store: true,
        range: false,
        authorization: false,
        cookie: false,
    };
    let Class::Handled(asked) = class else {
        return any;
    };
    assert!(!has_body && matches!(request.method, Method::Get | Method::Head));
    if asked.store {
        assert!(request.method == Method::Get, "only a GET is stored");
        assert!(!lists(&request.fields, b"no-store"));
    }
    assert_eq!(asked.cookie, request.fields.get(Known::Cookie).is_some());
    asked
}

/// Whether Cache-Control plainly lists `directive`: no quote is there to hide it.
fn lists(fields: &Fields, directive: &[u8]) -> bool {
    let mut lines = fields.values_known(Known::CacheControl);
    let plain = !lines.any(|line| line.contains(&b'"'));
    plain
        && fields
            .values_known(Known::CacheControl)
            .flat_map(|line| line.split(|&b| b == b','))
            .filter_map(|member| member.split(|&b| b == b'=').next())
            .any(|name| name.trim_ascii().eq_ignore_ascii_case(directive))
}

fn check_storable(
    asked: Asked,
    head: &ResponseHead,
    defaults: &Defaults,
    arrival: Arrival,
    [now, later]: [i64; 2],
) {
    let answer = storable(asked, head, defaults, arrival);
    let turned = storable(asked, &turned(head), defaults, arrival);
    assert_eq!(answer, turned, "the order or the case of the fields counts");
    let refused = lists(&head.fields, b"no-store")
        || lists(&head.fields, b"private")
        || other(&head.fields, b"set-cookie").next().is_some()
        || arrival.until_close;
    if refused {
        assert_eq!(answer, Storable::No { for_everyone: true });
    }
    let Storable::Yes(fresh) = answer else {
        return;
    };
    assert!(asked.store && (fresh.authorized || !asked.authorization));
    if asked.cookie {
        // The origin gave it a time, or a tag to ask about.
        let timed = fresh.lifetime > 0 && !fresh.validate;
        assert!(timed || head.fields.get(Known::ETag).is_some());
    }
    let none = Defaults {
        ttl: None,
        ..*defaults
    };
    if let Storable::No { .. } = storable(asked, head, &none, arrival) {
        // Stored by the config's lifetime alone.
        assert!(!asked.cookie, "stored for a request with a cookie");
        let cookie = Asked {
            cookie: true,
            ..asked
        };
        assert!(!fresh.shared_with(cookie), "answers one with a cookie");
    }
    let ages = [now, later].map(|now| fresh.age(now));
    assert!(fresh.initial_age <= ages[0], "younger than it came");
    assert!(ages[0] <= ages[1] && ages[1] <= FOREVER, "{ages:?}");
    let states = [arrival.received, now, later].map(|now| fresh.state(now));
    assert!(states[0] <= states[1], "fresher than it came");
    if now >= arrival.received {
        assert!(states[1] <= states[2], "fresher with time: {states:?}");
    }
    for (now, state) in [(now, states[1]), (later, states[2])] {
        if state == State::Fresh {
            assert!(fresh.ttl(now) > 0 && !lists(&head.fields, b"no-cache"));
        }
        let mut line = Vec::new();
        let ttl = fresh.ttl(now);
        CacheStatus::Hit { ttl }.write(&mut line);
        assert_eq!(line, format!("upstreamer; hit; ttl={ttl}").as_bytes());
    }
    let never_stale = [&b"must-revalidate"[..], b"proxy-revalidate"];
    if never_stale.iter().any(|d| lists(&head.fields, d)) {
        assert_eq!((fresh.stale_while_revalidate, fresh.stale_if_error), (0, 0));
    }
}

/// `head` with its names in the opposite order, and in the other case as the values that are
/// case-insensitive are. Each letter changes its case, so that values that differ still do: a
/// field that is no list counts only when its lines are the same. Lines of one name keep their
/// order, which has a meaning (RFC 9110 §5.3).
fn turned(head: &ResponseHead) -> ResponseHead {
    let other_case = |b: &u8| match b.is_ascii_lowercase() {
        true => b.to_ascii_uppercase(),
        false => b.to_ascii_lowercase(),
    };
    let mut names = Vec::new();
    for (name, _, _) in head.fields.live() {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    let mut out = ResponseHead::new(head.status);
    for name in names.into_iter().rev() {
        for (_, value, tag) in head.fields.live().filter(|&(n, _, _)| n == name) {
            let any_case = matches!(
                tag,
                Known::CacheControl | Known::Vary | Known::Date | Known::ContentType
            ) || name == b"expires";
            let value = match any_case {
                true => value.iter().map(other_case).collect(),
                false => value.to_vec(),
            };
            out.fields.push(&name.to_ascii_uppercase(), &value);
        }
    }
    out
}

type Lines = Vec<(Vec<u8>, Vec<u8>)>;

fn lines(head: &ResponseHead) -> Lines {
    let live = head.fields.live();
    live.map(|(name, value, _)| (name.to_vec(), value.to_vec()))
        .collect()
}

fn check_freshen(
    asked: Asked,
    stored: &ResponseHead,
    not_modified: &ResponseHead,
    defaults: &Defaults,
    arrival: Arrival,
    nows: [i64; 2],
) {
    let before = lines(stored);
    let mut merged = ResponseHead::new(stored.status);
    for (name, value) in &before {
        merged.fields.push(name, value);
    }
    if !freshen(&mut merged, not_modified, arrival.received) {
        assert_eq!(lines(&merged), before, "a 304 for another response");
        return;
    }
    let once = lines(&merged);
    let of = |lines: &Lines, name: &[u8]| -> Vec<Vec<u8>> {
        let same = lines.iter().filter(|(n, _)| n == name);
        same.map(|(_, value)| value.clone()).collect()
    };
    for name in [
        &b"content-length"[..],
        b"content-encoding",
        b"etag",
        b"content-range",
        b"transfer-encoding",
        b"connection",
    ] {
        assert_eq!(of(&once, name), of(&before, name), "a 304 changed the body");
    }
    assert!(freshen(&mut merged, not_modified, arrival.received));
    assert_eq!(lines(&merged), once, "merging again changed the head");
    if other(&not_modified.fields, b"set-cookie").next().is_some()
        && !not_modified
            .fields
            .has_token(Known::Connection, b"set-cookie")
    {
        assert_eq!(
            storable(asked, &merged, defaults, arrival),
            Storable::No { for_everyone: true }
        );
    }
    check_storable(asked, &merged, defaults, arrival, nows);
}

fn check_vary(response: &Fields, requests: &[RequestHead; 2]) {
    let Some(vary) = Vary::of(response) else {
        return;
    };
    let values = requests.each_ref().map(|request| {
        let mut out = Vec::new();
        vary.write(&request.fields, &mut out);
        assert!(Vary::matches(&out, &request.fields), "not even itself");
        out
    });
    for (request, other) in [(0, 1), (1, 0)] {
        assert_eq!(
            Vary::matches(&values[other], &requests[request].fields),
            values[0] == values[1]
        );
    }
    if response.get(Known::ContentEncoding).is_some() && values[0] == values[1] {
        let codings = requests
            .each_ref()
            .map(|request| AcceptEncoding::of(&request.fields));
        assert_eq!(codings[0], codings[1], "encoded for one of them only");
    }
    // Bytes that were not written as values match or do not, without a panic.
    if let Some(cut) = values[0].len().checked_sub(1) {
        assert!(!Vary::matches(&values[0][..cut], &requests[0].fields));
    }
}

fn check_accept_encoding(request: &Fields) {
    let Some(reduced) = AcceptEncoding::of(request) else {
        assert!(request.get(Known::AcceptEncoding).is_none());
        return;
    };
    let mut again = Fields::default();
    again.push(b"accept-encoding", reduced.value());
    assert_eq!(AcceptEncoding::of(&again), Some(reduced), "reduced twice");
    // The proxy's own choice among its codings is possible with both or neither.
    let list = request
        .values_known(Known::AcceptEncoding)
        .collect::<Vec<_>>()
        .join(&b","[..]);
    for coding in [Encoding::Br, Encoding::Zstd, Encoding::Gzip] {
        let pick = |accept: &[u8]| pick_encoding(Some(accept), &[coding], |_| true);
        assert_eq!(pick(&list), pick(reduced.value()), "{coding:?}");
    }
}
