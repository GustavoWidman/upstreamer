use super::*;
use crate::msg::Version;

/// Sun, 06 Nov 1994 08:49:37 GMT.
const DATE: i64 = 784_111_777;
const DATE_LINE: &str = "Date: Sun, 06 Nov 1994 08:49:37 GMT";
const MODIFIED: &str = "Last-Modified: Sun, 06 Nov 1994 07:00:00 GMT";

const GET: Asked = Asked {
    store: true,
    range: false,
    authorization: false,
    cookie: false,
};
const WITH_AUTHORIZATION: Asked = Asked {
    authorization: true,
    ..GET
};
const WITH_COOKIE: Asked = Asked {
    cookie: true,
    ..GET
};
const NO_DEFAULTS: Defaults = Defaults {
    ttl: None,
    stale_while_revalidate: 0,
    stale_if_error: 0,
};
const DEFAULTS: Defaults = Defaults {
    ttl: Some(600),
    stale_while_revalidate: 30,
    stale_if_error: 3600,
};
const AT_ONCE: Arrival = Arrival {
    requested: DATE,
    received: DATE,
    delay: 0,
    until_close: false,
};

type Lines = &'static [&'static str];

fn fields(lines: &[&str]) -> Fields {
    let mut fields = Fields::default();
    for line in lines {
        let (name, value) = line.split_once(':').expect("a field line");
        fields.push(name.as_bytes(), value.as_bytes());
    }
    fields
}

fn head(status: u16, lines: &[&str]) -> ResponseHead {
    let mut head = ResponseHead::new(Status::new(status).unwrap());
    head.fields = fields(lines);
    head
}

fn request(method: &str, lines: &[&str]) -> RequestHead {
    let mut head = RequestHead::new();
    head.set_line(method.as_bytes(), b"/", Version::Http11)
        .unwrap();
    for line in lines {
        let (name, value) = line.split_once(':').expect("a field line");
        head.push_field(name.as_bytes(), value.as_bytes());
    }
    head
}

fn freshness(answer: Storable) -> Freshness {
    match answer {
        Storable::Yes(freshness) => freshness,
        no => panic!("{no:?}"),
    }
}

const NEVER: Storable = Storable::No { for_everyone: true };
const NOT_FOR_THIS_REQUEST: Storable = Storable::No {
    for_everyone: false,
};

/// The live lines of a head, in order.
fn shown(head: &ResponseHead) -> Vec<String> {
    let text = |v: &[u8]| String::from_utf8(v.to_vec()).unwrap();
    head.fields
        .live()
        .map(|(name, value, _)| format!("{}: {}", text(name), text(value)))
        .collect()
}

#[test]
fn requests_by_what_the_cache_does_with_them() {
    let handled = |store, authorization| {
        Class::Handled(Asked {
            store,
            range: false,
            authorization,
            cookie: false,
        })
    };
    let with_range = |store| {
        Class::Handled(Asked {
            range: true,
            store,
            ..GET
        })
    };
    let with_cookie = Class::Handled(WITH_COOKIE);
    let bypass = Class::NotHandled(Forwarded::Bypass);
    let method = Class::NotHandled(Forwarded::Method);
    let rows: &[(&str, &str, &[&str], Class)] = &[
        (
            "9111 3 a plain GET",
            "GET",
            &["Accept: */*"],
            handled(true, false),
        ),
        (
            "9111 4 HEAD is answered, not stored",
            "HEAD",
            &[],
            handled(false, false),
        ),
        ("a client's cookie", "GET", &["Cookie: a=b"], with_cookie),
        ("9111 4 POST is written through", "POST", &[], method),
        ("9111 3 OPTIONS is not understood", "OPTIONS", &[], method),
        ("9110 9.1 methods are case-sensitive", "get", &[], method),
        (
            "9111 5.2.1.5 no-store",
            "GET",
            &["Cache-Control: No-Store"],
            handled(false, false),
        ),
        (
            "9111 5.2.1.5 no-store on a second line",
            "GET",
            &["Cache-Control: max-age=0", "Cache-Control: no-store"],
            handled(false, false),
        ),
        (
            "9111 5.2.1.4 no-cache is advisory",
            "GET",
            &["Cache-Control: no-cache"],
            handled(true, false),
        ),
        (
            "9111 5.2.1.1 max-age is advisory",
            "GET",
            &["Cache-Control: max-age=0"],
            handled(true, false),
        ),
        (
            "9111 3.3 a range is for the step to say",
            "GET",
            &["Range: bytes=0-1"],
            with_range(true),
        ),
        (
            "9111 5.2.1.5 no-store with a range",
            "GET",
            &["Range: bytes=0-1", "Cache-Control: no-store"],
            with_range(false),
        ),
        (
            "9110 14.2 a range is only for GET",
            "HEAD",
            &["Range: bytes=0-1"],
            handled(false, false),
        ),
        (
            "9111 3.5 Authorization",
            "GET",
            &["Authorization: Basic eA=="],
            handled(true, true),
        ),
        (
            "9111 4.3.2 If-None-Match is for a cache",
            "GET",
            &["If-None-Match: \"a\""],
            handled(true, false),
        ),
        (
            "9111 4.3.2 If-Match is for the origin",
            "GET",
            &["If-Match: \"a\""],
            bypass,
        ),
        (
            "9111 4.3.2 If-Unmodified-Since is for the origin",
            "GET",
            &["If-Unmodified-Since: x"],
            bypass,
        ),
        (
            "9110 7.8 an upgrade",
            "GET",
            &["Connection: upgrade", "Upgrade: websocket"],
            bypass,
        ),
    ];
    for (rule, method, lines, class) in rows {
        assert_eq!(classify(&request(method, lines), false), *class, "{rule}");
    }
    assert_eq!(classify(&request("GET", &[]), true), bypass, "content");
}

#[test]
fn responses_that_are_not_stored() {
    const FRESH: &str = "Cache-Control: max-age=60";
    let rows: &[(&str, u16, &[&str], Storable)] = &[
        (
            "9111 5.2.2.5 no-store",
            200,
            &["Cache-Control: max-age=60, no-store"],
            NEVER,
        ),
        (
            "9111 5.2.2.5 no-store, in any case, on a second line",
            200,
            &[FRESH, "Cache-Control: NO-STORE"],
            NEVER,
        ),
        (
            "9111 5.2.2.3 must-understand does not lift no-store",
            200,
            &["Cache-Control: must-understand, no-store, max-age=60"],
            NEVER,
        ),
        (
            "9111 5.2.2.7 private",
            200,
            &["Cache-Control: private, max-age=60"],
            NEVER,
        ),
        (
            "9111 5.2.2.7 private for a field",
            200,
            &["Cache-Control: private=\"x-a, x-b\", max-age=60"],
            NEVER,
        ),
        (
            "9111 4.2.1 private wins over public",
            200,
            &["Cache-Control: public, private, max-age=60"],
            NEVER,
        ),
        ("9111 3 no freshness", 200, &["ETag: \"a\""], NEVER),
        ("9111 4.1 Vary: *", 200, &[FRESH, "Vary: *"], NEVER),
        (
            "9111 4.1 a * among names",
            200,
            &[FRESH, "Vary: accept", "Vary: origin, *"],
            NEVER,
        ),
        (
            "9111 4.1 a Vary that names nothing",
            200,
            &[FRESH, "Vary: a b"],
            NEVER,
        ),
        (
            "a cookie is for one client",
            200,
            &[FRESH, "Set-Cookie: a=1"],
            NEVER,
        ),
        (
            "a stream of events has no end",
            200,
            &[FRESH, "Content-Type: Text/Event-Stream; charset=utf-8"],
            NEVER,
        ),
        (
            "9111 4.2 stale on arrival, nothing to validate with",
            200,
            &["Cache-Control: max-age=0"],
            NEVER,
        ),
        (
            "9111 4.2.3 older than its lifetime, nothing to validate with",
            200,
            &[FRESH, "Age: 60"],
            NEVER,
        ),
        (
            "9111 5.2.2.4 no-cache, nothing to validate with",
            200,
            &["Cache-Control: no-cache, max-age=60"],
            NEVER,
        ),
        (
            "9110 8.8.3 an invalid ETag validates nothing",
            200,
            &["Cache-Control: no-cache", "ETag: a"],
            NEVER,
        ),
        (
            "9110 15.4.5 a 304 cannot confirm a 404",
            404,
            &["Cache-Control: no-cache", "ETag: \"a\""],
            NEVER,
        ),
        ("9111 3 a status that is not stored", 500, &[FRESH], NEVER),
        ("9111 3 303", 303, &[FRESH], NEVER),
        (
            "9111 3.3 206 answers a range",
            206,
            &[FRESH],
            NOT_FOR_THIS_REQUEST,
        ),
        (
            "9111 3 304 answers a condition",
            304,
            &[FRESH],
            NOT_FOR_THIS_REQUEST,
        ),
        (
            "9110 15.5.17 416 answers a range",
            416,
            &[FRESH],
            NOT_FOR_THIS_REQUEST,
        ),
        (
            "9111 5.2.2.7 private, whatever the status",
            206,
            &["Cache-Control: private"],
            NEVER,
        ),
    ];
    for (rule, status, lines, answer) in rows {
        let head = head(*status, lines);
        assert_eq!(
            storable(GET, &head, &NO_DEFAULTS, AT_ONCE),
            *answer,
            "{rule}"
        );
    }
    let until_close = Arrival {
        until_close: true,
        ..AT_ONCE
    };
    let fresh = head(200, &[FRESH]);
    assert_eq!(storable(GET, &fresh, &NO_DEFAULTS, until_close), NEVER);
    let asked = Asked {
        store: false,
        ..GET
    };
    assert_eq!(
        storable(asked, &fresh, &NO_DEFAULTS, AT_ONCE),
        NOT_FOR_THIS_REQUEST,
        "9111 5.2.1.5 the request forbids it"
    );
    let private = head(200, &["Cache-Control: private"]);
    assert_eq!(storable(asked, &private, &NO_DEFAULTS, AT_ONCE), NEVER);
}

#[test]
fn every_stored_status_is_stored_with_explicit_freshness() {
    for code in 100..600 {
        let head = head(code, &["Cache-Control: max-age=60"]);
        let answer = storable(GET, &head, &NO_DEFAULTS, AT_ONCE);
        let stored = [
            200, 203, 204, 300, 301, 302, 307, 308, 404, 405, 410, 414, 501,
        ];
        assert_eq!(
            matches!(answer, Storable::Yes(_)),
            stored.contains(&code),
            "{code}"
        );
    }
}

/// Every row has a validator, so that none is refused for being stale: `None` is a response
/// that is never used without validation.
#[test]
fn freshness_lifetimes() {
    const EXPIRES: &str = "Expires: Sun, 06 Nov 1994 08:50:37 GMT";
    let rows: &[(&str, &[&str], Option<u32>)] = &[
        ("9111 4.2.1 max-age", &["Cache-Control: max-age=5"], Some(5)),
        (
            "9111 4.2.1 s-maxage before max-age",
            &["Cache-Control: max-age=5, s-maxage=7"],
            Some(7),
        ),
        (
            "9111 4.2.1 max-age before Expires",
            &["Cache-Control: max-age=5", EXPIRES],
            Some(5),
        ),
        (
            "9111 4.2.1 Expires less Date",
            &[EXPIRES, "Date: Sun, 06 Nov 1994 08:49:07 GMT"],
            Some(90),
        ),
        (
            "9111 4.2.1 Expires without Date, less the receipt",
            &[EXPIRES],
            Some(60),
        ),
        (
            "9111 4.2 dates in any case",
            &["Expires: SUN, 06 nov 1994 08:50:37 gmt"],
            Some(60),
        ),
        (
            "9111 4.2 a date with another zone is invalid",
            &["Expires: Sun, 06 Nov 1994 08:50:37 EST"],
            None,
        ),
        (
            "9110 5.6.7 an RFC 850 date by the clock given",
            &["Expires: Sunday, 06-Nov-94 08:50:37 GMT"],
            Some(60),
        ),
        (
            "9110 5.6.7 an asctime date",
            &["Expires: Sun Nov  6 08:50:37 1994"],
            Some(60),
        ),
        ("9111 5.3 Expires: 0 is in the past", &["Expires: 0"], None),
        (
            "9111 5.3 Expires in the past",
            &["Expires: Sun, 06 Nov 1994 08:00:00 GMT"],
            Some(0),
        ),
        (
            "9111 4.2.1 two Expires that differ",
            &[EXPIRES, "Expires: Sun, 06 Nov 1994 09:50:37 GMT"],
            None,
        ),
        (
            "9111 4.2.1 Expires with an invalid Date",
            &[EXPIRES, "Date: today"],
            None,
        ),
        (
            "9111 4.2.1 the same max-age twice",
            &["Cache-Control: max-age=5", "Cache-Control: max-age=5"],
            Some(5),
        ),
        (
            "9111 4.2.1 two max-age that differ",
            &["Cache-Control: max-age=5, max-age=6, max-age=5"],
            None,
        ),
        (
            "9111 4.2.1 max-age with no number",
            &["Cache-Control: max-age=soon"],
            None,
        ),
        (
            "9111 4.2.1 max-age below zero",
            &["Cache-Control: max-age=-1"],
            None,
        ),
        (
            "9111 4.2.1 max-age with a fraction",
            &["Cache-Control: max-age=1.5"],
            None,
        ),
        (
            "9111 4.2.1 max-age without a value",
            &["Cache-Control: max-age"],
            None,
        ),
        (
            "9111 4.2.1 an invalid s-maxage does not fall back",
            &["Cache-Control: s-maxage=x, max-age=5"],
            None,
        ),
        (
            "9111 4.2.1 no-cache wins over max-age",
            &["Cache-Control: max-age=5, no-cache"],
            None,
        ),
        (
            "9111 5.2.2.4 no-cache alone",
            &["Cache-Control: no-cache"],
            None,
        ),
        (
            "9111 5.2.2.4 no-cache for a field",
            &["Cache-Control: max-age=5, no-cache=\"x-a\""],
            None,
        ),
        (
            "9111 5.2 directives in any case",
            &["Cache-Control: MAX-Age=5"],
            Some(5),
        ),
        (
            "9111 5.2 a quoted argument",
            &["Cache-Control: max-age=\"5\""],
            Some(5),
        ),
        (
            "9110 5.6.1 empty members",
            &["Cache-Control: , ,max-age=5,\t,"],
            Some(5),
        ),
        (
            "9111 5.2.3 unknown directives",
            &["Cache-Control: immutable, x=1, y=\"a, no-store, \\\"private\", max-age=5"],
            Some(5),
        ),
        (
            "a string without end hides nothing",
            &["Cache-Control: max-age=5, x=\"a, no-cache"],
            None,
        ),
        (
            "directives without a comma",
            &["Cache-Control: max-age=5; public"],
            None,
        ),
        ("spaces around =", &["Cache-Control: max-age = 5"], None),
        (
            "9111 1.2.2 2^31",
            &["Cache-Control: max-age=2147483648"],
            Some(1 << 31),
        ),
        (
            "9111 1.2.2 overflow",
            &["Cache-Control: max-age=99999999999999999999999999"],
            Some(1 << 31),
        ),
        (
            "X-Accel-Expires before the rest",
            &["X-Accel-Expires: 9", "Cache-Control: s-maxage=5"],
            Some(9),
        ),
        (
            "X-Accel-Expires as a time",
            &["X-Accel-Expires: @784111787"],
            Some(10),
        ),
        (
            "X-Accel-Expires as a time past",
            &["X-Accel-Expires: @784111777"],
            None,
        ),
        (
            "X-Accel-Expires: 0",
            &["X-Accel-Expires: 0", "Cache-Control: max-age=5"],
            None,
        ),
        (
            "X-Accel-Expires with no number",
            &["X-Accel-Expires: off"],
            None,
        ),
        (
            "X-Accel-Expires does not lift no-cache",
            &["X-Accel-Expires: 9", "Cache-Control: no-cache"],
            None,
        ),
    ];
    for (rule, lines, lifetime) in rows {
        let mut head = head(200, lines);
        head.fields.push(b"etag", b"\"a\"");
        let fresh = freshness(storable(GET, &head, &DEFAULTS, AT_ONCE));
        let got = (!fresh.validate).then_some(fresh.lifetime);
        assert_eq!(got, *lifetime, "{rule}");
        if lifetime.is_none() {
            assert_eq!(fresh.state(DATE), State::MustValidate, "{rule}");
        }
    }
}

#[test]
fn the_configured_lifetime_is_for_responses_that_state_none() {
    let rows: &[(&str, u16, &[&str], Option<u32>)] = &[
        ("9111 4.2.2 nothing said", 200, &[], Some(600)),
        ("9111 4.2.2 a cacheable error", 404, &[], Some(600)),
        (
            "9111 4.2.2 stale-while-revalidate is no lifetime",
            200,
            &["Cache-Control: stale-while-revalidate=5"],
            Some(600),
        ),
        ("a redirect the config names", 302, &[], Some(600)),
        (
            "X-Accel-Expires is an explicit lifetime",
            302,
            &["X-Accel-Expires: 9"],
            Some(9),
        ),
        (
            "9111 4.2.2 an explicit lifetime wins",
            200,
            &["Cache-Control: max-age=5"],
            Some(5),
        ),
        (
            "9111 4.2.2 an explicit past expiry wins",
            200,
            &["Expires: 0"],
            None,
        ),
        (
            "9111 4.2.2 garbage is no silence",
            200,
            &["Cache-Control: \"\""],
            None,
        ),
    ];
    for (rule, status, lines, lifetime) in rows {
        let got = match storable(GET, &head(*status, lines), &DEFAULTS, AT_ONCE) {
            Storable::Yes(fresh) => Some(fresh.lifetime),
            Storable::No { for_everyone } => {
                assert!(for_everyone, "{rule}");
                None
            }
        };
        assert_eq!(got, *lifetime, "{rule}");
    }
}

#[test]
fn responses_to_requests_with_authorization() {
    let rows: &[(&str, &[&str], bool)] = &[
        (
            "9111 3.5 nothing allows it",
            &["Cache-Control: max-age=5"],
            false,
        ),
        (
            "9111 3.5 public",
            &["Cache-Control: max-age=5, public"],
            true,
        ),
        (
            "9111 3.5 must-revalidate",
            &["Cache-Control: max-age=5, must-revalidate"],
            true,
        ),
        ("9111 3.5 s-maxage", &["Cache-Control: s-maxage=5"], true),
        (
            "9111 5.2.2.8 proxy-revalidate does not",
            &["Cache-Control: max-age=5, proxy-revalidate"],
            false,
        ),
        (
            "a permission written badly is none",
            &["Cache-Control: max-age=5, public=yes"],
            false,
        ),
        (
            "an invalid s-maxage is none",
            &["Cache-Control: s-maxage=x", "ETag: \"a\""],
            false,
        ),
        (
            "the configured lifetime does not count",
            &["Cache-Control: public"],
            false,
        ),
        (
            "9111 5.2.2.4 public, validated every time",
            &["Cache-Control: public, no-cache", "ETag: \"a\""],
            true,
        ),
    ];
    for (rule, lines, allowed) in rows {
        let head = head(200, lines);
        let fresh = freshness(storable(GET, &head, &DEFAULTS, AT_ONCE));
        assert_eq!(fresh.authorized, *allowed, "{rule}");
        let answer = storable(WITH_AUTHORIZATION, &head, &DEFAULTS, AT_ONCE);
        match allowed {
            true => assert_eq!(freshness(answer), fresh, "{rule}"),
            false => assert_eq!(answer, NOT_FOR_THIS_REQUEST, "{rule}"),
        }
    }
}

/// The config's lifetime is for responses that are the same for everyone, which nothing says of
/// one to a request with a cookie.
#[test]
fn responses_to_requests_with_a_cookie() {
    let rows: &[(&str, &[&str], bool)] = &[
        ("nothing stated", &["ETag: \"a\""], false),
        ("nothing on reuse", &["Cache-Control: public"], false),
        ("max-age", &["Cache-Control: max-age=5"], true),
        ("s-maxage", &["Cache-Control: s-maxage=5"], true),
        ("X-Accel-Expires", &["X-Accel-Expires: 5"], true),
        (
            "Expires",
            &[DATE_LINE, "Expires: Sun, 06 Nov 1994 09:49:37 GMT"],
            true,
        ),
        (
            "no-cache",
            &["Cache-Control: no-cache", "ETag: \"a\""],
            true,
        ),
        (
            "no-cache and a date",
            &["Cache-Control: no-cache", MODIFIED],
            false,
        ),
        (
            "no-cache beside a lifetime",
            &["Cache-Control: no-cache, max-age=5", MODIFIED],
            false,
        ),
        (
            "max-age=0 and a date",
            &["Cache-Control: max-age=0", MODIFIED],
            false,
        ),
        ("Expires in the past", &["Expires: 0", MODIFIED], false),
        (
            "max-age=0 and a tag",
            &["Cache-Control: max-age=0", MODIFIED, "ETag: W/\"a\""],
            true,
        ),
    ];
    for (rule, lines, allowed) in rows {
        let head = head(200, lines);
        let fresh = freshness(storable(GET, &head, &DEFAULTS, AT_ONCE));
        assert_eq!(fresh.shared_with(WITH_COOKIE), *allowed, "{rule}");
        let answer = storable(WITH_COOKIE, &head, &DEFAULTS, AT_ONCE);
        match allowed {
            true => assert_eq!(freshness(answer), fresh, "{rule}"),
            false => assert_eq!(answer, NOT_FOR_THIS_REQUEST, "{rule}"),
        }
    }
    // Without `ttl`, nobody would have got one that can be stored.
    let head = head(200, &["ETag: \"a\""]);
    assert_eq!(storable(WITH_COOKIE, &head, &NO_DEFAULTS, AT_ONCE), NEVER);
}

#[test]
fn ages_on_arrival_and_after() {
    // (rule, fields, seconds from request to receipt, seconds from Date to receipt, age)
    let rows: &[(&str, &[&str], i64, i64, u32)] = &[
        ("9111 4.2.3 at once", &[DATE_LINE], 0, 0, 0),
        ("9111 4.2.3 apparent_age", &[DATE_LINE], 0, 7, 7),
        (
            "9111 4.2.3 a Date ahead of the clock",
            &[DATE_LINE],
            0,
            -7,
            0,
        ),
        (
            "9111 4.2.3 Age counts from the request",
            &[DATE_LINE, "Age: 10"],
            3,
            3,
            13,
        ),
        (
            "9111 4.2.3 the larger of the two",
            &[DATE_LINE, "Age: 1"],
            1,
            9,
            9,
        ),
        ("9111 4.2.3 no Date", &["Age: 4"], 0, 100, 4),
        (
            "9111 5.1 the first member of a list",
            &["Age: 4, 9"],
            0,
            0,
            4,
        ),
        (
            "9111 5.1 the first of two lines",
            &["Age: 4", "Age: 9"],
            0,
            0,
            4,
        ),
        ("9111 5.1 an invalid Age is ignored", &["Age: -4"], 0, 0, 0),
        (
            "9111 1.2.2 an Age that overflows",
            &["Age: 99999999999999999999"],
            5,
            0,
            1 << 31,
        ),
    ];
    for (rule, lines, delay, since_date, age) in rows {
        let mut head = head(200, lines);
        head.fields.push(b"cache-control", b"max-age=2147483648");
        head.fields.push(b"etag", b"\"a\"");
        let received = DATE + since_date;
        let arrival = Arrival {
            requested: received - delay,
            received,
            delay: *delay as u32,
            until_close: false,
        };
        let fresh = freshness(storable(GET, &head, &NO_DEFAULTS, arrival));
        assert_eq!(fresh.initial_age, *age, "{rule}");
        assert_eq!(fresh.age(received), *age, "{rule}");
        let later = (i64::from(*age) + 50).min(1 << 31);
        assert_eq!(i64::from(fresh.age(received + 50)), later, "{rule}");
        assert_eq!(fresh.age(i64::MAX), 1 << 31, "{rule}");
        assert_eq!(fresh.age(i64::MIN), *age, "{rule}: a clock set back");
    }
}

/// The clock's second changes between the request and the response, which took less than one.
#[test]
fn a_change_of_the_second_on_the_way_is_no_age() {
    let arrival = Arrival {
        requested: DATE,
        received: DATE + 1,
        delay: 0,
        until_close: false,
    };
    // (fields, seconds from Date to the request, age)
    let rows: &[(&[&str], i64, u32)] = &[
        (&[], 0, 0),
        (&[DATE_LINE], 0, 0),
        (&[DATE_LINE], -1, 0),
        (&["Age: 0"], 0, 0),
        (&[DATE_LINE, "Age: 7"], 0, 7),
        // It was made before it was asked for.
        (&[DATE_LINE], 1, 2),
        (&[DATE_LINE], 9, 10),
    ];
    for (lines, before, age) in rows {
        let mut head = head(200, lines);
        head.fields.push(b"cache-control", b"max-age=60");
        let arrival = Arrival {
            requested: arrival.requested + before,
            received: arrival.received + before,
            ..arrival
        };
        let fresh = freshness(storable(GET, &head, &NO_DEFAULTS, arrival));
        assert_eq!(fresh.initial_age, *age, "{lines:?}, {before} s before");
    }
    let second = head(200, &[DATE_LINE, "Cache-Control: max-age=1"]);
    let fresh = freshness(storable(GET, &second, &NO_DEFAULTS, arrival));
    assert!(!fresh.never_fresh());
}

/// States by seconds since the receipt.
#[test]
fn stale_responses_and_what_allows_them() {
    use State::*;
    type States = &'static [(i64, State)];
    const NO_STALE: States = &[(9, Fresh), (10, MustValidate)];
    let rows: &[(&str, &str, Defaults, States)] = &[
        (
            "9111 4.2 fresh while the lifetime exceeds the age",
            "max-age=10",
            NO_DEFAULTS,
            NO_STALE,
        ),
        (
            "5861 3 stale-while-revalidate",
            "max-age=10, stale-while-revalidate=5",
            NO_DEFAULTS,
            &[
                (9, Fresh),
                (10, StaleWhileRevalidate),
                (14, StaleWhileRevalidate),
                (15, MustValidate),
            ],
        ),
        (
            "5861 4 stale-if-error",
            "max-age=10, stale-if-error=5",
            NO_DEFAULTS,
            &[
                (9, Fresh),
                (10, StaleIfError),
                (14, StaleIfError),
                (15, MustValidate),
            ],
        ),
        (
            "5861 both, from the same moment",
            "max-age=10, stale-while-revalidate=5, stale-if-error=8",
            NO_DEFAULTS,
            &[
                (14, StaleWhileRevalidate),
                (15, StaleIfError),
                (17, StaleIfError),
                (18, MustValidate),
            ],
        ),
        (
            "9111 4.2.4 the config allows it",
            "max-age=10",
            DEFAULTS,
            &[
                (10, StaleWhileRevalidate),
                (40, StaleIfError),
                (3610, MustValidate),
            ],
        ),
        (
            "the response before the config",
            "max-age=10, stale-while-revalidate=0, stale-if-error=0",
            DEFAULTS,
            NO_STALE,
        ),
        (
            "an invalid window is none",
            "max-age=10, stale-while-revalidate=x, stale-if-error=1, stale-if-error=2",
            DEFAULTS,
            NO_STALE,
        ),
        (
            "9111 5.2.2.2 must-revalidate",
            "max-age=10, must-revalidate, stale-if-error=5",
            DEFAULTS,
            NO_STALE,
        ),
        (
            "9111 5.2.2.8 proxy-revalidate",
            "max-age=10, proxy-revalidate, stale-while-revalidate=5",
            DEFAULTS,
            NO_STALE,
        ),
        (
            "9111 5.2.2.10 s-maxage, against the config",
            "s-maxage=10",
            DEFAULTS,
            NO_STALE,
        ),
        (
            "5861 3 s-maxage beside a window of its own",
            "s-maxage=10, stale-while-revalidate=5",
            DEFAULTS,
            &[
                (9, Fresh),
                (10, StaleWhileRevalidate),
                (14, StaleWhileRevalidate),
                (15, MustValidate),
            ],
        ),
        (
            "9111 5.2.2.4 no-cache",
            "max-age=10, no-cache, stale-if-error=5",
            DEFAULTS,
            &[(0, MustValidate), (10, MustValidate)],
        ),
        (
            "9111 4.2 sent stale: validated every time",
            "max-age=0",
            DEFAULTS,
            &[(0, MustValidate)],
        ),
        (
            "5861 3 sent stale, with a window of its own",
            "max-age=0, stale-while-revalidate=5",
            DEFAULTS,
            &[(0, StaleWhileRevalidate), (5, MustValidate)],
        ),
        (
            "a clock set back",
            "max-age=10",
            DEFAULTS,
            &[(-2, Fresh), (-3, MustValidate), (i64::MIN, MustValidate)],
        ),
    ];
    for (rule, control, defaults, states) in rows {
        let control = format!("Cache-Control: {control}");
        let head = head(200, &[&control, "ETag: \"a\""]);
        let fresh = freshness(storable(GET, &head, defaults, AT_ONCE));
        for &(after, state) in *states {
            let now = DATE.saturating_add(after);
            assert_eq!(fresh.state(now), state, "{rule}, after {after} s");
        }
    }
}

#[test]
fn which_304_updates_a_stored_response() {
    const MODIFIED: &str = "Last-Modified: Sat, 05 Nov 1994 08:49:37 GMT";
    const LATER: &str = "Last-Modified: Sun, 06 Nov 1994 08:49:37 GMT";
    let rows: &[(&str, u16, Lines, Lines, bool)] = &[
        (
            "9111 4.3.4 the same strong tag",
            200,
            &["ETag: \"a\""],
            &["ETag: \"a\""],
            true,
        ),
        (
            "9111 4.3.4 another strong tag",
            200,
            &["ETag: \"a\"", MODIFIED],
            &["ETag: \"b\"", MODIFIED],
            false,
        ),
        (
            "9110 13.1.2 a strong tag, stored as weak",
            200,
            &["ETag: W/\"a\""],
            &["ETag: \"a\""],
            true,
        ),
        (
            "9111 4.3.4 a weak tag, stored as strong",
            200,
            &["ETag: \"a\""],
            &["ETag: W/\"a\""],
            true,
        ),
        (
            "9111 4.3.4 the same weak tag",
            200,
            &["ETag: W/\"a\""],
            &["ETag: W/\"a\""],
            true,
        ),
        (
            "9111 4.3.4 another weak tag",
            200,
            &["ETag: W/\"a\""],
            &["ETag: W/\"b\""],
            false,
        ),
        (
            "9111 4.3.4 a tag, none stored",
            200,
            &[MODIFIED],
            &["ETag: \"a\"", MODIFIED],
            false,
        ),
        (
            "9111 4.3.4 the same date",
            200,
            &["ETag: \"a\"", MODIFIED],
            &[MODIFIED],
            true,
        ),
        (
            "9111 4.3.4 another date",
            200,
            &["ETag: \"a\"", MODIFIED],
            &[LATER],
            false,
        ),
        (
            "no validator, a tag stored",
            200,
            &["ETag: \"a\""],
            &[],
            true,
        ),
        ("no validator, a date stored", 200, &[MODIFIED], &[], true),
        (
            "no validator on either: none was sent",
            200,
            &[],
            &[],
            false,
        ),
        (
            "9110 8.8.3 an invalid tag",
            200,
            &["ETag: \"a\""],
            &["ETag: a"],
            false,
        ),
        (
            "9110 15.4.5 a 304 stands for a 200",
            404,
            &["ETag: \"a\""],
            &["ETag: \"a\""],
            false,
        ),
    ];
    for (rule, status, ours, theirs, selected) in rows {
        let mut stored = head(*status, ours);
        let before = shown(&stored);
        let updated = freshen(&mut stored, &head(304, theirs), DATE);
        assert_eq!(updated, *selected, "{rule}");
        if !selected {
            assert_eq!(shown(&stored), before, "{rule}");
        }
        let tag = stored.fields.get(Known::ETag);
        assert_eq!(tag, head(*status, ours).fields.get(Known::ETag), "{rule}");
    }
    let mut stored = head(200, &["ETag: \"a\""]);
    let full = head(200, &["ETag: \"a\""]);
    assert!(
        !freshen(&mut stored, &full, DATE),
        "a 200 replaces, not updates"
    );
}

#[test]
fn a_304_replaces_fields_but_not_those_of_the_body_or_the_hop() {
    let mut stored = head(
        200,
        &[
            "ETag: \"a\"",
            DATE_LINE,
            "Age: 500",
            "Cache-Control: max-age=5",
            "Cache-Control: public",
            "Content-Length: 10",
            "Content-Encoding: gzip",
            "Content-Type: text/plain",
            "X-Kept: 1",
            "X-Hop: 1",
        ],
    );
    let not_modified = head(
        304,
        &[
            "ETag: \"a\"",
            "Cache-Control: max-age=9",
            "X-New: 1",
            "X-New: 2",
            "Content-Type: text/html",
            "Content-Length: 0",
            "Content-Encoding: br",
            "Content-Range: bytes 0-1/2",
            "Transfer-Encoding: chunked",
            "Connection: x-hop, close",
            "Keep-Alive: timeout=5",
            "X-Hop: 2",
            "Proxy-Authenticate: Basic",
            "Proxy-Authentication-Info: x",
        ],
    );
    let expected = [
        "etag: \"a\"",
        "content-length: 10",
        "content-encoding: gzip",
        "x-kept: 1",
        "x-hop: 1",
        "cache-control: max-age=9",
        "x-new: 1",
        "x-new: 2",
        "content-type: text/html",
    ];
    for _ in 0..2 {
        assert!(freshen(&mut stored, &not_modified, DATE));
        assert_eq!(shown(&stored), expected);
    }
    let fresh = freshness(storable(
        GET,
        &stored,
        &NO_DEFAULTS,
        Arrival {
            requested: DATE + 1000,
            received: DATE + 1000,
            delay: 0,
            until_close: false,
        },
    ));
    assert_eq!((fresh.lifetime, fresh.initial_age), (9, 0), "validated now");
}

#[test]
fn a_304_may_bring_what_forbids_to_store() {
    for line in [
        "Set-Cookie: a=1",
        "Cache-Control: private, max-age=5",
        "Cache-Control: no-store",
        "Vary: *",
    ] {
        let mut stored = head(200, &["ETag: \"a\"", "Cache-Control: max-age=5"]);
        assert!(matches!(
            storable(GET, &stored, &NO_DEFAULTS, AT_ONCE),
            Storable::Yes(_)
        ));
        assert!(freshen(
            &mut stored,
            &head(304, &["ETag: \"a\"", line]),
            DATE
        ));
        assert_eq!(
            storable(GET, &stored, &NO_DEFAULTS, AT_ONCE),
            NEVER,
            "{line}"
        );
    }
}

#[test]
fn validators_of_a_stored_response() {
    const MODIFIED: &str = "Last-Modified: Sat, 05 Nov 1994 08:49:37 GMT";
    let both = head(200, &["ETag: W/\"a\"", MODIFIED]);
    let found = validators(&both, DATE).unwrap();
    assert_eq!(found.etag, Some(&b"W/\"a\""[..]));
    assert_eq!(
        found.last_modified,
        Some(&b"Sat, 05 Nov 1994 08:49:37 GMT"[..])
    );
    let one = head(200, &["ETag: a", MODIFIED]);
    assert_eq!(validators(&one, DATE).unwrap().etag, None);
    for lines in [
        &["Last-Modified: then"][..],
        &["ETag: \"a\"", "ETag: \"b\""],
        &[],
    ] {
        assert_eq!(validators(&head(200, lines), DATE), None, "{lines:?}");
    }
    assert_eq!(validators(&head(404, &[MODIFIED]), DATE), None);
}

#[test]
fn requests_a_stored_response_answers() {
    let rows: &[(&str, &str, Lines, Lines, bool)] = &[
        ("9111 4.1 no Vary", "", &["Accept: a/b"], &[], true),
        (
            "9111 4.1 the same value",
            "X-A",
            &["X-A: 1", "X-B: 1"],
            &["X-A: 1", "X-B: 2"],
            true,
        ),
        (
            "9111 4.1 another value",
            "x-a",
            &["X-A: 1"],
            &["X-A: 2"],
            false,
        ),
        (
            "9111 4.1 one of two fields differs",
            "x-b, x-a",
            &["X-A: 1", "X-B: 1"],
            &["X-A: 1", "X-B: 2"],
            false,
        ),
        ("9111 4.1 absent in both", "x-a", &[], &[], true),
        ("9111 4.1 absent and empty", "x-a", &[], &["X-A:"], false),
        (
            "9111 4.1 absent and present",
            "x-a",
            &["X-A: 1"],
            &[],
            false,
        ),
        (
            "values are framed",
            "x-a, x-b",
            &["X-A: 12", "X-B: 3"],
            &["X-A: 1", "X-B: 23"],
            false,
        ),
        (
            "9111 4.1 lines are combined",
            "x-a",
            &["X-A: 1", "X-A: 2"],
            &["X-A: 1, 2"],
            true,
        ),
        (
            "whitespace of an unknown syntax counts",
            "x-a",
            &["X-A: 1,2"],
            &["X-A: 1, 2"],
            false,
        ),
        (
            "case of an unknown syntax counts",
            "x-a",
            &["X-A: a"],
            &["X-A: A"],
            false,
        ),
        (
            "9111 4.1 whitespace of a known list",
            "accept",
            &["Accept: a/b;q=1,c/d"],
            &["Accept: a/b ; q=1 ,, c/d"],
            true,
        ),
        (
            "9111 4.1 whitespace inside quotes counts",
            "accept",
            &["Accept: a/b;x=\"1, 2\""],
            &["Accept: a/b;x=\"1,2\""],
            false,
        ),
        (
            "case of a parameter counts",
            "accept",
            &["Accept: a/b;x=Y"],
            &["Accept: a/b;x=y"],
            false,
        ),
        (
            "9110 12.5.4 languages in any case",
            "accept-language",
            &["Accept-Language: en-US, pt"],
            &["Accept-Language: en-us", "Accept-Language: PT"],
            true,
        ),
        (
            "order of preferences counts",
            "accept-language",
            &["Accept-Language: en, pt"],
            &["Accept-Language: pt, en"],
            false,
        ),
        (
            "9110 12.5.3 codings that are not known",
            "accept-encoding",
            &["Accept-Encoding: gzip, br"],
            &["Accept-Encoding: br;q=0.9,deflate, x-gzip"],
            true,
        ),
        (
            "9110 12.5.3 other codings",
            "accept-encoding",
            &["Accept-Encoding: gzip, br"],
            &["Accept-Encoding: gzip"],
            false,
        ),
        (
            "9110 12.5.3 no field and an empty one",
            "accept-encoding",
            &[],
            &["Accept-Encoding:"],
            false,
        ),
    ];
    for (rule, vary, first, second, same) in rows {
        let response = match vary.is_empty() {
            true => fields(&[]),
            false => fields(&[&format!("Vary: {vary}")]),
        };
        let vary = Vary::of(&response).unwrap();
        for (stored, asked) in [(first, second), (second, first)] {
            let mut values = Vec::new();
            vary.write(&fields(stored), &mut values);
            assert_eq!(Vary::matches(&values, &fields(asked)), *same, "{rule}");
        }
    }
}

#[test]
fn vary_names_each_field_once_in_one_order() {
    let vary = Vary::of(&fields(&["Vary: X-B, accept", "Vary: ,x-b , Accept"])).unwrap();
    let names: Vec<&[u8]> = vary.names.iter().map(|name| &*name.name).collect();
    assert_eq!(names, [&b"accept"[..], b"x-b"]);
    let written = |name| [HeaderName::new(name).unwrap()];
    assert!(vary.is_of_client(&written("X-Forwarded-For")));
    assert!(!vary.is_of_client(&written("X-B")));
    assert!(!vary.is_of_client(&written("Accept")));
    for cut in [
        &[9, 0, 0, 0, b'x'][..],
        &[1, 0, 0, 0, b'x', 9, 0, 0, 0],
        &[1],
    ] {
        assert!(!Vary::matches(cut, &fields(&[])), "a length past the end");
    }
}

#[test]
fn accept_encoding_is_reduced_to_what_it_means() {
    let rows: &[(&str, &[&str], &str)] = &[
        ("one order", &["gzip, deflate, br, zstd"], "br, zstd, gzip"),
        (
            "9110 12.4.2 q=0 is not acceptable",
            &["gzip;q=0, br;q=0.001"],
            "br",
        ),
        ("9110 8.4.1.3 x-gzip is gzip", &["X-GZIP"], "gzip"),
        (
            "9110 12.5.3 * is every coding not listed",
            &["br;q=0, *"],
            "zstd, gzip",
        ),
        (
            "9110 12.5.3 an empty field wants no coding",
            &[""],
            "identity",
        ),
        ("nothing known", &["deflate, junk"], "identity"),
        (
            "9110 12.5.3 identity;q=0",
            &["gzip, identity;q=0"],
            "gzip, identity;q=0",
        ),
        (
            "9110 12.5.3 *;q=0 refuses identity too",
            &["gzip, *;q=0"],
            "gzip, identity;q=0",
        ),
        (
            "9110 12.5.3 unless it is named",
            &["identity;q=0.5, gzip, *;q=0"],
            "gzip",
        ),
        (
            "9110 5.3 lines are one list",
            &["gzip;q=0", "br, gzip"],
            "br",
        ),
        (
            "9110 12.4.2 an invalid weight says nothing",
            &["gzip;q=2, br"],
            "br",
        ),
    ];
    let of = |lines: &[&str]| {
        let mut request = Fields::default();
        for line in lines {
            request.push(b"accept-encoding", line.as_bytes());
        }
        AcceptEncoding::of(&request)
    };
    for (rule, lines, reduced) in rows {
        let accept = of(lines).unwrap();
        assert_eq!(accept.value(), reduced.as_bytes(), "{rule}");
        assert!(accept.stands_for_the_original(), "{rule}");
    }
    assert_eq!(of(&[]), None, "9110 12.5.3 no field accepts any coding");
    for refused in ["deflate, identity;q=0", "*;q=0"] {
        assert!(!of(&[refused]).unwrap().stands_for_the_original());
    }
}

#[test]
fn cache_status_members() {
    let member = |why, status, ttl, stored, collapsed| CacheStatus::Forwarded {
        why,
        status,
        ttl,
        stored,
        collapsed,
    };
    let rows: &[(&str, CacheStatus, &str)] = &[
        (
            "9211 2.1 hit",
            CacheStatus::Hit { ttl: 376 },
            "hit; ttl=376",
        ),
        (
            "9211 2.4 a stale hit",
            CacheStatus::Hit { ttl: -412 },
            "hit; ttl=-412",
        ),
        (
            "9211 2.2 a miss",
            member(Forwarded::UriMiss, None, None, false, None),
            "fwd=uri-miss",
        ),
        (
            "9211 2.5 a miss that is stored",
            member(Forwarded::VaryMiss, None, Some(60), true, None),
            "fwd=vary-miss; stored; ttl=60",
        ),
        (
            "9211 2.3 revalidated",
            member(
                Forwarded::Stale,
                Some(Status::NOT_MODIFIED),
                Some(60),
                true,
                None,
            ),
            "fwd=stale; fwd-status=304; stored; ttl=60",
        ),
        (
            "9211 2.6 a follower",
            member(Forwarded::UriMiss, None, None, false, Some(true)),
            "fwd=uri-miss; collapsed",
        ),
        (
            "9211 2.6 a follower that went alone",
            member(Forwarded::Stale, None, None, false, Some(false)),
            "fwd=stale; collapsed=?0",
        ),
        (
            "9211 2.2 bypass",
            member(Forwarded::Bypass, None, None, false, None),
            "fwd=bypass",
        ),
        (
            "9211 2.2 method",
            member(Forwarded::Method, None, None, false, None),
            "fwd=method",
        ),
    ];
    for (rule, status, expected) in rows {
        let mut out = b"other; hit, ".to_vec();
        status.write(&mut out);
        let expected = format!("other; hit, upstreamer; {expected}");
        assert_eq!(String::from_utf8(out).unwrap(), expected, "{rule}");
    }
}

mod any_input {
    use super::super::harness;
    use proptest::prelude::*;

    /// A field line that has to do with caching, right or wrong.
    fn a_line() -> impl Strategy<Value = Vec<u8>> {
        let directive = prop_oneof![
            4 => (
                prop::sample::select(vec!["max-age", "s-maxage", "stale-while-revalidate", "stale-if-error"]),
                prop::sample::select(vec!["=0", "=5", "=60", "=60000", "=99999999999", "=\"60\"", "=x", "=", ""]),
            )
                .prop_map(|(name, value)| format!("{name}{value}")),
            4 => prop::sample::select(vec![
                "public", "PUBLIC", "must-revalidate", "proxy-revalidate", "immutable", "x=\"a, b\"",
            ])
            .prop_map(str::to_owned),
            1 => prop::sample::select(vec![
                "no-store", "No-Cache", "private", "private=\"x\"", "no-cache=\"x\"", "x=\"a", "", ";",
            ])
            .prop_map(str::to_owned),
        ];
        let control = proptest::collection::vec(directive, 0..5)
            .prop_map(|all| format!("Cache-Control: {}", all.join(", ")));
        let line = prop::sample::select(vec![
            "Date: Mon, 01 Jan 2024 00:00:00 GMT",
            "date: Monday, 01-Jan-24 00:10:00 GMT",
            "Expires: Mon, 01 Jan 2024 01:00:00 GMT",
            "Expires: Mon, 01 JaN 2024 01:00:00 GMT",
            "Expires: 0",
            "Age: 30",
            "Age: x",
            "ETag: \"a\"",
            "ETag: W/\"a\"",
            "ETag: \"b\"",
            "Last-Modified: Sun, 31 Dec 2023 00:00:00 GMT",
            "Set-Cookie: a=1",
            "Vary: Accept-Encoding",
            "Vary: accept, X-A",
            "Vary: *",
            "X-Accel-Expires: 60",
            "X-Accel-Expires: @1704070800",
            "Content-Length: 5",
            "Content-Encoding: gzip",
            "Connection: x-a, etag",
            "Accept-Encoding: gzip, br;q=0, *;q=0.1",
            "Accept-Encoding: identity;q=0, x",
            "Accept: a/b ; q=1, \"c , d\"",
            "Accept: a/b;q=1,\"c , d\"",
            "X-A: 1",
            "X-A:",
            "Authorization: x",
            "Cookie: a=b",
            "Range: bytes=0-1",
        ])
        .prop_map(str::to_owned);
        prop_oneof![
            3 => control.prop_map(String::into_bytes),
            6 => line.prop_map(String::into_bytes),
            1 => proptest::collection::vec(any::<u8>(), 0..20),
        ]
    }

    /// The bytes before the text, with clocks near the dates of the lines more often than not.
    fn a_prefix() -> impl Strategy<Value = Vec<u8>> {
        let seconds = prop_oneof![4 => -100i32..4000, 1 => any::<i32>()];
        (
            any::<[u8; 6]>(),
            seconds.clone(),
            0u16..20,
            seconds,
            any::<u16>(),
        )
            .prop_map(|(mut options, received, delay, now, later)| {
                // Close-delimited bodies and requests with content only now and then.
                if options[5] % 4 != 0 {
                    options[0] &= !5;
                }
                let mut out = options.to_vec();
                out.extend(received.to_le_bytes());
                out.extend(delay.to_le_bytes());
                out.extend(now.to_le_bytes());
                out.extend(later.to_le_bytes());
                assert_eq!(out.len(), harness::PREFIX);
                out
            })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(5000))]

        /// Never stored with `no-store`, `private` or Set-Cookie, never younger or fresher as
        /// time passes, the same in any order and case of the fields, the same after a second
        /// merge of a 304 as after the first (the checks are the harness's).
        #[test]
        fn the_rules_hold_for_any_exchange_and_clock(
            prefix in a_prefix(),
            blocks in proptest::collection::vec(proptest::collection::vec(a_line(), 0..7), 4),
        ) {
            let blocks: Vec<_> = blocks.iter().map(|lines| lines.join(&b'\n')).collect();
            harness::input(&[prefix, blocks.join(&b"\n--\n"[..])].concat());
        }

        #[test]
        fn no_bytes_panic(data in proptest::collection::vec(any::<u8>(), 0..300)) {
            harness::input(&data);
        }
    }
}
