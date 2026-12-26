//! Pure HTTP semantics for representations: content coding choice, conditionals, ranges,
//! content types. No IO; unit-tested against tables.

use crate::encode::Encoding;
use crate::msg::{Fields, Known};
use std::ops::Range;
use std::time::{SystemTime, UNIX_EPOCH};

/// Picks a coding: the client's Accept-Encoding q-values decide among `offered` (config
/// order breaks ties), restricted to those `available`. A coding the header does not name
/// takes the q of `*`, if any. `None` (identity) when the header is absent or accepts none of
/// them; `identity;q=0` still serves identity (refusing would only break clients). Used by
/// precompressed sidecars and by dynamic compression alike.
pub(crate) fn pick_encoding(
    accept: Option<&[u8]>,
    offered: &[Encoding],
    available: impl Fn(Encoding) -> bool,
) -> Option<Encoding> {
    let accept = accept?;
    let mut best: Option<(u16, Encoding)> = None;
    for &encoding in offered {
        let q = accepted_q([accept], encoding.token()).unwrap_or(0);
        if q > 0 && best.is_none_or(|(b, _)| q > b) && available(encoding) {
            best = Some((q, encoding));
        }
    }
    best.map(|(_, encoding)| encoding)
}

/// The q-value (in thousandths) that Accept-Encoding, one list over all its `lines`, gives
/// `token`, falling back to `*`; `None` if it names neither.
pub(crate) fn accepted_q<'a>(
    lines: impl IntoIterator<Item = &'a [u8]>,
    token: &[u8],
) -> Option<u16> {
    let mut wildcard = None;
    for item in lines.into_iter().flat_map(|l| l.split(|&b| b == b',')) {
        let mut parts = item.split(|&b| b == b';');
        let coding = trim(parts.next().unwrap_or_default());
        let q = parts
            .filter_map(|p| {
                let p = trim(p);
                (p.len() >= 2 && p[..2].eq_ignore_ascii_case(b"q=")).then(|| parse_q(&p[2..]))
            })
            .next()
            .unwrap_or(Some(1000));
        let Some(q) = q else { continue };
        if coding.eq_ignore_ascii_case(token)
            || (token == b"gzip" && coding.eq_ignore_ascii_case(b"x-gzip"))
        {
            return Some(q);
        }
        if coding == b"*" {
            wildcard = Some(q);
        }
    }
    wildcard
}

/// RFC 9110 qvalue: `0`, `1`, `0.xxx`, `1.000`. `None` for anything else.
fn parse_q(v: &[u8]) -> Option<u16> {
    match v {
        [b'0'] | [b'0', b'.'] => Some(0),
        [b'1'] | [b'1', b'.'] => Some(1000),
        [b'1', b'.', rest @ ..] if rest.len() <= 3 && rest.iter().all(|&b| b == b'0') => Some(1000),
        [b'0', b'.', rest @ ..] if rest.len() <= 3 && rest.iter().all(u8::is_ascii_digit) => {
            let mut n = 0u16;
            for i in 0..3 {
                n = n * 10 + rest.get(i).map_or(0, |d| (d - b'0') as u16);
            }
            Some(n)
        }
        _ => None,
    }
}

fn trim(v: &[u8]) -> &[u8] {
    v.trim_ascii()
}

/// What the preconditions of a GET or HEAD decide.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Conditional {
    Proceed,
    NotModified,
    PreconditionFailed,
}

/// The validators of the representation a request selected.
pub(crate) struct Validators<'a> {
    /// A valid entity-tag.
    pub etag: &'a [u8],
    /// The modification time, in unix seconds, when there is one to compare.
    pub modified: Option<i64>,
}

/// Evaluates the preconditions of a GET or HEAD in the order of RFC 9110 §13.2.2: If-Match
/// (strong comparison), or If-Unmodified-Since when there is no If-Match, fails the request;
/// then If-None-Match (weak comparison), or If-Modified-Since when there is no
/// If-None-Match, answers it with 304. A field sent on several lines is one list (§5.3). A
/// date field that is not exactly one HTTP-date is ignored, and so is every date field of a
/// representation without a modification time.
pub(crate) fn conditional(fields: &Fields, ours: &Validators<'_>) -> Conditional {
    if fields.get(Known::IfMatch).is_some() {
        if !matches(fields, Known::IfMatch, ours.etag, Comparison::Strong) {
            return Conditional::PreconditionFailed;
        }
    } else if let (Some(since), Some(modified)) =
        (date(fields, Known::IfUnmodifiedSince), ours.modified)
        && modified > since
    {
        return Conditional::PreconditionFailed;
    }
    let not_modified = if fields.get(Known::IfNoneMatch).is_some() {
        matches(fields, Known::IfNoneMatch, ours.etag, Comparison::Weak)
    } else {
        date(fields, Known::IfModifiedSince)
            .zip(ours.modified)
            .is_some_and(|(since, modified)| modified <= since)
    };
    if not_modified {
        Conditional::NotModified
    } else {
        Conditional::Proceed
    }
}

/// RFC 9110 §8.8.3.2.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Comparison {
    /// Both tags strong and equal.
    Strong,
    /// The opaque tags equal, either tag weak or not.
    Weak,
}

/// Whether a line of the list field `name` is `*` or holds an entity-tag that matches `etag`.
fn matches(fields: &Fields, name: Known, etag: &[u8], comparison: Comparison) -> bool {
    let ours = entity_tag(etag);
    fields.values_known(name).any(|line| {
        line.trim_ascii() == b"*"
            || ours.is_some_and(|(ours_weak, ours)| {
                entity_tags(line).any(|(weak, theirs)| {
                    theirs == ours && (comparison == Comparison::Weak || !(weak || ours_weak))
                })
            })
    })
}

/// The unix time of the date field `name`, when it is one line holding one HTTP-date.
fn date(fields: &Fields, name: Known) -> Option<i64> {
    let mut lines = fields.values_known(name);
    let line = lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    parse_http_date(line.trim_ascii())
}

/// Splits an entity-tag (`"x"` or `W/"x"`) into (weak, opaque tag with its quotes). `None`
/// when `v` is not exactly one entity-tag.
pub(crate) fn entity_tag(v: &[u8]) -> Option<(bool, &[u8])> {
    let mut tags = EntityTags { rest: v };
    let tag = tags.next()?;
    tags.rest.trim_ascii().is_empty().then_some(tag)
}

/// The entity-tags of an If-Match, If-None-Match or If-Range list. Stops at the first
/// malformed element, so garbage never matches.
fn entity_tags(list: &[u8]) -> EntityTags<'_> {
    EntityTags { rest: list }
}

struct EntityTags<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for EntityTags<'a> {
    type Item = (bool, &'a [u8]);

    fn next(&mut self) -> Option<(bool, &'a [u8])> {
        let start = self
            .rest
            .iter()
            .position(|&b| !matches!(b, b' ' | b'\t' | b','))?;
        let mut v = &self.rest[start..];
        let weak = v.starts_with(b"W/");
        if weak {
            v = &v[2..];
        }
        let close = match v {
            [b'"', tail @ ..] => tail.iter().position(|&b| b == b'"')? + 1,
            _ => {
                self.rest = &[];
                return None;
            }
        };
        let tag = &v[..=close];
        if !tag[1..close]
            .iter()
            .all(|&b| b == 0x21 || (0x23..=0x7e).contains(&b) || b >= 0x80)
        {
            self.rest = &[];
            return None;
        }
        self.rest = &v[close + 1..];
        Some((weak, tag))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RangeDecision {
    Full,
    Partial(Range<u64>),
    NotSatisfiable,
}

/// One `bytes=a-b` / `a-` / `-n` range; anything else (multi-range, other units, bad syntax)
/// is `Full`. `If-Range` must match the strong ETag, else `Full`; its date form is `Full`. A
/// suffix of an empty representation is satisfiable (RFC 9110 §14.1.1) but no 206 can hold
/// it, so it is `Full` too.
pub(crate) fn range(
    range: Option<&[u8]>,
    if_range: Option<&[u8]>,
    etag: Option<&[u8]>,
    len: u64,
) -> RangeDecision {
    let Some(range) = range else {
        return RangeDecision::Full;
    };
    if let Some(if_range) = if_range {
        let strong_match = match (entity_tag(if_range.trim_ascii()), etag.and_then(entity_tag)) {
            (Some((false, theirs)), Some((false, ours))) => theirs == ours,
            _ => false,
        };
        if !strong_match {
            return RangeDecision::Full;
        }
    }
    let range = range.trim_ascii();
    let Some(spec) = range
        .get(..6)
        .filter(|unit| unit.eq_ignore_ascii_case(b"bytes="))
        .map(|_| &range[6..])
    else {
        return RangeDecision::Full;
    };
    let mut specs = spec
        .split(|&b| b == b',')
        .map(<[u8]>::trim_ascii)
        .filter(|s| !s.is_empty());
    let (Some(spec), None) = (specs.next(), specs.next()) else {
        return RangeDecision::Full;
    };
    let Some(dash) = spec.iter().position(|&b| b == b'-') else {
        return RangeDecision::Full;
    };
    let (first, last) = (&spec[..dash], &spec[dash + 1..]);
    match (first, last) {
        ([], []) => RangeDecision::Full,
        ([], suffix) => match parse_digits(suffix) {
            Some(Digits::Value(0)) => RangeDecision::NotSatisfiable,
            Some(_) if len == 0 => RangeDecision::Full,
            Some(Digits::Value(n)) => RangeDecision::Partial(len.saturating_sub(n)..len),
            Some(Digits::Overflow) => RangeDecision::Partial(0..len),
            None => RangeDecision::Full,
        },
        (first, last) => {
            let Some(first) = parse_digits(first) else {
                return RangeDecision::Full;
            };
            let last = match last {
                [] => Digits::Overflow,
                last => match parse_digits(last) {
                    Some(last) => last,
                    None => return RangeDecision::Full,
                },
            };
            match (first, last) {
                (Digits::Value(a), Digits::Value(b)) if b < a => RangeDecision::Full,
                (Digits::Overflow, Digits::Value(_)) => RangeDecision::Full,
                (Digits::Value(a), _) if a < len => {
                    let end = match last {
                        Digits::Value(b) => b.saturating_add(1).min(len),
                        Digits::Overflow => len,
                    };
                    RangeDecision::Partial(a..end)
                }
                _ => RangeDecision::NotSatisfiable,
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Digits {
    Value(u64),
    /// More than `u64::MAX`: as a first byte position never satisfiable, as a last position or
    /// a suffix length the whole representation.
    Overflow,
}

fn parse_digits(v: &[u8]) -> Option<Digits> {
    if v.is_empty() || !v.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let value = v.iter().try_fold(0u64, |n, &d| {
        n.checked_mul(10)?.checked_add(u64::from(d - b'0'))
    });
    Some(value.map_or(Digits::Overflow, Digits::Value))
}

/// Content type by extension, from a static table (Go's builtin table plus the web types the
/// static sites serve: .md, .mdx, .webmanifest, .avif, .woff2, ...), `; charset=utf-8` on text
/// types. Unknown: `application/octet-stream`.
pub(crate) fn content_type(path: &[u8]) -> &'static str {
    const UNKNOWN: &str = "application/octet-stream";
    let name = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
    let Some(dot) = name.iter().rposition(|&b| b == b'.') else {
        return UNKNOWN;
    };
    let ext = &name[dot + 1..];
    let mut lower = [0u8; 12];
    let Some(ext) = lower.get_mut(..ext.len()).map(|buf| {
        buf.copy_from_slice(ext);
        buf.make_ascii_lowercase();
        &*buf
    }) else {
        return UNKNOWN;
    };
    match ext {
        b"html" | b"htm" => "text/html; charset=utf-8",
        b"css" => "text/css; charset=utf-8",
        b"js" | b"mjs" | b"cjs" => "text/javascript; charset=utf-8",
        b"txt" => "text/plain; charset=utf-8",
        b"md" | b"mdx" | b"markdown" => "text/markdown; charset=utf-8",
        b"xml" => "text/xml; charset=utf-8",
        b"csv" => "text/csv; charset=utf-8",
        b"json" | b"map" => "application/json",
        b"jsonld" => "application/ld+json",
        b"webmanifest" => "application/manifest+json",
        b"rss" => "application/rss+xml",
        b"atom" => "application/atom+xml",
        b"wasm" => "application/wasm",
        b"pdf" => "application/pdf",
        b"zip" => "application/zip",
        b"gz" => "application/gzip",
        b"zst" => "application/zstd",
        b"xz" => "application/x-xz",
        b"tar" => "application/x-tar",
        b"svg" => "image/svg+xml",
        b"png" => "image/png",
        b"jpg" | b"jpeg" => "image/jpeg",
        b"gif" => "image/gif",
        b"webp" => "image/webp",
        b"avif" => "image/avif",
        b"ico" => "image/vnd.microsoft.icon",
        b"woff" => "font/woff",
        b"woff2" => "font/woff2",
        b"ttf" => "font/ttf",
        b"otf" => "font/otf",
        b"mp4" => "video/mp4",
        b"webm" => "video/webm",
        b"mp3" => "audio/mpeg",
        b"ogg" | b"opus" => "audio/ogg",
        b"wav" => "audio/wav",
        b"flac" => "audio/flac",
        _ => UNKNOWN,
    }
}

const DAYS: [&[u8; 3]; 7] = [b"Thu", b"Fri", b"Sat", b"Sun", b"Mon", b"Tue", b"Wed"];
const MONTHS: [&[u8; 3]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

/// IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`) of a unix time in years 0000..=9999.
pub(crate) fn http_date(unix: i64) -> [u8; 29] {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let mut out = *b"Thu, 01 Jan 1970 00:00:00 GMT";
    out[..3].copy_from_slice(DAYS[days.rem_euclid(7) as usize]);
    put2(&mut out[5..7], day);
    out[8..11].copy_from_slice(MONTHS[month as usize - 1]);
    put2(&mut out[12..14], year / 100);
    put2(&mut out[14..16], year % 100);
    put2(&mut out[17..19], secs / 3600);
    put2(&mut out[20..22], secs / 60 % 60);
    put2(&mut out[23..25], secs % 60);
    out
}

fn put2(out: &mut [u8], n: i64) {
    out[0] = b'0' + (n / 10 % 10) as u8;
    out[1] = b'0' + (n % 10) as u8;
}

const LONG_DAYS: [&[u8]; 7] = [
    b"Monday",
    b"Tuesday",
    b"Wednesday",
    b"Thursday",
    b"Friday",
    b"Saturday",
    b"Sunday",
];

/// Unix time of an HTTP-date in any of its three formats (RFC 9110 §5.6.7): IMF-fixdate
/// (`Sun, 06 Nov 1994 08:49:37 GMT`), and the obsolete RFC 850 (`Sunday, 06-Nov-94 08:49:37
/// GMT`) and asctime (`Sun Nov  6 08:49:37 1994`) formats. `None` for anything else.
pub(crate) fn parse_http_date(v: &[u8]) -> Option<i64> {
    http_date_in(v, this_year)
}

/// [`parse_http_date`] by the reader's clock `now`, in unix seconds, instead of the system's:
/// an RFC 850 date has two digits for its year, whose century depends on the time it is read.
pub(crate) fn parse_http_date_at(v: &[u8], now: i64) -> Option<i64> {
    http_date_in(v, || year_of(now).clamp(0, 9999))
}

fn http_date_in(v: &[u8], this_year: impl FnOnce() -> i64) -> Option<i64> {
    let Date {
        year,
        month,
        day,
        time: [hour, minute, second],
    } = match v.iter().position(|&b| b == b',') {
        Some(3) => imf_fixdate(v)?,
        Some(n) if LONG_DAYS.contains(&&v[..n]) => rfc850_date(&v[n..], this_year)?,
        Some(_) => return None,
        None => asctime_date(v)?,
    };
    if !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

/// The parts of an HTTP-date, before they are checked for range.
struct Date {
    year: i64,
    month: i64,
    day: i64,
    /// Hour, minute, second.
    time: [i64; 3],
}

/// `Sun, 06 Nov 1994 08:49:37 GMT`.
fn imf_fixdate(v: &[u8]) -> Option<Date> {
    let v: &[u8; 29] = v.try_into().ok()?;
    if &v[3..5] != b", " || v[7] != b' ' || v[11] != b' ' || v[16] != b' ' || &v[25..] != b" GMT" {
        return None;
    }
    Some(Date {
        year: digits(&v[12..16])?,
        month: month(&v[8..11])?,
        day: digits(&v[5..7])?,
        time: time_of_day(&v[17..25])?,
    })
}

/// `, 06-Nov-94 08:49:37 GMT`: an RFC 850 date after its day name.
fn rfc850_date(v: &[u8], this_year: impl FnOnce() -> i64) -> Option<Date> {
    let v: &[u8; 24] = v.try_into().ok()?;
    if &v[..2] != b", " || v[4] != b'-' || v[8] != b'-' || v[11] != b' ' || &v[20..] != b" GMT" {
        return None;
    }
    Some(Date {
        year: two_digit_year(digits(&v[9..11])?, this_year()),
        month: month(&v[5..8])?,
        day: digits(&v[2..4])?,
        time: time_of_day(&v[12..20])?,
    })
}

/// `Sun Nov  6 08:49:37 1994`, or `Sun Nov 06 08:49:37 1994`.
fn asctime_date(v: &[u8]) -> Option<Date> {
    let v: &[u8; 24] = v.try_into().ok()?;
    if !DAYS.iter().any(|d| d[..] == v[..3])
        || v[3] != b' '
        || v[7] != b' '
        || v[10] != b' '
        || v[19] != b' '
    {
        return None;
    }
    let day = match v[8..10] {
        [b' ', units] => digits(&[units])?,
        _ => digits(&v[8..10])?,
    };
    Some(Date {
        year: digits(&v[20..24])?,
        month: month(&v[4..7])?,
        day,
        time: time_of_day(&v[11..19])?,
    })
}

/// `08:49:37`.
fn time_of_day(v: &[u8]) -> Option<[i64; 3]> {
    if v.len() != 8 || v[2] != b':' || v[5] != b':' {
        return None;
    }
    Some([digits(&v[..2])?, digits(&v[3..5])?, digits(&v[6..])?])
}

fn digits(v: &[u8]) -> Option<i64> {
    v.iter().try_fold(0i64, |n, &d| {
        d.is_ascii_digit().then(|| n * 10 + i64::from(d - b'0'))
    })
}

fn month(v: &[u8]) -> Option<i64> {
    MONTHS
        .iter()
        .position(|m| m[..] == *v)
        .map(|i| i as i64 + 1)
}

/// The year ending in the two digits `yy` that is at most 50 years after `this_year`: RFC 9110
/// §5.6.7 reads a two-digit year that would be further ahead as the century before.
fn two_digit_year(yy: i64, this_year: i64) -> i64 {
    let latest = this_year + 50;
    latest - (latest - yy).rem_euclid(100)
}

/// The current year by the system clock, which only an RFC 850 date needs.
fn this_year() -> i64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    year_of(now)
}

fn year_of(unix: i64) -> i64 {
    civil_from_days(unix.div_euclid(86_400)).0
}

/// Howard Hinnant's `days_from_civil`: days since 1970-01-01 of a proleptic Gregorian date.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// Whether a content type is worth compressing (text/*, json, javascript, xml, svg, wasm,
/// fonts that are not already compressed). `text/event-stream` is never compressed. Matched
/// on the media type without parameters, ASCII case-insensitively.
pub(crate) fn compressible(content_type: &[u8]) -> bool {
    let media = trim(
        content_type
            .split(|&b| b == b';')
            .next()
            .unwrap_or_default(),
    );
    let mut lower = [0u8; 64];
    let Some(media) = lower.get_mut(..media.len()).map(|buf| {
        buf.copy_from_slice(media);
        buf.make_ascii_lowercase();
        &*buf
    }) else {
        return false;
    };
    if media == b"text/event-stream" {
        return false;
    }
    let (kind, subtype) = match media.iter().position(|&b| b == b'/') {
        Some(i) => (&media[..i], &media[i + 1..]),
        None => return false,
    };
    match kind {
        b"text" => true,
        b"application" => {
            matches!(
                subtype,
                b"json"
                    | b"javascript"
                    | b"x-javascript"
                    | b"ecmascript"
                    | b"xml"
                    | b"wasm"
                    | b"x-ndjson"
                    | b"vnd.ms-fontobject"
            ) || subtype.ends_with(b"+json")
                || subtype.ends_with(b"+xml")
        }
        b"image" => matches!(
            subtype,
            b"svg+xml" | b"x-icon" | b"vnd.microsoft.icon" | b"bmp"
        ),
        b"font" => matches!(subtype, b"ttf" | b"otf" | b"collection"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Encoding::*;

    fn pick(accept: Option<&str>, offered: &[Encoding]) -> Option<Encoding> {
        pick_encoding(accept.map(str::as_bytes), offered, |_| true)
    }

    #[test]
    fn encoding_by_q_then_config_order() {
        assert_eq!(pick(Some("gzip, br"), &[Br, Zstd, Gzip]), Some(Br));
        assert_eq!(pick(Some("gzip, br;q=0.5"), &[Br, Zstd, Gzip]), Some(Gzip));
        assert_eq!(
            pick(Some("zstd, gzip"), &[Gzip, Zstd]),
            Some(Gzip),
            "ties follow the config"
        );
        assert_eq!(pick(Some("br;q=0, gzip;q=0.001"), &[Br, Gzip]), Some(Gzip));
        assert_eq!(pick(Some("*"), &[Zstd, Gzip]), Some(Zstd));
        assert_eq!(pick(Some("*;q=0.2, gzip;q=0.1"), &[Zstd, Gzip]), Some(Zstd));
        assert_eq!(pick(Some("x-gzip"), &[Gzip]), Some(Gzip));
        assert_eq!(pick(Some("GZIP;Q=1.0"), &[Gzip]), Some(Gzip));
    }

    #[test]
    fn identity_when_nothing_acceptable() {
        assert_eq!(pick(None, &[Br, Gzip]), None);
        assert_eq!(pick(Some(""), &[Br, Gzip]), None);
        assert_eq!(pick(Some("identity"), &[Br, Gzip]), None);
        assert_eq!(pick(Some("br;q=0"), &[Br]), None);
        assert_eq!(pick(Some("identity;q=0"), &[Br]), None);
        assert_eq!(
            pick(Some("br;q=2"), &[Br]),
            None,
            "an invalid qvalue is ignored"
        );
        assert_eq!(pick(Some("gzip"), &[]), None);
    }

    #[test]
    fn only_available_encodings() {
        assert_eq!(
            pick_encoding(Some(b"br, gzip"), &[Br, Gzip], |e| e == Gzip),
            Some(Gzip)
        );
    }

    /// The request `fields` evaluated against a representation tagged `etag`.
    fn evaluate(fields: &[(&str, &str)], etag: &str, modified: Option<i64>) -> Conditional {
        let mut request = Fields::default();
        for (name, value) in fields {
            request.push(name.as_bytes(), value.as_bytes());
        }
        let ours = Validators {
            etag: etag.as_bytes(),
            modified,
        };
        conditional(&request, &ours)
    }

    /// If-None-Match and If-Modified-Since against a file of this mtime (none at 1).
    fn cond(inm: Option<&str>, ims: Option<&str>, etag: &str, mtime: i64) -> Conditional {
        let fields: Vec<_> = [("If-None-Match", inm), ("If-Modified-Since", ims)]
            .into_iter()
            .filter_map(|(name, value)| Some((name, value?)))
            .collect();
        evaluate(&fields, etag, (mtime > 1).then_some(mtime))
    }

    #[test]
    fn if_match_uses_strong_comparison() {
        use Conditional::*;
        let if_match = |list: &str, etag: &str| evaluate(&[("If-Match", list)], etag, None);
        assert_eq!(if_match(r#""a""#, r#""a""#), Proceed);
        assert_eq!(if_match(r#""b", "a""#, r#""a""#), Proceed);
        assert_eq!(if_match("*", r#""a""#), Proceed);
        assert_eq!(if_match(r#"W/"a""#, r#""a""#), PreconditionFailed);
        assert_eq!(if_match(r#""a""#, r#"W/"a""#), PreconditionFailed);
        assert_eq!(if_match(r#""b""#, r#""a""#), PreconditionFailed);
        assert_eq!(if_match("a", r#""a""#), PreconditionFailed);
    }

    #[test]
    fn if_unmodified_since_only_without_if_match() {
        use Conditional::*;
        let date = "Sun, 06 Nov 1994 08:49:37 GMT";
        let ius = [("If-Unmodified-Since", date)];
        assert_eq!(evaluate(&ius, r#""a""#, Some(784111777)), Proceed);
        assert_eq!(
            evaluate(&ius, r#""a""#, Some(784111778)),
            PreconditionFailed
        );
        assert_eq!(evaluate(&ius, r#""a""#, None), Proceed);
        assert_eq!(
            evaluate(
                &[("If-Match", r#""a""#), ("If-Unmodified-Since", date)],
                r#""a""#,
                Some(784111778)
            ),
            Proceed,
            "If-Match present: If-Unmodified-Since is ignored"
        );
        assert_eq!(
            evaluate(&[("If-Unmodified-Since", "yesterday")], r#""a""#, Some(7)),
            Proceed
        );
    }

    #[test]
    fn preconditions_in_order_and_over_several_lines() {
        use Conditional::*;
        let date = "Sun, 06 Nov 1994 08:49:37 GMT";
        let a = r#""a""#;
        assert_eq!(
            evaluate(&[("If-Match", r#""b""#), ("If-None-Match", a)], a, None),
            PreconditionFailed
        );
        assert_eq!(
            evaluate(&[("If-Match", a), ("If-None-Match", a)], a, None),
            NotModified
        );
        assert_eq!(
            evaluate(
                &[("If-Unmodified-Since", date), ("If-None-Match", a)],
                a,
                Some(784111778)
            ),
            PreconditionFailed
        );
        assert_eq!(
            evaluate(
                &[("If-None-Match", r#""b""#), ("If-None-Match", a)],
                a,
                None
            ),
            NotModified
        );
        assert_eq!(
            evaluate(&[("If-Match", r#""b""#), ("If-Match", a)], a, None),
            Proceed
        );
        assert_eq!(
            evaluate(
                &[("If-Modified-Since", date), ("If-Modified-Since", date)],
                a,
                Some(784111777)
            ),
            Proceed,
            "a date field of two members is ignored"
        );
    }

    #[test]
    fn if_none_match_uses_weak_comparison() {
        use Conditional::*;
        assert_eq!(cond(Some(r#""a""#), None, r#""a""#, 1), NotModified);
        assert_eq!(cond(Some(r#"W/"a""#), None, r#""a""#, 1), NotModified);
        assert_eq!(cond(Some(r#""a""#), None, r#"W/"a""#, 1), NotModified);
        assert_eq!(cond(Some(r#""b", "a""#), None, r#""a""#, 1), NotModified);
        assert_eq!(cond(Some(r#""b""#), None, r#""a""#, 1), Proceed);
        assert_eq!(cond(Some("*"), None, r#""a""#, 1), NotModified);
        assert_eq!(cond(Some(r#""a,b""#), None, r#""a,b""#, 1), NotModified);
        assert_eq!(cond(Some(r#""a""#), None, r#""a,b""#, 1), Proceed);
        assert_eq!(
            cond(Some("a"), None, "a", 1),
            Proceed,
            "an unquoted tag is not an entity-tag"
        );
        assert_eq!(cond(Some(r#""a"#), None, r#""a""#, 1), Proceed);
    }

    #[test]
    fn if_modified_since_only_without_if_none_match() {
        use Conditional::*;
        let date = "Sun, 06 Nov 1994 08:49:37 GMT";
        assert_eq!(cond(None, Some(date), r#""a""#, 784111777), NotModified);
        assert_eq!(cond(None, Some(date), r#""a""#, 784111700), NotModified);
        assert_eq!(cond(None, Some(date), r#""a""#, 784111778), Proceed);
        assert_eq!(
            cond(Some(r#""b""#), Some(date), r#""a""#, 784111700),
            Proceed,
            "If-None-Match present: If-Modified-Since is ignored"
        );
        assert_eq!(
            cond(None, Some(date), r#""a""#, 1),
            Proceed,
            "store files have no Last-Modified to compare"
        );
        assert_eq!(
            cond(None, Some("Sunday, 06-Nov-94 08:49:37 GMT"), r#""a""#, 7),
            NotModified
        );
        assert_eq!(cond(None, None, r#""a""#, 7), Proceed);
    }

    fn ranged(header: &str, len: u64) -> RangeDecision {
        range(Some(header.as_bytes()), None, Some(br#""e""#), len)
    }

    #[test]
    fn single_byte_ranges() {
        use RangeDecision::*;
        assert_eq!(ranged("bytes=0-499", 10000), Partial(0..500));
        assert_eq!(ranged("bytes=500-999", 10000), Partial(500..1000));
        assert_eq!(ranged("bytes=-500", 10000), Partial(9500..10000));
        assert_eq!(ranged("bytes=9500-", 10000), Partial(9500..10000));
        assert_eq!(ranged("bytes=0-0", 10000), Partial(0..1));
        assert_eq!(ranged("bytes=-1", 10000), Partial(9999..10000));
        assert_eq!(ranged("bytes=0-99999", 10000), Partial(0..10000));
        assert_eq!(ranged("bytes=-20000", 10000), Partial(0..10000));
        assert_eq!(ranged("BYTES=0-1", 10000), Partial(0..2));
        assert_eq!(ranged("bytes= 0-1 ,", 10000), Partial(0..2));
        assert_eq!(
            ranged("bytes=0-99999999999999999999999", 10),
            Partial(0..10)
        );
    }

    #[test]
    fn unsatisfiable_ranges() {
        use RangeDecision::*;
        assert_eq!(ranged("bytes=10000-", 10000), NotSatisfiable);
        assert_eq!(ranged("bytes=10000-10001", 10000), NotSatisfiable);
        assert_eq!(ranged("bytes=-0", 10000), NotSatisfiable);
        assert_eq!(ranged("bytes=0-", 0), NotSatisfiable);
        assert_eq!(ranged("bytes=99999999999999999999999-", 10), NotSatisfiable);
    }

    #[test]
    fn ignored_ranges_serve_the_full_representation() {
        use RangeDecision::*;
        assert_eq!(ranged("bytes=0-0,-1", 10000), Full, "multi-range");
        assert_eq!(ranged("bytes=500-499", 10000), Full, "last before first");
        assert_eq!(ranged("items=0-1", 10000), Full, "other unit");
        assert_eq!(ranged("bytes=a-b", 10000), Full);
        assert_eq!(ranged("bytes=-", 10000), Full);
        assert_eq!(ranged("bytes=5", 10000), Full);
        assert_eq!(ranged("bytes=+1-2", 10000), Full);
        assert_eq!(ranged("bytes=-5", 0), Full, "a suffix of nothing");
        assert_eq!(range(None, None, Some(br#""e""#), 10), Full);
    }

    #[test]
    fn if_range_needs_the_strong_etag() {
        use RangeDecision::*;
        let r = |if_range: &str, etag: &str| {
            range(
                Some(b"bytes=0-1"),
                Some(if_range.as_bytes()),
                Some(etag.as_bytes()),
                10,
            )
        };
        assert_eq!(r(r#""e""#, r#""e""#), Partial(0..2));
        assert_eq!(r(r#""f""#, r#""e""#), Full);
        assert_eq!(r(r#"W/"e""#, r#""e""#), Full);
        assert_eq!(r(r#""e""#, r#"W/"e""#), Full);
        assert_eq!(r("Sun, 06 Nov 1994 08:49:37 GMT", r#""e""#), Full);
    }

    #[test]
    fn http_dates() {
        let s = |unix| String::from_utf8(http_date(unix).to_vec()).unwrap();
        assert_eq!(s(784111777), "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(s(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(s(951782400), "Tue, 29 Feb 2000 00:00:00 GMT");
        assert_eq!(s(253402300799), "Fri, 31 Dec 9999 23:59:59 GMT");
        assert_eq!(
            parse_http_date(b"Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784111777)
        );
        assert_eq!(
            parse_http_date(b"Tue, 29 Feb 2000 00:00:00 GMT"),
            Some(951782400)
        );
        assert_eq!(parse_http_date(b"Sun, 06 Nov 1994 08:49:37 UTC"), None);
        assert_eq!(parse_http_date(b"Sun, 06 Nov 1994 24:49:37 GMT"), None);
        assert_eq!(parse_http_date(b"Sun, 06 Xyz 1994 08:49:37 GMT"), None);
        assert_eq!(
            parse_http_date(b"Sunday, 06-Nov-94 08:49:37 GMT"),
            Some(784111777)
        );
        assert_eq!(
            parse_http_date(b"Sun Nov  6 08:49:37 1994"),
            Some(784111777)
        );
        assert_eq!(
            parse_http_date(b"Sun Nov 06 08:49:37 1994"),
            Some(784111777)
        );
        assert_eq!(parse_http_date(b"Sun, 06-Nov-94 08:49:37 GMT"), None);
        assert_eq!(parse_http_date(b"Sunday, 06-Nov-94 08:49:37 UTC"), None);
        assert_eq!(parse_http_date(b"Sun Nov  6 08:49:37 94"), None);
        assert_eq!(parse_http_date(b"Xyz Nov  6 08:49:37 1994"), None);
    }

    #[test]
    fn two_digit_years_are_at_most_50_years_ahead() {
        assert_eq!(two_digit_year(94, 2026), 1994);
        assert_eq!(two_digit_year(37, 2026), 2037);
        assert_eq!(two_digit_year(76, 2026), 2076);
        assert_eq!(two_digit_year(77, 2026), 1977);
        assert_eq!(two_digit_year(26, 2026), 2026);
        assert_eq!(two_digit_year(5, 2090), 2105);
    }

    #[test]
    fn content_types_by_extension() {
        for (path, want) in [
            ("/index.html", "text/html; charset=utf-8"),
            (
                "/_app/immutable/entry/app.ABC.JS",
                "text/javascript; charset=utf-8",
            ),
            ("/_astro/index.Bx1.css", "text/css; charset=utf-8"),
            ("/_md/blog.md", "text/markdown; charset=utf-8"),
            ("/robots.txt", "text/plain; charset=utf-8"),
            ("/manifest.webmanifest", "application/manifest+json"),
            ("/fonts/inter.woff2", "font/woff2"),
            ("/og/post.avif", "image/avif"),
            ("/favicon.ico", "image/vnd.microsoft.icon"),
            ("/sitemap.xml", "text/xml; charset=utf-8"),
            ("/app.wasm", "application/wasm"),
            ("/README", "application/octet-stream"),
            ("/dir.d/README", "application/octet-stream"),
            ("/x.averyveryverylongextension", "application/octet-stream"),
            ("/x.unknown", "application/octet-stream"),
        ] {
            assert_eq!(content_type(path.as_bytes()), want, "{path}");
        }
    }

    #[test]
    fn compressible_types() {
        for t in [
            "text/html; charset=utf-8",
            "Text/CSS",
            "application/json",
            "application/rss+xml",
            "application/manifest+json",
            "image/svg+xml",
            "application/wasm",
            "font/ttf",
        ] {
            assert!(compressible(t.as_bytes()), "{t}");
        }
        for t in [
            "text/event-stream",
            "image/png",
            "font/woff2",
            "application/octet-stream",
            "application/zip",
            "",
            "text",
        ] {
            assert!(!compressible(t.as_bytes()), "{t}");
        }
    }
}
