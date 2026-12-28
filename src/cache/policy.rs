//! The rules of a shared cache (RFC 9111): which responses it may store, how long each is
//! fresh, how old it is, when it may be served stale (RFC 5861), how a 304 updates it, which
//! requests a stored response answers, and what `Cache-Status` (RFC 9211) says about it. Pure:
//! no IO, no clock, no locks. Times are whole unix seconds that the caller reads.
//!
//! Where the RFC leaves a choice, the answer that reuses less is taken: a response whose
//! freshness is malformed or contradicts itself is stale, and a directive that restricts
//! counts even when it is written badly, while one that permits counts only when written well.
//!
//! A cache on disk outlives the program that filled it. A change that makes these rules stricter,
//! about what is stored or whom it answers, needs another `FORMAT` in `store::disk::saved`, or
//! what an earlier version stored is served against it.

use super::store::Meta;
use crate::encode::Encoding;
use crate::files::negotiate::{accepted_q, entity_tag, parse_http_date_at};
use crate::msg::{Fields, HeaderName, Known, Method, RequestHead, ResponseHead, Status};
use smallvec::SmallVec;
use std::io::Write;

/// The largest number of seconds kept, for "infinity" (RFC 9111 §1.2.2): larger ones, and sums
/// that pass it, become this.
const FOREVER: u32 = 1 << 31;

/// How far behind the receipt of a response a clock may read before it counts as set back.
/// Cores that read their clocks at different moments differ by about a second.
const CLOCK_SLACK: i64 = 2;

fn seconds(n: i64) -> u32 {
    n.clamp(0, i64::from(FOREVER)) as u32
}

// ---- Requests ----

/// What the cache does with a request, before any lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    /// Goes to the origin as if there were no cache; `Cache-Status` gives the reason.
    NotHandled(Forwarded),
    /// May be answered by a stored response.
    Handled(Asked),
}

/// What a request the cache handles says about storing and reusing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Asked {
    /// The answer may be stored: a GET without `no-store`. One with a Range is answered with a part,
    /// so a step that stores no parts has to take this back.
    pub store: bool,
    /// The request has a Range, which is only for a GET (RFC 9110 §14.2).
    pub range: bool,
    /// The request has Authorization: only a response with [`Freshness::authorized`] may be
    /// stored for it or answer it (RFC 9111 §3.5).
    pub authorization: bool,
    /// The request has a Cookie that is the client's own, so what it gets may be made for one
    /// user: only a response with [`Freshness::stated`] may be stored for it or answer it. The
    /// RFC asks for less.
    pub cookie: bool,
}

/// Classifies a request. `has_body`: it has content, which the head alone does not say in
/// HTTP/2 and HTTP/3. If-Match and If-Unmodified-Since are for the origin to evaluate
/// (RFC 9111 §4.3.2). The advisory directives (`no-cache`, `max-age`, ...) are not honored
/// (§5.2.1).
pub(crate) fn classify(req: &RequestHead, has_body: bool) -> Class {
    let fields = &req.fields;
    if !matches!(req.method, Method::Get | Method::Head) {
        return Class::NotHandled(Forwarded::Method);
    }
    if has_body
        || [Known::Upgrade, Known::IfMatch, Known::IfUnmodifiedSince]
            .iter()
            .any(|&tag| fields.get(tag).is_some())
    {
        return Class::NotHandled(Forwarded::Bypass);
    }
    Class::Handled(Asked {
        store: req.method == Method::Get && !Directives::of(fields).no_store,
        range: req.method == Method::Get && fields.get(Known::Range).is_some(),
        authorization: fields.get(Known::Authorization).is_some(),
        cookie: fields.has_own(Known::Cookie),
    })
}

// ---- Cache-Control ----

/// The argument of a directive that takes seconds: `None` when the directive is absent,
/// `Some(None)` when its value is no number or two of its values differ.
type Delta = Option<Option<u32>>;

/// The directives of a message's Cache-Control that bind a shared cache.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Directives {
    no_store: bool,
    /// With or without field names (RFC 9111 §5.2.2.4 lets a cache treat both alike).
    no_cache: bool,
    /// With or without field names (§5.2.2.7).
    private: bool,
    public: bool,
    /// `must-revalidate` or `proxy-revalidate`.
    revalidate: bool,
    /// A directive lets a shared cache answer requests with Authorization (§3.5).
    authorized: bool,
    max_age: Delta,
    s_maxage: Delta,
    stale_while_revalidate: Delta,
    stale_if_error: Delta,
    /// Some of the field is not `#cache-directive`.
    malformed: bool,
}

impl Directives {
    /// Reads every Cache-Control line. Past a malformed part, reading goes on at the next
    /// token: what a parser with other ideas of quoting would take for `no-store` is one here.
    fn of(fields: &Fields) -> Directives {
        let mut all = Directives::default();
        for line in fields.values_known(Known::CacheControl) {
            all.read(line);
        }
        all
    }

    fn read(&mut self, mut rest: &[u8]) {
        // Whether a comma, or the start of the line, precedes `rest`.
        let mut separated = true;
        while let Some(&b) = rest.first() {
            match b {
                b' ' | b'\t' => rest = &rest[1..],
                b',' => {
                    separated = true;
                    rest = &rest[1..];
                }
                _ => {
                    let (name, tail) = token(rest);
                    if name.is_empty() {
                        self.malformed = true;
                        rest = &rest[1..];
                        continue;
                    }
                    self.malformed |= !separated;
                    separated = false;
                    rest = tail;
                    let mut argument = None;
                    if let Some(value) = tail.strip_prefix(b"=") {
                        match token_or_quoted(value) {
                            Some((value, tail)) => {
                                argument = Some(value);
                                rest = tail;
                            }
                            None => {
                                self.malformed = true;
                                argument = Some(&[]);
                                rest = value;
                            }
                        }
                    }
                    self.directive(name, argument);
                }
            }
        }
    }

    fn directive(&mut self, name: &[u8], argument: Option<&[u8]>) {
        let is = |directive: &[u8]| name.eq_ignore_ascii_case(directive);
        let bare = argument.is_none();
        if is(b"no-store") {
            self.no_store = true;
        } else if is(b"no-cache") {
            self.no_cache = true;
        } else if is(b"private") {
            self.private = true;
        } else if is(b"public") {
            self.public |= bare;
            self.authorized |= bare;
        } else if is(b"must-revalidate") {
            self.revalidate = true;
            self.authorized |= bare;
        } else if is(b"proxy-revalidate") {
            self.revalidate = true;
        } else if is(b"max-age") {
            add(&mut self.max_age, argument);
        } else if is(b"s-maxage") {
            add(&mut self.s_maxage, argument);
        } else if is(b"stale-while-revalidate") {
            add(&mut self.stale_while_revalidate, argument);
        } else if is(b"stale-if-error") {
            add(&mut self.stale_if_error, argument);
        }
    }

    /// Whether a response may answer requests with Authorization.
    fn authorized(&self) -> bool {
        self.authorized || self.s_maxage.flatten().is_some()
    }
}

/// Adds a value of a directive to those seen: a second one that differs leaves none valid.
fn add(seen: &mut Delta, argument: Option<&[u8]>) {
    let value = argument.and_then(digits).map(seconds);
    *seen = Some(match *seen {
        Some(before) if before != value => None,
        _ => value,
    });
}

/// `1*DIGIT`, saturating.
fn digits(v: &[u8]) -> Option<i64> {
    if v.is_empty() {
        return None;
    }
    v.iter().try_fold(0i64, |n, &d| {
        d.is_ascii_digit()
            .then(|| n.saturating_mul(10).saturating_add(i64::from(d - b'0')))
    })
}

/// The token `v` starts with, maybe empty, and what follows it.
fn token(v: &[u8]) -> (&[u8], &[u8]) {
    let end = v.iter().position(|&b| !crate::msg::is_tchar(b));
    v.split_at(end.unwrap_or(v.len()))
}

/// The token, or the inside of the quoted-string, that `v` starts with, and what follows it.
/// Escapes are left in: no argument read here needs one. `None` when it starts with neither or
/// the string does not end.
fn token_or_quoted(v: &[u8]) -> Option<(&[u8], &[u8])> {
    let Some(inside) = v.strip_prefix(b"\"") else {
        return Some(token(v)).filter(|(token, _)| !token.is_empty());
    };
    let mut escaped = false;
    let end = inside.iter().position(|&b| {
        let ends = b == b'"' && !escaped;
        escaped = b == b'\\' && !escaped;
        ends
    })?;
    Some((&inside[..end], &inside[end + 1..]))
}

// ---- Storing ----

/// What the config gives responses whose origin does not say.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Defaults {
    /// The freshness lifetime the config gives the response's status. The operator who names a
    /// 302 speaks for the origin, as a gateway does (RFC 9110 §3.7).
    pub ttl: Option<u32>,
    pub stale_while_revalidate: u32,
    pub stale_if_error: u32,
}

/// What a response's head does not say about how it came.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Arrival {
    /// When the request that it answers was sent.
    pub requested: i64,
    /// When its head arrived.
    pub received: i64,
    /// The whole seconds that passed in between. The two above can differ by one more, when the
    /// clock's second changed on the way, and that would be all of a `max-age=1`.
    pub delay: u32,
    /// Its body ends where the connection does, so a truncated one looks whole.
    pub until_close: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Storable {
    Yes(Freshness),
    No {
        /// No other request would have got a response that can be stored either, as far as this
        /// response tells.
        for_everyone: bool,
    },
}

/// Whether the response `head` to a request that asked `asked` may be stored, and for how long
/// it is fresh (RFC 9111 §3, §4.2). The freshness lifetime is the first of `X-Accel-Expires`,
/// `s-maxage`, `max-age`, `Expires` less `Date`, and the config's.
pub(crate) fn storable(
    asked: Asked,
    head: &ResponseHead,
    defaults: &Defaults,
    arrival: Arrival,
) -> Storable {
    let fields = &head.fields;
    let control = Directives::of(fields);
    let code = head.status.code();
    if arrival.until_close
        || control.no_store
        || control.private
        || other(fields, b"set-cookie").next().is_some()
        || fields.values_known(Known::ContentType).any(is_event_stream)
        || Vary::of(fields).is_none()
    {
        return Storable::No { for_everyone: true };
    }
    if !status_is_stored(code) {
        // These answer a range or a condition of the request.
        let for_everyone = !matches!(code, 206 | 304 | 412 | 416);
        return Storable::No { for_everyone };
    }

    let received = arrival.received;
    // A response without Date was generated when it arrived (RFC 9110 §6.6.1).
    let date = match single(fields.values_known(Known::Date)) {
        None => Some(received),
        Some(line) => line.and_then(|v| date(v, received)),
    };
    let initial_age = initial_age(fields, date, arrival);
    let stated = stated_lifetime(&control, fields, date, initial_age, received);
    let lifetime = match (stated, defaults.ttl) {
        (Some(stated), _) => stated,
        (None, Some(ttl)) => Some(ttl.min(FOREVER)),
        (None, _) if control.no_cache => None,
        (None, _) => return Storable::No { for_everyone: true },
    };
    let validate = control.no_cache || lifetime.is_none();
    let lifetime = lifetime.unwrap_or(0);
    if (validate || initial_age >= lifetime) && validators(head, received).is_none() {
        return Storable::No { for_everyone: true };
    }

    // `no-cache` is a word on reuse too.
    let said = stated.is_some() || control.no_cache;
    // To be asked each time is no word on whom the response is for, and the answer about a date
    // is none on the body: a 304 to one user may be about a page of another's. A tag names it.
    let reused = !validate && lifetime > 0;
    let tagged = || validators(head, received).is_some_and(|v| v.etag.is_some());
    let stated = said && (reused || tagged());

    // RFC 9111 §4.2.4: these forbid serving it stale, whatever else allows it.
    let never_stale = validate || control.revalidate;
    let stale_for = |said: Delta, default: u32| match said {
        _ if never_stale => 0,
        // Also beside `s-maxage`, which alone forbids it (§5.2.2.10): an origin that sends
        // `s-maxage=60, stale-while-revalidate=300` asks for both.
        Some(said) => said.unwrap_or(0),
        // An origin that sends a response already stale wants every use validated (§4.2).
        None if lifetime == 0 || control.s_maxage.is_some() => 0,
        None => default.min(FOREVER),
    };
    let freshness = Freshness {
        date: date.unwrap_or(received),
        received,
        initial_age,
        lifetime,
        stale_while_revalidate: stale_for(
            control.stale_while_revalidate,
            defaults.stale_while_revalidate,
        ),
        stale_if_error: stale_for(control.stale_if_error, defaults.stale_if_error),
        validate,
        stated,
        // A lifetime of the config's is not the origin's word on sharing.
        authorized: said && control.authorized(),
    };
    if !asked.store || !freshness.shared_with(asked) {
        return Storable::No {
            for_everyone: false,
        };
    }
    Storable::Yes(freshness)
}

/// The statuses stored: final, understood by this cache, and answering for the whole resource.
pub(crate) fn status_is_stored(code: u16) -> bool {
    matches!(
        code,
        200 | 203 | 204 | 300 | 301 | 302 | 307 | 308 | 404 | 405 | 410 | 414 | 501
    )
}

fn is_event_stream(content_type: &[u8]) -> bool {
    let media = content_type.split(|&b| b == b';').next();
    media.is_some_and(|m| m.trim_ascii().eq_ignore_ascii_case(b"text/event-stream"))
}

/// The lifetime the origin states: `None` when it says nothing about freshness, `Some(None)`
/// when what it says is unusable or, by `X-Accel-Expires: 0`, that the response is not to be
/// reused without asking.
fn stated_lifetime(
    control: &Directives,
    fields: &Fields,
    date_value: Option<i64>,
    initial_age: u32,
    received: i64,
) -> Delta {
    if control.malformed {
        return Some(None);
    }
    if let Some(line) = single(other(fields, b"x-accel-expires")) {
        return Some(line.and_then(|v| match v.strip_prefix(b"@") {
            // A time of the cache's clock, however old the response was when it came.
            Some(at) => match seconds(digits(at)?.saturating_sub(received)) {
                0 => None,
                left => Some(left.saturating_add(initial_age).min(FOREVER)),
            },
            None => digits(v).map(seconds).filter(|&n| n > 0),
        }));
    }
    control.s_maxage.or(control.max_age).or_else(|| {
        let line = single(other(fields, b"expires"))?;
        let expires = line.and_then(|v| date(v, received));
        Some(
            expires
                .zip(date_value)
                .map(|(expires, date)| seconds(expires.saturating_sub(date))),
        )
    })
}

/// `corrected_initial_age` (RFC 9111 §4.2.3).
fn initial_age(fields: &Fields, date_value: Option<i64>, arrival: Arrival) -> u32 {
    // A response with a Date no older than the request was made for it: its age is within the delay.
    let apparent_age = match date_value {
        Some(date) if date < arrival.requested => arrival.received.saturating_sub(date),
        _ => 0,
    };
    // The first member counts, and an invalid one is no Age (§5.1).
    let age_value = other(fields, b"age")
        .next()
        .and_then(|line| line.split(|&b| b == b',').next())
        .and_then(|first| digits(first.trim_ascii()))
        .unwrap_or(0);
    seconds(apparent_age.max(age_value.saturating_add(i64::from(arrival.delay))))
}

/// The values of the live fields named `name`, a name that has no [`Known`] tag.
fn other<'a>(fields: &'a Fields, name: &'static [u8]) -> impl Iterator<Item = &'a [u8]> {
    debug_assert_eq!(Known::from_lowercase(name), Known::Other);
    fields
        .live()
        .filter(move |&(n, _, tag)| tag == Known::Other && n == name)
        .map(|(_, value, _)| value)
}

/// The value of a field that is not a list: `None` without one, `Some(None)` when its lines
/// differ.
fn single<'a>(mut lines: impl Iterator<Item = &'a [u8]>) -> Option<Option<&'a [u8]>> {
    let first = lines.next()?;
    Some(lines.all(|line| line == first).then_some(first))
}

/// An HTTP-date in any case (RFC 9111 §4.2), read when the clock says `now`.
fn date(v: &[u8], now: i64) -> Option<i64> {
    // The longest is 33 bytes: `Wednesday, 06-Nov-94 08:49:37 GMT`.
    let mut buf = [0u8; 40];
    let out = buf.get_mut(..v.len())?;
    let mut inside = false;
    for (out, &b) in out.iter_mut().zip(v) {
        *out = match inside {
            true => b.to_ascii_lowercase(),
            false => b.to_ascii_uppercase(),
        };
        inside = b.is_ascii_alphabetic();
    }
    if let Some(at) = out.len().checked_sub(3)
        && out[at..] == *b"Gmt"
    {
        out[at..].make_ascii_uppercase();
    }
    parse_http_date_at(out, now)
}

// ---- Freshness ----

/// How long a stored response may be used. Plain numbers, to be written into a record and read
/// back; every answer about it is computed from the clock its reader passes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Freshness {
    /// The response's Date, or when it was received if it has no valid one.
    pub date: i64,
    /// When the response was received, or last validated.
    pub received: i64,
    /// Its age then.
    pub initial_age: u32,
    pub lifetime: u32,
    /// How long after its lifetime it may be served while it is revalidated (RFC 5861 §3).
    pub stale_while_revalidate: u32,
    /// How long after its lifetime it may be served in place of an error (RFC 5861 §4).
    pub stale_if_error: u32,
    /// Never used without a successful validation.
    pub validate: bool,
    /// The origin said itself that it may be reused, for a time or while its ETag holds; the
    /// config's lifetime did not stand in. May answer requests with a Cookie.
    pub stated: bool,
    /// May answer requests with Authorization (RFC 9111 §3.5).
    pub authorized: bool,
}

/// What a stored response may be used for, from most to least.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum State {
    Fresh,
    /// To be served at once while one request revalidates it.
    StaleWhileRevalidate,
    /// To be revalidated first, and served if that ends in an error.
    StaleIfError,
    /// Not to be served unless a validation succeeds.
    MustValidate,
}

impl Meta for Freshness {
    const LEN: usize = 33;

    fn write(&self, out: &mut Vec<u8>) {
        for time in [self.date, self.received] {
            out.extend_from_slice(&time.to_le_bytes());
        }
        let (revalidate, error) = (self.stale_while_revalidate, self.stale_if_error);
        for seconds in [self.initial_age, self.lifetime, revalidate, error] {
            out.extend_from_slice(&seconds.to_le_bytes());
        }
        let flags = [self.validate, self.stated, self.authorized];
        out.push(
            (0..)
                .zip(flags)
                .map(|(bit, flag)| u8::from(flag) << bit)
                .sum(),
        );
    }

    fn read(bytes: &[u8]) -> Option<Freshness> {
        let (times, rest) = bytes.split_at_checked(16)?;
        let (seconds, flags) = rest.split_at_checked(16)?;
        let time = |at: usize| Some(i64::from_le_bytes(*times.as_chunks().0.get(at)?));
        let seconds = |at: usize| Some(u32::from_le_bytes(*seconds.as_chunks().0.get(at)?));
        let flags = *flags.first()?;
        Some(Freshness {
            date: time(0)?,
            received: time(1)?,
            initial_age: seconds(0)?,
            lifetime: seconds(1)?,
            stale_while_revalidate: seconds(2)?,
            stale_if_error: seconds(3)?,
            validate: flags & 1 != 0,
            stated: flags & 2 != 0,
            authorized: flags & 4 != 0,
        })
    }

    fn variant(head: &[u8]) -> Option<&[u8]> {
        super::record::variant(head)
    }

    fn travels(key: &[u8]) -> bool {
        !super::compressed::is_key(key)
    }
}

impl Freshness {
    /// Whether the response may be stored for the request, and answer it, by whose they are.
    pub fn shared_with(&self, asked: Asked) -> bool {
        (self.authorized || !asked.authorization) && (self.stated || !asked.cookie)
    }

    /// Whether it was stale when it was received: each use of it takes an answer of the origin.
    pub fn never_fresh(&self) -> bool {
        self.validate || self.initial_age >= self.lifetime
    }

    /// `current_age` (RFC 9111 §4.2.3): the value of the Age field of an answer sent `now`.
    pub fn age(&self, now: i64) -> u32 {
        let resident_time = now.saturating_sub(self.received).max(0);
        seconds(resident_time.saturating_add(i64::from(self.initial_age)))
    }

    /// The seconds of freshness left `now`, negative once it is stale.
    pub fn ttl(&self, now: i64) -> i64 {
        i64::from(self.lifetime) - i64::from(self.age(now))
    }

    /// A clock that reads clearly less than when the response arrived has been set back, and
    /// says nothing about its age.
    pub fn state(&self, now: i64) -> State {
        if self.validate || now < self.received.saturating_sub(CLOCK_SLACK) {
            return State::MustValidate;
        }
        let stale_for = -self.ttl(now);
        if stale_for < 0 {
            State::Fresh
        } else if stale_for < i64::from(self.stale_while_revalidate) {
            State::StaleWhileRevalidate
        } else if stale_for < i64::from(self.stale_if_error) {
            State::StaleIfError
        } else {
            State::MustValidate
        }
    }
}

// ---- Validation ----

/// What a request that revalidates a stored response sends: the tag in If-None-Match, the date
/// in If-Modified-Since, both when there are both (RFC 9111 §4.3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StoredValidators<'a> {
    pub etag: Option<&'a [u8]>,
    pub last_modified: Option<&'a [u8]>,
}

/// The validators of a stored response, `None` when it has none to use. A 304 stands for a 200
/// (RFC 9110 §15.4.5), so only one can be revalidated: a stored 404 whose Last-Modified is
/// later than that of a file which exists by then would be confirmed.
pub(crate) fn validators(head: &ResponseHead, now: i64) -> Option<StoredValidators<'_>> {
    if !matches!(head.status.code(), 200 | 203) {
        return None;
    }
    let valid = |tag, is_valid: &dyn Fn(&[u8]) -> bool| {
        single(head.fields.values_known(tag))
            .flatten()
            .filter(|v| is_valid(v))
    };
    let found = StoredValidators {
        etag: valid(Known::ETag, &|v| entity_tag(v).is_some()),
        last_modified: valid(Known::LastModified, &|v| date(v, now).is_some()),
    };
    (found.etag.is_some() || found.last_modified.is_some()).then_some(found)
}

/// Whether the 304 `answer` confirms the stored response, whose [`validators`] were the only
/// ones in the request (RFC 9111 §4.3.4). A tag decides alone, compared weakly as the origin
/// compared it (RFC 9110 §13.1.2): one that compresses its 200s has a weak tag on those and a
/// strong one on the 304. Without a tag Last-Modified decides, and a 304 without either says
/// that what the request named still holds.
fn selects(stored: &ResponseHead, answer: &ResponseHead, now: i64) -> bool {
    let Some(ours) = validators(stored, now) else {
        return false;
    };
    let of = |tag| single(answer.fields.values_known(tag));
    let opaque = |tag| entity_tag(tag).map(|(_, opaque)| opaque);
    if answer.status != Status::NOT_MODIFIED {
        false
    } else if let Some(theirs) = of(Known::ETag) {
        let theirs = theirs.and_then(opaque);
        theirs.is_some() && theirs == ours.etag.and_then(opaque)
    } else if let Some(theirs) = of(Known::LastModified) {
        let theirs = theirs.and_then(|v| date(v, now));
        theirs.is_some() && theirs == ours.last_modified.and_then(|v| date(v, now))
    } else {
        true
    }
}

/// Updates the stored head with the fields of the 304 `answer` (RFC 9111 §3.2), or returns
/// `false` and changes nothing when the 304 is not about this response. [`storable`] judges the
/// result like any other head: the 304 may have brought what forbids to store it.
///
/// Each field of the 304 replaces the stored ones of its name, but for those that are never
/// stored and those that describe the stored body. ETag is one of these: a strong tag that
/// confirms a weak one names other bytes. Age and Date tell when a message was made, so the
/// stored ones go even when the 304 has none.
pub(crate) fn freshen(stored: &mut ResponseHead, answer: &ResponseHead, now: i64) -> bool {
    if !selects(stored, answer, now) {
        return false;
    }
    let updates = || {
        answer.fields.live().filter(|&(name, _, tag)| {
            is_stored(&answer.fields, name, tag)
                && !matches!(
                    tag,
                    Known::ContentLength | Known::ContentEncoding | Known::ETag
                )
                && name != b"content-range"
        })
    };
    let Fields { buf, table, .. } = &mut stored.fields;
    for field in table.iter_mut().filter(|f| f.live) {
        let name = field.name.get(buf);
        field.live = !(field.tag == Known::Date
            || name == b"age"
            || updates().any(|(theirs, _, _)| theirs == name));
    }
    for (name, value, tag) in updates() {
        stored.fields.push_lowercase(name, tag, value, false);
    }
    true
}

/// Whether a response's field may be stored (RFC 9111 §3.1): not one for a single hop, one the
/// response's Connection names, or one for the proxy that forwarded the request.
pub(crate) fn is_stored(fields: &Fields, name: &[u8], tag: Known) -> bool {
    !(tag.hop_by_hop()
        || matches!(
            name,
            b"proxy-authenticate" | b"proxy-authentication-info" | b"proxy-authorization"
        )
        || fields.has_token(Known::Connection, name))
}

// ---- Vary ----

/// The request fields a response varies on, sorted, each once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Vary {
    names: SmallVec<[HeaderName; 2]>,
}

/// The length written for a field the request does not have.
const ABSENT: u32 = u32::MAX;

impl Vary {
    /// `None` for a response no other request matches: its Vary has a `*` (RFC 9111 §4.1) or a
    /// member that is no field name. One with a Content-Encoding varies on Accept-Encoding, said
    /// or not: a client that does not know the coding could not read it.
    pub fn of(response: &Fields) -> Option<Vary> {
        let mut names = SmallVec::new();
        if response.get(Known::ContentEncoding).is_some() {
            names.extend(HeaderName::new("accept-encoding"));
        }
        for member in response
            .values_known(Known::Vary)
            .flat_map(|line| line.split(|&b| b == b','))
            .map(<[u8]>::trim_ascii)
            .filter(|member| !member.is_empty())
        {
            if member == b"*" {
                return None;
            }
            names.push(HeaderName::new(std::str::from_utf8(member).ok()?)?);
        }
        names.sort_unstable_by(|a: &HeaderName, b| a.name.cmp(&b.name));
        names.dedup();
        Some(Vary { names })
    }

    /// Whether the origin chose by the client's own fields only. `written` are the fields the
    /// proxy writes into the request with values that change from one to the next: the origin
    /// saw those values, and a later request is compared by the client's.
    pub fn is_of_client(&self, written: &[HeaderName]) -> bool {
        !self.names.iter().any(|name| written.contains(name))
    }

    /// Appends the named fields and the values `request` has for them, each after its length:
    /// what [`Vary::matches`] compares a later request with. Requests that match write the same
    /// bytes.
    pub fn write(&self, request: &Fields, out: &mut Vec<u8>) {
        for HeaderName { name, .. } in &self.names {
            out.extend_from_slice(&(name.len() as u32).to_le_bytes());
            out.extend_from_slice(name);
            let start = out.len();
            out.extend_from_slice(&ABSENT.to_le_bytes());
            if normalized(request, name, &mut |part| out.extend_from_slice(part)) {
                let len = (out.len() - start - 4) as u32;
                out[start..start + 4].copy_from_slice(&len.to_le_bytes());
            }
        }
    }

    /// Whether `request` has the values that [`Vary::write`] wrote for the request the response
    /// answered (RFC 9111 §4.1). An absent field matches only an absent one.
    pub fn matches(written: &[u8], request: &Fields) -> bool {
        let mut rest = written;
        while !rest.is_empty() {
            let Some((name, tail)) = framed(rest) else {
                return false;
            };
            let absent = tail.starts_with(&ABSENT.to_le_bytes());
            let value = match absent {
                true => Some((&[][..], &tail[4..])),
                false => framed(tail),
            };
            let Some((mut left, tail)) = value else {
                return false;
            };
            rest = tail;
            let mut same = true;
            let present = normalized(request, name, &mut |part| match left.strip_prefix(part) {
                Some(tail) => left = tail,
                None => same = false,
            });
            if !same || !left.is_empty() || present == absent {
                return false;
            }
        }
        true
    }
}

/// The bytes behind the length `v` starts with, and what follows them.
fn framed(v: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, tail) = v.split_first_chunk()?;
    tail.split_at_checked(u32::from_le_bytes(*len) as usize)
}

/// Gives `sink` the value of a request field, in pieces, as one line, and returns whether the
/// request has the field. Accept-Encoding is reduced as [`AcceptEncoding`] does; the other
/// lists of preferences lose the whitespace around their separators and their empty members,
/// and those of case-insensitive values their case.
fn normalized(request: &Fields, name: &[u8], sink: &mut impl FnMut(&[u8])) -> bool {
    let fold = match name {
        b"accept-encoding" => {
            let reduced = AcceptEncoding::of(request);
            if let Some(reduced) = reduced {
                sink(reduced.value());
            }
            return reduced.is_some();
        }
        b"accept-language" | b"accept-charset" => true,
        b"accept" => false,
        _ => {
            let mut present = false;
            for line in request.values_named(name) {
                if present {
                    sink(b", ");
                }
                present = true;
                sink(line);
            }
            return present;
        }
    };
    let mut present = false;
    let mut last = None;
    // What was left out since the last byte written.
    let (mut comma, mut space) = (false, false);
    for line in request.values_named(name) {
        present = true;
        let (mut quoted, mut escaped) = (false, false);
        for &b in line {
            if quoted {
                quoted = b != b'"' || escaped;
                escaped = b == b'\\' && !escaped;
            } else {
                match b {
                    b' ' | b'\t' => {
                        space = true;
                        continue;
                    }
                    b',' => {
                        comma = true;
                        continue;
                    }
                    _ => {}
                }
                match last {
                    Some(_) if comma => sink(b","),
                    Some(last) if space && last != b';' && b != b';' => sink(b" "),
                    _ => {}
                }
                (comma, space) = (false, false);
                quoted = b == b'"';
            }
            last = Some(b);
            sink(&[if fold { b.to_ascii_lowercase() } else { b }]);
        }
        comma = true;
    }
    present
}

// ---- Accept-Encoding ----

/// What a request's Accept-Encoding says about the codings this proxy knows (RFC 9110
/// §12.5.3). The origin is sent this in place of the client's list, so that the many ways to
/// write one share a stored response, and the origin cannot choose by what was left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AcceptEncoding {
    /// Bit `Encoding as u8`: accepted, by name or by `*`.
    codings: u8,
    /// `identity;q=0`, or `*;q=0` without a word on identity: an unencoded answer is refused.
    identity_refused: bool,
}

impl AcceptEncoding {
    /// `None` without the field, which accepts any coding, unlike an empty one, which accepts
    /// none.
    pub fn of(request: &Fields) -> Option<AcceptEncoding> {
        request.get(Known::AcceptEncoding)?;
        let q = |token| accepted_q(request.values_known(Known::AcceptEncoding), token);
        let codings = [Encoding::Br, Encoding::Zstd, Encoding::Gzip]
            .into_iter()
            .filter(|coding| q(coding.token()).is_some_and(|q| q > 0))
            .fold(0, |set, coding| set | 1 << coding as u8);
        Some(AcceptEncoding {
            codings,
            identity_refused: q(b"identity") == Some(0),
        })
    }

    /// Whether [`AcceptEncoding::value`] may stand for the client's list. Not when that refuses
    /// an unencoded answer and names no coding known here: it may accept one that is left out,
    /// so the request goes to the origin with its own list and its answer is not stored.
    pub fn stands_for_the_original(self) -> bool {
        self.codings != 0 || !self.identity_refused
    }

    /// The field's value: the codings in one order, and whether identity is refused.
    pub fn value(self) -> &'static [u8] {
        match (self.codings, self.identity_refused) {
            (0b001, false) => b"br",
            (0b010, false) => b"zstd",
            (0b011, false) => b"br, zstd",
            (0b100, false) => b"gzip",
            (0b101, false) => b"br, gzip",
            (0b110, false) => b"zstd, gzip",
            (0b111, false) => b"br, zstd, gzip",
            (0b001, true) => b"br, identity;q=0",
            (0b010, true) => b"zstd, identity;q=0",
            (0b011, true) => b"br, zstd, identity;q=0",
            (0b100, true) => b"gzip, identity;q=0",
            (0b101, true) => b"br, gzip, identity;q=0",
            (0b110, true) => b"zstd, gzip, identity;q=0",
            (0b111, true) => b"br, zstd, gzip, identity;q=0",
            (_, false) => b"identity",
            (_, true) => b"identity;q=0",
        }
    }
}

// ---- Cache-Status ----

/// Why a request went to the origin (RFC 9211 §2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Forwarded {
    /// The cache does not handle such requests.
    Bypass,
    /// Nor any of this method.
    Method,
    /// Nothing is stored for the URI.
    UriMiss,
    /// What is stored for the URI answers other requests.
    VaryMiss,
    /// The stored response had to be revalidated.
    Stale,
    /// Of the stored file, the slice that the answer begins in was missing.
    Partial,
}

/// This cache's member of the `Cache-Status` field (RFC 9211).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CacheStatus {
    /// Answered without the origin, from a fresh response or a stale one.
    Hit {
        /// [`Freshness::ttl`] when the answer is sent: negative for a stale response.
        ttl: i64,
    },
    Forwarded {
        why: Forwarded,
        /// The origin's status, when it is not the one sent to the client: the 304 of a
        /// revalidation, the 503 that a stale response stands in for.
        status: Option<Status>,
        /// The freshness left of the response sent, when it is a stored one.
        ttl: Option<i64>,
        stored: bool,
        /// The request waited for another's answer: whether it could use it.
        collapsed: Option<bool>,
    },
}

impl CacheStatus {
    /// Appends the member, such as `upstreamer; hit; ttl=376`. A response that already has the
    /// field, from a cache nearer the origin, keeps it, and this member goes after (§2).
    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"upstreamer");
        let ttl = match *self {
            CacheStatus::Hit { ttl } => {
                out.extend_from_slice(b"; hit");
                Some(ttl)
            }
            CacheStatus::Forwarded {
                why,
                status,
                ttl,
                stored,
                collapsed,
            } => {
                out.extend_from_slice(b"; fwd=");
                out.extend_from_slice(match why {
                    Forwarded::Bypass => b"bypass",
                    Forwarded::Method => b"method",
                    Forwarded::UriMiss => b"uri-miss",
                    Forwarded::VaryMiss => b"vary-miss",
                    Forwarded::Stale => b"stale",
                    Forwarded::Partial => b"partial",
                });
                if let Some(status) = status {
                    number(out, "fwd-status", i64::from(status.code()));
                }
                if stored {
                    out.extend_from_slice(b"; stored");
                }
                out.extend_from_slice(match collapsed {
                    Some(true) => b"; collapsed",
                    Some(false) => b"; collapsed=?0",
                    None => b"",
                });
                ttl
            }
        };
        if let Some(ttl) = ttl {
            number(out, "ttl", ttl);
        }
    }
}

/// Appends an Integer parameter (RFC 8941 §3.3.1).
fn number(out: &mut Vec<u8>, name: &str, n: i64) {
    write!(out, "; {name}={n}").expect("a Vec takes every write");
}

/// Entry points for the fuzz target; not part of the API.
#[cfg(any(test, feature = "internals"))]
pub mod harness;

#[cfg(test)]
mod tests;
