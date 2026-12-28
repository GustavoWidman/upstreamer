//! The router: interprets a site's step program against an exchange and returns what should
//! answer it. Synchronous and deterministic: its only inputs besides the plan and the exchange
//! are the core's regex caches, the file catalog (existence checks for `file` and `tryFiles`,
//! cached forever for immutable /nix/store roots) and the coarse clock (`after`).
//!
//! It never does network IO and never awaits, so a core-local `RefCell` borrow of the caches
//! for its duration cannot be held across an await. A step that has to wait ends the run with
//! [`Outcome::Auth`], and [`resume`] runs what comes after it. The router's one effect outside
//! the exchange: a `limit` step takes a token from a table shared by every core.
//!
//! Allocation: none once the exchange's arena, field buffer, var and capture slots and pending
//! op list have grown to the request's size (they are recycled with the exchange). Regex
//! searches use the core's caches and a stack slot array. File probes go to
//! [`Catalog::probe`].

use crate::exchange::{ASpan, Exchange, PendingOp, Refused, RefusedBy};
use crate::files::catalog::Catalog;
use crate::limit::{Admit, Limiters};
use crate::msg::{HeaderName, Status};
use crate::plan::cond::Test;
use crate::plan::template::{MAX_CAPTURE, decoded_eq, query_values};
use crate::plan::{
    Action, AuthPlan, Block, BlockKind, CachedProxy, Cond, FileProbe, FilesPlan, HeaderOp, Plan,
    ProxyPlan, RegexId, SitePlan, Step, Terminal,
};
use crate::runtime::RegexCaches;
use regex_automata::Input;
use regex_automata::util::primitives::NonMaxUsize;
use smallvec::SmallVec;
use std::sync::Arc;

/// Core-local state routing may consult.
pub(crate) struct Effects<'c> {
    pub regex: &'c mut RegexCaches,
    pub catalog: &'c mut Catalog,
    /// Unix seconds, from the core's coarse clock.
    pub now: i64,
    /// The generation's limit tables, read only by `limit` steps.
    pub limits: &'c Limiters,
}

/// The decision, with every template already expanded into the exchange's arena. All but
/// [`Outcome::Auth`] are terminal.
#[derive(Debug)]
pub(crate) enum Outcome<'p> {
    Proxy(&'p ProxyPlan),
    /// Answered by `cache::lookup`, or by `cache::fetch` where that cannot.
    Cached(&'p Arc<CachedProxy>),
    Files {
        plan: &'p FilesPlan,
        root: ASpan,
    },
    Respond {
        status: Status,
        body: ASpan,
    },
    Redirect {
        status: Status,
        location: ASpan,
    },
    Error(Status),
    /// Answered by `metrics::serve`.
    Metrics,
    /// Answered by `acme::http01`.
    AcmeChallenge,
    /// The request may go on only once this step has let it: [`resume`] continues after it.
    Auth(&'p AuthPlan),
    /// The response is there already. No run ends so: it is what the pipeline makes of a
    /// request that was answered before a step could, or by an auth step.
    Answered,
}

/// Runs the site's routes. Reaching the end without a terminal step is `Error(404)`.
pub(crate) fn run<'p>(
    plan: &'p Plan,
    site: &'p SitePlan,
    ex: &mut Exchange,
    fx: &mut Effects<'_>,
) -> Outcome<'p> {
    match run_block(plan, &site.routes, ex, fx) {
        Flow::Answer(o) => o,
        Flow::Next => Outcome::Error(Status::NOT_FOUND),
    }
}

/// Goes on after the step that ended a run with [`Outcome::Auth`]; `at` is its
/// [`AuthPlan::at`]. The exchange keeps what the steps before it did, so the outcome is the one
/// of a run that never stopped.
pub(crate) fn resume<'p>(
    plan: &'p Plan,
    site: &'p SitePlan,
    ex: &mut Exchange,
    fx: &mut Effects<'_>,
    at: &[u16],
) -> Outcome<'p> {
    match resume_block(plan, &site.routes, at, ex, fx) {
        Flow::Answer(o) => o,
        Flow::Next => Outcome::Error(Status::NOT_FOUND),
    }
}

/// Runs what comes after the step at `at`, innermost block first.
fn resume_block<'p>(
    plan: &'p Plan,
    block: &'p Block,
    at: &[u16],
    ex: &mut Exchange,
    fx: &mut Effects<'_>,
) -> Flow<'p> {
    let Some((&index, inner)) = at.split_first() else {
        return Flow::Next;
    };
    let index = usize::from(index);
    if let Action::Block(nested) = &block.steps[index].action
        && let Flow::Answer(outcome) = resume_block(plan, nested, inner, ex, fx)
    {
        return Flow::Answer(outcome);
    }
    match block.kind {
        // Its one step has run.
        BlockKind::First => Flow::Next,
        BlockKind::Seq => run_steps(plan, block.kind, &block.steps[index + 1..], ex, fx),
    }
}

/// Runs the first error route whose statuses include `ex.error`'s status. The main route's
/// pending header ops are dropped, as Caddy drops its deferred header operations when a handler
/// fails: they describe the answer the main route meant to give (a 405 must not keep the
/// `text/html` a `*.html` step set). Its vars are kept for the error route to read. `None`
/// when no error route matches, or the one that does reaches its end without answering: the
/// pipeline then answers with a bare status response.
pub(crate) fn run_error<'p>(
    plan: &'p Plan,
    site: &'p SitePlan,
    ex: &mut Exchange,
    fx: &mut Effects<'_>,
) -> Option<Outcome<'p>> {
    let status = ex.error?.status;
    ex.pending.ops.clear();
    let route = site
        .errors
        .iter()
        .find(|r| r.statuses.is_empty() || r.statuses.contains(&status))?;
    match run_block(plan, &route.routes, ex, fx) {
        Flow::Answer(o) => Some(o),
        Flow::Next => None,
    }
}

enum Flow<'p> {
    Next,
    Answer(Outcome<'p>),
}

fn run_block<'p>(
    plan: &'p Plan,
    block: &'p Block,
    ex: &mut Exchange,
    fx: &mut Effects<'_>,
) -> Flow<'p> {
    run_steps(plan, block.kind, &block.steps, ex, fx)
}

fn run_steps<'p>(
    plan: &'p Plan,
    kind: BlockKind,
    steps: &'p [Step],
    ex: &mut Exchange,
    fx: &mut Effects<'_>,
) -> Flow<'p> {
    if ex.req.is_ambiguous() {
        return run_careful(plan, kind, steps, ex, fx);
    }
    for step in steps {
        ex.captures.clear();
        if let Some(cond) = &step.when
            && !eval(plan, cond, ex, fx)
        {
            continue;
        }
        if let Flow::Answer(outcome) = apply(plan, &step.action, ex, fx) {
            return Flow::Answer(outcome);
        }
        if kind == BlockKind::First {
            break;
        }
    }
    Flow::Next
}

/// [`run_steps`] for a path that origins read in several ways, on a site that lets requests
/// through by it. A step whose `when` holds for all readings runs; [`partly`] says what comes of
/// one whose `when` holds for some.
#[cold]
fn run_careful<'p>(
    plan: &'p Plan,
    kind: BlockKind,
    steps: &'p [Step],
    ex: &mut Exchange,
    fx: &mut Effects<'_>,
) -> Flow<'p> {
    for step in steps {
        let mut when = |all| {
            ex.captures.clear();
            (step.when.as_ref()).is_none_or(|cond| holds(plan, cond, all, ex, fx))
        };
        if !when(true) {
            if !when(false) {
                continue;
            }
            match partly(&step.action, kind) {
                Partly::Skip => continue,
                Partly::Run => {}
                Partly::Refuse => return Flow::Answer(Outcome::Error(Status::BAD_REQUEST)),
            }
        }
        if let Flow::Answer(outcome) = apply(plan, &step.action, ex, fx) {
            return Flow::Answer(outcome);
        }
        if kind == BlockKind::First {
            break;
        }
    }
    Flow::Next
}

/// What to do with a step that only some readings of the path match.
#[derive(PartialEq, Eq)]
enum Partly {
    /// Going on without it is safe: it lets a request out, or changes only the response.
    Skip,
    /// Going on with it is: all it can do is to keep the request from an origin.
    Run,
    /// The request is refused, for later steps could take one reading for the other: by what the
    /// step writes, or by which step of a `firstOf` or a block ran.
    Refuse,
}

/// Lists every action, so that a new one has to say what it is.
fn partly(action: &Action, kind: BlockKind) -> Partly {
    let partly = match action {
        // The request goes no further, so no later step of a `firstOf` depends on these.
        Action::Answer(terminal, _) => {
            return match terminal {
                Terminal::Error(_) | Terminal::Respond { .. } | Terminal::Redirect { .. } => {
                    Partly::Run
                }
                Terminal::Proxy(_)
                | Terminal::Cached(_)
                | Terminal::Files(_)
                | Terminal::Metrics
                | Terminal::AcmeChallenge => Partly::Skip,
            };
        }
        Action::Limit(_) => Partly::Run,
        Action::Auth(step) if step.only_checks() => Partly::Run,
        Action::ResponseHeaders(_) | Action::Encode(_) => Partly::Skip,
        Action::Block(block) => {
            let skips = |step: &Step| partly(&step.action, block.kind) == Partly::Skip;
            match block.steps.iter().all(skips) {
                true => Partly::Skip,
                false => Partly::Refuse,
            }
        }
        Action::Auth(_)
        | Action::Set(_)
        | Action::RequestHeaders(_)
        | Action::Rewrite(_)
        | Action::StripPrefix(_)
        | Action::TryFiles(_)
        | Action::MaxBody(_) => Partly::Refuse,
    };
    match kind {
        BlockKind::First => Partly::Refuse,
        BlockKind::Seq => partly,
    }
}

/// [`eval`] for a path with several readings: whether `cond` holds for `all` of them, or for
/// any. A matcher with several tests of the path errs on the side of the answer that is safe.
fn holds(plan: &Plan, cond: &Cond, all: bool, ex: &mut Exchange, fx: &mut Effects<'_>) -> bool {
    let hits = |hit: &mut dyn FnMut(&[u8]) -> bool| match all {
        true => ex.req.readings().all(hit).then_some(0),
        false => ex.req.readings().position(hit),
    };
    match cond {
        Cond::All(conds) => conds.iter().all(|c| holds(plan, c, all, ex, fx)),
        Cond::Any(conds) => conds.iter().any(|c| holds(plan, c, all, ex, fx)),
        Cond::None(conds) => !conds.iter().any(|c| holds(plan, c, !all, ex, fx)),
        Cond::Test(Test::Path(patterns)) => hits(&mut |path| patterns.matches(path)).is_some(),
        Cond::Test(Test::PathRegex { regex, captures }) => {
            let hit = hits(&mut |path| is_match(plan, fx, *regex, path));
            let Some(path) = hit.and_then(|n| ex.req.readings().nth(n)) else {
                return false;
            };
            let hay = ex.arena.push(path);
            !*captures || capture(plan, fx, *regex, ex, hay)
        }
        Cond::Test(t) => test(plan, t, ex, fx),
    }
}

/// Evaluates a matcher. Short-circuits; the compiler orders an `All` cheapest first
/// (path/method/constant tests before header scans, regexes and file probes).
fn eval(plan: &Plan, cond: &Cond, ex: &mut Exchange, fx: &mut Effects<'_>) -> bool {
    match cond {
        Cond::All(conds) => conds.iter().all(|c| eval(plan, c, ex, fx)),
        Cond::Any(conds) => conds.iter().any(|c| eval(plan, c, ex, fx)),
        Cond::None(conds) => !conds.iter().any(|c| eval(plan, c, ex, fx)),
        Cond::Test(t) => test(plan, t, ex, fx),
    }
}

fn test(plan: &Plan, t: &Test, ex: &mut Exchange, fx: &mut Effects<'_>) -> bool {
    match t {
        Test::Path(patterns) => patterns.matches(ex.req.path().as_bytes()),
        Test::PathRegex { regex, captures } => {
            if !*captures {
                return is_match(plan, fx, *regex, ex.req.path().as_bytes());
            }
            let hay = ex.arena.push(ex.req.path().as_bytes());
            capture(plan, fx, *regex, ex, hay)
        }
        Test::Method(set) => set.contains(ex.req.method, ex.req.method_bytes()),
        Test::Header { name, globs } => {
            joined(ex, name, |v| globs.iter().any(|g| g.matches(v))).unwrap_or(false)
        }
        Test::HeaderRegex { name, regex } => {
            joined(ex, name, |v| is_match(plan, fx, *regex, v)).unwrap_or(false)
        }
        Test::Query { key, values } => {
            query_values(ex.req.query(), key).any(|v| values.iter().any(|want| decoded_eq(v, want)))
        }
        Test::ValueIn { value, set } => {
            let span = value.expand(ex);
            let v = ex.arena.get(span);
            set.iter().any(|s| **s == *v)
        }
        Test::ValueRegex {
            value,
            regex,
            captures,
        } => {
            let hay = value.expand(ex);
            if !*captures {
                return is_match(plan, fx, *regex, ex.arena.get(hay));
            }
            capture(plan, fx, *regex, ex, hay)
        }
        Test::File(probe) => probe_first(probe, ex, fx).is_some(),
        Test::After(t) => fx.now >= *t,
    }
}

fn is_match(plan: &Plan, fx: &mut Effects<'_>, id: RegexId, hay: &[u8]) -> bool {
    let i = id.0 as usize;
    plan.regexes[i]
        .search_half_with(fx.regex.get(plan, id), &Input::new(hay).earliest(true))
        .is_some()
}

/// Searches the arena span `hay` and, on a match, records its groups as `ex.captures`
/// (spans into the same arena, so nothing is copied).
fn capture(plan: &Plan, fx: &mut Effects<'_>, id: RegexId, ex: &mut Exchange, hay: ASpan) -> bool {
    let i = id.0 as usize;
    let mut slots: [Option<NonMaxUsize>; 2 * (MAX_CAPTURE as usize + 1)] = Default::default();
    let slots = &mut slots[..2 * groups(plan, id)];
    let input = Input::new(ex.arena.get(hay));
    if plan.regexes[i]
        .search_slots_with(fx.regex.get(plan, id), &input, slots)
        .is_none()
    {
        return false;
    }
    ex.captures.clear();
    for [start, end] in slots.as_chunks::<2>().0 {
        ex.captures.push(match (start, end) {
            (Some(s), Some(e)) => Some(ASpan {
                start: hay.start + s.get() as u32,
                end: hay.start + e.get() as u32,
            }),
            _ => None,
        });
    }
    true
}

/// Groups a step may read, group 0 included; the compiler rejects `{re.N}` above
/// [`MAX_CAPTURE`].
fn groups(plan: &Plan, id: RegexId) -> usize {
    plan.regexes[id.0 as usize]
        .captures_len()
        .min(MAX_CAPTURE as usize + 1)
}

/// Calls `f` with the field's values joined with ", " (in place for a single field, in the
/// arena for several). `None` when the request has no such field.
fn joined<R>(ex: &mut Exchange, name: &HeaderName, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
    let mut values = ex.req.fields.values(name);
    let first = values.next()?;
    if values.next().is_none() {
        return Some(f(first));
    }
    let fields = &ex.req.fields;
    let span = ex.arena.build(|out| {
        for (i, v) in fields.values(name).enumerate() {
            if i > 0 {
                out.extend_from_slice(b", ");
            }
            out.extend_from_slice(v);
        }
    });
    Some(f(ex.arena.get(span)))
}

/// The first candidate that names an existing file under the root, as an arena span.
fn probe_first(probe: &FileProbe, ex: &mut Exchange, fx: &mut Effects<'_>) -> Option<ASpan> {
    let root = probe.root.expand(ex);
    for path in probe.paths.iter() {
        let rel = path.expand(ex);
        if fx.catalog.probe(ex.arena.get(root), ex.arena.get(rel)) {
            return Some(rel);
        }
    }
    None
}

fn apply<'p>(
    plan: &'p Plan,
    action: &'p Action,
    ex: &mut Exchange,
    fx: &mut Effects<'_>,
) -> Flow<'p> {
    match action {
        Action::Answer(terminal, slot) => {
            if let Some(slot) = slot {
                ex.route = *slot;
            }
            Flow::Answer(answer(terminal, ex))
        }
        Action::Block(block) => run_block(plan, block, ex, fx),
        _ => transform(action, ex, fx),
    }
}

/// The actions that do not end routing by themselves. Out of line: inlined into the step
/// loop, their accesses to the exchange made the loop keep that many addresses live across
/// iterations, computed and spilled in [`run_block`]'s prologue on every request, also for a
/// route that is one terminal step.
#[inline(never)]
fn transform<'p>(action: &'p Action, ex: &mut Exchange, fx: &mut Effects<'_>) -> Flow<'p> {
    match action {
        Action::Set(assigns) => {
            let mut spans: SmallVec<[ASpan; 8]> = SmallVec::new();
            for (_, template) in assigns.iter() {
                spans.push(template.expand(ex));
            }
            for ((var, _), span) in assigns.iter().zip(spans) {
                ex.vars[var.0 as usize] = Some(span);
            }
        }
        Action::Rewrite(template) => {
            let (span, query) = template.expand_uri(ex);
            let uri = ex.arena.get(span);
            let (path, query) = match query {
                Some(at) => (&uri[..at], Some(&uri[at + 1..])),
                None => (uri, None),
            };
            if ex.req.rewrite_parts(path, query).is_err() {
                return Flow::Answer(Outcome::Error(Status::BAD_REQUEST));
            }
        }
        Action::StripPrefix(prefix) => {
            ex.req.strip_prefix(prefix);
        }
        Action::TryFiles(probe) => {
            if let Some(found) = probe_first(probe, ex, fx)
                && ex.req.rewrite_parts(ex.arena.get(found), None).is_err()
            {
                return Flow::Answer(Outcome::Error(Status::BAD_REQUEST));
            }
        }
        Action::ResponseHeaders(ops) => {
            for op in ops.iter() {
                let name = ex.arena.push(&op.name.name);
                let value = op.value.as_ref().map(|t| t.expand_field(ex));
                ex.pending.ops.push(PendingOp {
                    name,
                    tag: op.name.tag,
                    value,
                });
            }
        }
        Action::RequestHeaders(ops) => request_headers(ops, ex),
        Action::Encode(set) => ex.pending.encode = *set,
        Action::MaxBody(max) => ex.pending.max_body = *max,
        Action::Limit(limit) => {
            if let Admit::Wait(retry_after) = fx.limits.admit(limit, ex) {
                ex.refused = Some(Refused {
                    by: RefusedBy::Limit,
                    retry_after,
                });
                ex.route = limit.route;
                return Flow::Answer(Outcome::Error(Status::TOO_MANY_REQUESTS));
            }
        }
        Action::Auth(step) => return Flow::Answer(Outcome::Auth(step)),
        Action::Answer(..) | Action::Block(_) => unreachable!("apply runs these"),
    }
    Flow::Next
}

fn request_headers(ops: &[HeaderOp], ex: &mut Exchange) {
    for op in ops {
        match &op.value {
            None => ex.req.fields.remove(&op.name),
            Some(t) => {
                let span = t.expand_field(ex);
                ex.req.fields.set(&op.name, ex.arena.get(span));
                ex.req.fields.mark_told(op.source.as_deref());
            }
        }
    }
}

fn answer<'p>(terminal: &'p Terminal, ex: &mut Exchange) -> Outcome<'p> {
    match terminal {
        Terminal::Proxy(plan) => Outcome::Proxy(plan),
        Terminal::Cached(plan) => Outcome::Cached(plan),
        Terminal::Files(plan) => Outcome::Files {
            plan,
            root: plan.root.expand(ex),
        },
        Terminal::Respond { status, body } => Outcome::Respond {
            status: status.or(ex.error.map(|e| e.status)).unwrap_or(Status::OK),
            body: body.expand(ex),
        },
        Terminal::Redirect { status, to } => Outcome::Redirect {
            status: *status,
            location: to.expand(ex),
        },
        Terminal::Error(status) => Outcome::Error(*status),
        Terminal::Metrics => Outcome::Metrics,
        Terminal::AcmeChallenge => Outcome::AcmeChallenge,
    }
}

/// Fuzz entry points; not part of the API.
#[cfg(feature = "internals")]
pub mod harness {
    use super::*;
    use crate::exchange::{ConnInfo, ErrorInfo, Proto, Scheme};
    use crate::msg::Version;
    use crate::plan::template::{Part, Placeholder, Template};
    use crate::plan::{BalancePlan, KeyPlan, ListenerKind};
    use crate::proto::h1::codec::{self, Limits, OutFraming, Parsed};
    use std::cell::RefCell;
    use std::path::Path;
    use std::sync::Arc;

    /// Plans to route through: one that uses every placeholder, matcher and keyed feature,
    /// then the fleet's configs.
    const CONFIGS: [&str; 6] = [
        include_str!("../tests/fixtures/fuzz/route.json"),
        include_str!("../tests/fixtures/config/apps.json"),
        include_str!("../tests/fixtures/config/custom.json"),
        include_str!("../tests/fixtures/config/desktop.json"),
        include_str!("../tests/fixtures/config/edge.json"),
        include_str!("../tests/fixtures/config/observed.json"),
    ];

    /// The fragments the fleet's configs include, by store path.
    struct Fragments;

    impl crate::plan::compile::Sources for Fragments {
        fn read(&self, path: &Path) -> std::io::Result<Vec<u8>> {
            let text = match path.file_name().and_then(|n| n.to_str()) {
                Some("blog.json") => include_str!("../tests/fixtures/site/upstreamer/blog.json"),
                Some("main.json") => include_str!("../tests/fixtures/site/upstreamer/main.json"),
                _ => return Err(std::io::ErrorKind::NotFound.into()),
            };
            Ok(text.replace("@out@", "/nonexistent").into_bytes())
        }
    }

    struct Router {
        plan: Plan,
        regex: RegexCaches,
        catalog: Catalog,
        limits: Arc<Limiters>,
    }

    thread_local! {
        static ROUTERS: RefCell<Vec<Router>> = RefCell::new(
            CONFIGS
                .iter()
                .map(|text| {
                    let config =
                        crate::config::parse_config(crate::config::Format::Json, text.as_bytes())
                            .unwrap_or_else(|e| panic!("{}: {}", e.pointer, e.message))
                            .value;
                    let (plan, _) = crate::plan::compile::compile(&config, &Fragments, 1)
                        .unwrap_or_else(|d| panic!("{d:?}"));
                    Router {
                        regex: RegexCaches::for_plan(&plan),
                        catalog: Catalog::default(),
                        limits: Limiters::carry(&plan, None),
                        plan,
                    }
                })
                .collect()
        );
    }

    const PEERS: [&str; 4] = [
        "10.1.1.1:4000",
        "192.0.2.9:4000",
        "[2001:db8::5]:4000",
        "[::1]:4000",
    ];

    /// No field value holds these (RFC 9110, section 5.5).
    fn bad(b: &u8) -> bool {
        (*b < 0x20 && *b != b'\t') || *b == 0x7f
    }

    fn assert_fields(fields: &crate::msg::Fields) {
        for (name, value, _) in fields.live() {
            assert!(
                !value.iter().any(bad),
                "{:?}: {value:?}",
                String::from_utf8_lossy(name)
            );
        }
    }

    /// A request routed through a plan. The first byte picks the plan (low three bits), the
    /// listener (next three) and the peer (top two). Then lines: `METHOD target` (or a
    /// target for GET), the Host, and header fields, read by the HTTP/1.1 parser.
    ///
    /// Whatever the request, routing leaves a clean path, request and response header
    /// fields without a control byte but HTAB, and a target for the upstream whose path is
    /// the one the routes saw. The head a proxy step would send parses back whole, every byte of
    /// it. A key hashes the same twice, and a `{header.Name}` key hashes as its expansion.
    pub fn input(data: &[u8]) {
        let Some((&options, rest)) = data.split_first() else {
            return;
        };
        ROUTERS.with_borrow_mut(|routers| {
            let count = routers.len();
            let router = &mut routers[usize::from(options & 7) % count];
            route(router, options, rest);
        });
    }

    fn route(router: &mut Router, options: u8, rest: &[u8]) {
        let plan = &router.plan;
        let listener = plan.listeners[usize::from(options >> 3 & 7) % plan.listeners.len()].key;
        let conn = ConnInfo {
            remote: PEERS[usize::from(options >> 6)].parse().unwrap(),
            local_port: listener.addr.port(),
            scheme: match listener.kind {
                ListenerKind::Http => Scheme::Http,
                _ => Scheme::Https,
            },
            proto: Proto::H1,
            listener,
        };
        // The request as the HTTP/1.1 parser reads it, so it holds what a client can send.
        let mut lines = rest.split(|&b| b == b'\n');
        let line = lines.next().unwrap_or_default();
        let mut head = Vec::with_capacity(rest.len() + 64);
        if !line.contains(&b' ') {
            head.extend_from_slice(b"GET ");
        }
        head.extend_from_slice(line);
        head.extend_from_slice(b" HTTP/1.1\r\nhost: ");
        for line in lines {
            head.extend_from_slice(line);
            head.extend_from_slice(b"\r\n");
        }
        head.extend_from_slice(b"\r\n");
        let mut ex = Exchange::new(conn, plan.var_count);
        let params = crate::plan::ServerParams::default();
        let limits = Limits {
            max_head_bytes: params.max_head_bytes,
            max_header_fields: params.max_header_fields,
        };
        if !matches!(
            codec::parse_request(&head, &limits, &mut ex.req),
            Ok(Parsed::Complete { .. })
        ) {
            return;
        }
        let Some((_, site)) = plan.site_for(&ex.conn.listener, ex.req.host()) else {
            return;
        };
        if let Some(trust) = &plan.trust {
            crate::trust::resolve(trust, &mut ex);
        }
        let mut fx = Effects {
            regex: &mut router.regex,
            catalog: &mut router.catalog,
            now: 1_800_000_000,
            limits: &router.limits,
        };
        let mut outcome = run(plan, site, &mut ex, &mut fx);
        if let Outcome::Error(status) = outcome {
            ex.error = Some(ErrorInfo { status });
            if let Some(again) = run_error(plan, site, &mut ex, &mut fx) {
                outcome = again;
            }
        }

        crate::files::harness::assert_clean(ex.req.path().as_bytes());
        assert_fields(&ex.req.fields);
        let mut response = crate::pipeline::Response {
            head: ex.response_head(Status::OK),
            body: crate::body::Body::Empty,
            upgrade: None,
            local: true,
            original: None,
        };
        crate::pipeline::finalize(site, &mut ex, &mut response);
        assert_fields(&response.head.fields);
        let mut target = Vec::new();
        ex.req.write_upstream_target(&mut target);
        if target.first() == Some(&b'/') {
            let mut again = crate::msg::RequestHead::new();
            again
                .set_line(b"GET", &target, Version::Http11)
                .unwrap_or_else(|_| panic!("the upstream target {target:?} does not parse"));
            assert_eq!(again.path(), ex.req.path(), "upstream target {target:?}");
        }

        let mut keys = Vec::new();
        limit_keys(&site.routes, &mut keys);
        for key in keys {
            check_key(key, &mut ex);
        }
        if let Outcome::Proxy(proxy) = outcome {
            if let crate::plan::Target::Pool(id) = proxy.to
                && let BalancePlan::Hash(key) = &plan.pools[id.0 as usize].balance
            {
                check_key(key, &mut ex);
            }
            let framing = match ex.req.method {
                crate::msg::Method::Get => OutFraming::None,
                _ => OutFraming::Length(3),
            };
            crate::proto::h1::client::write_request_head(&mut ex, proxy, framing, false);
            assert_fields(&ex.req.fields);
            let limits = Limits {
                max_head_bytes: u32::MAX,
                max_header_fields: 256,
            };
            let mut sent = crate::msg::RequestHead::new();
            match codec::parse_request(&ex.out, &limits, &mut sent) {
                Ok(Parsed::Complete { head_len, .. }) => {
                    assert_eq!(
                        head_len,
                        ex.out.len(),
                        "{:?}",
                        String::from_utf8_lossy(&ex.out)
                    )
                }
                other => panic!("{other:?}: {:?}", String::from_utf8_lossy(&ex.out)),
            }
        }
    }

    fn limit_keys<'p>(block: &'p Block, keys: &mut Vec<&'p KeyPlan>) {
        for step in block.steps.iter() {
            match &step.action {
                Action::Limit(limit) => keys.push(&limit.key),
                Action::Block(block) => limit_keys(block, keys),
                _ => {}
            }
        }
    }

    fn check_key(key: &KeyPlan, ex: &mut Exchange) {
        let seed = crate::key::FIXED_SEED;
        let first = crate::key::hash(key, ex, seed);
        assert_eq!(first, crate::key::hash(key, ex, seed), "{key:?}");
        if let KeyPlan::Header(name) = key {
            let template = Template::from_parts(vec![Part::Ph(Placeholder::Header(name.clone()))]);
            let expanded = crate::key::hash(&KeyPlan::Template(template), ex, seed);
            assert_eq!(first, expanded, "{key:?}");
        }
    }
}

#[cfg(test)]
mod tests {
    //! Golden routing tables (`tests/fixtures/routing/*.json`): each case is a request and what
    //! routing decides for it, written from the Caddy configs the fleet runs.

    use super::*;
    use crate::exchange::{ConnInfo, ErrorInfo, Proto, Scheme};
    use crate::plan::compile::{self, Sources};
    use crate::plan::{Check, ListenerKey, ListenerKind, OriginAddr};
    use proptest::prelude::*;
    use serde::Deserialize;
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    /// 2026-11-10T01:09:53Z, the portfolio build's reference time.
    const NOW: i64 = 1794272993;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Table {
        /// The config, relative to `tests/fixtures/routing`.
        config: String,
        /// The directory `@out@` stands for in the config, its includes and the expectations.
        #[serde(default)]
        out: Option<String>,
        /// Include path prefixes served from another directory (store paths in the emitted
        /// configs).
        #[serde(default)]
        sources: BTreeMap<String, String>,
        cases: Vec<Case>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct Case {
        name: String,
        /// `METHOD scheme://host/target`; the scheme picks the listener.
        request: String,
        #[serde(default)]
        headers: Vec<(String, String)>,
        /// `proxy <origin>[ timeouts]`, `files <root>`, `respond <status> <body>`,
        /// `redirect <status> <location>`, `error <status>`, or `none` (no site).
        outcome: String,
        /// The path after routing.
        #[serde(default)]
        path: Option<String>,
        /// The request-target that would go upstream.
        #[serde(default)]
        target: Option<String>,
        /// Vars after routing; `null` is unset. Vars not listed are not compared.
        #[serde(default)]
        vars: BTreeMap<String, Option<String>>,
        /// Every pending response header op, in order (names compared case-insensitively).
        #[serde(default)]
        ops: Option<Vec<(String, Option<String>)>>,
        #[serde(default)]
        encode: Option<Vec<String>>,
        /// Request header values after routing; `null` is absent.
        #[serde(default)]
        request_headers: BTreeMap<String, Option<String>>,
        /// The status the handler answers with (a missing file, an unreachable upstream).
        #[serde(default)]
        fail: Option<u16>,
        /// What the error routes answer for an error outcome or a `fail`: an outcome, or
        /// `bare` when no error route answers.
        #[serde(default)]
        then: Option<String>,
    }

    fn routing_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/routing")
    }

    struct Fixtures {
        replace: Vec<(String, String)>,
        prefixes: Vec<(String, PathBuf)>,
    }

    impl Fixtures {
        fn subst(&self, s: &str) -> String {
            self.replace
                .iter()
                .fold(s.to_owned(), |s, (from, to)| s.replace(from, to))
        }
    }

    impl Sources for Fixtures {
        fn read(&self, path: &Path) -> std::io::Result<Vec<u8>> {
            let p = path.to_string_lossy();
            let real = self
                .prefixes
                .iter()
                .find_map(|(prefix, dir)| {
                    p.strip_prefix(prefix.as_str())
                        .map(|r| dir.join(r.trim_start_matches('/')))
                })
                .unwrap_or_else(|| path.to_path_buf());
            let text = std::fs::read_to_string(real)?;
            Ok(self.subst(&text).into_bytes())
        }
    }

    fn load(table: &str) -> (Plan, Vec<Case>, Fixtures) {
        let dir = routing_dir();
        let text = std::fs::read_to_string(dir.join(table)).unwrap();
        let table: Table = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{table}: {e}"));
        let mut replace = vec![("@fixtures@".to_owned(), dir.display().to_string())];
        if let Some(out) = &table.out {
            replace.push(("@out@".to_owned(), dir.join(out).display().to_string()));
        }
        let fixtures = Fixtures {
            replace,
            prefixes: table
                .sources
                .iter()
                .map(|(prefix, to)| (prefix.clone(), dir.join(to)))
                .collect(),
        };
        let bytes = fixtures.read(&dir.join(&table.config)).unwrap();
        let config = crate::config::parse_config(crate::config::Format::Json, &bytes)
            .expect("the config fits the schema")
            .value;
        let (plan, _) = compile::compile(&config, &fixtures, 1).unwrap_or_else(|d| {
            panic!(
                "{}: {:#?}",
                table.config,
                d.iter().map(ToString::to_string).collect::<Vec<_>>()
            )
        });
        (plan, table.cases, fixtures)
    }

    fn conn(scheme: Scheme) -> ConnInfo {
        let (port, kind) = match scheme {
            Scheme::Http => (80, ListenerKind::Http),
            Scheme::Https => (443, ListenerKind::Https),
        };
        ConnInfo {
            remote: "192.0.2.10:50000".parse().unwrap(),
            local_port: port,
            scheme,
            proto: Proto::H1,
            listener: ListenerKey {
                addr: std::net::SocketAddr::from(([0, 0, 0, 0], port)),
                kind,
            },
        }
    }

    /// Fills `ex` with the case's request as an h1 driver would.
    fn begin(ex: &mut Exchange, plan: &Plan, request: &str, headers: &[(String, String)]) {
        let (method, url) = request.split_once(' ').expect("METHOD url");
        let (scheme, rest) = url.split_once("://").expect("scheme://host/target");
        let scheme = match scheme {
            "http" => Scheme::Http,
            "https" => Scheme::Https,
            other => panic!("scheme {other}"),
        };
        let slash = rest.find('/').unwrap_or(rest.len());
        let (authority, target) = rest.split_at(slash);
        ex.begin(conn(scheme), plan.var_count);
        ex.req
            .set_line(
                method.as_bytes(),
                target.as_bytes(),
                crate::msg::Version::Http11,
            )
            .expect("a valid target");
        ex.req.push_field(b"Host", authority.as_bytes());
        for (name, value) in headers {
            ex.req.push_field(name.as_bytes(), value.as_bytes());
        }
        ex.req.set_host(authority.as_bytes());
    }

    fn describe(plan: &Plan, outcome: &Outcome<'_>, ex: &Exchange) -> String {
        let text = |s: ASpan| String::from_utf8_lossy(ex.arena.get(s)).into_owned();
        match outcome {
            Outcome::Proxy(p) => {
                let crate::plan::Target::Origin(id) = p.to else {
                    return "proxy pool".into();
                };
                let u = &plan.origins[id.0 as usize];
                let scheme = if u.tls.is_some() { "https" } else { "http" };
                let host = match u.addr {
                    OriginAddr::Ip(addr) => addr.to_string(),
                    OriginAddr::Name => format!("{}:{}", u.host, u.port),
                };
                let mut s = format!("proxy {scheme}://{host}");
                if u.tls.as_ref().is_some_and(|t| !t.verify) {
                    s.push_str(" insecure");
                }
                if let Some(d) = p.response_header_timeout {
                    s.push_str(&format!(" responseHeader={}s", d.as_secs()));
                }
                if let Some(d) = p.tunnel_idle {
                    s.push_str(&format!(" tunnelIdle={}s", d.as_secs()));
                }
                if p.early_hints {
                    s.push_str(" earlyHints");
                }
                s
            }
            Outcome::Cached(cached) => describe(plan, &Outcome::Proxy(&cached.proxy), ex),
            Outcome::Files { root, .. } => format!("files {}", text(*root)),
            Outcome::Respond { status, body } => {
                format!("respond {} {}", status.code(), text(*body))
            }
            Outcome::Redirect { status, location } => {
                format!("redirect {} {}", status.code(), text(*location))
            }
            Outcome::Error(status) => format!("error {}", status.code()),
            Outcome::Metrics => "metrics".into(),
            Outcome::AcmeChallenge => "acme challenge".into(),
            Outcome::Auth(step) => format!("auth {:?}", step.at),
            Outcome::Answered => "answered".into(),
        }
    }

    static NO_LIMITS: std::sync::LazyLock<crate::limit::Limiters> =
        std::sync::LazyLock::new(Default::default);

    fn effects<'a>(regex: &'a mut RegexCaches, catalog: &'a mut Catalog) -> Effects<'a> {
        Effects {
            regex,
            catalog,
            now: NOW,
            limits: &NO_LIMITS,
        }
    }

    /// Routes one request as the pipeline does: the site's routes, then its error routes for
    /// an error outcome or a failing handler. Returns (outcome, error route outcome).
    fn route(
        plan: &Plan,
        ex: &mut Exchange,
        fx: &mut Effects<'_>,
        fail: Option<u16>,
    ) -> (String, Option<String>) {
        let Some((_, site)) = plan.site_for(&ex.conn.listener, ex.req.host()) else {
            return ("none".into(), None);
        };
        let outcome = run(plan, site, ex, fx);
        let first = describe(plan, &outcome, ex);
        let status = match outcome {
            Outcome::Error(status) => Some(status),
            _ => fail.map(|code| Status::new(code).unwrap()),
        };
        let then = status.map(|status| {
            ex.error = Some(ErrorInfo { status });
            match run_error(plan, site, ex, fx) {
                Some(o) => describe(plan, &o, ex),
                None => "bare".into(),
            }
        });
        (first, then)
    }

    fn check_table(table: &str) -> usize {
        let (plan, cases, fixtures) = load(table);
        let mut regex = RegexCaches::for_plan(&plan);
        let mut catalog = Catalog::default();
        let mut ex = Exchange::new(conn(Scheme::Https), plan.var_count);
        let mut failures = Vec::new();
        for case in &cases {
            let mut fx = effects(&mut regex, &mut catalog);
            begin(&mut ex, &plan, &case.request, &case.headers);
            let (outcome, then) = route(&plan, &mut ex, &mut fx, case.fail);
            let mut problems = Vec::new();
            let mut expect = |what: &str, want: String, got: String| {
                if want != got {
                    problems.push(format!("{what}: want {want:?}, got {got:?}"));
                }
            };
            expect("outcome", fixtures.subst(&case.outcome), outcome);
            if let Some(want) = &case.then {
                expect(
                    "then",
                    fixtures.subst(want),
                    then.clone().unwrap_or_default(),
                );
            }
            if let Some(want) = &case.path {
                let got = String::from_utf8_lossy(ex.req.path().as_bytes()).into_owned();
                expect("path", want.clone(), got);
            }
            if let Some(want) = &case.target {
                let mut out = Vec::new();
                ex.req.write_upstream_target(&mut out);
                expect(
                    "target",
                    want.clone(),
                    String::from_utf8_lossy(&out).into_owned(),
                );
            }
            for (name, want) in &case.vars {
                let got = plan
                    .var_names
                    .iter()
                    .position(|n| **n == **name)
                    .and_then(|i| ex.var(crate::plan::VarId(i as u16)))
                    .map(|v| String::from_utf8_lossy(v).into_owned());
                let want = want.as_ref().map(|w| fixtures.subst(w));
                expect(
                    &format!("vars.{name}"),
                    format!("{want:?}"),
                    format!("{got:?}"),
                );
            }
            if let Some(want) = &case.ops {
                let got: Vec<(String, Option<String>)> = ex
                    .pending
                    .ops
                    .iter()
                    .map(|op| {
                        (
                            String::from_utf8_lossy(ex.arena.get(op.name)).into_owned(),
                            op.value
                                .map(|v| String::from_utf8_lossy(ex.arena.get(v)).into_owned()),
                        )
                    })
                    .collect();
                let want: Vec<(String, Option<String>)> = want
                    .iter()
                    .map(|(n, v)| (n.to_ascii_lowercase(), v.clone()))
                    .collect();
                expect("ops", format!("{want:?}"), format!("{got:?}"));
            }
            if let Some(want) = &case.encode {
                let got: Vec<String> = ex
                    .pending
                    .encode
                    .iter()
                    .map(|e| String::from_utf8_lossy(e.token()).into_owned())
                    .collect();
                expect("encode", format!("{want:?}"), format!("{got:?}"));
            }
            for (name, want) in &case.request_headers {
                let header = HeaderName::new(name).unwrap();
                let got: Vec<String> = ex
                    .req
                    .fields
                    .values(&header)
                    .map(|v| String::from_utf8_lossy(v).into_owned())
                    .collect();
                let got = (!got.is_empty()).then(|| got.join(", "));
                expect(
                    &format!("request header {name}"),
                    format!("{want:?}"),
                    format!("{got:?}"),
                );
            }
            if !problems.is_empty() {
                failures.push(format!("{}:\n    {}", case.name, problems.join("\n    ")));
            }
        }
        assert!(
            failures.is_empty(),
            "{table}: {} of {} cases fail:\n  {}",
            failures.len(),
            cases.len(),
            failures.join("\n  ")
        );
        cases.len()
    }

    #[test]
    fn portfolio() {
        assert!(check_table("portfolio.json") >= 60);
    }

    #[test]
    fn heimdall() {
        check_table("heimdall.json");
    }

    #[test]
    fn fleet_edge() {
        check_table("fleet-edge.json");
    }

    #[test]
    fn fleet_apps() {
        check_table("fleet-apps.json");
    }

    #[test]
    fn fleet_desktop() {
        check_table("fleet-desktop.json");
    }

    fn allocations() -> u64 {
        crate::runtime::testing::thread_allocations()
    }

    /// Requests of the portfolio table whose routing makes no file probe (the catalog's
    /// probe is the file server's, and allocates its path).
    const NO_PROBE: &[&str] = &[
        "GET https://example.org/blog/",
        "GET https://example.org/index.html?x=1",
        "GET https://example.org/_md/blog.md",
        "GET https://example.org/_astro/app.1a2b.css",
        "GET https://example.org/og/hello.png",
        "GET https://example.org/a%5Cb",
        "GET https://blog.example.org/blog/hello",
        "GET http://example.org/blog?x=1",
    ];

    /// What the pipeline asks of the router for one request, without describing the result.
    fn route_only(plan: &Plan, ex: &mut Exchange, fx: &mut Effects<'_>) {
        let Some((_, site)) = plan.site_for(&ex.conn.listener, ex.req.host()) else {
            return;
        };
        if let Outcome::Error(status) = run(plan, site, ex, fx) {
            ex.error = Some(ErrorInfo { status });
            run_error(plan, site, ex, fx);
        }
    }

    fn request_headers() -> Vec<(String, String)> {
        [
            ("Accept-Language", "pt-BR,pt;q=0.9"),
            ("Accept", "text/html, text/markdown, */*"),
            ("Cookie", "portfolio_lang=en; other=1"),
            ("User-Agent", "curl/8.5.0"),
            ("If-Modified-Since", "Tue, 10 Nov 2026 01:09:53 GMT"),
        ]
        .map(|(n, v)| (n.to_owned(), v.to_owned()))
        .into()
    }

    #[test]
    fn routing_allocates_nothing_once_warm() {
        let (plan, _, _) = load("portfolio.json");
        let mut regex = RegexCaches::for_plan(&plan);
        let mut catalog = Catalog::default();
        let mut ex = Exchange::new(conn(Scheme::Https), plan.var_count);
        let headers = request_headers();
        let mut cold = 0;
        let mut warm = Vec::new();
        for round in 0..20 {
            for request in NO_PROBE {
                begin(&mut ex, &plan, request, &headers);
                let mut fx = effects(&mut regex, &mut catalog);
                let before = allocations();
                route_only(&plan, &mut ex, &mut fx);
                let n = allocations() - before;
                match round {
                    0 => cold += n,
                    10.. => warm.push((request, n)),
                    _ => {}
                }
            }
        }
        assert!(cold > 0, "the first round grows the exchange's buffers");
        let allocating: Vec<_> = warm.iter().filter(|(_, n)| *n > 0).collect();
        assert!(allocating.is_empty(), "{allocating:?}");
    }

    /// `cargo test --release -- --ignored --nocapture route_cost`: nanoseconds per routed
    /// request over the portfolio table's requests, with and without file probes.
    #[test]
    #[ignore = "a measurement; run in release on the benchmark host"]
    fn route_cost() {
        let (plan, cases, _) = load("portfolio.json");
        let mut regex = RegexCaches::for_plan(&plan);
        let mut catalog = Catalog::default();
        let mut ex = Exchange::new(conn(Scheme::Https), plan.var_count);
        let all: Vec<(String, Vec<(String, String)>)> = cases
            .iter()
            .map(|c| (c.request.clone(), c.headers.clone()))
            .collect();
        let headers = request_headers();
        let no_probe: Vec<(String, Vec<(String, String)>)> = NO_PROBE
            .iter()
            .map(|r| (r.to_string(), headers.clone()))
            .collect();
        for (label, set) in [("table", &all), ("no-probe", &no_probe)] {
            let mut probe_allocs = 0;
            for _ in 0..1000 {
                for (request, headers) in set {
                    begin(&mut ex, &plan, request, headers);
                    let mut fx = effects(&mut regex, &mut catalog);
                    route_only(&plan, &mut ex, &mut fx);
                }
            }
            let rounds = 20_000;
            let mut routed = std::time::Duration::ZERO;
            for _ in 0..rounds {
                for (request, headers) in set {
                    begin(&mut ex, &plan, request, headers);
                    let mut fx = effects(&mut regex, &mut catalog);
                    let before = allocations();
                    let start = std::time::Instant::now();
                    route_only(&plan, &mut ex, &mut fx);
                    routed += start.elapsed();
                    probe_allocs += allocations() - before;
                }
            }
            let n = rounds as u128 * set.len() as u128;
            println!(
                "{label}: {} requests, {} ns per routed request, {:.2} allocations per request",
                set.len(),
                routed.as_nanos() / n,
                probe_allocs as f64 / n as f64
            );
        }
    }

    /// Routes `GET http://h<target>` through a plan with one site of `routes`; the path and
    /// query after routing.
    fn routed(routes: serde_json::Value, target: &str) -> (String, Option<String>) {
        let plan = crate::runtime::testing::plan_from(
            1,
            &serde_json::json!({
                "version": 1,
                "listen": { "http": ["0.0.0.0:80"], "https": [] },
                "sites": [{ "name": "t", "hosts": ["*"], "routes": routes }],
            }),
        );
        let mut regex = RegexCaches::for_plan(&plan);
        let mut catalog = Catalog::default();
        let mut ex = Exchange::new(conn(Scheme::Http), plan.var_count);
        begin(&mut ex, &plan, &format!("GET http://h{target}"), &[]);
        let (_, site) = plan.site_for(&ex.conn.listener, ex.req.host()).unwrap();
        run(&plan, site, &mut ex, &mut effects(&mut regex, &mut catalog));
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        (text(ex.req.path().as_bytes()), ex.req.query().map(text))
    }

    #[test]
    fn a_question_mark_from_the_request_stays_in_the_rewritten_path() {
        let routes = serde_json::json!([
            { "when": { "path": "/a/*" }, "rewrite": "/b{path}" },
            { "when": { "path": "/q/*" }, "rewrite": "/c{path}?x=1" },
            { "when": { "path": "/s/*" }, "rewrite": "/d{path}{?query}" },
            { "respond": {} },
        ]);
        let cases = [
            ("/a/q%3Fx.html?k=v", ("/b/a/q?x.html", Some("k=v"))),
            ("/a/q%3F", ("/b/a/q?", None)),
            ("/q/r%3Fs?k=v", ("/c/q/r?s", Some("x=1"))),
            ("/s/t%3Fu?k=v", ("/d/s/t?u", Some("k=v"))),
            ("/s/t%3Fu", ("/d/s/t?u", None)),
        ];
        for (target, (path, query)) in cases {
            assert_eq!(
                routed(routes.clone(), target),
                (path.to_owned(), query.map(str::to_owned)),
                "{target}"
            );
        }
    }

    #[test]
    fn try_files_serves_the_file_it_found_with_a_question_mark_in_its_name() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("q?x.html"), "found").unwrap();
        let routes = serde_json::json!([
            { "tryFiles": { "root": dir.path(), "paths": ["{path}.html"] } },
            { "respond": {} },
        ]);
        assert_eq!(
            routed(routes, "/q%3Fx?k=v"),
            ("/q?x.html".to_owned(), Some("k=v".to_owned()))
        );
    }

    #[test]
    fn decoded_control_bytes_become_spaces_in_every_header_a_template_writes() {
        let plan = crate::runtime::testing::plan_from(
            1,
            &serde_json::json!({
                "version": 1,
                "listen": { "http": ["0.0.0.0:80"], "https": [] },
                "sites": [{
                    "name": "t",
                    "hosts": ["*"],
                    "headers": { "X-Site": "{query.a}" },
                    "routes": [
                        { "headers": { "X-Resp": "{query.a}" } },
                        { "requestHeaders": { "X-Req": "{query.a}" } },
                        { "proxy": { "to": "http://127.0.0.1:9", "headers": { "X-Up": "{query.a}" } } },
                    ],
                }],
            }),
        );
        let mut regex = RegexCaches::for_plan(&plan);
        let mut catalog = Catalog::default();
        let mut ex = Exchange::new(conn(Scheme::Http), plan.var_count);
        begin(
            &mut ex,
            &plan,
            "GET http://h/?a=%0D%0AX-Evil:%201%0F%7F",
            &[],
        );
        let (_, site) = plan.site_for(&ex.conn.listener, ex.req.host()).unwrap();
        let Outcome::Proxy(proxy) =
            run(&plan, site, &mut ex, &mut effects(&mut regex, &mut catalog))
        else {
            panic!("the request is proxied");
        };
        crate::proto::h1::client::write_request_head(
            &mut ex,
            proxy,
            crate::proto::h1::codec::OutFraming::None,
            false,
        );
        let sent = String::from_utf8(ex.out.clone()).unwrap();
        assert!(sent.contains("\r\nx-req:   X-Evil: 1  \r\n"), "{sent:?}");
        assert!(sent.contains("\r\nx-up:   X-Evil: 1  \r\n"), "{sent:?}");
        assert!(!sent.contains("\r\nX-Evil"), "{sent:?}");

        let mut response = crate::pipeline::Response {
            head: ex.response_head(Status::OK),
            body: crate::body::Body::Empty,
            upgrade: None,
            local: true,
            original: None,
        };
        crate::pipeline::finalize(site, &mut ex, &mut response);
        let fields: Vec<(&[u8], &[u8])> = response
            .head
            .fields
            .live()
            .map(|(n, v, _)| (n, v))
            .collect();
        assert_eq!(
            fields,
            [
                (&b"x-site"[..], &b"  X-Evil: 1  "[..]),
                (b"x-resp", b"X-Evil: 1")
            ]
        );
    }

    fn wait() -> serde_json::Value {
        serde_json::json!({ "forwardAuth": { "to": "http://127.0.0.1:9/check" } })
    }

    /// A `basicAuth` step with these keys.
    fn login(more: serde_json::Value) -> serde_json::Value {
        let hash = "$2b$06$m0CrhHm10qJ3lXRY.5zDGO3rS2KdeeWLuGmsfGlMfOxih58VYVfxe";
        let mut step = serde_json::json!({ "users": { "alice": hash } });
        for (key, value) in more.as_object().unwrap() {
            step[key] = value.clone();
        }
        serde_json::json!({ "basicAuth": step })
    }

    /// `config` with a `basicAuth` step with the keys `more` for each `forwardAuth` step.
    fn with_logins(config: &serde_json::Value, more: &serde_json::Value) -> serde_json::Value {
        use serde_json::Value;
        match config {
            Value::Array(items) => items.iter().map(|item| with_logins(item, more)).collect(),
            Value::Object(map) => {
                let entry = |(key, value): (&String, &Value)| match &**key {
                    "forwardAuth" => ("basicAuth".into(), login(more.clone())["basicAuth"].clone()),
                    _ => (key.clone(), with_logins(value, more)),
                };
                Value::Object(map.iter().map(entry).collect())
            }
            other => other.clone(),
        }
    }

    /// Turns every auth step into one that does nothing.
    fn without_auth(block: &mut Block) {
        for step in block.steps.iter_mut() {
            match &mut step.action {
                Action::Auth(_) => step.action = Action::Set(Box::new([])),
                Action::Block(nested) => without_auth(nested),
                _ => {}
            }
        }
    }

    /// Lists of steps that read and write everything steps pass on to each other.
    fn steps() -> impl Strategy<Value = Vec<serde_json::Value>> {
        use serde_json::json;
        let when = prop_oneof![
            4 => Just(None),
            1 => Just(Some(json!({ "path": ["/a", "/a/*"] }))),
            1 => Just(Some(json!({ "none": [{ "path": "/a/*" }] }))),
            1 => Just(Some(json!({ "value": "{vars.x}", "in": ["", "/b"] }))),
            1 => Just(Some(json!({ "header": { "X-Q": "*b*" } }))),
        ];
        let leaf = prop_oneof![
            4 => Just(wait()),
            1 => Just(json!({ "set": { "x": "{path}", "y": "{vars.x}y" } })),
            1 => Just(json!({ "when": { "pathRegex": "^/(.)" }, "set": { "x": "/{re.1}" } })),
            1 => Just(json!({ "rewrite": "/a{path}" })),
            1 => Just(json!({ "rewrite": "/b/{vars.x}?q=1" })),
            1 => Just(json!({ "stripPrefix": "/a" })),
            1 => Just(json!({ "headers": { "X-R": "{vars.y}{path}" } })),
            1 => Just(json!({ "requestHeaders": { "X-Q": "{path}" } })),
            1 => Just(json!({ "requestHeaders": { "X-Q": null } })),
            1 => Just(json!({ "maxBody": 5 })),
            1 => Just(json!({ "respond": { "body": "{path} {vars.x} {vars.y} {header.X-Q}" } })),
            1 => Just(json!({ "error": 403 })),
        ];
        let step = leaf.prop_recursive(4, 48, 5, |inner| {
            let list = proptest::collection::vec(inner, 0..5);
            (list, any::<bool>()).prop_map(|(steps, first)| match first {
                true => json!({ "firstOf": steps }),
                false => json!({ "routes": steps }),
            })
        });
        let step = (step, when).prop_map(|(mut step, when)| {
            if let Some(when) = when
                && step.get("when").is_none()
            {
                step["when"] = when;
            }
            step
        });
        proptest::collection::vec(step, 1..7)
    }

    /// The outcome of the site's routes for `GET /a/b`, everything else routing left behind,
    /// and how often the run stopped at an auth step.
    fn stopping(routes: &[serde_json::Value], auth: bool) -> (String, usize) {
        let mut plan = crate::runtime::testing::plan_from(
            1,
            &serde_json::json!({
                "version": 1,
                "listen": { "http": ["0.0.0.0:80"], "https": [] },
                "sites": [{ "name": "t", "hosts": ["*"], "routes": routes }],
            }),
        );
        if !auth {
            without_auth(&mut plan.sites[0].routes);
        }
        let mut regex = RegexCaches::for_plan(&plan);
        let mut catalog = Catalog::default();
        let mut fx = effects(&mut regex, &mut catalog);
        let mut ex = Exchange::new(conn(Scheme::Http), plan.var_count);
        begin(&mut ex, &plan, "GET http://h/a/b", &[]);
        let site = &plan.sites[0];
        let mut stops = 0;
        let mut outcome = run(&plan, site, &mut ex, &mut fx);
        while let Outcome::Auth(step) = outcome {
            stops += 1;
            outcome = resume(&plan, site, &mut ex, &mut fx, &step.at);
        }
        assert!(site.guarded || stops == 0);
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        let vars: Vec<_> = plan
            .var_names
            .iter()
            .zip(&ex.vars)
            .map(|(name, v)| (name, v.map(|v| text(ex.arena.get(v)))))
            .collect();
        let ops: Vec<_> = (ex.pending.ops.iter())
            .map(|op| {
                (
                    text(ex.arena.get(op.name)),
                    op.value.map(|v| text(ex.arena.get(v))),
                )
            })
            .collect();
        let fields: Vec<_> = (ex.req.fields.live())
            .map(|(name, value, _)| (text(name), text(value)))
            .collect();
        let mut target = Vec::new();
        ex.req.write_upstream_target(&mut target);
        let left = format!(
            "{} {vars:?} {ops:?} {fields:?} {:?} {} {}",
            describe(&plan, &outcome, &ex),
            ex.pending.max_body,
            text(ex.req.path().as_bytes()),
            text(&target),
        );
        (left, stops)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4000))]

        #[test]
        fn a_run_that_stops_at_auth_steps_ends_as_one_that_does_not(routes in steps()) {
            let (whole, _) = stopping(&routes, false);
            let (stopped, _) = stopping(&routes, true);
            prop_assert_eq!(stopped, whole);
        }
    }

    #[test]
    fn a_run_goes_on_after_an_auth_step_in_every_block_around_it() {
        let set = |name: &str| serde_json::json!({ "set": { name: "{path}" } });
        let routes = [
            wait(),
            serde_json::json!({ "routes": [
                { "firstOf": [
                    { "when": { "path": "/nothing" }, "set": { "a": "{path}" } },
                    { "routes": [wait(), set("b"), wait(), set("c")] },
                    set("d"),
                ] },
                set("e"),
                { "firstOf": [wait(), set("f")] },
            ] }),
            serde_json::json!({ "respond": {
                "body": "{vars.a},{vars.b},{vars.c},{vars.d},{vars.e},{vars.f}",
            } }),
        ];
        let (left, stops) = stopping(&routes, true);
        assert_eq!(stops, 4);
        assert!(left.starts_with("respond 200 ,/a/b,/a/b,,/a/b, "), "{left}");
    }

    /// What answers `GET <target>` on a site of `routes`, and whether an auth step was asked.
    /// `None` when the path is refused.
    fn answered(routes: &serde_json::Value, target: &[u8]) -> Option<(String, bool)> {
        let plan = crate::runtime::testing::plan_from(
            1,
            &serde_json::json!({
                "version": 1,
                "listen": { "http": ["0.0.0.0:80"], "https": [] },
                "sites": [{ "name": "t", "hosts": ["*"], "routes": routes }],
            }),
        );
        let mut regex = RegexCaches::for_plan(&plan);
        let mut catalog = Catalog::default();
        let mut fx = effects(&mut regex, &mut catalog);
        let mut ex = Exchange::new(conn(Scheme::Http), plan.var_count);
        ex.req
            .set_line(b"GET", target, crate::msg::Version::Http11)
            .ok()?;
        ex.req.judge_path().ok()?;
        let site = &plan.sites[0];
        let mut asked = false;
        let mut outcome = run(&plan, site, &mut ex, &mut fx);
        while let Outcome::Auth(step) = outcome {
            asked = true;
            outcome = resume(&plan, site, &mut ex, &mut fx, &step.at);
        }
        match outcome {
            Outcome::Error(status) if status.code() == 400 => None,
            outcome => Some((describe(&plan, &outcome, &ex), asked)),
        }
    }

    /// The origin that a request gets to in the end.
    const PAGE: &str = "http://127.0.0.1:9";

    /// Ways to guard `/admin`, and ways to leave only `/public` open.
    fn guards() -> [Vec<serde_json::Value>; 2] {
        use serde_json::json;
        let admin = json!({ "path": ["/admin", "/admin/*"] });
        let public = json!({ "path": ["/public", "/public/*"] });
        let auth = wait()["forwardAuth"].clone();
        let (page, open) = (
            json!({ "proxy": PAGE }),
            json!({ "when": public, "proxy": PAGE }),
        );
        let guarded = vec![
            json!([{ "when": admin, "forwardAuth": auth }, page]),
            json!([{ "when": { "pathRegex": "(?i)^/admin(/|$)" }, "forwardAuth": auth }, page]),
            json!([{ "when": admin, "routes": [wait(), page] }, page]),
            json!([{ "when": { "none": [admin] }, "proxy": PAGE }, wait(), page]),
            json!([{ "firstOf": [{ "when": admin, "forwardAuth": auth }, page] }]),
            json!([{ "firstOf": [{ "when": admin, "routes": [wait()] }, page] }, page]),
            json!([{ "when": { "none": [{ "none": [admin] }] }, "forwardAuth": auth }, page]),
            json!([
                { "when": admin, "set": { "zone": "admin" } },
                { "when": { "value": "{vars.zone}", "in": ["admin"] }, "forwardAuth": auth },
                page,
            ]),
            json!([
                { "when": admin, "requestHeaders": { "X-Zone": "admin" } },
                { "when": { "header": { "X-Zone": "admin" } }, "forwardAuth": auth },
                page,
            ]),
            json!([
                { "firstOf": [{ "when": admin, "set": { "zone": "admin" } }, { "set": { "zone": "open" } }] },
                { "when": { "value": "{vars.zone}", "in": ["admin"] }, "forwardAuth": auth },
                page,
            ]),
            json!([
                { "firstOf": [{ "when": admin, "headers": { "X-A": "b" } }, { "set": { "zone": "open" } }] },
                { "when": { "none": [{ "value": "{vars.zone}", "in": ["open"] }] }, "forwardAuth": auth },
                page,
            ]),
            json!([
                { "when": admin, "rewrite": "/inner{path}" },
                { "when": { "path": "/inner/*" }, "forwardAuth": auth },
                page,
            ]),
            json!([
                { "when": { "none": [admin] }, "rewrite": "/open{path}" },
                { "when": { "none": [{ "path": "/open/*" }] }, "forwardAuth": auth },
                page,
            ]),
            json!([
                { "routes": [
                    { "when": admin, "routes": [{ "routes": [{ "set": { "zone": "admin" } }] }] },
                ] },
                { "when": { "value": "{vars.zone}", "in": ["admin"] }, "forwardAuth": auth },
                page,
            ]),
            json!([{ "when": { "pathRegex": "(?i)^/admin(/.*)?$" }, "forwardAuth": auth }, page]),
        ];
        let closed = vec![
            json!([open, wait(), page]),
            json!([{ "when": { "pathRegex": "(?i)^/public(/|$)" }, "proxy": PAGE }, wait(), page]),
            json!([{ "when": { "none": [public] }, "forwardAuth": auth }, page]),
            json!([{ "firstOf": [open, { "routes": [wait(), page] }] }]),
            json!([{ "when": public, "routes": [page] }, wait(), page]),
            json!([
                { "when": { "none": [public] }, "set": { "zone": "closed" } },
                { "when": { "value": "{vars.zone}", "in": ["closed"] }, "forwardAuth": auth },
                page,
            ]),
        ];
        [guarded, closed]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(20_000))]

        /// By no reading does a request pass a guard on `/admin`, or go unchecked past
        /// `/public`.
        #[test]
        fn no_reading_of_a_path_goes_around_an_auth_step(
            name in proptest::sample::select(vec!["/admin", "/public", "/%2561dmin", ""]),
            rest in crate::msg::tests::odd_path(),
            way in 0usize..210,
            login in proptest::sample::select(vec![
                None,
                Some(serde_json::json!({})),
                Some(serde_json::json!({ "forwardAuthorization": true })),
            ]),
        ) {
            let target = [name.as_bytes(), &rest[usize::from(rest.len() > 1 && way % 2 == 1)..]].concat();
            let mut head = crate::msg::RequestHead::new();
            if head.set_line(b"GET", &target, crate::msg::Version::Http11).is_err()
                || head.judge_path().is_err()
            {
                return Ok(());
            }
            let under = |name: &str| {
                head.readings().map(|path| {
                    let path = String::from_utf8_lossy(path).to_ascii_lowercase();
                    path.strip_prefix(name).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
                }).collect::<Vec<_>>()
            };
            let [guarded, closed] = guards().map(|routes| match &login {
                None => routes,
                Some(more) => routes.iter().map(|routes| with_logins(routes, more)).collect(),
            });
            let shown = String::from_utf8_lossy(&target).into_owned();
            if let Some((_, false)) = answered(&guarded[way % guarded.len()], &target) {
                prop_assert!(!under("/admin").contains(&true), "{} at {}", shown, way);
            }
            if let Some((_, false)) = answered(&closed[way % closed.len()], &target) {
                prop_assert!(!under("/public").contains(&false), "{} at {}", shown, way);
            }
        }
    }

    /// Steps that pass on to each other what they made of the path. Those that write the path
    /// itself are not among them: what comes after one compares the path it wrote.
    fn guarding_steps() -> impl Strategy<Value = Vec<serde_json::Value>> {
        use serde_json::json;
        let auth = |copies: &[&str]| json!({ "forwardAuth": { "to": "http://127.0.0.1:9/", "copyHeaders": copies } });
        let path = json!({ "path": "/admin/*" });
        let open = json!({ "none": [{ "path": ["/public", "/public/*"] }] });
        let flag = json!({ "value": "{vars.x}", "in": ["1"] });
        let user = json!({ "header": { "X-Q": "*" } });
        let password = json!({ "header": { "Authorization": "*" } });
        let when = proptest::sample::select(vec![
            None,
            None,
            Some(json!({ "path": ["/admin", "/admin/*"] })),
            Some(json!({ "pathRegex": "^/admin/.*$" })),
            Some(json!({ "any": [path, { "path": "/x/*" }] })),
            Some(json!({ "all": [open, flag] })),
            Some(json!({ "any": [path, user] })),
            Some(json!({ "none": [path, flag] })),
            Some(open),
            Some(json!({ "none": [flag] })),
            Some(json!({ "none": [user] })),
            Some(json!({ "none": [password] })),
            Some(password),
            Some(flag),
            Some(user),
        ]);
        let leaf = proptest::sample::select(vec![
            auth(&[]),
            auth(&["X-Q"]),
            auth(&["X-R"]),
            login(json!({})),
            login(json!({ "forwardAuthorization": true })),
            login(json!({ "forwardAuthorization": true, "userHeader": "X-Q" })),
            json!({ "set": { "x": "1" } }),
            json!({ "set": { "x": "0" } }),
            json!({ "requestHeaders": { "X-Q": "a" } }),
            json!({ "requestHeaders": { "X-Q": null } }),
            json!({ "headers": { "X-S": "a" } }),
            json!({ "encode": ["gzip"] }),
            json!({ "maxBody": 5 }),
            json!({ "proxy": PAGE }),
            json!({ "respond": {} }),
            json!({ "redirect": { "to": "/login", "status": 302 } }),
            json!({ "error": 403 }),
        ]);
        let with = |(mut step, when): (serde_json::Value, Option<serde_json::Value>)| {
            if let Some(when) = when {
                step["when"] = when;
            }
            step
        };
        let step = (leaf, when.clone()).prop_map(with);
        let step = step.prop_recursive(3, 24, 4, move |inner| {
            let list = (proptest::collection::vec(inner, 1..4), any::<bool>());
            let block = list.prop_map(|(steps, first)| match first {
                true => json!({ "firstOf": steps }),
                false => json!({ "routes": steps }),
            });
            (block, when.clone()).prop_map(with)
        });
        proptest::collection::vec(step, 1..6)
    }

    /// Whether a request for `path` gets to an origin, and the auth steps it passed. With
    /// `reading`, one for just that path, for which no other reading exists.
    fn passed(plan: &Plan, path: &[u8], reading: bool) -> Option<(bool, Vec<Vec<u16>>)> {
        let mut regex = RegexCaches::for_plan(plan);
        let mut catalog = Catalog::default();
        let mut fx = effects(&mut regex, &mut catalog);
        let mut ex = Exchange::new(conn(Scheme::Http), plan.var_count);
        let line = if reading { &b"/"[..] } else { path };
        (ex.req.set_line(b"GET", line, crate::msg::Version::Http11)).ok()?;
        match reading {
            true => ex.req.rewrite_parts(path, None).ok()?,
            false => ex.req.judge_path().ok()?,
        }
        ex.req.fields.push(b"authorization", b"Basic YTpi");
        let site = &plan.sites[0];
        let mut asked = Vec::new();
        let mut outcome = run(plan, site, &mut ex, &mut fx);
        while let Outcome::Auth(step) = outcome {
            asked.push(step.at.to_vec());
            match &step.check {
                Check::Forward(plan) => {
                    for copy in &plan.copies {
                        ex.req.fields.set(&copy.to, b"alice");
                    }
                }
                Check::Basic(plan) => {
                    if !plan.forward_authorization {
                        ex.req.fields.remove_known(crate::msg::Known::Authorization);
                    }
                    if let Some(name) = &plan.user_header {
                        ex.req.fields.set(name, b"alice");
                    }
                }
            }
            outcome = resume(plan, site, &mut ex, &mut fx, &step.at);
        }
        Some((matches!(outcome, Outcome::Proxy(_)), asked))
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(20_000))]

        /// Whatever the steps are, a request gets to an origin only if every reading of its path
        /// alone does, and it passed every check that any of them has to.
        #[test]
        fn a_request_passes_the_checks_of_every_reading(
            steps in guarding_steps(),
            name in proptest::sample::select(vec!["/admin", "/public", "/x", ""]),
            odd in proptest::sample::select(vec!["%2F", ";", ";a/", "%3F", "%23", "/", "/;/", "/a%2F"]),
            rest in proptest::sample::select(vec!["", "x", "admin", "admin/x", "public/x", "admin%2Fx"]),
        ) {
            let mut routes = steps;
            routes.push(serde_json::json!({ "proxy": PAGE }));
            routes.push(wait());
            let plan = crate::runtime::testing::plan_from(
                1,
                &serde_json::json!({
                    "version": 1,
                    "listen": { "http": ["0.0.0.0:80"], "https": [] },
                    "sites": [{ "name": "t", "hosts": ["*"], "routes": routes }],
                }),
            );
            let target = [if name.is_empty() { "/" } else { name }, odd, rest].concat();
            let Some((true, asked)) = passed(&plan, target.as_bytes(), false) else {
                return Ok(());
            };
            let mut head = crate::msg::RequestHead::new();
            head.set_line(b"GET", target.as_bytes(), crate::msg::Version::Http11).unwrap();
            head.judge_path().unwrap();
            for path in head.readings() {
                let shown = String::from_utf8_lossy(path);
                let (arrives, needed) = passed(&plan, path, true).unwrap();
                prop_assert!(arrives, "{target} does not get there as {shown}");
                for step in needed {
                    prop_assert!(asked.contains(&step), "{target} as {shown} has to pass {step:?}");
                }
            }
        }
    }

    #[test]
    fn steps_take_the_reading_that_lets_nobody_through() {
        use serde_json::json;
        let asked = |routes: serde_json::Value, target: &str| {
            answered(&routes, target.as_bytes()).map(|(answer, asked)| {
                (
                    answer.split(' ').take(2).collect::<Vec<_>>().join(" "),
                    asked,
                )
            })
        };
        let some = |answer: &str, asked| Some((answer.to_owned(), asked));
        let page = json!({ "proxy": PAGE });
        let page_of = |asked| some(&format!("proxy {PAGE}"), asked);
        let refused = json!([{ "when": { "path": "/admin/*" }, "error": 403 }, wait(), page]);
        for target in [
            "/admin/x",
            "/admin%2Fx",
            "/admin/x;y",
            "/a%3B/../x",
            "/;/admin/x",
        ] {
            let want = match target {
                "/a%3B/../x" => None,
                _ => some("error 403", false),
            };
            assert_eq!(asked(refused.clone(), target), want, "{target}");
        }
        let respond = json!([
            { "when": { "path": "/admin/*" }, "respond": { "status": 403 } },
            { "when": { "path": "/public/*" }, "respond": { "status": 202 } },
            wait(),
            page,
        ]);
        assert_eq!(
            asked(respond.clone(), "/admin%2Fx"),
            some("respond 403", false)
        );
        assert_eq!(
            asked(respond.clone(), "/public/a%2Fb%3Fc;d"),
            some("respond 202", false)
        );
        // What it says is in the config, and no origin hears of the request.
        assert_eq!(asked(respond, "/public%2Fb"), some("respond 202", false));
        // A block that only some readings enter, with a step in it that refuses.
        let block = json!([{ "when": { "path": "/admin/*" }, "routes": [wait(), page] }, page]);
        assert_eq!(asked(block.clone(), "/admin%2Fx"), None);
        assert_eq!(asked(block.clone(), "/admin/a%2Fx"), page_of(true));
        assert_eq!(asked(block, "/other%2Fx"), page_of(false));
        // A `firstOf` that only some readings leave at a step that refuses.
        let first = json!([{ "firstOf": [
            { "when": { "path": "/admin/*" }, "forwardAuth": wait()["forwardAuth"] },
            { "error": 403 },
        ] }, page]);
        assert_eq!(asked(first.clone(), "/admin%2Fx"), None);
        assert_eq!(asked(first, "/other%2Fx"), some("error 403", false));
        // What only some readings lead through is refused if later steps could go by it.
        let copies = json!({ "to": "http://127.0.0.1:9/", "copyHeaders": ["X-User"] });
        for (action, want) in [
            (json!({ "set": { "x": "1" } }), None),
            (json!({ "requestHeaders": { "X-A": "1" } }), None),
            (json!({ "rewrite": "/x" }), None),
            (json!({ "stripPrefix": "/admin" }), None),
            (
                json!({ "tryFiles": { "root": "/nonexistent", "paths": ["/x"] } }),
                None,
            ),
            (json!({ "maxBody": 5 }), None),
            (json!({ "forwardAuth": copies }), None),
            (login(json!({})), None),
            (
                login(json!({ "userHeader": "X-User", "forwardAuthorization": true })),
                None,
            ),
            (
                login(json!({ "forwardAuthorization": true })),
                page_of(true),
            ),
            (
                json!({ "routes": [{ "headers": { "X-A": "1" } }, { "set": { "x": "1" } }] }),
                None,
            ),
            (json!({ "headers": { "X-A": "1" } }), page_of(false)),
            (json!({ "encode": ["gzip"] }), page_of(false)),
            (json!({ "proxy": "http://127.0.0.1:8" }), page_of(false)),
            (
                json!({ "routes": [{ "headers": { "X-A": "1" } }, page] }),
                page_of(false),
            ),
        ] {
            let mut step = action.clone();
            step["when"] = json!({ "path": "/admin/*" });
            assert_eq!(asked(json!([step, page]), "/admin%2Fx"), want, "{action}");
        }
        // A login that is asked for by a redirect, beside the page and before it.
        let login = json!({ "when": { "path": "/admin/*" }, "redirect": { "to": "/login", "status": 302 } });
        for routes in [json!([login, page]), json!([{ "firstOf": [login, page] }])] {
            let want = some("redirect 302", false);
            assert_eq!(asked(routes.clone(), "/admin%2Fx"), want, "{routes}");
            assert_eq!(asked(routes, "/other%2Fx"), page_of(false));
        }
        // Captures are those of a reading that matched.
        let captured = json!([
            { "when": { "pathRegex": "^/a/(.*)$" }, "set": { "x": "{re.1}" } },
            { "when": { "path": "/none" }, "forwardAuth": wait()["forwardAuth"] },
            { "respond": { "body": "{vars.x}" } },
        ]);
        let body = answered(&captured, b"/a/b%2Fc").unwrap().0;
        assert!(body.ends_with("b/c"), "{body}");
    }
}
