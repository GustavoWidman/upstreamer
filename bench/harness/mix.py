"""Mix cells and calibration: servers climbing a ladder of offered rates with bench/client.

A mix cell is one protocol (h1: HTTP/1.1 over TLS, h2, h3) over one path. Each server starts
once per (cell, repetition) and climbs the cell's ladder without restarting: each rung offers a
browser-shaped trace (client.py) for 3 s of settling and 8 s of measurement, and the climb stops
after the first rung the server does not sustain. The rungs are a third or a half apart, so the
climb is then narrowed down: the server is tried halfway between the last rate it sustained and
the first it did not, again and again, until the two are about 5% apart. An overloaded server
keeps connections and memory, so each of those runs has a server started for it, which first
serves 3 s of the last sustained rate, since the climb's rungs have a server that is warm.
Calibration is the same climb with `direct`, bench/client against its own sink, on the rate grid
and not narrowed down, and writes the ladder (ladder.py). On a path with delay or loss the
cell's latency limit comes with the ladder: twice the client's request p99 against its sink at
calibration's first rung, the path's own (client.py); a climb without one takes its first
rung's.

Repetitions are interleaved: the repetition loop runs outside the path, protocol and server
loops, and the server order rotates by one each repetition. Every start has a network of its
own, so no connection an earlier server closed holds a port, and waits for the host to be quiet; a
climb holding a run the host or the network disturbed, or that failed, is run again at the end,
up to `retries` more times, and every attempt stays in the session's mix.jsonl. A climb that
completed cleanly in an earlier session with the same label and results directory is not run
again, so an interrupted session resumes where it stopped.
"""

import json
import statistics
import types
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from . import client, ladder, upstreamer
from . import topology as t
from .network import open_network, path_profile
from .runner import QUIET_WAIT_MAX_S, Origin, Runner, RunSpec, Session, now, pin_harness, rotate, settle
from .scenarios import lookup
from .schedule import Gate, climb_s
from .servers import registry
from .tools import tool

MIX_REPS = 3
CALIBRATION_REPS = 3
# Rungs a mix climb is expected to reach, and calibration's, for estimates.
EXPECTED_RUNGS = 7
EXPECTED_CALIBRATION_RUNGS = 14
# The runs that narrow a climb down: halvings of a gap of a half to ladder.RESOLUTION.
NARROWING_RUNS = 3


@dataclass(frozen=True)
class Climb:
    kind: str  # "mix" or "calibration"
    path: str
    protocol: str
    server: str
    rep: int
    rates: tuple[float, ...]
    # The cell's request p99 limit in ms, from its ladder; None takes the first rung's.
    slo_p99_ms: float | None = None

    @property
    def key(self) -> tuple:
        return (self.kind, self.path, self.protocol, self.server, self.rep, self.rates)

    @property
    def narrowing_runs(self) -> int:
        return NARROWING_RUNS if self.kind == "mix" else 0

    def worst_s(self) -> float:
        return climb_s(len(self.rates), worst=True, path=path_profile(self.path), narrowing=self.narrowing_runs)


def eligible(servers: list, protocol: str) -> list:
    cap = client.PROTOCOLS[protocol][0]
    return [s for s in servers if s.launches and s.proxies(cap)]


def plan_mix(servers: list, paths: list[str], protocols: list[str], reps: int, rates_of,
             slo_of=lambda p, x: None) -> list[Climb]:
    """Every mix climb in run order: repetitions outermost, then paths, protocols and servers,
    the servers rotated by the repetition. `rates_of(path, protocol)` gives the ladder and
    `slo_of(path, protocol)` its latency limit."""
    out = []
    for rep in range(reps):
        for path in paths:
            for protocol in protocols:
                for s in rotate(eligible(servers, protocol), rep):
                    out.append(Climb("mix", path, protocol, s.name, rep, tuple(rates_of(path, protocol)),
                                     slo_of(path, protocol)))
    return out


def plan_calibration(cells: list[tuple[str, str]], reps: int, start: float, steps: int) -> list[Climb]:
    climb = tuple(ladder.grid_climb(start, steps))
    return [Climb("calibration", p, x, "direct", rep, climb) for rep in range(reps) for p, x in cells]


def load_records(root: Path, label: str | None = None) -> list[dict]:
    out = []
    for f in sorted((root / "sessions").glob("*/mix.jsonl")):
        for line in f.read_text().splitlines():
            if line.strip():
                rec = json.loads(line)
                if label is None or rec.get("label") == label:
                    out.append(rec)
    return out


def climbs_of(records: list[dict]) -> dict[str, list[dict]]:
    """Records by climb id, each in the order they ran: the rungs, then the narrowing runs."""
    by: dict[str, list[dict]] = {}
    for r in records:
        by.setdefault(r["climb"], []).append(r)
    for rs in by.values():
        rs.sort(key=lambda r: (r.get("narrowing") or 0, r["rung"]))
    return by


def climb_key(r: dict) -> tuple:
    return (r["kind"], r["path"]["name"], r["protocol"], r["server"], r["rep"], tuple(r["rungs"]))


def next_rate(runs: list[dict]) -> float | None:
    """The rate a climb narrows down to next: between the highest rate sustained and the lowest
    above it that was not. None once they are close enough, and for a climb that sustained no rung
    or every rung."""
    held = max((r["rate_target"] for r in runs if r.get("sustained")), default=None)
    failed = min((r["rate_target"] for r in runs if not r.get("sustained")), default=None)
    if held is None or failed is None or failed <= held:
        return None
    return ladder.between(held, failed)


def clean(runs: list[dict]) -> bool:
    """A climb that ran to its end, the first unsustained rung or the top and then, for a mix
    climb, every narrowing run, with no run the host or the network disturbed."""
    if not runs or any(client.disturbed(r) for r in runs):
        return False
    last = [r for r in runs if not r.get("narrowing")][-1]
    if last.get("sustained") and last["rung"] < len(last["rungs"]) - 1:
        return False
    return last["kind"] != "mix" or next_rate(runs) is None


def completed(records: list[dict]) -> set[tuple]:
    return {climb_key(rs[0]) for rs in climbs_of(records).values() if clean(rs)}


@dataclass
class Settings:
    """What every climb of a session shares."""

    session: Session
    profile: t.Profile
    label: str
    args: types.SimpleNamespace  # what client.run_one reads: seed, warmup, duration, drain, ...
    quiet_wait_s: float = QUIET_WAIT_MAX_S
    retries: int = 2
    progress: object = print


def _rung_line(c: Climb, i: int, rec: dict) -> str:
    step = f"narrowing {rec['narrowing']}" if rec.get("narrowing") else f"rung {i + 1}/{len(c.rates)}"
    return f"[{c.kind} {c.path} {c.protocol} r{c.rep} {step}] {client.line(rec)}"


@contextmanager
def started(st: Settings, c: Climb, run_dir: Path, wait_s: float):
    """A quiet host, a network of its own, the origin and the climb's server, ready for load:
    yields what client.run_one takes, with the quiet gate's wait and the ports held after a run."""
    session, profile, server = st.session, st.profile, registry()[c.server]
    run_dir.mkdir(parents=True)
    net = open_network(path_profile(c.path), run_dir / "network.log", profile.loadgen)
    runner = Runner(session, net)
    scope = sink_scope = None
    try:
        runner.quiet = settle(net, profile, st.progress, wait_s)
        net.ports_free("origin", net.origin_host, (t.ORIGIN_PORT, t.ORIGIN_PORT2))
        runner.origin = Origin(profile, run_dir, net)
        if server.launches:
            scope = runner.start_server(RunSpec(server, lookup("h2-tls"), profile, "open", None, c.rep, 0, 0), run_dir)
        else:
            sink_scope = client.start_sink(session, net, profile, run_dir)
        client.wait_ready(c.protocol, scope or sink_scope, run_dir, net)
        yield dict(session=session, net=net, profile=profile, server=server, scope=scope,
                   far=sink_scope or runner.origin.scope, origin=runner.origin, args=st.args, run_dir=run_dir,
                   targets=None, slo_p99_ms=c.slo_p99_ms, quiet=runner.quiet)
    finally:
        for sc in (scope, sink_scope):
            if sc:
                sc.stop()
        if runner.origin:
            runner.origin.stop()
        net.close()


def run_climb(st: Settings, c: Climb, attempt: int, sink, wait_s: float) -> list[dict]:
    """One climb: the rungs on one server, then the narrowing runs, each on a server of its own.
    Stops at a run the host or the network disturbed, since the climb is then run again."""
    session = st.session
    climb_id = uuid.uuid4().hex[:12]
    slug = c.path.replace(":", "_")
    run_dir = session.dir / "runs" / f"{c.kind}-{slug}-{c.protocol}-{c.server}-r{c.rep}-{climb_id}"
    base = {
        "kind": c.kind,
        "cell": f"{c.protocol}-mix",
        "climb": climb_id,
        "attempt": attempt,
        "rungs": list(c.rates),
    }
    if c.server == upstreamer.NAME:
        b = upstreamer.built()
        base["upstreamer"] = {"rev": b.rev, "dirty": b.dirty, "src": str(b.src)}
    records: list[dict] = []
    limit = c.slo_p99_ms
    rate, narrowing = c.rates[0], 0

    def write(rec: dict) -> None:
        sink.write(json.dumps(rec, sort_keys=True) + "\n")
        sink.flush()
        records.append(rec)

    def run(ctx: dict, i: int) -> bool:
        """Offers `rate` and writes the record; whether the climb may go on to a higher rung."""
        nonlocal limit
        rec = client.run_one(ctx, c.protocol, rate, c.rep)
        rec.update(base, rung=i, narrowing=narrowing, quiet=ctx["quiet"],
                   ports_held=ctx["net"].ports_held("proxy", (t.ORIGIN_PORT, t.ORIGIN_PORT2)))
        if client.delayed(ctx["net"].profile) and not limit:
            limit = ctx["slo_p99_ms"] = rec.get("slo_p99_ms")
        write(rec)
        st.progress(_rung_line(c, i, rec))
        return bool(rec.get("sustained")) and not client.disturbed(rec)

    try:
        with started(st, c, run_dir, wait_s) as ctx:
            for i, rate in enumerate(c.rates):
                if not run(ctx, i):
                    break
        while c.narrowing_runs and not client.disturbed(records[-1]) and (rate := next_rate(records)):
            narrowing += 1
            held = max(r["rate_target"] for r in records if r.get("sustained"))
            # The rung below it, whose rate the run's is the nearest above.
            i = max(k for k, r in enumerate(c.rates) if r <= rate)
            with started(st, c, run_dir / f"narrowing-{narrowing}", wait_s) as ctx:
                ctx["slo_p99_ms"] = limit
                client.warm(ctx, c.protocol, held, c.rep)
                run(ctx, i)
    except Exception as e:  # a server that will not start is one failed climb, not a stopped session
        write({**base, "schema": 1, "session": session.id, "label": session.label, "started": now(), "server": c.server,
               "protocol": c.protocol, "path": path_profile(c.path).as_dict(), "profile": st.profile.name, "rep": c.rep,
               "rung": len(records), "narrowing": narrowing, "rate_target": rate,
               "status": "failed", "failure": f"{type(e).__name__}: {e}", "flags": ["failed"], "valid": False,
               "sustained": False})
        st.progress(f"[{c.kind} {c.path} {c.protocol} r{c.rep}] {c.server}: failed: {e}")
    return records


def run_climbs(st: Settings, climbs: list[Climb], gate: Gate) -> tuple[list[dict], list[Climb]]:
    """Runs the climbs in order, re-queueing disturbed ones, while the gate lets each start.
    Returns the records and the climbs left undone (none unless the deadline stopped it or a
    climb stayed disturbed through every retry)."""
    pin_harness(st.profile)
    records: list[dict] = []
    queue = list(climbs)
    with (st.session.dir / "mix.jsonl").open("a") as sink:
        for attempt in range(st.retries + 1):
            again: list[Climb] = []
            for k, c in enumerate(queue):
                need = c.worst_s()
                if not gate.allows(need):
                    return records, queue[k:] + again
                recs = run_climb(st, c, attempt, sink, gate.quiet_wait(need, st.quiet_wait_s))
                records += recs
                if not clean(recs):
                    again.append(c)
            queue = again
            if not queue:
                break
    return records, queue


def client_args(a) -> types.SimpleNamespace:
    return types.SimpleNamespace(seed=a.seed, warmup=a.warmup, duration=a.duration, drain=a.drain,
                                 lag_limit_us=a.lag_limit_us, stall_us=0, inputs=a.inputs)


def calibrate(st: Settings, cells: list[tuple[str, str]], reps: int, start: float, steps: int, ladders: Path,
              gate: Gate, prior: list[dict] = ()) -> dict[tuple[str, str], float | None]:
    """Runs the calibration climbs and writes a ladder for each (path, protocol) whose client
    ceiling every repetition found. `prior` holds calibration records of earlier sessions with
    the same label, whose clean climbs count and are not run again. Returns each cell's top
    rung, None where none was found."""
    prior = [r for r in prior if r.get("kind") == "calibration" and r.get("profile") == st.profile.name]
    done = completed(prior)
    climbs = [c for c in plan_calibration(cells, reps, start, steps) if c.key not in done]
    records, left = run_climbs(st, climbs, gate)
    records = list(prior) + records
    if left:
        st.progress(f"calibration stopped with {len(left)} climbs left; no ladder written for their cells")
    by_cell: dict[tuple[str, str], list[list[dict]]] = {}
    for rs in climbs_of(records).values():
        if clean(rs):
            by_cell.setdefault((rs[0]["path"]["name"], rs[0]["protocol"]), []).append(rs)
    data = ladder.load(ladders)
    tops = {}
    for cell in cells:
        runs = by_cell.get(cell, [])
        if len(runs) < reps or any(c.path == cell[0] and c.protocol == cell[1] for c in left):
            tops[cell] = None
            continue
        top = ladder.client_ceiling([[(r["rate_target"], bool(r["sustained"])) for r in rs] for rs in runs])
        tops[cell] = top
        if top is None:
            st.progress(f"calibration {cell[0]} {cell[1]}: the client did not sustain {runs[0][0]['rate_target']:g}/s; "
                        "start lower with --from")
            continue
        stops = [next((r for r in rs if not r["sustained"]), None) for rs in runs]
        floor = floor_p99_ms(runs)
        e = ladder.put(data, st.profile.name, cell[0], cell[1], top, {
            "session": st.session.id,
            "client_version": tool("client").version,
            "reps": len(runs),
            "climbs": [[[r["rate_target"], bool(r["sustained"])] for r in rs] for rs in runs],
            "stopped_by": sorted({f for s in stops if s for f in s.get("flags", [])}),
            "floor_p99_ms": floor,
            "slo_p99_ms": client.slo_p99_ms(path_profile(cell[0]), floor),
        })
        st.progress(f"ladder {st.profile.name} {cell[0]} {cell[1]}: {', '.join(f'{x:g}' for x in e['rungs'])} req/s, "
                    f"request p99 limit {e['slo_p99_ms']:g} ms (the client's own p99 {floor:g} ms)")
    ladder.save(ladders, data)
    return tops


def floor_p99_ms(runs: list[list[dict]]) -> float:
    """The client's request p99 against its sink at the first rung of a cell's calibration
    climbs, the median over them, in ms: the path's own latency at a load the client carries
    with ease."""
    return statistics.median(rs[0]["result"]["measured"]["latency_us"]["request"]["p99"] / 1e3 for rs in runs)


def settings(a, label: str, profile: t.Profile) -> Settings:
    session = Session(a.out, a.repo, label)
    print(f"session {session.id}: {session.dir / 'mix.jsonl'}", flush=True)
    return Settings(session, profile, label, client_args(a), a.quiet_wait, a.retries,
                    lambda m: print(m, flush=True))


def split(value: str) -> list[str]:
    return [v for v in value.split(",") if v]


def mix_rates(a, profile: t.Profile, paths: list[str], protocols: list[str]):
    """The ladder of each requested cell and its latency limit: explicit --rates for all of
    them, else the ladder file; refuses, naming the calibration command, when a cell has
    neither. The limit comes from the ladder file either way, when it has the cell."""
    data = ladder.load(a.ladders or ladder.default_path(a.repo))
    slo_of = lambda p, x: ladder.slo_p99_ms(data, profile.name, p, x)  # noqa: E731
    if a.rates:
        explicit = [float(r) for r in split(a.rates)]
        return (lambda p, x: explicit), slo_of
    gaps = ladder.missing(data, profile.name, paths, protocols)
    if gaps:
        raise SystemExit(
            f"no ladder for {', '.join(f'{p} {x}' for p, x in gaps)} on the {profile.name} profile in "
            f"{a.ladders or ladder.default_path(a.repo)}. Calibrate first:\n  "
            f"{ladder.calibrate_command(profile.name, gaps)}\nor give explicit --rates."
        )
    return (lambda p, x: ladder.rungs(data, profile.name, p, x)), slo_of


def pick(names: str) -> list:
    """A comma list of servers and of the groups `all`, every server but the controls, and
    `controls`, upstreamer and its controls; one that is named twice runs once."""
    reg = registry()
    groups = {
        "all": [n for n, s in reg.items() if s.launches and not s.control],
        "controls": [upstreamer.NAME, *upstreamer.CONTROLS],
    }
    picked = dict.fromkeys(n for name in split(names) for n in groups.get(name, [name]))
    unknown = [n for n in picked if n not in reg]
    if unknown:
        raise SystemExit(f"unknown servers {unknown}; known: all, controls, {', '.join(reg)}")
    return [reg[n] for n in picked]


def cmd_mix(a, prepare_upstreamer) -> None:
    from .schedule import parse_deadline

    servers = pick(a.servers)
    profile = t.profile(a.profile)
    paths, protocols = split(a.paths), split(a.protocols)
    for p in paths:
        path_profile(p)
    rates_of, slo_of = mix_rates(a, profile, paths, protocols)
    gate = Gate.until(parse_deadline(a.deadline) if a.deadline else None)
    prepare_upstreamer(servers, a)
    done = completed([r for r in load_records(a.out, a.label) if r.get("profile") == profile.name])
    climbs = [c for c in plan_mix(servers, paths, protocols, a.reps, rates_of, slo_of) if c.key not in done]
    st = settings(a, a.label, profile)
    _, left = run_climbs(st, climbs, gate)
    print(f"{len(climbs) - len(left)} of {len(climbs)} climbs done" + (f"; {len(left)} left" if left else ""))


def cmd_calibrate(a, prepare_upstreamer) -> None:
    from .schedule import parse_deadline

    profile = t.profile(a.profile)
    cells = [(p, x) for p in split(a.paths) for x in split(a.protocols)]
    for p, _ in cells:
        path_profile(p)
    gate = Gate.until(parse_deadline(a.deadline) if a.deadline else None)
    prior = load_records(a.out, a.label)
    st = settings(a, a.label, profile)
    tops = calibrate(st, cells, a.reps, a.start, a.steps, a.ladders or ladder.default_path(a.repo), gate, prior)
    raise SystemExit(0 if all(v is not None for v in tops.values()) else 1)


def common_args(sp, label: str, reps: int) -> None:
    sp.add_argument("--profile", default="fleet", help="CPU layout")
    sp.add_argument("--paths", default="lan,inet,inet-tail", help="network path profiles")
    sp.add_argument("--protocols", default="h1,h2,h3", help="comma list of h1 (HTTP/1.1 over TLS), h2, h3")
    sp.add_argument("--reps", type=int, default=reps)
    sp.add_argument("--label", default=label)
    sp.add_argument("--ladders", type=Path, help="ladder file (default bench/ladders.json in --repo)")
    sp.add_argument("--duration", type=float, default=8, help="seconds measured per rung")
    sp.add_argument("--warmup", type=float, default=client.WARMUP_S, help="seconds of settling per rung; the load rises over the first of them")
    sp.add_argument("--drain", type=float, default=10, help="seconds the client waits for sessions still open")
    sp.add_argument("--lag-limit-us", type=int, default=1000, help="send lag p99 above which a run is noted as loadgen_lagged; on a path with delay at least a twentieth of its round trip")
    sp.add_argument("--seed", type=int, default=1, help="trace seed; repetition r uses seed + r")
    sp.add_argument("--inputs", type=Path, help="trace inputs JSON (default: bench/client/inputs.json, built in)")
    sp.add_argument("--quiet-wait", type=float, default=QUIET_WAIT_MAX_S, help="max seconds to wait for a quiet host")
    sp.add_argument("--retries", type=int, default=2, help="re-queue rounds for disturbed climbs")
    sp.add_argument("--deadline", help="HH:MM (next time the host clock reads it) or YYYY-MM-DDTHH:MM: start no run that could end later")


def add_parsers(sub, prepare_upstreamer) -> None:
    sp = sub.add_parser("mix", help="mix cells: every server climbs each cell's ladder with bench/client")
    common_args(sp, "mix", MIX_REPS)
    sp.add_argument("--servers", default="all", help="a comma list of servers and of the groups 'all' and 'controls' (upstreamer, the same again, and the same slowed down)")
    sp.add_argument("--rates", help="explicit offered rates for every cell, a comma list, instead of the ladder file")
    sp.set_defaults(func=lambda a: cmd_mix(a, prepare_upstreamer))

    sp = sub.add_parser("calibrate", help="the client's ceiling per path and protocol, written as ladders")
    common_args(sp, "calibration", CALIBRATION_REPS)
    sp.add_argument("--from", dest="start", type=float, default=ladder.GRID_BASE, help="first grid rate of the climb")
    sp.add_argument("--steps", type=int, default=ladder.CALIBRATION_STEPS, help="grid points above --from at most")
    sp.set_defaults(func=lambda a: cmd_calibrate(a, prepare_upstreamer))
