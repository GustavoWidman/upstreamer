"""bench full: the whole benchmark in one command, resumable, never past a deadline.

In order:

1. netcheck of every requested path (a path that passed in this results directory before is
   not checked again); a failed check stops the run;
2. calibration of every requested (path, protocol) the ladder file lacks;
3. the mix cells: every server climbs each cell's ladder, 3 interleaved repetitions;
4. the micro-scenarios, closed loop, on `lan` (`--micro-paths`), 3 interleaved repetitions;
5. the cache scenarios, closed loop, on the same paths and repetitions;
6. `idle-tls` on the same paths.

Then it writes the summary (`bench report`). `--plan` prints every run it would do and the
estimated time against the budget, and runs nothing. `--deadline` starts no run that could end
past it: the session closes cleanly, the summary covers what ran, and the next invocation with
the same `--out` and `--label` runs only what is missing.
"""

import json
from pathlib import Path

from . import client, ladder, mix, netcheck
from . import topology as t
from .host import describe as describe_host
from .network import path_profile
from .runner import NETWORK, NOISE, Session, matrix, pin_harness
from .scenarios import SCENARIOS
from .schedule import IDLE_RUN_S, Gate, climb_s, micro_s, parse_deadline
from .servers import registry

# The full run's time budget on the bench host: the expected and the worst case in hours, for
# all servers on the `fleet` profile (bench/README.md, "The full run").
BUDGET_EXPECTED_H = 7.1
BUDGET_WORST_H = 8.4
# Runs re-queued because the host disturbed them, as a share of the runs.
REQUEUE_SHARE = 0.10
MICRO_WARMUP_S = 3
MICRO_DURATION_S = 10


def split(value: str) -> list[str]:
    return [v for v in value.split(",") if v]


def netchecked(root: Path) -> set[str]:
    """Paths every check passed for in an earlier netcheck in this results directory."""
    ok: dict[str, bool] = {}
    for f in (root / "sessions").glob("*/netcheck.json"):
        by: dict[str, bool] = {}
        for r in json.loads(f.read_text()):
            by[r["path"]] = by.get(r["path"], True) and r["ok"]
        for path, good in by.items():
            ok[path] = ok.get(path, False) or good
    return {p for p, good in ok.items() if good}


def micro_done(root: Path, label: str) -> set[tuple]:
    """(profile, path, scenario, version, server, rep) of closed-loop runs that completed with no
    host or network disturbance in an earlier session with this label."""
    out = set()
    for f in (root / "sessions").glob("*/results.jsonl"):
        for line in f.read_text().splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            if r.get("label") != label or r.get("mode") != "closed" or r.get("status") != "ok":
                continue
            if (NOISE | NETWORK) & set(r.get("flags", [])):
                continue
            path = (r.get("path") or {}).get("name", "loopback")
            out.add((r["profile"], path, r["scenario"], r["scenario_version"], r["server"], r["rep"]))
    return out


class Plan:
    def __init__(self):
        self.rows: list[tuple[str, int, float, float]] = []
        self.runs: list[str] = []

    def add(self, step: str, runs: list[str], expected_s: float, worst_s: float) -> None:
        self.rows.append((step, len(runs), expected_s, worst_s))
        self.runs += [f"{step}: {r}" for r in runs]

    def base(self) -> tuple[float, float]:
        return sum(r[2] for r in self.rows), sum(r[3] for r in self.rows)

    def totals(self) -> tuple[float, float]:
        e, w = self.base()
        return e * (1 + REQUEUE_SHARE), w * (1 + REQUEUE_SHARE)

    def text(self, verbose: bool) -> str:
        lines = []
        if verbose:
            lines += self.runs + [""]
        lines += ["| step | runs | expected | worst |", "|---|---:|---:|---:|"]
        for step, n, e, w in self.rows:
            lines.append(f"| {step} | {n} | {e / 3600:.2f} h | {w / 3600:.2f} h |")
        be, bw = self.base()
        e, w = self.totals()
        lines.append(f"| re-queued runs (up to {REQUEUE_SHARE:.0%}) | | {(e - be) / 3600:.2f} h | {(w - bw) / 3600:.2f} h |")
        lines.append(f"| **total** | {sum(r[1] for r in self.rows)} | **{e / 3600:.2f} h** | **{w / 3600:.2f} h** |")
        verdict = "within" if e / 3600 <= BUDGET_EXPECTED_H and w / 3600 <= BUDGET_WORST_H else "over"
        lines += ["", f"Budget: {BUDGET_EXPECTED_H} h expected, {BUDGET_WORST_H} h worst case; this plan is {verdict} it."]
        return "\n".join(lines)


def build(a) -> dict:
    """Everything the full run would do, minus what earlier sessions with this label did."""
    profile = t.profile(a.profile)
    servers = mix.pick(a.servers)
    paths, protocols = split(a.paths), split(a.protocols)
    micro_paths = split(a.micro_paths)
    for p in paths + micro_paths:
        path_profile(p)
    ladders_file = a.ladders or ladder.default_path(a.repo)
    data = ladder.of_host(ladder.load(ladders_file))
    uncalibrated = ladder.missing(data, profile.name, paths, protocols)
    prior = mix.load_records(a.out)
    calib_prior = [r for r in prior if r.get("label") == f"{a.label}-calibration"]
    calib_done = mix.completed([r for r in calib_prior if r.get("profile") == profile.name])
    calibration = [c for c in mix.plan_calibration(uncalibrated, a.reps, a.calibrate_from, ladder.CALIBRATION_STEPS)
                   if c.key not in calib_done]

    def rates_of(path: str, protocol: str):
        # An uncalibrated cell plans with a full ladder of placeholder rates; its climbs are
        # planned again once calibration wrote the ladder.
        return ladder.rungs(data, profile.name, path, protocol) or [0.0] * ladder.RUNGS

    mix_done = mix.completed([r for r in prior if r.get("label") == a.label and r.get("profile") == profile.name])
    climbs = [c for c in mix.plan_mix(servers, paths, protocols, a.reps, rates_of,
                                      lambda p, x: ladder.slo_p99_ms(data, profile.name, p, x))
              if c.key not in mix_done]
    checked = netchecked(a.out)
    to_check = [p for p in dict.fromkeys(paths + micro_paths) if p not in checked and path_profile(p).namespaced]
    done = micro_done(a.out, a.label)
    scenarios = [s for s in SCENARIOS.values() if not s.idle and not s.cached]
    cache = [s for s in SCENARIOS.values() if s.cached]
    idle = [s for s in SCENARIOS.values() if s.idle]

    def micro_runs(scs, path) -> list[str]:
        out = []
        for rep in range(a.reps):
            for sc in scs:
                for s in servers + ([registry()["direct"]] if "all" in split(a.servers) else []):
                    if s.runs(sc) and (profile.name, path, sc.name, sc.version, s.name, rep) not in done:
                        out.append(f"{path} {sc.name} {s.name} rep{rep}")
        return out

    return dict(profile=profile, servers=servers, paths=paths, protocols=protocols, micro_paths=micro_paths,
                ladders=ladders_file, uncalibrated=uncalibrated, calibration=calibration, calib_prior=calib_prior,
                climbs=climbs, to_check=to_check, done=done, scenarios=scenarios, cache=cache, idle=idle,
                micro={p: micro_runs(scenarios, p) for p in micro_paths},
                cache_runs={p: micro_runs(cache, p) for p in micro_paths},
                idle_runs={p: micro_runs(idle, p) for p in micro_paths})


def plan_of(b: dict) -> Plan:
    pl = Plan()
    check_s = sum(netcheck.path_s(p) for p in b["to_check"])
    pl.add("netcheck", b["to_check"], check_s, check_s)
    cal = b["calibration"]
    pl.add("calibration", [f"{c.path} {c.protocol} direct rep{c.rep}" for c in cal],
           sum(climb_s(mix.EXPECTED_CALIBRATION_RUNGS, worst=False, path=path_profile(c.path)) for c in cal),
           sum(c.worst_s() for c in cal))
    climbs = b["climbs"]
    pl.add("mix ladders", [f"{c.path} {c.protocol} {c.server} rep{c.rep}" for c in climbs],
           sum(climb_s(mix.EXPECTED_RUNGS, worst=False, path=path_profile(c.path), narrowing=c.narrowing_runs) for c in climbs),
           sum(c.worst_s() for c in climbs))
    micro = [r for p in b["micro_paths"] for r in b["micro"][p]]
    pl.add("micro-scenarios, closed loop", micro, len(micro) * micro_s(MICRO_WARMUP_S, MICRO_DURATION_S),
           len(micro) * micro_s(MICRO_WARMUP_S, MICRO_DURATION_S))
    cache = [r for p in b["micro_paths"] for r in b["cache_runs"][p]]
    cache_s = len(cache) * micro_s(MICRO_WARMUP_S, MICRO_DURATION_S, cached=True)
    pl.add("cache scenarios, closed loop", cache, cache_s, cache_s)
    idle = [r for p in b["micro_paths"] for r in b["idle_runs"][p]]
    pl.add("idle-tls", idle, len(idle) * IDLE_RUN_S, len(idle) * IDLE_RUN_S)
    return pl


def cmd_full(a, prepare_upstreamer, write_report) -> None:
    deadline = parse_deadline(a.deadline) if a.deadline else None
    b = build(a)
    if a.plan:
        print(plan_of(b).text(verbose=True))
        if b["uncalibrated"]:
            print(f"\nUncalibrated cells, planned with a {ladder.RUNGS}-rung ladder until calibration writes theirs: "
                  + ", ".join(f"{p} {x}" for p, x in b["uncalibrated"]))
        if deadline:
            print(f"Deadline {deadline.isoformat(timespec='minutes')}: no run starts that could end after it.")
        return
    gate = Gate.until(deadline)
    profile = b["profile"]
    pin_harness(profile)
    stopped = lambda: gate.closed  # noqa: E731
    if deadline and not gate.allows(1):
        print(f"deadline {deadline.isoformat(timespec='minutes')} has passed: nothing to start")
        return
    wrong = t.misplaced(profile) if profile.name in t.PROFILES else []
    if slow := set(describe_host()["governors"]) - {"performance"}:
        wrong.append(f"CPUs run the governor {', '.join(sorted(slow))}, not performance")
    if wrong:
        raise SystemExit(f"this machine is not ready for the {profile.name} layout: " + "; ".join(wrong))
    prepare_upstreamer(b["servers"], a)

    # 1. netcheck
    if b["to_check"]:
        if gate.allows(sum(netcheck.path_s(p) for p in b["to_check"])):
            session = Session(a.out, a.repo, f"{a.label}-netcheck")
            results = []
            for p in b["to_check"]:
                results += netcheck.run_path(session, p, profile, registry()["upstreamer"])
            (session.dir / "netcheck.json").write_text(json.dumps(results, indent=2))
            failed = [r for r in results if not r["ok"]]
            if failed:
                raise SystemExit(f"netcheck failed ({len(failed)} checks, {session.dir / 'netcheck.json'}): fix the path first")
    # 2. calibration
    if b["uncalibrated"] and not stopped():
        st = mix.settings(a, f"{a.label}-calibration", profile)
        mix.calibrate(st, b["uncalibrated"], a.reps, a.calibrate_from, ladder.CALIBRATION_STEPS, b["ladders"], gate,
                      b["calib_prior"])
        b = build(a)
        if b["uncalibrated"] and not stopped():
            raise SystemExit("calibration found no ladder for " + ", ".join(f"{p} {x}" for p, x in b["uncalibrated"]))
    # 3. mix ladders
    if b["climbs"] and not stopped():
        st = mix.settings(a, a.label, profile)
        mix.run_climbs(st, [c for c in b["climbs"] if c.rates[0] > 0], gate)
    # 4. to 6. micro-scenarios, cache scenarios, then idle-tls
    servers = b["servers"] + ([registry()["direct"]] if "all" in split(a.servers) else [])

    def skip(prof, rep, sc, server) -> bool:
        return (prof.name, path.name, sc.name, sc.version, server.name, rep) in b["done"]

    for scenarios in (b["scenarios"], b["cache"], b["idle"]):
        for path_name in b["micro_paths"]:
            if stopped():
                break
            path = path_profile(path_name)
            session = Session(a.out, a.repo, a.label)
            print(f"session {session.id}: {session.results}", flush=True)
            matrix(session, [profile], scenarios, servers, a.reps, "closed", MICRO_WARMUP_S, MICRO_DURATION_S,
                   progress=lambda m: print(m, flush=True), retries=a.retries, quiet_wait_s=a.quiet_wait, path=path,
                   skip=skip, gate=gate)
    write_report(a.out, a.label)
    if stopped():
        left = plan_of(build(a))
        n = sum(r[1] for r in left.rows)
        print(f"deadline reached: {n} runs left; run the same command again to resume them")


def add_parser(sub, prepare_upstreamer, write_report) -> None:
    sp = sub.add_parser("full", help="netcheck, calibration, mix ladders, micro-scenarios, cache scenarios and idle-tls in one run")
    sp.add_argument("--plan", action="store_true", help="print every run and the estimated time; run nothing")
    sp.add_argument("--deadline", help="HH:MM (next time the host clock reads it) or YYYY-MM-DDTHH:MM: start no run that could end later")
    sp.add_argument("--profile", default="fleet", help="CPU layout")
    sp.add_argument("--servers", default="all", help="'all' or a comma list")
    sp.add_argument("--paths", default="lan,inet,inet-tail", help="paths of the mix cells")
    sp.add_argument("--protocols", default="h1,h2,h3", help="protocols of the mix cells")
    sp.add_argument("--micro-paths", default="lan", help="paths of the micro-scenarios, the cache scenarios and idle-tls (loopback works too)")
    sp.add_argument("--reps", type=int, default=3)
    sp.add_argument("--label", default="full", help="tag on every record; resuming matches it")
    sp.add_argument("--ladders", type=Path, help="ladder file (default bench/ladders.json in --repo)")
    sp.add_argument("--calibrate-from", type=float, default=ladder.GRID_BASE, help="first grid rate of a calibration climb")
    sp.add_argument("--quiet-wait", type=float, default=3600, help="max seconds to wait for a quiet host before each run")
    sp.add_argument("--retries", type=int, default=2, help="re-queue rounds for runs the host disturbed")
    sp.add_argument("--duration", type=float, default=8, help="seconds measured per rung")
    sp.add_argument("--warmup", type=float, default=client.WARMUP_S, help="seconds of settling per rung; the load rises over the first of them")
    sp.add_argument("--drain", type=float, default=10, help="seconds the client waits for sessions still open")
    sp.add_argument("--lag-limit-us", type=int, default=1000)
    sp.add_argument("--seed", type=int, default=1)
    sp.add_argument("--inputs", type=Path)
    sp.set_defaults(func=lambda a: cmd_full(a, prepare_upstreamer, write_report))

