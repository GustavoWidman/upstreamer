"""bench: run, summarize, profile and spot-check the proxy benchmark matrix.

  bench run      full interleaved matrix (closed, open or both loops)
  bench report   summary.md / summary.json from the stored JSONL
  bench refresh  re-measure competitors and rewrite their stored medians
  bench quick    upstreamer only, compared against stored competitor medians
  bench profile  perf flamegraph of one server under one scenario (not a measurement)
  bench serve    start origin + one server, probe each scenario it supports
  bench tuning   every server's settings, sources and n/a reasons
  bench counts   instructions, allocations and syscalls per request, base binary against head
  bench counts-report  one report from the results of several counts runs
  bench netcheck prove the emulated network: packet sizes, delay, loss, accounting
  bench client   bench/client open loop against servers over a network path
  bench calibrate  the client's ceiling per path and protocol, written as the mix ladders
  bench mix      mix cells: every server climbs each cell's ladder of offered rates
  bench full     netcheck, calibration, mix ladders, micro-scenarios, cache and idle scenarios, resumable
"""

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from . import charts, client, counts, docs, full, mix, netcheck, report, upstreamer
from . import topology as t
from .network import LOOPBACK, PATHS, open_network, path_profile
from .loadgen import h2load_flags as loadgen_flags
from .loadgen import h2load_target
from .loadgen import plan as loadgen_plan
from .procs import raise_nofile, run_pinned
from .runner import Origin, Runner, RunSpec, Scraper, Session, matrix, pin_harness, probe, wrong_origin_protocol
from .scenarios import Feature, client_key
from .scenarios import CACHE_OBJECTS, CACHE_SCENARIOS, FEATURE_SCENARIOS, FORWARD_SCENARIOS, ORIGIN_H2_SCENARIOS, ORIGIN_TLS_SCENARIOS, SCENARIOS, lookup
from .servers import CACHE_ONLY, NO_FEATURES, registry
from .tools import tool


def split(value: str) -> list[str]:
    return [v for v in value.split(",") if v]


def pick_servers(names: str) -> list:
    reg = registry()
    if names == "all":
        return [s for s in reg.values() if not s.control]
    if names == "competitors":
        return [s for s in reg.values() if s.competitor]
    unknown = [n for n in split(names) if n not in reg]
    if unknown:
        raise SystemExit(f"unknown servers {unknown}; known: {', '.join(reg)}")
    return [reg[n] for n in split(names)]


def pick_scenarios(names: str) -> list:
    """A comma list of scenarios and of the groups `all`, `features`, `cache`, `origin-h2`,
    `origin-tls`, `forward` and `core`, the scenarios in none of the others; one that is named twice runs once."""
    groups = {
        "features": list(FEATURE_SCENARIOS),
        "cache": list(CACHE_SCENARIOS),
        "origin-h2": list(ORIGIN_H2_SCENARIOS),
        "origin-tls": list(ORIGIN_TLS_SCENARIOS),
        "forward": list(FORWARD_SCENARIOS),
    }
    grouped = {s.name for group in groups.values() for s in group}
    groups["core"] = [s for s in SCENARIOS.values() if s.name not in grouped]
    groups["all"] = list(SCENARIOS.values())
    return list({s.name: s for n in split(names) for s in groups.get(n) or [lookup(n)]}.values())


def pick_profiles(names: str) -> list:
    return [t.profile(n) for n in names.split(",") if n]


def pick_paths(names: str) -> list:
    return [path_profile(n) for n in names.split(",") if n]


def prepare_upstreamer(servers: list, a: argparse.Namespace) -> None:
    if not any(s.name in upstreamer.OURS for s in servers):
        return
    if a.upstreamer_bin:
        b = upstreamer.prebuilt(a.upstreamer_bin)
        print(f"upstreamer prebuilt at {b.binary}", flush=True)
        return
    b = upstreamer.build(a.upstreamer_src)
    print(f"upstreamer {b.rev[:12]}{' (dirty)' if b.dirty else ''} built at {b.binary}", flush=True)


def write_report(root: Path, label: str | None) -> dict:
    records, mix_records = report.load(root, label=label), report.load_mix(root, label=label)
    summary = report.summarize(records)
    summary["mix"] = report.summarize_mix(mix_records)
    summary["inputs"] = report.mix_inputs(root, label)
    summary["sessions"] = report.load_sessions(root, records + mix_records)
    name = f"summary-{label}" if label else "summary"
    md, js = report.write(root, summary, name)
    print(f"wrote {md} and {js}")
    return summary


def cmd_run(a: argparse.Namespace) -> None:
    servers = pick_servers(a.servers)
    prepare_upstreamer(servers, a)
    root = a.out
    modes = ["closed", "open"] if a.mode == "both" else [a.mode]
    paths = pick_paths(a.paths)
    for mode in modes:
        rates = None
        if mode == "open":
            rates = report.summarize(report.load(root, label=a.label))["rates"]
            if a.rates:
                rates = json.loads(a.rates.read_text())
        session = Session(root, a.repo, a.label)
        print(f"session {session.id}: {session.results}", flush=True)
        for path in paths:
            matrix(
                session,
                pick_profiles(a.profiles),
                pick_scenarios(a.scenarios),
                servers,
                a.reps,
                mode,
                a.warmup,
                a.duration,
                rates,
                progress=lambda m: print(m, flush=True),
                retries=a.retries,
                quiet_wait_s=a.quiet_wait,
                path=path,
            )
    write_report(root, a.label)


def cmd_report(a: argparse.Namespace) -> None:
    if a.summary:
        summary = json.loads(a.summary.read_text())
    else:
        summary = write_report(a.out, a.label)
    if a.markdown:
        loopback = json.loads(a.loopback_summary.read_text()) if a.loopback_summary else None
        a.markdown.write_text(docs.page(summary, a.repo, loopback, a.build))
        print(f"wrote {a.markdown}")
    if a.charts:
        for f in charts.write(summary, a.charts):
            print(f"wrote {f}")


def cmd_refresh(a: argparse.Namespace) -> None:
    a.servers = "competitors"
    cmd_run(a)


def cmd_quick(a: argparse.Namespace) -> None:
    servers = pick_servers(upstreamer.NAME)
    prepare_upstreamer(servers, a)
    against = json.loads(a.against.read_text())
    session = Session(a.out, a.repo, "quick")
    print(f"session {session.id}: {session.results}", flush=True)
    records = []
    for path in pick_paths(a.paths):
        records += matrix(
            session, pick_profiles(a.profiles), pick_scenarios(a.scenarios), servers, a.reps,
            a.mode, a.warmup, a.duration, against.get("rates"), progress=lambda m: print(m, flush=True),
            retries=a.retries, quiet_wait_s=a.quiet_wait, path=path,
        )
    mine = report.summarize(records)["groups"]
    stored = {report.group_key(g): g for g in against["groups"]}
    print()
    print("| profile | scenario | mode | upstreamer median (range) | best competitor median (range) | margin | verdict |")
    print("|---|---|---|---|---|---:|---|")
    for g in mine:
        key = report.group_key(g)
        u = g["servers"].get(upstreamer.NAME, {})
        ref = stored.get(key)
        if not ref or not ref.get("best_competitor") or not u.get("values"):
            print(f"| {key[0]} | {key[1]} | {key[3]} | {u.get('median')} | no stored competitor medians | - | - |")
            continue
        b = ref["servers"][ref["best_competitor"]]
        higher = u["metric"] == "rps"
        diff = (u["median"] - b["median"]) * (1 if higher else -1)
        combined = (u["max"] - u["min"]) / 2 + (b["max"] - b["min"]) / 2
        if (u["min"] > b["max"]) if higher else (u["max"] < b["min"]):
            verdict = "better, ranges disjoint"
        elif (u["max"] < b["min"]) if higher else (u["min"] > b["max"]):
            verdict = "worse, ranges disjoint"
        else:
            verdict = "overlap"
        print(
            f"| {key[0]} | {key[1]} | {key[3]} | {u['median']:,.2f} ({u['min']:,.2f} to {u['max']:,.2f}) | "
            f"{ref['best_competitor']} {b['median']:,.2f} ({b['min']:,.2f} to {b['max']:,.2f}) | "
            f"{100 * diff / b['median']:+.1f}% (spread {combined:,.2f}) | {verdict} |"
        )


def cmd_serve(a: argparse.Namespace) -> None:
    server = pick_servers(a.server)[0]
    prepare_upstreamer([server], a)
    profile = pick_profiles(a.profile)[0]
    session = Session(a.out, a.repo, "serve")
    path = path_profile(a.path)
    net = open_network(path, session.dir / f"network-{path.name}.log", profile.loadgen)
    runner = Runner(session, net)
    pin_harness(profile)
    net.ports_free("origin", net.origin_host, t.ORIGIN_PORTS)
    runner.origin = Origin(profile, session.dir, session.assets, net)
    configs: dict[tuple, list] = {}
    for sc in pick_scenarios(a.scenarios):
        reason = server.not_applicable_reason(sc)
        if reason:
            print(f"n/a   {sc.name}: {reason}")
        else:
            configs.setdefault((sc.features, sc.origin_protocol, sc.origin_tls, sc.forward, bool(sc.arrivals)), []).append(sc)
    scope = None
    failed = False
    try:
        for scenarios in configs.values():
            if scope:
                scope.stop()
            run_dir = session.dir / "runs" / f"serve-{server.name}-{scenarios[0].name}"
            run_dir.mkdir(parents=True)
            spec = RunSpec(server, scenarios[0], profile, "closed", None, 0, 0, 0)
            try:
                scope = runner.start_server(spec, run_dir)
                runner.wait_ready(spec, scope, run_dir)
            except RuntimeError as e:
                failed = True
                print(f"FAIL  {', '.join(sc.name for sc in scenarios)}: {e}")
                continue
            for i, sc in enumerate(scenarios):
                before = runner.origin.stats()
                reason = probe(sc, server.port_override, run_dir, net, runner.target(server)) or serve_checks(sc, server, runner, run_dir, before)
                shown = reason
                own = RunSpec(server, sc, profile, "closed", None, 0, 0, 0)
                if sc.cached and reason is None:
                    fresh = (i + 1) * CACHE_OBJECTS
                    try:
                        passes = runner.fill_cache(own, run_dir, fresh)
                        shown = f"origin requests per pass over {sc.objects} objects: {', '.join(map(str, passes))}"
                        if answer := runner.check_answer(own, run_dir):
                            shown += f"; {answer['body_bytes']} bytes, " + ", ".join(f"{k}: {v}" for k, v in answer["headers"])
                    except RuntimeError as e:
                        reason = shown = str(e)
                failed |= reason is not None
                print(f"{'ok  ' if reason is None else 'FAIL'}  {sc.name}{'' if shown is None else ': ' + shown}")
            print(f"config and logs: {run_dir}")
        if a.hold:
            print("holding; Ctrl-C to stop", flush=True)
            while True:
                time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        if scope:
            scope.stop()
        runner.origin.stop()
        net.close()
    sys.exit(1 if failed else 0)


def serve_checks(sc, server, runner: Runner, run_dir: Path, before_probe: dict) -> str | None:
    """Beyond the probe: its requests reached the origin over the scenario's protocol, a balanced
    scenario reaches both origin addresses (over 64 requests, or 4 requests with each of 16 client
    keys when the scenario sends keys), a log holds its requests (over 4,096, as some servers write
    their lines in blocks), and a metrics scenario's endpoint answers a scrape."""
    if sc.reaches_origin:
        after = runner.origin.stats()
        seen = {k: after[k] - before_probe[k] for k in ("requests", "http2_requests", "tls_requests")}
        if wrong_origin_protocol(sc, seen):
            return "origin: {http2_requests} of {requests} requests came over HTTP/2, {tls_requests} over TLS".format(**seen)
    if sc.balanced:
        before = runner.origin.stats()["requests_by_listener"]
        flags = loadgen_flags(sc)
        if sc.key_header:
            at = flags.index("-H")
            del flags[at : at + 2]
        h2load = [tool("h2load").exe("h2load"), "-c", "1", "-T", "5", *flags]
        target = h2load_target(sc, runner.target(server), server.port_override)
        runs = (
            [[*h2load, "-n", "4", "-H", f"{sc.key_header}: {client_key(sc.key_header, k)}", *target] for k in range(16)]
            if sc.key_header
            else [[*h2load, "-n", "64", *target]]
        )
        for argv in runs:
            out = subprocess.run(runner.net.argv("client", argv), capture_output=True, text=True, timeout=30, cwd=run_dir).stdout
            if "status codes: 0 2xx" in out or "succeeded" not in out:
                return f"balance: {' '.join(argv)} failed"
        after = runner.origin.stats()["requests_by_listener"]
        split = [x - y for x, y in zip(after, before)]
        if min(split) == 0:
            return f"balance: requests per origin address {split}"
    if sc.logged:
        spec = RunSpec(server, sc, runner.origin.profile, "closed", None, 0, 0, 0)
        argv = [tool("h2load").exe("h2load"), "-c", "16", "-T", "5", "-n", "4096", *loadgen_flags(sc),
                *h2load_target(sc, runner.target(server), server.port_override)]
        try:
            subprocess.run(runner.net.argv("client", argv), capture_output=True, timeout=30, cwd=run_dir)
            requests = runner.origin.stats()["requests"] - before_probe["requests"]
            runner.check_log(spec, run_dir, requests, cut=2 * sc.in_flight)
        except (OSError, RuntimeError) as e:
            return f"access log: {e}"
    if Feature.METRICS in sc.features:
        scraper = Scraper(server, run_dir, runner.net)
        scraper.start()
        scraper.stop()
        m = scraper.summary()
        if not m["ok"]:
            return f"metrics: {m['url']} did not answer 200 with a body (see {scraper.log})"
    return None


def cmd_profile(a: argparse.Namespace) -> None:
    server = pick_servers(a.server)[0]
    prepare_upstreamer([server], a)
    profile = pick_profiles(a.profile)[0]
    sc = lookup(a.scenario)
    session = Session(a.out, a.repo, "profile")
    path = path_profile(a.path)
    net = open_network(path, session.dir / f"network-{path.name}.log", profile.loadgen)
    runner = Runner(session, net)
    pin_harness(profile)
    net.ports_free("origin", net.origin_host, t.ORIGIN_PORTS)
    runner.origin = Origin(profile, session.dir, session.assets, net)
    out = a.out / "profiles" / f"{session.id}-{profile.name}-{sc.name}-{server.name}"
    out.mkdir(parents=True)
    scope = None
    where = dict(net=net, host=runner.target(server))
    try:
        spec = RunSpec(server, sc, profile, "closed", None, 0, a.warmup, a.duration)
        scope = runner.start_server(spec, out)
        runner.wait_ready(spec, scope, out)
        if answer := runner.check_answer(spec, out):
            where["body_bytes"] = answer["body_bytes"]
        warm = loadgen_plan(sc, profile.loadgen_for(sc.client_heavy), a.warmup, out, "warmup", None, server.port_override, measured=False, **where)
        run_pinned(warm.command, profile.loadgen_for(sc.client_heavy), warm.output, cwd=out)
        main = loadgen_plan(sc, profile.loadgen_for(sc.client_heavy), a.duration + 2, out, "load", None, server.port_override, **where)
        pids = scope.pids()
        loader = subprocess.Popen(["taskset", "-c", t.cpulist(profile.loadgen_for(sc.client_heavy)), *main.command], stdout=open(main.output, "wb"), stderr=subprocess.STDOUT)
        time.sleep(1)
        perf = tool("perf").exe("perf")
        subprocess.run(
            [perf, "record", "-e", "cpu-clock", "-F", str(a.frequency), "--call-graph", a.call_graph,
             "-p", ",".join(map(str, pids)), "-o", str(out / "perf.data"), "--", "sleep", str(a.duration)],
            check=True, stdout=subprocess.DEVNULL, stderr=open(out / "perf.log", "wb"),
        )
        loader.wait()
    finally:
        if scope:
            scope.stop()
        runner.origin.stop()
        net.close()
    folded = out / "stacks.folded"
    with open(out / "perf.script", "wb") as f:
        subprocess.run([perf, "script", "-i", str(out / "perf.data")], stdout=f, stderr=subprocess.DEVNULL, check=True)
    inferno = tool("inferno")
    with open(folded, "wb") as f:
        subprocess.run([inferno.exe("inferno-collapse-perf"), str(out / "perf.script")], stdout=f, check=True)
    with open(out / "flamegraph.svg", "wb") as f:
        subprocess.run([inferno.exe("inferno-flamegraph"), "--title", f"{server.name} {sc.name} {profile.name}", str(folded)], stdout=f, check=True)
    (out / "perf.script").unlink()
    print(main.parse().as_dict()["rps"], "req/s while profiled (not a measurement)")
    print(f"wrote {out / 'flamegraph.svg'} and {folded}")


def cmd_tuning(a: argparse.Namespace) -> None:
    """Markdown of every server's version, settings, sources and n/a reasons."""
    for server in registry().values():
        if not server.launches:
            continue
        print(f"### {server.name} {server.version}\n")
        for line in server.tuning:
            print(f"- {line}")
        for cap, why in sorted(server.not_applicable.items()):
            print(f"- n/a {cap}: {why}")
        for line in server.feature_tuning:
            print(f"- feature scenarios: {line}")
        for line in server.access_log_tuning:
            print(f"- access log: {line}")
        for line in server.origin_h2_tuning:
            print(f"- HTTP/2 to the origin: {line}")
        for line in server.origin_tls_tuning:
            print(f"- HTTPS to the origin: {line}")
        for line in server.forward_tuning:
            print(f"- forwards: {line}")
        for part, why in sorted(server.experimental.items()):
            print(f"- experimental {part}: {why}")
        for feature, why in sorted(server.feature_na.items()):
            print(f"- n/a {feature}: {why}")
        for name, why in sorted(server.scenario_na.items()):
            print(f"- n/a {name}: {why}")
        if server.cache_only:
            print(f"- n/a other scenarios: {CACHE_ONLY}")
        elif server.caches_only:
            print(f"- n/a feature scenarios: {NO_FEATURES}")
        if server.sources:
            print("\nSources: " + ", ".join(f"<{u}>" for u in server.sources))
        print()


def main() -> None:
    raise_nofile()
    p = argparse.ArgumentParser(prog="bench", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", type=Path, default=Path(os.environ.get("BENCH_OUT", "bench-results")), help="results directory (default $BENCH_OUT or ./bench-results)")
    p.add_argument("--repo", type=Path, default=Path.cwd(), help="checkout whose git rev is recorded as the harness rev")
    p.add_argument("--upstreamer-src", type=Path, default=Path.cwd(), help="upstreamer source tree to build")
    p.add_argument("--upstreamer-bin", type=Path, help="an upstreamer binary to run instead of building one")
    sub = p.add_subparsers(dest="cmd", required=True)

    def matrix_args(sp, servers="all", label="adhoc"):
        sp.add_argument("--profiles", default="fleet,wide")
        sp.add_argument("--scenarios", default="all", help="a comma list of scenarios and of the groups 'all', 'core', 'features', 'cache', 'origin-h2' and 'forward'")
        sp.add_argument("--servers", default=servers, help="'all', 'competitors' or a comma list")
        sp.add_argument("--reps", type=int, default=5)
        sp.add_argument("--mode", choices=["closed", "open", "both"], default="closed")
        sp.add_argument("--warmup", type=int, default=3, help="seconds of warm-up load before each measured window")
        sp.add_argument("--duration", type=int, default=10, help="seconds per measured window")
        sp.add_argument("--label", default=label, help="tag stored on every record; report filters by it")
        sp.add_argument("--rates", type=Path, help="JSON {profile: {scenario: req/s}} for open loop")
        sp.add_argument("--quiet-wait", type=float, default=3600, help="max seconds to wait for a quiet host before each run (0: do not wait)")
        sp.add_argument("--retries", type=int, default=2, help="re-queue rounds for runs the host disturbed")
        sp.add_argument("--paths", default=LOOPBACK.name, help=f"network path profiles, a comma list of {', '.join(PATHS)} or custom:rtt=..:loss=..:mtu=..")

    sp = sub.add_parser("run", help="run the interleaved matrix")
    matrix_args(sp)
    sp.set_defaults(func=cmd_run)

    sp = sub.add_parser("refresh", help="re-measure competitors and rewrite their medians")
    matrix_args(sp, servers="competitors", label="baseline")
    sp.set_defaults(func=cmd_refresh)

    sp = sub.add_parser("report", help="summarize stored results")
    sp.add_argument("--label", default=None)
    sp.add_argument("--markdown", type=Path, help="also write the benchmarks page (docs/benchmarks.md) to this file")
    sp.add_argument("--charts", type=Path, help="also draw the lan micro-scenarios and the mix cells' capacities as SVG charts in this directory")
    sp.add_argument("--build", help="the page's version of upstreamer, such as the commit it was built from")
    sp.add_argument("--summary", type=Path, help="build the page from this summary JSON instead of the stored results")
    sp.add_argument("--loopback-summary", type=Path, help="a loopback run's summary JSON, shown as a historical section")
    sp.set_defaults(func=cmd_report)

    sp = sub.add_parser("quick", help="upstreamer only, against stored competitor medians")
    sp.add_argument("--profiles", default="fleet")
    sp.add_argument("--scenarios", default="h1")
    sp.add_argument("--reps", type=int, default=5)
    sp.add_argument("--mode", choices=["closed", "open"], default="closed")
    sp.add_argument("--warmup", type=int, default=3)
    sp.add_argument("--duration", type=int, default=10)
    sp.add_argument("--against", type=Path, required=True, help="summary JSON holding competitor medians")
    sp.add_argument("--paths", default=LOOPBACK.name, help="network path profiles, as for run")
    sp.add_argument("--quiet-wait", type=float, default=3600)
    sp.add_argument("--retries", type=int, default=2)
    sp.set_defaults(func=cmd_quick)

    sp = sub.add_parser("profile", help="perf flamegraph of one server under load")
    sp.add_argument("--server", required=True)
    sp.add_argument("--scenario", default="h1")
    sp.add_argument("--profile", default="fleet")
    sp.add_argument("--warmup", type=int, default=3)
    sp.add_argument("--duration", type=int, default=10)
    sp.add_argument("--frequency", type=int, default=499)
    sp.add_argument("--call-graph", default="dwarf,16384")
    sp.add_argument("--path", default=LOOPBACK.name, help="network path profile")
    sp.set_defaults(func=cmd_profile)

    sp = sub.add_parser("serve", help="start origin and one server, probe its scenarios")
    sp.add_argument("--server", required=True)
    sp.add_argument("--profile", default="fleet")
    sp.add_argument("--hold", action="store_true", help="keep the last config running until Ctrl-C")
    sp.add_argument("--scenarios", default="all", help="a comma list of scenarios and of the groups 'all', 'core', 'features', 'cache', 'origin-h2' and 'forward'")
    sp.add_argument("--path", default=LOOPBACK.name, help="network path profile")
    sp.set_defaults(func=cmd_serve)

    counts.add_parsers(sub)
    netcheck.add_parser(sub, prepare_upstreamer)
    client.add_parser(sub, prepare_upstreamer)
    mix.add_parsers(sub, prepare_upstreamer)
    full.add_parser(sub, prepare_upstreamer, write_report)

    sp = sub.add_parser("tuning", help="print every server's settings and their sources")
    sp.set_defaults(func=cmd_tuning)

    a = p.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    a.func(a)


if __name__ == "__main__":
    main()
