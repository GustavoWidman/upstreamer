"""bench client: bench/client, open loop, against servers over a network path.

For each path it builds the network and starts the origin; for each server it starts the
server once (its TLS listener serves HTTP/1.1, HTTP/2 and HTTP/3); for each protocol and each
offered rate it draws a trace (`bench-client trace`) and replays it from the client's
namespace on the load generator's CPUs (`bench-client replay`). `direct` replaces the proxy
with `bench-client sink`, in its namespace and on its address: the client's own ceiling, since
the origin speaks cleartext HTTP/1.1 only.

The client prints a line when its measured window opens and one when it closes; the harness
reads the proxy's cgroup CPU time, every role's CPU breakdown and the path's counters at those
two lines, so CPU per request covers the same window on both sides.

Several rates make a climb: it stops after the first rate the server does not sustain. A rate
is sustained when the run is valid (no errors, no work mismatch, no load generator, host noise
or network flag), the server completed at least 95% of what a server without a queue completes in
the window, and the request p99 is within the limit.

A path with delay sets much of a request's time itself, and a session of hundreds of requests
outlasts the window by seconds, so what the window holds is not the offered rate. The harness
works it out per trace (`ideal_completions`): every session set up and every response sent in the
round trips the path and TCP's slow start take, and nothing else. A server that falls behind
completes fewer, whatever its latency: later requests of a session wait for earlier ones, so an
overloaded server is offered less and its p99 can stay low. With loss, what completes depends on
which packets are lost; there completion counts the requests of the window's sessions against the
trace's plan, once the client has waited for them.

On a path with delay or loss the client's drain lasts until the last session that started in the
window could have finished, 40 round trips and its bytes at half the loss-limited rate
(`drain_s`), so a request still moving is not cut off as a timeout; and the latency limit is twice
the request p99 the client measures against its own sink on the cell, never under 1 s
(`slo_p99_ms`). A climb with no stored limit takes it from its first rate. A path with neither
keeps 1 s.

The client can fail a run too. Its latencies count from when each request was due, so a client
that runs late makes a server look slower, never faster: `loadgen_lagged` notes it, and only a lag
that eats into the latency limit (`loadgen_behind`) or a client that drops the server's datagrams
(`loadgen_dropped`) makes the run invalid.

Each run is one JSON line in the session's client.jsonl, apart from the matrix's results.
"""

import functools
import json
import os
import subprocess
import time
from collections import Counter
from pathlib import Path

from . import topology as t
from .loadgen import SNI
from .network import open_network, path_profile
from .procs import CpuSnapshot, MemorySampler, Scope, breakdown, foreign_cores
from .runner import (
    INVALID,
    LOADGEN_IDLE_MIN,
    NETWORK,
    NOISE,
    ORIGIN_IDLE_MIN,
    PROXY_STEAL_MAX,
    Origin,
    Runner,
    RunSpec,
    Session,
    now,
    pin_harness,
    probe,
)
from .scenarios import Capability, lookup
from .servers import registry
from .tools import tool

# Each protocol: the capability a server needs, and the scenario whose probe shows it ready.
PROTOCOLS = {
    "h1": (Capability.TLS, "h1-tls"),
    "h2": (Capability.H2, "h2-tls"),
    "h3": (Capability.H3, "h3"),
}
SUSTAINED_SHARE = 0.95
# The share of a run's requests that may fail before the run does: 99.99% must succeed.
ERROR_SHARE_MAX = 1e-4
SLO_P99_MS = 1000
# On a path with delay or loss, the latency limit is this many times the request p99 of the
# client against its own sink on the cell, and never under SLO_P99_MS.
SLO_FLOOR_FACTOR = 2
# On a path with delay or loss, the client may lag its schedule by this share of a round trip.
LAG_RTT_SHARE = 1 / 20
# A send lag p99 over this share of the latency limit can decide whether a rate is sustained.
LAG_LIMIT_SHARE = 1 / 20
# The share of the datagrams sent to it that the client's sockets may drop.
DATAGRAM_DROPS_MAX = 1e-4
# A server's first flight, RFC 6928 and RFC 9002: ten segments, doubling every round trip.
INITIAL_WINDOW = 10 * 1448
# What a response's head and framing add to its body, about.
HEAD_BYTES = 300
STREAM_HEAD_BYTES = 50
# The trace's largest response: bench/client/inputs.json caps every type at 4 MiB. A delayed
# path's drain allows a session at most this many bytes beyond the base drain.
DRAIN_BYTES_MAX = 4 * 2**20
READY_TIMEOUT = 45.0
# Seconds a run's load settles before its window opens, and seconds of load that warm up a server
# started for one run.
WARMUP_S = 3.0
WARM_S = 3.0
CLIENT_INVALID = INVALID | {"loadgen_behind", "loadgen_dropped"}
# A valid run that missed the completions or the latency limit: the server's limit.
UNSUSTAINED = frozenset({"rate_missed", "slo_missed"})
# PSS and cgroup memory are sampled this often through the measured window.
MEMORY_INTERVAL_S = 0.5


def sustained(flags) -> bool:
    """A rate is sustained when the run is valid and met the completions and the latency limit: at
    most one request in 10,000 failed, no work mismatch, no load generator, host or network flag,
    at least 95% of the window's completions and the request p99 within its limit."""
    return not (CLIENT_INVALID | UNSUSTAINED) & set(flags)


def failures_allowed(failed: int, requests: int) -> int:
    """How many of a run's `requests` may have failed: none when none of the window's did, so a
    count that does not add up is never passed off as a failure."""
    return int(ERROR_SHARE_MAX * requests) if failed else 0


def delayed(path) -> bool:
    """A path with delay or loss, whose runs are judged against the path."""
    return path.netem


def slo_p99_ms(path, floor_p99_ms: float | None) -> float:
    """The request p99 a run may reach, in ms: 1 s on a path without delay or loss; on a delayed
    path twice `floor_p99_ms`, the client's p99 against its own sink on the cell, and at least
    1 s."""
    if not delayed(path) or floor_p99_ms is None:
        return SLO_P99_MS
    return max(SLO_P99_MS, SLO_FLOOR_FACTOR * floor_p99_ms)


def lag_limit_us(path, base_us: int) -> int:
    """The send lag p99 above which the client fell behind its schedule, in µs: `base_us`, and on
    a delayed path at least a twentieth of its round trip, since a request there takes one or
    more."""
    if not delayed(path):
        return base_us
    return max(base_us, int(LAG_RTT_SHARE * path.rtt_ms * 1e3))


def drain_s(path, sessions, window_end_s: float, base_s: float) -> float:
    """How long the client waits, after the window, for the sessions still open. `sessions`
    holds each measured session's start and response bytes, (seconds into the trace, bytes). On
    a path without delay or loss the base drain. On a delayed path the base drain plus as long
    as the last of them could take past the window's end: 40 round trips, and on a lossy path
    its bytes at half the loss-limited rate (`PathProfile.transfer_s`), at most what
    DRAIN_BYTES_MAX takes."""
    if not delayed(path):
        return base_s
    late = max((start + path.transfer_s(nbytes) - window_end_s for start, nbytes in sessions), default=0.0)
    return base_s + min(max(0.0, late), path.transfer_s(DRAIN_BYTES_MAX))


def _flights(nbytes: float, window: float) -> tuple[int, float]:
    """The round trips a response takes on a connection whose congestion window is `window` bytes,
    and the window after it: slow start adds the bytes acknowledged, when they filled at least
    half of the window."""
    n = 1
    while nbytes > window:
        nbytes -= window
        window *= 2
        n += 1
    return n, window + (nbytes if 2 * nbytes > window else 0)


def completions(protocol: str, rtt_s: float, session: dict):
    """When each request of a trace's session completes, in seconds into the trace, on a server
    that takes no time: the connection's round trips (two for TCP and TLS 1.3, one for QUIC), then
    each response's flights. HTTP/1.1 sends a request when the one before it completed; HTTP/2 and
    HTTP/3 send the first alone and the rest together."""
    requests, window = session["requests"], INITIAL_WINDOW
    at = session["t_us"] / 1e6 + rtt_s * (1 if protocol == "h3" else 2)
    if protocol == "h1":
        for r in requests:
            n, window = _flights(r["bytes"] + HEAD_BYTES, window)
            at += n * rtt_s
            yield at
        return
    n, window = _flights(requests[0]["bytes"] + HEAD_BYTES, window)
    at += n * rtt_s
    yield at
    sent = 0
    for r in requests[1:]:
        sent += r["bytes"] + STREAM_HEAD_BYTES
        yield at + _flights(sent, window)[0] * rtt_s


def ideal_completions(trace: Path, protocol: str, rtt_s: float, start_s: float, end_s: float) -> int:
    """How many of a trace's requests complete between two instants on a server that takes no
    time. On a path without delay each completes the moment its session starts."""
    n = 0
    with trace.open() as f:
        next(f)
        for line in f:
            n += sum(start_s <= at < end_s for at in completions(protocol, rtt_s, json.loads(line)))
    return n


@functools.cache
def ideal_requests(trace: Path, protocol: str, path, warmup_s: float, duration_s: float) -> int:
    """`ideal_completions` of a run's window. Every server replays the same trace at a rate and
    repetition, so each is worked out once."""
    return ideal_completions(trace, protocol, path.rtt_ms / 1e3, warmup_s, warmup_s + duration_s)


def measured_sessions(trace: Path, warmup_s: float):
    """(start in seconds, response bytes) of every session of a trace that starts in the window."""
    with trace.open() as f:
        next(f)
        for line in f:
            s = json.loads(line)
            start = s["t_us"] / 1e6
            if start >= warmup_s:
                yield start, sum(r["bytes"] for r in s["requests"])


def completed_share(path, result: dict, ideal: int) -> float | None:
    """The share of the requests that completed: those the window saw complete, over `ideal`, how
    many a server that takes no time completes in it. On a path with loss, the requests of the
    window's sessions that completed by the end of the drain, over what the trace planned."""
    if path.loss_pct:
        planned = result["trace"]["measured"]["requests"]
        return result["measured"]["requests_ok"] / planned if planned else None
    return result["window"]["requests"] / ideal if ideal else None


def dropped_share(udp: dict | None) -> float:
    """The share of the datagrams that reached the client's sockets and found them full."""
    if not udp or not udp["RcvbufErrors"]:
        return 0.0
    return udp["RcvbufErrors"] / (udp["RcvbufErrors"] + udp["InDatagrams"])


def unsustained(share: float | None, result: dict, limit_ms: float) -> list[str]:
    """`rate_missed` when under 95% of the requests completed, `slo_missed` when the request p99
    passed `limit_ms` or there was none."""
    flags = []
    if share is not None and share < SUSTAINED_SHARE:
        flags.append("rate_missed")
    p99 = result["measured"]["latency_us"]["request"].get("p99")
    if p99 is None or p99 / 1e3 > limit_ms:
        flags.append("slo_missed")
    return flags


def disturbed(record: dict) -> bool:
    """The host or the emulated network moved the number, or the run did not complete: such a
    run says nothing about the server, and a climb holding one is run again."""
    return record.get("status") != "ok" or bool((NOISE | NETWORK) & set(record.get("flags", [])))


def exe() -> str:
    return tool("client").exe("bench-client")


def ramp_s(warmup_s: float) -> float:
    """How long a run's load takes to rise to its rate: a second, and at most half of what is not
    measured. A full rate from the first instant tests how a server takes a blow it was idle
    before, and one that is near its limit keeps the backlog of it."""
    return min(1.0, warmup_s / 2)


@functools.cache
def make_trace(protocol: str, rate: float, duration_s: float, ramp: float, seed: int, inputs: Path | None,
               folder: Path) -> tuple[Path, dict]:
    """The trace of a rate and seed, drawn into `folder` once for every server, and its summary."""
    folder.mkdir(exist_ok=True)
    out = folder / f"{protocol}-{rate:g}-s{seed}.jsonl"
    argv = [exe(), "trace", "--protocol", protocol, "--rate", f"{rate:g}", "--duration", f"{duration_s:g}",
            "--ramp", f"{ramp:g}", "--seed", str(seed), "--out", str(out)]
    if inputs:
        argv += ["--inputs", str(inputs)]
    p = subprocess.run(argv, capture_output=True, text=True, check=True)
    return out, json.loads(p.stdout.strip().splitlines()[-1])


def trace_paths(trace: Path) -> Counter:
    """Every request target of a trace, counted."""
    got: Counter = Counter()
    with trace.open() as f:
        next(f)
        for line in f:
            for r in json.loads(line)["requests"]:
                got[f"/bytes/{r['bytes']}?u={r['id']}"] += 1
    return got


def replay(net, cpus: tuple[int, ...], trace: Path, host: str, port: int, warmup_s: float, drain_s: float,
           lag_limit_us: int, stall_us: int, out: Path, log: Path, at_mark) -> tuple[int, float]:
    """Runs the replay pinned to `cpus` in the client's namespace, calling `at_mark(name)` when
    the client opens and closes its measured window. Returns the exit code and the process's
    CPU seconds."""
    argv = [exe(), "replay", "--trace", str(trace), "--target", f"{host}:{port}", "--sni", SNI,
            "--authority", f"{SNI}:{port}", "--warmup", f"{warmup_s:g}", "--drain", f"{drain_s:g}",
            "--cpus", t.cpulist(cpus), "--lag-limit-us", str(lag_limit_us), "--stall-us", str(stall_us),
            "--out", str(out)]
    if net.client_sources:
        argv += ["--sources", net.client_sources]
    with log.open("ab") as lf:
        proc = subprocess.Popen(["taskset", "-c", t.cpulist(cpus), *net.argv("client", argv)],
                                stdout=subprocess.PIPE, stderr=lf, stdin=subprocess.DEVNULL)
        for line in proc.stdout:
            lf.write(line)
            lf.flush()
            if line.startswith(b"BENCH_CLIENT window-"):
                at_mark(line.split()[1].decode())
        _, status, usage = os.wait4(proc.pid, 0)
    return os.waitstatus_to_exitcode(status), usage.ru_utime + usage.ru_stime


def start_sink(session: Session, net, profile: t.Profile, run_dir: Path) -> Scope:
    net.ports_free("proxy", net.server_host, (t.TLS_PORT,))
    a = session.assets
    argv = [exe(), "sink", "--listen", f"{net.server_host}:{t.TLS_PORT}", "--cert", str(a.cert), "--key", str(a.key),
            "--cpus", t.cpulist(profile.sink_cpus)]
    return Scope("sink", net.argv("proxy", argv), profile.sink_cpus, run_dir / "sink.log")


def wait_ready(protocol: str, scope: Scope | None, run_dir: Path, net) -> None:
    sc = lookup(PROTOCOLS[protocol][1])
    deadline = time.monotonic() + READY_TIMEOUT
    reason = "not probed"
    while time.monotonic() < deadline:
        if scope and not scope.alive():
            raise RuntimeError(f"the server exited during startup: {scope.log}")
        reason = probe(sc, t.TLS_PORT, run_dir, net, net.server_host)
        if reason is None:
            if scope:
                scope.check_pinned()
            return
        time.sleep(0.25)
    raise RuntimeError(f"not ready for {protocol}: {reason}")


SOFTIRQS = ("NET_RX", "NET_TX", "TIMER", "HRTIMER", "SCHED")


def softirqs() -> dict[str, list[int]]:
    """Per-CPU counts of the softirqs that carry packets and timers, from /proc/softirqs."""
    out = {}
    with open("/proc/softirqs") as f:
        for line in f:
            name, _, counts = line.partition(":")
            if name.strip() in SOFTIRQS:
                out[name.strip()] = [int(c) for c in counts.split()]
    return out


def usage_of(a: CpuSnapshot, b: CpuSnapshot, cpus, cpu_s: float | None, sa=None, sb=None) -> dict:
    bd = breakdown(a, b, cpus)
    capacity = (b.at - a.at) * len(cpus)
    out = {
        "idle_frac": min(1.0, (bd["idle"] + bd["iowait"]) / capacity),
        "user_frac": (bd["user"] + bd["nice"]) / capacity,
        "system_frac": bd["system"] / capacity,
        "softirq_frac": (bd["softirq"] + bd["irq"]) / capacity,
        "steal_frac": bd["steal"] / capacity,
    }
    if cpu_s is not None:
        out["cpu_s"] = cpu_s
        out["util"] = cpu_s / capacity
    if sa and sb:
        # Softirqs raised per second on these CPUs: where the path's packet and timer work ran.
        out["softirqs_per_s"] = {
            name: round(sum(sb[name][c] - sa[name][c] for c in cpus) / (b.at - a.at)) for name in sa
        }
    return out


def warm(ctx: dict, protocol: str, rate: float, rep: int) -> None:
    """Serves WARM_S of load at `rate` and waits for its sessions to end, unmeasured. What a server
    grows once, its pool of origin connections, its memory and its table of descriptors, is there
    before the run that follows, as it is on a climb's later rungs."""
    session, net, profile, a, run_dir = ctx["session"], ctx["net"], ctx["profile"], ctx["args"], ctx["run_dir"]
    trace, _ = make_trace(protocol, rate, WARM_S, ramp_s(WARM_S), a.seed + rep, a.inputs, session.dir / "traces-warm")
    drain = drain_s(net.profile, measured_sessions(trace, 0) if delayed(net.profile) else (), WARM_S, a.drain)
    log = run_dir / "client-warm.log"
    rc, _ = replay(net, profile.loadgen, trace, net.server_host, t.TLS_PORT, 0, drain,
                   lag_limit_us(net.profile, a.lag_limit_us), 0, run_dir / "result-warm.json", log, lambda name: None)
    if rc != 0:
        raise RuntimeError(f"bench-client exited {rc} while the server warmed up: see {log}")


def run_one(ctx: dict, protocol: str, rate: float, rep: int) -> dict:
    session, net, profile, server = ctx["session"], ctx["net"], ctx["profile"], ctx["server"]
    scope, origin, a = ctx["scope"], ctx["origin"], ctx["args"]
    run_dir: Path = ctx["run_dir"]
    far_cpus = profile.origin if server.launches else profile.sink_cpus
    tag = f"{protocol}-{rate:g}-r{rep}"
    trace, summary = make_trace(protocol, rate, a.warmup + a.duration, ramp_s(a.warmup), a.seed + rep, a.inputs,
                                session.dir / "traces")
    record = {
        "schema": 1,
        "kind": "client",
        "session": session.id,
        "label": session.label,
        "started": now(),
        "server": server.name,
        "server_version": server.version,
        "protocol": protocol,
        "path": net.profile.as_dict(),
        "profile": profile.name,
        "rate_target": rate,
        "rep": rep,
        "seed": a.seed,
        "warmup_s": a.warmup,
        "duration_s": a.duration,
        "cpus": {"proxy": profile.proxy, "origin": far_cpus, "loadgen": profile.loadgen},
        "client_version": tool("client").version,
        "trace": str(trace),
        "trace_summary": summary,
        "run_dir": str(run_dir),
    }
    path = net.profile
    drain = drain_s(path, measured_sessions(trace, a.warmup) if delayed(path) else (), a.warmup + a.duration, a.drain)
    record["drain_s"] = drain
    marks: dict = {}
    far = ctx["far"]
    memory = MemorySampler(scope, interval=MEMORY_INTERVAL_S) if scope else None

    def mark(name: str) -> None:
        marks[name] = {
            "cpu": CpuSnapshot.take(),
            "softirqs": softirqs(),
            "proxy": scope.cpu_seconds() if scope else None,
            "far": far.cpu_seconds(),
            "net": net.counters(),
        }
        if memory and name == "window-start":
            memory.start()
        elif memory and name == "window-end":
            memory.stop()

    targets = ctx.get("targets")
    target_offset = targets.stat().st_size if targets and targets.exists() else 0
    o_before = origin.stats()
    out = run_dir / f"result-{tag}.json"
    try:
        rc, cpu_total = replay(net, profile.loadgen, trace, net.server_host, t.TLS_PORT, a.warmup, drain,
                               lag_limit_us(path, a.lag_limit_us), a.stall_us, out, run_dir / f"client-{tag}.log",
                               mark)
    finally:
        if memory:
            memory.stop()
    o_after = origin.stats()
    flags = []
    if rc != 0 or not out.exists() or set(marks) != {"window-start", "window-end"}:
        record.update(status="failed", failure=f"bench-client exited {rc}: see {run_dir / f'client-{tag}.log'}",
                      flags=["loadgen_failed"], valid=False, sustained=False)
        return record
    result = json.loads(out.read_text())
    record["result"] = result
    s, e = marks["window-start"], marks["window-end"]
    window = e["cpu"].at - s["cpu"].at
    proxy_cpu = None if scope is None else e["proxy"] - s["proxy"]
    far_cpu = e["far"] - s["far"]
    sq = (s["softirqs"], e["softirqs"])
    usage = {
        "loadgen": usage_of(s["cpu"], e["cpu"], profile.loadgen, result["window"]["cpu_s"], *sq),
        "origin": usage_of(s["cpu"], e["cpu"], far_cpus, far_cpu, *sq),
    }
    if scope:
        usage["proxy"] = usage_of(s["cpu"], e["cpu"], profile.proxy, proxy_cpu, *sq)
    if profile.harness:
        usage["harness"] = usage_of(s["cpu"], e["cpu"], profile.harness, None, *sq)
    record["window_s"] = window
    record["usage"] = usage
    everything = breakdown(s["cpu"], e["cpu"], s["cpu"].cpus.keys())
    task_all = everything["user"] + everything["nice"] + everything["system"]
    ours = (proxy_cpu or 0.0) + far_cpu + result["window"]["cpu_s"]
    record["system"] = {
        "task_cores": task_all / window,
        "softirq_cores": (everything["softirq"] + everything["irq"]) / window,
        "foreign_cores": foreign_cores(s["cpu"], e["cpu"], ours),
        "steal_cores": everything["steal"] / window,
    }
    if memory:
        record["proxy"] = {"pss_peak_bytes": memory.pss_peak, "mem_current_peak_bytes": memory.current_peak}
    m = result["measured"]
    done = result["window"]["requests"]
    per = lambda cpu: cpu * 1e6 / done if done and cpu is not None else None  # noqa: E731
    record["cpu_us_per_request"] = {
        "client": result["window"]["cpu_us_per_request"] or None,
        "proxy": per(proxy_cpu),
        # The far end: the origin behind a proxy, or the sink in a direct run.
        "far": per(far_cpu),
    }
    if record["cpu_us_per_request"]["proxy"]:
        record["cpu_us_per_request"]["client_over_proxy"] = record["cpu_us_per_request"]["client"] / record["cpu_us_per_request"]["proxy"]
    origin_requests = o_after["requests"] - o_before["requests"]
    record["origin"] = {"requests": origin_requests, "client_requests_ok": result["all_requests_ok"]}
    net_window, net_flags = net.window(s["net"], e["net"])
    if net_window is not None:
        record["network"] = net_window
    if targets:
        with targets.open() as f:
            f.seek(target_offset)
            got = Counter(line.strip() for line in f if "?u=" in line)
        want = trace_paths(trace)
        record["targets"] = {
            "sent": sum(want.values()),
            "arrived": sum(got.values()),
            "missing": sum((want - got).values()),
            "unexpected": sum((got - want).values()),
        }
        if m["errors_total"] == 0 and got != want:
            flags.append("work_mismatch")
    if m["errors_total"] > failures_allowed(m["errors_total"], m["requests"]):
        flags.append("errors")
    if result["lagged"]:
        flags.append("loadgen_lagged")
    if usage["loadgen"]["idle_frac"] < LOADGEN_IDLE_MIN:
        flags.append("loadgen_saturated")
    if dropped_share(((net_window or {}).get("udp") or {}).get("client")) > DATAGRAM_DROPS_MAX:
        flags.append("loadgen_dropped")
    if usage["origin"]["idle_frac"] < ORIGIN_IDLE_MIN:
        flags.append("sink_saturated" if not server.launches else "origin_saturated")
    if m["errors_total"] == 0 and m["k"] != result["trace"]["measured"]["k"]:
        flags.append("work_mismatch")
    if server.launches and (abs(origin_requests - result["all_requests_ok"])
                            > failures_allowed(m["errors_total"], origin_requests)):
        flags.append("work_mismatch")
    if not server.launches and origin_requests > 10:
        flags.append("work_mismatch")
    if record["system"]["foreign_cores"] > profile.foreign_cores_max:
        flags.append("foreign_load")
    if scope and usage["proxy"]["steal_frac"] > PROXY_STEAL_MAX:
        flags.append("steal")
    # Without a limit for the cell, a delayed path's run takes its own p99 as the floor.
    p99 = m["latency_us"]["request"].get("p99")
    limit = ctx.get("slo_p99_ms") or slo_p99_ms(path, None if p99 is None else p99 / 1e3)
    record["slo_p99_ms"] = limit
    if (m["send_lag_us"].get("p99") or 0) / 1e3 > LAG_LIMIT_SHARE * limit:
        flags.append("loadgen_behind")
    record["ideal_requests"] = ideal_requests(trace, protocol, path, a.warmup, a.duration)
    record["completed_share"] = completed_share(path, result, record["ideal_requests"])
    flags += unsustained(record["completed_share"], result, limit)
    flags = sorted(set(flags) | set(net_flags))
    valid = not (CLIENT_INVALID & set(flags))
    record.update(status="ok", flags=flags, valid=valid, sustained=sustained(flags), cpu_s_total=cpu_total)
    return record


def line(r: dict) -> str:
    if r["status"] != "ok":
        return f"{r['server']} {r['protocol']} {r['rate_target']:g}/s: {r['status']} {r.get('failure')}"
    m, c = r["result"]["measured"], r["cpu_us_per_request"]
    h = m["handshakes"]
    fmt = lambda v: "-" if v is None else f"{v:.1f}"  # noqa: E731
    limit = "" if r.get("slo_p99_ms", SLO_P99_MS) == SLO_P99_MS else f" (limit {r['slo_p99_ms']:.0f} ms, drain {r['drain_s']:.1f} s)"
    return (
        f"{r['server']} {r['protocol']} {r['rate_target']:g}/s: offered {r['result']['offered_rate']:.0f}/s, "
        f"completed {r['result']['window']['rate']:.0f}/s, p50 {m['latency_us']['request'].get('p50', 0) / 1e3:.2f} ms, "
        f"p99 {m['latency_us']['request'].get('p99', 0) / 1e3:.2f} ms{limit}, errors {m['errors_total']}, "
        f"resumed {h['resumed']} of {h['returning_sessions']} returning, send lag p99 {m['send_lag_us'].get('p99', 0)} us, "
        f"CPU us/req client {fmt(c['client'])} proxy {fmt(c['proxy'])} far {fmt(c['far'])}"
        f"{'' if r['sustained'] else ' NOT SUSTAINED'} flags={','.join(r['flags'])}"
    )


def rates(a) -> list[float]:
    if a.ladder:
        start, _, steps = a.ladder.partition("x")
        return [float(start) * 2**i for i in range(int(steps or 1))]
    return [float(r) for r in a.rates.split(",") if r]


def main(a, prepare_upstreamer) -> None:
    reg = registry()
    servers = [reg[n] for n in a.servers.split(",") if n]
    prepare_upstreamer(servers, a)
    profile = t.profile(a.profile)
    pin_harness(profile)
    session = Session(a.out, a.repo, a.label)
    results = session.dir / "client.jsonl"
    print(f"session {session.id}: {results}", flush=True)
    climb = rates(a)
    records = []
    with results.open("a") as sink:
        for path_name in [p for p in a.paths.split(",") if p]:
            path = path_profile(path_name)
            slug = path.name.replace(":", "_")
            net = open_network(path, session.dir / f"network-{slug}.log", profile.loadgen)
            runner = Runner(session, net)
            targets = session.dir / f"origin-targets-{slug}.log" if a.log_targets else None
            try:
                net.ports_free("origin", net.origin_host, (t.ORIGIN_PORT, t.ORIGIN_PORT2))
                runner.origin = Origin(profile, session.dir, net, log_targets=targets)
                for server in servers:
                    run_dir = session.dir / "runs" / f"client-{slug}-{server.name}"
                    run_dir.mkdir(parents=True)
                    scope = sink_scope = None
                    try:
                        if server.launches:
                            scope = runner.start_server(RunSpec(server, lookup("h2-tls"), profile, "open", None, 0, 0, 0), run_dir)
                        else:
                            sink_scope = start_sink(session, net, profile, run_dir)
                        far = sink_scope or runner.origin.scope
                        for protocol in [p for p in a.protocols.split(",") if p]:
                            cap = PROTOCOLS[protocol][0]
                            if server.launches and not server.proxies(cap):
                                print(f"{path.name} {server.name} {protocol}: n/a ({server.not_applicable_reason(lookup(PROTOCOLS[protocol][1]))})", flush=True)
                                continue
                            wait_ready(protocol, scope or sink_scope, run_dir, net)
                            ctx = dict(session=session, net=net, profile=profile, server=server, scope=scope, far=far,
                                       origin=runner.origin, args=a, run_dir=run_dir, targets=targets)
                            for rep in range(a.reps):
                                for rate in climb:
                                    rec = run_one(ctx, protocol, rate, rep)
                                    if delayed(path) and not ctx.get("slo_p99_ms"):
                                        ctx["slo_p99_ms"] = rec.get("slo_p99_ms")
                                    records.append(rec)
                                    sink.write(json.dumps(rec, sort_keys=True) + "\n")
                                    sink.flush()
                                    print(f"{path.name} {line(rec)}", flush=True)
                                    if len(climb) > 1 and not rec.get("sustained"):
                                        break
                    finally:
                        for sc in (scope, sink_scope):
                            if sc:
                                sc.stop()
            finally:
                if runner.origin:
                    runner.origin.stop()
                net.close()
    bad = [r for r in records if r["status"] != "ok"]
    print(f"{len(records)} runs, {len(bad)} failed; {results}")
    raise SystemExit(1 if bad else 0)


def add_parser(sub, prepare_upstreamer) -> None:
    sp = sub.add_parser("client", help="bench/client open loop against servers over a network path")
    sp.add_argument("--servers", default="upstreamer", help="comma list; `direct` runs the client against its own sink")
    sp.add_argument("--protocols", default="h1,h2,h3", help="comma list of h1 (HTTP/1.1 over TLS), h2, h3")
    sp.add_argument("--paths", default="lan", help="network path profiles, as for run")
    sp.add_argument("--profile", default="fleet", help="CPU layout")
    group = sp.add_mutually_exclusive_group()
    group.add_argument("--rates", default="1000", help="offered request rates, a comma list; several make a climb")
    group.add_argument("--ladder", help="START[xSTEPS]: STEPS rates doubling from START, climbed until one is not sustained")
    sp.add_argument("--duration", type=float, default=8, help="seconds of measured window per rate")
    sp.add_argument("--warmup", type=float, default=WARMUP_S, help="seconds of sessions before the window, not measured; the load rises over the first of them")
    sp.add_argument("--drain", type=float, default=10, help="seconds the client waits for sessions still running at the end")
    sp.add_argument("--lag-limit-us", type=int, default=1000,
                    help="send lag p99 above which a run is flagged loadgen_lagged; on a path with delay at least a twentieth of its round trip")
    sp.add_argument("--stall-us", type=int, default=0,
                    help="have the client list task polls and wake-ups this many us long or late (0: off)")
    sp.add_argument("--reps", type=int, default=1)
    sp.add_argument("--seed", type=int, default=1, help="trace seed; repetition r uses seed + r")
    sp.add_argument("--inputs", type=Path, help="trace inputs JSON (default: bench/client/inputs.json, built in)")
    sp.add_argument("--log-targets", action="store_true", help="have the origin log every request target and compare them with the trace")
    sp.add_argument("--label", default="client")
    sp.set_defaults(func=lambda a: main(a, prepare_upstreamer))
