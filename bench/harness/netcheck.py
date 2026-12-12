"""bench netcheck: prove the emulated network on this host, as the invoking user, without root.

For each path profile it builds the network (stopping with the names of any kernel modules the
host lacks), starts the origin and one server the way `bench run` does (each in its own systemd
user scope, pinned with taskset, in its own namespace), and checks:

- entry: every process of the proxy's and the origin's scopes sits in its role's network
  namespace, runs under the invoking user's uid with no capability, and runs only on its
  role's CPUs;
- rtt: TCP connects from the client's namespace take the path's round trip, and the kernel
  reports the path MTU and the MSS that follows from it;
- tcp, h3: 1 MiB responses over HTTP/1.1 and TLS, then over HTTP/3, cross the edge link in
  frames no larger than the MTU plus the Ethernet header, counting each GSO segment as the
  frame a NIC would send; the server's TCP fills full-size frames and none of its datagrams
  needs IP fragmentation;
- loss: in each direction netem dropped the share of packets the path asks for, within four
  standard deviations, which holds only if it saw wire packets, never whole GSO batches; no
  link and no CPU backlog dropped any other packet;
- accounting: the proxy's and the origin's cgroups were charged CPU time and memory while the
  exchanges ran, and the load generator its CPU time.

Prints one line per check, writes netcheck.json to the session directory, and exits 1 if any
check failed.
"""

import json
import math
import os
import subprocess
from pathlib import Path

from . import topology as t
from .loadgen import _num, h2load_flags, url
from .network import EDGE, Namespaces, NetworkError, open_network, path_profile
from .procs import run_pinned
from .runner import Origin, Runner, RunSpec, Session, pin_harness
from .schedule import NETCHECK_PATH_S
from .scenarios import LARGE, lookup
from .servers import registry
from .tools import tool

DEFAULT_PATHS = "lan,custom:rtt=20:loss=1"
REQUESTS = 32
CONNECTIONS = 4
# A connect takes one round trip plus the stacks' own time.
RTT_SLACK_MS = 1.0
RTT_SLACK_FRACTION = 0.1


class Checks:
    def __init__(self, path: str):
        self.path = path
        self.results: list[dict] = []

    def add(self, name: str, ok: bool, detail: str, data=None) -> None:
        self.results.append({"path": self.path, "check": name, "ok": bool(ok), "detail": detail, "data": data})
        print(f"{'ok  ' if ok else 'FAIL'}  {self.path}  {name}: {detail}", flush=True)


def _cpus(text: str) -> set[int]:
    out = set()
    for part in text.split(","):
        lo, _, hi = part.partition("-")
        out |= set(range(int(lo), int(hi or lo) + 1))
    return out


def _status(pid: int) -> dict[str, str]:
    fields = {}
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        key, _, value = line.partition(":")
        fields[key] = value.strip()
    return fields


def check_entry(checks: Checks, net: Namespaces, role: str, scope) -> None:
    problems, pids = [], scope.pids()
    want = set(scope.cpus)
    for pid in pids:
        try:
            st = _status(pid)
            ino = os.stat(f"/proc/{pid}/ns/net").st_ino
        except FileNotFoundError:
            continue
        if ino != net.net_inode(role):
            problems.append(f"pid {pid} is not in the {role} namespace")
        if int(st["Uid"].split()[0]) != os.getuid():
            problems.append(f"pid {pid} runs as uid {st['Uid'].split()[0]}")
        if int(st["CapEff"], 16):
            problems.append(f"pid {pid} holds capabilities {st['CapEff']}")
        # A server may pin its threads or workers to some of its CPUs, never to others.
        if not _cpus(st["Cpus_allowed_list"]) <= want:
            problems.append(f"pid {pid} may run on CPUs {st['Cpus_allowed_list']}")
    checks.add(
        f"entry {role}",
        pids and not problems,
        "; ".join(problems) if problems else f"{len(pids)} processes in the {role} namespace, uid {os.getuid()}, no capabilities, CPUs {t.cpulist(scope.cpus)}",
    )


def check_rtt(checks: Checks, net: Namespaces) -> None:
    p = subprocess.run([*net._join("connect-time", "client"), net.server_host, str(t.H1_PORT), "20"],
                       capture_output=True, text=True, timeout=120)
    if p.returncode:
        checks.add("rtt", False, p.stderr.strip()[-500:])
        return
    r = json.loads(p.stdout)
    want = net.profile.rtt_ms
    slack = RTT_SLACK_MS + RTT_SLACK_FRACTION * want
    mtu = net.profile.mtu
    ok_rtt = want <= r["median_ms"] <= want + slack
    # 40 bytes of IPv4 and TCP headers, and 12 more of the timestamp option both Linux peers
    # negotiate, which Linux takes off the MSS it advertises and the one it sends with.
    ok_mtu = r["pmtu"] == mtu and r["advmss"] == mtu - 52 and r["snd_mss"] == mtu - 52
    checks.add(
        "rtt",
        ok_rtt and ok_mtu,
        f"TCP connect median {r['median_ms']:.2f} ms (min {r['min_ms']:.2f}, max {r['max_ms']:.2f}) against a "
        f"{want:g} ms path round trip; kernel srtt {r['kernel_rtt_ms']:.2f} ms; path MTU {r['pmtu']}, "
        f"advertised MSS {r['advmss']}, send MSS {r['snd_mss']}",
        r,
    )


class Capture:
    """Frame sizes one end of the edge link sends, recorded by `netns capture`."""

    def __init__(self, net: Namespaces, role: str, log: Path):
        self.proc = subprocess.Popen(
            [*net._join("capture", role, inner=False), EDGE, "600"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log.open("ab"), text=True,
        )
        if self.proc.stdout.readline().strip() != "ready":
            raise NetworkError(f"the capture in the {role} namespace did not start: see {log}")

    def stop(self) -> dict:
        self.proc.stdin.close()
        out = self.proc.stdout.read()
        self.proc.wait(30)
        return json.loads(out)


def path_s(name: str) -> float:
    """The planned length of one path's netcheck: the fixed part, and what the path adds to the
    readiness probe and the two exchanges."""
    p = path_profile(name)
    return NETCHECK_PATH_S + p.transfer_s(4 * LARGE) + 2 * p.transfer_s(REQUESTS // CONNECTIONS * LARGE)


def exchange(net: Namespaces, scenario: str, profile: t.Profile, run_dir: Path) -> tuple[str | None, float]:
    """REQUESTS responses of 1 MiB from the client's namespace: None, or why it failed; and
    the load generator's CPU seconds."""
    sc = lookup(scenario)
    active_s = 60 + math.ceil(net.profile.transfer_s(REQUESTS // CONNECTIONS * LARGE))
    argv = [tool("h2load").exe("h2load"), "-n", str(REQUESTS), "-c", str(CONNECTIONS), "-T", str(active_s),
            *h2load_flags(sc), url(sc, None, net.server_host)]
    log = run_dir / f"{scenario}.out"
    fin = run_pinned(net.argv("client", argv), profile.loadgen, log, cwd=run_dir)
    out = log.read_text(errors="replace")
    try:
        ok = int(_num(r"(\d+) succeeded", out))
        data = int(_num(r"\((\d+)\) data", out))
    except RuntimeError:
        return f"h2load printed no result (exit {fin.returncode}): see {log}", fin.cpu_seconds
    if ok != REQUESTS or data != REQUESTS * LARGE:
        return f"{ok} of {REQUESTS} requests succeeded, {data} body bytes: see {log}", fin.cpu_seconds
    return None, fin.cpu_seconds


def check_frames(checks: Checks, net: Namespaces, name: str, proto: str, direction: str, summary: dict) -> None:
    mtu = net.profile.mtu
    limit = mtu + 14
    st = summary["protocols"].get(proto)
    if not st:
        checks.add(f"{name} {direction}", False, f"no {proto} frames seen", summary)
        return
    ok = st["max_frame"] <= limit
    detail = (f"{st['frames']} wire frames from {st['packets']} packets ({st['gso_packets']} GSO), largest "
              f"{st['max_frame']} bytes against a limit of {limit}")
    if proto == "udp":
        detail += f"; largest UDP payload {st['max_udp_payload']} bytes"
    if st["fragments"]:
        detail += f"; {st['fragments']} IP fragments"
    if direction == "to client":
        # The server's datagrams fit the path whole, and its bulk TCP data fills the segment the
        # MSS allows: 1448 bytes of payload and 66 of headers.
        ok = ok and not st["fragments"]
        if proto == "tcp":
            ok = ok and st["max_frame"] == limit
    if summary["socket_drops"]:
        detail += f"; the capture socket missed {summary['socket_drops']} of {summary['socket_packets']} packets"
    checks.add(f"{name} {direction}", ok, detail, st)


def check_loss(checks: Checks, net: Namespaces, before: dict, after: dict) -> None:
    window, flags = net.window(before, after)
    p = net.profile.loss_pct / 100
    for direction, st in window["netem"].items():
        offered = st["offered"]
        sigma = (offered * p * (1 - p)) ** 0.5
        ok = offered > 0 and abs(st["dropped"] - st["expected_dropped"]) <= 4 * sigma + 1
        checks.add(
            f"loss {direction.replace('_', ' ')}",
            ok,
            f"netem dropped {st['dropped']} of {offered} packets ({st['loss_pct']:.3f}%) against "
            f"{100 * p:g}% configured, {st['expected_dropped']:.0f} expected, 4 sigma {4 * sigma:.0f}",
            st,
        )
    links = sum(d["rx_dropped"] + d["tx_dropped"] for d in window["links"].values())
    checks.add(
        "other drops",
        "packet_drops" not in flags,
        f"links dropped {links} packets, tbf {window['tbf_dropped']}, CPU input backlogs {window['softnet_dropped']}",
        {k: window[k] for k in ("links", "tbf_dropped", "softnet_dropped")},
    )


def run_path(session: Session, path_name: str, profile: t.Profile, server) -> list[dict]:
    path = path_profile(path_name)
    checks = Checks(path.name)
    if not path.namespaced:
        checks.add("network", False, "the loopback path has no emulated network to check")
        return checks.results
    try:
        net = open_network(path, session.dir / f"network-{path.name.replace(':', '_')}.log")
    except NetworkError as e:
        checks.add("network", False, str(e))
        return checks.results
    checks.add("network", True, f"namespaces up: MTU {path.mtu}, round trip {path.rtt_ms:g} ms, loss {path.loss_pct:g}% each way")
    runner = Runner(session, net)
    scope = None
    run_dir = session.dir / "runs" / f"netcheck-{path.name.replace(':', '_')}"
    run_dir.mkdir(parents=True)
    try:
        net.ports_free("origin", net.origin_host, (t.ORIGIN_PORT, t.ORIGIN_PORT2))
        runner.origin = Origin(profile, session.dir, net)
        spec = RunSpec(server, lookup("large-response"), profile, "closed", None, 0, 0, 0)
        scope = runner.start_server(spec, run_dir)
        runner.wait_ready(spec, scope, run_dir)
        check_entry(checks, net, "proxy", scope)
        check_entry(checks, net, "origin", runner.origin.scope)
        check_rtt(checks, net)

        p_cpu, o_cpu = scope.cpu_seconds(), runner.origin.scope.cpu_seconds()
        before = net.counters()
        captures = {d: Capture(net, role, run_dir / f"capture-{role}.log") for d, role in (("to client", "proxy"), ("to proxy", "client"))}
        lg_cpu = 0.0
        try:
            for name, scenario in (("tcp", "large-response"), ("h3", "large-response-h3")):
                failure, cpu = exchange(net, scenario, profile, run_dir)
                lg_cpu += cpu
                checks.add(f"{name} exchange", failure is None, failure or f"{REQUESTS} responses of {LARGE} bytes over {CONNECTIONS} connections")
        finally:
            seen = {d: c.stop() for d, c in captures.items()}
        after = net.counters()
        for direction, summary in seen.items():
            check_frames(checks, net, "tcp", "tcp", direction, summary)
            check_frames(checks, net, "h3", "udp", direction, summary)
        check_loss(checks, net, before, after)
        p_used, o_used = scope.cpu_seconds() - p_cpu, runner.origin.scope.cpu_seconds() - o_cpu
        peak = scope.memory_peak()
        checks.add(
            "accounting",
            p_used > 0 and o_used > 0 and (peak or 0) > 0 and lg_cpu > 0,
            f"proxy cgroup {p_used:.3f} CPU s and {(peak or 0) / 2**20:.1f} MiB peak memory, origin cgroup "
            f"{o_used:.3f} CPU s, load generator {lg_cpu:.3f} CPU s",
            {"proxy_cpu_s": p_used, "proxy_mem_peak": peak, "origin_cpu_s": o_used, "loadgen_cpu_s": lg_cpu},
        )
    except Exception as e:  # report what broke and go on to the next path
        checks.add("run", False, f"{type(e).__name__}: {e}")
    finally:
        if scope:
            scope.stop()
        if runner.origin:
            runner.origin.stop()
        net.close()
    return checks.results


def main(a, prepare_upstreamer) -> None:
    server = registry()[a.server]
    prepare_upstreamer([server], a)
    profile = t.profile(a.profile)
    pin_harness(profile)
    session = Session(a.out, a.repo, "netcheck")
    print(f"session {session.id}", flush=True)
    results = []
    for path in [p for p in a.paths.split(",") if p]:
        results += run_path(session, path, profile, server)
    (session.dir / "netcheck.json").write_text(json.dumps(results, indent=2))
    failed = [r for r in results if not r["ok"]]
    print(f"{len(results) - len(failed)} of {len(results)} checks passed; {session.dir / 'netcheck.json'}")
    raise SystemExit(1 if failed else 0)


def add_parser(sub, prepare_upstreamer) -> None:
    sp = sub.add_parser("netcheck", help="prove the emulated network: packet sizes, delay, loss, accounting")
    sp.add_argument("--paths", default=DEFAULT_PATHS, help=f"path profiles to check (default {DEFAULT_PATHS})")
    sp.add_argument("--profile", default="fleet", help="CPU layout")
    sp.add_argument("--server", default="upstreamer", help="the server the exchanges cross")
    sp.set_defaults(func=lambda a: main(a, prepare_upstreamer))
