"""Runs the matrix: origin per profile, then for each repetition every
scenario, every server in rotated round-robin order, one JSONL record per run.
"""

import base64
import datetime as dt
import gzip
import json
import math
import os
import socket
import subprocess
import threading
import time
import uuid
import zlib
from dataclasses import dataclass
from pathlib import Path

from . import loadgen, upstreamer
from . import topology as t
from .host import describe as describe_host
from .network import ADDRESSES, BACK, LOCAL, LOOPBACK, Network, PathProfile, open_network
from .procs import (
    CpuSnapshot,
    MemorySampler,
    Scope,
    breakdown,
    foreign_cores,
    loadavg,
    raise_nofile,
    run_pinned,
)
from .scenarios import (
    CACHE_ORIGIN_SHARE_MAX,
    METRICS_SCRAPE_S,
    CLIENT_LOAD,
    FORWARD_LOAD,
    LARGE,
    LARGE_FILE,
    SMALL,
    STATIC_FILE,
    Endpoint,
    Feature,
    Protocol,
    Scenario,
)
from .schedule import IDLE_RUN_S, micro_s
from .servers import ORIGIN_CA, ORIGIN_NAME, Context, Server
from .tools import tool, tools

SCHEMA = 1
LOADGEN_IDLE_MIN = 0.10
ORIGIN_IDLE_MIN = 0.20
PROXY_IDLE_MAX = 0.10
PROXY_FOREIGN_MAX = 0.10
PROXY_STEAL_MAX = 0.05
QUIET_WAIT_MAX_S = 3600
PORTS_HELD_MAX = 500
# Linux frees the port of a closed connection after 60 s.
PORTS_WAIT_MAX_S = 75
NOISE = frozenset({"foreign_load", "steal"})
NETWORK = frozenset({"packet_drops", "netem_overdrop"})
INVALID = (
    frozenset({"errors", "work_mismatch", "cache_missed", "loadgen_saturated", "loadgen_failed"}) | NOISE | NETWORK
)
RATE_MISS = 0.95
READY_TIMEOUT = 45.0
BALANCE_SHARE_MIN = 0.2
# Of the datagrams, without a proxy. What a proxy loses is a result: its clients wait for it, and
# its CPU time counts for the datagrams that were answered.
LOST_SHARE_MAX = 0.001
ANSWERS = 16
CACHE_FILL_PASSES_MAX = 10
# Of the objects a `cache-fill` load got shortly before its end, how many the cache must still have.
STORED_MIN = 0.9
# The share of the origin's requests an access log must hold, and how long its last lines may take:
# servers write them in blocks.
LOGGED_MIN = 0.999
LOG_FLUSH_MAX_S = 5.0
# A scope's memory by kind (Scope.memory_kinds), and their sum.
KINDS = ("anon", "kernel", "sock", "total")
# The longest a pass may take on a path without delay. caddy is the slowest to fill: its plugin
# searches a list of every key stored so far each time it stores a response.
FILL_TIMEOUT_S = 240


def now() -> str:
    return dt.datetime.now(dt.UTC).isoformat(timespec="seconds")


def git_state(path: Path) -> dict:
    def git(*args: str) -> str:
        return subprocess.run(
            ["git", *args], cwd=path, capture_output=True, text=True, check=False
        ).stdout.strip()

    return {"rev": git("rev-parse", "HEAD") or None, "dirty": bool(git("status", "--porcelain"))}


def _certify(cert: Path, key: Path, subject: str, *more: str) -> None:
    """Makes a P-256 key and its certificate, signed by itself unless `more` names a CA."""
    subprocess.run(
        [
            tool("openssl").exe("openssl"),
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "3650",
            "-subj", subject, *more, "-keyout", str(key), "-out", str(cert),
        ],
        check=True,
        capture_output=True,
    )


@dataclass
class Assets:
    cert: Path
    key: Path
    cert_and_key: Path
    www: Path
    origin_cert: Path
    origin_key: Path

    @classmethod
    def ensure(cls, root: Path) -> "Assets":
        tls = root / "tls"
        www = root / "www"
        tls.mkdir(parents=True, exist_ok=True)
        www.mkdir(parents=True, exist_ok=True)
        cert, key, both = tls / "cert.pem", tls / "key.pem", tls / "cert-and-key.pem"
        if not cert.exists():
            _certify(cert, key, "/CN=bench.test", "-addext", "subjectAltName=DNS:bench.test,DNS:localhost,IP:127.0.0.1")
            both.write_text(cert.read_text() + key.read_text())
        origin_cert, origin_key, ca = tls / "origin-cert.pem", tls / "origin-key.pem", tls / ORIGIN_CA
        if not origin_cert.exists():
            # As names too: httpd and h2o look for an address among the names only.
            addresses = ",".join(f"IP:{host},DNS:{host}" for host in (LOCAL, ADDRESSES["origin", BACK]))
            _certify(ca, tls / "origin-ca-key.pem", "/CN=bench origin CA")
            _certify(origin_cert, origin_key, f"/CN={ORIGIN_NAME}", "-CA", str(ca), "-CAkey", str(tls / "origin-ca-key.pem"),
                     "-addext", "basicConstraints=critical,CA:FALSE", "-addext", f"subjectAltName=DNS:{ORIGIN_NAME},{addresses}")
        for name, size in ((STATIC_FILE, SMALL), (LARGE_FILE, LARGE)):
            page = www / name
            if not page.exists():
                head = b"<!doctype html><title>bench</title><p>"
                page.write_bytes(head + b"x" * (size - len(head)))
        return cls(cert, key, both, www, origin_cert, origin_key)


class Origin:
    def __init__(self, profile: t.Profile, log_dir: Path, assets: Assets, net: Network | None = None, log_targets: Path | None = None):
        self.profile = profile
        self.net = net or Network()
        host = self.net.origin_host
        extra = ["--log-targets", str(log_targets)] if log_targets else []
        self.scope = Scope(
            "origin",
            self.net.argv("origin", [
                tool("origin").exe("bench-origin"), "--listen", f"{host}:{t.ORIGIN_PORT}",
                "--listen", f"{host}:{t.ORIGIN_PORT2}", "--udp", f"{host}:{t.ORIGIN_PORT}",
                "--listen-tls", f"{host}:{t.ORIGIN_TLS_PORT}", "--cert", str(assets.origin_cert), "--key", str(assets.origin_key),
                "--threads", str(len(profile.origin)), *extra,
            ]),
            profile.origin,
            log_dir / f"origin-{profile.name}.log",
        )
        deadline = time.monotonic() + 10
        while True:
            try:
                self.stats()
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.05)

    def stats(self) -> dict:
        return json.loads(self.net.get("origin", f"http://{self.net.origin_host}:{t.ORIGIN_PORT}/__stats"))

    def stop(self) -> None:
        self.scope.stop()


class Session:
    """A results directory plus one never-overwritten JSONL file per session."""

    def __init__(self, root: Path, repo: Path, label: str):
        self.root = root.resolve()
        self.id = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6]
        self.dir = self.root / "sessions" / self.id
        self.dir.mkdir(parents=True)
        self.results = self.dir / "results.jsonl"
        self._out = self.results.open("x")
        self.assets = Assets.ensure(self.root)
        self.repo = repo
        self.bench_git = git_state(repo)
        self.label = label
        self.host = {**describe_host(), "nofile": raise_nofile()}
        (self.dir / "session.json").write_text(
            json.dumps(
                {
                    "id": self.id,
                    "label": label,
                    "started": now(),
                    "bench_git": self.bench_git,
                    "host": self.host,
                    "tools": {n: tl.version for n, tl in tools().items()},
                },
                indent=2,
            )
        )

    def write(self, record: dict) -> None:
        self._out.write(json.dumps(record, sort_keys=True) + "\n")
        self._out.flush()
        os.fsync(self._out.fileno())


def wait_port_free(port: int, timeout: float = 15) -> None:
    deadline = time.monotonic() + timeout
    while True:
        with socket.socket() as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind((t.HOST, port))
                return
            except OSError:
                if time.monotonic() > deadline:
                    raise RuntimeError(f"port {port} is still in use")
                time.sleep(0.2)


def probe_transfer_s(scenario: Scenario, net: Network) -> float:
    """The time the path adds to a probe's 4 requests and responses on one connection."""
    return net.profile.transfer_s(4 * (scenario.request_bytes + scenario.response_bytes))


def probe(
    scenario: Scenario, port_override: int | None, workdir: Path, net: Network | None = None, host: str | None = None
) -> str | None:
    """Return None when 4 requests on the scenario's protocol and path all
    succeed with the expected body size, else a reason. A compressed body has the size its server
    gives it, which Runner.check_answer looks at."""
    net = net or Network()
    host = host or net.server_host
    port = loadgen.port(scenario, port_override)
    if scenario.loadgen == FORWARD_LOAD:
        argv = loadgen.forward_argv(scenario, host, port, 1, 0.1, clients=1, arrivals=100)
        return probe_load(scenario, FORWARD_LOAD, argv, workdir, net)
    if scenario.client_load and scenario.protocol is Protocol.H1:
        argv = loadgen.client_argv(scenario, host, port, tuple(os.sched_getaffinity(0))[:1], 0.1, connections=1)
        return probe_load(scenario, CLIENT_LOAD, argv, workdir, net)
    slow = probe_transfer_s(scenario, net)
    argv = [tool("h2load").exe("h2load"), "-n", "4", "-c", "1", "-T", str(5 + math.ceil(slow)),
            *loadgen.h2load_flags(scenario), *loadgen.h2load_target(scenario, host, port_override)]
    try:
        out = subprocess.run(
            net.argv("client", argv), capture_output=True, text=True, timeout=15 + slow, cwd=workdir
        ).stdout
    except subprocess.TimeoutExpired:
        return "probe timed out"
    if "4 succeeded" not in out or "status codes: 4 2xx" not in out:
        return "probe failed: " + " | ".join(
            line.strip() for line in out.splitlines() if line.startswith(("requests:", "status codes:"))
        )
    data = loadgen._num(r"\((\d+)\) data", out, -1)
    if scenario.encoding:
        return None if data > 0 else "probe got empty bodies"
    if data != 4 * scenario.response_bytes:
        return f"probe body size {data / 4:.0f} != {scenario.response_bytes}"
    return None


def probe_load(scenario: Scenario, name: str, argv: list[str], workdir: Path, net: Network) -> str | None:
    """Return None when the load `argv`, a tenth of a second of one client or of a client every 10 ms,
    gets all it asks for, else a reason."""
    output = workdir / "probe.out"
    with output.open("wb") as f:
        try:
            subprocess.run(net.argv("client", argv), stdout=f, stderr=subprocess.STDOUT, timeout=15, cwd=workdir)
        except subprocess.TimeoutExpired:
            return "probe timed out"
    try:
        result = loadgen.Plan(name, argv, output, None, argv).parse()
    except RuntimeError as e:
        return f"probe failed: {e}"
    if not result.requests or result.errors.total or result.lost:
        return f"probe failed: {result.requests} answered, {result.lost} lost, {result.errors}"
    if result.body_bytes != result.requests * scenario.response_bytes:
        return f"probe body size {result.body_bytes / result.requests:.0f} != {scenario.response_bytes}"
    return None


def read_log(path: Path, lines: float, max_wait_s: float) -> dict:
    """The lines and bytes of an access log, once it has `lines` or after `max_wait_s`."""
    deadline = time.monotonic() + max_wait_s
    found = size = 0
    with path.open("rb") as f:
        while True:
            while block := f.read(1 << 20):
                found += block.count(b"\n")
                size += len(block)
            if found >= lines or time.monotonic() > deadline:
                return {"lines": found, "bytes": size}
            time.sleep(0.1)


def cache_missed(origin_requests: int, requests: int) -> bool:
    """Whether a cache scenario's window reached the origin too often to be a number about the cache."""
    return origin_requests > CACHE_ORIGIN_SHARE_MAX * requests


def wrong_origin_protocol(scenario: Scenario, seen: dict, slack: float = 0) -> bool:
    """Whether the requests the origin has `seen` came over another protocol than the scenario's."""
    want = {"http2_requests": scenario.h2_origin, "tls_requests": scenario.origin_tls}
    return any(abs(seen[k] - (seen["requests"] if all_of_them else 0)) > slack for k, all_of_them in want.items())


def judge_answers(answers: list[dict], page: bytes, encoding: str, stored: bool = True) -> dict:
    """What a server answers in a scenario with an encoding: the size of its compressed body and
    its headers. Raises unless every answer is a 200 that names the encoding and unpacks to the
    origin's `page`, and `stored` answers all have the same size, which the window then holds each
    response to. A server that compresses each response as it arrives may make every one a little
    different."""
    for a in answers:
        headers = {k.lower(): v for k, v in a["headers"]}
        got = headers.get("content-encoding")
        if a["status"] != 200:
            raise RuntimeError(f"answered {a['status']}")
        if got != encoding:
            raise RuntimeError(f"answered with content-encoding {got}, not {encoding}, in {len(a['body'])} bytes")
        try:
            unpacked = gzip.decompress(a["body"])
        except (OSError, EOFError, zlib.error) as e:
            raise RuntimeError(f"answered a body that is not {encoding}: {e}") from None
        if unpacked != page:
            raise RuntimeError(f"answered {len(unpacked)} bytes that are not the origin's {len(page)}")
    sizes = sorted(len(a["body"]) for a in answers)
    if stored and sizes[0] != sizes[-1]:
        raise RuntimeError(f"answered one page in different sizes: {sorted(set(sizes))}")
    return {"body_bytes": sizes[len(sizes) // 2], "headers": answers[-1]["headers"]}


def fill_pass(scenario: Scenario, workdir: Path, net: Network, host: str, first: int = 0) -> None:
    """Request every object of a cache scenario once, over its protocol; raise unless each answer
    is a 2xx of the right size (of any size where the server compresses it)."""
    procs = []
    for i, (argv, requests) in enumerate(loadgen.fill_plans(scenario, workdir, host, first)):
        out = workdir / f"fill-{i}.out"
        with out.open("wb") as f:
            procs.append((subprocess.Popen(net.argv("client", argv), stdout=f, stderr=subprocess.STDOUT,
                                           stdin=subprocess.DEVNULL, cwd=workdir), out, requests))
    longest = max(requests for _, _, requests in procs)
    deadline = time.monotonic() + FILL_TIMEOUT_S + longest * net.profile.transfer_s(scenario.response_bytes)
    try:
        for proc, out, requests in procs:
            proc.wait(max(0.0, deadline - time.monotonic()))
            failure = loadgen.answered(out.read_text(errors="replace"), requests, None if scenario.encoding else scenario.response_bytes)
            if failure is not None:
                raise RuntimeError(f"filling the cache: {failure or 'h2load printed no summary'} (see {out})")
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"filling the cache took over {FILL_TIMEOUT_S + longest * net.profile.transfer_s(scenario.response_bytes):.0f} s") from None
    finally:
        for proc, _, _ in procs:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def wait_quiet(profile: t.Profile, progress=print, max_wait_s: float = QUIET_WAIT_MAX_S) -> dict:
    """Block until the host's task CPU use (everything but steal, irq and
    idle) stays under the profile's quiet_cores_max for a 2 s sample. lab is
    shared; this keeps another job's build or test from landing inside a
    measured window."""
    start = time.monotonic()
    announced = False
    while True:
        a = CpuSnapshot.take()
        time.sleep(2)
        b = CpuSnapshot.take()
        bd = breakdown(a, b, a.cpus.keys())
        busy = (bd["user"] + bd["nice"] + bd["system"]) / (b.at - a.at)
        waited = time.monotonic() - start
        if busy < profile.quiet_cores_max or waited >= max_wait_s:
            return {"busy_cores_before": busy, "waited_s": waited, "gave_up": busy >= profile.quiet_cores_max}
        if not announced:
            progress(f"host busy ({busy:.1f} cores of foreign work); waiting for quiet")
            announced = True
        time.sleep(8)


def wait_ports(net: Network, progress=print, max_wait_s: float = PORTS_WAIT_MAX_S) -> dict:
    """Free the proxy's ports of the connections an earlier run closed, or block until they are. Every
    server reaches the origin from one address, so a server that closed many connections leaves
    the next one few ports or none, and its requests fail with EADDRNOTAVAIL."""
    start = time.monotonic()
    before = held = net.ports_held("proxy", t.ORIGIN_PORTS)
    if held > PORTS_HELD_MAX:
        net.end_closed("proxy", t.ORIGIN_PORTS)
        held = net.ports_held("proxy", t.ORIGIN_PORTS)
    if held > PORTS_HELD_MAX:
        progress(f"closed connections still hold {held} ports; waiting for them")
    while held > PORTS_HELD_MAX and time.monotonic() - start < max_wait_s:
        time.sleep(1)
        held = net.ports_held("proxy", t.ORIGIN_PORTS)
    return {"ports_held_before": before, "ports_held": held, "ports_waited_s": time.monotonic() - start}


def settle(net: Network, profile: t.Profile, progress, max_wait_s: float) -> dict:
    """Block until nothing an earlier run or another process did can move the next run."""
    ports = wait_ports(net, progress, min(PORTS_WAIT_MAX_S, max_wait_s))
    return ports | wait_quiet(profile, progress, max(0.0, max_wait_s - ports["ports_waited_s"]))


@dataclass
class RunSpec:
    server: Server
    scenario: Scenario
    profile: t.Profile
    mode: str
    rate: float | None
    rep: int
    warmup_s: int
    duration_s: int


class Runner:
    def __init__(self, session: Session, net: Network | None = None):
        self.session = session
        self.net = net or Network()
        self.origin: Origin | None = None
        self.quiet: dict | None = None

    def target(self, server: Server) -> str:
        """The address the load goes to: the proxy's, or the origin's for `direct`."""
        return self.net.server_host if server.launches else self.net.origin_host

    def start_server(self, spec: RunSpec, run_dir: Path) -> Scope | None:
        server = spec.server
        if not server.launches:
            return None
        self.net.ports_free("proxy", self.net.server_host, (t.H1_PORT, t.TLS_PORT, t.STATIC_PORT, *t.ADMIN_PORTS))
        ctx = Context(**self._ctx_args(spec, run_dir))
        if ctx.scratch:
            ctx.scratch.mkdir()
        server.write_config(ctx)
        return Scope(
            server.name,
            self.net.argv("proxy", server.argv(ctx)),
            spec.profile.proxy,
            run_dir / "server.log",
            cwd=run_dir,
            env=server.env(ctx),
            scratch=ctx.scratch,
        )

    def _ctx_args(self, spec: RunSpec, run_dir: Path) -> dict:
        a = self.session.assets
        server = spec.server
        config_name = server.template_for(spec.scenario) or server.template or f"{server.name}.conf"
        return dict(
            run_dir=run_dir,
            config=run_dir / config_name,
            workers=spec.profile.workers,
            cpus=t.cpulist(spec.profile.proxy),
            cert=a.cert,
            key=a.key,
            cert_and_key=a.cert_and_key,
            www=a.www,
            pkg=tool(server.tool).path if server.tool else Path("/"),
            scenario=spec.scenario,
            host=self.net.server_host,
            origin_host=self.net.origin_host,
            client_host=self.net.client_host,
        )

    def wait_ready(self, spec: RunSpec, scope: Scope | None, run_dir: Path) -> list[int]:
        """Block until the server answers the scenario's requests and, in a cache scenario, answers
        them from its cache; returns the origin's requests in each pass that filled it."""
        deadline = time.monotonic() + READY_TIMEOUT + probe_transfer_s(spec.scenario, self.net)
        reason = "not probed"
        while time.monotonic() < deadline:
            if scope and not scope.alive():
                raise RuntimeError(f"{spec.server.name} exited during startup: {scope.log}")
            reason = probe(spec.scenario, spec.server.port_override, run_dir, self.net, self.target(spec.server))
            if reason is None:
                break
            time.sleep(0.25)
        else:
            raise RuntimeError(f"{spec.server.name} not ready for {spec.scenario.name}: {reason}")
        if scope:
            scope.check_pinned()
        return self.fill_cache(spec, run_dir) if spec.scenario.cached else []

    def fill_cache(self, spec: RunSpec, run_dir: Path, first: int = 0) -> list[int]:
        """Request every object of the scenario, pass after pass, until a whole pass leaves the
        origin's request count where it was: then every object is in the cache and answered from
        it. Returns the origin's requests in each pass; raises when no pass gets there."""
        assert self.origin
        passes: list[int] = []
        while len(passes) < CACHE_FILL_PASSES_MAX:
            before = self.origin.stats()["requests"]
            fill_pass(spec.scenario, run_dir, self.net, self.target(spec.server), first)
            passes.append(self.origin.stats()["requests"] - before)
            if passes[-1] == 0:
                return passes
            time.sleep(0.5)
        raise RuntimeError(
            f"{spec.server.name} does not cache {spec.scenario.name}: the origin took {passes} requests "
            f"in {len(passes)} passes over {spec.scenario.objects} objects"
        )

    def check_answer(self, spec: RunSpec, run_dir: Path) -> dict | None:
        """In a scenario with an encoding, reads what the server answers (judge_answers); raises when
        it is not the compressed page or a filled cache asked the origin for it."""
        sc, server = spec.scenario, spec.server
        if not sc.encoding:
            return None
        assert self.origin
        page = self.net.get("origin", f"http://{self.net.origin_host}:{t.ORIGIN_PORT}{sc.path}")
        if len(page) != sc.response_bytes:
            raise RuntimeError(f"the origin's page has {len(page)} bytes, not {sc.response_bytes}")
        host = self.target(server)
        argv = [
            tool("python3").exe("python3"), "-m", "harness.fetch", "--connect", host,
            "--host", loadgen.url_host(sc, host), "--port", str(loadgen.port(sc, server.port_override)),
            "--path", sc.path, "--encoding", sc.encoding, "--requests", str(ANSWERS),
            *(["--tls"] if sc.endpoint is not Endpoint.H1 else []),
        ]
        before = self.origin.stats()["requests"]
        p = subprocess.run(self.net.argv("client", argv), capture_output=True, text=True,
                           timeout=60 + self.net.profile.transfer_s(ANSWERS * sc.response_bytes))
        if p.returncode:
            raise RuntimeError(f"reading {server.name}'s answer: {p.stderr.strip()[-500:]}")
        answers = [json.loads(line) for line in p.stdout.splitlines()]
        for a in answers:
            a["body"] = base64.b64decode(a["body"])
        asked = self.origin.stats()["requests"] - before
        if asked and sc.cached:
            raise RuntimeError(f"{server.name} sent {asked} of {ANSWERS} requests for a stored page to the origin")
        try:
            return judge_answers(answers, page, sc.encoding, stored=sc.cached)
        except RuntimeError as e:
            raise RuntimeError(f"{server.name} {e}") from None

    def check_stored(self, spec: RunSpec, run_dir: Path, last_ids: list[int]) -> float:
        """The share of the objects from the end of a `fresh` load that the server answers from its
        cache. Raises when that is under STORED_MIN: a server that stops storing does less than the
        others."""
        assert self.origin
        argv, requests = loadgen.again_plan(spec.scenario, run_dir, self.target(spec.server), last_ids)
        before = self.origin.stats()["requests"]
        out = subprocess.run(self.net.argv("client", argv), capture_output=True, text=True, timeout=60, cwd=run_dir).stdout
        if failure := loadgen.answered(out, requests, spec.scenario.response_bytes):
            raise RuntimeError(f"asking for stored objects again: {failure}")
        stored = 1 - (self.origin.stats()["requests"] - before) / requests
        if stored < STORED_MIN:
            raise RuntimeError(f"{spec.server.name} stored {stored:.0%} of the last responses")
        return stored

    def check_log(self, spec: RunSpec, run_dir: Path, requests: int, cut: int = 0) -> dict:
        """The size of the server's access log, which must hold the `requests` the origin answered
        since the server started, but for the `cut` whose client left before the answer. Raises when
        it does not: a server that leaves lines out does less than the others."""
        path = Path(Context(**self._ctx_args(spec, run_dir)).values()["log"])
        least = LOGGED_MIN * requests - cut
        log = read_log(path, least, LOG_FLUSH_MAX_S)
        if log["lines"] < least:
            raise RuntimeError(f"{spec.server.name} logged {log['lines']} of {requests} requests")
        return log | {"requests": requests}

    def run(self, spec: RunSpec) -> dict:
        run_id = uuid.uuid4().hex[:12]
        run_dir = self.session.dir / "runs" / f"{spec.profile.name}-{spec.scenario.name}-{spec.server.name}-{spec.mode}-r{spec.rep}-{run_id}"
        run_dir.mkdir(parents=True)
        record = {
            "schema": SCHEMA,
            "run_id": run_id,
            "session": self.session.id,
            "label": self.session.label,
            "started": now(),
            "server": spec.server.name,
            "server_version": spec.server.version_for(spec.scenario),
            "experimental": spec.server.experimental_reason(spec.scenario),
            "competitor": spec.server.competitor,
            "scenario": spec.scenario.name,
            "scenario_version": spec.scenario.version,
            "profile": spec.profile.name,
            "path": self.net.profile.as_dict(),
            "mode": spec.mode,
            "rate_target": spec.rate,
            "rep": spec.rep,
            "warmup_s": spec.warmup_s,
            "duration_s": spec.duration_s,
            "cpus": {
                "proxy": spec.profile.proxy,
                "origin": spec.profile.origin,
                "loadgen": spec.profile.loadgen_for(spec.scenario.client_heavy),
            },
            "bench_git": self.session.bench_git,
            "host": self.session.host,
            "loadavg_before": loadavg(),
            "quiet": self.quiet,
            "run_dir": str(run_dir),
        }
        if spec.server.name in upstreamer.OURS:
            b = upstreamer.built()
            record["upstreamer"] = {"rev": b.rev, "dirty": b.dirty, "src": str(b.src)}
        scope = None
        try:
            assert self.origin
            before = self.origin.stats()["requests"]
            scope = self.start_server(spec, run_dir)
            fill = self.wait_ready(spec, scope, run_dir)
            if spec.scenario.cached:
                record["cache_fill_passes"] = fill
            answer = self.check_answer(spec, run_dir)
            if answer:
                record["answer"] = answer
            if spec.scenario.idle:
                record.update(self._measure_idle(spec, scope, run_dir))
            else:
                record.update(self._measure(spec, scope, run_dir, answer))
            if spec.scenario.fresh:
                record["stored_share"] = self.check_stored(spec, run_dir, record["result"]["last_ids"])
            if spec.scenario.logged:
                # The warm-up and the measured window each end with requests in flight.
                record["access_log"] = self.check_log(
                    spec, run_dir, self.origin.stats()["requests"] - before, cut=2 * spec.scenario.in_flight)
            record["status"] = "ok"
        except Exception as e:
            record["status"] = "failed"
            record["failure"] = f"{type(e).__name__}: {e}"
            record["valid"] = False
            record["flags"] = ["failed"]
        finally:
            if scope:
                record.setdefault("proxy", {})["mem_peak_cgroup_bytes"] = scope.memory_peak()
                scope.stop()
        record["ended"] = now()
        self.session.write(record)
        return record

    def _measure(self, spec: RunSpec, scope: Scope | None, run_dir: Path, answer: dict | None = None) -> dict:
        sc, prof = spec.scenario, spec.profile
        port = spec.server.port_override
        lg_cpus = prof.loadgen_for(sc.client_heavy)
        where = dict(net=self.net, host=self.target(spec.server), body_bytes=answer and answer["body_bytes"])
        if spec.warmup_s:
            warm = loadgen.plan(sc, lg_cpus, spec.warmup_s, run_dir, "warmup", spec.rate, port, measured=False, **where)
            run_pinned(warm.command, lg_cpus, warm.output, cwd=run_dir)
        assert self.origin
        main = loadgen.plan(sc, lg_cpus, spec.duration_s, run_dir, "measure", spec.rate, port, **where)

        def read() -> tuple:
            return (self.net.counters(), self.origin.stats(), self.origin.scope.cpu_seconds(),
                    scope.cpu_seconds() if scope else 0.0, CpuSnapshot.take())

        before = [] if sc.opens_first else [read()]
        ready = (loadgen.LOAD_READY, lambda: before.append(read())) if sc.opens_first else None
        scraper = Scraper(spec.server, run_dir, self.net) if Feature.METRICS in sc.features else None
        if scope:
            with MemorySampler(scope) as mem:
                if scraper:
                    scraper.start()
                fin = run_pinned(main.command, lg_cpus, main.output, cwd=run_dir, ready=ready)
        else:
            mem = None
            fin = run_pinned(main.command, lg_cpus, main.output, cwd=run_dir, ready=ready)
        if scraper:
            scraper.stop()
        snap1 = CpuSnapshot.take()
        p_cpu1 = scope.cpu_seconds() if scope else 0.0
        o_cpu1 = self.origin.scope.cpu_seconds()
        o_after = self.origin.stats()
        if not before:
            raise RuntimeError(f"the load ended before it began: {main.output.read_text(errors='replace')[-2000:]}")
        net_before, o_before, o_cpu0, p_cpu0, snap0 = before[0]
        net_window, net_flags = self.net.window(net_before, self.net.counters())
        result = main.parse()
        window = snap1.at - snap0.at

        proxy_cpu = p_cpu1 - p_cpu0
        origin_cpu = o_cpu1 - o_cpu0
        roles = {"proxy": (prof.proxy, proxy_cpu), "origin": (prof.origin, origin_cpu), "loadgen": (lg_cpus, fin.cpu_seconds)}
        usage = {}
        for role, (cpus, cpu_s) in roles.items():
            b = breakdown(snap0, snap1, cpus)
            capacity = window * len(cpus)
            task = b["user"] + b["nice"] + b["system"]
            usage[role] = {
                "cpu_s": cpu_s,
                "util": cpu_s / capacity,
                # Tickless idle accounting can overshoot the window slightly.
                "idle_frac": min(1.0, (b["idle"] + b["iowait"]) / capacity),
                "softirq_frac": (b["softirq"] + b["irq"]) / capacity,
                "steal_frac": b["steal"] / capacity,
                "foreign_frac": max(0.0, task - cpu_s) / capacity,
            }
        everything = breakdown(snap0, snap1, snap0.cpus.keys())
        task_all = everything["user"] + everything["nice"] + everything["system"]
        ours = proxy_cpu + origin_cpu + fin.cpu_seconds
        origin_requests = o_after["requests"] - o_before["requests"]
        out = {
            "result": result.as_dict(),
            "loadgen_exit": fin.returncode,
            "window_s": window,
            "usage": usage,
            "system": {
                "task_cores": task_all / window,
                "softirq_cores": (everything["softirq"] + everything["irq"]) / window,
                "foreign_cores": foreign_cores(snap0, snap1, ours),
                "steal_cores": everything["steal"] / window,
                "loadavg_after": loadavg(),
            },
            "origin": {
                "requests": origin_requests,
                "body_bytes_in": o_after["body_bytes_in"] - o_before["body_bytes_in"],
                "body_bytes_out": o_after["body_bytes_out"] - o_before["body_bytes_out"],
                "http2_requests": o_after["http2_requests"] - o_before["http2_requests"],
                "tls_requests": o_after["tls_requests"] - o_before["tls_requests"],
                "connections": o_after["connections"] - o_before["connections"],
                "connections_peak": o_after["connections_peak"],
                "busiest_thread": max(
                    a - b for a, b in zip(o_after["thread_cpu_us"], o_before["thread_cpu_us"])
                ) / 1e6 / window,
                "requests_by_address": [
                    a - b for a, b in zip(o_after["requests_by_listener"], o_before["requests_by_listener"])
                ],
            },
            "proxy": {
                "pss_peak_bytes": mem.pss_peak if mem else None,
                "mem_current_peak_bytes": mem.current_peak if mem else None,
            },
        }
        if scraper:
            out["metrics_scrapes"] = scraper.summary()
        if net_window is not None:
            out["network"] = net_window
        out["flags"] = flags = sorted(set(self._flags(spec, result, usage, out, fin.returncode)) | set(net_flags))
        out["valid"] = not (INVALID & set(flags))
        return out

    def _flags(self, spec: RunSpec, result: loadgen.LoadResult, usage: dict, out: dict, rc: int) -> list[str]:
        sc = spec.scenario
        flags = []
        if rc != 0:
            flags.append("loadgen_failed")
        if result.errors.total or not spec.server.launches and result.lost_share > LOST_SHARE_MAX:
            flags.append("errors")
        if result.requests == 0:
            flags.append("work_mismatch")
        else:
            per = (result.body_bytes if result.body_bytes is not None else result.bytes) / result.requests
            exact = result.body_bytes is not None
            if sc.encoding:
                off = not exact or result.mismatched
            else:
                off = abs(per - sc.response_bytes) > 0.01 * sc.response_bytes + 1 if exact else per < sc.response_bytes
            if off:
                flags.append("work_mismatch")
        origin_requests = out["origin"]["requests"]
        if sc.cached and not sc.fresh:
            if cache_missed(origin_requests, result.requests):
                flags.append("cache_missed")
        elif sc.proxied:
            slack = sc.in_flight * 2 + 0.01 * result.requests + result.lost
            if abs(origin_requests - result.requests) > slack:
                flags.append("work_mismatch")
            if sc.request_bytes and out["origin"]["body_bytes_in"] < result.requests * sc.request_bytes * 0.99:
                flags.append("work_mismatch")
            if wrong_origin_protocol(sc, out["origin"], slack):
                flags.append("work_mismatch")
        elif origin_requests > 10:
            flags.append("work_mismatch")
        if sc.balanced and origin_requests:
            if min(out["origin"]["requests_by_address"]) < BALANCE_SHARE_MIN * origin_requests:
                flags.append("work_mismatch")
        if "metrics_scrapes" in out:
            m = out["metrics_scrapes"]
            if m["failed"] or m["ok"] < spec.duration_s // METRICS_SCRAPE_S:
                flags.append("work_mismatch")
        if usage["loadgen"]["idle_frac"] < LOADGEN_IDLE_MIN and spec.mode == "closed":
            flags.append("loadgen_saturated")
        if usage["origin"]["idle_frac"] < ORIGIN_IDLE_MIN or out["origin"]["busiest_thread"] > 1 - ORIGIN_IDLE_MIN:
            flags.append("origin_saturated")
        if out["system"]["foreign_cores"] > spec.profile.foreign_cores_max:
            flags.append("foreign_load")
        if spec.server.launches:
            if spec.mode == "closed" and not sc.arrivals and usage["proxy"]["idle_frac"] > PROXY_IDLE_MAX:
                flags.append("proxy_below_saturation")
            if spec.mode == "closed" and usage["proxy"]["foreign_frac"] > PROXY_FOREIGN_MAX:
                flags.append("foreign_load")
            if usage["proxy"]["steal_frac"] > PROXY_STEAL_MAX:
                flags.append("steal")
        if spec.rate and result.rps < RATE_MISS * spec.rate:
            flags.append("rate_missed")
        return sorted(set(flags))

    def _measure_idle(self, spec: RunSpec, scope: Scope | None, run_dir: Path) -> dict:
        sc, prof = spec.scenario, spec.profile
        assert scope and self.origin
        time.sleep(1)

        def memory() -> dict:
            kinds = scope.memory_kinds()
            return {"pss": scope.pss(), "cgroup": scope.memory_current(), "total": sum(kinds.values()), **kinds}

        base = memory()
        o_before = self.origin.stats()
        lg_cpus = prof.loadgen_for(sc.client_heavy)
        main = loadgen.plan(sc, lg_cpus, 0, run_dir, "measure", None, spec.server.port_override,
                            net=self.net, host=self.target(spec.server))
        box: dict = {}
        th = threading.Thread(target=lambda: box.update(fin=run_pinned(main.command, lg_cpus, main.output, cwd=run_dir)))
        th.start()
        while th.is_alive() and not (main.output.exists() and "BENCH_IDLE_READY" in main.output.read_text(errors="replace")):
            time.sleep(0.1)
        time.sleep(2)
        samples = []
        for _ in range(3):
            samples.append(memory())
            time.sleep(0.5)
        connected = self.origin.stats()["requests"] - o_before["requests"]
        th.join()
        fin = box["fin"]
        result = main.parse()
        held = max(samples, key=lambda s: s["total" if sc.with_kernel_memory else "pss"])
        idle = {
            "connections_target": sc.connections,
            "connections_reached_origin": connected,
            "pss_before_bytes": base["pss"],
            "pss_bytes": held["pss"],
            "cgroup_before_bytes": base["cgroup"],
            "cgroup_bytes": held["cgroup"],
            **{f"{kind}_before_bytes": base[kind] for kind in KINDS},
            **{f"{kind}_bytes": held[kind] for kind in KINDS},
            **{f"{kind}_per_conn_bytes": (held[kind] - base[kind]) / sc.connections for kind in ("pss", "cgroup", *KINDS)},
        }
        flags = []
        if result.requests < sc.connections or connected < sc.connections:
            flags.append("work_mismatch")
        if result.errors.total:
            flags.append("errors")
        if fin.returncode:
            flags.append("loadgen_failed")
        return {
            "result": result.as_dict(),
            "idle": idle,
            "flags": flags,
            "valid": not flags,
            "usage": {"loadgen": {"cpu_s": fin.cpu_seconds, "util": fin.cpu_seconds / (fin.wall_seconds * len(lg_cpus))}},
        }


class Scraper:
    """Scrapes the server's metrics endpoint every METRICS_SCRAPE_S seconds from the harness's
    CPUs while the load runs, as a Prometheus server would; the first scrape is immediate.
    Every response must be a 200 with a body."""

    def __init__(self, server: Server, run_dir: Path, net: Network | None = None):
        self.net = net or Network()
        self.url = f"http://{self.net.server_host}:{t.ADMIN_PORTS[0]}{server.metrics_path}"
        self.log = run_dir / "scrapes.log"
        self.ok = 0
        self.failed = 0
        self.bytes = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join()

    def _run(self) -> None:
        with self.log.open("w") as log:
            while True:
                started = time.monotonic()
                try:
                    body = self.net.get("proxy", self.url)
                    good = bool(body)
                    self.bytes += len(body)
                    log.write(f"{now()} 200 {len(body)}\n")
                except OSError as e:
                    good = False
                    log.write(f"{now()} error {e}\n")
                if good:
                    self.ok += 1
                else:
                    self.failed += 1
                if self._stop.wait(max(0.0, METRICS_SCRAPE_S - (time.monotonic() - started))):
                    return

    def summary(self) -> dict:
        return {"url": self.url, "ok": self.ok, "failed": self.failed, "bytes": self.bytes}


_AFFINITY = os.sched_getaffinity(0)


def pin_harness(profile: t.Profile) -> None:
    """Pin this process (and the threads it starts later) to the profile's
    harness CPUs, so its sampling never runs on the proxy's vCPUs."""
    os.sched_setaffinity(0, profile.harness or _AFFINITY)


def rate_key(profile: str, path: str) -> str:
    """Where open-loop rates are stored: by CPU profile, qualified by the path profile unless it
    is loopback, so a rates file from before paths existed still reads the same."""
    return profile if path == LOOPBACK.name else f"{profile}@{path}"


def rotate(items: list, k: int) -> list:
    if not items:
        return items
    k %= len(items)
    return items[k:] + items[:k]


def matrix(
    session: Session,
    profiles: list[t.Profile],
    scenarios: list[Scenario],
    servers: list[Server],
    reps: int,
    mode: str,
    warmup_s: int,
    duration_s: int,
    rates: dict | None = None,
    progress=print,
    retries: int = 2,
    quiet_wait_s: float = QUIET_WAIT_MAX_S,
    path: PathProfile = LOOPBACK,
    skip=None,
    gate=None,
) -> list[dict]:
    """Interleave servers round-robin within each scenario, rotating the order
    every repetition, so drift and warm caches favour no server. Runs the host
    or the emulated network disturbed (NOISE and NETWORK flags) or that failed are
    re-queued at the end of their profile, up to `retries` more times; every attempt
    stays in the JSONL. Every run crosses the network `path` describes.

    `skip(profile, rep, scenario, server)` leaves out runs an earlier session already
    did. `gate` (schedule.Gate) starts a run only if it can end by the deadline; once
    one cannot, the matrix stops and returns what it ran."""
    net = open_network(path, session.dir / f"network-{path.name}.log", t.shared_loadgen(profiles))
    runner = Runner(session, net)
    records = []
    by_profile: dict[str, list] = {}
    for profile in profiles:
        items = by_profile.setdefault(profile.name, [])
        for rep in range(reps):
            for sc in scenarios:
                if mode == "open" and not sc.open_loop:
                    continue
                eligible = [s for s in servers if s.runs(sc)]
                for server in rotate(eligible, rep):
                    if skip and skip(profile, rep, sc, server):
                        continue
                    items.append((profile, rep, sc, server))
    total = sum(len(v) for v in by_profile.values())
    done = 0
    if not total:
        net.close()
        return records
    try:
        for profile in profiles:
            if gate and gate.closed:
                break
            if not by_profile[profile.name]:
                continue
            if runner.origin:
                runner.origin.stop()
            pin_harness(profile)
            net.ports_free("origin", net.origin_host, t.ORIGIN_PORTS)
            runner.origin = Origin(profile, session.dir, session.assets, net)
            queue = by_profile[profile.name]
            for attempt in range(retries + 1):
                again = []
                for item in queue:
                    _, rep, sc, server = item
                    rate = None
                    if mode == "open":
                        rate = (rates or {}).get(rate_key(profile.name, path.name), {}).get(sc.name)
                        if not rate:
                            progress(f"skip {sc.name}/{profile.name}: no open-loop rate stored")
                            continue
                    need = IDLE_RUN_S if sc.idle else micro_s(warmup_s, duration_s, sc.cached)
                    if gate and not gate.allows(need):
                        progress(f"deadline: {sc.name} {server.name} rep{rep} and the runs after it do not fit")
                        break
                    runner.quiet = settle(net, profile, progress, gate.quiet_wait(need, quiet_wait_s) if gate else quiet_wait_s)
                    if gate and not gate.allows(need):
                        break
                    rec = runner.run(RunSpec(server, sc, profile, mode, rate, rep, warmup_s, duration_s))
                    rec_retry = rec["status"] != "ok" or bool((NOISE | NETWORK) & set(rec.get("flags", [])))
                    records.append(rec)
                    if attempt == 0:
                        done += 1
                    res = rec.get("result", {})
                    where = profile.name if path is LOOPBACK else f"{profile.name}@{path.name}"
                    progress(
                        f"[{done}/{total}{f' retry {attempt}' if attempt else ''}] {where} {sc.name} {server.name} rep{rep} {mode}: "
                        f"{rec['status']} rps={res.get('rps', 0):.0f} p99={(res.get('latency') or {}).get('p99_ms')} "
                        f"flags={','.join(rec.get('flags', []))}"
                        + (f" {rec.get('failure')}" if rec["status"] != "ok" else "")
                    )
                    if rec_retry:
                        again.append(item)
                queue = again
                if not queue or (gate and gate.closed):
                    break
    finally:
        if runner.origin:
            runner.origin.stop()
        net.close()
    return records
