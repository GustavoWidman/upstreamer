"""Load generator adapters. Each turns a scenario into a command line and parses
that tool's output into one LoadResult shape.

HTTP/1.1 runs on wrk (closed loop) and wrk2 (open loop, latency corrected for
coordinated omission); HTTP/2 and HTTP/3 run on h2load, which has no
percentile output, so its per-request log feeds the percentiles. A scenario
may name another tool: oha for full-handshake load, where its rustls client
is far cheaper than wrk's OpenSSL client.
"""

import math
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .network import Network
from .scenarios import CACHE_SKEW, CLIENT_KEYS, Endpoint, Protocol, Scenario, cache_path, client_key
from .tools import tool
from .topology import H1_PORT, HOST, STATIC_PORT, TLS_PORT

# Every TLS client sends this SNI and names the same host in its requests, as real clients do;
# the certificate covers it. A server may refuse a request for a host its certificate does not name.
# On loopback wrk falls back from ::1 to 127.0.0.1; on a namespaced path the name resolves to
# nothing the client's namespace reaches, so wrk's script and the --connect-to of oha and h2load
# send them to the proxy's address.
SNI = "localhost"
IDLE_HOLD_S = 10
# How many requests a wrk thread draws before it starts its sequence of objects again.
OBJECT_DRAWS = 1 << 17
# Connections that fill a cache, each with its share of the objects.
FILL_CLIENTS = 16


def port(scenario: Scenario, port_override: int | None = None) -> int:
    if port_override:
        return port_override
    return {Endpoint.H1: H1_PORT, Endpoint.TLS: TLS_PORT, Endpoint.STATIC: STATIC_PORT}[scenario.endpoint]


def url(scenario: Scenario, port_override: int | None = None, host: str = HOST) -> str:
    scheme = "http" if scenario.endpoint is Endpoint.H1 else "https"
    return f"{scheme}://{host}:{port(scenario, port_override)}{scenario.path}"


def url_host(scenario: Scenario, host: str) -> str:
    """The host the scenario's load names in its URLs, and so in every Host header and
    :authority: the SNI over TLS, else the address."""
    return host if scenario.endpoint is Endpoint.H1 else SNI


def h2load_flags(scenario: Scenario) -> list[str]:
    flags = []
    if scenario.endpoint is not Endpoint.H1:
        flags.append(f"--sni={SNI}")
    if scenario.protocol is Protocol.H1:
        flags.append("--h1")
    elif scenario.protocol is Protocol.H3:
        flags.append("--alpn-list=h3")
    if scenario.key_header:
        # h2load sends fixed headers: the run has one client key.
        flags += ["-H", f"{scenario.key_header}: {client_key(scenario.key_header, 0)}"]
    return flags


def h2load_target(scenario: Scenario, host: str = HOST, port_override: int | None = None) -> list[str]:
    """h2load's arguments for requests like the load's, sent to `host`."""
    named = url_host(scenario, host)
    target = url(scenario, port_override, named)
    return [target] if named == host else [f"--connect-to={host}:{port(scenario, port_override)}", target]


@dataclass
class Latency:
    p50_ms: float | None = None
    p99_ms: float | None = None
    p999_ms: float | None = None
    max_ms: float | None = None
    mean_ms: float | None = None


@dataclass
class Errors:
    connect: int = 0
    read: int = 0
    write: int = 0
    timeout: int = 0
    non_2xx: int = 0
    stream: int = 0

    @property
    def total(self) -> int:
        return self.connect + self.read + self.write + self.timeout + self.non_2xx + self.stream


@dataclass
class LoadResult:
    tool: str
    version: str
    argv: list[str]
    requests: int
    duration_s: float
    bytes: int
    body_bytes: int | None
    latency: Latency
    errors: Errors
    notes: list[str] = field(default_factory=list)

    @property
    def rps(self) -> float:
        return self.requests / self.duration_s if self.duration_s else 0.0

    def as_dict(self) -> dict:
        d = asdict(self)
        d["rps"] = self.rps
        d["bytes_per_s"] = self.bytes / self.duration_s if self.duration_s else 0.0
        d["errors"]["total"] = self.errors.total
        return d


@dataclass(frozen=True)
class Plan:
    """One load generator invocation: what to run and how to read its output. `command` is
    `argv` moved into the client's network namespace, the one to execute."""

    tool: str
    argv: list[str]
    output: Path
    log: Path | None
    command: list[str]

    def parse(self) -> LoadResult:
        text = self.output.read_text(errors="replace")
        if self.tool in ("wrk", "wrk2"):
            return _parse_wrk(self, text)
        if self.tool == "idle_client":
            return _parse_idle(self, text)
        if self.tool == "oha":
            return _parse_oha(self, text)
        return _parse_h2load(self, text)


def _wrk_script(scenario: Scenario, path: Path, connect: tuple[str, int] | None = None) -> Path:
    lines = [f'wrk.method = "{scenario.method}"']
    if connect:
        # wrk resolves the URL's host and keeps the addresses it can connect to; this sends
        # every thread to the proxy's address while SNI and Host still name the URL's host.
        lines.append(
            f"""
function wrk.resolve(host, service)
  wrk.addrs = wrk.lookup("{connect[0]}", "{connect[1]}")
end
"""
        )
    if scenario.request_bytes:
        lines.append(f'wrk.body = string.rep("x", {scenario.request_bytes})')
        lines.append('wrk.headers["Content-Type"] = "application/octet-stream"')
    if scenario.close_per_request:
        lines.append('wrk.headers["Connection"] = "close"')
    if scenario.key_header:
        # Every request carries the next of CLIENT_KEYS client keys, each wrk thread starting
        # at its own offset. The requests are formatted once, in init; request() only picks one.
        keys = ", ".join(f'"{client_key(scenario.key_header, k)}"' for k in range(CLIENT_KEYS))
        lines.append(
            f"""
local keys = {{{keys}}}
local requests = {{}}
local next_key = 0
local threads = 0
setup = function(thread)
  thread:set("offset", threads * 257)
  threads = threads + 1
end
init = function(args)
  for i, key in ipairs(keys) do
    wrk.headers["{scenario.key_header}"] = key
    requests[i] = wrk.format()
  end
  next_key = offset or 0
end
request = function()
  next_key = next_key % #requests + 1
  return requests[next_key]
end
"""
        )
    if scenario.objects > 1:
        # Each thread draws its own fixed sequence of objects up front, object k with weight
        # k^-CACHE_SKEW, and request() only walks it.
        lines.append(
            f"""
local requests = {{}}
local order = {{}}
local at = 0
local threads = 0
setup = function(thread)
  thread:set("seed", threads + 1)
  threads = threads + 1
end
init = function(args)
  local cdf, total = {{}}, 0
  for k = 1, {scenario.objects} do
    requests[k] = wrk.format(nil, "/cache/" .. (k - 1) .. "/{scenario.response_bytes}")
    total = total + k ^ -{CACHE_SKEW}
    cdf[k] = total
  end
  math.randomseed(seed)
  for i = 1, {OBJECT_DRAWS} do
    local u, lo, hi = math.random() * total, 1, {scenario.objects}
    while lo < hi do
      local mid = math.floor((lo + hi) / 2)
      if cdf[mid] < u then lo = mid + 1 else hi = mid end
    end
    order[i] = lo
  end
end
request = function()
  at = at % #order + 1
  return requests[order[at]]
end
"""
        )
    lines.append(
        """
done = function(summary, latency, requests)
  local e = summary.errors
  io.write(string.format(
    "BENCH_RESULT requests=%d duration_us=%d bytes=%d connect=%d read=%d write=%d status=%d timeout=%d p50=%d p99=%d p999=%d max=%d mean=%.3f\\n",
    summary.requests, summary.duration, summary.bytes,
    e.connect, e.read, e.write, e.status, e.timeout,
    latency:percentile(50), latency:percentile(99), latency:percentile(99.9),
    latency.max, latency.mean))
end
"""
    )
    path.write_text("\n".join(lines))
    return path


def plan(
    scenario: Scenario,
    cpus: tuple[int, ...],
    duration_s: int,
    workdir: Path,
    tag: str,
    rate: float | None = None,
    port_override: int | None = None,
    net: Network | None = None,
    host: str | None = None,
) -> Plan:
    """Build the load generator command for one window of `duration_s`, run from the
    client's side of `net` (loopback by default) against `host` (default the proxy's address).

    `rate` (requests per second, total) switches to open loop.
    """
    net = net or Network()
    host = host or net.server_host
    threads = max(1, min(len(cpus), scenario.connections))
    output = workdir / f"{tag}.out"
    target_port = port(scenario, port_override)

    def made(name: str, argv: list[str], log: Path | None = None) -> Plan:
        return Plan(name, argv, output, log, net.argv("client", argv))

    if scenario.idle:
        argv = [
            tool("python3").exe("python3"), "-m", "harness.idle_client",
            "--host", host, "--port", str(target_port), "--sni", SNI,
            "--path", scenario.path, "--connections", str(scenario.connections),
            "--hold", str(IDLE_HOLD_S),
        ]
        return made("idle_client", argv)
    if scenario.loadgen == "oha":
        argv = [
            tool("oha").exe("oha"), "-z", f"{duration_s}s", "-c", str(scenario.connections),
            "--insecure", "--ipv4", "--no-tui", "--output-format", "json", "--redirect", "0",
        ]
        if scenario.close_per_request:
            argv.append("--disable-keepalive")
        if scenario.method != "GET" or scenario.request_bytes:
            raise ValueError(f"oha adapter does not implement scenario {scenario.name}")
        if rate:
            argv += ["-q", str(max(1, round(rate))), "--latency-correction"]
        if scenario.endpoint is not Endpoint.H1 and net.namespaced:
            argv += ["--connect-to", f"{SNI}:{target_port}:{host}:{target_port}"]
        target = url(scenario, port_override, url_host(scenario, host))
        return made("oha", [*argv, target])
    if scenario.protocol is Protocol.H1:
        named = scenario.endpoint is not Endpoint.H1
        target = url(scenario, port_override, url_host(scenario, host))
        name = "wrk2" if rate else "wrk"
        connect = (host, target_port) if named and net.namespaced else None
        script = _wrk_script(scenario, workdir / f"{tag}.lua", connect)
        argv = [
            tool(name).exe(name),
            "-t",
            str(threads),
            "-c",
            str(scenario.connections),
            "-d",
            f"{duration_s}s",
            "--timeout",
            "10s",
            "-s",
            str(script),
        ]
        if rate:
            argv += ["-R", str(max(1, round(rate)))]
        return made(name, [*argv, target])

    if scenario.request_bytes or scenario.close_per_request:
        raise ValueError(f"h2load adapter does not implement scenario {scenario.name}")
    log = workdir / f"{tag}.reqlog"
    argv = [
        tool("h2load").exe("h2load"),
        "-t",
        str(threads),
        "-c",
        str(scenario.connections),
        "-m",
        str(scenario.streams),
        "-D",
        str(duration_s),
        f"--log-file={log}",
        *h2load_flags(scenario),
    ]
    if rate:
        argv.append(f"--rps={rate / scenario.connections:.3f}")
    return made("h2load", [*argv, *h2load_target(scenario, host, port_override)], log)


def fill_plans(scenario: Scenario, workdir: Path, host: str, first: int = 0) -> list[tuple[list[str], int]]:
    """h2load commands that together request every object of a cache scenario once, ids from
    `first` up, each with its number of requests. The URLs are the load's own, host included, because the host is part of
    a cache's key."""
    clients = min(FILL_CLIENTS, scenario.objects)
    origin = url(scenario, host=url_host(scenario, host)).removesuffix(scenario.path)
    plans = []
    for client in range(clients):
        ids = range(first + client, first + scenario.objects, clients)
        urls = [f"{origin}{cache_path(k, scenario.response_bytes)}\n" for k in ids]
        listing = workdir / f"objects-{client}.txt"
        listing.write_text("".join(urls))
        argv = [
            tool("h2load").exe("h2load"), "-t", "1", "-c", "1", "-m", "1", "-n", str(len(urls)),
            *h2load_flags(scenario), f"--connect-to={host}:{port(scenario)}", "-i", str(listing),
        ]
        plans.append((argv, len(urls)))
    return plans


def answered(text: str, requests: int, response_bytes: int) -> str | None:
    """None when h2load's output says all `requests` got a 2xx with a body of `response_bytes`,
    else what it says."""
    if f" {requests} succeeded" not in text or f"status codes: {requests} 2xx" not in text:
        return " | ".join(line.strip() for line in text.splitlines() if line.startswith(("requests:", "status codes:")))
    data = _num(r"\((\d+)\) data", text, -1)
    if data != requests * response_bytes:
        return f"body size {data / requests:.0f} != {response_bytes}"
    return None


def _parse_wrk(p: Plan, text: str) -> LoadResult:
    m = re.search(r"BENCH_RESULT (.*)", text)
    if not m:
        raise RuntimeError(f"{p.tool} printed no result:\n{text[-2000:]}")
    v = {k: float(x) for k, x in (kv.split("=") for kv in m.group(1).split())}
    notes = []
    if p.tool == "wrk2":
        notes.append("latency corrected for coordinated omission by wrk2")
    return LoadResult(
        tool=p.tool,
        version=tool(p.tool).version,
        argv=p.argv,
        requests=int(v["requests"]),
        duration_s=v["duration_us"] / 1e6,
        bytes=int(v["bytes"]),
        body_bytes=None,
        latency=Latency(
            p50_ms=v["p50"] / 1e3,
            p99_ms=v["p99"] / 1e3,
            p999_ms=v["p999"] / 1e3,
            max_ms=v["max"] / 1e3,
            mean_ms=v["mean"] / 1e3,
        ),
        # wrk counts status >= 400 as status errors; 3xx would pass, so the
        # runner also checks bytes per response and the origin's request count.
        errors=Errors(
            connect=int(v["connect"]),
            read=int(v["read"]),
            write=int(v["write"]),
            timeout=int(v["timeout"]),
            non_2xx=int(v["status"]),
        ),
        notes=notes,
    )


def _num(pattern: str, text: str, default: float | None = None) -> float:
    m = re.search(pattern, text)
    if not m:
        if default is not None:
            return default
        raise RuntimeError(f"h2load output lacks /{pattern}/:\n{text[-2000:]}")
    return float(m.group(1))


def _percentile(sorted_values: list[int], q: float) -> float:
    if not sorted_values:
        return float("nan")
    i = max(0, math.ceil(q * len(sorted_values)) - 1)
    return float(sorted_values[i])


def _log_latency(log: Path) -> tuple[Latency, int]:
    durations: list[int] = []
    non_2xx = 0
    with log.open("rb") as f:
        for line in f:
            parts = line.split(b"\t")
            if len(parts) < 3:
                continue
            status = int(parts[1])
            if not 200 <= status < 300:
                non_2xx += 1
            durations.append(int(parts[2]))
    durations.sort()
    if not durations:
        return Latency(), non_2xx
    return (
        Latency(
            p50_ms=_percentile(durations, 0.50) / 1e3,
            p99_ms=_percentile(durations, 0.99) / 1e3,
            p999_ms=_percentile(durations, 0.999) / 1e3,
            max_ms=durations[-1] / 1e3,
            mean_ms=sum(durations) / len(durations) / 1e3,
        ),
        non_2xx,
    )


def _parse_h2load(p: Plan, text: str) -> LoadResult:
    total = int(_num(r"requests: (\d+) total", text))
    done = int(_num(r"(\d+) done", text))
    errored = int(_num(r"(\d+) errored", text))
    timeout = int(_num(r"(\d+) timeout", text))
    s3 = int(_num(r"(\d+) 3xx", text))
    s4 = int(_num(r"(\d+) 4xx", text))
    s5 = int(_num(r"(\d+) 5xx", text))
    s2 = int(_num(r"status codes: (\d+) 2xx", text))
    duration = _num(r"finished in ([\d.]+)s", text)
    traffic = int(_num(r"traffic: .*?\((\d+)\) total", text))
    data = int(_num(r"\((\d+)\) data", text))
    latency, log_non_2xx = (Latency(), 0)
    notes = []
    if p.log and p.log.exists():
        latency, log_non_2xx = _log_latency(p.log)
        p.log.unlink()
        if "--rps" in " ".join(p.argv):
            notes.append("h2load does not correct latency for coordinated omission")
    connect_failed = 0
    m = re.search(r"(\d+) connections? failed", text)
    if m:
        connect_failed = int(m.group(1))
    return LoadResult(
        tool="h2load",
        version=tool("h2load").version,
        argv=p.argv,
        requests=s2,
        duration_s=duration,
        bytes=traffic,
        body_bytes=data,
        latency=latency,
        errors=Errors(
            connect=connect_failed,
            timeout=timeout,
            non_2xx=max(s3 + s4 + s5, log_non_2xx),
            stream=errored,
        ),
        notes=notes + [f"h2load done={done} of total={total}"],
    )


def _parse_idle(p: Plan, text: str) -> LoadResult:
    import json

    m = re.search(r"BENCH_IDLE_RESULT (.*)", text)
    if not m:
        raise RuntimeError(f"idle client printed no result:\n{text[-2000:]}")
    r = json.loads(m.group(1))
    statuses = {int(k): v for k, v in r["statuses"].items()}
    ok = statuses.get(200, 0)
    return LoadResult(
        tool="idle_client",
        version="harness",
        argv=p.argv,
        requests=ok,
        duration_s=r["open_seconds"] + r["hold_seconds"],
        bytes=0,
        body_bytes=None,
        latency=Latency(),
        errors=Errors(
            connect=sum(r["errors"].values()),
            non_2xx=sum(v for k, v in statuses.items() if k != 200),
            read=max(0, r["opened"] - r["alive_after_hold"]),
        ),
        notes=[f"opened {r['opened']} in {r['open_seconds']:.1f}s; {r['alive_after_hold']} answered again after {r['hold_seconds']}s idle"],
    )


def _parse_oha(p: Plan, text: str) -> LoadResult:
    import json

    start, end = text.find("{"), text.rfind("}")
    if start < 0:
        raise RuntimeError(f"oha printed no JSON:\n{text[-2000:]}")
    d = json.loads(text[start : end + 1])
    statuses = {int(k): v for k, v in (d.get("statusCodeDistribution") or {}).items()}
    ok = sum(v for k, v in statuses.items() if 200 <= k < 300)
    errors = Errors(non_2xx=sum(v for k, v in statuses.items() if not 200 <= k < 300))
    for kind, n in (d.get("errorDistribution") or {}).items():
        # Requests still in flight when the window closes are cut, not failed.
        if kind == "aborted due to deadline":
            continue
        low = kind.lower()
        if "timeout" in low or "timed out" in low:
            errors.timeout += n
        elif "connect" in low:
            errors.connect += n
        else:
            errors.read += n
    pct = d.get("latencyPercentiles") or {}
    s = d["summary"]
    ms = lambda v: None if v is None else v * 1e3  # noqa: E731
    notes = [f"oha errors: {d.get('errorDistribution')}"]
    if "--latency-correction" in p.argv:
        notes.append("latency corrected for coordinated omission by oha")
    return LoadResult(
        tool="oha",
        version=tool("oha").version,
        argv=p.argv,
        requests=ok,
        duration_s=s["total"],
        bytes=s.get("totalData") or 0,
        body_bytes=s.get("totalData") or 0,
        latency=Latency(
            p50_ms=ms(pct.get("p50")),
            p99_ms=ms(pct.get("p99")),
            p999_ms=ms(pct.get("p99.9")),
            max_ms=ms(s.get("slowest")),
            mean_ms=ms(s.get("average")),
        ),
        errors=errors,
        notes=notes,
    )
