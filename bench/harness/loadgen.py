"""Load generator adapters. Each turns a scenario into a command line and parses
that tool's output into one LoadResult shape.

HTTP/1.1 runs on wrk (closed loop) and wrk2 (open loop, latency corrected for
coordinated omission); HTTP/2 and HTTP/3 run on h2load, whose percentiles
come from the request times it samples. Its --log-file is not for load: every
thread writes a line per request to one file, and the lock on that file caps
the whole client. A scenario may name another tool: oha for full-handshake
load, where its rustls client is far cheaper than wrk's OpenSSL client, and
bench-forward (bench/origin) for datagrams and for connections that carry one answer.
"""

import json
import math
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .network import Network
from .scenarios import CACHE_SKEW, CLIENT_KEYS, CLIENT_LOAD, FORWARD_LOAD, Endpoint, Forward, Protocol, Scenario, client_key
from .tools import tool
from .topology import H1_PORT, HOST, STATIC_PORT, TLS_PORT

# Every TLS client sends this SNI and names the same host in its requests, as real clients do;
# the certificate covers it. A server may refuse a request for a host its certificate does not name.
# On loopback wrk falls back from ::1 to 127.0.0.1; on a namespaced path the name resolves to
# nothing the client's namespace reaches, so wrk's script and the --connect-to of oha and h2load
# send them to the proxy's address.
SNI = "localhost"
# The harness's own holds idle connections over HTTP/1.1 and the forwards; bench-client all others.
IDLE_CLIENT = "idle_client"
IDLE_HOLD_S = 10
# What bench-client says when its connections are open.
LOAD_READY = "BENCH_LOAD_READY"
# How many idle connections open at once where a burst could overflow a proxy's socket: first datagrams, or
# connections that each need one more to the origin.
IDLE_OPENING_FEW = 64
OBJECT_DRAWS = 1 << 17
# Where the ids of a load that never asks twice begin, for a warm-up and for a window, and how many
# each of its threads has.
FRESH_IDS = {False: 1_000_000_000_000, True: 2_000_000_000_000}
IDS_PER_THREAD = 1_000_000_000
FILL_CLIENTS = 16
AGAIN = 64
# In percent of the size. Uncompressed the page is over four times as large.
COMPRESSED_SLACK = 5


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
    if scenario.encoding:
        flags += ["-H", f"accept-encoding: {scenario.encoding}"]
    if scenario.key_header:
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
    mismatched: int = 0
    last_ids: list[int] = field(default_factory=list)
    lost: int = 0
    notes: list[str] = field(default_factory=list)

    @property
    def lost_share(self) -> float:
        return self.lost / max(1, self.requests + self.lost)

    @property
    def rps(self) -> float:
        return self.requests / self.duration_s if self.duration_s else 0.0

    def as_dict(self) -> dict:
        d = asdict(self)
        d["rps"] = self.rps
        d["bytes_per_s"] = self.bytes / self.duration_s if self.duration_s else 0.0
        d["errors"]["total"] = self.errors.total
        d["lost_share"] = self.lost_share
        return d


@dataclass(frozen=True)
class Plan:
    """One load generator invocation: what to run and how to read its output. `result` is the
    file h2load writes its numbers to once the load is over. `command` is `argv` moved into the
    client's network namespace, the one to execute."""

    tool: str
    argv: list[str]
    output: Path
    result: Path | None
    command: list[str]

    def parse(self) -> LoadResult:
        text = self.output.read_text(errors="replace")
        if self.tool in ("wrk", "wrk2"):
            return _parse_wrk(self, text)
        if self.tool == CLIENT_LOAD and self.argv[1] == "load":
            return _parse_client(self, text)
        if self.tool in (IDLE_CLIENT, CLIENT_LOAD):
            return _parse_idle(self, text)
        if self.tool == "oha":
            return _parse_oha(self, text)
        if self.tool == FORWARD_LOAD:
            return _parse_forward(self, text)
        return _parse_h2load(self, text)


def body_range(scenario: Scenario, body_bytes: int) -> tuple[int, int]:
    """The smallest and the largest body a compressed response may have where the checked one had
    `body_bytes`: a stored one that very size, one compressed as it arrives a little more or less."""
    slack = 0 if scenario.cached else body_bytes * COMPRESSED_SLACK // 100
    return body_bytes - slack, body_bytes + slack


def _wrk_script(
    scenario: Scenario, path: Path, connect: tuple[str, int] | None = None, body_bytes: int | None = None,
    first_id: int = 0,
) -> Path:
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
    if scenario.fresh:
        # Each thread counts through ids of its own, and says at the end how far it got.
        lines.append(
            f"""
local threads = {{}}
setup = function(thread)
  thread:set("at", {first_id} + #threads * {IDS_PER_THREAD})
  table.insert(threads, thread)
end
local head, tail
init = function(args)
  head, tail = wrk.format(nil, "/cache/@/{scenario.response_bytes}"):match("^(.-)@(.*)$")
end
request = function()
  at = at + 1
  return head .. string.format("%d", at) .. tail
end
checked = function()
  for _, thread in ipairs(threads) do
    io.write(string.format("BENCH_LAST_ID %d\\n", thread:get("at")))
  end
end
"""
        )
    if scenario.encoding:
        # The size of a compressed response is the server's own, and an average would hide a
        # few uncompressed ones, so each thread looks at every response: its status, its size
        # and gzip's first two bytes. wrk only calls response() where a script has one.
        least, most = body_range(scenario, body_bytes)
        lines.append(f'wrk.headers["Accept-Encoding"] = "{scenario.encoding}"')
        lines.append(
            f"""
local all = {{}}
setup = function(thread)
  table.insert(all, thread)
end
expected = 0
body_bytes = 0
response = function(status, headers, body)
  if status == 200 and #body >= {least} and #body <= {most} and body:byte(1) == 0x1f and body:byte(2) == 0x8b then
    expected = expected + 1
  end
  body_bytes = body_bytes + #body
end
checked = function()
  local good, bytes = 0, 0
  for _, thread in ipairs(all) do
    good = good + thread:get("expected")
    bytes = bytes + thread:get("body_bytes")
  end
  io.write(string.format("BENCH_CHECKED expected=%d body_bytes=%d\\n", good, bytes))
end
"""
        )
    lines.append(
        """
done = function(summary, latency, requests)
  if checked then checked() end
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


def forward_argv(
    scenario: Scenario, host: str, port: int, threads: int, duration_s: float, clients: int, arrivals: int
) -> list[str]:
    """bench-forward's command for a scenario's load with that many clients, or arrivals a second."""
    if scenario.forward is Forward.TCP:
        mode, load = "connections", ["--path", scenario.path, "--body-bytes", str(scenario.response_bytes)]
    else:
        mode, load = "arrivals" if scenario.arrivals else "rounds", ["--bytes", str(scenario.request_bytes)]
    if mode == "rounds" and scenario.answers:
        load += ["--answers", str(scenario.answers), "--answer-bytes", str(scenario.response_bytes // scenario.answers)]
    elif mode == "rounds":
        load += ["--messages", str(scenario.streams)]
    load += ["--rate", str(arrivals)] if mode == "arrivals" else ["--clients", str(clients)]
    return [tool("origin").exe(FORWARD_LOAD), mode, "--to", f"{host}:{port}", "--threads", str(threads),
            "--duration", f"{duration_s:g}", *load]


def client_argv(
    scenario: Scenario, host: str, port: int, cpus: tuple[int, ...], duration_s: float, connections: int, wait: bool = False,
) -> list[str]:
    """bench-client's command for a closed loop, with a thread on each of the CPUs. With `wait` it opens its
    connections, says LOAD_READY and starts at a line on its standard input."""
    return [
        tool("client").exe(CLIENT_LOAD), "load", "--protocol", "ws" if scenario.websocket else str(scenario.protocol),
        "--target", f"{host}:{port}", "--sni", SNI, "--path", scenario.path, "--connections", str(connections),
        "--bytes", str(scenario.response_bytes), "--cpus", ",".join(map(str, cpus)), "--duration", f"{duration_s:g}",
        *(["--wait", "stdin"] if wait else []),
    ]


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
    measured: bool = True,
    body_bytes: int | None = None,
) -> Plan:
    """Build the load generator command for one window of `duration_s`, run from the
    client's side of `net` (loopback by default) against `host` (default the proxy's address).

    `rate` (requests per second, total) switches to open loop. Without `measured` h2load
    writes no result file: a warm-up's is never read. `body_bytes` is the size every response
    of a scenario with an encoding must have.
    """
    if scenario.encoding and body_bytes is None:
        raise ValueError(f"{scenario.name} needs the size of the server's compressed response")
    if scenario.encoding and scenario.protocol is not Protocol.H1:
        raise ValueError(f"only wrk checks every response, and {scenario.name} does not run on it")
    net = net or Network()
    host = host or net.server_host
    threads = max(1, min(len(cpus), scenario.connections))
    output = workdir / f"{tag}.out"
    target_port = port(scenario, port_override)

    def made(name: str, argv: list[str], result: Path | None = None) -> Plan:
        return Plan(name, argv, output, result, net.argv("client", argv))

    if scenario.idle and scenario.client_load:
        protocol = "ws" if scenario.websocket else str(scenario.protocol)
        return made(CLIENT_LOAD, [
            tool("client").exe(CLIENT_LOAD), "idle", "--protocol", protocol, "--target", f"{host}:{target_port}", "--sni", SNI,
             "--path", scenario.path, "--connections", str(scenario.connections), "--hold", str(IDLE_HOLD_S),
            *(["--concurrency", str(IDLE_OPENING_FEW)] if scenario.websocket or scenario.protocol is Protocol.H3 else []),
        ])
    if scenario.idle:
        argv = [
            tool("python3").exe("python3"), "-m", "harness.idle_client",
            "--host", host, "--port", str(target_port), "--sni", SNI,
            "--path", scenario.path, "--connections", str(scenario.connections),
            "--hold", str(IDLE_HOLD_S),
            *(["--over", str(scenario.forward), "--concurrency", str(IDLE_OPENING_FEW)] if scenario.forward else []),
        ]
        return made(IDLE_CLIENT, argv)
    if scenario.client_load:
        if rate:
            raise ValueError(f"{scenario.name} runs closed loop only")
        return made(CLIENT_LOAD, client_argv(scenario, host, target_port, cpus[:threads], duration_s, scenario.connections, wait=measured))
    if scenario.loadgen == FORWARD_LOAD:
        if rate:
            raise ValueError(f"{scenario.name} runs closed loop only")
        return made(FORWARD_LOAD, forward_argv(
            scenario, host, target_port, threads, duration_s, scenario.connections, scenario.arrivals))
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
        script = _wrk_script(scenario, workdir / f"{tag}.lua", connect, body_bytes, FRESH_IDS[measured])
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
    result = workdir / f"{tag}.h2load.json" if measured else None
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
        *([f"--output-file={result}"] if result else []),
        *h2load_flags(scenario),
    ]
    if rate:
        argv.append(f"--rps={rate / scenario.connections:.3f}")
    return made("h2load", [*argv, *h2load_target(scenario, host, port_override)], result)


def fill_plans(scenario: Scenario, workdir: Path, host: str, first: int = 0) -> list[tuple[list[str], int]]:
    """h2load commands that together request every object of a cache scenario once, ids from
    `first` up, each with its number of requests. The URLs are the load's own, host included, because the host is part of
    a cache's key."""
    clients = min(FILL_CLIENTS, scenario.objects)
    origin = url(scenario, host=url_host(scenario, host)).removesuffix(scenario.path)
    plans = []
    for client in range(clients):
        ids = range(first + client, first + scenario.objects, clients)
        urls = [f"{origin}{scenario.object_path(k)}\n" for k in ids]
        listing = workdir / f"objects-{client}.txt"
        listing.write_text("".join(urls))
        argv = [
            tool("h2load").exe("h2load"), "-t", "1", "-c", "1", "-m", "1", "-n", str(len(urls)),
            *h2load_flags(scenario), f"--connect-to={host}:{port(scenario)}", "-i", str(listing),
        ]
        plans.append((argv, len(urls)))
    return plans


def again_plan(scenario: Scenario, workdir: Path, host: str, last_ids: list[int]) -> tuple[list[str], int]:
    """An h2load command that asks a last time for objects each thread of a `fresh` load got shortly
    before its end, and the number of its requests. The very last ones may not have arrived."""
    ids = [i for last in last_ids for i in range(last - scenario.in_flight - AGAIN + 1, last - scenario.in_flight + 1)]
    listing = workdir / "again.txt"
    origin = url(scenario, host=url_host(scenario, host)).removesuffix(scenario.path)
    listing.write_text("".join(f"{origin}{scenario.object_path(i)}\n" for i in ids))
    return [
        tool("h2load").exe("h2load"), "-t", "1", "-c", "1", "-m", "1", "-n", str(len(ids)),
        *h2load_flags(scenario), f"--connect-to={host}:{port(scenario)}", "-i", str(listing),
    ], len(ids)


def answered(text: str, requests: int, response_bytes: int | None) -> str | None:
    """None when h2load's output says all `requests` got a 2xx with a body of `response_bytes`
    (any body where that is None), else what it says."""
    if f" {requests} succeeded" not in text or f"status codes: {requests} 2xx" not in text:
        return " | ".join(line.strip() for line in text.splitlines() if line.startswith(("requests:", "status codes:")))
    data = _num(r"\((\d+)\) data", text, -1)
    if response_bytes is None:
        return None if data > 0 else "empty bodies"
    if data != requests * response_bytes:
        return f"body size {data / requests:.0f} != {response_bytes}"
    return None


def _parse_wrk(p: Plan, text: str) -> LoadResult:
    m = re.search(r"BENCH_RESULT (.*)", text)
    if not m:
        raise RuntimeError(f"{p.tool} printed no result:\n{text[-2000:]}")
    v = {k: float(x) for k, x in (kv.split("=") for kv in m.group(1).split())}
    checked = re.search(r"BENCH_CHECKED expected=(\d+) body_bytes=(\d+)", text)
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
        body_bytes=int(checked.group(2)) if checked else None,
        mismatched=int(v["requests"]) - int(checked.group(1)) if checked else 0,
        last_ids=[int(i) for i in re.findall(r"BENCH_LAST_ID (\d+)", text)],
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


def _percentile(sorted_values: list[float], q: float) -> float:
    if not sorted_values:
        return float("nan")
    i = max(0, math.ceil(q * len(sorted_values)) - 1)
    return sorted_values[i]


def _sampled_latency(request: dict) -> Latency:
    """Percentiles of the request times h2load kept: all of them, or an even sample of a million
    from a longer run, so `max_ms` is the largest of the sample."""
    times = sorted(request["samples"])
    if not times:
        return Latency()
    return Latency(
        p50_ms=_percentile(times, 0.50) * 1e3,
        p99_ms=_percentile(times, 0.99) * 1e3,
        p999_ms=_percentile(times, 0.999) * 1e3,
        max_ms=times[-1] * 1e3,
        mean_ms=sum(times) / len(times) * 1e3,
    )


def _parse_h2load(p: Plan, text: str) -> LoadResult:
    if not p.result or not p.result.exists():
        raise RuntimeError(f"h2load wrote no result:\n{text[-2000:]}")
    measured = json.loads(p.result.read_text())["measurements"]
    p.result.unlink()
    requests, status, performance = measured["requests"], measured["status_codes"], measured["performance"]
    # h2load leaves a connection it could not open out of its errors; it has no connect time.
    connections = int(p.argv[p.argv.index("-c") + 1])
    notes = [f"h2load done={requests['done']} of total={requests['total']}"]
    if any(arg.startswith("--rps") for arg in p.argv):
        notes.insert(0, "h2load does not correct latency for coordinated omission")
    return LoadResult(
        tool="h2load",
        version=tool("h2load").version,
        argv=p.argv,
        requests=status["2xx"],
        duration_s=measured["duration"],
        bytes=measured["traffic"]["total"],
        body_bytes=measured["traffic"]["data"],
        latency=_sampled_latency(performance["request"]),
        errors=Errors(
            connect=max(0, connections - len(performance["connect"]["samples"])),
            timeout=requests["timeout"],
            non_2xx=status["3xx"] + status["4xx"] + status["5xx"],
            stream=requests["errored"],
        ),
        notes=notes,
    )


def _parse_idle(p: Plan, text: str) -> LoadResult:
    m = re.search(r"BENCH_IDLE_RESULT (.*)", text)
    if not m:
        raise RuntimeError(f"idle client printed no result:\n{text[-2000:]}")
    r = json.loads(m.group(1))
    statuses = {int(k): v for k, v in r["statuses"].items()}
    ok = statuses.get(200, 0)
    return LoadResult(
        tool=p.tool,
        version="harness" if p.tool == IDLE_CLIENT else tool("client").version,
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


def _parse_client(p: Plan, text: str) -> LoadResult:
    m = re.search(r"BENCH_LOAD (.*)", text)
    if not m:
        raise RuntimeError(f"{CLIENT_LOAD} printed no result:\n{text[-2000:]}")
    r = json.loads(m.group(1))
    return LoadResult(
        tool=CLIENT_LOAD,
        version=tool("client").version,
        argv=p.argv,
        requests=r["answered"],
        duration_s=r["duration_s"],
        bytes=r["body_bytes"],
        body_bytes=r["body_bytes"],
        latency=Latency(**{f"{k}_ms": r[f"{k}_ms"] for k in ("p50", "p99", "p999", "max", "mean")}),
        errors=Errors(connect=r["connect_errors"], read=r["errors"], stream=r["wrong"]),
        notes=[f"opened {r['reopened']} connections again that the server had closed"] if r["reopened"] else [],
    )


def _parse_forward(p: Plan, text: str) -> LoadResult:
    m = re.search(r"BENCH_FORWARD (.*)", text)
    if not m:
        raise RuntimeError(f"{FORWARD_LOAD} printed no result:\n{text[-2000:]}")
    r = json.loads(m.group(1))
    connections = p.argv[1] == "connections"
    return LoadResult(
        tool=FORWARD_LOAD,
        version=tool("origin").version,
        argv=p.argv,
        requests=r["answered"],
        duration_s=r["duration_s"],
        bytes=r["bytes"],
        body_bytes=r["body_bytes"],
        latency=Latency(**{f"{k}_ms": r[f"{k}_ms"] for k in ("p50", "p99", "p999", "max", "mean")}),
        # A datagram may get lost on its way. An answer that never comes over TCP is a failure.
        errors=Errors(
            connect=r["connect_errors"], read=r["errors"], stream=r["wrong"], timeout=r["lost"] if connections else 0,
        ),
        lost=0 if connections else r["lost"],
        notes=[f"clients arrived up to {r['behind_ms']:.1f} ms late"] if p.argv[1] == "arrivals" else [],
    )


def _parse_oha(p: Plan, text: str) -> LoadResult:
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
