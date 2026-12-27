"""What one request costs the proxy, in counts that do not depend on how fast or busy the host
is: instructions executed, heap allocations, bytes allocated and syscalls, for two upstreamer
binaries side by side.

    bench-counts counts --base <main>/bin/upstreamer --head <pr>/bin/upstreamer

Every scenario drives the proxy with one client on one connection, one request at a time, so
the proxy does the same work in the same order on every run. A request's cost is marginal: a
connection with N requests is measured against a connection with 2N, both after the same
warm-up, so startup, config loading and the connection's own setup cancel and the difference
divided by N is what one more request costs.

- Instructions: the proxy under valgrind's cachegrind, once with N and once with 2N requests;
  every instruction of every thread, libc and the TLS library's assembly included.
- Allocations, bytes and syscalls: the proxy at full speed under bpftrace, with uprobes on
  mimalloc's and glibc's allocation entry points (the Rust heap and the C library underneath
  rustls) and the raw_syscalls tracepoint, read at a marker after the warm-up, after the N
  connection and after the 2N connection. The marker is the harness's kill(pid, 0) on the
  proxy, which the proxy itself never sees.
- idle-tls: memory per idle TLS connection while a few hundred TLS connections open, make one
  request each and sit idle: the proxy's anonymous proportional set size (Pss_Anon, from
  /proc/<pid>/smaps_rollup) with them idle less before they opened, and the heap held, from the
  blocks allocated and not freed meanwhile.
- Profiles: where a request's instructions go, per function. The exclusive cost comes from the
  same cachegrind runs, for both binaries; the inclusive cost and each function's callers from
  the head under callgrind, once with N and once with 2N requests.

bpftrace needs root: the harness runs it through `sudo -n` unless it is root already. With
`--no-trace` it runs no bpftrace, needs no root and reports instructions, profiles and PSS alone.
"""

import argparse
import json
import math
import os
import re
import signal
import socket
import statistics
from collections import Counter
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import loadgen, upstreamer
from . import topology as t
from .runner import Assets, wait_port_free
from .scenarios import LARGE, Scenario, lookup
from .servers import Context
from .tools import tool

READY_TIMEOUT_S = 180
# Window pairs per traced run: how many bytes a read finds, and so how many reads a body takes,
# follows the timing of the client, the proxy and the origin; the median of three pairs keeps
# one unlucky pair out.
PAIRS = 3
# The traced runs go at full speed, so they take TRACED times the requests cachegrind does: a
# QUIC acknowledgement or a short read more or less then moves the count per request less.
TRACED = 5
# aws-lc's CPU jitter entropy source runs its sampling loop until the clock has jittered enough,
# so how many instructions it takes follows the host, not the request: its functions are left
# out of the instruction count.
JITTER_ENTROPY = re.compile(
    r"^(aws_lc_\w+_)?jent_|^(rol64|xoshiro128starstar|uint32rotl|ptr_to_le32|ptr_to_le64|le32_to_ptr|le64_to_ptr)$"
)
# The marker reaches the proxy after its last response; this gives it time to see the
# client's close and release the connection before the counters are read.
SETTLE_S = 0.3
# A connection gives memory back a while after it goes quiet: upstreamer rests an idle
# HTTP/1.1 connection's TLS keys after a second and hands freed pages back on its next
# one-second tick. The idle reading waits this long after the last connection's first response,
# so it counts connections that sit idle, not ones that have just answered.
IDLE_S = 2.5
# Functions listed per scenario: in the report, in the profile written next to it, and how many
# of the costliest have their callers listed there.
REPORT_TOP = 10
PROFILE_TOP = 100
CALLERS_OF = 15


@dataclass(frozen=True)
class Plan:
    """How a scenario drives the proxy: `warm` requests on a first connection, then `n` (and
    `2n`) on a second. For idle-tls, `n` idle connections after `warm` opened and closed."""

    scenario: Scenario
    what: str
    warm: int
    n: int


PLANS = {
    p.scenario.name: p
    for p in (
        Plan(lookup("h1"), "HTTP/1.1 cleartext, keep-alive, 1 KiB response", 50, 200),
        Plan(lookup("h1-tls"), "HTTP/1.1 over TLS 1.3, keep-alive, 1 KiB response", 50, 200),
        Plan(lookup("h2-tls"), "HTTP/2 over TLS 1.3, one stream at a time, 1 KiB response", 50, 200),
        Plan(lookup("h3"), "HTTP/3, one stream at a time, 1 KiB response", 50, 200),
        Plan(lookup("tls-handshake"), "HTTP/1.1 over TLS 1.3, a new connection and full handshake per request", 5, 50),
        Plan(lookup("static-h2"), "1 KiB static file over TLS 1.3 and HTTP/2", 50, 200),
        Plan(lookup("large-response"), "HTTP/1.1 over TLS 1.3, keep-alive, 1 MiB response", 5, 40),
        Plan(lookup("large-response-h3"), "HTTP/3, one stream at a time, 1 MiB response", 5, 40),
        Plan(lookup("large-upload"), "HTTP/1.1 over TLS 1.3, keep-alive, 1 MiB POST body", 5, 40),
        Plan(lookup("h1-all"), "h1 with health-checked round robin, a per-client rate limit and metrics", 50, 200),
        Plan(lookup("idle-tls"), "TLS keep-alive connections, one request each, then idle", 50, 500),
    )
}


@dataclass(frozen=True)
class Metric:
    key: str
    title: str
    # The smallest change flagged, in the metric's own unit, wherever the measured noise is
    # smaller still.
    floor: float
    digits: int


REQUEST_METRICS = (
    Metric("instructions", "instructions", 20, 0),
    Metric("allocations", "heap allocations", 0.5, 2),
    Metric("bytes", "bytes allocated", 16, 0),
    Metric("syscalls", "syscalls", 0.5, 2),
)
IDLE_METRICS = (
    Metric("pss", "anonymous PSS, bytes", 64, 0),
    Metric("held", "heap bytes held", 16, 0),
    Metric("blocks", "heap blocks held", 0.5, 2),
)
SIZE = Metric("size", "binary size, bytes", 4096, 0)

# The spread (largest less smallest) of each scenario's metrics over two builds of one source,
# four repetitions each, on GitHub's x86_64 runners, as `bench counts --reps` prints it, where
# twice it is above the metric's floor. A change is flagged when it exceeds NOISE_FACTOR times the spread, and
# the floor.
NOISE_FACTOR = 2
NOISE: dict[tuple[str, str], float] = {
    ("h1", "instructions"): 26,
    ("h1-tls", "instructions"): 54,
    ("h1-all", "instructions"): 23,
    ("h2-tls", "instructions"): 52,
    ("static-h2", "instructions"): 86,
    ("h3", "instructions"): 986,
    ("tls-handshake", "instructions"): 8127,
    ("large-response", "instructions"): 55745,
    ("large-response", "bytes"): 9.9,
    ("large-response", "syscalls"): 10.9,
    ("large-response-h3", "instructions"): 201098,
    ("large-response-h3", "allocations"): 38.6,
    ("large-response-h3", "bytes"): 7274,
    ("large-response-h3", "syscalls"): 2.58,
    ("large-upload", "instructions"): 4487,
    ("large-upload", "bytes"): 658,
    ("large-upload", "syscalls"): 13.7,
}


# Metrics shown and never flagged. How many reads and writes a 1 MiB body takes follows how many
# bytes each read finds, which follows the timing of client, proxy and origin: between runners,
# identical binaries moved large-upload from 119 to 193 syscalls per request, beyond any spread
# measured on one pair of runners.
UNFLAGGED = {("large-response", "syscalls"), ("large-upload", "syscalls")}


def threshold(scenario: str, m: Metric) -> float:
    if (scenario, m.key) in UNFLAGGED:
        return math.inf
    return max(m.floor, NOISE_FACTOR * NOISE.get((scenario, m.key), 0))


def metrics_of(plan: Plan) -> tuple[Metric, ...]:
    return IDLE_METRICS if plan.scenario.idle else REQUEST_METRICS


def measured(plan: Plan, vals: dict[str, dict[str, list[float]]]) -> list[Metric]:
    """The scenario's metrics every binary has values for: a run without bpftrace has no
    allocations, bytes, syscalls or heap held, and leaves their rows out rather than show zero."""
    return [m for m in metrics_of(plan) if all(vals[label].get(m.key) for label in vals)]


# ---------------------------------------------------------------------------------------------
# Processes


class Proxy:
    """upstreamer with the harness's config for one scenario, one worker, optionally under a
    wrapper (valgrind)."""

    def __init__(self, binary: Path, plan: Plan, assets: Assets, run_dir: Path, wrapper: list[str] = ()):
        run_dir.mkdir(parents=True, exist_ok=True)
        ctx = Context(
            run_dir=run_dir,
            config=run_dir / "upstreamer.json",
            workers=1,
            cpus="0",
            cert=assets.cert,
            key=assets.key,
            cert_and_key=assets.cert_and_key,
            www=assets.www,
            pkg=binary.parent.parent,
            scenario=plan.scenario,
        )
        ctx.config.write_text(json.dumps(_quiet(upstreamer.config(ctx)), indent=2))
        for port in (t.H1_PORT, t.TLS_PORT, t.STATIC_PORT, t.ADMIN_PORTS[0]):
            wait_port_free(port)
        self.log = run_dir / "proxy.log"
        with self.log.open("wb") as out:
            self.proc = subprocess.Popen(
                [*wrapper, str(binary), "run", "--config", str(ctx.config)],
                stdout=out,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
            )
        self.pid = self.proc.pid

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(READY_TIMEOUT_S)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
                raise RuntimeError(f"upstreamer did not stop on SIGTERM; see {self.log}")
        if self.proc.returncode != 0:
            raise RuntimeError(f"upstreamer exited {self.proc.returncode}; see {self.log}")


def _quiet(config: dict) -> dict:
    """Health probes run on a timer, so how many land in a window depends on how long the
    window took, not on the requests in it: push them past any run."""
    for site in config["sites"]:
        for route in site["routes"]:
            proxy = route.get("proxy")
            if isinstance(proxy, dict) and "health" in proxy:
                proxy["health"]["active"]["interval"] = "1h"
    return config


class Origin:
    def __init__(self, run_dir: Path):
        for port in (t.ORIGIN_PORT, t.ORIGIN_PORT2):
            wait_port_free(port)
        self.log = (run_dir / "origin.log").open("wb")
        self.proc = subprocess.Popen(
            [tool("origin").exe("bench-origin"), "--listen", f"{t.HOST}:{t.ORIGIN_PORT}",
             "--listen", f"{t.HOST}:{t.ORIGIN_PORT2}", "--threads", "1"],
            stdout=self.log,
            stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + 10
        while True:
            try:
                socket.create_connection((t.HOST, t.ORIGIN_PORT), timeout=1).close()
                return
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.05)

    def stop(self) -> None:
        self.proc.terminate()
        self.proc.wait()


class Tracer:
    """bpftrace attached to one proxy process. Prints its counters each time the harness
    marks the proxy; the counters only grow, so a window is the difference of two marks."""

    def __init__(self, proxy: Proxy, binary: Path, run_dir: Path, idle: bool):
        libc = _libc(proxy.pid)
        script = run_dir / "trace.bt"
        text = (idle_script if idle else request_script)(heap_of(binary.read_bytes()))
        script.write_text(text.replace("BIN", str(binary)).replace("LIBC", str(libc)))
        sudo = [] if os.geteuid() == 0 else ["sudo", "-n"]
        self.log = run_dir / "trace.out"
        self.proc = subprocess.Popen(
            [*sudo, tool("bpftrace").exe("bpftrace"), "-B", "line", str(script), str(proxy.pid)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env={**os.environ, "BPFTRACE_MAX_MAP_KEYS": "1000000"},
        )
        self.proxy = proxy
        self.lines: list[str] = []
        self.cond = threading.Condition()
        threading.Thread(target=self._read, daemon=True).start()
        self._wait(lambda: "READY" in self.lines, "bpftrace did not attach")

    def _read(self) -> None:
        with self.log.open("w") as log:
            for line in self.proc.stdout:
                log.write(line)
                log.flush()
                with self.cond:
                    self.lines.append(line.rstrip("\n"))
                    self.cond.notify_all()
        with self.cond:
            self.cond.notify_all()

    def _wait(self, done, what: str) -> None:
        with self.cond:
            if not self.cond.wait_for(lambda: done() or self.proc.poll() is not None, timeout=60) or not done():
                raise RuntimeError(f"{what}; see {self.log}")

    def mark(self) -> dict:
        """The counters now: {"allocations", "bytes", "syscalls": {number: count}} or, idle,
        {"held", "blocks"}."""
        time.sleep(SETTLE_S)
        seen = self.lines.count("END")
        os.kill(self.proxy.pid, 0)
        self._wait(lambda: self.lines.count("END") > seen, "bpftrace printed no counters")
        block = self.lines[_nth(self.lines, "MARK", seen) + 1 : _nth(self.lines, "END", seen)]
        out: dict = {"syscalls": {}}
        for line in block:
            m = re.fullmatch(r"@(\w+)(?:\[(\d+)\])?: (-?\d+)", line.strip())
            if not m:
                continue
            name, key, value = m.group(1), m.group(2), int(m.group(3))
            if key is None:
                out[name] = value
            else:
                out[name][int(key)] = value
        return out

    def stop(self) -> None:
        try:
            self.proc.wait(30)
        except subprocess.TimeoutExpired:
            subprocess.run([*(() if os.geteuid() == 0 else ("sudo", "-n")), "kill", "-INT", str(self.proc.pid)], check=False)
            self.proc.wait(10)


def _nth(lines: list[str], value: str, n: int) -> int:
    return [i for i, line in enumerate(lines) if line == value][n]


def _libc(pid: int) -> Path:
    for line in Path(f"/proc/{pid}/maps").read_text().splitlines():
        path = line.split()[-1]
        if re.search(r"/libc\.so\.6$", path):
            return Path(path)
    raise RuntimeError(f"no libc.so.6 mapped into {pid}")


@dataclass(frozen=True)
class Heap:
    """The mimalloc functions a binary's Rust heap and aws-lc's allocations go through."""

    sized: tuple[str, ...]
    """Allocate their first argument's bytes."""
    worded: tuple[str, ...]
    """Allocate as many 8-byte words as their first argument says."""
    resizing: tuple[str, ...]
    """Allocate their second argument's bytes in place of the block that is their first."""
    freeing: tuple[str, ...]


MIMALLOC_2 = Heap(
    sized=("mi_malloc_aligned", "mi_zalloc_aligned"),
    worded=(),
    resizing=("mi_realloc_aligned",),
    freeing=("mi_free",),
)
MIMALLOC_3 = Heap(
    sized=("mi_malloc", "mi_zalloc", "mi_malloc_aligned", "mi_zalloc_aligned"),
    worded=("mi_wmalloc_small", "mi_wzalloc_small"),
    resizing=("mi_realloc", "mi_realloc_aligned"),
    freeing=("mi_free", "mi_free_small_nonnull"),
)


def heap_of(binary: bytes) -> Heap:
    """By the names in the symbol table: the two binaries compared may hold different ones. A
    linker may store a name as the end of a longer one."""
    return MIMALLOC_3 if b"mi_wmalloc_small\0" in binary else MIMALLOC_2


def _at(probe: str, heap: tuple[str, ...], *libc: str) -> str:
    return ", ".join([f"{probe}:BIN:{f}" for f in heap] + [f"{probe}:LIBC:{f}" for f in libc])


def request_script(heap: Heap) -> str:
    """Each allocation entry point once per call, with the size it was asked for: mimalloc's,
    and glibc's for what the C library allocates itself."""
    allocations = [
        (_at("uprobe", heap.sized, "malloc"), "arg0"),
        (_at("uprobe", heap.worded), "arg0 * 8"),
        (_at("uprobe", heap.resizing, "realloc", "aligned_alloc"), "arg1"),
        (_at("uprobe", (), "calloc"), "arg0 * arg1"),
        (_at("uprobe", (), "posix_memalign"), "arg2"),
    ]
    clauses = "".join(
        f"{probes}\n/pid == $1/ {{ @allocations = count(); @bytes = sum({size}); }}\n"
        for probes, size in allocations
        if probes
    )
    return f"""
BEGIN {{ printf("READY\\n"); }}
{clauses}
tracepoint:raw_syscalls:sys_enter /pid == $1/ {{ @syscalls[args.id] = count(); }}
tracepoint:syscalls:sys_enter_kill /args.pid == $1 && args.sig == 0/ {{
  printf("MARK\\n"); print(@allocations); print(@bytes); print(@syscalls); printf("END\\n");
}}
tracepoint:sched:sched_process_exit /pid == $1 && tid == $1/ {{ exit(); }}
"""


def idle_script(heap: Heap) -> str:
    """Live blocks: every block allocated after the first mark, until it is freed. A block
    allocated before it and freed after is not counted either way."""
    allocations = [
        (_at("uprobe", heap.sized, "malloc"), "arg0", "0"),
        (_at("uprobe", heap.worded), "arg0 * 8", "0"),
        (_at("uprobe", heap.resizing, "realloc"), "arg1", "arg0"),
        (_at("uprobe", (), "aligned_alloc"), "arg1", "0"),
        (_at("uprobe", (), "calloc"), "arg0 * arg1", "0"),
    ]
    clauses = "".join(
        f"{probes}\n/pid == $1/ {{ @size[tid] = {size}; @old[tid] = {old}; }}\n"
        for probes, size, old in allocations
        if probes
    )
    returns = _at(
        "uretprobe",
        heap.sized + heap.worded + heap.resizing,
        "malloc", "realloc", "aligned_alloc", "calloc",
    )
    return f"""
BEGIN {{ printf("READY\\n"); }}
{clauses}
{returns}
/pid == $1 && @on == 1/ {{
  $old = @old[tid];
  if ($old != 0 && has_key(@live, $old)) {{ @held = @held - @live[$old]; @blocks = @blocks - 1; delete(@live, $old); }}
  if (retval != 0) {{ @live[retval] = @size[tid]; @held = @held + @size[tid]; @blocks = @blocks + 1; }}
}}
{_at("uprobe", heap.freeing, "free")} /pid == $1 && @on == 1 && has_key(@live, arg0)/ {{
  @held = @held - @live[arg0]; @blocks = @blocks - 1; delete(@live, arg0);
}}
tracepoint:syscalls:sys_enter_kill /args.pid == $1 && args.sig == 0/ {{
  printf("MARK\\n"); print(@held); print(@blocks); printf("END\\n"); @on = 1;
}}
tracepoint:sched:sched_process_exit /pid == $1 && tid == $1/ {{ clear(@live); exit(); }}
"""


# ---------------------------------------------------------------------------------------------
# Load


def _h2load(plan: Plan, requests: int, run_dir: Path, assets: Assets) -> None:
    sc = plan.scenario
    argv = [tool("h2load").exe("h2load"), "-n", str(requests), "-c", "1", "-m", "1", "-t", "1",
            *loadgen.h2load_flags(sc)]
    if sc.request_bytes:
        argv += ["-d", str(_upload(assets))]
    if sc.close_per_request:
        argv += ["-H", "Connection: close"]
    out = subprocess.run([*argv, *loadgen.h2load_target(sc)], capture_output=True, text=True, cwd=run_dir, timeout=600).stdout
    if f"{requests} succeeded" not in out or f"status codes: {requests} 2xx" not in out:
        raise RuntimeError(f"h2load did not get {requests} 2xx:\n{out[-2000:]}")


def _upload(assets: Assets) -> Path:
    body = assets.www.parent / "upload"
    if not body.exists():
        body.write_bytes(b"u" * LARGE)
    return body


def _idle(plan: Plan, connections: int, hold: float, run_dir: Path, gate: bool = False) -> subprocess.Popen:
    sc = plan.scenario
    argv = [tool("python3").exe("python3"), "-m", "harness.idle_client", "--host", t.HOST,
            "--port", str(loadgen.port(sc)), "--sni", loadgen.SNI, "--path", sc.path,
            "--connections", str(connections), "--concurrency", "1", "--hold", str(hold)]
    return subprocess.Popen([*argv, *(["--gate"] if gate else [])], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, stdin=subprocess.PIPE if gate else subprocess.DEVNULL,
                            text=True, cwd=run_dir,
                            env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parent.parent)})


def _until(client: subprocess.Popen, prefix: str) -> str:
    for line in client.stdout:
        if line.startswith(prefix):
            return line
    raise RuntimeError(f"idle client exited before it printed {prefix}")


def pss(pid: int) -> int:
    """The process's anonymous proportional set size in bytes: the part of its PSS that
    connections add to. Its file-backed part (the binary's and the libraries' pages) is divided
    by every process that maps the same files, so it moves with whatever else runs the same
    binary or libraries, by megabytes on a shared host."""
    return pss_of(Path(f"/proc/{pid}/smaps_rollup").read_text())


def pss_of(smaps_rollup: str) -> int:
    for line in smaps_rollup.splitlines():
        if line.startswith("Pss_Anon:"):
            return int(line.split()[1]) * 1024
    raise RuntimeError("smaps_rollup has no Pss_Anon line")


def _ready(plan: Plan, proxy: Proxy, run_dir: Path) -> None:
    deadline = time.monotonic() + READY_TIMEOUT_S
    sc = plan.scenario
    probe = [tool("h2load").exe("h2load"), "-n", "1", "-c", "1", *loadgen.h2load_flags(sc), *loadgen.h2load_target(sc)]
    while True:
        if proxy.proc.poll() is not None:
            raise RuntimeError(f"upstreamer exited {proxy.proc.returncode} before it answered; see {proxy.log}")
        out = subprocess.run(probe, capture_output=True, text=True, cwd=run_dir, timeout=READY_TIMEOUT_S).stdout
        if "status codes: 1 2xx" in out:
            return
        if time.monotonic() > deadline:
            raise RuntimeError(f"upstreamer did not answer {sc.name} within {READY_TIMEOUT_S}s:\n{out[-1000:]}")
        time.sleep(0.5)


# ---------------------------------------------------------------------------------------------
# Measurements


def _valgrind(binary: Path, plan: Plan, assets: Assets, run_dir: Path, tool_name: str, *args: str) -> list[Path]:
    """valgrind's `tool_name` output over a proxy that serves N requests after the warm-up, and
    over one that serves 2N."""
    outs = []
    for requests in (plan.n, 2 * plan.n):
        out = run_dir / f"{tool_name}-{requests}"
        out.mkdir(parents=True, exist_ok=True)
        valgrind = [tool("valgrind").exe("valgrind"), f"--tool={tool_name}", *args,
                    f"--{tool_name}-out-file={out / f'{tool_name}.out'}", f"--log-file={out / 'valgrind.log'}"]
        proxy = Proxy(binary, plan, assets, out, valgrind)
        try:
            _ready(plan, proxy, out)
            _h2load(plan, plan.warm, out, assets)
            _h2load(plan, requests, out, assets)
        finally:
            proxy.stop()
        outs.append(out / f"{tool_name}.out")
    return outs


def instructions(binary: Path, plan: Plan, assets: Assets, run_dir: Path) -> dict:
    """Instructions per request: cachegrind's total over a run with 2N requests, less one with N;
    and the same difference for each function, its exclusive cost."""
    n, two_n = (_cachegrind(p) for p in _valgrind(binary, plan, assets, run_dir, "cachegrind", "--cache-sim=no"))
    total = sum(two_n.functions.values()) - sum(n.functions.values())
    if not total:
        raise RuntimeError(f"no counts in {run_dir}")
    out = {"instructions": total / plan.n, "exclusive": _per_request(n.functions, two_n.functions, plan.n)}
    lines = _per_request(n.lines, two_n.lines, plan.n)
    # Without line tables every instruction is on line 0 of `???`.
    if any(not k.startswith("???:") for k in lines):
        out["lines"] = lines
        out["files"] = _per_request(n.files, two_n.files, plan.n)
    return out


@dataclass
class Counts:
    """cachegrind's instructions per function, per source file and per `file:line`, the jitter
    entropy source's left out. A line inlined into a function is counted in its own file."""

    functions: Counter = field(default_factory=Counter)
    files: Counter = field(default_factory=Counter)
    lines: Counter = field(default_factory=Counter)


def _cachegrind(path: Path) -> Counts:
    counts = Counts()
    fl = fn = None
    for line in path.read_text().splitlines():
        if line.startswith("fl="):
            fl = _source(line[3:])
        elif line.startswith("fn="):
            fn = None if JITTER_ENTROPY.search(line[3:]) else line[3:]
        elif fn and line[:1].isdigit():
            number, ir = line.split()[:2]
            counts.functions[fn] += int(ir)
            counts.files[fl] += int(ir)
            counts.lines[f"{fl}:{number}"] += int(ir)
    return counts


def _source(path: str) -> str:
    """A source path as the repository, a crate or the standard library names it."""
    for pattern in (f"^{BUILD_ROOT}(.*)$", r"/(library/.*)$", r"/([\w.-]+-\d+\.\d+\.\d+[\w.+-]*/.*)$"):
        if m := re.search(pattern, path):
            return m.group(1)
    return path


# Where the package builds, /build/source in the nix sandbox and $TMPDIR/nix-build-<drv>/source
# outside it: its source paths, without it, are the repository's.
BUILD_ROOT = r"(?:/build|.*/nix-build-[^/]*)/source/"


def _per_request(n: dict, two_n: dict, requests: int) -> dict[str, float]:
    """Each key's count over 2N requests less over N, per request, where it rounds to one or more."""
    out = {k: (two_n.get(k, 0) - n.get(k, 0)) / requests for k in set(n) | set(two_n)}
    return {k: v for k, v in out.items() if abs(v) >= 0.5}


def callgraph(binary: Path, plan: Plan, assets: Assets, run_dir: Path) -> dict:
    """Per request, each function's inclusive cost (itself and everything it calls) and what each
    of its callers spent in it, from callgrind over N requests and over 2N."""
    n, two_n = (_annotate(p) for p in _valgrind(binary, plan, assets, run_dir, "callgrind"))
    callers = {}
    for fn in set(n[1]) | set(two_n[1]):
        per = _per_request(n[1].get(fn, {}), two_n[1].get(fn, {}), plan.n)
        if per:
            callers[fn] = per
    return {"inclusive": _per_request(n[0], two_n[0], plan.n), "callers": callers}


# callgrind_annotate's lines: a function's inclusive cost (`<cost> * <file>:<function> [<object>]`)
# below the lines of its callers (`<cost> < <file>:<function> (<calls>x) [<object>]`).
_FUNCTION_LINE = re.compile(r"\s*([\d,]+)\s+\*\s+[^:]*:(.*?)(?: \[/[^\]]*\])?")
_CALLER_LINE = re.compile(r"\s*([\d,]+)\s+<\s+[^:]*:(.*?) \([\d,]+x\)(?: \[/[^\]]*\])?")


def _annotate(path: Path) -> tuple[dict[str, int], dict[str, dict[str, int]]]:
    """callgrind_annotate's inclusive cost of each function and the cost of each caller's calls
    into it."""
    out = subprocess.run(
        [tool("valgrind").exe("callgrind_annotate"), "--inclusive=yes", "--tree=caller", "--threshold=100",
         "--show-percs=no", "--auto=no", str(path)],
        capture_output=True, text=True, check=True,
    ).stdout
    inclusive: dict[str, int] = {}
    callers: dict[str, dict[str, int]] = {}
    pending: dict[str, int] = {}
    for line in out.splitlines():
        if m := _CALLER_LINE.fullmatch(line):
            caller = m.group(2)
            pending[caller] = pending.get(caller, 0) + int(m.group(1).replace(",", ""))
        elif m := _FUNCTION_LINE.fullmatch(line):
            fn = m.group(2)
            if not JITTER_ENTROPY.search(fn):
                inclusive[fn] = int(m.group(1).replace(",", ""))
                callers[fn] = pending
            pending = {}
    if not inclusive:
        raise RuntimeError(f"callgrind_annotate found no functions in {path}")
    return inclusive, callers


def cg_annotate(run_dir: Path, plan: Plan, out: Path, checkout: bool) -> None:
    """cg_annotate's per-function difference between cachegrind's 2N and N runs. With
    `checkout`, the binary was built from the checkout, and the report annotates its source
    lines too."""
    files = [run_dir / f"cachegrind-{r}" / "cachegrind.out" for r in (plan.n, 2 * plan.n)]
    if checkout:
        files = [_rooted(f) for f in files]
    text = subprocess.run([tool("valgrind").exe("cg_annotate"), "--diff", *map(str, files)],
                          capture_output=True, text=True, check=True).stdout
    out.write_text(f"# {plan.scenario.name}: {plan.n} requests (cachegrind over 2N requests less over N)\n\n" + text)


def _rooted(path: Path) -> Path:
    """A copy of a cachegrind file whose source paths are relative to the build's root, so
    that, read from the checkout, they name its files. cg_annotate reads a source file by the
    name in the file, whatever --mod-filename shows."""
    rooted = path.with_suffix(".rooted")
    rooted.write_text(re.sub(f"^fl={BUILD_ROOT}", "fl=", path.read_text(), flags=re.MULTILINE))
    return rooted


def traced(binary: Path, plan: Plan, assets: Assets, run_dir: Path) -> dict:
    """Allocations, bytes and syscalls per request (with each syscall's own count): the
    counters over a connection of 2N requests less those over one of N, N being TRACED times
    the plan's, taken PAIRS times in one proxy process, median of the pairs."""
    n = TRACED * plan.n
    proxy = Proxy(binary, plan, assets, run_dir)
    try:
        _ready(plan, proxy, run_dir)
        tracer = Tracer(proxy, binary, run_dir, idle=False)
        _h2load(plan, plan.warm, run_dir, assets)
        marks = [tracer.mark()]
        for _ in range(PAIRS):
            for requests in (n, 2 * n):
                _h2load(plan, requests, run_dir, assets)
                marks.append(tracer.mark())
    finally:
        proxy.stop()
    tracer.stop()

    names = syscall_names()
    pairs = []
    for i in range(PAIRS):
        a, b, c = marks[2 * i : 2 * i + 3]
        # (c - b) - (b - a): one 2N window less one N window.
        def per(key: str, sub: dict | None = None) -> float:
            get = (lambda m: m["syscalls"].get(sub, 0)) if sub is not None else (lambda m: m.get(key, 0))
            return (get(c) - 2 * get(b) + get(a)) / n

        calls = {names.get(k, str(k)): per("syscalls", k) for k in set(c["syscalls"])}
        pairs.append({
            "allocations": per("allocations"),
            "bytes": per("bytes"),
            "syscalls": sum(calls.values()),
            "by_syscall": {k: v for k, v in calls.items() if v},
        })
    mid = sorted(pairs, key=lambda p: p["syscalls"])[PAIRS // 2]
    return {
        "allocations": statistics.median(p["allocations"] for p in pairs),
        "bytes": statistics.median(p["bytes"] for p in pairs),
        "syscalls": mid["syscalls"],
        "by_syscall": mid["by_syscall"],
    }


def idle(binary: Path, plan: Plan, assets: Assets, run_dir: Path, trace: bool = True) -> dict:
    """Memory per idle TLS connection, after `warm` connections opened, made one request each
    and closed: the proxy's anonymous PSS once N connections did the same and sit idle, less
    before they opened, and, with `trace`, the heap blocks allocated meanwhile and still live.

    The client that opens the N connections is running at both PSS readings, so the anonymous
    pages it might share with the proxy (none today) divide the same way at each."""
    proxy = Proxy(binary, plan, assets, run_dir)
    tracer = None
    try:
        _ready(plan, proxy, run_dir)
        if trace:
            tracer = Tracer(proxy, binary, run_dir, idle=True)
        warm = _idle(plan, plan.warm, 0, run_dir)
        _finish(warm, plan.warm)
        client = _idle(plan, plan.n, 600, run_dir, gate=True)
        try:
            _until(client, "BENCH_IDLE_WAITING")
            _mark(tracer)
            before = pss(proxy.pid)
            client.stdin.write("\n")
            client.stdin.flush()
            opened = int(re.search(r"open=(\d+)", _until(client, "BENCH_IDLE_READY")).group(1))
            if opened != plan.n:
                raise RuntimeError(f"idle client opened {opened} of {plan.n} connections")
            time.sleep(IDLE_S)
            counters = _mark(tracer)
            after = pss(proxy.pid)
        finally:
            client.kill()
            client.wait()
    finally:
        proxy.stop()
    out = {"pss": (after - before) / plan.n}
    if tracer:
        tracer.stop()
        out |= {"held": counters.get("held", 0) / plan.n, "blocks": counters.get("blocks", 0) / plan.n}
    return out


def _mark(tracer: Tracer | None) -> dict:
    """The tracer's counters, or with none, the same pause for the proxy to settle."""
    if tracer:
        return tracer.mark()
    time.sleep(SETTLE_S)
    return {}


def _finish(client: subprocess.Popen, connections: int) -> None:
    out, _ = client.communicate(timeout=600)
    m = re.search(r"BENCH_IDLE_RESULT (.*)", out)
    if not m or json.loads(m.group(1))["statuses"].get("200") != connections:
        raise RuntimeError(f"idle client did not get {connections} answers:\n{out[-2000:]}")


_names: dict[int, str] | None = None


def syscall_names() -> dict[int, str]:
    global _names
    if _names is None:
        header = tool("linux-headers").path / "include" / "asm" / "unistd_64.h"
        _names = {
            int(n): name
            for name, n in re.findall(r"#define __NR_(\w+)\s+(\d+)", header.read_text())
        }
    return _names


# ---------------------------------------------------------------------------------------------
# Report


@dataclass(frozen=True)
class Binary:
    label: str
    path: Path
    size: int

    @classmethod
    def at(cls, label: str, path: Path) -> "Binary":
        path = path.resolve()
        return cls(label, path, path.stat().st_size)


# What a profile holds, per function: its own instructions per request (both binaries), its
# inclusive instructions per request and those of each of its callers' calls into it (head).
PROFILES = ("exclusive", "inclusive", "callers", "files", "lines")


@dataclass
class Results:
    """One report's worth of counts: `head`, and `base` when there is one to compare with."""

    binaries: dict[str, Binary]
    # scenario -> label -> metric -> one value per repetition
    values: dict[str, dict[str, dict[str, list[float]]]] = field(default_factory=dict)
    # scenario -> label -> syscall -> per request, last repetition
    syscalls: dict[str, dict[str, dict[str, float]]] = field(default_factory=dict)
    # scenario -> label -> PROFILES key -> function -> per request, last repetition
    profiles: dict[str, dict[str, dict[str, dict]]] = field(default_factory=dict)

    def add(self, scenario: str, label: str, values: dict) -> None:
        mine = self.values.setdefault(scenario, {}).setdefault(label, {})
        for k, v in values.items():
            if k == "by_syscall":
                self.syscalls.setdefault(scenario, {})[label] = v
            elif k in PROFILES:
                self.profiles.setdefault(scenario, {}).setdefault(label, {})[k] = v
            else:
                mine.setdefault(k, []).append(v)

    def as_dict(self) -> dict:
        return {
            "binaries": {b.label: {"path": str(b.path), "size": b.size} for b in self.binaries.values()},
            "values": self.values,
            "syscalls": self.syscalls,
            "profiles": self.profiles,
        }

    @classmethod
    def merge(cls, files: list[Path]) -> "Results":
        """The results of several `counts` runs over disjoint scenarios, as one."""
        merged: Results | None = None
        for f in files:
            d = json.loads(f.read_text())
            binaries = {k: Binary(k, Path(v["path"]), v["size"]) for k, v in d["binaries"].items()}
            if merged is None:
                merged = cls(binaries)
            elif binaries != merged.binaries:
                raise SystemExit(f"{f} measured other binaries than {files[0]}")
            merged.values |= d["values"]
            merged.syscalls |= d["syscalls"]
            merged.profiles |= d.get("profiles", {})
        if merged is None:
            raise SystemExit("no results to report")
        return merged


def _fmt(value: float, digits: int) -> str:
    # + 0.0 turns the -0.0 a tiny negative rounds to into 0.0.
    return f"{round(value, digits) + 0.0:,.{digits}f}"


def _change(limit: float, digits: int, base: float, head: float) -> tuple[str, bool]:
    diff = head - base
    if _fmt(abs(diff), digits) == _fmt(0, digits):
        return "0", False
    pct = f" ({100 * diff / base:+.1f}%)" if base else ""
    return f"{diff:+,.{digits}f}{pct}", abs(diff) > limit


def markdown(results: Results, plans: list[Plan], header: str) -> str:
    """Per scenario, a table of main against the pull request with the changes beyond the noise
    threshold marked; the pull request's counts alone when there is no base."""
    head = results.binaries["head"]
    base = results.binaries.get("base")
    flagged_rows = []
    tables = []
    for plan in plans:
        sc = plan.scenario
        vals = results.values.get(sc.name)
        if not vals:
            continue
        unit = "per idle connection" if sc.idle else "per request"
        rows = [f"#### `{sc.name}`: {plan.what}", ""]
        rows += [f"| {unit} | main | PR | change |", "|---|--:|--:|--:|"] if base else [f"| {unit} | PR |", "|---|--:|"]
        for m in measured(plan, vals):
            h = statistics.median(vals["head"][m.key])
            if not base:
                rows.append(f"| {m.title} | {_fmt(h, m.digits)} |")
                continue
            b = statistics.median(vals["base"][m.key])
            change, flagged = _change(threshold(sc.name, m), m.digits, b, h)
            title = m.title + (" (follows timing, not flagged)" if (sc.name, m.key) in UNFLAGGED else "")
            rows.append(f"| {title}{' ⚠️' if flagged else ''} | {_fmt(b, m.digits)} | {_fmt(h, m.digits)} | {change} |")
            if flagged:
                flagged_rows.append(f"`{sc.name}` {m.title}: {_fmt(b, m.digits)} → {_fmt(h, m.digits)} ({change})")
        calls = results.syscalls.get(sc.name, {})
        if "head" in calls:
            before = calls.get("base", calls["head"])
            after = calls["head"]
            names = sorted(set(before) | set(after), key=lambda n: -max(before.get(n, 0), after.get(n, 0)))
            detail = ", ".join(
                f"{n} {_fmt(before.get(n, 0), 2)}"
                + (f" → {_fmt(after.get(n, 0), 2)}" if _fmt(after.get(n, 0), 2) != _fmt(before.get(n, 0), 2) else "")
                for n in names
            )
            rows += ["", f"Syscalls per request: {detail}."]
        tables += [*rows, ""]
    lines = [header, ""]
    if base:
        change, flagged = _change(SIZE.floor, SIZE.digits, base.size, head.size)
        if flagged:
            flagged_rows.append(f"{SIZE.title}: {base.size:,} → {head.size:,} ({change})")
        lines.append(
            "**Beyond the noise threshold:** " + "; ".join(flagged_rows) + "." if flagged_rows
            else "Nothing moved beyond the noise threshold."
        )
        lines += ["", "| | main | PR | change |", "|---|--:|--:|--:|",
                  f"| {SIZE.title}{' ⚠️' if flagged else ''} | {base.size:,} | {head.size:,} | {change} |", ""]
    else:
        lines += ["", "| | PR |", "|---|--:|", f"| {SIZE.title} | {head.size:,} |", ""]
    # Folded: they run to about a hundred lines, and with main to compare against, the line
    # above already names whatever moved.
    lines += ["<details><summary>Every scenario</summary>", "", *tables, "</details>"]
    hot = [row for plan in plans for row in _hot(results, plan)]
    if hot:
        lines += ["", "<details><summary>Where the instructions go</summary>", "", *hot, "</details>"]
    return "\n".join(lines) + "\n"


def _name(fn: str, width: int | None = None) -> str:
    if width and len(fn) > width:
        fn = fn[: width - 1] + "…"
    return "`" + fn.replace("`", "'").replace("|", "\\|") + "`"


def _hot(results: Results, plan: Plan) -> list[str]:
    """The scenario's costliest functions in the head, for the report: their own instructions
    per request in both binaries and their inclusive ones in the head, and the functions whose
    own instructions changed most."""
    prof = results.profiles.get(plan.scenario.name, {})
    head = prof.get("head", {}).get("exclusive")
    if not head:
        return []
    base = prof.get("base", {}).get("exclusive")
    inclusive = prof["head"].get("inclusive", {})
    floor = REQUEST_METRICS[0].floor
    rows = [f"#### `{plan.scenario.name}`", ""]
    if base is None:
        rows += ["| function | own | inclusive |", "|---|--:|--:|"]
    else:
        rows += ["| function | main | PR | change | PR inclusive |", "|---|--:|--:|--:|--:|"]
    for fn in sorted(head, key=lambda f: -head[f])[:REPORT_TOP]:
        incl = _fmt(inclusive[fn], 0) if fn in inclusive else "-"
        if base is None:
            rows.append(f"| {_name(fn, 90)} | {_fmt(head[fn], 0)} | {incl} |")
        else:
            change, _ = _change(floor, 0, base.get(fn, 0), head[fn])
            rows.append(f"| {_name(fn, 90)} | {_fmt(base.get(fn, 0), 0)} | {_fmt(head[fn], 0)} | {change} | {incl} |")
    if base is not None:
        moved = _moved(base, head, floor)[:5]
        if moved:
            rows += ["", "Own instructions changed most: " + ", ".join(
                f"{_name(fn, 70)} {d:+,.0f}" for fn, d in moved) + "."]
    return [*rows, ""]


def _moved(base: dict, head: dict, floor: float) -> list[tuple[str, float]]:
    diff = {fn: head.get(fn, 0) - base.get(fn, 0) for fn in set(base) | set(head)}
    return sorted(((fn, d) for fn, d in diff.items() if abs(d) >= floor), key=lambda x: -abs(x[1]))


def profile(results: Results, plan: Plan) -> str:
    """Where one request's instructions go in the scenario, per function: its own and inclusive
    cost, what changed against main, and who calls the costliest functions."""
    prof = results.profiles[plan.scenario.name]
    head = prof["head"]
    own = head["exclusive"]
    base = prof.get("base", {}).get("exclusive")
    total = sum(own.values())
    lines = [f"# `{plan.scenario.name}`: {plan.what}", "",
             f"Instructions per request, per function: over a connection of {2 * plan.n} requests less over "
             f"one of {plan.n}, divided by {plan.n}. Own instructions come from cachegrind; inclusive ones "
             "(the function and everything it calls) and callers from callgrind, for the pull request's "
             "binary alone. Functions inlined into another are counted in it.", "",
             f"## Own instructions, top {PROFILE_TOP}", ""]
    if base is None:
        lines += ["| function | PR | share |", "|---|--:|--:|"]
    else:
        lines += ["| function | main | PR | change | share |", "|---|--:|--:|--:|--:|"]
    for fn in sorted(own, key=lambda f: -own[f])[:PROFILE_TOP]:
        share = f"{100 * own[fn] / total:.1f}%"
        if base is None:
            lines.append(f"| {_name(fn)} | {_fmt(own[fn], 0)} | {share} |")
        else:
            change, _ = _change(0, 0, base.get(fn, 0), own[fn])
            lines.append(f"| {_name(fn)} | {_fmt(base.get(fn, 0), 0)} | {_fmt(own[fn], 0)} | {change} | {share} |")
    if base is not None:
        floor = REQUEST_METRICS[0].floor
        lines += ["", f"## Own instructions changed by {floor:.0f} or more", "",
                  "| function | main | PR | change |", "|---|--:|--:|--:|"]
        for fn, d in _moved(base, own, floor)[:PROFILE_TOP]:
            lines.append(f"| {_name(fn)} | {_fmt(base.get(fn, 0), 0)} | {_fmt(own.get(fn, 0), 0)} | {d:+,.0f} |")
    inclusive = head.get("inclusive", {})
    if inclusive:
        lines += ["", f"## Inclusive instructions, top {PROFILE_TOP}", "", "| function | PR | own |", "|---|--:|--:|"]
        for fn in sorted(inclusive, key=lambda f: -inclusive[f])[:PROFILE_TOP]:
            lines.append(f"| {_name(fn)} | {_fmt(inclusive[fn], 0)} | {_fmt(own.get(fn, 0), 0)} |")
    files = head.get("files", {})
    if files:
        lines += ["", f"## Own instructions by source file, top {PROFILE_TOP}", "",
                  "Code inlined into a function counts in the file it was written in.", "",
                  "| file | PR | share |", "|---|--:|--:|"]
        for f in sorted(files, key=lambda f: -files[f])[:PROFILE_TOP]:
            lines.append(f"| {_name(f)} | {_fmt(files[f], 0)} | {100 * files[f] / total:.1f}% |")
        by_line = head["lines"]
        lines += ["", f"## Own instructions by source line, top {PROFILE_TOP}", "", "| line | PR |", "|---|--:|"]
        for line in sorted(by_line, key=lambda f: -by_line[f])[:PROFILE_TOP]:
            lines.append(f"| {_name(line)} | {_fmt(by_line[line], 0)} |")
    callers = head.get("callers", {})
    if callers:
        lines += ["", f"## Callers of the {CALLERS_OF} costliest functions", "",
                  "Instructions per request each caller spends in the function, the function's callees included."]
        for fn in sorted(own, key=lambda f: -own[f])[:CALLERS_OF]:
            calls = callers.get(fn, {})
            lines += ["", f"### {_name(fn)}", ""]
            lines += [f"- {_fmt(v, 0)} from {_name(c)}" for c, v in sorted(calls.items(), key=lambda x: -x[1])[:10]] \
                or ["- no caller seen"]
    return "\n".join(lines) + "\n"


def spread(results: Results, plans: list[Plan]) -> str:
    """Each metric's values over every repetition of both binaries, for a run whose base and
    head are builds of one source: the noise NOISE records."""
    lines = ["| scenario | metric | smallest | largest | spread | of median |", "|---|---|--:|--:|--:|--:|"]
    for plan in plans:
        vals = results.values.get(plan.scenario.name)
        if not vals:
            continue
        for m in measured(plan, vals):
            every = [v for label in vals.values() for v in label[m.key]]
            lo, hi, mid = min(every), max(every), statistics.median(every)
            rel = f"{100 * (hi - lo) / abs(mid):.2f}%" if mid else "-"
            lines.append(
                f"| {plan.scenario.name} | {m.key} | {_fmt(lo, m.digits)} | {_fmt(hi, m.digits)} | "
                f"{hi - lo:.{max(m.digits, 1)}f} | {rel} |"
            )
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------------------------


def run(binaries: list[Binary], plans: list[Plan], reps: int, root: Path, progress=print,
        trace: bool = True) -> Results:
    assets = Assets.ensure(root)
    results = Results({b.label: b for b in binaries})
    origin = Origin(root)
    try:
        for rep in range(reps):
            for plan in plans:
                order = binaries if rep % 2 == 0 else binaries[::-1]
                for b in order:
                    run_dir = root / f"r{rep}" / plan.scenario.name / b.label
                    start = time.monotonic()
                    if plan.scenario.idle:
                        values = idle(b.path, plan, assets, run_dir / "idle", trace)
                    else:
                        values = traced(b.path, plan, assets, run_dir / "traced") if trace else {}
                        values |= instructions(b.path, plan, assets, run_dir)
                        profiles = root / "profiles"
                        profiles.mkdir(exist_ok=True)
                        cg_annotate(run_dir, plan, profiles / f"{plan.scenario.name}-{b.label}.cg_annotate.txt",
                                    checkout=b.label == "head")
                        if b.label == "head":
                            values |= callgraph(b.path, plan, assets, run_dir)
                    results.add(plan.scenario.name, b.label, values)
                    shown = {k: round(v, 2) for k, v in values.items() if isinstance(v, (int, float))}
                    progress(f"r{rep} {plan.scenario.name} {b.label}: {shown} ({time.monotonic() - start:.0f}s)")
    finally:
        origin.stop()
    return results


def pick(names: str) -> list[Plan]:
    return list(PLANS.values()) if names == "all" else [PLANS[n] for n in names.split(",")]


def report(results: Results, plans: list[Plan], header: Path | None, out: Path) -> None:
    md = markdown(results, plans, header.read_text().rstrip() if header else "### Proxy cost per request")
    (out / "counts.md").write_text(md)
    for plan in plans:
        if results.profiles.get(plan.scenario.name, {}).get("head", {}).get("exclusive"):
            (out / "profiles").mkdir(exist_ok=True)
            (out / "profiles" / f"{plan.scenario.name}.md").write_text(profile(results, plan))
    print(md)
    if any(len(v) > 1 for sc in results.values.values() for label in sc.values() for v in label.values()):
        (out / "spread.md").write_text(spread(results, plans))
        print(spread(results, plans))
    print(f"wrote {out / 'counts.md'}")


def main(a: argparse.Namespace) -> None:
    binaries = ([Binary.at("base", a.base)] if a.base else []) + [Binary.at("head", a.head)]
    plans = pick(a.scenarios)
    root = a.out.resolve() / "counts"
    root.mkdir(parents=True, exist_ok=True)
    results = run(binaries, plans, a.reps, root, progress=lambda m: print(m, flush=True), trace=not a.no_trace)
    (root / "counts.json").write_text(json.dumps(results.as_dict(), indent=2))
    print(f"wrote {root / 'counts.json'}")
    report(results, plans, a.header, root)


def main_report(a: argparse.Namespace) -> None:
    out = a.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    report(Results.merge(a.results), list(PLANS.values()), a.header, out)


def add_parsers(sub) -> None:
    sp = sub.add_parser("counts", help="per-request instructions, allocations and syscalls, base against head")
    sp.add_argument("--base", type=Path, help="the upstreamer binary to compare against; without it, head's counts alone")
    sp.add_argument("--head", type=Path, required=True, help="the upstreamer binary under test")
    sp.add_argument("--scenarios", default="all", help=f"'all' or a comma list of {', '.join(PLANS)}")
    sp.add_argument("--reps", type=int, default=1, help="repetitions; the report shows each metric's median")
    sp.add_argument("--header", type=Path, help="markdown placed above the tables")
    sp.add_argument("--no-trace", action="store_true",
                    help="run no bpftrace, which needs root: instructions, profiles and PSS alone")
    sp.set_defaults(func=main)

    sp = sub.add_parser("counts-report", help="one report from the counts.json of several counts runs")
    sp.add_argument("results", type=Path, nargs="+", help="counts.json files over disjoint scenarios")
    sp.add_argument("--header", type=Path, help="markdown placed above the tables")
    sp.set_defaults(func=main_report)
