"""Processes pinned to CPUs and accounted in their own cgroup.

Each role (origin, proxy, load generator) runs in a transient systemd user
scope so its CPU time and peak memory come from the cgroup, covering every
process and thread it spawns. Pinning uses taskset because the user manager
is not delegated the cpuset controller.
"""

import os
import shutil
import signal
import subprocess
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from .topology import cpulist, parse_cpulist

CGROUP_ROOT = Path("/sys/fs/cgroup")
PROC = Path("/proc")


def allowed_cpus(pids: list[int], proc: Path = PROC) -> set[int]:
    """The CPUs that any thread of these processes may run on."""
    cpus: set[int] = set()
    for pid in pids:
        for status in (proc / str(pid) / "task").glob("*/status"):
            try:
                lines = status.read_text().splitlines()
            except (FileNotFoundError, ProcessLookupError):
                continue
            for line in lines:
                if line.startswith("Cpus_allowed_list:"):
                    cpus.update(parse_cpulist(line.split(":")[1].strip()))
    return cpus


def _systemctl(*args: str) -> str:
    return subprocess.run(
        ["systemctl", "--user", *args], capture_output=True, text=True, check=False
    ).stdout.strip()


class Scope:
    def __init__(
        self,
        role: str,
        argv: list[str],
        cpus: tuple[int, ...],
        log: Path,
        cwd: Path | None = None,
        env: dict[str, str] | None = None,
        scratch: Path | None = None,
    ):
        """`scratch`, a directory only this process uses, is deleted once it has stopped."""
        self.role = role
        self.scratch = scratch
        self.cpus = cpus
        self.unit = f"bench-{role}-{uuid.uuid4().hex[:8]}.scope"
        self.log = log
        self._log_file = log.open("ab")
        cmd = [
            "systemd-run",
            "--user",
            "--scope",
            "--quiet",
            "--collect",
            f"--unit={self.unit}",
            "-p",
            "CPUAccounting=yes",
            "-p",
            "MemoryAccounting=yes",
            "--",
            "taskset",
            "-c",
            cpulist(cpus),
            *argv,
        ]
        self.argv = argv
        self.proc = subprocess.Popen(
            cmd,
            stdout=self._log_file,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            cwd=cwd,
            env={**os.environ, **(env or {})},
            start_new_session=True,
        )
        self.started = time.monotonic()
        self.cgroup = self._find_cgroup()

    def _find_cgroup(self) -> Path:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            cg = _systemctl("show", "-P", "ControlGroup", self.unit)
            if cg:
                path = CGROUP_ROOT / cg.lstrip("/")
                if (path / "cpu.stat").exists():
                    return path
            if self.proc.poll() is not None:
                raise RuntimeError(f"{self.role} exited early: see {self.log}")
            time.sleep(0.02)
        raise RuntimeError(f"no cgroup for {self.unit}")

    def alive(self) -> bool:
        return self.proc.poll() is None or bool(self.pids())

    def pids(self) -> list[int]:
        try:
            return [int(p) for p in (self.cgroup / "cgroup.procs").read_text().split()]
        except FileNotFoundError:
            return []

    def check_pinned(self) -> None:
        """Raise when a thread may run outside the role's CPUs: a process can undo taskset's pinning
        by setting an affinity of its own."""
        allowed = allowed_cpus(self.pids())
        if not allowed <= set(self.cpus):
            raise RuntimeError(
                f"{self.role} is not held to its CPUs {cpulist(self.cpus)}: its threads may run on "
                f"{cpulist(tuple(sorted(allowed)))}"
            )

    def cpu_seconds(self) -> float:
        try:
            return usage_seconds(self.cgroup)
        except FileNotFoundError:
            return float("nan")

    def _read_int(self, name: str) -> int | None:
        try:
            return int((self.cgroup / name).read_text())
        except (FileNotFoundError, ValueError):
            return None

    def memory_current(self) -> int | None:
        return self._read_int("memory.current")

    def memory_peak(self) -> int | None:
        return self._read_int("memory.peak")

    def memory_kinds(self) -> dict[str, int]:
        """The scope's memory by kind: `anon`, the processes' own, `kernel`, what the kernel keeps for
        them such as sockets, pipes and page tables, and `sock`, the bytes in the sockets' buffers."""
        try:
            stat = dict(line.split() for line in (self.cgroup / "memory.stat").read_text().splitlines())
        except FileNotFoundError:
            return {}
        return {kind: int(stat[kind]) for kind in ("anon", "kernel", "sock") if kind in stat}

    def pss(self) -> int:
        """Sum of proportional set size over the scope's processes, in bytes."""
        total = 0
        for pid in self.pids():
            try:
                for line in Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines():
                    if line.startswith("Pss:"):
                        total += int(line.split()[1]) * 1024
                        break
            except (FileNotFoundError, ProcessLookupError, PermissionError):
                pass
        return total

    def stop(self, timeout: float = 10) -> None:
        if self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        _systemctl("stop", self.unit)
        try:
            self.proc.wait(timeout)
        except subprocess.TimeoutExpired:
            _systemctl("kill", "--signal=SIGKILL", self.unit)
            self.proc.wait(timeout)
        self._log_file.close()
        if self.scratch:
            shutil.rmtree(self.scratch, ignore_errors=True)


FIELDS = ("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal")


def usage_seconds(cgroup: Path) -> float:
    """CPU seconds that a cgroup's processes have used, those that ended included."""
    with open(cgroup / "cpu.stat") as f:
        for line in f:
            key, value = line.split()
            if key == "usage_usec":
                return int(value) / 1e6
    return float("nan")


def process_seconds(root: Path = CGROUP_ROOT) -> float:
    """CPU seconds that the host's processes have used, the kernel's own threads left out: those
    are in no cgroup below the root."""
    total = 0.0
    for stat in root.glob("*/cpu.stat"):
        try:
            total += usage_seconds(stat.parent)
        except OSError:
            continue
    return total


@dataclass
class CpuSnapshot:
    """Per-CPU jiffies from /proc/stat by field, the CPU time of every process, and a timestamp.

    Steal is time a vCPU was runnable but the hypervisor ran something else;
    on a VM it is the main source of run-to-run noise, so it is kept apart.
    Softirq time (loopback packet processing) is not charged to any cgroup,
    so a role's saturation is read from its CPUs' idle time instead."""

    at: float
    cpus: dict[int, tuple[int, ...]]
    processes: float

    @classmethod
    def take(cls) -> "CpuSnapshot":
        cpus = {}
        with open("/proc/stat") as f:
            for line in f:
                if not line.startswith("cpu") or line.startswith("cpu "):
                    continue
                parts = line.split()
                cpus[int(parts[0][3:])] = tuple(map(int, parts[1:9]))
        return cls(time.monotonic(), cpus, process_seconds())


HZ = os.sysconf("SC_CLK_TCK")


def breakdown(a: CpuSnapshot, b: CpuSnapshot, cpus) -> dict[str, float]:
    """Seconds spent per /proc/stat field over `cpus` between two snapshots."""
    total = dict.fromkeys(FIELDS, 0.0)
    for c in cpus:
        for name, x, y in zip(FIELDS, a.cpus[c], b.cpus[c]):
            total[name] += (y - x) / HZ
    return total


def foreign_cores(a: CpuSnapshot, b: CpuSnapshot, ours: float) -> float:
    """Cores that processes outside the run used between two snapshots, `ours` being the run's own
    CPU seconds. /proc/stat cannot say: part of the kernel's work on the run's packets is system
    time there and belongs to no process, over a core of it on a path with delay."""
    return max(0.0, b.processes - a.processes - ours) / (b.at - a.at)


@dataclass
class MemorySampler:
    """Samples a scope's PSS and cgroup memory in a background thread."""

    scope: Scope
    interval: float = 1.0
    pss_peak: int = 0
    current_peak: int = 0
    _stop: threading.Event = field(default_factory=threading.Event)
    _thread: threading.Thread | None = None

    def sample(self) -> None:
        self.pss_peak = max(self.pss_peak, self.scope.pss())
        self.current_peak = max(self.current_peak, self.scope.memory_current() or 0)

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            self.sample()

    def start(self) -> None:
        if self._thread:
            return
        self.sample()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Ends the sampling with a last sample; stopping twice, or before a start, does nothing."""
        if not self._thread or self._stop.is_set():
            return
        self._stop.set()
        self._thread.join()
        self.sample()

    def __enter__(self) -> "MemorySampler":
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop()


def loadavg() -> list[float]:
    return [float(x) for x in Path("/proc/loadavg").read_text().split()[:3]]


def raise_nofile() -> int:
    import resource

    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    target = min(hard, 1 << 20)
    if soft < target:
        resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
    return target


@dataclass
class Finished:
    returncode: int
    cpu_seconds: float
    wall_seconds: float
    max_rss_bytes: int


def run_pinned(
    argv: list[str], cpus: tuple[int, ...], log: Path, cwd: Path | None = None,
    ready: tuple[str, Callable[[], object]] | None = None,
) -> Finished:
    """Run a short-lived process (a load generator) pinned to `cpus`.

    CPU time comes from wait4's rusage, which covers every thread of the
    process, so no cgroup is needed for a single-process tool.

    With `ready`, a line and a function, the process prepares itself, prints the line and waits for
    one on its standard input. The function runs in between, and time and CPU time count from there.
    """
    with log.open("ab") as out:
        start = time.monotonic()
        proc = subprocess.Popen(
            ["taskset", "-c", cpulist(cpus), *argv],
            stdout=out,
            stderr=subprocess.STDOUT,
            stdin=subprocess.PIPE if ready else subprocess.DEVNULL,
            cwd=cwd,
        )
        prepared = 0.0
        if ready:
            with proc.stdin:
                line, begin = ready
                if _says(proc.pid, log, line):
                    begin()
                    prepared = _cpu_seconds(proc.pid)
                    start = time.monotonic()
                    proc.stdin.write(b"\n")
        _, status, usage = os.wait4(proc.pid, 0)
        proc.returncode = os.waitstatus_to_exitcode(status)
        return Finished(
            proc.returncode,
            usage.ru_utime + usage.ru_stime - prepared,
            time.monotonic() - start,
            usage.ru_maxrss * 1024,
        )


def _says(pid: int, log: Path, line: str) -> bool:
    """Wait until the process has printed `line`, or has ended without."""
    while line.encode() not in log.read_bytes():
        if os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT):
            return False
        time.sleep(0.01)
    return True


def _cpu_seconds(pid: int) -> float:
    """The CPU time a running process has used, all of its threads together."""
    fields = Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
