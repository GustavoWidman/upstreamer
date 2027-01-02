"""CPU layout per profile and the fixed ports every server listens on.

Each bench host has its own layout, picked by hostname; a host without one
gets the bench VM's.

On the 16-vCPU bench VM, CPUs 0 and 1 are left to the harness, sshd and the
host's own services. The origin, the proxy and the load generator each get
disjoint CPU sets so none of them steals cycles from another. The layouts leave
vCPUs 11/12 to 15 idle on purpose: the bench VM's 16 vCPUs share a
power-limited 8-core mobile CPU, and past about 10 busy vCPUs hypervisor steal
climbs and total throughput falls.

A 2-vCPU host has no such room: `pair` gives the proxy vCPU 1 alone and puts
the origin, the load generator and the harness itself on vCPU 0, so that
vCPU's idle fraction says whether the client side limited the run.

desktop-nixos is a bare-metal i9-13900K: P-cores are CPUs 0-15 as SMT sibling
pairs (0,1), (2,3), ..., E-cores are CPUs 16-31. The proxy gets one thread on
each of its P-cores and the sibling stays idle, so it never shares a core.
The origin gets three whole P-cores, the load generator all 16 E-cores: on 8
of them wrk saturated before the proxy in `wide` `large-upload` and h2load in
`wide` `static-h2`.

bench-epyc-7443p is a rented server with one AMD EPYC 7443P: 24 cores in four
groups of six (0-5, 6-11, 12-17, 18-23), each with an L3 cache of its own, and
CPU n+24 is the SMT sibling of CPU n. The proxy gets one thread on each of its
cores, and the rest of its group stays idle, so no other role uses its cache.
The origin has the first group less the harness's core, the load generator the
last two groups.

bench-epyc-7313p is the same with 16 cores in four groups of four (0-3, 4-7,
8-11, 12-15), and CPU n+16 the SMT sibling of CPU n.
"""

import os
import socket
from dataclasses import dataclass
from pathlib import Path

HOST = "127.0.0.1"
_OFFSET = int(os.environ.get("BENCH_PORT_OFFSET", "0"))
ORIGIN_PORT = 18080 + _OFFSET
ORIGIN_PORT2 = 18081 + _OFFSET
ORIGIN_TLS_PORT = 18443 + _OFFSET
ORIGIN_PORTS = (ORIGIN_PORT, ORIGIN_PORT2, ORIGIN_TLS_PORT)
H1_PORT = 19080 + _OFFSET
TLS_PORT = 19443 + _OFFSET
STATIC_PORT = 19444 + _OFFSET
ADMIN_PORTS = (19900 + _OFFSET, 19901 + _OFFSET, 19902 + _OFFSET)


def cpulist(cpus: tuple[int, ...]) -> str:
    return ",".join(map(str, cpus))


def cpuranges(cpus: tuple[int, ...]) -> str:
    """The CPUs for a reader, runs of three or more as `first-last`."""
    runs: list[list[int]] = []
    for cpu in sorted(cpus):
        if runs and cpu == runs[-1][-1] + 1:
            runs[-1].append(cpu)
        else:
            runs.append([cpu])
    return ", ".join(f"{r[0]}-{r[-1]}" if len(r) > 2 else ", ".join(map(str, r)) for r in runs)


def cpumask(cpus: tuple[int, ...]) -> str:
    """The CPUs as a mask the way Linux reads one: hex, a comma before every 32 bits."""
    bits = sum(1 << cpu for cpu in set(cpus))
    words = []
    while True:
        words.append(bits & 0xFFFFFFFF)
        bits >>= 32
        if not bits:
            break
    return ",".join([f"{words[-1]:x}", *(f"{w:08x}" for w in reversed(words[:-1]))])


def parse_cpulist(text: str) -> set[int]:
    """The CPUs of a list as Linux writes it, such as `0-3,8`."""
    out = set()
    for part in text.split(","):
        lo, _, hi = part.partition("-")
        out |= set(range(int(lo), int(hi or lo) + 1))
    return out


@dataclass(frozen=True)
class Profile:
    name: str
    proxy: tuple[int, ...]
    origin: tuple[int, ...]
    loadgen: tuple[int, ...]
    description: str
    spare: tuple[int, ...] = ()
    harness: tuple[int, ...] = ()
    sink: tuple[int, ...] = ()
    quiet_cores_max: float = 1.0
    foreign_cores_max: float = 1.5

    @property
    def workers(self) -> int:
        return len(self.proxy)

    @property
    def sink_cpus(self) -> tuple[int, ...]:
        return self.sink or tuple(sorted({*self.proxy, *self.origin}))

    def loadgen_for(self, client_heavy: bool) -> tuple[int, ...]:
        return self.loadgen + self.spare if client_heavy else self.loadgen


@dataclass(frozen=True)
class Machine:
    """A bench host whose numbers are published: its layouts, and what the page says of its
    CPUs and of how the `fleet` layout uses them."""
    layouts: tuple[Profile, ...]
    is_a: str
    cpus: str
    roles: str


LAB = (
    Profile(
        "fleet",
        proxy=(2, 3),
        origin=(4, 5, 6),
        loadgen=(7, 8, 9, 10),
        description="proxy on 2 vCPUs, like the 2-core production hosts",
        spare=(11, 12),
    ),
    Profile(
        "wide",
        proxy=(2, 3, 4),
        origin=(5, 6, 7),
        loadgen=(8, 9, 10, 11),
        description="proxy on 3 vCPUs, the most this VM gives before hypervisor steal reaches the proxy",
        spare=(12, 13, 14),
    ),
    Profile(
        "pair",
        proxy=(1,),
        origin=(0,),
        loadgen=(0,),
        description="2-vCPU host: proxy alone on vCPU 1; origin, load generator and harness share vCPU 0",
        harness=(0,),
        quiet_cores_max=0.2,
        foreign_cores_max=0.2,
    ),
    Profile(
        "single",
        proxy=(2,),
        origin=(4, 5, 6),
        loadgen=(7, 8, 9, 10),
        description="proxy on 1 vCPU; used by the sensitivity check only",
        spare=(11, 12),
    ),
)

_DESKTOP_ORIGIN = tuple(range(10, 16))
_DESKTOP_LOADGEN = tuple(range(16, 32))
_DESKTOP_SINK = tuple(range(2, 16))

DESKTOP = (
    Profile(
        "fleet",
        proxy=(2, 4),
        origin=_DESKTOP_ORIGIN,
        loadgen=_DESKTOP_LOADGEN,
        sink=_DESKTOP_SINK,
        description="proxy on 2 P-cores, one thread each, like the 2-core production hosts",
    ),
    Profile(
        "wide",
        proxy=(2, 4, 6, 8),
        origin=_DESKTOP_ORIGIN,
        loadgen=_DESKTOP_LOADGEN,
        sink=_DESKTOP_SINK,
        description="proxy on 4 P-cores, one thread each",
    ),
    Profile(
        "single",
        proxy=(2,),
        origin=_DESKTOP_ORIGIN,
        loadgen=_DESKTOP_LOADGEN,
        sink=_DESKTOP_SINK,
        description="proxy on 1 P-core; used by the sensitivity check only",
    ),
)

def _epyc(cores: int, group: int) -> tuple[Profile, ...]:
    """The layouts of a one-socket EPYC whose cores share an L3 cache in groups, and whose SMT
    siblings are numbered after all of its cores."""
    def both(first: int, end: int) -> tuple[int, ...]:
        return (*range(first, end), *range(first + cores, end + cores))

    def layout(name: str, workers: int, description: str) -> Profile:
        return Profile(
            name,
            proxy=tuple(range(group, group + workers)),
            origin=both(1, group),
            loadgen=both(2 * group, cores),
            harness=both(0, 1),
            sink=both(1, 2 * group),
            description=description,
        )

    return (
        layout("fleet", 2, "proxy on 2 cores, one thread each, like the 2-core production hosts"),
        layout("wide", 4, "proxy on 4 cores, one thread each"),
        layout("single", 1, "proxy on 1 core; used by the sensitivity check only"),
    )


EPYC_7443P = _epyc(cores=24, group=6)
EPYC_7313P = _epyc(cores=16, group=4)

MACHINES = {
    "desktop-nixos": Machine(
        DESKTOP,
        is_a="a bare-metal Intel i9-13900K",
        cpus="CPUs 0-15 are its P-cores as SMT sibling pairs, and CPUs 16-31 are its E-cores.",
        roles="The proxy gets two P-cores, one thread on each, like the two-core hosts upstreamer runs on. Their SMT "
              "siblings stay idle. The harness runs on CPUs 0 and 1.",
    ),
    "bench-epyc-7443p": Machine(
        EPYC_7443P,
        is_a="a rented, bare-metal AMD EPYC 7443P",
        cpus="Its 24 cores are CPUs 0-23, in four groups of six that share an L3 cache each, and CPUs 24-47 are their "
             "SMT siblings in the same order.",
        roles="The proxy gets two cores, one thread on each, like the two-core hosts upstreamer runs on. Their SMT "
              "siblings and the other four cores of their group stay idle, so nothing else uses the proxy's L3 cache. "
              "The harness runs on CPUs 0 and 24.",
    ),
    "bench-epyc-7313p": Machine(
        EPYC_7313P,
        is_a="a rented, bare-metal AMD EPYC 7313P",
        cpus="Its 16 cores are CPUs 0-15, in four groups of four that share an L3 cache each, and CPUs 16-31 are "
             "their SMT siblings in the same order.",
        roles="The proxy gets two cores, one thread on each, like the two-core hosts upstreamer runs on. Their SMT "
              "siblings and the other two cores of their group stay idle, so nothing else uses the proxy's L3 cache. "
              "The harness runs on CPUs 0 and 16.",
    ),
}
PROFILES = {p.name: p for p in (MACHINES[socket.gethostname()].layouts if socket.gethostname() in MACHINES else LAB)}
CPU_DIR = Path("/sys/devices/system/cpu")


def misplaced(p: Profile, cpu_dir: Path = CPU_DIR) -> list[str]:
    """What keeps this machine from running a layout as it is meant: a CPU it does not have, or
    a proxy thread that shares its core with a sibling some role uses. A host of the layout's
    name whose firmware numbers the CPUs another way would measure something else."""
    roles = {"proxy": p.proxy, "origin": p.origin, "load generator": p.loadgen + p.spare, "harness": p.harness}
    online = parse_cpulist((cpu_dir / "online").read_text().strip())
    out = [f"CPU {cpu} of the {role} is not online" for role, cpus in roles.items() for cpu in cpus if cpu not in online]
    for cpu in p.proxy:
        if cpu not in online:
            continue
        core = parse_cpulist((cpu_dir / f"cpu{cpu}" / "topology" / "thread_siblings_list").read_text().strip())
        out += [f"proxy CPU {cpu} shares its core with CPU {other} of the {role}"
                for role, cpus in roles.items() for other in cpus if other in core and other != cpu]
    return out


def _cpus(spec: str) -> tuple[int, ...]:
    out: list[int] = []
    for part in spec.split("+"):
        lo, _, hi = part.partition("-")
        out += range(int(lo), int(hi or lo) + 1)
    return tuple(out)


def shared_loadgen(profiles: list[Profile]) -> tuple[int, ...]:
    """The CPUs that are the load generator's in every one of the layouts."""
    return tuple(sorted(set.intersection(*(set(p.loadgen) for p in profiles))))


def profile(name: str) -> Profile:
    """A named profile, or an ad-hoc layout written as
    `custom:p=2-3:o=4-7:l=8-15` (proxy, origin, load generator CPUs; join
    ranges with `+`). Ad-hoc layouts exist for harness checks, not baselines."""
    if name in PROFILES:
        return PROFILES[name]
    if not name.startswith("custom:"):
        raise SystemExit(f"unknown profile {name!r}; known: {', '.join(PROFILES)} or custom:p=..:o=..:l=..")
    roles = dict(kv.split("=") for kv in name.split(":")[1:])
    return Profile(name, _cpus(roles["p"]), _cpus(roles["o"]), _cpus(roles["l"]), "ad-hoc layout")
