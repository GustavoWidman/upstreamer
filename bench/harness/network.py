"""The network between the load generator, the proxy and the origin.

A path profile says what that network is. `loopback` puts every role on the host's loopback in
the host's own namespaces: no namespaces, a 65,536-byte MTU and no delay. Every other profile
puts each role in a network namespace of its own (netns.py, no root needed) and joins them with
two veth links:

    client [edge] ------------ [edge] proxy [back] ------------ [back] origin
           10.71.0.2                  10.71.0.1  10.72.0.1             10.72.0.2

The edge link carries the profile's MTU, delay and loss, as the path from users to the proxy
does. The backend link carries the MTU and nothing more, like origins in containers behind a
bridge on the proxy's host. The proxy namespace forwards between the two, so `direct` can send
the load to the origin across the same edge link. bench/client's own sink stands in the proxy's
place instead, in its namespace and on its address.

Delay and loss come from netem on both ends of the edge link, half the round trip each way.
netem draws loss once per packet it is handed, and a TCP or UDP GSO packet stands for up to 64
wire packets, so netem sits under a tbf whose bucket holds one full-size frame: tbf splits
every GSO packet into frames of the path's MTU before netem sees them, and its 1 Tbit/s rate
never shapes anything. Loss then falls on wire packets, whatever the sender batches, and the
qdisc counters count wire packets. netem holds each packet for the delay, so its queue holds
every packet in flight on the link; its limit is far above that at any rate the host reaches,
and every run compares netem's drops with the loss the profile asks for.

A qdisc is one lock. With a single one on each end, every CPU that sends waits for the others,
the proxy's for the load generator's too, and the link ends near 1.4 million TCP packets/s on
the bench host. So each end has EDGE_QUEUES transmit queues with a tbf and a netem of their own
under mq, as a NIC has a queue per CPU. A flow keeps to one queue, by its hash. The queues share
nothing, so the path still has no bottleneck and draws its loss for each packet alone.

A profile without delay or loss has no qdisc on the edge link: GSO packets cross the veth
whole, as a NIC with TSO and GRO would deliver them, and the MTU alone bounds TCP's segments
and QUIC's datagrams.

A path with delay keeps the packets of a flow in order by receive packet steering. netem hands
its due packets over on whichever CPU runs the qdisc at that moment, and veth queues them for
that CPU to receive: two packets of one flow handed over by two CPUs race, and the later one can
win. TCP then acknowledges out of order, and QUIC takes a packet overtaken by three for lost and
halves its rate. Both ends of the edge link steer every flow to one CPU by its hash, among the
load generator's, so no packet of a flow passes another and the proxy's CPUs do not receive for
the client. Writing a device's `rps_cpus` needs CAP_NET_ADMIN in the host's own user namespace,
but a network namespace has a default mask that its root may write, and every device created
after that takes it.
"""

import json
import math
import subprocess
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path

from .tools import tool
from .topology import cpumask

LOCAL = "127.0.0.1"
ROLES = ("client", "proxy", "origin")
EDGE = "edge"
BACK = "back"
# Each role's address on each link it has.
ADDRESSES = {
    ("client", EDGE): "10.71.0.2",
    ("proxy", EDGE): "10.71.0.1",
    ("proxy", BACK): "10.72.0.1",
    ("origin", BACK): "10.72.0.2",
}
PREFIX = 24
# Source addresses on the client's edge beside its own, 250 of them: bench/client binds each new
# connection to one, as connections from many users would arrive, so no single address runs out
# of ports or holds every TIME_WAIT. They are secondary addresses, so a tool that does not bind
# still sends from 10.71.0.2.
SOURCE_POOL = ("10.71.0", 3, 252)
# Transmit queues on each end of an edge link with qdiscs.
EDGE_QUEUES = 16
# The qdiscs of each: tbf only segments (a 1 Tbit/s rate never throttles), netem delays and drops.
TBF_RATE = "1000gbit"
ETHERNET_HEADER = 14
# Packets netem may hold. At 1500 bytes and a 75 ms one-way delay this is 18 GB/s in flight in
# one direction, beyond anything the host's veth carries; the per-run drop check proves it.
NETEM_LIMIT = 1_000_000
# A run's netem drops may exceed the expected loss by this many standard deviations (binomial)
# before the run is flagged.
DROP_SIGMAS = 4
# The UDP counters kept: datagrams sent and delivered, and those a full socket buffer dropped.
UDP_KEPT = ("OutDatagrams", "InDatagrams", "RcvbufErrors")
# The TCP counter kept: segments that arrived ahead of one still missing.
TCP_KEPT = ("TCPOFOQueue",)
# On a path with delay and no loss, the share of a role's packets that may arrive that way before
# the run is flagged: the path should hand every flow over in order. A few in a short run are no
# share: a flow that the kernel moves to another CPU may have one packet overtake another.
REORDERED_MAX = 1e-4
REORDERED_FEW = 8
# The mask of CPUs a network namespace's new devices steer the packets they receive to.
RPS_DEFAULT = "/proc/sys/net/core/rps_default_mask"
# Kernel modules each kind of path needs, and what fails without them.
VETH = "veth"
TBF = "sch_tbf"
NETEM = "sch_netem"


@dataclass(frozen=True)
class PathProfile:
    name: str
    description: str
    namespaced: bool = True
    mtu: int = 1500
    rtt_ms: float = 0.0
    loss_pct: float = 0.0
    sources: tuple[str, ...] = ()

    @property
    def netem(self) -> bool:
        return self.rtt_ms > 0 or self.loss_pct > 0

    @property
    def one_way_ms(self) -> float:
        return self.rtt_ms / 2

    def transfer_s(self, nbytes: int) -> float:
        """Seconds to allow one connection beyond a fixed timeout to move `nbytes` over this
        path: 40 round trips for handshakes and slow start, and on a lossy path the bytes at half
        the loss-limited TCP rate of the Mathis model, MSS / RTT · 1.22 / √p (a lossy path without
        delay takes the 200 ms minimum retransmission timeout as its round trip). Over inet-tail,
        4 MiB comes to about 20 s; a path without delay or loss adds nothing."""
        if not self.netem:
            return 0.0
        rtt = self.rtt_ms / 1000
        allowed = 40 * rtt
        if self.loss_pct > 0:
            mss = self.mtu - 52
            rate = mss / (rtt or 0.2) * 1.22 / math.sqrt(self.loss_pct / 100)
            allowed += nbytes / (rate / 2)
        return allowed

    @property
    def modules(self) -> tuple[str, ...]:
        if not self.namespaced:
            return ()
        return (VETH, TBF, NETEM) if self.netem else (VETH,)

    def as_dict(self) -> dict:
        return {k: v for k, v in asdict(self).items() if k not in ("description", "sources")}


LOOPBACK = PathProfile(
    "loopback",
    "every role on the host's loopback: no namespaces, 65,536-byte MTU, no delay or loss",
    namespaced=False,
    mtu=65536,
)

PATHS = {
    p.name: p
    for p in (
        LOOPBACK,
        # Cloudflare measured the path MTU of its client connections in 2025: 1500 bytes at the
        # median and p90, 1420 at p10.
        PathProfile(
            "lan",
            "1500-byte MTU, no delay or loss: a client on the proxy's own network, or a CDN or "
            "load balancer next to it",
            sources=("https://blog.cloudflare.com/measuring-network-connections-at-scale/",),
        ),
        # Facebook's edge, 2019: half of all sessions have a MinRTT under 39 ms. Google's QUIC
        # deployment, 2017: the TCP retransmission rate is 0% at the median.
        PathProfile(
            "inet",
            "1500-byte MTU, 40 ms round trip, no loss: the median user",
            rtt_ms=40,
            sources=(
                "https://dl.acm.org/doi/10.1145/3355369.3355567",
                "https://research.google/pubs/the-quic-transport-protocol-design-and-internet-scale-deployment/",
            ),
        ),
        # 80% of Facebook's sessions have a MinRTT under 78 ms. The loss is the path's own, what
        # a light flow loses: the FCC's Measuring Broadband America panel (2023) echoes about
        # 2,000 small UDP packets an hour from each home, and at peak hours at least 85% of the
        # panelists of every ISP lose under 0.4% of them, a round trip, so under 0.2% each way at
        # p80. A retransmission rate is not that: Google's 2% at p80 (QUIC, 2017) comes from
        # video playbacks, bulk flows that fill buffers and lose their own packets, which this
        # emulation has no bottleneck to cause. On Google's web traffic (Flach et al., 2013) the
        # average retransmission rate was 2.5% yet only 6.1% of HTTP replies saw any loss; 2%
        # independent loss would cost 23% of this mix's responses a packet, 0.2% costs 4.3%.
        PathProfile(
            "inet-tail",
            "1500-byte MTU, 80 ms round trip, 0.2% loss each way: a user at the 80th percentile",
            rtt_ms=80,
            loss_pct=0.2,
            sources=(
                "https://dl.acm.org/doi/10.1145/3355369.3355567",
                "https://data.fcc.gov/download/measuring-broadband-america/2023/2023-Fixed-Measuring-Broadband-America-Report.pdf",
                "https://research.google/pubs/reducing-web-latency-the-virtue-of-gentle-aggression/",
            ),
        ),
    )
}


def path_profile(name: str) -> PathProfile:
    """A named path profile, or an ad-hoc one written as `custom:rtt=40:loss=0.5:mtu=1500`
    (round trip in ms, loss in percent per direction; omitted values are 0 and 1500). Ad-hoc
    paths exist for harness checks, not baselines."""
    if name in PATHS:
        return PATHS[name]
    base, *pairs = name.split(":")
    if base != "custom":
        raise SystemExit(f"unknown path {name!r}; known: {', '.join(PATHS)} or custom:rtt=..:loss=..:mtu=..")
    try:
        values = dict(kv.split("=") for kv in pairs)
    except ValueError:
        raise SystemExit(f"path {name!r}: write each value as key=value") from None
    allowed = {"rtt", "loss", "mtu"}
    unknown = set(values) - allowed
    if unknown:
        raise SystemExit(f"path {name!r}: unknown keys {sorted(unknown)}; known: {', '.join(sorted(allowed))}")
    mtu = int(values.get("mtu", 1500))
    if not 1280 <= mtu <= 9000:
        raise SystemExit(f"path {name!r}: MTU {mtu} outside 1280..9000")
    return PathProfile(
        name, "ad-hoc path", mtu=mtu, rtt_ms=float(values.get("rtt", 0)), loss_pct=float(values.get("loss", 0)),
    )


class NetworkError(RuntimeError):
    pass


def softnet_dropped() -> int:
    """Packets the kernel dropped because a CPU's input backlog was full, summed over CPUs.
    veth delivers through that backlog, so a drop here is loss the path did not ask for."""
    total = 0
    with open("/proc/net/softnet_stat") as f:
        for line in f:
            total += int(line.split()[1], 16)
    return total


def protocol_counters(text: str, protocol: str) -> dict[str, int]:
    """One protocol's counters in a /proc/net/snmp or netstat, such as `Udp` or `TcpExt`: a line
    of names, then a line of values."""
    names, values = (line.split()[1:] for line in text.splitlines() if line.startswith(f"{protocol}:"))
    return dict(zip(names, map(int, values)))


def time_wait(tcp, ports) -> int:
    """The connections to a remote port of `ports` in TIME_WAIT, of the lines of a
    /proc/PID/net/tcp or tcp6. The third column is the remote address, the fourth the state,
    in hex."""
    suffixes = tuple(f":{port:04X}" for port in ports)
    rows = (line.split(maxsplit=4) for line in tcp)
    return sum(row[3] == "06" and row[2].endswith(suffixes) for row in rows)


class Network:
    """The loopback network: every role uses 127.0.0.1 in the host's own namespaces, and
    commands run as they are."""

    namespaced = False

    def __init__(self, profile: PathProfile = LOOPBACK):
        self.profile = profile

    server_host = LOCAL
    origin_host = LOCAL
    client_host = LOCAL
    # The client's source-address pool as bench/client takes it, or None to let the kernel pick.
    client_sources: str | None = None

    def argv(self, role: str, argv: list[str]) -> list[str]:
        """The command that runs `argv` in `role`'s namespace, as the invoking user."""
        return list(argv)

    def get(self, role: str, url: str, timeout: float = 5) -> bytes:
        """The body of a GET from `role`'s namespace; OSError unless it answers 200."""
        import urllib.request

        with urllib.request.urlopen(url, timeout=timeout) as r:
            if r.status != 200:
                raise OSError(f"{url} answered {r.status}")
            return r.read()

    def ports_free(self, role: str, host: str, ports, timeout: float = 15) -> None:
        import socket
        import time

        deadline = time.monotonic() + timeout
        for port in ports:
            while True:
                with socket.socket() as s:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    try:
                        s.bind((host, port))
                        break
                    except OSError:
                        if time.monotonic() > deadline:
                            raise RuntimeError(f"port {port} is still in use")
                        time.sleep(0.2)

    def ports_held(self, role: str, ports) -> int:
        """Local ports of `role`'s namespace that closed connections to `ports` still hold."""
        proc = Path(f"/proc/{self.pid(role) or 'self'}/net")
        return sum(time_wait((proc / table).read_text().splitlines(), ports) for table in ("tcp", "tcp6"))

    def pid(self, role: str) -> int | None:
        """A process in `role`'s namespace; None for the harness's own."""
        return None

    def counters(self) -> dict | None:
        return None

    def window(self, before: dict | None, after: dict | None) -> tuple[dict | None, list[str]]:
        return None, []

    def close(self) -> None:
        pass

    def __enter__(self) -> "Network":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


class Namespaces(Network):
    """Three network namespaces held by one holder process (netns.py), joined by the edge and
    backend links, with the profile's qdiscs on the edge link."""

    namespaced = True
    server_host = ADDRESSES["proxy", EDGE]
    origin_host = ADDRESSES["origin", BACK]
    client_host = ADDRESSES["client", EDGE]
    client_sources = f"{SOURCE_POOL[0]}.{SOURCE_POOL[1]}-{SOURCE_POOL[2]}"

    def __init__(self, profile: PathProfile, log: Path, steer_to: tuple[int, ...]):
        super().__init__(profile)
        self._steer_to = steer_to
        self._log_path = log
        self._log = log.open("ab")
        self.holder = subprocess.Popen(
            [sys.executable, "-P", "-m", "harness.netns", "hold"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self._log,
            start_new_session=True,
        )
        line = self.holder.stdout.readline()
        if not line:
            self.holder.wait()
            self._log.close()
            raise NetworkError(f"the namespace holder exited: {log.read_text(errors='replace').strip()[-2000:]}")
        self.state = json.loads(line)
        try:
            self._check_kernel()
            self._setup()
        except BaseException:
            self.close()
            raise

    # How each namespace is passed to netns.py: pid and inode.
    def _ns(self, key: list[int]) -> str:
        return f"{key[0]}:{key[1]}"

    def _join(self, sub: str, role: str, inner: bool = True) -> list[str]:
        args = [sys.executable, "-P", "-m", "harness.netns", sub, "--user", self._ns(self.state["user"]),
                "--net", self._ns(self.state["net"][role])]
        if inner:
            args += ["--inner", self._ns(self.state["inner"])]
        return args

    def pid(self, role: str) -> int:
        return self.state["net"][role][0]

    def net_inode(self, role: str) -> int:
        return self.state["net"][role][1]

    def argv(self, role: str, argv: list[str]) -> list[str]:
        return [*self._join("enter", role), "--", *argv]

    def get(self, role: str, url: str, timeout: float = 5) -> bytes:
        p = subprocess.run([*self._join("get", role), "--timeout", str(timeout), url],
                           capture_output=True, timeout=timeout + 10)
        if p.returncode:
            raise OSError(f"GET {url} from the {role} namespace: {p.stderr.decode(errors='replace').strip()}")
        return p.stdout

    def ports_free(self, role: str, host: str, ports, timeout: float = 15) -> None:
        p = subprocess.run([*self._join("ports-free", role), "--timeout", str(timeout), host, *map(str, ports)],
                           capture_output=True, text=True, timeout=timeout + 10)
        if p.returncode:
            raise RuntimeError(p.stderr.strip() or f"ports {list(ports)} not free in the {role} namespace")

    def run(self, commands: list[dict]) -> list[dict]:
        """Run commands as root of the admin namespace: each {"role", "argv"} in its role's
        network namespace. Fails on the first failing command unless it says "check": false."""
        argv = [sys.executable, "-P", "-m", "harness.netns", "run", "--user", self._ns(self.state["user"])]
        for role in ROLES:
            argv += ["--net", f"{role}={self._ns(self.state['net'][role])}"]
        p = subprocess.run(argv, input=json.dumps(commands), capture_output=True, text=True, timeout=60)
        if p.returncode:
            raise NetworkError(f"netns run failed: {p.stderr.strip()[-2000:]}")
        results = json.loads(p.stdout)
        for cmd, res in zip(commands, results):
            if res["rc"] and cmd.get("check", True):
                what = (" ".join(cmd["argv"]) if "argv" in cmd else f"reading {cmd['read']}" if "read" in cmd
                        else f"writing {cmd['value']} to {cmd['write']}")
                raise NetworkError(
                    f"{what} in the {cmd['role']} namespace failed: {res['stderr'].strip()}"
                    + _permission_hint(res["stderr"])
                )
        return results

    def _ip(self) -> str:
        return tool("iproute2").exe("ip")

    def _tc(self) -> str:
        return tool("iproute2").exe("tc")

    def _check_kernel(self) -> None:
        """Ask the kernel for a veth pair and each qdisc the path uses, and stop with the names
        of the modules that are missing: an unprivileged namespace cannot load a module, and
        whether the kernel loads one on demand for it depends on the host."""
        ip, tc = self._ip(), self._tc()
        probes = [(VETH, {"role": "proxy", "argv": [ip, "link", "add", "probe-a", "type", "veth", "peer", "name", "probe-b"]})]
        if self.profile.netem:
            probes += [
                (TBF, {"role": "client", "argv": [tc, "qdisc", "add", "dev", "lo", "root", "handle", "1:", "tbf",
                                                   "rate", TBF_RATE, "burst", "65550", "limit", "100000"]}),
                (NETEM, {"role": "origin", "argv": [tc, "qdisc", "add", "dev", "lo", "root", "handle", "1:", "netem",
                                                     "limit", "1000"]}),
            ]
        commands = [dict(cmd, check=False) for _, cmd in probes]
        results = self.run(commands)
        missing, denied = [], []
        for (module, cmd), res in zip(probes, results):
            if res["rc"] == 0:
                continue
            if "not permitted" in res["stderr"].lower():
                denied.append(f"{' '.join(cmd['argv'][1:])}: {res['stderr'].strip()}")
            else:
                missing.append((module, res["stderr"].strip()))
        if denied:
            raise NetworkError("; ".join(denied) + _permission_hint("not permitted"))
        if self.profile.netem and self.run([{"role": "proxy", "read": RPS_DEFAULT, "check": False}])[0]["rc"]:
            raise NetworkError(
                f"the {self.profile.name} path steers each flow's packets to one CPU through {RPS_DEFAULT}, which "
                f"this kernel does not have: it takes Linux 6.3 with CONFIG_RPS"
            )
        if missing:
            names = " ".join(m for m, _ in missing)
            raise NetworkError(
                f"the {self.profile.name} path needs the kernel modules {', '.join(m for m, _ in missing)}, "
                f"which this kernel does not have loaded ({'; '.join(f'{m}: {e}' for m, e in missing)}). "
                f"An unprivileged user namespace cannot load a module. Load them as root with "
                f"`modprobe {names}`, or on NixOS add them to boot.kernelModules."
            )
        self.run([
            {"role": "proxy", "argv": [ip, "link", "del", "probe-a"], "check": False},
            {"role": "client", "argv": [tc, "qdisc", "del", "dev", "lo", "root"], "check": False},
            {"role": "origin", "argv": [tc, "qdisc", "del", "dev", "lo", "root"], "check": False},
        ])

    def _setup(self) -> None:
        ip, tc, p = self._ip(), self._tc(), self.profile
        cmds = [{"role": role, "argv": [ip, "link", "set", "lo", "up"]} for role in ROLES]

        def link(name: str, peer: str, queues: int = 1) -> dict:
            end = [name, "numtxqueues", str(queues), "numrxqueues", str(queues)]
            return {"role": "proxy", "argv": [ip, "link", "add", *end, "type", "veth",
                                              "peer", "name", *end, "netns", str(self.pid(peer))]}

        if p.netem:
            def steer(role: str, cpus: tuple[int, ...]) -> dict:
                return {"role": role, "write": RPS_DEFAULT, "value": cpumask(cpus)}

            # The edge link's ends take the mask as they are created; the backend link has no
            # netem and gets none.
            cmds += [steer("client", self._steer_to), steer("proxy", self._steer_to), link(EDGE, "client", EDGE_QUEUES),
                     steer("proxy", ()), link(BACK, "origin")]
        else:
            cmds += [link(EDGE, "client"), link(BACK, "origin")]
        for (role, dev), addr in ADDRESSES.items():
            cmds += [
                {"role": role, "argv": [ip, "addr", "add", f"{addr}/{PREFIX}", "dev", dev]},
                {"role": role, "argv": [ip, "link", "set", "dev", dev, "mtu", str(p.mtu), "up"]},
            ]
        pool = self._log_path.with_name(self._log_path.stem + "-sources.batch")
        pool.write_text("".join(
            f"addr add {SOURCE_POOL[0]}.{d}/{PREFIX} dev {EDGE}\n" for d in range(SOURCE_POOL[1], SOURCE_POOL[2] + 1)
        ))
        cmds += [
            {"role": "client", "argv": [ip, "-batch", str(pool)]},
            {"role": "client", "argv": [ip, "route", "add", "default", "via", ADDRESSES["proxy", EDGE]]},
            {"role": "origin", "argv": [ip, "route", "add", "default", "via", ADDRESSES["proxy", BACK]]},
            {"role": "proxy", "write": "/proc/sys/net/ipv4/ip_forward", "value": "1"},
            # A port whose connection closed over a second ago takes a new one, as the kernel
            # allows by default on loopback alone. oha connects from one address, and a server
            # that lets the client close first would use up its ports within seconds.
            {"role": "client", "write": "/proc/sys/net/ipv4/tcp_tw_reuse", "value": "1"},
        ]
        if p.netem:
            netem = ["netem", "limit", str(NETEM_LIMIT)]
            if p.rtt_ms:
                netem += ["delay", f"{p.one_way_ms:g}ms"]
            if p.loss_pct:
                netem += ["loss", f"{p.loss_pct:g}%"]
            tbf = ["tbf", "rate", TBF_RATE, "burst", str(p.mtu + ETHERNET_HEADER), "limit", "1000000"]
            for role in ("proxy", "client"):
                def add(parent: list[str], handle: int, qdisc: list[str]) -> dict:
                    return {"role": role, "argv": [tc, "qdisc", "add", "dev", EDGE, *parent, "handle", f"{handle:x}:", *qdisc]}

                cmds.append(add(["root"], 1, ["mq"]))
                for queue in range(1, EDGE_QUEUES + 1):
                    segment, delay = 0x100 + queue, 0x200 + queue
                    cmds += [add(["parent", f"1:{queue:x}"], segment, tbf), add(["parent", f"{segment:x}:1"], delay, netem)]
        self.run(cmds)

    def counters(self) -> dict:
        """Packet and drop counters of every link end and of each end's edge qdiscs, summed over its
        queues, the host's backlog drops, the datagrams each role's sockets took and dropped, and
        the TCP segments each role received out of order."""
        ip, tc = self._ip(), self._tc()
        cmds = [{"role": role, "argv": [ip, "-s", "-j", "link", "show"]} for role in ROLES]
        # /proc/thread-self, not /proc/net: a process may hold threads in several namespaces.
        cmds += [{"role": role, "read": f"/proc/thread-self/net/{f}"} for f in ("snmp", "netstat") for role in ROLES]
        if self.profile.netem:
            cmds += [{"role": role, "argv": [tc, "-s", "-j", "qdisc", "show", "dev", EDGE]} for role in ("proxy", "client")]
        res = self.run(cmds)
        links = {}
        for role, r in zip(ROLES, res):
            for dev in json.loads(r["stdout"]):
                if dev["ifname"] in (EDGE, BACK):
                    s = dev.get("stats64") or dev.get("stats") or {}
                    links[f"{role}/{dev['ifname']}"] = {
                        f"{d}_{k}": (s.get(d) or {}).get(k, 0) for d in ("rx", "tx") for k in ("packets", "bytes", "dropped", "errors")
                    }
        def kept(protocol: str, names: tuple[str, ...], results: list[dict]) -> dict:
            return {role: {k: v for k, v in protocol_counters(r["stdout"], protocol).items() if k in names}
                    for role, r in zip(ROLES, results)}

        udp = kept("Udp", UDP_KEPT, res[len(ROLES):])
        tcp = kept("TcpExt", TCP_KEPT, res[2 * len(ROLES):])
        qdiscs = {}
        for role, r in zip(("proxy", "client"), res[3 * len(ROLES):]):
            for q in json.loads(r["stdout"]):
                if q.get("kind") in ("netem", "tbf"):
                    total = qdiscs.setdefault(f"{role}/{q['kind']}", Counter())
                    total.update({k: q.get(k, 0) for k in ("packets", "bytes", "drops", "overlimits", "requeues", "qlen", "backlog")})
        return {"softnet_dropped": softnet_dropped(), "links": links, "udp": udp, "tcp": tcp, "qdiscs": qdiscs}

    def window(self, before: dict | None, after: dict | None) -> tuple[dict | None, list[str]]:
        """What the path did during a measured window, and its flags. Two make a run invalid:
        `packet_drops` when a link, tbf or the host's input backlog dropped packets, and
        `netem_overdrop` when netem dropped more than the configured loss explains, which only
        a full queue would do. `reordered` is a note: TCP segments overtook each other on a path
        that lost none."""
        if not before or not after:
            return None, []
        flags = []
        out: dict = {"softnet_dropped": after["softnet_dropped"] - before["softnet_dropped"], "links": {}, "netem": {}}
        for name, a in after["links"].items():
            b = before["links"].get(name, {})
            out["links"][name] = {k: v - b.get(k, 0) for k, v in a.items()}
        for proto in ("udp", "tcp"):
            out[proto] = {role: {k: v - before[proto][role][k] for k, v in a.items()} for role, a in after[proto].items()}
        # tbf counts every packet its child netem drops, the configured loss included, as a
        # drop of its own; only the drops beyond netem's are tbf's.
        def dropped(key: str) -> int:
            return after["qdiscs"].get(key, {}).get("drops", 0) - before["qdiscs"].get(key, {}).get("drops", 0)

        out["tbf_dropped"] = sum(max(0, dropped(f"{role}/tbf") - dropped(f"{role}/netem")) for role in ("proxy", "client"))
        if out["softnet_dropped"] or out["tbf_dropped"] or any(d["rx_dropped"] or d["tx_dropped"] for d in out["links"].values()):
            flags.append("packet_drops")
        p = self.profile.loss_pct / 100
        for role, direction in (("proxy", "to_client"), ("client", "to_proxy")):
            key = f"{role}/netem"
            if key not in after["qdiscs"]:
                continue
            a, b = after["qdiscs"][key], before["qdiscs"].get(key, {})
            sent = a["packets"] - b.get("packets", 0)
            dropped = a["drops"] - b.get("drops", 0)
            queued = a["qlen"] - b.get("qlen", 0)
            offered = sent + dropped + queued
            expected = p * offered
            allowed = expected + DROP_SIGMAS * math.sqrt(offered * p * (1 - p)) + (1 if p else 0)
            out["netem"][direction] = {
                "offered": offered, "sent": sent, "dropped": dropped, "expected_dropped": expected,
                "allowed_dropped": allowed, "loss_pct": 100 * dropped / offered if offered else 0.0,
            }
            if dropped > allowed:
                flags.append("netem_overdrop")
        if self.profile.netem and not self.profile.loss_pct and not flags and any(
            out["tcp"][role]["TCPOFOQueue"] > max(REORDERED_FEW, REORDERED_MAX * out["links"][f"{role}/{EDGE}"]["rx_packets"])
            for role in ("client", "proxy")
        ):
            flags.append("reordered")
        return out, sorted(set(flags))

    def close(self) -> None:
        if self.holder.poll() is None:
            try:
                self.holder.stdin.close()
            except OSError:
                pass
            try:
                self.holder.wait(10)
            except subprocess.TimeoutExpired:
                self.holder.kill()
                self.holder.wait()
        self._log.close()


def _permission_hint(stderr: str) -> str:
    if "not permitted" not in stderr.lower():
        return ""
    return (
        " The host lets unprivileged processes create user namespaces but not administer their "
        "network namespaces (Ubuntu's kernel.apparmor_restrict_unprivileged_userns=1 does this); "
        "the harness does not change host settings."
    )


def open_network(profile: PathProfile, log: Path, steer_to: tuple[int, ...]) -> Network:
    """The network of a path. `steer_to` are the CPUs that receive the edge link's packets on a
    path with delay or loss: the load generator's."""
    if profile.netem and not steer_to:
        raise NetworkError(
            f"the {profile.name} path needs CPUs that are the load generator's in every layout of the run: "
            f"run one layout at a time"
        )
    return Namespaces(profile, log, steer_to) if profile.namespaced else Network(profile)
