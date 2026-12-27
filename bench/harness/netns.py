"""Network namespaces without root: a holder process that owns them, and the commands that
move a process into one.

The holder unshares a user namespace and a network namespace and maps the invoking user to uid
0 of the new user namespace, the admin namespace. As its root it owns three network
namespaces: its own, the proxy's, and one each that two children hold for the client and the
origin. A third child holds a nested user namespace that maps the invoking user back to its own
uid.

`enter` joins the admin user namespace, which the invoking user may do because it owns that
namespace, then one network namespace, then the nested user namespace, and execs the command.
The command runs under the user's own uid with no capability, as it would outside, so no server
sees itself as root and tries to drop privileges to an account the namespace does not map.
`run` stays in the admin namespace, as its root, with every capability over the three network
namespaces, which `ip` and `tc` need, and runs a batch of commands in it.

Joining a namespace changes neither a process's pid nor its cgroup, so systemd-run scopes,
taskset pinning, cgroup CPU and memory accounting and reads of /proc work as they do outside.

The holder prints its namespaces as one JSON line and exits when its stdin closes, which
happens when the harness exits, however it exits. Its children die with it.

    python3 -m harness.netns hold
    python3 -m harness.netns enter --user PID:INO --net PID:INO --inner PID:INO -- ARGV...
    python3 -m harness.netns run --user PID:INO --net ROLE=PID:INO... < commands.json
    python3 -m harness.netns get --user .. --net .. --inner .. URL
    python3 -m harness.netns ports-free --user .. --net .. --inner .. HOST PORT...
    python3 -m harness.netns connect-time --user .. --net .. --inner .. HOST PORT COUNT
    python3 -m harness.netns capture --user .. --net .. DEVICE SECONDS

Each namespace travels as the pid holding it and the namespace's inode, checked before joining,
so a pid the kernel reused after the holder died can never be joined by mistake.

This module imports only the standard library: it runs before every server, load generator and
helper the harness starts in a namespace.
"""

import argparse
import ctypes
import json
import os
import selectors
import signal
import socket
import statistics
import struct
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.request

PR_SET_PDEATHSIG = 1


def _write(path: str, text: str) -> None:
    with open(path, "w") as f:
        f.write(text)


def _die_with(parent: int) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0)
    if os.getppid() != parent:
        os._exit(1)


def _until_stdin_closes() -> None:
    while os.read(0, 4096):
        pass


def _child(setup, maps: tuple[str, str] | None = None) -> int:
    """Fork a child that runs `setup` (an unshare) and then waits for stdin to close. With
    `maps`, the parent writes the child's uid and gid maps once it has unshared its user
    namespace."""
    ready_r, ready_w = os.pipe()
    go_r, go_w = os.pipe()
    parent = os.getpid()
    pid = os.fork()
    if pid == 0:
        status = 1
        try:
            _die_with(parent)
            setup()
            os.write(ready_w, b"1")
            os.read(go_r, 1)
            _until_stdin_closes()
            status = 0
        except BaseException:
            traceback.print_exc()
        finally:
            os._exit(status)
    os.close(ready_w)
    os.close(go_r)
    if os.read(ready_r, 1) != b"1":
        raise OSError(f"namespace holder child {pid} failed to set up its namespace")
    if maps:
        _write(f"/proc/{pid}/uid_map", maps[0])
        _write(f"/proc/{pid}/gid_map", maps[1])
    os.write(go_w, b"1")
    return pid


def _ns(pid: int, kind: str) -> list[int]:
    return [pid, os.stat(f"/proc/{pid}/ns/{kind}").st_ino]


def hold() -> int:
    uid, gid = os.getuid(), os.getgid()
    try:
        os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET)
        _write("/proc/self/setgroups", "deny")
        _write("/proc/self/uid_map", f"0 {uid} 1")
        _write("/proc/self/gid_map", f"0 {gid} 1")
    except OSError as e:
        print(
            f"cannot create an unprivileged user namespace: {e}. The host forbids it "
            "(user.max_user_namespaces is 0, or a kernel or LSM setting restricts unprivileged "
            "user namespaces); the harness does not change host settings.",
            file=sys.stderr,
        )
        return 1
    me = os.getpid()
    client = _child(lambda: os.unshare(os.CLONE_NEWNET))
    origin = _child(lambda: os.unshare(os.CLONE_NEWNET))
    inner = _child(lambda: os.unshare(os.CLONE_NEWUSER), (f"{uid} 0 1", f"{gid} 0 1"))
    state = {
        "user": _ns(me, "user"),
        "inner": _ns(inner, "user"),
        "net": {"proxy": _ns(me, "net"), "client": _ns(client, "net"), "origin": _ns(origin, "net")},
    }
    print(json.dumps(state), flush=True)
    _until_stdin_closes()
    return 0


def _parse_ns(value: str) -> tuple[int, int]:
    pid, _, ino = value.partition(":")
    return int(pid), int(ino)


def _open(ns: tuple[int, int], kind: str) -> int:
    pid, ino = ns
    try:
        fd = os.open(f"/proc/{pid}/ns/{kind}", os.O_RDONLY | os.O_CLOEXEC)
    except FileNotFoundError:
        raise SystemExit(f"the bench's {kind} namespace holder (pid {pid}) has exited") from None
    if os.fstat(fd).st_ino != ino:
        os.close(fd)
        raise SystemExit(f"pid {pid} no longer holds the bench's {kind} namespace: its holder has exited")
    return fd


def _join(user: tuple[int, int], net: tuple[int, int] | None, inner: tuple[int, int] | None) -> None:
    """Join the admin user namespace, then a network namespace, then optionally the nested user
    namespace. Every file is opened before the first join."""
    steps = [(_open(user, "user"), os.CLONE_NEWUSER)]
    if net:
        steps.append((_open(net, "net"), os.CLONE_NEWNET))
    if inner:
        steps.append((_open(inner, "user"), os.CLONE_NEWUSER))
    for fd, kind in steps:
        os.setns(fd, kind)
        os.close(fd)


def enter(a: argparse.Namespace) -> int:
    argv = a.argv[1:] if a.argv[:1] == ["--"] else a.argv
    if not argv:
        raise SystemExit("enter: no command given")
    _join(a.user, a.net, a.inner)
    os.execvp(argv[0], argv)


def run(a: argparse.Namespace) -> int:
    """Run commands as root of the admin namespace, each in its role's network namespace. Reads
    a JSON list of {"role": .., "argv": [..]} from stdin and prints a JSON list of
    {"rc", "stdout", "stderr"}, stopping after the first command that fails unless it is marked
    "check": false. Instead of an argv a command may name a file of the namespace's /proc to
    "read" or to "write" a "value" to."""
    commands = json.load(sys.stdin)
    nets = {role: _open(ns, "net") for role, ns in a.net.items()}
    _join(a.user, None, None)
    results = []
    for cmd in commands:
        os.setns(nets[cmd["role"]], os.CLONE_NEWNET)
        if "write" in cmd:
            # A sysctl of the namespace: /proc/sys/net shows the writer's network namespace.
            try:
                _write(cmd["write"], cmd["value"])
                results.append({"rc": 0, "stdout": "", "stderr": ""})
            except OSError as e:
                results.append({"rc": 1, "stdout": "", "stderr": f"{cmd['write']}: {e}"})
        elif "read" in cmd:
            try:
                with open(cmd["read"]) as f:
                    results.append({"rc": 0, "stdout": f.read(), "stderr": ""})
            except OSError as e:
                results.append({"rc": 1, "stdout": "", "stderr": f"{cmd['read']}: {e}"})
        else:
            p = subprocess.run(cmd["argv"], capture_output=True, text=True, stdin=subprocess.DEVNULL)
            results.append({"rc": p.returncode, "stdout": p.stdout, "stderr": p.stderr})
        if results[-1]["rc"] and cmd.get("check", True):
            break
    print(json.dumps(results))
    return 0


def get(a: argparse.Namespace) -> int:
    """GET a URL from inside a network namespace: the body on stdout on a 200, else exit 1."""
    _join(a.user, a.net, a.inner)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(a.url, timeout=a.timeout) as r:
            body = r.read()
            status = r.status
    except urllib.error.HTTPError as e:
        print(f"HTTP {e.code}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"{type(e).__name__}: {e}", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(body)
    return 0 if status == 200 else 1


def ports_free(a: argparse.Namespace) -> int:
    """Wait until every port can be bound on HOST, as a server about to start would."""
    _join(a.user, a.net, a.inner)
    deadline = time.monotonic() + a.timeout
    for port in a.ports:
        while True:
            with socket.socket() as s:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    s.bind((a.host, port))
                    break
                except OSError:
                    if time.monotonic() > deadline:
                        print(f"port {port} is still in use", file=sys.stderr)
                        return 1
                    time.sleep(0.2)
    return 0


def connect_time(a: argparse.Namespace) -> int:
    """Time COUNT TCP connects to HOST:PORT. A connect returns once the SYN-ACK arrives, so each
    takes one round trip of the path plus the stacks' own time. Prints JSON in milliseconds."""
    _join(a.user, a.net, a.inner)
    times = []
    for _ in range(a.count):
        with socket.socket() as s:
            start = time.perf_counter()
            s.connect((a.host, a.port))
            times.append((time.perf_counter() - start) * 1e3)
            info = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 256)
        time.sleep(0.01)
    # struct tcp_info after its 8 one-byte fields: u32 rto, ato, snd_mss (offset 16), ..., pmtu
    # (60), rcv_ssthresh, rtt (68, microseconds), rttvar, snd_ssthresh, snd_cwnd, advmss (84).
    (snd_mss,) = struct.unpack_from("I", info, 16)
    (pmtu,) = struct.unpack_from("I", info, 60)
    (rtt_us,) = struct.unpack_from("I", info, 68)
    (advmss,) = struct.unpack_from("I", info, 84)
    print(json.dumps({
        "min_ms": min(times), "median_ms": statistics.median(times), "max_ms": max(times),
        "kernel_rtt_ms": rtt_us / 1e3, "snd_mss": snd_mss, "advmss": advmss, "pmtu": pmtu,
    }))
    return 0


# virtio_net_hdr, which AF_PACKET prefixes to each frame under PACKET_VNET_HDR: flags, gso_type,
# hdr_len, gso_size, csum_start, csum_offset.
VNET_HDR = struct.Struct("=BBHHHH")
SOL_PACKET = 263
PACKET_VNET_HDR = 15
PACKET_STATISTICS = 6
PACKET_OUTGOING = 4
ETH_P_ALL = 0x0003


def _count(out: dict, data: bytes, addr) -> None:
    if addr[2] != PACKET_OUTGOING or len(data) < VNET_HDR.size + 42:
        return
    _, gso_type, _, gso_size, _, _ = VNET_HDR.unpack_from(data)
    frame = data[VNET_HDR.size:]
    if struct.unpack_from("!H", frame, 12)[0] != 0x0800:
        return
    ihl = (frame[14] & 0x0F) * 4
    proto = {6: "tcp", 17: "udp"}.get(frame[23])
    if proto is None:
        return
    st = out.setdefault(
        proto, {"packets": 0, "gso_packets": 0, "frames": 0, "max_frame": 0, "max_udp_payload": 0, "fragments": 0}
    )
    # The More Fragments flag or an offset: the sender handed IP a datagram larger than the MTU.
    fragment = struct.unpack_from("!H", frame, 20)[0] & 0x3FFF
    if fragment:
        st["fragments"] += 1
    l4 = 0 if fragment & 0x1FFF else 8 if proto == "udp" else (frame[14 + ihl + 12] >> 4) * 4
    headers = 14 + ihl + l4
    payload = len(frame) - headers
    st["packets"] += 1
    if gso_type and gso_size and payload > gso_size:
        st["gso_packets"] += 1
        st["frames"] += -(-payload // gso_size)
        segment = gso_size
    else:
        st["frames"] += 1
        segment = payload
    st["max_frame"] = max(st["max_frame"], headers + segment)
    if proto == "udp" and not fragment:
        st["max_udp_payload"] = max(st["max_udp_payload"], segment)


def capture(a: argparse.Namespace) -> int:
    """Record the size of every IPv4 frame DEVICE sends until stdin closes, for at most
    SECONDS, as root of the admin namespace. Prints `ready` once the socket listens.

    A packet the stack hands the device as one GSO packet leaves a NIC as several: virtio's
    header gives its segment size, and the frame's own headers give the header length each
    segment repeats, so each counts as the frames a NIC would put on the wire. Prints JSON per
    protocol: packets seen, wire frames, the largest wire frame (Ethernet header included), IP
    fragments and, for UDP, the largest datagram payload."""
    _join(a.user, a.net, None)
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    s.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32 << 20)
    s.bind((a.device, 0))
    s.setblocking(False)
    sel = selectors.DefaultSelector()
    sel.register(s, selectors.EVENT_READ)
    sel.register(0, selectors.EVENT_READ)
    print("ready", flush=True)
    out: dict[str, dict] = {}
    deadline = time.monotonic() + a.seconds
    listening = True
    while listening and time.monotonic() < deadline:
        ready = {key.fd for key, _ in sel.select(0.2)}
        if 0 in ready and not os.read(0, 4096):
            listening = False
        # Read whatever is queued, also after stdin closed, so no sent frame is left behind.
        while True:
            try:
                data, addr = s.recvfrom(1 << 17)
            except BlockingIOError:
                break
            _count(out, data, addr)
    packets, drops = struct.unpack("II", s.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))
    print(json.dumps({"protocols": out, "socket_packets": packets, "socket_drops": drops}))
    return 0


def main() -> int:
    p = argparse.ArgumentParser(prog="harness.netns", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("hold").set_defaults(func=lambda a: hold())

    def joins(sp, inner=True):
        sp.add_argument("--user", type=_parse_ns, required=True)
        sp.add_argument("--net", type=_parse_ns, required=True)
        if inner:
            sp.add_argument("--inner", type=_parse_ns)

    sp = sub.add_parser("enter")
    joins(sp)
    sp.add_argument("argv", nargs=argparse.REMAINDER)
    sp.set_defaults(func=enter)

    sp = sub.add_parser("run")
    sp.add_argument("--user", type=_parse_ns, required=True)
    sp.add_argument("--net", action="append", required=True, help="ROLE=PID:INO")
    sp.set_defaults(func=run)

    sp = sub.add_parser("get")
    joins(sp)
    sp.add_argument("url")
    sp.add_argument("--timeout", type=float, default=5)
    sp.set_defaults(func=get)

    sp = sub.add_parser("ports-free")
    joins(sp)
    sp.add_argument("host")
    sp.add_argument("ports", type=int, nargs="+")
    sp.add_argument("--timeout", type=float, default=15)
    sp.set_defaults(func=ports_free)

    sp = sub.add_parser("connect-time")
    joins(sp)
    sp.add_argument("host")
    sp.add_argument("port", type=int)
    sp.add_argument("count", type=int)
    sp.set_defaults(func=connect_time)

    sp = sub.add_parser("capture")
    joins(sp, inner=False)
    sp.add_argument("device")
    sp.add_argument("seconds", type=float)
    sp.set_defaults(func=capture)

    a = p.parse_args()
    if a.cmd == "run":
        a.net = {role: _parse_ns(ns) for role, _, ns in (v.partition("=") for v in a.net)}
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
