import tempfile
import unittest
from pathlib import Path

from harness import network
from harness.network import BACK, EDGE, NetworkError, open_network, path_profile


class Recorded(network.Namespaces):
    """Namespaces that record the commands that would build them."""

    def __init__(self, path: str, log: Path, steer_to: tuple[int, ...]):
        self.profile, self._log_path, self._steer_to = path_profile(path), log, steer_to
        self.commands: list[dict] = []
        self._setup()

    def pid(self, role):
        return 1

    def _ip(self):
        return "ip"

    def _tc(self):
        return "tc"

    def run(self, commands):
        self.commands += commands


def masks_at_birth(commands: list[dict]) -> dict[str, dict[str, str]]:
    """The steering mask each role's namespace had when each link was created."""
    now = {role: "0" for role in network.ROLES}
    born = {}
    for cmd in commands:
        if cmd.get("write") == network.RPS_DEFAULT:
            now[cmd["role"]] = cmd["value"]
        elif cmd.get("argv", [])[1:3] == ["link", "add"]:
            born[cmd["argv"][3]] = dict(now)
    return born


def counters(packets: int = 0, early: int = 0) -> dict:
    """What a role's links and sockets counted once the client got `packets`, `early` of them out of order."""
    link = {"rx_packets": packets, "rx_dropped": 0, "tx_dropped": 0}
    return {"softnet_dropped": 0, "qdiscs": {}, "udp": {}, "links": {f"{role}/{EDGE}": dict(link) for role in ("client", "proxy")},
            "tcp": {"client": {"TCPOFOQueue": early}, "proxy": {"TCPOFOQueue": 0}}}


class Order(unittest.TestCase):
    def test_a_share_of_early_segments_is_noted_and_a_few_are_not(self):
        with tempfile.TemporaryDirectory() as dir:
            path = Recorded("custom:rtt=20", Path(dir) / "network.log", (4, 5))
        for packets, early, noted in ((2_000, 1, False), (2_000, 9, True), (1_000_000, 100, False), (1_000_000, 101, True)):
            _, flags = path.window(counters(), counters(packets, early))
            self.assertEqual(flags, ["reordered"] if noted else [], (packets, early))


class Steering(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def born(self, path: str) -> dict:
        return masks_at_birth(Recorded(path, Path(self.dir.name) / "network.log", (4, 5)).commands)

    def test_a_delayed_path_steers_both_ends_of_the_edge_link_alone(self):
        for path in ("inet", "inet-tail", "custom:loss=1"):
            born = self.born(path)
            self.assertEqual((born[EDGE]["client"], born[EDGE]["proxy"]), ("30", "30"), path)
            self.assertEqual((born[BACK]["proxy"], born[BACK]["origin"]), ("0", "0"), path)

    def test_every_queue_of_a_delayed_path_segments_then_delays(self):
        commands = Recorded("inet-tail", Path(self.dir.name) / "network.log", (4, 5)).commands
        for role in ("client", "proxy"):
            qdiscs = [c["argv"][3:] for c in commands if c["role"] == role and c.get("argv", [])[:3] == ["tc", "qdisc", "add"]]
            handles = {q[q.index("handle") + 1]: q for q in qdiscs}
            self.assertEqual(len(handles), len(qdiscs))
            leaves = [q for q in qdiscs if "netem" in q]
            self.assertEqual(len(leaves), network.EDGE_QUEUES)
            queues = set()
            for leaf in leaves:
                self.assertIn("40ms", leaf)
                self.assertIn("0.2%", leaf)
                segment = handles[leaf[leaf.index("parent") + 1].removesuffix("1")]
                self.assertIn("tbf", segment)
                parent, queue = segment[segment.index("parent") + 1].split(":")
                self.assertIn("mq", handles[f"{parent}:"])
                queues.add(int(queue, 16))
            self.assertEqual(queues, set(range(1, network.EDGE_QUEUES + 1)))

    def test_a_path_without_netem_steers_nothing(self):
        self.assertEqual({mask for link in self.born("lan").values() for mask in link.values()}, {"0"})

    def test_a_delayed_path_needs_a_cpu_to_steer_to(self):
        with self.assertRaises(NetworkError):
            open_network(path_profile("inet"), Path(self.dir.name) / "network.log", ())
