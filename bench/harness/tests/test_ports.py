"""How a run waits for the ports that closed connections of the one before still hold."""

import unittest
from unittest import mock

from harness import runner
from harness.network import Namespaces
from harness.topology import ORIGIN_PORTS


class Net:
    def __init__(self, held: int, ends: bool):
        self.held, self.ends, self.ended = held, ends, []

    def ports_held(self, role: str, ports) -> int:
        return self.held

    def end_closed(self, role: str, ports) -> None:
        self.ended.append((role, tuple(ports)))
        if self.ends:
            self.held = 0


class Ports(unittest.TestCase):
    def test_closed_connections_are_ended_and_not_waited_for(self):
        net, said = Net(9_000, ends=True), []
        got = runner.wait_ports(net, said.append, max_wait_s=5)
        self.assertEqual((net.ended, said), ([("proxy", ORIGIN_PORTS)], []))
        self.assertEqual((got["ports_held_before"], got["ports_held"]), (9_000, 0))
        self.assertLess(got["ports_waited_s"], 1)

    def test_a_few_are_no_reason_and_a_network_that_cannot_waits(self):
        few = Net(runner.PORTS_HELD_MAX, ends=True)
        runner.wait_ports(few, max_wait_s=0)
        self.assertEqual(few.ended, [])
        said = []
        self.assertEqual(runner.wait_ports(Net(9_000, ends=False), said.append, max_wait_s=0)["ports_held"], 9_000)
        self.assertEqual(len(said), 1)

    def test_only_closed_connections_to_the_origin_are_ended(self):
        ran = []

        class Recorder(Namespaces):
            def __init__(self):
                pass

            def run(self, commands):
                ran.extend(commands)

        with mock.patch("harness.network.tool") as tool:
            tool.return_value.exe.return_value = "ss"
            Recorder().end_closed("proxy", (18080, 18081))
        self.assertEqual(ran[0]["role"], "proxy")
        self.assertEqual(ran[0]["argv"], ["ss", "-K", "-Htan", "state", "time-wait", "( dport = :18080 or dport = :18081 )"])


if __name__ == "__main__":
    unittest.main()
