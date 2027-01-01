"""h1-tls-10k: 10,000 connections with a request in flight each, opened before the window begins."""

import dataclasses
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

from harness import procs
from harness.competitors import httpd
from harness.scenarios import ORIGIN_IDLE, SCENARIOS
from harness.servers import Context, registry

MANY, FEW = SCENARIOS["h1-tls-10k"], SCENARIOS["h1-tls"]


def context(scenario, workers: int = 2) -> Context:
    root = Path("/run-dir")
    return Context(root, root / "c", workers, "2-3", root / "cert", root / "key", root / "both", root / "www", root, scenario)


class Load(unittest.TestCase):
    def test_it_is_h1_tls_with_more_connections(self):
        a, b = dataclasses.asdict(FEW), dataclasses.asdict(MANY)
        self.assertEqual({k for k in a if a[k] != b[k]}, {"name", "description", "connections", "loadgen"})
        self.assertEqual((MANY.connections, MANY.in_flight, MANY.unit), (10_000, 10_000, "request"))
        for name, server in registry().items():
            if name != "direct":
                self.assertEqual(server.runs(MANY), server.runs(FEW), name)

    def test_only_a_load_that_opens_first_is_measured_from_its_word(self):
        self.assertEqual({s.name for s in SCENARIOS.values() if s.opens_first}, {"h1-tls-10k", "ws"})


class Servers(unittest.TestCase):
    def test_a_limit_on_idle_origin_connections_is_no_limit_here(self):
        for scenario in SCENARIOS.values():
            want = 10_000 if scenario is MANY else ORIGIN_IDLE
            self.assertEqual(context(scenario).values()["origin_idle"], str(want), scenario.name)

    def test_httpd_has_a_thread_for_every_request(self):
        for workers in (1, 2, 4):
            self.assertGreater(httpd.threads(context(MANY, workers)) * workers, MANY.connections)
            self.assertEqual(httpd.threads(context(FEW, workers)), httpd.THREADS_PER_CHILD)


@unittest.skipUnless(sys.platform == "linux" and shutil.which("taskset"), "needs taskset and /proc")
class Window(unittest.TestCase):
    def run_script(self, text: str, begin) -> tuple[procs.Finished, str]:
        with tempfile.TemporaryDirectory() as d:
            log = Path(d) / "log"
            done = procs.run_pinned([sys.executable, "-c", text], (0,), log, ready=("OPEN", begin))
            return done, log.read_text()

    def test_time_and_cpu_time_count_from_the_word_on(self):
        text = "import time; end = time.process_time() + 0.5\nwhile time.process_time() < end: pass\nprint('OPEN', flush=True); input(); print('done')"
        began = []
        done, said = self.run_script(text, lambda: began.append(time.monotonic()))
        self.assertEqual((len(began), done.returncode, said.split()), (1, 0, ["OPEN", "done"]))
        self.assertLess(done.cpu_seconds, 0.3)

    def test_a_load_that_ends_before_is_not_waited_for(self):
        began = []
        done, said = self.run_script("print('no'); raise SystemExit(3)", lambda: began.append(1))
        self.assertEqual((began, done.returncode, said), ([], 3, "no\n"))


if __name__ == "__main__":
    unittest.main()
