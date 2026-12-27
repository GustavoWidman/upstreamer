"""What the harness reads out of h2load."""

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from harness import loadgen
from harness.scenarios import SCENARIOS

OUTPUT = "finished in 2.00s, 2000.00 req/s, 2.00MB/s\n"


def result(samples: list[float], connected: int = 32, **changes) -> str:
    """h2load's --output-file, with the fields the harness reads."""
    measured = {
        "duration": 2.0005,
        "requests": {"total": 4003, "started": 4003, "done": 4003, "succeeded": 4000, "failed": 3, "errored": 0, "timeout": 0},
        "status_codes": {"2xx": 4000, "3xx": 0, "4xx": 0, "5xx": 0},
        "traffic": {"total": 4_500_000, "headers": 300_000, "headers_decompressed": 900_000, "data": 4_096_000},
        "performance": {"request": {"samples": samples}, "connect": {"samples": [0.001] * connected}},
    }
    return json.dumps({"version": "v1", "measurements": measured | changes})


class H2load(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        h2load = SimpleNamespace(exe=lambda name: name, version="1")
        tools = mock.patch.object(loadgen, "tool", lambda name: h2load)
        tools.start()
        self.addCleanup(tools.stop)

    def plan(self, **kwargs) -> loadgen.Plan:
        return loadgen.plan(SCENARIOS["static-h2"], tuple(range(16)), 2, Path(self.dir.name), "main", **kwargs)

    def parse(self, written: str | None, text: str = OUTPUT, **kwargs) -> loadgen.LoadResult:
        plan = self.plan(**kwargs)
        plan.output.write_text(text)
        if written is not None:
            plan.result.write_text(written)
        return plan.parse()

    def test_no_file_is_written_during_the_load(self):
        argv = self.plan().argv
        self.assertFalse([a for a in argv if a.startswith("--log-file")])
        self.assertEqual([a for a in argv if a.startswith("--output-file")], [f"--output-file={self.dir.name}/main.h2load.json"])
        self.assertFalse([a for a in self.plan(measured=False).argv if a.startswith("--output-file")])

    def test_counts_and_percentiles(self):
        r = self.parse(result([i / 1e6 for i in range(1, 1001)]))
        self.assertEqual((r.requests, r.bytes, r.body_bytes), (4000, 4_500_000, 4_096_000))
        self.assertAlmostEqual(r.rps, 4000 / 2.0005)
        for got, want in ((r.latency.p50_ms, 0.5), (r.latency.p99_ms, 0.99), (r.latency.p999_ms, 0.999),
                          (r.latency.max_ms, 1.0), (r.latency.mean_ms, 0.5005)):
            self.assertAlmostEqual(got, want)
        self.assertEqual(r.errors.total, 0)
        self.assertEqual(list(Path(self.dir.name).glob("*.json")), [])

    def test_every_kind_of_failure_counts(self):
        r = self.parse(
            result([], connected=28, requests={"total": 9, "done": 9, "errored": 2, "timeout": 1},
                   status_codes={"2xx": 0, "3xx": 1, "4xx": 2, "5xx": 3})
        )
        self.assertEqual((r.errors.stream, r.errors.timeout, r.errors.non_2xx, r.errors.connect), (2, 1, 6, 4))
        self.assertIsNone(r.latency.p99_ms)

    def test_a_run_without_a_result_shows_what_h2load_said(self):
        with self.assertRaisesRegex(RuntimeError, "Could not resolve"):
            self.parse(None, "Could not resolve host\n")

    def test_only_open_loop_notes_the_uncorrected_latency(self):
        self.assertFalse(any("omission" in n for n in self.parse(result([0.001])).notes))
        self.assertTrue(any("omission" in n for n in self.parse(result([0.001]), rate=1000.0).notes))


if __name__ == "__main__":
    unittest.main()
