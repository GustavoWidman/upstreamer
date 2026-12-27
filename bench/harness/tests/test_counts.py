import re
import unittest
from pathlib import Path
from unittest import mock

from harness import counts
from harness.counts import Binary, Results

SMAPS_ROLLUP = """\
55d0c0a00000-7ffd5e9fe000 ---p 00000000 00:00 0                          [rollup]
Rss:               12740 kB
Pss:                9182 kB
Pss_Dirty:          7024 kB
Pss_Anon:           6980 kB
Pss_File:           2158 kB
Pss_Shmem:            44 kB
"""


class FakeClient:
    """The idle client as `idle` drives it: its lines, then killed."""

    def __init__(self, opened: int):
        self.stdout = iter(["BENCH_IDLE_WAITING\n", f"BENCH_IDLE_READY open={opened} seconds=0.50\n"])
        self.stdin = mock.Mock()
        self.killed = False

    def kill(self):
        self.killed = True

    def wait(self):
        return 0


class Idle(unittest.TestCase):
    plan = counts.PLANS["idle-tls"]

    def measure(self, trace: bool, tracer=None, opened: int | None = None):
        client = FakeClient(self.plan.n if opened is None else opened)
        before, after = 8 << 20, (8 << 20) + 4096 * self.plan.n
        with mock.patch.object(counts, "Proxy"), mock.patch.object(counts, "_ready"), \
                mock.patch.object(counts, "_finish"), mock.patch.object(counts.time, "sleep"), \
                mock.patch.object(counts, "_idle", side_effect=[mock.Mock(), client]), \
                mock.patch.object(counts, "pss", side_effect=[before, after]), \
                mock.patch.object(counts, "Tracer", side_effect=tracer or AssertionError("no tracer without trace")):
            return counts.idle(Path("/bin/upstreamer"), self.plan, mock.Mock(), Path("/run"), trace), client

    def test_without_trace_pss_alone(self):
        values, client = self.measure(trace=False)
        self.assertEqual(values, {"pss": 4096})
        self.assertTrue(client.killed)
        client.stdin.write.assert_called_once_with("\n")

    def test_with_trace_pss_and_heap_held(self):
        tracer = mock.Mock()
        tracer.mark.side_effect = [{}, {"held": 2520 * self.plan.n, "blocks": 6 * self.plan.n}]
        values, _ = self.measure(trace=True, tracer=lambda *a, **k: tracer)
        self.assertEqual(values, {"pss": 4096, "held": 2520, "blocks": 6})
        tracer.stop.assert_called_once()

    def test_short_of_connections_fails(self):
        with self.assertRaisesRegex(RuntimeError, "opened 3 of"):
            self.measure(trace=False, opened=3)

    def test_pss_of_reads_the_anonymous_pss_line(self):
        self.assertEqual(counts.pss_of(SMAPS_ROLLUP), 6980 * 1024)
        with self.assertRaises(RuntimeError):
            counts.pss_of("Rss: 1 kB\nPss: 1 kB\n")


class Probes(unittest.TestCase):
    def test_the_binarys_symbols_name_its_mimalloc(self):
        self.assertIs(counts.heap_of(b"\0mi_malloc_aligned\0mi_free\0"), counts.MIMALLOC_2)
        self.assertIs(counts.heap_of(b"\0mi_wmalloc_small\0mi_free\0"), counts.MIMALLOC_3)

    def test_every_function_of_the_heap_is_probed_once(self):
        for heap in (counts.MIMALLOC_2, counts.MIMALLOC_3):
            allocating = heap.sized + heap.worded + heap.resizing
            for script, freeing in ((counts.request_script(heap), ()), (counts.idle_script(heap), heap.freeing)):
                probed = re.findall(r"\buprobe:BIN:(\w+)", script)
                self.assertCountEqual(probed, allocating + freeing)

    def test_no_clause_without_a_probe(self):
        for script in (counts.request_script(counts.MIMALLOC_2), counts.idle_script(counts.MIMALLOC_2)):
            self.assertNotIn("arg0 * 8", script)
            self.assertNotIn("BIN:\n", script)


class Report(unittest.TestCase):
    def results(self, trace: bool) -> Results:
        binaries = {label: Binary(label, Path(f"/{label}/bin/upstreamer"), 10_000_000) for label in ("base", "head")}
        results = Results(binaries)
        for label, scale in (("base", 1.0), ("head", 0.5)):
            values = {"instructions": 18_000 * scale}
            idle = {"pss": 6_000 * scale}
            if trace:
                values |= {"allocations": 0.0, "bytes": 0.0, "syscalls": 6.0, "by_syscall": {"read": 2.0, "write": 4.0}}
                idle |= {"held": 2520.0, "blocks": 6.0}
            results.add("h1", label, values)
            results.add("idle-tls", label, idle)
        return results

    plans = [counts.PLANS["h1"], counts.PLANS["idle-tls"]]

    def test_without_trace_leaves_traced_rows_out(self):
        md = counts.markdown(self.results(trace=False), self.plans, "# counts")
        self.assertIn("| instructions ⚠️ | 18,000 | 9,000 | -9,000 (-50.0%) |", md)
        self.assertIn("| anonymous PSS, bytes ⚠️ | 6,000 | 3,000 | -3,000 (-50.0%) |", md)
        for row in ("heap allocations", "bytes allocated", "| syscalls", "Syscalls per request", "heap bytes held"):
            self.assertNotIn(row, md)
        spread = counts.spread(self.results(trace=False), self.plans)
        self.assertEqual([line.split(" | ")[1] for line in spread.splitlines()[2:]], ["instructions", "pss"])

    def test_with_trace_shows_every_row(self):
        md = counts.markdown(self.results(trace=True), self.plans, "# counts")
        for row in ("| heap allocations |", "| syscalls |", "Syscalls per request: write 4.00, read 2.00.",
                    "| heap bytes held |", "| heap blocks held |", "| anonymous PSS, bytes ⚠️ |"):
            self.assertIn(row, md)

    def test_merge_of_runs_with_and_without_trace_keeps_common_rows(self):
        mixed = self.results(trace=False)
        mixed.values["h1"]["base"]["syscalls"] = [6.0]
        md = counts.markdown(mixed, self.plans, "# counts")
        self.assertNotIn("| syscalls", md)


if __name__ == "__main__":
    unittest.main()
