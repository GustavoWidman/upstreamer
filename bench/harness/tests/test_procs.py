import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness import procs
from harness.topology import cpumask, parse_cpulist, profile, shared_loadgen


def threads(proc: Path, allowed: dict[int, list[str]]) -> None:
    """A /proc with these processes, a CPU list for each of their threads."""
    for pid, lists in allowed.items():
        for i, cpus in enumerate(lists):
            task = proc / str(pid) / "task" / str(pid + i)
            task.mkdir(parents=True)
            (task / "status").write_text(f"Name:\tproxy\nCpus_allowed:\tffff\nCpus_allowed_list:\t{cpus}\n")


class Pinning(unittest.TestCase):
    def scope(self, cpus: tuple[int, ...], allowed: dict[int, list[str]]) -> procs.Scope:
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        threads(Path(d.name), allowed)
        find = procs.allowed_cpus
        patch = mock.patch.object(procs, "allowed_cpus", lambda pids: find(pids, Path(d.name)))
        patch.start()
        self.addCleanup(patch.stop)
        scope = object.__new__(procs.Scope)
        scope.role, scope.cpus = "proxy", cpus
        scope.pids = lambda: [*allowed, 99]  # 99 ended before it was read
        return scope

    def test_lists_as_linux_writes_them(self):
        self.assertEqual(parse_cpulist("2,4"), {2, 4})
        self.assertEqual(parse_cpulist("0-3,8"), {0, 1, 2, 3, 8})

    def test_cpumask(self):
        self.assertEqual(cpumask(()), "0")
        self.assertEqual(cpumask((0,)), "1")
        self.assertEqual(cpumask(tuple(range(16, 32))), "ffff0000")
        self.assertEqual(cpumask((1, 32, 64)), "1,00000001,00000002")

    def test_the_load_generator_of_every_layout(self):
        layouts = [profile("custom:p=0:o=1:l=2-5"), profile("custom:p=0:o=1:l=4-7")]
        self.assertEqual(shared_loadgen(layouts[:1]), (2, 3, 4, 5))
        self.assertEqual(shared_loadgen(layouts), (4, 5))

    def test_threads_on_the_roles_cpus_or_fewer_pass(self):
        self.scope((2, 4), {10: ["2,4", "2"], 20: ["4"]}).check_pinned()

    def test_one_thread_that_may_run_elsewhere_fails(self):
        with self.assertRaisesRegex(RuntimeError, "not held to its CPUs 2,4: its threads may run on 0,1,2,3,4"):
            self.scope((2, 4), {10: ["2,4"], 20: ["2,4", "0-4"]}).check_pinned()


class ForeignCores(unittest.TestCase):
    def host(self, groups: dict[str, float]) -> Path:
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        root = Path(d.name)
        # The root's own count has the kernel's work in it.
        (root / "cpu.stat").write_text("usage_usec 999000000\nuser_usec 0\n")
        for name, seconds in groups.items():
            (root / name).mkdir()
            (root / name / "cpu.stat").write_text(f"usage_usec {seconds * 1e6:.0f}\nuser_usec 0\n")
        return root

    def snapshot(self, at: float, groups: dict[str, float]) -> procs.CpuSnapshot:
        return procs.CpuSnapshot(at, {}, procs.process_seconds(self.host(groups)))

    def test_only_the_time_of_other_processes_counts(self):
        a = self.snapshot(100, {"system.slice": 50, "user.slice": 300})
        b = self.snapshot(110, {"system.slice": 55, "user.slice": 340, "machine.slice": 10})
        self.assertAlmostEqual(procs.foreign_cores(a, b, ours=40), 1.5)
        self.assertEqual(procs.foreign_cores(a, b, ours=60), 0)


if __name__ == "__main__":
    unittest.main()
