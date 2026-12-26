import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness import procs
from harness.topology import parse_cpulist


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

    def test_threads_on_the_roles_cpus_or_fewer_pass(self):
        self.scope((2, 4), {10: ["2,4", "2"], 20: ["4"]}).check_pinned()

    def test_one_thread_that_may_run_elsewhere_fails(self):
        with self.assertRaisesRegex(RuntimeError, "not held to its CPUs 2,4: its threads may run on 0,1,2,3,4"):
            self.scope((2, 4), {10: ["2,4"], 20: ["2,4", "0-4"]}).check_pinned()


if __name__ == "__main__":
    unittest.main()
