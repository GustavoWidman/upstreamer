"""The bench machine: whether a layout fits it, and what a session records of it."""
import gzip
import tempfile
import unittest
from pathlib import Path

from harness import docs, topology
from harness.host import describe


def machine(root: Path, cores: int, threads: int, numbering: str = "linux") -> Path:
    """A /sys/devices/system/cpu with `threads` a core: all first threads, then all second ones
    (`linux`), or the threads of a core next to each other (`paired`)."""
    n = cores * threads
    (root / "online").write_text(f"0-{n - 1}\n")
    for cpu in range(n):
        core = cpu % cores if numbering == "linux" else cpu // threads
        siblings = [c for c in range(n) if (c % cores if numbering == "linux" else c // threads) == core]
        d = root / f"cpu{cpu}" / "topology"
        d.mkdir(parents=True)
        (d / "thread_siblings_list").write_text(",".join(map(str, siblings)) + "\n")
    return root


class Layouts(unittest.TestCase):
    def root(self) -> Path:
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        return Path(d.name)

    def test_no_cpu_has_two_roles(self):
        for name, m in topology.MACHINES.items():
            for p in m.layouts:
                cpus = p.proxy + p.origin + p.loadgen + p.spare + p.harness
                self.assertEqual(len(cpus), len(set(cpus)), f"{name} {p.name}")
                self.assertFalse(set(p.sink) & set(p.loadgen + p.harness), f"{name} {p.name}")

    def test_the_epyc_layouts_fit_cores_numbered_first_threads_first(self):
        for cores, layouts in ((24, topology.EPYC_7443P), (16, topology.EPYC_7313P)):
            cpu = machine(self.root(), cores, 2)
            for p in layouts:
                self.assertEqual(topology.misplaced(p, cpu), [], f"{cores} cores, {p.name}")

    def test_a_machine_numbered_another_way_or_smaller_is_refused(self):
        fleet = topology.EPYC_7443P[0]
        paired = topology.misplaced(fleet, machine(self.root(), 24, 2, "paired"))
        self.assertIn("proxy CPU 6 shares its core with CPU 7 of the proxy", paired)
        small = topology.misplaced(fleet, machine(self.root(), 16, 2))
        self.assertIn("CPU 47 of the load generator is not online", small)
        self.assertNotIn("CPU 31 of the load generator is not online", small)

    def test_cpus_for_a_reader(self):
        self.assertEqual(topology.cpuranges((6, 7)), "6, 7")
        self.assertEqual(topology.cpuranges(topology.EPYC_7443P[0].origin), "1-5, 25-29")
        self.assertEqual(topology.cpuranges(topology.EPYC_7313P[0].loadgen), "8-15, 24-31")

    def test_the_page_describes_the_machine_the_runs_were_on(self):
        host = {"hostname": "bench-epyc-7443p", "kernel": "6.8.0-90-generic", "system": "Ubuntu 24.04.4 LTS"}
        text = "\n".join(docs.machine_section({"sessions": [{"host": host, "tools": {}}]}, None))
        self.assertIn("bare-metal AMD EPYC 7443P running Ubuntu 24.04.4 LTS with Linux 6.8.0-90-generic", text)
        self.assertIn("| load generator | 12-23, 36-47 |", text)
        host = {"hostname": "desktop-nixos", "kernel": "7.3.9"}
        text = "\n".join(docs.machine_section({"sessions": [{"host": host, "tools": {}}]}, None))
        self.assertIn("i9-13900K with Linux 7.3.9", text)


class Describe(unittest.TestCase):
    def host(self, cmdline: str = "", boot: str | None = None, proc: str | None = None) -> dict:
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        root = Path(d.name)
        for sub in ("proc", "etc", "boot"):
            (root / sub).mkdir()
        (root / "proc/cmdline").write_text(cmdline + "\n")
        (root / "proc/cpuinfo").write_text("processor\t: 0\nmodel name\t: AMD EPYC 7443P 24-Core Processor\n")
        (root / "etc/os-release").write_text('NAME="Ubuntu"\nPRETTY_NAME="Ubuntu 24.04.4 LTS"\n')
        if boot is not None:
            (root / "boot/config-6.8.0").write_text(boot)
        if proc is not None:
            (root / "proc/config.gz").write_bytes(gzip.compress(proc.encode()))
        return describe(root, "6.8.0")

    def test_the_machine(self):
        h = self.host()
        self.assertEqual((h["cpu"], h["system"], h["kernel"]), ("AMD EPYC 7443P 24-Core Processor", "Ubuntu 24.04.4 LTS", "6.8.0"))

    def test_whether_the_kernel_clears_what_it_allocates(self):
        on, off = "CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y\n", "# CONFIG_INIT_ON_ALLOC_DEFAULT_ON is not set\n"
        self.assertIsNone(self.host()["clears_heap"])
        self.assertTrue(self.host(boot=on)["clears_heap"])
        self.assertFalse(self.host(proc=off)["clears_heap"])
        self.assertTrue(self.host("quiet init_on_alloc=1", proc=off)["clears_heap"])
        self.assertFalse(self.host("init_on_alloc=0", boot=on)["clears_heap"])


if __name__ == "__main__":
    unittest.main()
