import builtins
import dis
import types
import unittest
from pathlib import Path

HARNESS = Path(__file__).resolve().parents[1]


def undefined(source: str, name: str = "module") -> set[str]:
    """The globals that a module's functions read and nothing in it defines."""
    module = compile(source, name, "exec")
    parts, reads = [module], set()
    defined = {i.argval for i in dis.get_instructions(module) if i.opname == "STORE_NAME"}
    for part in parts:
        parts += [c for c in part.co_consts if isinstance(c, types.CodeType)]
        for i in dis.get_instructions(part):
            if i.opname == "STORE_GLOBAL":
                defined.add(i.argval)
            elif i.opname == "LOAD_GLOBAL" or (i.opname == "LOAD_NAME" and part is module):
                reads.add(i.argval)
    return {n for n in reads - defined if not hasattr(builtins, n) and n not in ("__file__", "__name__")}


class Names(unittest.TestCase):
    def test_a_missing_name_is_found(self):
        self.assertEqual(undefined("import os\ndef f(a):\n    return lambda: os.path, a, missing\n"), {"missing"})

    def test_every_name_the_harness_reads_exists(self):
        for path in sorted(HARNESS.rglob("*.py")):
            with self.subTest(path.relative_to(HARNESS)):
                self.assertEqual(undefined(path.read_text(), str(path)), set())


if __name__ == "__main__":
    unittest.main()
