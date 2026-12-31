import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from harness import runner, upstreamer
from harness.scenarios import SCENARIOS, Feature
from harness.servers import CACHE_ONLY, CONTROL, Context, registry

LOGGED = SCENARIOS["h1-log"]
SERVERS = {"caddy", "envoy", "ferron", "h2o", "haproxy", "httpd", "lighttpd", "nginx", "sozu", "traefik", "upstreamer"}


def context(scenario=LOGGED) -> Context:
    root = Path("/run-dir")
    return Context(root, root / "c", 2, "2-3", root / "cert", root / "key", root / "both", root / "www", root, scenario)


def configs(server, ctx: Context) -> str:
    """All a server is started with: its command line and every file written for it."""
    written = []
    binary = SimpleNamespace(exe=lambda name=None: f"/bin/{name}")
    with (
        mock.patch.object(Path, "write_text", lambda path, text: written.append(text)),
        mock.patch.object(Path, "read_text", lambda path, real=Path.read_text: written[-1] if path == ctx.config else real(path)),
        mock.patch.object(Path, "unlink", lambda path, missing_ok=False: None),
        mock.patch("harness.servers.tool", lambda name: binary),
        mock.patch.object(upstreamer, "_build", SimpleNamespace(binary=Path("/bin/upstreamer"))),
    ):
        server.write_config(ctx)
        argv = server.argv(ctx)
    return "\n".join([*argv, *written])


class Servers(unittest.TestCase):
    def test_every_server_that_takes_part_writes_the_log(self):
        self.assertEqual({name for name, server in registry().items() if server.runs(LOGGED)}, SERVERS)
        for name in SERVERS:
            server = registry()[name]
            self.assertIn("/run-dir/access/access.log", configs(server, context()), name)
            self.assertTrue(server.access_log_tuning, name)
            for other in ("h1", "h1-all"):
                if server.runs(SCENARIOS[other]):
                    self.assertNotIn("/run-dir/access", configs(server, context(SCENARIOS[other])), f"{name} {other}")

    def test_the_others_say_why_not(self):
        for name, server in registry().items():
            reason = server.not_applicable_reason(LOGGED)
            if name not in SERVERS and reason not in (CACHE_ONLY, CONTROL):
                self.assertIn(name, ("direct", "socat"))

    def test_the_log_is_the_only_thing_that_differs_from_h1(self):
        self.assertEqual(LOGGED.features, {Feature.ACCESS_LOG})
        for field in ("endpoint", "protocol", "path", "response_bytes", "connections", "streams", "key_header"):
            self.assertEqual(getattr(LOGGED, field), getattr(SCENARIOS["h1"], field))

    def test_the_log_is_deleted_with_the_server(self):
        self.assertEqual(context().scratch, Path("/run-dir/access"))
        self.assertEqual(context(SCENARIOS["cache-h1"]).scratch, Path("/run-dir/cache"))
        self.assertIsNone(context(SCENARIOS["h1"]).scratch)


class Check(unittest.TestCase):
    def setUp(self):
        self.dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.dir / "access").mkdir()
        self.log = self.dir / "access" / "access.log"
        self.enterContext(mock.patch.object(runner, "LOG_FLUSH_MAX_S", 0.0))

    def check(self, lines: int, requests: int, cut: int = 0) -> dict:
        self.log.write_text("a line\n" * lines)
        ctx = SimpleNamespace(_ctx_args=lambda spec, run_dir: vars(context()) | {"run_dir": run_dir})
        spec = SimpleNamespace(server=SimpleNamespace(name="x"), scenario=LOGGED)
        return runner.Runner.check_log(ctx, spec, self.dir, requests, cut)

    def test_a_log_with_every_request_passes(self):
        self.assertEqual(self.check(10_000, 10_000), {"lines": 10_000, "bytes": 70_000, "requests": 10_000})

    def test_a_log_without_some_fails(self):
        with self.assertRaisesRegex(RuntimeError, "logged 9900 of 10000 requests"):
            self.check(9_900, 10_000)

    def test_requests_cut_off_by_the_client_may_be_missing(self):
        self.check(9_900, 10_000, cut=100)

    def test_it_waits_for_the_last_lines(self):
        self.log.write_text("a line\n" * 5)
        late = threading.Timer(0.2, lambda: self.log.open("a").write("a line\n" * 5))
        late.start()
        self.assertEqual(runner.read_log(self.log, 10, max_wait_s=10)["lines"], 10)
        late.join()


if __name__ == "__main__":
    unittest.main()
