"""The WebSocket scenarios: `ws`, whose messages come back, and `idle-ws`."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from harness import docs, loadgen, report, runner, tools
from harness.scenarios import SCENARIOS
from harness.servers import CACHE_ONLY, TEMPLATES, Context, registry, render

WS, IDLE = SCENARIOS["ws"], SCENARIOS["idle-ws"]
RESULT = {"answered": 1000, "duration_s": 10, "body_bytes": 1_024_000, "wrong": 0, "connect_errors": 0, "errors": 0, "reopened": 0,
          "p50_ms": 0.1, "p99_ms": 0.3, "p999_ms": 0.4, "max_ms": 1.0, "mean_ms": 0.1}


def context(name: str, workers: int = 2) -> Context:
    root = Path("/run-dir")
    return Context(root, root / "c", workers, "2-3", root / "cert", root / "key", root / "both", root / "www", root, SCENARIOS[name])


class Load(unittest.TestCase):
    def setUp(self):
        tools.tools.cache_clear()
        self.addCleanup(tools.tools.cache_clear)
        self.dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        manifest = self.dir / "tools.json"
        manifest.write_text(json.dumps({"client": {"path": "/client", "bin": "/client/bin", "version": "7"}}))
        self.enterContext(mock.patch.dict(os.environ, {"BENCH_TOOLS": str(manifest)}))

    def plan(self, scenario, **kwargs) -> loadgen.Plan:
        return loadgen.plan(scenario, (4, 5, 6), 10, self.dir, "measure", **kwargs)

    def parse(self, **changes) -> loadgen.LoadResult:
        plan = self.plan(WS)
        plan.output.write_text(f"BENCH_LOAD {json.dumps(RESULT | changes)}\n")
        return plan.parse()

    def test_one_client_sends_messages_and_holds_connections(self):
        self.assertEqual(
            " ".join(self.plan(WS).argv),
            "/client/bin/bench-client load --protocol ws --target 127.0.0.1:19443 --sni localhost --path /echo "
            "--connections 256 --bytes 1024 --cpus 4,5,6 --duration 10 --wait stdin",
        )
        self.assertIn("bench-client idle --protocol ws --target 127.0.0.1:19443", " ".join(self.plan(IDLE).argv))
        with self.assertRaisesRegex(ValueError, "closed loop"):
            self.plan(WS, rate=100)

    def test_an_echo_is_as_long_as_its_message(self):
        for scenario in (WS, IDLE):
            self.assertEqual(scenario.request_bytes, scenario.response_bytes, scenario.name)

    def test_what_did_not_come_back_as_it_was_is_an_error(self):
        r = self.parse()
        self.assertEqual((r.rps, r.body_bytes, r.latency.p99_ms, r.errors.total, r.version), (100, 1_024_000, 0.3, 0, "7"))
        for field in ("wrong", "connect_errors", "errors"):
            self.assertEqual(self.parse(**{field: 2}).errors.total, 2, field)

    def test_the_origin_must_have_seen_every_message(self):
        usage = {"proxy": {"idle_frac": 0.0, "foreign_frac": 0.0, "steal_frac": 0.0}, "origin": {"idle_frac": 0.9},
                 "loadgen": {"idle_frac": 0.5}}
        spec = SimpleNamespace(scenario=WS, mode="closed", rate=None, duration_s=10, server=SimpleNamespace(launches=True),
                               profile=SimpleNamespace(foreign_cores_max=1.5))
        n = 100_000
        for seen, want in ((n, []), (n // 2, ["work_mismatch"])):
            out = {"origin": {"requests": seen, "requests_by_address": [seen, 0], "body_bytes_in": seen * 1024, "http2_requests": 0, "tls_requests": 0,
                              "busiest_thread": 0.1}, "system": {"foreign_cores": 0.0}}
            result = self.parse(answered=n, body_bytes=n * 1024)
            self.assertEqual(runner.Runner._flags(None, spec, result, usage, out, 0), want)


class Servers(unittest.TestCase):
    def test_every_proxy_takes_part(self):
        proxies = {"upstreamer", "nginx", "haproxy", "envoy", "caddy", "traefik", "httpd", "lighttpd", "h2o", "ferron", "sozu"}
        for scenario in (WS, IDLE):
            self.assertEqual({name for name, server in registry().items() if server.runs(scenario)}, proxies)
        self.assertEqual(registry()["varnish"].not_applicable_reason(WS), CACHE_ONLY)

    def test_the_servers_that_need_a_setting_have_it_here_only(self):
        setting = {"nginx": "proxy_set_header Upgrade", "haproxy": "timeout tunnel", "envoy": "upgrade_type: websocket",
                   "httpd": "upgrade=websocket", "lighttpd": '"upgrade" => "enable"', "h2o": "proxy.tunnel: ON"}
        for name, line in setting.items():
            server = registry()[name]
            for scenario in ("ws", "idle-ws", "h1", "gzip"):
                ctx = context(scenario)
                text = render((TEMPLATES / server.template_for(ctx.scenario)).read_text(), server.config_values(ctx))
                self.assertEqual(line in text, scenario in ("ws", "idle-ws"), (name, scenario))
        for name, server in registry().items():
            if server.runs(WS):
                self.assertTrue(any(line.startswith("websocket: ") for line in server.feature_tuning), name)

    def test_httpd_has_a_thread_for_every_websocket(self):
        env = registry()["httpd"].env
        for workers in (2, 4, 16):
            self.assertGreaterEqual(int(env(context("idle-ws", workers))["HTTPD_MAX_REQUEST_WORKERS"]), 15_000)
            for scenario in ("ws", "idle-tls"):
                self.assertEqual(env(context(scenario, workers))["HTTPD_THREADS_PER_CHILD"], "1024")


class Page(unittest.TestCase):
    def test_the_tables_count_messages_and_the_kernels_memory(self):
        def record(scenario: str, **more) -> dict:
            return {"profile": "fleet", "path": {"name": "lan"}, "scenario": scenario, "scenario_version": 1, "mode": "closed",
                    "server": "nginx", "status": "ok", "flags": [], "valid": True, "server_version": "1"} | more

        summary = report.summarize([
            record("ws", result={"requests": 1000, "rps": 100_000, "latency": {"p99_ms": 0.2}}, usage={"proxy": {"cpu_s": 0.02}}),
            record("idle-ws", result={"requests": 10_000}, idle={
                "pss_bytes": 1, "total_bytes": 200 << 20, "total_per_conn_bytes": 20 << 10, "anon_per_conn_bytes": 5 << 10,
                "pss_per_conn_bytes": 1}),
        ])
        page = "\n".join(docs.micro_section(summary, "lan", "t", "i"))
        self.assertIn("| server | messages/s | lowest | highest | p99 ms | proxy CPU µs/message | peak memory |", page)
        self.assertIn("| nginx | 100,000 | 100,000 | 100,000 | 0.20 | 20.0 |", page)
        self.assertIn("| server | memory with the kernel's | lowest | highest | per connection | of it the proxy's own |", page)
        self.assertIn("| nginx | 200.0 MiB | 200.0 MiB | 200.0 MiB | 20.0 KiB | 5.0 KiB |", page)
