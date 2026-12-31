"""The idle connections over HTTP/1.1, HTTP/2 and HTTP/3."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness import docs, loadgen, report, tools
from harness.scenarios import SCENARIOS
from harness.servers import registry

NAMES = ("idle-tls", "idle-h2", "idle-h3")
RESULT = {"connections": 10_000, "opened": 10_000, "open_seconds": 2.5, "statuses": {"200": 10_000}, "errors": {},
          "alive_after_hold": 10_000, "hold_seconds": 10}


class Client(unittest.TestCase):
    def setUp(self):
        tools.tools.cache_clear()
        self.addCleanup(tools.tools.cache_clear)
        self.dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        manifest = self.dir / "tools.json"
        manifest.write_text(json.dumps({name: {"path": f"/{name}", "bin": f"/{name}/bin", "version": "7"} for name in ("client", "python3")}))
        self.enterContext(mock.patch.dict(os.environ, {"BENCH_TOOLS": str(manifest)}))

    def plan(self, name: str) -> loadgen.Plan:
        return loadgen.plan(SCENARIOS[name], (0, 1, 2, 3), 10, self.dir, "measure")

    def test_http2_and_http3_have_a_client_of_their_own(self):
        self.assertIn("harness.idle_client", self.plan("idle-tls").argv)
        for name, protocol, few in (("idle-h2", "h2", ""), ("idle-h3", "h3", " --concurrency 64")):
            self.assertEqual(
                " ".join(self.plan(name).argv),
                f"/client/bin/bench-client idle --protocol {protocol} --target 127.0.0.1:19443 --sni localhost --path /bytes/2 "
                f"--connections 10000 --hold 10{few}",
            )

    def test_both_clients_print_the_same_result(self):
        for name, version in zip(NAMES, ("harness", "7", "7"), strict=True):
            plan = self.plan(name)
            plan.output.write_text(f"BENCH_IDLE_READY open=10000 seconds=2.50\nBENCH_IDLE_RESULT {json.dumps(RESULT)}\n")
            r = plan.parse()
            self.assertEqual((r.requests, r.errors.total, r.version), (10_000, 0, version), name)
            changes = {"errors": {"timeout": 3}, "opened": 9_997, "alive_after_hold": 9_990, "statuses": {"200": 9_996, "502": 1}}
            plan.output.write_text(f"BENCH_IDLE_RESULT {json.dumps(RESULT | changes)}\n")
            r = plan.parse()
            self.assertEqual((r.requests, r.errors.connect, r.errors.read, r.errors.non_2xx), (9_996, 3, 7, 1), name)


class Page(unittest.TestCase):
    def test_the_three_differ_only_in_the_protocol(self):
        tls = SCENARIOS["idle-tls"]
        for name in NAMES[1:]:
            for f in ("endpoint", "path", "response_bytes", "connections", "streams", "idle"):
                self.assertEqual(getattr(SCENARIOS[name], f), getattr(tls, f), (name, f))

    def test_only_a_server_without_the_protocol_is_left_out(self):
        for idle, busy in (("idle-tls", "h1-tls"), ("idle-h2", "h2-tls"), ("idle-h3", "h3")):
            for name, server in registry().items():
                if name != "direct":
                    self.assertEqual(server.runs(SCENARIOS[idle]), server.runs(SCENARIOS[busy]), (idle, name))

    def test_the_tables_show_the_memory_without_and_with_the_kernels(self):
        record = {
            "profile": "fleet", "path": {"name": "lan"}, "scenario": "idle-h2", "scenario_version": 1, "mode": "closed",
            "server": "nginx", "status": "ok", "flags": [], "valid": True, "server_version": "1", "result": {"requests": 10_000},
            "idle": {"pss_bytes": 80 << 20, "total_bytes": 200 << 20, "pss_per_conn_bytes": 8 << 10, "total_per_conn_bytes": 20 << 10},
        }
        page = "\n".join(docs.micro_section(report.summarize([record]), "lan", "t", "i"))
        self.assertIn("| server | proxy memory (PSS) | lowest | highest | per connection | per connection with the kernel's |", page)
        self.assertIn("| nginx | 80.0 MiB | 80.0 MiB | 80.0 MiB | 8.0 KiB | 20.0 KiB |", page)

    def test_the_page_names_the_client_that_made_a_load(self):
        for scenario, named in (("h1", False), ("idle-tls", False), ("idle-h2", True), ("idle-h3", True), ("ws", True), ("idle-ws", True)):
            summary = {"sessions": [{"host": {"kernel": "7"}, "tools": {"client": "7", "origin": "5"}}], "groups": [{"scenario": scenario}]}
            self.assertEqual("| client 7 |" in "\n".join(docs.machine_section(summary, None)), named, scenario)
