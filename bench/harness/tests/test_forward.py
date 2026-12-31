import json
import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from harness import charts, docs, loadgen, report, runner, tools, upstreamer
from harness.__main__ import pick_scenarios
from harness.scenarios import FORWARD_LOAD, FORWARD_SCENARIOS, SCENARIOS, Forward
from harness.servers import CACHE_ONLY, CONTROL, TEMPLATES, Context, registry, render

FORWARDERS = {
    Forward.TCP: {"direct", "envoy", "haproxy", "lighttpd", "nginx", "socat", "sozu", "traefik", "upstreamer"},
    Forward.UDP: {"direct", "envoy", "nginx", "socat", "sozu", "traefik", "upstreamer"},
}
RESULT = {
    "answered": 1000, "duration_s": 10, "bytes": 64_000, "body_bytes": 64_000, "lost": 0, "wrong": 0, "connect_errors": 0,
    "errors": 0, "behind_ms": 0.2, "p50_ms": 0.1, "p99_ms": 0.3, "p999_ms": 0.4, "max_ms": 1.0, "mean_ms": 0.1,
}


def context(name: str) -> Context:
    root = Path("/run-dir")
    return Context(root, root / "c", 2, "2-3", root / "cert", root / "key", root / "both", root / "www", root, SCENARIOS[name])


def parsed(argv: list[str], **result) -> loadgen.LoadResult:
    with tempfile.TemporaryDirectory() as d:
        output = Path(d) / "out"
        output.write_text(f"BENCH_FORWARD {json.dumps(RESULT | result)}\n")
        return loadgen.Plan(FORWARD_LOAD, argv, output, None, argv).parse()


def flags(name: str, result: loadgen.LoadResult, proxy_idle: float = 0.0, proxy: bool = True, at_origin: int | None = None) -> list[str]:
    sc = SCENARIOS[name]
    spec = SimpleNamespace(
        scenario=sc, mode="closed", rate=None, duration_s=10,
        server=SimpleNamespace(launches=proxy), profile=SimpleNamespace(foreign_cores_max=1.5),
    )
    usage = {"proxy": {"idle_frac": proxy_idle, "foreign_frac": 0.0, "steal_frac": 0.0}, "origin": {"idle_frac": 0.9}, "loadgen": {"idle_frac": 0.5}}
    out = {"origin": {"requests": at_origin or result.requests, "requests_by_address": [result.requests, 0],
                      "body_bytes_in": result.requests * sc.request_bytes, "http2_requests": 0, "tls_requests": 0, "busiest_thread": 0.1},
           "system": {"foreign_cores": 0.0}}
    return runner.Runner._flags(None, spec, result, usage, out, 0)


class Tools(unittest.TestCase):
    def setUp(self):
        tools.tools.cache_clear()
        self.addCleanup(tools.tools.cache_clear)
        manifest = Path(self.enterContext(tempfile.TemporaryDirectory())) / "tools.json"
        manifest.write_text(json.dumps({name: {"path": f"/{name}", "bin": f"/{name}/bin", "version": "1"} for name in ("origin", "python3", "socat", "wrk")}))
        self.enterContext(mock.patch.dict(os.environ, {"BENCH_TOOLS": str(manifest)}))


class Load(Tools):
    def argv(self, name: str) -> str:
        return " ".join(loadgen.plan(SCENARIOS[name], (0, 1, 2, 3), 10, Path("/run-dir"), "measure").argv)

    def test_the_idle_ones_open_connections_or_clients_and_hold_them(self):
        client = ("/python3/bin/python3 -m harness.idle_client --host 127.0.0.1 --port 19080 --sni localhost --path {} "
                  "--connections 10000 --hold 10 --over {} --concurrency 64")
        self.assertEqual(self.argv("idle-tcp"), client.format("/bytes/2", "tcp"))
        self.assertEqual(self.argv("idle-udp"), client.format("", "udp"))

    def test_each_scenario_has_a_load_of_its_own(self):
        start = "/origin/bin/bench-forward {} --to 127.0.0.1:19080 --threads 4 --duration 10 "
        rounds, arrivals = start.format("rounds"), start.format("arrivals")
        self.assertEqual({sc.name: self.argv(sc.name) for sc in FORWARD_SCENARIOS if sc.loadgen and not sc.idle}, {
            "tcp-connect": start.format("connections") + "--path /bytes/1024 --body-bytes 1024 --clients 64",
            "udp-small": rounds + "--bytes 64 --messages 1 --clients 64",
            "udp-burst": rounds + "--bytes 64 --messages 16 --clients 64",
            "udp-large": rounds + "--bytes 1400 --messages 16 --clients 64",
            "udp-download": rounds + "--bytes 64 --answers 43 --answer-bytes 1400 --clients 64",
            "udp-clients": arrivals + "--bytes 64 --rate 5000",
        })

    def test_a_fixed_rate_is_refused(self):
        with self.assertRaises(ValueError):
            loadgen.plan(SCENARIOS["udp-small"], (0,), 10, Path("/run-dir"), "measure", rate=100)
        self.assertFalse(any(sc.open_loop for sc in FORWARD_SCENARIOS))

    def test_only_datagrams_may_be_lost(self):
        lost = parsed(["bench-forward", "rounds"], lost=3)
        self.assertEqual((lost.lost, lost.errors.total), (3, 0))
        stuck = parsed(["bench-forward", "connections"], lost=3)
        self.assertEqual((stuck.lost, stuck.errors.timeout), (0, 3))
        self.assertEqual(parsed(["bench-forward", "rounds"], wrong=1).errors.total, 1)


class Validity(Tools):
    def test_a_proxy_may_lose_datagrams_and_the_harness_may_not(self):
        rounds = ["bench-forward", "rounds"]
        self.assertEqual(flags("udp-burst", parsed(rounds, lost=100)), [])
        self.assertEqual(flags("udp-burst", parsed(rounds, lost=1), proxy=False), [])
        self.assertEqual(flags("udp-burst", parsed(rounds, lost=2), proxy=False), ["errors"])
        self.assertEqual(flags("udp-burst", parsed(rounds, wrong=1)), ["errors"])

    def test_the_origin_may_have_answered_what_was_lost(self):
        lost = parsed(["bench-forward", "rounds"], lost=400)
        self.assertEqual(flags("udp-download", replace(lost, body_bytes=1000 * 60_200), at_origin=1400), [])
        whole = parsed(["bench-forward", "rounds"], body_bytes=1000 * 60_200)
        self.assertEqual(flags("udp-download", whole, at_origin=1400), ["work_mismatch"])

    def test_a_proxy_need_not_be_busy_at_a_fixed_rate(self):
        self.assertEqual(flags("udp-clients", parsed(["bench-forward", "arrivals"]), proxy_idle=0.9), [])
        self.assertEqual(flags("udp-small", parsed(["bench-forward", "rounds"]), proxy_idle=0.9), ["proxy_below_saturation"])


class Servers(Tools):
    def test_every_server_forwards_or_says_why_not(self):
        left_out = {"udp-clients": {"direct", "socat"}, "idle-tcp": {"direct"}, "idle-udp": {"direct", "socat"}}
        for sc in FORWARD_SCENARIOS:
            running = {name for name, server in registry().items() if server.runs(sc)}
            self.assertEqual(running, FORWARDERS[sc.forward] - left_out.get(sc.name, set()), sc.name)
            for name, server in registry().items():
                self.assertNotEqual(server.not_applicable_reason(sc), "not supported", f"{name} {sc.name}")
        for name, server in registry().items():
            reasons = {server.not_applicable_reason(sc) for sc in FORWARD_SCENARIOS}
            self.assertEqual(bool(server.forward_tuning), server.launches and not reasons <= {CACHE_ONLY, CONTROL} and None in reasons, name)

    def test_they_are_a_group_of_their_own(self):
        self.assertEqual(pick_scenarios("forward"), list(FORWARD_SCENARIOS))
        self.assertFalse(set(pick_scenarios("core,features,cache,origin-h2,origin-tls")) & set(FORWARD_SCENARIOS))
        self.assertEqual(set(pick_scenarios("core,features,cache,origin-h2,origin-tls,forward")), set(SCENARIOS.values()))

    def test_every_config_forwards_to_the_origin(self):
        for sc in FORWARD_SCENARIOS:
            for name in FORWARDERS[sc.forward] - {"direct", "socat", "upstreamer"}:
                server, ctx = registry()[name], context(sc.name)
                texts = [render((TEMPLATES / server.template_for(sc)).read_text(), server.config_values(ctx))]
                if name == "traefik":
                    texts.append(render((TEMPLATES / f"traefik-dynamic-{sc.forward}.yml").read_text(), server.config_values(ctx)))
                text = "\n".join(texts)
                self.assertIn("18080", text, f"{name} {sc.name}")
                self.assertIn("19080", text, f"{name} {sc.name}")
                self.assertNotIn("http:", text, f"{name} {sc.name}")

    def test_sessions_end_soon_where_clients_do_not_come_back(self):
        for name, idle in (("udp-small", "60"), ("udp-clients", "1")):
            forward, = upstreamer.config(context(name))["forwards"]
            self.assertEqual((forward["protocol"], forward["timeouts"]), ("udp", {"idle": f"{idle}s"}))
            for server in ("nginx", "envoy", "traefik", "sozu"):
                self.assertEqual(registry()[server].config_values(context(name))["idle_s"], idle)
        self.assertNotIn("protocol", upstreamer.config(context("tcp-small"))["forwards"][0])
        nginx = registry()["nginx"]
        self.assertIn("proxy_responses 1;", nginx.config_values(context("udp-clients"))["responses"])
        self.assertEqual(nginx.config_values(context("udp-small"))["responses"], "")


class Page(unittest.TestCase):
    def test_forwards_have_a_section_a_chart_and_tables(self):
        def record(scenario: str, server: str, rps: float, cpu_s: float, lost: float = 0.0) -> dict:
            return {
                "profile": "fleet", "path": {"name": "lan"}, "scenario": scenario, "scenario_version": 1, "mode": "closed",
                "server": server, "status": "ok", "flags": [], "valid": True, "server_version": "1",
                "result": {"rps": rps, "requests": 50_000, "lost_share": lost, "latency": {"p99_ms": 0.2}},
                "usage": {"proxy": {"cpu_s": cpu_s}}, "origin": {"connections_peak": 1, "busiest_thread": 0.2},
            }

        summary = report.summarize([
            record("udp-small", "upstreamer", 300_000.0, 20.0), record("udp-small", "nginx", 200_000.0, 20.0, 0.05),
            record("udp-clients", "upstreamer", 5_000.0, 1.0), record("udp-clients", "nginx", 5_000.0, 2.0),
        ])
        winners = {g["scenario"]: g["winner"] for g in summary["groups"]}
        self.assertEqual(winners, {"udp-small": "upstreamer", "udp-clients": "upstreamer"})
        section = "\n".join(docs.forward_section(summary))
        self.assertIn("| UDP, 64 bytes, one at a time | 300,000 | 200,000 (nginx) | +50% |", section)
        self.assertIn("| UDP, a new client per datagram | 20.0 µs | 40.0 µs (nginx) | -50% |", section)
        self.assertEqual(docs.forward_section({"groups": []}), [])
        numbers = "\n".join(docs.micro_section(summary, "lan", "Every server", ""))
        self.assertIn("| server | datagrams/s | lowest | highest | p99 ms | proxy CPU µs/datagram | peak memory | lost |", numbers)
        self.assertIn("| nginx | 200,000 | 200,000 | 200,000 | 0.20 | 400.0 |  | 5.0% |", numbers)
        self.assertIn("| server | proxy CPU per client | lowest | highest | p99 ms | lost |", numbers)
        self.assertIn("| **upstreamer** | 20.0 µs | 20.0 µs | 20.0 µs | 0.20 | 0.0% |", numbers)
        small, clients = charts.micro_panels(summary, "lan", "fleet", charts.FORWARDS)
        self.assertEqual((small[1], [row[0] for row in small[2]]), ("datagrams per second", ["upstreamer", "nginx"]))
        self.assertEqual((clients[1], [row[2] for row in clients[2]]), (charts.LESS["udp-clients"], ["20", "40"]))
        self.assertIn("20.0 us", report.markdown(summary))
        self.assertIn("nginx [5.00% lost]", report.markdown(summary))

    def test_idle_forwards_show_the_memory_the_kernel_keeps_for_them(self):
        def record(server: str, own: int, kernel: int) -> dict:
            total = own + kernel
            return {
                "profile": "fleet", "path": {"name": "lan"}, "scenario": "idle-udp", "scenario_version": 1, "mode": "closed",
                "server": server, "status": "ok", "flags": [], "valid": True, "server_version": "1", "result": {"requests": 10_000},
                "idle": {"pss_bytes": 1, "total_bytes": total * 10_240_000, "total_per_conn_bytes": total * 1024,
                         "anon_per_conn_bytes": own * 1024, "pss_per_conn_bytes": 1},
            }

        summary = report.summarize([record("upstreamer", 1, 7), record("nginx", 10, 6)])
        self.assertEqual(summary["groups"][0]["winner"], "upstreamer")
        self.assertIn("| 10,000 idle UDP clients | 78.1 MiB | 156.2 MiB (nginx) | -50% |", "\n".join(docs.forward_section(summary)))
        numbers = "\n".join(docs.micro_section(summary, "lan", "Every server", ""))
        self.assertIn("| server | memory with the kernel's | lowest | highest | per client | of it the proxy's own |", numbers)
        self.assertIn("| nginx | 156.2 MiB | 156.2 MiB | 156.2 MiB | 16.0 KiB | 10.0 KiB |", numbers)
        (panel,) = charts.micro_panels(summary, "lan", "fleet", charts.FORWARDS)
        self.assertEqual([row[2] for row in panel[2]], ["78 MiB", "156 MiB"])
        self.assertIn("78.1 MiB", report.markdown(summary))


if __name__ == "__main__":
    unittest.main()
