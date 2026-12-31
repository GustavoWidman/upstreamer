import dataclasses
import unittest
from pathlib import Path
from types import SimpleNamespace

from harness import docs, loadgen, report, runner, upstreamer
from harness.__main__ import pick_scenarios
from harness.scenarios import ORIGIN_H2_PAIRS, ORIGIN_H2_SCENARIOS, SCENARIOS, Capability, Protocol, over_h2_origin
from harness.servers import CACHE_ONLY, CONTROL, TEMPLATES, Context, registry, render

REQUESTS = 1_000_000
PROXIES = {"caddy", "envoy", "ferron", "h2o", "haproxy", "httpd", "nginx", "sozu", "traefik", "upstreamer"}


def context(name: str) -> Context:
    root = Path("/run-dir")
    return Context(root, root / "c", 2, "2-3", root / "cert", root / "key", root / "both", root / "www", root, SCENARIOS[name])


def flags(scenario: str, http2_requests: int, busiest_thread: float = 0.1) -> list[str]:
    """What a closed-loop run is flagged when `http2_requests` of its requests reached the origin over HTTP/2."""
    sc = SCENARIOS[scenario]
    spec = SimpleNamespace(
        scenario=sc, mode="closed", rate=None, duration_s=10,
        server=SimpleNamespace(launches=True), profile=SimpleNamespace(foreign_cores_max=1.5),
    )
    result = loadgen.LoadResult("wrk", "", [], REQUESTS, 10.0, REQUESTS * (sc.response_bytes + 100), None,
                                loadgen.Latency(), loadgen.Errors())
    usage = {"proxy": {"idle_frac": 0.0, "foreign_frac": 0.0, "steal_frac": 0.0}, "origin": {"idle_frac": 0.9}, "loadgen": {"idle_frac": 0.5}}
    out = {"origin": {"requests": REQUESTS, "requests_by_address": [REQUESTS, 0], "body_bytes_in": REQUESTS * sc.request_bytes,
                      "http2_requests": http2_requests, "tls_requests": 0, "busiest_thread": busiest_thread}, "system": {"foreign_cores": 0.0}}
    return runner.Runner._flags(None, spec, result, usage, out, 0)


class Scenarios(unittest.TestCase):
    def test_each_is_its_pair_but_for_the_origins_protocol(self):
        self.assertEqual([sc.name for sc in ORIGIN_H2_SCENARIOS], [f"{pair}-origin-h2" for pair in ORIGIN_H2_PAIRS])
        for pair, sc in zip(ORIGIN_H2_PAIRS, ORIGIN_H2_SCENARIOS):
            a, b = dataclasses.asdict(SCENARIOS[pair]), dataclasses.asdict(sc)
            self.assertEqual({k for k in a if a[k] != b[k]}, {"name", "description", "origin_protocol"})
            self.assertEqual(sc.requires, (*SCENARIOS[pair].requires, Capability.H2_ORIGIN))

    def test_the_other_scenarios_reach_the_origin_over_http1(self):
        for sc in SCENARIOS.values():
            self.assertEqual(sc.origin_protocol, Protocol.H2 if sc in ORIGIN_H2_SCENARIOS else Protocol.H1, sc.name)

    def test_they_are_a_group_of_their_own(self):
        self.assertEqual(pick_scenarios("origin-h2"), list(ORIGIN_H2_SCENARIOS))
        self.assertFalse(set(pick_scenarios("core,features,cache")) & set(ORIGIN_H2_SCENARIOS))


class Validity(unittest.TestCase):
    def test_the_requests_reach_the_origin_over_the_scenarios_protocol(self):
        for pair in ORIGIN_H2_PAIRS:
            self.assertEqual(flags(pair, 0), [])
            self.assertEqual(flags(pair, REQUESTS), ["work_mismatch"])
            self.assertEqual(flags(over_h2_origin(pair).name, REQUESTS), [])
            self.assertEqual(flags(over_h2_origin(pair).name, 0), ["work_mismatch"])

    def test_one_busy_thread_is_an_origin_that_may_bound_the_number(self):
        self.assertEqual(flags("h1-origin-h2", REQUESTS, busiest_thread=0.79), [])
        self.assertEqual(flags("h1-origin-h2", REQUESTS, busiest_thread=0.81), ["origin_saturated"])
        self.assertNotIn("origin_saturated", runner.INVALID)


class Servers(unittest.TestCase):
    def test_every_proxy_takes_part_or_says_why_not(self):
        for sc in ORIGIN_H2_SCENARIOS:
            self.assertEqual({name for name, server in registry().items() if server.runs(sc)}, PROXIES)
        for name, server in registry().items():
            reason = server.not_applicable_reason(ORIGIN_H2_SCENARIOS[0])
            if reason not in (None, CACHE_ONLY, CONTROL):
                self.assertIn(name, ("direct", "lighttpd", "socat"))
                self.assertNotEqual(reason, "not supported")

    def test_only_these_scenarios_change_a_servers_config(self):
        for name in PROXIES - {"upstreamer"}:
            server = registry()[name]
            self.assertTrue(server.origin_h2_tuning, name)
            template = "traefik-dynamic.yml" if name == "traefik" else server.template
            for pair in ORIGIN_H2_PAIRS:
                plain, h2 = (render((TEMPLATES / template).read_text(), server.config_values(context(sc)))
                             for sc in (pair, over_h2_origin(pair).name))
                self.assertNotEqual(plain, h2, f"{name} {pair}")
                self.assertNotIn("h2c", plain, f"{name} {pair}")

    def test_upstreamer_speaks_http2_to_the_origin_in_these_scenarios_only(self):
        for name, sc in SCENARIOS.items():
            sites = upstreamer.config(context(name)).get("sites", [])
            steps = [route["proxy"] for site in sites for route in site["routes"] if "proxy" in route]
            self.assertEqual([isinstance(step, dict) and step.get("http2", False) for step in steps], [sc.h2_origin] * len(steps), name)

    def test_a_vendor_that_calls_it_experimental_is_marked(self):
        marked = {name for name in PROXIES if registry()[name].experimental_reason(SCENARIOS["h1-origin-h2"])}
        self.assertEqual(marked, {"h2o", "httpd"})
        self.assertIsNone(registry()["h2o"].experimental_reason(SCENARIOS["h1"]))


class Page(unittest.TestCase):
    def test_the_numbers_come_with_the_origins_connections(self):
        def record(server: str, rps: float, connections: int) -> dict:
            return {
                "profile": "fleet", "path": {"name": "lan"}, "scenario": "h1-origin-h2", "scenario_version": 1, "mode": "closed",
                "server": server, "status": "ok", "flags": [], "valid": True, "result": {"rps": rps, "requests": REQUESTS},
                "usage": {}, "server_version": "1", "origin": {"connections_peak": connections, "busiest_thread": 0.2},
            }

        summary = report.summarize([record("upstreamer", 3000.0, 3), record("upstreamer", 3000.0, 3),
                                    record("nginx", 2000.0, 256), record("nginx", 2000.0, 260)])
        comparison = "\n".join(docs.origin_section(summary))
        self.assertIn("| HTTP/1.1 without TLS | 3,000 | 2,000 (nginx) | +50% |", comparison)
        self.assertEqual(docs.origin_section({"groups": []}), [])
        numbers = "\n".join(docs.micro_section(summary, "lan", "Every server", ""))
        self.assertIn("| origin connections |", numbers)
        self.assertRegex(numbers, r"\| \*\*upstreamer\*\* \| 3,000 \|.* 3 \|\n\| nginx \| 2,000 \|.* 258 \|")
        self.assertIn("| origin conns |", report.markdown(summary))


if __name__ == "__main__":
    unittest.main()
