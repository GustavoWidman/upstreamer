"""The scenarios with TLS between the proxy and the origin too."""

import dataclasses
import json
import unittest
from pathlib import Path

from harness import docs, runner, upstreamer
from harness.__main__ import pick_scenarios
from harness.scenarios import ORIGIN_TLS_PAIRS, ORIGIN_TLS_SCENARIOS, SCENARIOS, Capability, over_tls_origin
from harness.servers import CACHE_ONLY, CONTROL, TEMPLATES, Context, registry, render
from harness.topology import ORIGIN_TLS_PORT

PROXIES = {"caddy", "envoy", "ferron", "h2o", "haproxy", "httpd", "nginx", "traefik", "upstreamer"}
BY_ENVIRONMENT = {"ferron", "upstreamer"}
CA = "/run-dir/origin-ca.pem"


def context(name: str) -> Context:
    root = Path("/run-dir")
    return Context(root, root / "c", 2, "2-3", root / "cert", root / "key", root / "both", root / "www", root, SCENARIOS[name])


def configs(name: str, scenario: str) -> str:
    """Every file `name` reads for a scenario."""
    if name == "upstreamer":
        return json.dumps(upstreamer.config(context(scenario)))
    server = registry()[name]
    templates = [server.template] + ["traefik-dynamic.yml"] * (name == "traefik")
    return "\n".join(render((TEMPLATES / file).read_text(), server.config_values(context(scenario))) for file in templates)


class Scenarios(unittest.TestCase):
    def test_each_is_its_pair_but_for_the_origins_tls(self):
        self.assertEqual([sc.name for sc in ORIGIN_TLS_SCENARIOS], [f"{pair}-origin-tls" for pair in ORIGIN_TLS_PAIRS])
        for pair, sc in zip(ORIGIN_TLS_PAIRS, ORIGIN_TLS_SCENARIOS):
            a, b = dataclasses.asdict(SCENARIOS[pair]), dataclasses.asdict(sc)
            self.assertEqual({k for k in a if a[k] != b[k]}, {"name", "description", "origin_tls"})
            self.assertEqual(sc.requires, (*SCENARIOS[pair].requires, Capability.TLS_ORIGIN))

    def test_they_are_a_group_of_their_own(self):
        self.assertEqual(pick_scenarios("origin-tls"), list(ORIGIN_TLS_SCENARIOS))
        self.assertFalse(set(pick_scenarios("core,features,cache,origin-h2,forward")) & set(ORIGIN_TLS_SCENARIOS))


class Validity(unittest.TestCase):
    def test_the_requests_reach_the_origin_over_the_scenarios_protocol(self):
        def seen(http2: int, tls: int) -> dict:
            return {"requests": 1000, "http2_requests": http2, "tls_requests": tls}

        for name, right in (("h1-tls", seen(0, 0)), ("h1-tls-origin-tls", seen(0, 1000)), ("h2-tls-origin-h2", seen(1000, 0))):
            for got in (seen(0, 0), seen(0, 1000), seen(1000, 0), seen(1000, 1000)):
                self.assertEqual(runner.wrong_origin_protocol(SCENARIOS[name], got, 10), got != right, (name, got))


class Servers(unittest.TestCase):
    def test_every_proxy_takes_part_or_says_why_not(self):
        for sc in ORIGIN_TLS_SCENARIOS:
            self.assertEqual({name for name, server in registry().items() if server.runs(sc)}, PROXIES)
        for name, server in registry().items():
            reason = server.not_applicable_reason(ORIGIN_TLS_SCENARIOS[0])
            if reason not in (None, CACHE_ONLY, CONTROL):
                self.assertIn(name, ("direct", "lighttpd", "socat", "sozu"))
                self.assertNotEqual(reason, "not supported")

    def test_every_proxy_checks_the_certificate_and_only_here(self):
        for name in PROXIES:
            server = registry()[name]
            self.assertTrue(server.origin_tls_tuning, name)
            for pair in ORIGIN_TLS_PAIRS:
                tls = over_tls_origin(pair).name
                self.assertIn(str(ORIGIN_TLS_PORT), configs(name, tls))
                self.assertNotIn(str(ORIGIN_TLS_PORT), configs(name, pair))
                trusted = server.env(context(tls)).get("SSL_CERT_FILE") if name in BY_ENVIRONMENT else configs(name, tls)
                self.assertIn(CA, trusted, name)
                self.assertNotIn(CA, configs(name, pair) + str(server.env(context(pair))), name)


class Page(unittest.TestCase):
    def test_the_origins_protocols_have_a_table_each(self):
        def group(scenario: str) -> dict:
            servers = {name: {"median": rps, "min": rps, "max": rps, "n": 3, "runs": 3, "flags": {}}
                       for name, rps in (("upstreamer", 3000.0), ("nginx", 2000.0))}
            return {"scenario": scenario, "mode": "closed", "path": {"name": "lan"}["name"], "profile": "fleet", "servers": servers}

        page = "\n".join(docs.origin_section({"groups": [group("h1-tls-origin-tls")]}))
        self.assertIn("## HTTPS to the origin", page)
        self.assertNotIn("## HTTP/2 to the origin", page)
        self.assertRegex(page, r"\| 3,000 \| 2,000 \(nginx\) \| \+50% \|")
        self.assertEqual(docs.origin_section({"groups": []}), [])


if __name__ == "__main__":
    unittest.main()
