import dataclasses
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from harness import docs, loadgen, mix, report, runner, upstreamer
from harness.__main__ import pick_scenarios, pick_servers
from harness.scenarios import (
    CACHE_OBJECTS,
    CACHE_ORIGIN_SHARE_MAX,
    CACHE_SCENARIOS,
    SCENARIOS,
    Capability,
    Feature,
)
from harness.servers import CACHE_ONLY, NO_FEATURES, TEMPLATES, Context, registry, render

IDLE = {"proxy": {"idle_frac": 0.0, "foreign_frac": 0.0, "steal_frac": 0.0}, "origin": {"idle_frac": 0.9}, "loadgen": {"idle_frac": 0.5}}
REQUESTS = 1_000_000
FILL = SCENARIOS["cache-fill"]


def flags(scenario: str, origin_requests: int, requests: int = REQUESTS) -> list[str]:
    """What a closed-loop run is flagged when the origin saw `origin_requests` in its window."""
    sc = SCENARIOS[scenario]
    spec = SimpleNamespace(
        scenario=sc, mode="closed", rate=None, duration_s=10,
        server=SimpleNamespace(launches=True), profile=SimpleNamespace(foreign_cores_max=1.5),
    )
    result = loadgen.LoadResult("wrk", "", [], requests, 10.0, requests * (sc.response_bytes + 100), None,
                                loadgen.Latency(), loadgen.Errors())
    out = {"origin": {"requests": origin_requests, "requests_by_address": [origin_requests, 0], "http2_requests": 0, "tls_requests": 0, "busiest_thread": 0.0}, "system": {"foreign_cores": 0.0}}
    return runner.Runner._flags(None, spec, result, IDLE, out, 0)


def record(flags: list[str], **more) -> dict:
    return {
        "profile": "fleet", "scenario": "cache-h1", "scenario_version": 1, "mode": "closed", "server": "nginx",
        "status": "ok", "flags": flags, "valid": not (runner.INVALID & set(flags)), "result": {"rps": 1000.0, "requests": REQUESTS},
        "usage": {}, "server_version": "1", **more,
    }


class Validity(unittest.TestCase):
    def test_a_window_the_origin_served_is_no_cache_number(self):
        most = int(CACHE_ORIGIN_SHARE_MAX * REQUESTS)
        self.assertEqual(flags("cache-h1", 0), [])
        self.assertEqual(flags("cache-h1", most), [])
        self.assertEqual(flags("cache-h1", most + 1), ["cache_missed"])
        self.assertEqual(flags("cache-h1", REQUESTS), ["cache_missed"])
        self.assertIn("cache_missed", runner.INVALID)

    def test_the_other_scenarios_still_need_every_request_at_the_origin(self):
        self.assertEqual(flags("h1", REQUESTS), [])
        self.assertEqual(flags("h1", 0), ["work_mismatch"])

    def test_the_report_never_ranks_such_a_run(self):
        for extra in ([], ["loadgen_saturated"], ["steal"]):
            [group] = report.summarize([record(["cache_missed", *extra])])["groups"]
            self.assertEqual(group["servers"]["nginx"]["n"], 0, extra)
            self.assertIsNone(group["winner"])
            self.assertIsNone(group["best_competitor"])
        self.assertEqual(report.summarize([record([])])["groups"][0]["winner"], "nginx")

    def test_a_run_the_load_generator_bounds_counts_as_a_lower_bound(self):
        def row(*runs):
            records = [record(flags, result={"rps": rps, "requests": REQUESTS}) for rps, flags in runs]
            row = report.summarize(records)["groups"][0]["servers"]["nginx"]
            return row["median"], row["fallback"], row["invalid"]

        bounded = ["loadgen_saturated"]
        self.assertEqual(row((100.0, []), (120.0, bounded), (110.0, bounded)), (110.0, "loadgen_bound", 2))
        self.assertEqual(row((100.0, []), (105.0, []), (120.0, bounded)), (105.0, None, 1))
        self.assertEqual(row((100.0, []), (120.0, ["loadgen_saturated", "errors"])), (100.0, None, 1))
        self.assertEqual(row((100.0, []), (90.0, ["steal"])), (100.0, None, 1))

    def test_the_page_marks_a_number_from_fewer_runs(self):
        records = [record(flags, server=server) for server, flags in
                   (("nginx", []), ("nginx", []), ("squid", []), ("squid", ["cache_missed"]))]
        [group] = report.summarize(records)["groups"]
        rows, marks = docs._micro_rows(group)
        self.assertEqual(sorted(r[0] for r in rows), ["nginx", "squid §"])
        self.assertEqual(marks, {"§"})

    def test_an_experimental_cache_is_marked(self):
        text = report.markdown(report.summarize([record([], server="envoy", experimental="unfinished")]))
        self.assertIn("| envoy (winner) [experimental] |", text)
        self.assertIn("envoy is experimental here: unfinished.", text)

    def test_the_page_compares_files_with_files(self):
        self.assertEqual({name for name, _ in docs.CACHE_TITLES}, {sc.name for sc in CACHE_SCENARIOS})
        servers = {"upstreamer": 3000.0, "upstreamer-disk": 2500.0, "varnish": 2000.0, "nginx": 1000.0, "httpd": 500.0}
        records = [record([], server=s, path={"name": "lan"}, result={"rps": rps, "requests": REQUESTS}) for s, rps in servers.items()]
        text = "\n".join(docs.cache_section(report.summarize(records)))
        self.assertIn("| 1 KiB, HTTP/1.1 without TLS | 3,000 | 2,000 (varnish) | +50% |", text)
        self.assertIn("| 1 KiB, HTTP/1.1 without TLS | 2,500 | 1,000 (nginx) | +150% |", text)
        self.assertEqual(docs.cache_section({"groups": []}), [])


class Fill(unittest.TestCase):
    """Runner.fill_cache against an origin whose request counts are scripted."""

    def fill(self, counts: list[int]) -> list[int]:
        origin = SimpleNamespace(stats=mock.Mock(side_effect=[{"requests": n} for n in counts]))
        me = SimpleNamespace(origin=origin, net=None, target=lambda server: "127.0.0.1")
        spec = SimpleNamespace(scenario=SCENARIOS["cache-h1"], server=SimpleNamespace(name="x"))
        with mock.patch.object(runner, "fill_pass"), mock.patch.object(runner.time, "sleep"):
            return runner.Runner.fill_cache(me, spec, Path())

    def test_filled_once_a_pass_leaves_the_origin_alone(self):
        self.assertEqual(self.fill([5, 5]), [0])
        self.assertEqual(self.fill([5, 6, 6, 6]), [1, 0])

    def test_a_server_that_keeps_asking_fails(self):
        with self.assertRaisesRegex(RuntimeError, "does not cache cache-h1"):
            self.fill(list(range(2 * runner.CACHE_FILL_PASSES_MAX)))

    def test_every_object_is_requested_once_under_the_loads_host(self):
        h2load = SimpleNamespace(exe=lambda name: name)
        with tempfile.TemporaryDirectory() as d, mock.patch.object(loadgen, "tool", lambda name: h2load):
            for name, host in (("cache-h1-many", "http://10.71.0.1"), ("cache-h1-tls", "https://localhost"),
                               ("cache-h2-tls", "https://localhost")):
                sc = SCENARIOS[name]
                plans = loadgen.fill_plans(sc, Path(d), "10.71.0.1")
                urls = [u for i in range(len(plans)) for u in (Path(d) / f"objects-{i}.txt").read_text().split()]
                self.assertEqual(sum(n for _, n in plans), sc.objects)
                self.assertEqual(len(set(urls)), sc.objects)
                self.assertTrue(all(u.startswith(host) for u in urls))
                self.assertIn(sc.path, urls[0])

    def test_a_tls_request_names_the_certificates_host_and_goes_to_the_proxy(self):
        self.assertEqual(loadgen.h2load_target(SCENARIOS["h1"], "10.71.0.1"), [f"http://10.71.0.1:{loadgen.port(SCENARIOS['h1'])}/bytes/1024"])
        for name in ("h1-tls", "h2-tls", "h3", "static-h2"):
            connect, url = loadgen.h2load_target(SCENARIOS[name], "10.71.0.1")
            port = loadgen.port(SCENARIOS[name])
            self.assertEqual(connect, f"--connect-to=10.71.0.1:{port}")
            self.assertTrue(url.startswith(f"https://localhost:{port}/"))

    def test_an_answer_needs_the_right_status_and_size(self):
        text = "requests: 4 total, 4 started, 4 done, 4 succeeded, 0 failed\nstatus codes: {} 2xx, 0 3xx\ntraffic: 5KB (5000) total, 1KB (900) headers, 4KB ({}) data\n"
        self.assertIsNone(loadgen.answered(text.format(4, 4096), 4, 1024))
        self.assertIn("body size", loadgen.answered(text.format(4, 4000), 4, 1024))
        self.assertIn("status codes: 3 2xx", loadgen.answered(text.format(3, 4096), 4, 1024))


class Scenarios(unittest.TestCase):
    def test_same_load_as_the_uncached_scenario(self):
        pairs = {"cache-h1": "h1", "cache-h1-tls": "h1-tls", "cache-h2-tls": "h2-tls", "cache-h3": "h3",
                 "cache-1m": "large-response", "cache-h1-many": "h1", "cache-fill": "h1"}
        for cached, plain in pairs.items():
            a, b = SCENARIOS[cached], SCENARIOS[plain]
            for f in ("endpoint", "protocol", "response_bytes", "connections", "streams"):
                self.assertEqual(getattr(a, f), getattr(b, f), f"{cached} {f}")

    def test_a_list_may_name_the_group_beside_others(self):
        cached = [sc.name for sc in CACHE_SCENARIOS]
        names = [sc.name for sc in pick_scenarios("cache,h1,cache-h1")]
        self.assertEqual(names, [*cached, "h1"])
        self.assertEqual(pick_scenarios("cache"), list(CACHE_SCENARIOS))
        self.assertEqual(pick_scenarios("all"), list(SCENARIOS.values()))
        with self.assertRaises(SystemExit):
            pick_scenarios("cache,nothing")

    def test_many_objects_are_drawn_in_wrks_script(self):
        with tempfile.TemporaryDirectory() as d:
            script = loadgen._wrk_script(SCENARIOS["cache-h1-many"], Path(d) / "x.lua").read_text()
            one = loadgen._wrk_script(SCENARIOS["cache-h1"], Path(d) / "y.lua").read_text()
        self.assertIn(f"for k = 1, {CACHE_OBJECTS} do", script)
        self.assertNotIn("request = function", one)


class NewObjects(unittest.TestCase):
    """The scenario `cache-fill`, whose every request is for an object the cache does not have."""

    def test_no_window_asks_for_what_another_got(self):
        with tempfile.TemporaryDirectory() as d:
            first = [loadgen._wrk_script(FILL, Path(d) / "x.lua", first_id=i).read_text() for i in loadgen.FRESH_IDS.values()]
        self.assertNotEqual(*first)
        warm, window = sorted(loadgen.FRESH_IDS.values())
        self.assertGreater(window - warm, 128 * loadgen.IDS_PER_THREAD)

    def test_every_request_reaches_the_origin_or_the_run_is_invalid(self):
        self.assertEqual(flags("cache-fill", REQUESTS), [])
        self.assertEqual(flags("cache-fill", REQUESTS // 2), ["work_mismatch"])

    def stored(self, asked: int) -> float:
        origin = SimpleNamespace(stats=mock.Mock(side_effect=[{"requests": 0}, {"requests": asked}]))
        me = SimpleNamespace(origin=origin, net=SimpleNamespace(argv=lambda where, argv: argv), target=lambda server: "127.0.0.1")
        n = 2 * loadgen.AGAIN
        out = f"requests: {n} total, {n} succeeded\nstatus codes: {n} 2xx\ntraffic: 1MB (1) total, 1KB (1) headers, 1MB ({n * 1024}) data\n"
        with tempfile.TemporaryDirectory() as d, mock.patch.object(loadgen, "tool", lambda name: SimpleNamespace(exe=lambda name: name)), \
                mock.patch.object(runner.subprocess, "run", return_value=SimpleNamespace(stdout=out)):
            share = runner.Runner.check_stored(me, SimpleNamespace(scenario=FILL, server=SimpleNamespace(name="x")), Path(d), [5000, 9000])
            urls = (Path(d) / "again.txt").read_text().split()
        self.assertEqual(len(set(urls)), n)
        self.assertTrue(urls[-1].endswith(f"/cache/{9000 - FILL.in_flight}/1024"), urls[-1])
        return share

    def test_the_last_responses_must_be_in_the_cache(self):
        self.assertEqual(self.stored(0), 1.0)
        with self.assertRaisesRegex(RuntimeError, "x stored 50% of the last responses"):
            self.stored(loadgen.AGAIN)


class Servers(unittest.TestCase):
    def test_every_server_caches_or_says_why_not(self):
        for name, server in registry().items():
            for sc in CACHE_SCENARIOS:
                reason = server.not_applicable_reason(sc)
                self.assertEqual(server.runs(sc), reason is None)
                if reason is not None:
                    self.assertNotIn(reason, ("not supported", "no cache configuration", NO_FEATURES), f"{name} {sc.name}")

    def test_a_cache_runs_nothing_else(self):
        varnish = registry()["varnish"]
        self.assertTrue(varnish.runs(SCENARIOS["cache-h1"]))
        self.assertEqual(varnish.not_applicable_reason(SCENARIOS["h1"]), CACHE_ONLY)
        self.assertEqual(mix.eligible([dataclasses.replace(varnish, capabilities=frozenset(Capability))], "h1"), [])

    def test_a_scenario_may_be_out_of_one_servers_reach(self):
        squid = registry()["squid"]
        self.assertTrue(squid.runs(SCENARIOS["cache-h1"]))
        self.assertIn("hash slot", squid.not_applicable_reason(SCENARIOS["cache-h1-many"]))

    def test_only_the_cache_scenarios_turn_a_cache_on(self):
        root = Path("/run-dir")
        for server in registry().values():
            if not server.template or not server.feature_template:
                continue
            for sc in SCENARIOS.values():
                if not server.runs(sc):
                    continue
                ctx = Context(root, root / "c", 2, "2-3", root / "cert", root / "key", root / "both", root / "www", root, sc)
                template = (TEMPLATES / server.template_for(ctx.scenario)).read_text()
                text = render(template, server.config_values(ctx))
                on = any(w in text for w in ("proxy_cache ", "cache-use", "CacheEnable", "cache_max_entries", "\tcache\n",
                                             "envoy.filters.http.cache"))
                self.assertEqual(on, Feature.CACHE in sc.features, f"{server.name} {sc.name}")

    def test_upstreamer_caches_in_the_cache_scenarios_only(self):
        root = Path("/run-dir")
        for name in ("cache-h1", "h1", "h1-all"):
            sc = SCENARIOS[name]
            ctx = Context(root, root / "c", 2, "2-3", root / "cert", root / "key", root / "both", root / "www", root, sc)
            config = upstreamer.config(ctx)
            self.assertEqual("cache" in config, sc.cached, name)
            self.assertEqual('"cache": true' in json.dumps(config["sites"]), sc.cached, name)

    def test_upstreamer_keeps_its_cache_in_files_as_a_server_of_its_own(self):
        root = Path("/run-dir")
        sc = SCENARIOS["cache-h1"]
        ctx = Context(root, root / "c", 2, "2-3", root / "cert", root / "key", root / "both", root / "www", root, sc)
        on_disk, in_memory = upstreamer.config(ctx, on_disk=True), upstreamer.config(ctx)
        self.assertEqual(on_disk["cache"].pop("path"), str(ctx.cache_dir))
        self.assertEqual(on_disk, in_memory)
        server = registry()[upstreamer.ON_DISK]
        self.assertTrue(all(server.runs(sc) for sc in CACHE_SCENARIOS))
        self.assertEqual(server.not_applicable_reason(SCENARIOS["h1"]), CACHE_ONLY)
        self.assertNotIn(server, pick_servers("competitors"))

    def test_upstreamer_is_no_competitor_of_itself(self):
        servers = {"upstreamer": 3000.0, "upstreamer-disk": 2500.0, "nginx": 1000.0}
        records = [record([], server=s, result={"rps": rps, "requests": REQUESTS}) for s, rps in servers.items()]
        summary = report.summarize(records)
        self.assertEqual(summary["groups"][0]["best_competitor"], "nginx")
        self.assertEqual(list(summary["rates"].values()), [{"cache-h1": 500.0}])
