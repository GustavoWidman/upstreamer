"""The cached page that the server compresses for its client."""

import base64
import gzip
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from harness import docs, loadgen, report, runner, upstreamer
from harness.scenarios import CACHE_SCENARIOS, SCENARIOS, Feature
from harness.servers import TEMPLATES, Context, registry, render

from .test_cache import IDLE, record

GZIP = SCENARIOS["cache-gzip"]
EACH = SCENARIOS["gzip"]
PAGE = b"<p>one page</p>\n" * (GZIP.response_bytes // 16)
PACKED = gzip.compress(PAGE, mtime=0)


def answer(body: bytes = PACKED, status: int = 200, encoding: str | None = "gzip") -> dict:
    headers = [["Content-Type", "text/html"], *([["Content-Encoding", encoding]] if encoding else [])]
    return {"status": status, "headers": headers, "body": body}


def context(name: str) -> Context:
    root = Path("/run-dir")
    return Context(root, root / "c", 2, "2-3", root / "cert", root / "key", root / "both", root / "www", root, SCENARIOS[name])


class Answers(unittest.TestCase):
    def test_the_compressed_page_passes(self):
        got = runner.judge_answers([answer(), answer()], PAGE, "gzip")
        self.assertEqual(got, {"body_bytes": len(PACKED), "headers": answer()["headers"]})

    def test_anything_else_fails(self):
        for answers, why in (
            ([answer(PAGE, encoding=None)], "content-encoding None"),
            ([answer(encoding="br")], "content-encoding br"),
            ([answer(PAGE)], "not gzip"),
            ([answer(PACKED[:-9])], "not gzip"),
            ([answer(gzip.compress(PAGE[:-1]))], "not the origin's"),
            ([answer(status=304)], "answered 304"),
            ([answer(), answer(PAGE, encoding=None)], "content-encoding None"),
            ([answer(), answer(gzip.compress(PAGE, 0))], "different sizes"),
        ):
            with self.subTest(why), self.assertRaisesRegex(RuntimeError, why):
                runner.judge_answers(answers, PAGE, "gzip")

    def test_a_page_compressed_as_it_arrives_may_differ_a_little_in_size(self):
        streamed = [answer(), answer(PACKED), answer(gzip.compress(PAGE, 0))]
        got = runner.judge_answers(streamed, PAGE, "gzip", stored=False)
        self.assertEqual(got["body_bytes"], sorted(len(a["body"]) for a in streamed)[1])
        with self.assertRaisesRegex(RuntimeError, "not the origin's"):
            runner.judge_answers([answer(gzip.compress(PAGE[:-1]))], PAGE, "gzip", stored=False)
        self.assertEqual(loadgen.body_range(EACH, 15_000), (14_250, 15_750))
        self.assertEqual(loadgen.body_range(GZIP, 15_000), (15_000, 15_000))

    def test_only_a_filled_cache_must_leave_the_origin_alone(self):
        self.assertEqual(self.check("gzip", asked=runner.ANSWERS)["body_bytes"], len(PACKED))

    def check(self, scenario: str = "cache-gzip", asked: int = 0, page: bytes = PAGE, **changes) -> dict | None:
        """Runner.check_answer where the origin sees `asked` requests during the fetch."""
        origin = SimpleNamespace(stats=mock.Mock(side_effect=[{"requests": 7}, {"requests": 7 + asked}]))
        net = SimpleNamespace(origin_host="127.0.0.1", get=lambda where, url: page, argv=lambda where, argv: argv,
                              profile=SimpleNamespace(transfer_s=lambda n: 0.0))
        me = SimpleNamespace(origin=origin, net=net, target=lambda server: "127.0.0.1")
        a = answer(**changes)
        out = json.dumps(a | {"body": base64.b64encode(a["body"]).decode()}) + "\n"
        spec = SimpleNamespace(scenario=SCENARIOS[scenario], server=SimpleNamespace(name="x", port_override=None))
        done = SimpleNamespace(returncode=0, stdout=out * runner.ANSWERS, stderr="")
        with mock.patch.object(runner, "tool", lambda name: SimpleNamespace(exe=lambda name: name)), \
                mock.patch.object(runner.subprocess, "run", return_value=done):
            return runner.Runner.check_answer(me, spec, Path())

    def test_a_run_fails_before_its_window(self):
        self.assertEqual(self.check()["body_bytes"], len(PACKED))
        self.assertIsNone(self.check("cache-64k"))
        with self.assertRaisesRegex(RuntimeError, "x answered with content-encoding None"):
            self.check(body=PAGE, encoding=None)
        with self.assertRaisesRegex(RuntimeError, "to the origin"):
            self.check(asked=1)
        with self.assertRaisesRegex(RuntimeError, "the origin's page has 3 bytes"):
            self.check(page=b"abc")


class Window(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        tools = mock.patch.object(loadgen, "tool", lambda name: SimpleNamespace(exe=lambda name: name, version="1"))
        tools.start()
        self.addCleanup(tools.stop)

    def plan(self, scenario=GZIP, **more) -> loadgen.Plan:
        return loadgen.plan(scenario, (0, 1), 2, Path(self.dir.name), "main", **more)

    def parse(self, checked: str) -> loadgen.LoadResult:
        plan = self.plan(body_bytes=1000)
        plan.output.write_text(
            checked + "BENCH_RESULT requests=50 duration_us=2000000 bytes=60000 connect=0 read=0 write=0 status=0 timeout=0 "
            "p50=1 p99=2 p999=3 max=4 mean=1.5\n")
        return plan.parse()

    def flags(self, result: loadgen.LoadResult, origin_requests: int = 0) -> list[str]:
        spec = SimpleNamespace(scenario=GZIP, mode="closed", rate=None, duration_s=2,
                               server=SimpleNamespace(launches=True), profile=SimpleNamespace(foreign_cores_max=1.5))
        out = {"origin": {"requests": origin_requests, "requests_by_address": [origin_requests, 0], "http2_requests": 0, "tls_requests": 0, "busiest_thread": 0.0}, "system": {"foreign_cores": 0.0}}
        return runner.Runner._flags(None, spec, result, IDLE, out, 0)

    def test_every_response_is_held_to_the_checked_size(self):
        self.plan(body_bytes=14848)
        script = (Path(self.dir.name) / "main.lua").read_text()
        self.assertIn('wrk.headers["Accept-Encoding"] = "gzip"', script)
        self.assertIn("#body >= 14848 and #body <= 14848", script)
        with self.assertRaisesRegex(ValueError, "needs the size"):
            self.plan()

    def test_the_other_scenarios_read_no_response(self):
        self.plan(SCENARIOS["cache-64k"])
        script = (Path(self.dir.name) / "main.lua").read_text()
        self.assertNotIn("response =", script)
        self.assertNotIn("Accept-Encoding", script)

    def test_one_other_response_makes_the_run_invalid(self):
        good = self.parse("BENCH_CHECKED expected=50 body_bytes=50000\n")
        self.assertEqual((good.mismatched, good.body_bytes), (0, 50000))
        self.assertEqual(self.flags(good), [])
        self.assertEqual(self.flags(good, origin_requests=50), ["cache_missed"])
        bad = self.parse("BENCH_CHECKED expected=49 body_bytes=114536\n")
        self.assertEqual(bad.mismatched, 1)
        self.assertEqual(self.flags(bad), ["work_mismatch"])
        self.assertEqual(self.flags(self.parse("")), ["work_mismatch"])
        self.assertIn("work_mismatch", runner.INVALID)

    def test_the_fill_and_the_probe_accept_gzip(self):
        [(argv, requests)] = loadgen.fill_plans(GZIP, Path(self.dir.name), "127.0.0.1")
        self.assertIn("accept-encoding: gzip", argv)
        self.assertEqual(requests, 1)
        self.assertTrue((Path(self.dir.name) / "objects-0.txt").read_text().endswith("/page/0/65536\n"))
        text = "requests: 4 total, 4 started, 4 done, 4 succeeded, 0 failed\nstatus codes: 4 2xx, 0 3xx\ntraffic: 5KB (5000) total, 1KB (900) headers, 4KB ({}) data\n"
        self.assertIsNone(loadgen.answered(text.format(4000), 4, None))
        self.assertIn("empty", loadgen.answered(text.format(0), 4, None))


class EachResponse(unittest.TestCase):
    """The scenario `gzip`, where every response comes from the origin and is compressed."""

    def test_the_load_is_that_of_the_cached_page(self):
        for f in ("endpoint", "protocol", "path", "response_bytes", "connections", "streams"):
            self.assertEqual(getattr(EACH, f), getattr(GZIP, f), f)
        self.assertTrue(EACH.reaches_origin)

    def test_the_servers_with_a_level_get_the_same_one(self):
        level = {"nginx": "gzip_comp_level 5;", "haproxy": "tune.comp.maxlevel 5", "envoy": "COMPRESSION_LEVEL_5", "caddy": "gzip 5",
                 "httpd": "DeflateCompressionLevel 5", "lighttpd": '"gzip.level" => 5', "h2o": "gzip: 5"}
        fixed = {"traefik", "ferron", "upstreamer"}
        self.assertEqual({name for name, server in registry().items() if server.runs(EACH)}, set(level) | fixed)
        for name, line in level.items():
            server = registry()[name]
            def text(scenario: str) -> str:
                ctx = context(scenario)
                return render((TEMPLATES / server.template_for(ctx.scenario)).read_text(), server.config_values(ctx))
            self.assertIn(line, text("gzip"), name)
            for other in ("h1", "cache-gzip"):
                if server.runs(SCENARIOS[other]):
                    self.assertNotIn(line, text(other), f"{name} {other}")
        for name in (*level, *fixed):
            self.assertTrue(any(line.startswith("gzip: ") for line in registry()[name].feature_tuning), name)
        self.assertIn("does not compress", registry()["sozu"].not_applicable_reason(EACH))


class Servers(unittest.TestCase):
    def test_the_load_is_that_of_the_uncompressed_response(self):
        for f in ("endpoint", "protocol", "response_bytes", "connections", "streams", "objects"):
            self.assertEqual(getattr(GZIP, f), getattr(SCENARIOS["cache-64k"], f), f)

    def test_every_server_that_runs_it_says_what_its_cache_keeps(self):
        for name, server in registry().items():
            if server.runs(GZIP):
                self.assertIsNotNone(server.stores_compressed, name)
                self.assertTrue(any(line.startswith("cache-gzip: ") for line in server.feature_tuning), name)
            else:
                self.assertIsNone(server.stores_compressed, name)
        self.assertIn("does not compress", registry()["squid"].not_applicable_reason(GZIP))

    def test_only_this_scenario_turns_compression_on(self):
        for server in registry().values():
            if not server.template or not server.feature_template:
                continue
            for sc in CACHE_SCENARIOS:
                if not server.runs(sc):
                    continue
                ctx = context(sc.name)
                text = render((TEMPLATES / server.template_for(ctx.scenario)).read_text(), server.config_values(ctx))
                on = any(w in text for w in ("gzip on;", "compression algo gzip", "encode gzip", "dynamic_compressed", "DEFLATE",
                                             "do_gzip", "http.compressor"))
                self.assertEqual(on, Feature.GZIP in sc.features and server.name != "trafficserver", f"{server.name} {sc.name}")

    def test_upstreamer_compresses_before_its_cached_proxy_step(self):
        for on_disk in (False, True):
            self.assertIn('"encode": ["gzip"]', json.dumps(upstreamer.config(context("cache-gzip"), on_disk=on_disk)))
            self.assertNotIn('"encode"', json.dumps(upstreamer.config(context("cache-64k"), on_disk=on_disk)))


class Pages(unittest.TestCase):
    def summary(self, *servers: str) -> dict:
        return report.summarize([
            record([], scenario="cache-gzip", server=s, path={"name": "lan"}, answer={"body_bytes": 14000 + i, "headers": []},
                   result={"rps": 1000.0 + i, "requests": 100, "bytes": 1_430_000}) for i, s in enumerate(servers)])

    def test_the_page_says_which_servers_compress_each_hit(self):
        [group] = self.summary("nginx", "varnish", "haproxy")["groups"]
        [note, _] = docs.gzip_note(group)
        self.assertIn("varnish keeps the compressed body in the cache; haproxy and nginx keep the origin's body "
                      "and compress it again for each hit.", note)
        [group] = self.summary("nginx")["groups"]
        self.assertIn("nginx keeps the origin's body and compresses it again", docs.gzip_note(group)[0])
        section = docs.cache_section(self.summary("upstreamer", "nginx"))
        self.assertTrue(any(line.startswith("In the test with gzip, upstreamer keeps the compressed body") for line in section), section)

    def test_the_sizes_are_in_the_tables(self):
        summary = self.summary("nginx", "varnish")
        page = "\n".join(docs.micro_section(summary, "lan", "t", "i"))
        self.assertIn("| proxy CPU µs/req | peak memory | body, bytes |", page)
        self.assertRegex(page, r"\| varnish .*\| 14,001 \|")
        self.assertRegex(report.markdown(summary), r"\| nginx .*\| 14,300 \|")


@unittest.skipUnless(shutil.which("luajit") or shutil.which("lua"), "no Lua interpreter")
class Script(unittest.TestCase):
    def test_what_the_script_counts(self):
        with tempfile.TemporaryDirectory() as d:
            script = loadgen._wrk_script(GZIP, Path(d) / "x.lua", body_bytes=4)
            harness = Path(d) / "run.lua"
            harness.write_text(
                "wrk = { headers = {} }\n" + script.read_text() + """
setup({ get = function(_, name) return _G[name] end })
response(200, {}, "\\31\\139ab")
response(200, {}, "\\31\\139abc")
response(200, {}, "abcd")
response(500, {}, "\\31\\139ab")
checked()
""")
            lua = shutil.which("luajit") or shutil.which("lua")
            out = subprocess.run([lua, str(harness)], capture_output=True, text=True, check=True).stdout
        self.assertEqual(out, "BENCH_CHECKED expected=1 body_bytes=17\n")


if __name__ == "__main__":
    unittest.main()
