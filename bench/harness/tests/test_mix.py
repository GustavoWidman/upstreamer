import json
import unittest
from pathlib import Path

from harness import charts, docs, ladder, mix, report
from harness.report import mix_markdown, summarize_mix
from harness.tests.records import LADDER, climb, narrowed, rung

FIXTURES = Path(__file__).parent / "fixtures"
REPO = Path(__file__).resolve().parents[3]


def cell_of(cells, path="lan", protocol="h1"):
    return next(c for c in cells if c["path"] == path and c["protocol"] == protocol)


class EqualLoad(unittest.TestCase):
    def test_equal_load_rungs_are_those_every_server_sustains(self):
        recs = []
        # a sustains 4 rungs in each repetition, b 2, 3 and 2: median 2.
        for rep in range(3):
            recs += climb("a", rep, 4, f"a{rep}")
        recs += climb("b", 0, 2, "b0") + climb("b", 1, 3, "b1") + climb("b", 2, 2, "b2")
        c = cell_of(summarize_mix(recs))
        self.assertEqual(c["servers"]["a"]["capacity_rate"], LADDER[3])
        self.assertEqual(c["servers"]["b"]["capacity_rate"], LADDER[1])
        self.assertEqual(c["servers"]["b"]["capacity_per_rep"], [LADDER[1], LADDER[1], LADDER[2]])
        self.assertEqual(c["equal_load_rungs"], [0, 1])
        self.assertFalse(c["servers"]["a"]["censored"])
        # Rung 2 of b: only the repetition that sustained it counts.
        self.assertEqual(c["servers"]["b"]["rungs"]["2"]["reps"], 1)
        self.assertEqual(c["servers"]["a"]["rungs"]["0"]["proxy_cpu_us_per_req"]["median"], 100.0)

    def test_the_top_rung_censors_capacity(self):
        recs = climb("a", 0, 6, "a0") + climb("a", 1, 6, "a1") + climb("a", 2, 5, "a2")
        v = cell_of(summarize_mix(recs))["servers"]["a"]
        self.assertTrue(v["censored"])
        self.assertIn("≥ 32k (ladder top)", "\n".join(mix_markdown(summarize_mix(recs))))

    def test_a_climb_the_client_ended_censors_capacity(self):
        def ended(rep, *flags):
            *held, last = climb("a", rep, 4, f"a{rep}")
            return [*held, last | {"flags": sorted(flags)}]

        # Two climbs of three end at rung 4: the median is above rung 3 if the client alone failed there.
        for flags, text in (
            (("loadgen_behind",), "≥ 8k (the load client gave out)"),
            (("loadgen_behind", "slo_missed"), "| 8k |"),
        ):
            recs = ended(0, *flags) + ended(1, *flags) + climb("a", 2, 5, "a2")
            (c,) = summarize_mix(recs)
            self.assertEqual(c["servers"]["a"]["capacity_rate"], LADDER[3])
            self.assertIn(text, "\n".join(mix_markdown([c])))
        # One of three leaves the median where it is.
        recs = ended(0, "loadgen_behind") + climb("a", 1, 4, "a1") + climb("a", 2, 4, "a2")
        self.assertFalse(cell_of(summarize_mix(recs))["servers"]["a"]["censored"])

    def test_a_climb_is_narrowed_down(self):
        # Each repetition sustains 8,000 and not 16,000, then finds its limit between them.
        recs = []
        for rep, runs in enumerate(([(11300, True), (13400, False), (12300, True)],
                                    [(11300, True), (13400, True), (14600, False)],
                                    [(11300, False), (9510, True), (10400, False)])):
            recs += climb("a", rep, 4, f"a{rep}") + narrowed("a", rep, f"a{rep}", runs)
        (c,) = summarize_mix(recs)
        v = c["servers"]["a"]
        self.assertEqual((v["capacity_rate"], v["capacity_per_rep"], v["capacity_index"]), (12300, [9510, 12300, 13400], 3))
        self.assertFalse(v["censored"])
        # The rungs' tables hold the rungs alone.
        self.assertEqual(v["rungs"]["3"]["reps"], 3)
        self.assertNotIn("4", v["rungs"])
        self.assertIn("| 12.3k | 9.51k, 12.3k, 13.4k |", "\n".join(mix_markdown([c])))

    def test_a_narrowing_run_the_client_ended_censors_capacity(self):
        recs = []
        for rep in range(3):
            *held, last = narrowed("a", rep, f"a{rep}", [(11300, True), (13400, False)])
            recs += climb("a", rep, 4, f"a{rep}") + held + [last | {"flags": ["loadgen_behind"]}]
        v = cell_of(summarize_mix(recs))["servers"]["a"]
        self.assertEqual(v["capacity_rate"], 11300)
        self.assertTrue(v["censored"])

    def test_server_below_the_ladder_is_named_not_compared(self):
        recs = climb("a", 0, 3, "a0") + climb("z", 0, 0, "z0")
        c = cell_of(summarize_mix(recs))
        self.assertEqual(c["below_ladder"], ["z"])
        self.assertEqual(c["equal_load_rungs"], [0, 1, 2])
        self.assertIn("< 1k", "\n".join(mix_markdown([c])))

    def test_disturbed_climbs_are_replaced_by_their_rerun(self):
        bad = climb("a", 0, 1, "bad", flags=["foreign_load"], started="2026-12-12T00:00:00+00:00")
        good = climb("a", 0, 3, "good", started="2026-12-12T01:00:00+00:00")
        v = cell_of(summarize_mix(bad + good))["servers"]["a"]
        self.assertEqual(v["capacity_rate"], LADDER[2])
        self.assertEqual(v["disturbed_climbs"], 1)

    def test_a_delayed_cell_names_its_latency_limit(self):
        recs = []
        for path, rtt, loss, limit in (("inet-tail", 80, 0.2, 4320.0), ("inet", 40, 0, 1000.0)):
            for r in climb("a", 0, 2, path, path=path):
                r["path"] = {"name": path, "rtt_ms": rtt, "loss_pct": loss}
                r["slo_p99_ms"] = limit
                recs.append(r)
        cells = summarize_mix(recs + climb("a", 0, 2, "l0"))
        tail, inet, lan = (cell_of(cells, path=p) for p in ("inet-tail", "inet", "lan"))
        self.assertEqual(tail["slo_p99_ms"], [4320.0])
        self.assertIn("request p99 up to 4,320 ms", "\n".join(mix_markdown([tail])))
        # A delayed cell whose floor is low still says how its rungs are judged.
        self.assertTrue(inet["delayed"])
        self.assertIn("request p99 up to 1,000 ms", "\n".join(mix_markdown([inet])))
        self.assertEqual(lan["slo_p99_ms"], [1000])
        self.assertFalse(lan["delayed"])
        self.assertNotIn("request p99 up to", "\n".join(mix_markdown([lan])))

    def test_cells_differ_by_ladder(self):
        other = [x * 2 for x in LADDER]
        recs = climb("a", 0, 2, "a0") + climb("a", 0, 2, "a1", ladder=other)
        self.assertEqual(len(summarize_mix(recs)), 2)


class Plan(unittest.TestCase):
    def test_repetitions_outside_servers_rotated(self):
        class S:
            launches = True

            def __init__(self, name, h3=True):
                self.name, self.h3 = name, h3

            def proxies(self, cap):
                return self.h3 or cap != "h3"

        servers = [S("a"), S("b"), S("c", h3=False)]
        climbs = mix.plan_mix(servers, ["lan"], ["h1", "h3"], 2, lambda p, x: LADDER)
        got = [(c.rep, c.protocol, c.server) for c in climbs]
        self.assertEqual(got, [(0, "h1", "a"), (0, "h1", "b"), (0, "h1", "c"), (0, "h3", "a"), (0, "h3", "b"),
                               (1, "h1", "b"), (1, "h1", "c"), (1, "h1", "a"), (1, "h3", "b"), (1, "h3", "a")])

    def test_climbs_carry_their_cells_latency_limit(self):
        class S:
            launches = True
            name = "a"

            def proxies(self, cap):
                return True

        slo = {("inet-tail", "h1"): 4320.0}
        climbs = mix.plan_mix([S()], ["lan", "inet-tail"], ["h1"], 1, lambda p, x: LADDER, lambda p, x: slo.get((p, x)))
        self.assertEqual([(c.path, c.slo_p99_ms) for c in climbs], [("lan", None), ("inet-tail", 4320.0)])
        self.assertEqual(climbs[0].key, mix.plan_mix([S()], ["lan"], ["h1"], 1, lambda p, x: LADDER)[0].key)

    def test_floor_is_the_median_first_rung_p99(self):
        runs = []
        for p99_ms in (2100, 1900, 2500):
            rs = climb("direct", 0, 3, f"c{p99_ms}", path="inet-tail")
            rs[0]["result"]["measured"]["latency_us"]["request"]["p99"] = p99_ms * 1000
            runs.append(rs)
        self.assertEqual(mix.floor_p99_ms(runs), 2100)

    def test_ladder_entries_keep_the_limit(self):
        data = {"ladders": {}}
        ladder.put(data, "fleet", "inet-tail", "h1", 4000, {"floor_p99_ms": 2100, "slo_p99_ms": 4200})
        self.assertEqual(ladder.slo_p99_ms(data, "fleet", "inet-tail", "h1"), 4200)
        self.assertIsNone(ladder.slo_p99_ms(data, "fleet", "inet-tail", "h2"))
        ladder.put(data, "fleet", "lan", "h1", 64000, {})
        self.assertIsNone(ladder.slo_p99_ms(data, "fleet", "lan", "h1"))

    def test_the_next_rate_lies_between_the_last_two(self):
        runs = climb("a", 0, 4, "c")
        self.assertEqual(mix.next_rate(runs), 11300)
        self.assertEqual(mix.next_rate(runs + narrowed("a", 0, "c", [(11300, True)])), 13400)
        self.assertEqual(mix.next_rate(runs + narrowed("a", 0, "c", [(11300, False)])), 9510)
        self.assertIsNone(mix.next_rate(runs + narrowed("a", 0, "c", [(11300, True), (13400, False), (12300, True), (12800, True)])))
        # Nothing lies between: no rung was sustained, or every one.
        self.assertIsNone(mix.next_rate(climb("a", 0, 0, "c")))
        self.assertIsNone(mix.next_rate(climb("a", 0, 6, "c")))

    def test_completed_climbs_resume(self):
        near = [(11300, True), (13400, True), (14600, True), (15300, False)]
        recs = climb("a", 0, 2, "c1", ladder=[1000.0, 1050.0, 1100.0]) + climb("b", 0, 6, "c2")
        recs += climb("n", 0, 4, "c5") + narrowed("n", 0, "c5", near)
        recs += climb("m", 0, 4, "c6") + narrowed("m", 0, "c6", near[:2])  # stopped while narrowing: run again
        recs += climb("c", 0, 2, "c3", flags=["steal"])  # disturbed: run again
        recs += [rung("d", 0, 0, True, "c4")]  # stopped mid-climb: run again
        done = mix.completed(recs)
        keys = {k[3] for k in done}
        self.assertEqual(keys, {"a", "b", "n"})


class Page(unittest.TestCase):
    def test_page_from_the_fixture_summary(self):
        summary = json.loads((FIXTURES / "summary.json").read_text())
        page = docs.page(summary, REPO)
        for want in ("## Page loads", "img/page-load-dark.svg", "## The network paths", "## The request mix",
                     "### HTTP/1.1 over TLS, same network (`lan`)", "| ≥ 32,000 |", "Proxy CPU per request, in µs, at each rate:",
                     "## Every server, one thing at a time", "### `h1`", "## Method and fairness", "| html | 5.3% |"):
            self.assertIn(want, page)
        self.assertNotIn("Loopback (historical)", page)
        loop = json.loads((FIXTURES / "summary.json").read_text())
        for g in loop["groups"]:
            g["path"] = "loopback"
        self.assertIn("## Loopback (historical)", docs.page(summary, REPO, loop))

    def test_a_page_without_page_loads_says_nothing_of_them(self):
        summary = json.loads((FIXTURES / "summary.json").read_text())
        del summary["mix"]
        page = docs.page(summary, REPO)
        for want in ("## One thing at a time", "## The network\n", "## Every server, one thing at a time", "**h2o in `h3`.**"):
            self.assertIn(want, page)
        for word in ("page load", "Page load", "ladder", "climb", "request mix", "bench/client", "inet"):
            self.assertNotIn(word, page.partition("## Running it")[0])

    def test_the_controls_have_a_table_of_their_own(self):
        recs = []
        for server, end in (("upstreamer", 11300), ("upstreamer-copy", 11300), ("upstreamer-slowed", 10300), ("nginx", 9510)):
            for rep in range(3):
                recs += climb(server, rep, 4, f"{server}{rep}") + narrowed(server, rep, f"{server}{rep}", [(end, True)])
        cells = summarize_mix(recs)
        page = docs.page({"mix": cells}, REPO)
        self.assertIn("| HTTP/1.1 over TLS, same network | 11,300 | 11,300 (+0%) | 10,300 (-9%) |", page)
        # Nowhere else: a control is neither a competitor nor a server to compare.
        self.assertNotIn("upstreamer-", page)
        self.assertEqual([b[0] for b in charts.capacity_bars(cells[0])], ["upstreamer", "nginx"])

    def test_controls_run_only_when_named(self):
        self.assertNotIn("upstreamer-copy", [s.name for s in mix.pick("all")])
        names = [s.name for s in mix.pick("all,controls")]
        self.assertEqual(names[-2:], ["upstreamer-copy", "upstreamer-slowed"])
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual([s.name for s in mix.pick("controls")], ["upstreamer", "upstreamer-copy", "upstreamer-slowed"])
        self.assertNotIn("upstreamer-copy", report.not_applicable())

    def test_the_machine_section_names_the_run(self):
        session = {"started": "2026-12-16T10:00:00+00:00", "host": {"kernel": "7.3.8"}, "tools": {"nginx": "1.29.7", "wrk": "4.2.0"}}
        page = docs.page({"sessions": [session]}, REPO, build="commit `abc`")
        for want in ("on 2026-12-16", "Linux 7.3.8", "| **upstreamer** | commit `abc` |", "| nginx | 1.29.7 |", "| wrk 4.2.0 | HTTP/1.1 |"):
            self.assertIn(want, page)

    def test_a_difference_between_lower_bounds_is_one_or_unknown(self):
        def row(own, best, less=False):
            return docs._compared("t", {"upstreamer": own, "h2o": best, "caddy": (best[0] * (2 if less else 0.5), "x", False)}, less)[2:]

        self.assertEqual(row((150, "150", False), (100, "100", False)), ["100 (h2o)", "+50%"])
        self.assertEqual(row((150, "≥ 150", True), (100, "100", False)), ["100 (h2o)", "at least +50%"])
        self.assertEqual(row((75, "75", False), (100, "≥ 100", True)), ["≥ 100 (h2o)", "at most -25%"])
        self.assertEqual(row((75, "≥ 75", True), (100, "≥ 100", True)), ["≥ 100 (h2o)", "unknown"])
        self.assertEqual(row((20, "20", False), (80, "80", False), less=True), ["80 (h2o)", "-75%"])


if __name__ == "__main__":
    unittest.main()
