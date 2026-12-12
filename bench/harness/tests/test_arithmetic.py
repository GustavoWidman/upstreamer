import datetime as dt
import unittest

from harness import ladder
from harness.client import disturbed, sustained
from harness.network import path_profile
from harness.report import capacity_index, rung_sustained
from harness.schedule import Gate, climb_s, parse_deadline
from harness.tests.records import rung


class Ladder(unittest.TestCase):
    def test_grid(self):
        self.assertEqual(ladder.grid_floor(1000), 1000)
        self.assertEqual(ladder.grid_floor(3999), 2000)
        self.assertEqual(ladder.grid_floor(4000), 4000)
        self.assertEqual(ladder.grid_floor(600), 500)
        self.assertEqual(ladder.grid_climb(1500, 3), [1000, 2000, 4000, 8000])

    def test_ladder_halves_down_from_the_top(self):
        self.assertEqual(ladder.ladder_from_top(64000), [2000, 4000, 8000, 16000, 32000, 64000])
        self.assertEqual(len(ladder.ladder_from_top(1000)), ladder.RUNGS)

    def test_client_ceiling_is_the_lowest_top_of_every_repetition(self):
        a = [(1000, True), (2000, True), (4000, True), (8000, False)]
        b = [(1000, True), (2000, True), (4000, False)]
        self.assertEqual(ladder.client_ceiling([a, b]), 2000)
        self.assertEqual(ladder.client_ceiling([a]), 4000)
        # A rate counts only with every rate below it sustained.
        self.assertEqual(ladder.client_ceiling([[(1000, True), (2000, False), (4000, True)]]), 1000)
        self.assertIsNone(ladder.client_ceiling([a, [(1000, False)]]))

    def test_entries_and_missing_cells(self):
        data = {"ladders": {}}
        ladder.put(data, "fleet", "lan", "h1", 8000, {"session": "s"})
        self.assertEqual(ladder.rungs(data, "fleet", "lan", "h1"), [250, 500, 1000, 2000, 4000, 8000])
        self.assertEqual(ladder.missing(data, "fleet", ["lan", "inet"], ["h1", "h2"]),
                         [("lan", "h2"), ("inet", "h1"), ("inet", "h2")])
        self.assertIn("--paths lan,inet --protocols h2,h1", ladder.calibrate_command("fleet", [("lan", "h2"), ("inet", "h1")]))


class Sustained(unittest.TestCase):
    def test_rule(self):
        self.assertTrue(sustained([]))
        self.assertTrue(sustained(["origin_saturated", "proxy_below_saturation"]))
        for f in ("errors", "work_mismatch", "loadgen_saturated", "loadgen_failed", "loadgen_lagged",
                  "rate_missed", "slo_missed", "foreign_load", "steal", "packet_drops", "netem_overdrop"):
            self.assertFalse(sustained([f]), f)

    def test_report_applies_the_same_rule(self):
        self.assertTrue(rung_sustained(rung("x", 0, 0, True, "c")))
        self.assertFalse(rung_sustained(rung("x", 0, 0, False, "c")))
        self.assertFalse(rung_sustained(rung("x", 0, 0, True, "c", flags=["loadgen_lagged"])))
        self.assertFalse(rung_sustained(dict(rung("x", 0, 0, True, "c"), status="failed")))

    def test_disturbed(self):
        self.assertFalse(disturbed({"status": "ok", "flags": ["rate_missed"]}))
        self.assertTrue(disturbed({"status": "ok", "flags": ["foreign_load"]}))
        self.assertTrue(disturbed({"status": "ok", "flags": ["packet_drops"]}))
        self.assertTrue(disturbed({"status": "failed", "flags": ["loadgen_failed"]}))

    def test_capacity_needs_every_rung_below(self):
        rs = [rung("x", 0, 0, True, "c"), rung("x", 0, 1, True, "c"), rung("x", 0, 2, False, "c")]
        self.assertEqual(capacity_index(rs), 1)
        self.assertEqual(capacity_index([rung("x", 0, 0, False, "c")]), -1)


class Deadline(unittest.TestCase):
    now = dt.datetime(2026, 12, 12, 22, 0, tzinfo=dt.timezone(dt.timedelta(hours=-3)))

    def test_hh_mm_is_the_next_time_the_clock_reads_it(self):
        self.assertEqual(parse_deadline("06:30", self.now), self.now.replace(hour=6, minute=30) + dt.timedelta(days=1))
        self.assertEqual(parse_deadline("23:15", self.now), self.now.replace(hour=23, minute=15))

    def test_an_iso_time_may_be_past(self):
        at = parse_deadline("2020-01-01T00:00", self.now)
        self.assertLess(at.timestamp(), self.now.timestamp())

    def test_bad_deadline(self):
        with self.assertRaises(SystemExit):
            parse_deadline("tomorrow", self.now)

    def test_gate_starts_only_what_fits_and_then_nothing(self):
        clock = [1000.0]
        g = Gate(deadline=1100.0, clock=lambda: clock[0])
        self.assertTrue(g.allows(60))
        self.assertFalse(g.allows(120))
        # Once a run did not fit, a shorter one does not start either: no reordering.
        self.assertFalse(g.allows(10))
        self.assertTrue(g.closed)

    def test_past_deadline_closes_at_once(self):
        g = Gate.until(dt.datetime(2020, 1, 1, tzinfo=dt.UTC))
        self.assertFalse(g.allows(1))

    def test_no_deadline(self):
        g = Gate.until(None)
        self.assertTrue(g.allows(1e9))
        self.assertEqual(g.quiet_wait(100, 3600), 3600)

    def test_quiet_wait_leaves_room_for_the_run(self):
        g = Gate(deadline=1000.0, clock=lambda: 0.0)
        self.assertEqual(g.quiet_wait(400, 3600), 600)
        self.assertEqual(g.quiet_wait(2000, 3600), 0)

    def test_worst_climb_covers_every_rung_and_drain(self):
        self.assertGreater(climb_s(6, worst=True), climb_s(6, worst=False))
        self.assertGreaterEqual(climb_s(6, worst=True), 6 * 20)


class Paths(unittest.TestCase):
    def test_options(self):
        p = path_profile("inet:gro=on")
        self.assertTrue(p.gro)
        self.assertEqual(p.rtt_ms, 40)
        self.assertEqual(p.as_dict()["gro"], True)
        self.assertNotIn("gro", path_profile("inet").as_dict())
        p = path_profile("custom:rtt=20:gro=on")
        self.assertTrue(p.gro and p.rtt_ms == 20)
        for bad in ("loopback:gro=on", "inet:rtt=5", "inet:gro=yes", "inet:wire=on", "nowhere"):
            with self.assertRaises(SystemExit, msg=bad):
                path_profile(bad)


if __name__ == "__main__":
    unittest.main()
