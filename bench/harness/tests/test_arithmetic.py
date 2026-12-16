import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path

from harness import ladder
from harness import client
from harness.client import disturbed, failures_allowed, sustained
from harness.network import path_profile, time_wait
from harness.report import capacity_index, rung_sustained
from harness.schedule import Gate, climb_s, parse_deadline
from harness.tests.records import rung


class Ladder(unittest.TestCase):
    def test_grid(self):
        for rate, floor in [(1000, 1000), (1499, 1000), (1500, 1500), (3999, 3000), (4000, 4000), (600, 500), (800, 750)]:
            self.assertEqual(ladder.grid_point(ladder.grid_index(rate)), floor)
        self.assertEqual(ladder.grid_climb(1500, 3), [1500, 2000, 3000, 4000])

    def test_a_ladder_is_the_ten_rates_up_to_its_top(self):
        self.assertEqual(ladder.ladder_from_top(64000),
                         [3000, 4000, 6000, 8000, 12000, 16000, 24000, 32000, 48000, 64000])
        self.assertEqual(ladder.ladder_from_top(24000)[-3:], [12000, 16000, 24000])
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
        self.assertEqual(ladder.rungs(data, "fleet", "lan", "h1"), [375, 500, 750, 1000, 1500, 2000, 3000, 4000, 6000, 8000])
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

    def test_one_request_in_ten_thousand_may_fail(self):
        self.assertEqual(failures_allowed(1, 134_491), 13)
        self.assertEqual(failures_allowed(1, 9_999), 0)
        self.assertEqual(failures_allowed(0, 134_491), 0)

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


def result(planned=1000, ok=1000, window_rate=125.0, offered=125.0, p99_us=500_000):
    return {"trace": {"measured": {"requests": planned}}, "offered_rate": offered, "window": {"rate": window_rate},
            "measured": {"requests_ok": ok, "latency_us": {"request": {"p99": p99_us}}}}


class DelayedPath(unittest.TestCase):
    lan, inet, tail = path_profile("lan"), path_profile("inet"), path_profile("inet-tail")

    def test_a_path_without_delay_or_loss_keeps_the_fixed_rule(self):
        p = self.lan
        self.assertEqual(client.slo_p99_ms(p, 2400), 1000)
        self.assertEqual(client.drain_s(p, [(9.9, 4 * 2**20)], 10, 10), 10)
        # Completion is the window's: 90% of the offered rate is a miss, whatever the sessions
        # completed later.
        self.assertEqual(client.unsustained(p, result(window_rate=112.5), 1000), ["rate_missed"])
        self.assertEqual(client.unsustained(p, result(window_rate=120.0, ok=900), 1000), [])
        self.assertEqual(client.unsustained(p, result(p99_us=1_000_001), 1000), ["slo_missed"])

    def test_latency_limit_is_twice_the_floor_and_at_least_one_second(self):
        for p in (self.inet, self.tail):
            self.assertEqual(client.slo_p99_ms(p, 2160), 4320)
            self.assertEqual(client.slo_p99_ms(p, 300), 1000)
            self.assertEqual(client.slo_p99_ms(p, None), 1000)
        self.assertEqual(client.slo_p99_ms(self.inet, 532), 1064)

    def test_lag_limit_follows_the_round_trip(self):
        self.assertEqual([client.lag_limit_us(p, 1000) for p in (self.lan, self.inet, self.tail)], [1000, 2000, 4000])
        self.assertEqual(client.lag_limit_us(self.inet, 100_000), 100_000)

    def test_delayed_completion_counts_the_window_sessions(self):
        for p in (self.inet, self.tail):
            # Completions inside the window lag the offered rate; the window's sessions all completed.
            self.assertEqual(client.unsustained(p, result(window_rate=112.5), 4320), [])
            self.assertEqual(client.unsustained(p, result(ok=940), 4320), ["rate_missed"])
            self.assertEqual(client.unsustained(p, result(ok=950, p99_us=4_400_000), 4320), ["slo_missed"])
            self.assertEqual(client.completed_share(p, result(planned=0, ok=0)), None)

    def test_delayed_drain_covers_the_last_session(self):
        mib4 = self.tail.transfer_s(4 * 2**20)
        # 40 round trips at 80 ms and 4 MiB at half of 1448 B / 80 ms * 1.22 / sqrt(0.002).
        self.assertAlmostEqual(mib4, 3.2 + 4 * 2**20 / (1448 / 0.08 * 1.22 / 0.002**0.5 / 2), places=6)
        self.assertAlmostEqual(mib4, 20.19, places=2)
        # A session ending inside the window needs no more than the base drain.
        self.assertEqual(client.drain_s(self.tail, [(2.0, 10_000)], 10, 10), 10)
        self.assertEqual(client.drain_s(self.tail, [], 10, 10), 10)
        # The latest finish decides, from its start, not the largest session.
        need = 9.0 + self.tail.transfer_s(500_000) - 10
        got = client.drain_s(self.tail, [(2.0, 2_000_000), (9.0, 500_000)], 10, 10)
        self.assertAlmostEqual(got, 10 + max(need, 2.0 + self.tail.transfer_s(2_000_000) - 10))
        # Never more than the trace's largest response takes.
        self.assertAlmostEqual(client.drain_s(self.tail, [(9.9, 50 * 2**20)], 10, 10), 10 + mib4)
        # Without loss, only the 40 round trips: 1.6 s at 40 ms, whatever the bytes.
        self.assertAlmostEqual(client.drain_s(self.inet, [(9.9, 4 * 2**20)], 10, 10), 10 + 9.9 + 1.6 - 10)
        self.assertAlmostEqual(client.drain_s(self.inet, [(5.0, 50 * 2**20)], 10, 10), 10)

    def test_measured_sessions_skip_the_warmup(self):
        with tempfile.TemporaryDirectory() as d:
            trace = Path(d) / "trace.jsonl"
            lines = [{"format": "x"}] + [{"t_us": t, "requests": [{"bytes": b} for b in sizes]}
                                         for t, sizes in ((1_500_000, [10]), (2_000_000, [100, 200]), (9_000_000, [7]))]
            trace.write_text("".join(json.dumps(x) + "\n" for x in lines))
            self.assertEqual(list(client.measured_sessions(trace, 2.0)), [(2.0, 300), (9.0, 7)])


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

    def test_a_delayed_rung_plans_its_longer_drain(self):
        lan, inet, tail = path_profile("lan"), path_profile("inet"), path_profile("inet-tail")
        for worst in (True, False):
            self.assertEqual(climb_s(6, worst, lan), climb_s(6, worst))
        # The worst case waits what 4 MiB takes on top of the base drain; the expected half of it.
        # Without loss that is the 40 round trips alone.
        for p, extra in ((inet, 1.6), (tail, tail.transfer_s(4 * 2**20))):
            self.assertAlmostEqual(climb_s(6, True, p) - climb_s(6, True), 6 * extra)
            self.assertAlmostEqual(climb_s(6, False, p) - climb_s(6, False), 3 * extra)
        self.assertEqual(client.DRAIN_BYTES_MAX, 4 * 2**20)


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

    def test_held_ports_are_the_closed_connections_to_the_origin(self):
        tcp = """\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100480A:4BF3 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1 1
   1: 0100480A:8000 0200480A:46A0 06 00000000:00000000 03:000016F4 00000000     0        0 0 3
   2: 0100480A:8001 0200480A:46A1 06 00000000:00000000 03:000016F4 00000000     0        0 0 3
   3: 0100480A:8002 0200480A:46A0 01 00000000:00000000 00:00000000 00000000  1000        0 2 1
   4: 0100470A:4BF3 0200470A:46A0 06 00000000:00000000 03:000016F4 00000000     0        0 0 3
   5: 0100470A:4BF3 0200470A:9C40 06 00000000:00000000 03:000016F4 00000000     0        0 0 3
"""
        self.assertEqual(time_wait(tcp.splitlines(), (18080, 18081)), 3)
        self.assertEqual(time_wait(tcp.splitlines(), (18081,)), 1)


if __name__ == "__main__":
    unittest.main()
