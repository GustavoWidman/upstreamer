import unittest
import xml.etree.ElementTree as ET

from harness import charts
from harness.report import summarize_mix
from harness.tests.records import climb


def group(scenario, medians, path="lan", fallback=()):
    servers = {s: {"median": v, "fallback": "loadgen_bound" if s in fallback else None} for s, v in medians.items()}
    return {"mode": "closed", "profile": "fleet", "path": path, "scenario": scenario, "servers": servers}


def drawn(panels):
    svg = ET.fromstring(charts.figure(panels, "dark"))
    return [t.text for t in svg.iter("{http://www.w3.org/2000/svg}text")]


class Charts(unittest.TestCase):
    def test_bars_rank_every_server_but_direct_and_memory_the_other_way(self):
        g = group("h1-tls", {"direct": 9e5, "nginx": 2e5, "upstreamer": 3e5, "sozu": None}, fallback=("nginx",))
        self.assertEqual([(s, t) for s, _, t in charts.bars(g)], [("upstreamer", "300k"), ("nginx", "≥200k")])
        m = group("idle-tls", {"h2o": 64 * 2**20, "upstreamer": 20 * 2**20})
        self.assertEqual([(s, t) for s, _, t in charts.bars(m)], [("upstreamer", "20 MiB"), ("h2o", "64 MiB")])

    def test_number_keeps_three_digits(self):
        self.assertEqual([charts.number(v) for v in (1_745_116, 309_624, 29_098, 7_020)], ["1.75M", "310k", "29.1k", "7,020"])

    def test_figure_is_xml_and_draws_the_path_asked_for(self):
        summary = {"groups": [group("h3", {"upstreamer": 3e5, "nginx": 2e5}), group("h2-tls", {"caddy": 4e4}, path="loopback")]}
        texts = drawn(charts.micro_panels(summary, "lan", "fleet"))
        self.assertIn("http/3", texts)
        self.assertNotIn("caddy", texts)

    def test_the_cache_figure_has_room_for_the_longest_name(self):
        medians = {"upstreamer": 8e5, "upstreamer-disk": 8e5, "nginx": 4e5}
        (panel,) = charts.micro_panels({"groups": [group("cache-h3", medians), group("h3", medians)]}, "lan", "fleet", charts.CACHE)
        self.assertEqual(panel[0], "1 KiB, http/3")
        self.assertGreater(charts.label_width([panel]), charts.LABEL)
        svg = charts.figure([panel], "light")
        self.assertEqual(svg.count(charts.THEMES["light"]["accent"]), 2)
        self.assertEqual(charts.label_width([("", "", [("trafficserver", 1.0, "1")])]), 86)
        self.assertEqual(charts.label_width([("", "", [("lighttpd", 1.0, "1")])]), charts.LABEL)

    def test_capacities_show_the_ladders_bounds(self):
        recs = climb("upstreamer", 0, 6, "u") + climb("nginx", 0, 3, "n") + climb("sozu", 0, 0, "s") + climb("direct", 0, 6, "d")
        (panel,) = charts.mix_panels({"mix": summarize_mix(recs)}, "fleet")
        self.assertEqual([(s, t) for s, _, t in panel[2]], [("upstreamer", "≥32k"), ("nginx", "4k"), ("sozu", "<1k")])
        self.assertIn("http/1.1, same network", drawn([panel]))


if __name__ == "__main__":
    unittest.main()
