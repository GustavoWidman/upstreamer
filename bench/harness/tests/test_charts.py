import unittest
import xml.etree.ElementTree as ET

from harness import charts


def group(scenario, medians, path="lan", fallback=()):
    servers = {s: {"median": v, "fallback": "loadgen_bound" if s in fallback else None} for s, v in medians.items()}
    return {"mode": "closed", "profile": "fleet", "path": path, "scenario": scenario, "servers": servers}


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
        svg = ET.fromstring(charts.figure(summary, "lan", "fleet", "dark"))
        texts = [t.text for t in svg.iter("{http://www.w3.org/2000/svg}text")]
        self.assertIn("http/3", texts)
        self.assertNotIn("caddy", texts)


if __name__ == "__main__":
    unittest.main()
