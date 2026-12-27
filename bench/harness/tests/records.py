"""Synthetic mix records, shaped as client.run_one and mix.run_climb write them."""

LADDER = [1000.0, 2000.0, 4000.0, 8000.0, 16000.0, 32000.0]


def rung(server: str, rep: int, i: int, ok: bool, climb: str, path: str = "lan", protocol: str = "h1",
         ladder=LADDER, flags=(), cpu: float = 100.0, started: str = "2026-12-12T00:00:00+00:00") -> dict:
    flags = list(flags) + ([] if ok else ["rate_missed"])
    return {
        "kind": "mix", "label": "full", "climb": climb, "attempt": 0, "rung": i, "rungs": list(ladder),
        "server": server, "rep": rep, "profile": "fleet", "protocol": protocol, "cell": f"{protocol}-mix",
        "path": {"name": path}, "rate_target": ladder[i], "status": "ok", "flags": sorted(flags),
        "started": started, "sustained": ok and not flags,
        "cpu_us_per_request": {"proxy": cpu + i},
        "usage": {"proxy": {"idle_frac": 0.5, "softirq_frac": 0.01}, "loadgen": {"softirq_frac": 0.05}},
        "proxy": {"mem_current_peak_bytes": (20 + i) * 2**20, "pss_peak_bytes": (10 + i) * 2**20},
        "result": {"measured": {"errors_total": 0, "latency_us": {
            "request": {"p50": 1000 + 100 * i, "p99": 5000 + 500 * i, "p999": 9000},
            "session": {"p50": 3000, "p99": 20000, "p999": 40000}}},
            "window": {"rate": ladder[i]}},
    }


def narrowed(server: str, rep: int, climb_id: str, runs, **kw) -> list[dict]:
    """The runs that narrowed a climb down: (rate, sustained) pairs in the order they ran."""
    out = []
    for n, (rate, ok) in enumerate(runs, 1):
        i = max(k for k, r in enumerate(kw.get("ladder", LADDER)) if r <= rate)
        out.append(rung(server, rep, i, ok, climb_id, **kw) | {"narrowing": n, "rate_target": rate})
    return out


def climb(server: str, rep: int, sustained: int, climb_id: str, **kw) -> list[dict]:
    """A climb that sustained its first `sustained` rungs, then failed one (unless it reached
    the top)."""
    ladder = kw.get("ladder", LADDER)
    out = [rung(server, rep, i, True, climb_id, **kw) for i in range(min(sustained, len(ladder)))]
    if sustained < len(ladder):
        out.append(rung(server, rep, sustained, False, climb_id, **kw))
    return out
