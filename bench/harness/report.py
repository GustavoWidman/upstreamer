"""Summaries: per scenario, profile and mode, the median and range of every
server's valid runs, the winner, and upstreamer's margin to the best
competitor against the combined spread."""

import json
import math
import statistics
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from .network import LOOPBACK
from .runner import INVALID, rate_key

CEILING = frozenset({"steal", "loadgen_saturated"})
from .scenarios import SCENARIOS, lookup
from .servers import registry
from .upstreamer import OURS

OPEN_LOOP_FRACTION = 0.5


def load(root: Path, sessions: list[str] | None = None, label: str | None = None) -> list[dict]:
    records = []
    for path in sorted((root / "sessions").glob("*/results.jsonl")):
        if sessions and path.parent.name not in sessions:
            continue
        for line in path.read_text().splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            if label and rec.get("label") != label:
                continue
            records.append(rec)
    return records


def load_sessions(root: Path, records: list[dict]) -> list[dict]:
    """When, where and with which tools the sessions of `records` ran, oldest first."""
    ids = sorted({r["session"] for r in records if r.get("session")})
    files = [root / "sessions" / i / "session.json" for i in ids]
    sessions = [json.loads(f.read_text()) for f in files if f.exists()]
    return [{k: s.get(k) for k in ("id", "started", "bench_git", "host", "tools")} for s in sessions]


@dataclass
class Stat:
    metric: str
    higher_is_better: bool
    values: list[float]
    invalid: int
    flags: dict[str, int]
    extra: dict

    @property
    def median(self) -> float:
        return statistics.median(self.values)

    @property
    def lo(self) -> float:
        return min(self.values)

    @property
    def hi(self) -> float:
        return max(self.values)

    @property
    def spread(self) -> float:
        return self.hi - self.lo

    def as_dict(self) -> dict:
        d = {"metric": self.metric, "n": len(self.values), "invalid": self.invalid, "flags": self.flags, **self.extra}
        if self.values:
            d.update(median=self.median, min=self.lo, max=self.hi, values=self.values)
        return d


def _cpu_us(rec: dict) -> float | None:
    """The proxy's CPU time per answered request, without the kernel's packet work in softirq."""
    requests = (rec.get("result") or {}).get("requests")
    cpu_s = ((rec.get("usage") or {}).get("proxy") or {}).get("cpu_s", 0)
    return cpu_s * 1e6 / requests if requests else None


MEMORY = ("proxy_pss_bytes", "proxy_memory_bytes")


def _metric(rec: dict) -> tuple[str, bool, float | None]:
    if rec["scenario"] == "idle-tls" or rec.get("idle"):
        idle = rec.get("idle") or {}
        if rec["scenario"] in SCENARIOS and SCENARIOS[rec["scenario"]].with_kernel_memory:
            return "proxy_memory_bytes", False, idle.get("total_bytes")
        return "proxy_pss_bytes", False, idle.get("pss_bytes")
    res = rec.get("result") or {}
    if rec["mode"] == "open":
        return "p99_ms", False, (res.get("latency") or {}).get("p99_ms")
    if rec["scenario"] in SCENARIOS and SCENARIOS[rec["scenario"]].arrivals:
        return "proxy_cpu_us", False, _cpu_us(rec)
    return "rps", True, res.get("rps")


def path_name(rec: dict) -> str:
    """The record's network path profile; records from before paths existed ran on loopback."""
    return (rec.get("path") or {}).get("name", LOOPBACK.name)


def group_key(g: dict) -> tuple:
    return (g["profile"], g.get("path", LOOPBACK.name), g["scenario"], g["scenario_version"], g["mode"])


def _median(xs: list[float]) -> float | None:
    xs = [x for x in xs if x is not None]
    return statistics.median(xs) if xs else None


def summarize(records: list[dict]) -> dict:
    groups: dict[tuple, dict[str, list[dict]]] = defaultdict(lambda: defaultdict(list))
    for rec in records:
        key = (rec["profile"], path_name(rec), rec["scenario"], rec["scenario_version"], rec["mode"])
        groups[key][rec["server"]].append(rec)
    out = []
    for (profile, path, scenario, version, mode), by_server in sorted(groups.items()):
        stats: dict[str, Stat] = {}
        for server, recs in sorted(by_server.items()):
            metric, higher, _ = _metric(recs[0])
            valid = [r for r in recs if r.get("valid") and _metric(r)[2] is not None]
            if mode == "open":
                valid = [r for r in valid if "rate_missed" not in r.get("flags", [])]
            passed = len(valid)
            ceiling = [
                r for r in recs
                if r.get("status") == "ok" and _metric(r)[2] is not None
                and (set(r.get("flags", [])) & INVALID)
                and (set(r.get("flags", [])) & INVALID) <= CEILING
                and not (mode == "open" and "rate_missed" in r.get("flags", []))
            ]
            fallback = None
            if valid and higher and mode == "closed":
                ceiling = [r for r in ceiling if set(r["flags"]) & INVALID == {"loadgen_saturated"}]
                valid += ceiling
                middle = _median([_metric(r)[2] for r in valid])
                if any(_metric(r)[2] <= middle for r in ceiling):
                    fallback = "loadgen_bound"
            elif not valid and ceiling:
                valid = ceiling
                hit = set().union(*(set(r["flags"]) & CEILING for r in ceiling))
                fallback = "loadgen_bound" if "loadgen_saturated" in hit else "steal"
            flags: dict[str, int] = defaultdict(int)
            for r in recs:
                for f in r.get("flags", []):
                    flags[f] += 1
            res = [r.get("result") or {} for r in valid]
            usage = [r.get("usage") or {} for r in valid]
            extra = {
                "runs": len(recs),
                "rps_median": _median([x.get("rps") for x in res]),
                "bytes_per_s_median": _median([x.get("bytes_per_s") for x in res]),
                "bytes_per_response_median": _median([x["bytes"] / x["requests"] for x in res if x.get("requests") and "bytes" in x]),
                "body_bytes_median": _median([(r.get("answer") or {}).get("body_bytes") for r in valid]),
                "lost_share_median": _median([x.get("lost_share") for x in res]),
                "p50_ms_median": _median([(x.get("latency") or {}).get("p50_ms") for x in res]),
                "p99_ms_median": _median([(x.get("latency") or {}).get("p99_ms") for x in res]),
                "p999_ms_median": _median([(x.get("latency") or {}).get("p999_ms") for x in res]),
                "proxy_util_median": _median([(u.get("proxy") or {}).get("util") for u in usage]),
                "loadgen_util_max": max([(u.get("loadgen") or {}).get("util") or 0 for u in usage], default=None),
                "origin_util_max": max([(u.get("origin") or {}).get("util") or 0 for u in usage], default=None),
                "proxy_cpu_us_per_req_median": _median([_cpu_us(r) for r in valid]),
                "origin_connections_median": _median([(r.get("origin") or {}).get("connections_peak") for r in valid]),
                "origin_thread_util_max": max(
                    [(r.get("origin") or {}).get("busiest_thread") or 0 for r in valid], default=None
                ),
                "pss_peak_bytes_median": _median([(r.get("proxy") or {}).get("pss_peak_bytes") for r in valid]),
                "proxy_steal_median": _median([(u.get("proxy") or {}).get("steal_frac") for u in usage]),
                "fallback": fallback,
                "experimental": next((r["experimental"] for r in recs if r.get("experimental")), None),
                "versions": sorted({r.get("server_version") for r in recs}),
                "failures": sorted({r.get("failure") for r in recs if r.get("failure")}),
            }
            if metric in MEMORY:
                for kind in ("pss", "anon", "total"):
                    name = f"{kind}_per_conn_bytes"
                    extra[f"{name}_median"] = _median([(r.get("idle") or {}).get(name) for r in valid])
            invalid = len(recs) - passed
            stats[server] = Stat(metric, higher, [_metric(r)[2] for r in valid], invalid, dict(flags), extra)

        def better(a: Stat, b: Stat) -> bool:
            return a.median > b.median if a.higher_is_better else a.median < b.median

        ranked = [s for s in stats if stats[s].values]
        winner = None
        for s in ranked:
            if s == "direct":
                continue
            if winner is None or better(stats[s], stats[winner]):
                winner = s
        competitors = [s for s in ranked if s != "direct" and s not in OURS]
        best = None
        for s in competitors:
            if best is None or better(stats[s], stats[best]):
                best = s
        margin = None
        if "upstreamer" in ranked and best:
            u, b = stats["upstreamer"], stats[best]
            sign = 1 if u.higher_is_better else -1
            diff = sign * (u.median - b.median)
            combined = u.spread / 2 + b.spread / 2
            if (u.lo > b.hi) if u.higher_is_better else (u.hi < b.lo):
                verdict = "upstreamer better, ranges disjoint"
            elif (u.hi < b.lo) if u.higher_is_better else (u.lo > b.hi):
                verdict = "upstreamer worse, ranges disjoint"
            else:
                verdict = "no separation, ranges overlap"
            margin = {
                "best_competitor": best,
                "margin": diff,
                "margin_pct": 100 * diff / b.median if b.median else None,
                "combined_spread": combined,
                "exceeds_spread": abs(diff) > combined,
                "verdict": verdict,
            }
        out.append(
            {
                "profile": profile,
                "path": path,
                "scenario": scenario,
                "scenario_version": version,
                "mode": mode,
                "servers": {s: st.as_dict() for s, st in stats.items()},
                "winner": winner,
                "best_competitor": best,
                "upstreamer_margin": margin,
            }
        )
    return {"groups": out, "rates": open_loop_rates(out), "not_applicable": not_applicable()}


def open_loop_rates(groups: list[dict]) -> dict:
    """Open-loop rate per profile (qualified by its path, see runner.rate_key) and scenario:
    half the slowest competitor's closed-loop median throughput."""
    rates: dict[str, dict[str, float]] = defaultdict(dict)
    for g in groups:
        if g["mode"] != "closed" or g["scenario_version"] != _current_version(g["scenario"]):
            continue
        medians = [
            st["median"]
            for name, st in g["servers"].items()
            if name != "direct" and name not in OURS and st.get("median") and st["metric"] == "rps"
        ]
        if medians:
            rates[rate_key(g["profile"], g.get("path", LOOPBACK.name))][g["scenario"]] = OPEN_LOOP_FRACTION * min(medians)
    return dict(rates)


def _current_version(name: str) -> int | None:
    sc = SCENARIOS.get(name)
    return sc.version if sc else None


def not_applicable() -> dict:
    out = {}
    for name, server in registry().items():
        if server.control:
            continue
        reasons = {}
        for sc in SCENARIOS.values():
            reason = server.not_applicable_reason(sc)
            if reason:
                reasons[sc.name] = reason
        out[name] = reasons
    return out


def _fmt(metric: str, v: float | None) -> str:
    if v is None:
        return "-"
    if metric == "rps":
        return f"{v:,.0f}"
    if metric in MEMORY:
        return f"{v / 2**20:,.1f} MiB"
    if metric == "proxy_cpu_us":
        return f"{v:.1f} us"
    return f"{v:.2f} ms"


def markdown(summary: dict) -> str:
    lines = ["# Benchmark summary", ""]
    lines.append("Median and range over valid runs. `n` counts valid runs; `bad` counts runs flagged invalid (errors, work mismatch, saturated load generator, host noise) or failed, including re-queued attempts. A server with no valid runs whose runs failed only on a host ceiling (proxy steal, or a saturated load generator) is summarized from those runs and labelled; a loadgen-bound median is a lower bound. Closed loop ranks by req/s, open loop by p99 at the fixed rate, idle-tls by proxy PSS with 10k connections open, idle-tcp and idle-udp by the proxy's memory and the kernel's for it, udp-clients by the proxy's CPU time per client.")
    lines.append("")
    for g in summary["groups"]:
        sc = lookup(g["scenario"])
        any_stat = next(iter(g["servers"].values()))
        metric = any_stat["metric"]
        where = g["profile"] if g.get("path", LOOPBACK.name) == LOOPBACK.name else f"{g['profile']} / {g['path']} path"
        title = f"## {g['scenario']} v{g['scenario_version']} / {where} / {g['mode']} loop"
        lines += [title, "", sc.description + ".", ""]
        lines.append("| server | median | range | n | bad | p50 | p99 | p99.9 | proxy util | proxy CPU us/req | bytes/resp | origin conns | loadgen util max | flags |")
        lines.append("|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|")
        order = sorted(
            g["servers"].items(),
            key=lambda kv: (kv[1].get("median") is None, -(kv[1].get("median") or 0) if kv[1]["metric"] == "rps" else (kv[1].get("median") or 0)),
        )
        for name, st in order:
            mark = " (winner)" if name == g["winner"] else ""
            if st.get("fallback") == "steal":
                mark += f" [steal-only runs, proxy steal {100 * (st.get('proxy_steal_median') or 0):.0f}%]"
            elif st.get("fallback") == "loadgen_bound":
                mark += " [load generator saturated: lower bound]"
            if st.get("experimental"):
                mark += " [experimental]"
            if st.get("lost_share_median"):
                mark += f" [{100 * st['lost_share_median']:.2f}% lost]"
            rng = f"{_fmt(metric, st.get('min'))} to {_fmt(metric, st.get('max'))}" if st.get("values") else "-"
            def ms(k):
                v = st.get(k)
                return f"{v:.2f}" if v is not None else "-"
            pu = st.get("proxy_util_median")
            lu = st.get("loadgen_util_max")
            cpr = st.get("proxy_cpu_us_per_req_median")
            size = st.get("bytes_per_response_median")
            conns = st.get("origin_connections_median")
            flags = ", ".join(f"{k}x{v}" for k, v in sorted(st["flags"].items()))
            lines.append(
                f"| {name}{mark} | {_fmt(metric, st.get('median'))} | {rng} | {st['n']} | {st['invalid']} | {ms('p50_ms_median')} | {ms('p99_ms_median')} | {ms('p999_ms_median')} | "
                f"{f'{pu:.2f}' if pu is not None else '-'} | {f'{cpr:.1f}' if cpr is not None else '-'} | {f'{size:,.0f}' if size else '-'} | {f'{conns:,.0f}' if conns is not None else '-'} | {f'{lu:.2f}' if lu is not None else '-'} | {flags} |"
            )
        notes = [f"{name} is experimental here: {st['experimental']}." for name, st in order if st.get("experimental")]
        if notes:
            lines += ["", *notes]
        m = g["upstreamer_margin"]
        if m:
            lines += ["", f"upstreamer vs {m['best_competitor']}: margin {_fmt(metric, m['margin'])} ({m['margin_pct']:+.1f}%), combined spread {_fmt(metric, m['combined_spread'])}; {m['verdict']}."]
        lines.append("")
    if summary["rates"]:
        lines += ["## Open-loop rates", "", "Half the slowest competitor's closed-loop median.", "", "| profile | scenario | req/s |", "|---|---|---:|"]
        for prof, by in sorted(summary["rates"].items()):
            for sc, r in sorted(by.items()):
                lines.append(f"| {prof} | {sc} | {r:,.0f} |")
        lines.append("")
    if summary.get("mix"):
        lines += ["# Mix cells", ""] + mix_markdown(summary["mix"])
    lines += ["## Not applicable", "", "| server | scenario | reason |", "|---|---|---|"]
    for server, reasons in sorted(summary["not_applicable"].items()):
        for sc, why in sorted(reasons.items()):
            lines.append(f"| {server} | {sc} | {why} |")
    return "\n".join(lines) + "\n"


DISTURBING = frozenset({"foreign_load", "steal", "packet_drops", "netem_overdrop"})
UNSUSTAINED = frozenset({"rate_missed", "slo_missed"})
SLO_P99_MS = 1000
CLIENT_INVALID = INVALID | {"loadgen_behind", "loadgen_dropped"}
CLIENT_CEILING = frozenset({"loadgen_behind", "loadgen_dropped", "loadgen_saturated"})


def load_mix(root: Path, label: str | None = None) -> list[dict]:
    records = []
    for path in sorted((root / "sessions").glob("*/mix.jsonl")):
        for line in path.read_text().splitlines():
            if line.strip():
                rec = json.loads(line)
                if rec.get("kind") == "mix" and (label is None or rec.get("label") == label):
                    records.append(rec)
    return records


def rung_sustained(rec: dict) -> bool:
    """The sustained rule: valid (at most one request in 10,000 failed, no work mismatch, no load generator, host or network
    flag), at least 95% of the window's completions and request p99 within the cell's limit
    (client.py), as the run's flags record them."""
    return rec.get("status") == "ok" and not (CLIENT_INVALID | UNSUSTAINED) & set(rec.get("flags", []))


def rungs_of(runs: list[dict]) -> list[dict]:
    """The rungs of a climb, without the runs that narrowed it down."""
    return [r for r in runs if not r.get("narrowing")]


def _clean_climb(runs: list[dict]) -> bool:
    rungs = rungs_of(runs)
    if not rungs:
        return False
    if any(r.get("status") != "ok" or DISTURBING & set(r.get("flags", [])) for r in runs):
        return False
    last = rungs[-1]
    return not rung_sustained(last) or last["rung"] == len(last["rungs"]) - 1


def capacity_index(runs: list[dict]) -> int:
    """The highest rung index of a climb sustained with every rung below it; -1 if none."""
    top = -1
    for r in sorted(rungs_of(runs), key=lambda r: r["rung"]):
        if r["rung"] != top + 1 or not rung_sustained(r):
            break
        top = r["rung"]
    return top


def capacity(runs: list[dict]) -> float | None:
    """The highest rate a climb sustained, narrowed down past its last rung; None if it
    sustained no rung."""
    i = capacity_index(runs)
    if i < 0:
        return None
    return max([runs[0]["rungs"][i], *(r["rate_target"] for r in runs if r.get("narrowing") and rung_sustained(r))])


def open_ended(runs: list[dict]) -> bool:
    """Whether the server could sustain more than the climb shows: it sustained the ladder's top,
    or the lowest rate above its capacity failed on the load client's limits alone."""
    held = capacity(runs) or 0.0
    failed = [r for r in runs if r["rate_target"] > held and not rung_sustained(r)]
    end = min(failed, key=lambda r: r["rate_target"], default=None)
    if end is None:
        return capacity_index(runs) == len(runs[0]["rungs"]) - 1
    failed = (CLIENT_INVALID | UNSUSTAINED) & set(end.get("flags", []))
    return end.get("status") == "ok" and bool(failed) and failed <= CLIENT_CEILING


def _stat(values: list[float | None]) -> dict | None:
    vs = [v for v in values if v is not None]
    if not vs:
        return None
    return {"median": statistics.median(vs), "min": min(vs), "max": max(vs), "n": len(vs)}


def _dig(rec: dict, *keys):
    for k in keys:
        if not isinstance(rec, dict):
            return None
        rec = rec.get(k)
    return rec


def _ms(v):
    return None if v is None else v / 1e3


RUNG_METRICS = {
    "proxy_cpu_us_per_req": lambda r: _dig(r, "cpu_us_per_request", "proxy"),
    "request_p50_ms": lambda r: _ms(_dig(r, "result", "measured", "latency_us", "request", "p50")),
    "request_p99_ms": lambda r: _ms(_dig(r, "result", "measured", "latency_us", "request", "p99")),
    "request_p999_ms": lambda r: _ms(_dig(r, "result", "measured", "latency_us", "request", "p999")),
    "session_p50_ms": lambda r: _ms(_dig(r, "result", "measured", "latency_us", "session", "p50")),
    "session_p99_ms": lambda r: _ms(_dig(r, "result", "measured", "latency_us", "session", "p99")),
    "session_p999_ms": lambda r: _ms(_dig(r, "result", "measured", "latency_us", "session", "p999")),
    "proxy_idle_frac": lambda r: _dig(r, "usage", "proxy", "idle_frac"),
    "proxy_softirq_frac": lambda r: _dig(r, "usage", "proxy", "softirq_frac"),
    "loadgen_softirq_frac": lambda r: _dig(r, "usage", "loadgen", "softirq_frac"),
    "mem_peak_bytes": lambda r: _dig(r, "proxy", "mem_current_peak_bytes"),
    "pss_peak_bytes": lambda r: _dig(r, "proxy", "pss_peak_bytes"),
    "errors": lambda r: _dig(r, "result", "measured", "errors_total"),
    "completed_rate": lambda r: _dig(r, "result", "window", "rate"),
}


def summarize_mix(records: list[dict]) -> list[dict]:
    """Per mix cell (profile, path, protocol and ladder), per server, over its repetitions (the
    last clean climb of each): the capacity, the highest rate sustained, censored when the median
    would be higher had every open-ended climb gone on (open_ended), and the highest rung
    sustained; each metric's median and range at every rung, over the repetitions that sustained
    it; and the rungs every server with a capacity sustained, the equal offered loads the cell
    compares servers at."""
    climbs: dict[str, list[dict]] = defaultdict(list)
    for r in records:
        climbs[r["climb"]].append(r)
    chosen: dict[tuple, dict[str, dict[int, list[dict]]]] = defaultdict(lambda: defaultdict(dict))
    failed: dict[tuple, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for rungs in sorted(climbs.values(), key=lambda rs: min(r.get("started", "") for r in rs)):
        rungs.sort(key=lambda r: (r.get("narrowing") or 0, r["rung"]))
        first = rungs[0]
        cell = (first["profile"], first["path"]["name"], first["protocol"], tuple(first["rungs"]))
        if _clean_climb(rungs):
            chosen[cell][first["server"]][first["rep"]] = rungs
        else:
            failed[cell][first["server"]] += 1
    out = []
    for cell in sorted(set(chosen) | set(failed)):
        profile, path, protocol, ladder = cell
        servers = {}
        for server, reps in sorted(chosen.get(cell, {}).items()):
            cap = statistics.median_low(capacity_index(rs) for rs in reps.values())
            rates = sorted(capacity(rs) or 0.0 for rs in reps.values())
            rate = statistics.median_low(rates)
            limit = statistics.median_low([math.inf if open_ended(rs) else capacity(rs) or 0.0 for rs in reps.values()])
            per_rung = {}
            for i in range(len(ladder)):
                held = [next(r for r in rungs_of(rs) if r["rung"] == i) for rs in reps.values() if capacity_index(rs) >= i]
                if held:
                    per_rung[str(i)] = {k: _stat([f(r) for r in held]) for k, f in RUNG_METRICS.items()} | {"reps": len(held)}
            servers[server] = {
                "reps": len(reps),
                "capacity_index": cap,
                "capacity_rate": rate or None,
                "censored": limit > rate,
                "capacity_per_rep": [r or None for r in rates],
                "disturbed_climbs": failed.get(cell, {}).get(server, 0),
                "rungs": per_rung,
            }
        held = [r for reps in chosen.get(cell, {}).values() for rs in reps.values() for r in rs]
        limits = {r.get("slo_p99_ms", SLO_P99_MS) for r in held}
        ranked = [s for s, v in servers.items() if v["capacity_index"] >= 0]
        equal = [i for i in range(len(ladder)) if ranked and all(servers[s]["capacity_index"] >= i for s in ranked)]
        out.append({
            "profile": profile,
            "path": path,
            "protocol": protocol,
            "cell": f"{protocol}-mix",
            "rungs": list(ladder),
            "slo_p99_ms": sorted(limits) or [SLO_P99_MS],
            "delayed": any(r["path"].get("rtt_ms") or r["path"].get("loss_pct") for r in held),
            "servers": servers,
            "equal_load_rungs": equal,
            "below_ladder": sorted(s for s, v in servers.items() if v["capacity_index"] < 0),
            "no_clean_climb": sorted(s for s in failed.get(cell, {}) if s not in servers),
        })
    return out


def mix_inputs(root: Path, label: str | None = None) -> dict | None:
    """The trace inputs of the mix cells' runs, from the header of a trace they replayed."""
    for rec in load_mix(root, label):
        trace = Path(rec.get("trace") or "")
        if trace.is_file():
            with trace.open() as f:
                return json.loads(f.readline()).get("inputs")
    return None


def rate_label(r: float) -> str:
    return f"{r / 1000:g}k" if r >= 1000 else f"{r:g}"


def _cell(st: dict | None, fmt: str, scale: float = 1.0) -> str:
    if not st:
        return "-"
    m, lo, hi = st["median"] * scale, st["min"] * scale, st["max"] * scale
    if st["n"] > 1 and hi > lo:
        return f"{m:{fmt}} ({lo:{fmt}}–{hi:{fmt}})"
    return f"{m:{fmt}}"


def capacity_text(v: dict, ladder: list[float]) -> str:
    if v["capacity_index"] < 0:
        return f"< {rate_label(ladder[0])}"
    rate = rate_label(v["capacity_rate"])
    if not v["censored"]:
        return rate
    top = v["capacity_rate"] == ladder[-1]
    return f"≥ {rate} ({'ladder top' if top else 'the load client gave out'})"


MIX_TABLES = [
    ("Proxy CPU per request (µs, cgroup)", "proxy_cpu_us_per_req", ".1f", 1.0),
    ("Request latency p50 (ms)", "request_p50_ms", ".2f", 1.0),
    ("Request latency p99 (ms)", "request_p99_ms", ".2f", 1.0),
    ("Session latency p99 (ms)", "session_p99_ms", ".1f", 1.0),
]


def mix_markdown(cells: list[dict], level: str = "##") -> list[str]:
    lines = []
    for c in cells:
        ladder = c["rungs"][: max([1, *(v["capacity_index"] + 1 for v in c["servers"].values())])]
        where = c["profile"] + f" / {c['path']} path"
        lines += [f"{level} {c['cell']} / {where}", ""]
        lines.append(f"Ladder: {', '.join(rate_label(r) for r in c['rungs'])} req/s, narrowed down to about 5% after each climb. "
                     "Medians over repetitions, range in brackets.")
        if c.get("delayed"):
            limits = c.get("slo_p99_ms") or [SLO_P99_MS]
            lines.append(f"A rung is sustained with request p99 up to {' or '.join(f'{x:,.0f}' for x in limits)} ms: twice "
                         "the client's own p99 against its sink on this path, and at least 1 s.")
        lines.append("")
        eq = c["equal_load_rungs"]
        names = sorted(c["servers"], key=lambda s: (-(c["servers"][s]["capacity_rate"] or 0), s))
        if eq:
            for title, key, fmt, scale in MIX_TABLES:
                lines += [f"{level}# {title} at equal offered load", ""]
                lines.append("| server | " + " | ".join(f"{rate_label(ladder[i])}/s" for i in eq) + " |")
                lines.append("|---|" + "---:|" * len(eq))
                for s in names:
                    rungs = c["servers"][s]["rungs"]
                    if c["servers"][s]["capacity_index"] < 0:
                        continue
                    lines.append(f"| {s} | " + " | ".join(_cell((rungs.get(str(i)) or {}).get(key), fmt, scale) for i in eq) + " |")
                lines.append("")
        else:
            lines += ["No rung is sustained by every server with a capacity on this ladder.", ""]
        if c["below_ladder"]:
            lines += [f"Below the ladder's lowest rung, so left out of the equal-load tables: {', '.join(c['below_ladder'])}.", ""]
        lines += [f"{level}# Capacity", "", "| server | highest rate sustained (median) | per repetition | repetitions | disturbed climbs |",
                  "|---|---:|---|---:|---:|"]
        for s in names:
            v = c["servers"][s]
            per = ", ".join("-" if x is None else rate_label(x) for x in v["capacity_per_rep"])
            lines.append(f"| {s} | {capacity_text(v, c['rungs'])} | {per} | {v['reps']} | {v['disturbed_climbs']} |")
        for s in c["no_clean_climb"]:
            lines.append(f"| {s} | no clean climb | | 0 | |")
        lines.append("")
        lines += [f"{level}# Memory against load: peak cgroup memory / PSS (MiB)", ""]
        lines.append("| server | " + " | ".join(f"{rate_label(r)}/s" for r in ladder) + " |")
        lines.append("|---|" + "---:|" * len(ladder))
        for s in names:
            rungs = c["servers"][s]["rungs"]
            row = []
            for i in range(len(ladder)):
                m = rungs.get(str(i)) or {}
                mem, pss = m.get("mem_peak_bytes"), m.get("pss_peak_bytes")
                row.append("-" if not mem else f"{mem['median'] / 2**20:.1f} / {(pss or {}).get('median', 0) / 2**20:.1f}")
            lines.append(f"| {s} | " + " | ".join(row) + " |")
        lines.append("")
    return lines


def write(root: Path, summary: dict, name: str = "summary") -> tuple[Path, Path]:
    md = root / f"{name}.md"
    js = root / f"{name}.json"
    md.write_text(markdown(summary))
    js.write_text(json.dumps(summary, indent=2, sort_keys=True))
    return md, js
