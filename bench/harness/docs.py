"""docs/benchmarks.md from a run's summary (`bench report --markdown PATH`).

The page opens with the charts (charts.py) and upstreamer against the best other server of each
test, then says how the numbers are made: the machine, the versions, the paths and why each one,
the request mix and its sources. Every server's numbers follow, and last what the method favours.
Every number comes from the summary; the prose around them is fixed here, and a summary without
page loads gives a page that says nothing of them. A loopback summary from
an earlier run, if given, adds its closed-loop tables as a historical section.
"""

import json
from datetime import datetime
from pathlib import Path

from . import charts, report
from . import topology as t
from .network import PATHS
from .scenarios import CACHE_OBJECTS, FORWARD_LOAD, ORIGIN_H2_PAIRS, ORIGIN_TLS_PAIRS, SCENARIOS, Forward, Scenario, over_h2_origin, over_tls_origin
from .servers import registry
from .upstreamer import CONTROLS, COPY, ON_DISK, OURS, SLOWED, SLOWED_BY

PROTOCOL_NAMES = {"h1": "HTTP/1.1 over TLS", "h2": "HTTP/2", "h3": "HTTP/3"}
PATH_NAMES = {"lan": "same network", "inet": "40 ms away", "inet-tail": "80 ms away, 0.2% loss"}
TYPE_ORDER = ("html", "css", "font", "js", "image")
OWN = "upstreamer"
CACHE_TITLES = (
    ("cache-h1", "1 KiB, HTTP/1.1 without TLS"),
    ("cache-h1-many", f"1 KiB, one of {CACHE_OBJECTS:,}, HTTP/1.1 without TLS"),
    ("cache-h1-tls", "1 KiB, HTTP/1.1 over TLS"),
    ("cache-h2-tls", "1 KiB, HTTP/2"),
    ("cache-h3", "1 KiB, HTTP/3"),
    ("cache-64k", "64 KiB, HTTP/1.1 over TLS"),
    ("cache-gzip", "64 KiB page compressed with gzip, HTTP/1.1 over TLS"),
    ("cache-1m", "1 MiB, HTTP/1.1 over TLS"),
    ("cache-fill", "1 KiB that has to be fetched and stored, HTTP/1.1 without TLS"),
)
FILE_CACHES = ("nginx", "httpd")
LOAD_TOOLS = (
    ("client", "page loads, WebSockets, 10,000 busy connections, and idle ones over HTTP/2 and HTTP/3 (`bench/client`)"),
    ("wrk", "HTTP/1.1"),
    ("h2load", "HTTP/2 and HTTP/3"),
    ("oha", "full handshakes"),
    ("origin", "datagrams, and a new TCP connection for each request (`bench/origin`)"),
)


def _kib(b: float) -> str:
    return f"{b / 1024:.2f}".rstrip("0").rstrip(".")


def _table(head: list[str], align: str, rows: list[list[str]]) -> list[str]:
    """A Markdown table; `align` has an l or an r per column."""
    rule = "|" + "|".join("---" if a == "l" else "--:" for a in align) + "|"
    return ["| " + " | ".join(head) + " |", rule, *("| " + " | ".join(r) + " |" for r in rows), ""]


def _bold(server: str) -> str:
    return f"**{server}**" if server == OWN else server


def _sentence(title: str) -> str:
    """A chart's lowercase title as the page writes it."""
    for name in ("HTTP/", "TLS", "TCP", "UDP", "WebSocket"):
        title = title.replace(name.lower(), name)
    return title[0].upper() + title[1:]


def mix_inputs(summary: dict, repo: Path) -> dict | None:
    """The trace inputs the mix cells ran with: from the summary, else the trace of a record,
    else the repository's defaults."""
    if summary.get("inputs"):
        return summary["inputs"]
    f = repo / "bench" / "client" / "inputs.json"
    return json.loads(f.read_text()) if f.exists() else None


def _figure(name: str, alt: str) -> list[str]:
    return ["<picture>",
            f'  <source media="(prefers-color-scheme: dark)" srcset="img/{name}-dark.svg">',
            f'  <img alt="{alt}" src="img/{name}-light.svg">',
            "</picture>", ""]


Result = tuple[float, str, bool]


def _compared(title: str, results: dict[str, Result], less: bool = False, ours: str = OWN) -> list[str] | None:
    """A row of the comparison: upstreamer, the best other server and the difference, which is a
    bound itself when one of the two numbers is, and unknown when both are."""
    others = {s: r for s, r in results.items() if s not in OURS}
    if ours not in results or not others:
        return None
    own = results[ours]
    name, best = min(others.items(), key=lambda kv: kv[1][0] if less else -kv[1][0])
    if own[2] and best[2]:
        diff = "unknown"
    else:
        diff = ("at least " if own[2] else "at most " if best[2] else "") + f"{100 * (own[0] / best[0] - 1):+.0f}%"
    return [title, own[1], f"{best[1]} ({name})", diff]


def _shown(scenario: str, value: float) -> str:
    """What a test measured, as its tables write it."""
    if SCENARIOS[scenario].idle:
        return f"{value / 2**20:,.1f} MiB"
    return f"{value:,.1f} µs" if scenario in charts.LESS else f"{value:,.0f}"


def _results(group: dict) -> dict[str, Result]:
    results = {}
    for s, v in group["servers"].items():
        if s != "direct" and v.get("median") is not None:
            bound = v.get("fallback") == "loadgen_bound"
            results[s] = (v["median"], ("≥ " if bound else "") + _shown(group["scenario"], v["median"]), bound)
    return results


def _names(servers: list[str]) -> str:
    return " and ".join(filter(None, (", ".join(servers[:-1]), servers[-1])))


def gzip_note(group: dict) -> list[str]:
    """Which servers of the compressed page's scenario compress it once and which at every hit."""
    ran = {s: server.stores_compressed for s, server in sorted(registry().items())
           if s in group["servers"] and group["servers"][s].get("median") is not None}
    once, each = ([s for s, stores in ran.items() if stores is which] for which in (True, False))
    parts = [f"{_names(servers)} {'keeps' if len(servers) == 1 else 'keep'} {what}" for servers, what in (
        (once, "the compressed body in the cache"),
        (each, f"the origin's body and {'compresses' if len(each) == 1 else 'compress'} it again for each hit")) if servers]
    return [f"In the test with gzip, {'; '.join(parts)}. Each server compresses at its default level, so the "
            "sizes they send differ.", ""] if parts else []


def cache_section(summary: dict, profile: str = "fleet") -> list[str]:
    groups = {g["scenario"]: g for g in summary.get("groups", [])
              if g["mode"] == "closed" and g.get("path") == "lan" and g["profile"] == profile}
    memory, files = [], []
    for name, title in CACHE_TITLES:
        g = groups.get(name)
        if g:
            results = _results(g)
            memory.append(_compared(title, results))
            in_files = {s: r for s, r in results.items() if s in (ON_DISK, *FILE_CACHES)}
            files.append(_compared(title, in_files, ours=ON_DISK))
    memory, files = [r for r in memory if r], [r for r in files if r]
    lines = []
    if memory or files:
        lines += ["## Answers from the cache", "",
                  "Every response is stored before the test begins and stays fresh past its end, so the origin gets "
                  "no request. The last row is the opposite: nobody asked for any of its responses before, so each comes "
                  "from the origin and is stored on its way, and once a cache is full it has to make room. Requests per "
                  "second.", "",
                  *_figure("cache", "requests per second of each server that answers from its cache, in seven tests")]
        if "cache-gzip" in groups:
            lines += gzip_note(groups["cache-gzip"])
    if memory:
        lines += ["upstreamer's cache in memory, against every server with a cache of its own, wherever that keeps it:", "",
                  *_table(["test", "upstreamer", "best of the rest", "difference"], "lrrr", memory)]
    if files:
        lines += ["upstreamer's cache on disk (`cache.path`), against the servers that keep theirs in files. The files "
                  "are in the page cache, so this is no test of the disk:", "",
                  *_table(["test", "upstreamer", "best of the rest", "difference"], "lrrr", files)]
    return lines


def origin_section(summary: dict, profile: str = "fleet") -> list[str]:
    """The scenarios with another protocol between the proxy and the origin, a table for each protocol."""
    groups = {g["scenario"]: g for g in summary.get("groups", [])
              if g["mode"] == "closed" and g.get("path") == "lan" and g["profile"] == profile}
    titles = {"h1": "http/1.1 without tls", **dict(charts.SCENARIOS)}
    lines = []
    for title, pairs, over, text in (
        ("HTTP/2 to the origin", ORIGIN_H2_PAIRS, over_h2_origin,
         "Four of the tests above once more, with the proxy speaking HTTP/2 without TLS to the origin, as services that "
         "speak gRPC need."),
        ("HTTPS to the origin", ORIGIN_TLS_PAIRS, over_tls_origin,
         "Two of the tests above once more, with TLS 1.3 between the proxy and the origin too. Every proxy checks the "
         "origin's certificate."),
    ):
        shared = [(pair, groups[over(pair).name]) for pair in pairs if over(pair).name in groups]
        rows = [row for pair, g in shared if (row := _compared(_sentence(titles[pair]), _results(g)))]
        if rows:
            lines += [f"## {title}", "", f"{text} The name of each row is what the client does. Requests per second.", "",
                      *_table(["test", "upstreamer", "best of the rest", "difference"], "lrrr", rows)]
    return lines


def _forwarded(summary: dict) -> set[str]:
    return {g["scenario"] for g in summary.get("groups", []) if g["scenario"] in SCENARIOS and SCENARIOS[g["scenario"]].forward}


def forward_section(summary: dict, profile: str = "fleet") -> list[str]:
    groups = {g["scenario"]: g for g in summary.get("groups", [])
              if g["mode"] == "closed" and g.get("path") == "lan" and g["profile"] == profile}
    rows = [_compared(_sentence(title), _results(groups[name]), less=name in charts.LESS)
            for name, title in charts.FORWARDS if name in groups]
    rows = [r for r in rows if r]
    if not rows:
        return []
    return ["## TCP and UDP forwards", "",
            "The proxy passes bytes or datagrams on without reading them (`[[forwards]]`), against every server above "
            "that can, and against socat. Over TCP the client asks for answers over HTTP/1.1, which the proxy knows "
            "nothing of. Over UDP each of 64 clients sends one datagram, or 16 in a row, and waits for the answers. "
            "Requests or datagrams answered per second, except in the last three rows. A new client per datagram "
            "means 5,000 clients a second that send one and never return, as DNS clients do, and the number is the "
            "proxy's CPU time for each. The idle connections and clients got one answer each and stay, and the number "
            "is the proxy's memory with what the kernel keeps for it, which is mostly sockets.", "",
            *_figure("forwards", "what each server forwards per second in seven tests over TCP and UDP, its CPU time per "
                                 "UDP client, and its memory for 10,000 idle connections and clients"),
            *_table(["test", "upstreamer", "best of the rest", "difference"], "lrrr", rows)]


def comparison_section(summary: dict, profile: str = "fleet") -> list[str]:
    cells = {(c["path"], c["protocol"]): c for c in summary.get("mix", []) if c["profile"] == profile}
    groups = {g["scenario"]: g for g in summary.get("groups", [])
              if g["mode"] == "closed" and g.get("path") == "lan" and g["profile"] == profile}
    loads = []
    for path, _ in charts.PATHS:
        for protocol in PROTOCOL_NAMES:
            cell = cells.get((path, protocol))
            if cell:
                results = {s: (v["capacity_rate"], ("≥ " if v["censored"] else "") + f"{v['capacity_rate']:,.0f}", v["censored"])
                           for s, v in cell["servers"].items() if s != "direct" and v["capacity_rate"]}
                loads.append(_compared(f"{PROTOCOL_NAMES[protocol]}, {PATH_NAMES[path]}", results))
    single = []
    for name, title in (("h1", "http/1.1 without tls"), *charts.SCENARIOS):
        g = groups.get(name)
        if g:
            single.append(_compared(_sentence(title), _results(g), less=name in charts.LESS))
    more = [_compared(_sentence(title), _results(groups[name]), less=name in charts.LESS) for name, title in charts.MORE if name in groups]
    loads, single, more = ([r for r in rows if r] for rows in (loads, single, more))
    lines = []
    if loads:
        lines += ["## Page loads", "",
                  "Simulated browsers open connections, load a page's worth of mixed files and leave. The offered load "
                  "rises until the server fails more than one request in 10,000, completes less than 95% of them or "
                  "gets slow, and then closes in on the point where that starts. The number is the highest load it "
                  "sustained, in requests per second, to within about 5%.", "",
                  *_figure("page-load", "the highest page-load rate each server sustained, per protocol, on the same network and 40 ms away"),
                  *_table(["page loads", "upstreamer", "best of the rest", "difference"], "lrrr", loads),
                  "A number with ≥ is a lower bound: the test client reached its own limit before the server did."
                  + (" Where both servers outlasted the client, the difference is unknown." if any(r[3] == "unknown" for r in loads) else ""), ""]
    if single:
        lines += ["## One thing at a time", "",
                  "Each test repeats one kind of request as fast as the server answers it, so it shows what that one "
                  "thing costs. Requests per second, except the last row, which is memory.", "",
                  *_figure("benchmarks", "requests per second of each server in eight tests, and its memory for 10,000 idle connections"),
                  *_table(["test", "upstreamer", "best of the rest", "difference"], "lrrr", single)]
    if more:
        lines += ["## More tests", "",
                  "The same for more of what a proxy is asked to do. Each of the 10,000 busy connections always waits for "
                  "an answer; the other tests have 32 to 256 connections. A WebSocket message goes to the origin and "
                  "back. Access logs are off in every other test. Requests or messages per second, except the last "
                  "three rows, which are memory: of the proxy's processes alone for HTTP/2 and HTTP/3, as for idle TLS "
                  "connections above, and with what the kernel keeps for its sockets for WebSockets.", "",
                  *_figure("more", "requests or messages per second of each server in six more tests, and its memory for "
                                   "10,000 idle HTTP/2 and HTTP/3 connections and WebSockets"),
                  *_table(["test", "upstreamer", "best of the rest", "difference"], "lrrr", more)]
    return lines


def machine_section(summary: dict, build: str | None, profile: str = "fleet") -> list[str]:
    sessions = summary.get("sessions") or []
    ran_on = sessions[-1]["host"].get("hostname") if sessions else None
    hosts = [s["host"] for s in sessions if s["host"].get("hostname") == ran_on]
    name = ran_on if ran_on in t.MACHINES else "desktop-nixos"
    machine = t.MACHINES[name]
    layout = {p.name: p for p in machine.layouts}[profile]
    kernels = sorted({h["kernel"] for h in hosts})
    systems = sorted({h["system"] for h in hosts if h.get("system")})
    tools = sessions[-1]["tools"] if sessions else {}
    lines = ["## The machine", "",
             f"`{name}` is {machine.is_a}"
             + (f" running {' and '.join(systems)}" if systems else "")
             + (f" with Linux {' and '.join(kernels)}" if kernels else "")
             + f". {machine.cpus} Every CPU runs the performance governor with turbo on, and the kernel's BPF JIT is on. "
             "Each role has CPUs of its own, pinned with `taskset`:", "",
             *_table(["role", "CPUs"], "ll", [["proxy", t.cpuranges(layout.proxy)],
                                              ["origin", t.cpuranges(layout.origin)],
                                              ["load generator", t.cpuranges(layout.loadgen)]]),
             machine.roles, "",
             "Every server presents the same ECDSA P-256 certificate over TLS 1.3, and every proxy forwards to the "
             "same origin, a small server in `bench/origin` that speaks HTTP/1.1 and HTTP/2 and answers with the number "
             "of bytes asked for. "
             "Each competitor runs the settings its vendor documents for production, and "
             "`nix run .#bench -- tuning` prints them with their sources.", "",
             "The upstreamer measured is the nix package. The Linux programs of a release are the same code linked "
             "statically with the same C library, and no number on this page was measured on one. Compared with "
             "the package on GitHub's 4-core runners, with one worker, they served between 1.2% fewer and 2.5% "
             "more requests per second in nine tests on x86_64 and aarch64, and a second copy of the package "
             "differed from the first by up to 1.7%. With 4,000 idle TLS connections both held 13.4 MiB of "
             "resident memory.", ""]
    versions = [[s.name, tools[s.name]] for s in registry().values() if s.name in tools]
    if build:
        versions.insert(0, [_bold(OWN), build])
    if versions:
        lines += _table(["server", "version"], "ll", versions)
    loads = [SCENARIOS[g["scenario"]] for g in summary.get("groups", []) if g["scenario"] in SCENARIOS]
    needed = {"client": bool(summary.get("mix")) or any(s.client_load for s in loads), "origin": any(s.forward for s in loads)}
    used = [[f"{FORWARD_LOAD if name == 'origin' else name} {tools[name]}", what] for name, what in LOAD_TOOLS
            if name in tools and needed.get(name, True)]
    if used:
        lines += _table(["load generator", "drives"], "ll", used)
    return lines


def paths_section(summary: dict) -> list[str]:
    loads = bool(summary.get("mix"))
    used = {c["path"] for c in summary.get("mix", [])} | {g.get("path") for g in summary.get("groups", [])}
    lines = ["## The network paths" if loads else "## The network", "",
             "Every role runs in a network namespace of its own; the client reaches the proxy over an edge "
             "link that carries the path's MTU, delay and loss, and the proxy reaches the origin over a "
             "link with the MTU alone. No root is needed, and every server sees the same network.", "",
             "| path | MTU | round trip | loss each way | why |", "|---|---:|---:|---:|---|"]
    for name, p in PATHS.items():
        if name not in used and name != "lan":
            continue
        lines.append(f"| `{name}` | {p.mtu:,} | {p.rtt_ms:g} ms | {p.loss_pct:g}% | {p.description} |")
    if not loads:
        return [*lines, ""]
    lines += ["",
              "`lan` is a client next to the proxy, or a CDN or load balancer in front of it: Cloudflare (2025) "
              "measured a path MTU of 1,500 bytes at the median and at p90. `inet` is the median user: half of "
              "the sessions Facebook's edge saw in 2019 had a MinRTT under 39 ms, and Google's QUIC deployment "
              "(2017) saw no TCP retransmissions at the median."
              + (" `inet-tail` is the user at the 80th percentile: a MinRTT of 78 ms at Facebook's edge, and the loss a "
                 "light flow sees, which the FCC's Measuring Broadband America panel (2023) puts under 0.4% over a round "
                 "trip for at least 85% of every ISP's panelists at peak hours. Loss is Bernoulli, each packet on its own."
                 if "inet-tail" in used else "")
              + " No mobile profile is included: no recent published split between fixed and mobile round trips was found.", ""]
    return lines


def mix_section(inputs: dict | None) -> list[str]:
    lines = ["## The request mix", "",
             "bench/client replays the same browser-shaped trace against every server: users arrive as a "
             "Poisson process, each opens one connection, sends a page's worth of requests on it and leaves. "
             "Over HTTP/1.1 the requests follow one another; over HTTP/2 and HTTP/3 the first goes alone, as "
             "the page's document, and the rest follow at once. Every request is distinct "
             "(`/bytes/<n>?u=<id>`), so no cache helps.", ""]
    if inputs:
        types = inputs["types"]
        lines += ["| type | share of requests | response size p10 / p25 / p50 / p75 / p90 (KiB) | tail index |",
                  "|---|---:|---|---:|"]
        for name in [t for t in TYPE_ORDER if t in types] + [t for t in types if t not in TYPE_ORDER]:
            t = types[name]
            qs = " / ".join(_kib(v) for _, v in t["bytes"]["quantiles"])
            alpha = t["bytes"].get("tail_alpha")
            lines.append(f"| {name} | {100 * t['share']:.1f}% | {qs} | {alpha if alpha is not None else '-'} |")
        rpc = inputs["requests_per_connection"]
        lines += ["",
                  f"Requests per connection: one with probability {rpc['h1']['one']:g}, else a Pareto tail "
                  f"(HTTP/1.1: mean 3, median 1; HTTP/2: mean 8, median 1, p90 10, Cloudflare 2025). HTTP/3 has no "
                  f"published distribution and uses HTTP/2's. {100 * inputs['returning_share']:.0f}% of sessions "
                  "belong to returning users, who resume TLS and QUIC sessions with their last ticket and send no "
                  "early data (Cloudflare 2017: about 40% of HTTPS connections resume). Cookies follow Paul "
                  "Calvano's HTTP Archive analysis (median 161 B, p95 681 B). Slow readers are off.", ""]
    lines += ["Sources of the mix: the Web Almanac 2025 Page Weight chapter and the data behind its figures, "
              "desktop home pages of HTTP Archive's July 2025 crawl. The shares are the median page's requests "
              "per type (3 HTML, 8 CSS, 4 font, 22 JavaScript, 20 image of its 80; the other 23, JSON, video, "
              "audio, XML, text and the rest, are left out). The sizes are the per-response quantiles of each "
              "type. The tables stop at p90, so each tail is fitted to the page's bytes of that type over its "
              "requests of that type; the mix's mean response is 35.1 KiB, against 35.8 KB for the whole page. "
              "Facebook (IMC 2019) reports over half of all responses under 6 KB; 52% of the mix's are.", ""]
    return lines


CELL_TABLES = (
    ("Request p99, in ms", "request_p99_ms", ",.1f", 1.0),
    ("Proxy CPU per request, in µs", "proxy_cpu_us_per_req", ",.1f", 1.0),
    ("Peak proxy memory (PSS), in MiB", "pss_peak_bytes", ",.0f", 1 / 2**20),
)


def _climb_end(v: dict, ladder: list[float]) -> str:
    if v["capacity_index"] < 0:
        return f"< {ladder[0]:,.0f}"
    return ("≥ " if v["censored"] else "") + f"{v['capacity_rate']:,.0f}"


def cell_tables(cell: dict) -> list[str]:
    """A mix cell: what each server sustained, then each metric at every rate, with a dash where
    the server did not sustain it."""
    ladder, servers = cell["rungs"], {s: v for s, v in cell["servers"].items() if s not in ("direct", *CONTROLS)}
    order = sorted(servers, key=lambda s: (-(servers[s]["capacity_rate"] or 0), not servers[s]["censored"], s))
    lines = [f"### {PROTOCOL_NAMES.get(cell['protocol'], cell['protocol'])}, {PATH_NAMES.get(cell['path'], cell['path'])} (`{cell['path']}`)", ""]
    lines += _table(
        ["server", "sustained, req/s", "each climb"], "lrr",
        [[_bold(s), _climb_end(servers[s], ladder),
          ", ".join(f"< {report.rate_label(ladder[0])}" if x is None else report.rate_label(x) for x in servers[s]["capacity_per_rep"])]
         for s in order])
    top = max((servers[s]["capacity_index"] for s in order), default=-1)
    for title, key, fmt, scale in CELL_TABLES:
        rows = []
        for s in order:
            if servers[s]["capacity_index"] < 0:
                continue
            row = [_bold(s)]
            for i in range(top + 1):
                st = (servers[s]["rungs"].get(str(i)) or {}).get(key)
                row.append(f"{st['median'] * scale:{fmt}}" if st and i <= servers[s]["capacity_index"] else "-")
            rows.append(row)
        lines += [f"{title}, at each rate:", "",
                  *_table(["server", *(f"{report.rate_label(r)}/s" for r in ladder[: top + 1])], "l" + "r" * (top + 1), rows)]
    return lines


def controls_section(cells: list[dict]) -> list[str]:
    """What the page loads say of upstreamer against itself, where they ran its controls."""
    rows = []
    for c in cells:
        found = [c["servers"].get(s) for s in (OWN, COPY, SLOWED)]
        if not all(v and v["capacity_rate"] for v in found):
            continue
        own = found[0]
        row = [f"{PROTOCOL_NAMES.get(c['protocol'], c['protocol'])}, {PATH_NAMES.get(c['path'], c['path'])}", _climb_end(own, c["rungs"])]
        for v in found[1:]:
            unknown = own["censored"] or v["censored"]
            diff = "" if unknown else f" ({100 * (v['capacity_rate'] / own['capacity_rate'] - 1):+.0f}%)"
            row.append(_climb_end(v, c["rungs"]) + diff)
        rows.append(row)
    if not rows:
        return []
    return ["### How well this tells servers apart", "",
            "upstreamer ran two more times in the same rotation, under other names: once unchanged, and once with "
            f"another process taking {SLOWED_BY:.0%} of each of its cores. The first should get upstreamer's number and the "
            f"second about {SLOWED_BY:.0%} less. A difference between two servers that is no larger than the copy's says "
            "nothing.", "",
            *_table(["page loads", "upstreamer", "the same again", f"with {SLOWED_BY:.0%} less CPU"], "lrrr", rows)]


def cells_section(summary: dict) -> list[str]:
    cells = summary.get("mix", [])
    if not cells:
        return []
    lines = ["## Every server's page loads", "",
             "Each server climbs a ladder of offered rates, 2 seconds to settle and 8 measured per rate, until it does "
             "not sustain one. Each rate is a third or a half more than the one before. Then it is started again for "
             "each of three or so runs between the last rate it sustained and the first it did not, each halfway in "
             "what is left, until the two are about 5% apart. The number is the highest rate it sustained, the median "
             "of three repetitions of all this.", "",
             "A rate is sustained when at most one request in 10,000 failed, the request p99 stayed within its limit, "
             "nothing flagged the load generator, the host or the network, and enough requests completed in the "
             "window: at least 95% of those that a server which takes no time would complete in it. On `lan` those "
             "are all that were offered. On a path with delay they are worked out from the trace and the round trips "
             "that connecting and TCP's slow start take."
             + (" With loss, they are the requests of the window's sessions, once the client has waited for them." if any(
                 c["path"] == "inet-tail" for c in cells) else "")
             + " The latency limit is 1 second on `lan`. On a path with delay it is twice what the client measures "
             "against its own sink there, if that is more.", "",
             "The ladder stops at the highest rate the client itself sustains against a sink. A server that sustains "
             "that rate, or that stopped only where the client gave out, could do more, and its number carries ≥.", "",
             "Proxy CPU is the CPU time of the proxy's processes over the requests completed in the window. The "
             "kernel's packet work in softirq is charged to no process, so it is not in it.", ""]
    order = {"lan": 0, "inet": 1, "inet-tail": 2}
    cells = sorted(cells, key=lambda c: (c["profile"], order.get(c["path"], 9), c["path"], c["protocol"]))
    lines += controls_section(cells)
    for c in cells:
        lines += cell_tables(c)
    return lines


def _micro_rows(g: dict) -> tuple[list[list[str]], set[str]]:
    """The rows of a micro-scenario, best first, and the marks they carry."""
    scenario = SCENARIOS[g["scenario"]]
    rows, used = [], set()
    ranked = sorted(((s, v) for s, v in g["servers"].items() if v.get("median") is not None),
                    key=lambda kv: (kv[0] != "direct", kv[1]["median"] if scenario.name in charts.LESS else -kv[1]["median"]))
    most_runs = max((v["n"] for _, v in ranked), default=0)
    for s, v in ranked:
        most = v["runs"] / 2
        mark = ("†" if v.get("fallback") == "loadgen_bound"
                else "\\*" if v["flags"].get("proxy_below_saturation", 0) > most else "")
        name = "direct (no proxy)" if s == "direct" else _bold(s)
        fewer = "§" if v["n"] < most_runs else ""
        for m in filter(None, (mark, "‡" if v.get("experimental") else "", fewer)):
            used.add(m)
            name += f" {m}"
        rows.append([name, *(_shown(scenario.name, v[k]) for k in ("median", "min", "max"))])
        if scenario.idle:
            for kind in ("total", "anon") if scenario.with_kernel_memory else ("pss", "total"):
                per = v.get(f"{kind}_per_conn_bytes_median")
                rows[-1].append(f"{per / 1024:.1f} KiB" if per is not None else "")
            continue
        cpu, p99 = v.get("proxy_cpu_us_per_req_median"), v.get("p99_ms_median")
        rows[-1].append(f"{p99:,.2f}" if p99 is not None else "")
        if not scenario.arrivals:
            peak = v.get("pss_peak_bytes_median")
            rows[-1].append(f"{cpu:,.1f}" if cpu and s != "direct" else "")
            rows[-1].append(f"{peak / 2**20:,.0f} MiB" if peak and s != "direct" else "")
        if scenario.encoding:
            rows[-1].append(f"{v['body_bytes_median']:,.0f}")
        if scenario.h2_origin:
            rows[-1].append(f"{v['origin_connections_median']:,.0f}")
        if scenario.forward is Forward.UDP:
            rows[-1].append(f"{100 * v['lost_share_median']:.1f}%")
    return rows, used


MARKS = {
    "†": "† the load generator saturated, so this is a lower bound.",
    "\\*": "\\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.",
    "‡": "‡ its vendor calls the feature this test measures unfinished.",
    "§": "§ some of its runs failed a check, and the numbers are from the others.",
}


def _columns(scenario: Scenario) -> list[str]:
    """The heads of a micro-scenario's table, after the server's."""
    if scenario.idle and scenario.with_kernel_memory:
        each = "client" if scenario.forward is Forward.UDP else "connection"
        return ["memory with the kernel's", "lowest", "highest", f"per {each}", "of it the proxy's own"]
    if scenario.idle:
        return ["proxy memory (PSS)", "lowest", "highest", "per connection", "per connection with the kernel's"]
    if scenario.arrivals:
        return ["proxy CPU per client", "lowest", "highest", "p99 ms", "lost"]
    unit = "req" if scenario.unit == "request" else scenario.unit
    more = (["body, bytes"] if scenario.encoding else ["origin connections"] if scenario.h2_origin
            else ["lost"] if scenario.forward is Forward.UDP else [])
    return [f"{unit}{'' if unit == 'req' else 's'}/s", "lowest", "highest", "p99 ms", f"proxy CPU µs/{unit}", "peak memory", *more]


def micro_section(summary: dict, path: str, title: str, intro: str) -> list[str]:
    groups = {g["scenario"]: g for g in summary.get("groups", [])
              if g.get("path", "loopback") == path and g["mode"] == "closed"}
    if not groups:
        return []
    lines = [f"## {title}", "", intro, ""]
    for scenario in SCENARIOS.values():
        g = groups.get(scenario.name)
        if not g:
            continue
        rows, marks = _micro_rows(g)
        lines += [f"### `{scenario.name}`", "", f"{scenario.description}.", ""]
        columns = _columns(scenario)
        lines += _table(["server", *columns], "l" + "r" * len(columns), rows)
        for mark, text in MARKS.items():
            if mark in marks:
                lines += [text, ""]
        missing = {s: why[scenario.name] for s, why in sorted(summary.get("not_applicable", {}).items())
                   if scenario.name in why and s != "direct"}
        missing |= {s: "no run passed its checks" for s, v in sorted(g["servers"].items()) if v.get("median") is None}
        if missing:
            lines += _table(["left out", "why"], "ll", [[s, why] for s, why in missing.items()])
    return lines


def method_section(loads: bool, forwards: bool) -> list[str]:
    """What the method does to be fair and whom it still favours, with what the page loads and the
    forwards add when the page has them."""
    lines = ["## Method and fairness", "",
            f"- **Same network{', mix and ladder' if loads else ' and requests'} for every server.** Paths change only the "
            "addresses in the configs, and each competitor keeps its vendor-documented production settings "
            "(`nix run .#bench -- tuning`).",
            "- **Repetitions.** Three, interleaved: each repetition runs every server once, in an order rotated "
            f"by one, behind a gate that waits for the host to be quiet. A {'climb' if loads else 'run'} the host or the "
            "network disturbed is run again; every attempt stays in the records.",
            "- **MTU 1,500.** Loopback's 65,536-byte packets let some QUIC stacks send datagrams no network "
            "carries; at 1,500 every stack sends at most 1,472-byte UDP payloads, and TCP servers keep GSO "
            "as they would behind a NIC."]
    if forwards:
        lines += [
            "- **Datagrams in runs.** Datagrams sent together stay together on the way, as behind a NIC with GRO. A "
            "proxy that asks the kernel for runs (upstreamer and envoy) gets them whole, and one that does not gets "
            "each datagram on its own, as it would from such a NIC.",
            "- **Lost datagrams.** A client waits 100 ms for its answers, counts what is missing as lost and starts "
            "over, so a loss lowers its proxy's rate. traefik and sozu lose some of every burst: they have no setting for "
            "the size of their receive buffer, and the kernel's default holds less than 64 clients send at once.",
            "- **sozu over UDP** serves a listener with one of its workers, so it has one of the two cores there.",
        ]
    if not loads:
        return [*lines,
                "- **h2o in `h3`.** Its cores are idle about 95% of the time there: each of the 256 requests in flight "
                "takes about 25 ms.",
                ""]
    return [*lines,
            "- **Delayed paths segment in software.** tbf cuts every GSO packet into wire frames before netem "
            "delays or drops it, charged to the sender. The cost is the same per byte for every server, but "
            "CPU per request on `inet` and `inet-tail` is not comparable with `lan`.",
            "- **Where the packet work runs.** On a delayed path every packet between the client and the server is "
            "received in softirq on one of the load generator's CPUs, always the same one for a connection, so the "
            "packets of a connection stay in order. The ACK-clocked TCP sends that receiving triggers run there too, "
            "charged to no cgroup. TCP servers' CPU per request on delayed paths leaves that work out; QUIC servers "
            "send from their own processes and carry it. Each record holds every role's softirq share and softirqs "
            "per second.",
            "- **GRO is off** on the edge link: receivers see wire-sized frames and acknowledge every second "
            "one, more often than behind a NIC with GRO. Servers with costlier ACK processing pay more.",
            "- **Client libraries.** BoringSSL (also envoy's TLS), the `h2` crate (also ferron's HTTP/2, "
            "through hyper) and quiche (no server's). No upstreamer library is on the client side. quiche's "
            "QPACK uses no dynamic table, so HTTP/3 headers are larger than a browser's for every server.",
            "- **TLS resumption** at 40% helps servers that issue and accept tickets, as their deployments "
            "would; a server configured without tickets pays full handshakes.",
            "- **Ports to the origin.** Every proxy has one address to reach the origin's one address from, so it has "
            "28,232 local ports, and one whose connection closed stays taken for a minute. sozu opens an origin "
            "connection for each client connection. In the page loads over HTTP/1.1 it runs out of ports, marks the "
            "origin as down and fails requests, so its number there is that limit and not its speed.",
            "- **h2o in `h3`.** Its cores are idle about 95% of the time there: each of the 256 requests in flight "
            "takes about 25 ms. The page loads over HTTP/3 show what it does when many connections come and go.",
            "- **The client's ceiling.** The ladder stops at the highest rate the client sustains against its "
            "own sink, which stands in the proxy's place. Below it, a run in which the client sends late enough "
            "to matter for the latency limit, or drops datagrams a server sent, is not held against the server: the "
            "capacity is then a lower bound.",
            ""]


def page(summary: dict, repo: Path, loopback: dict | None = None, build: str | None = None) -> str:
    days = sorted({datetime.fromisoformat(s["started"]).date().isoformat() for s in summary.get("sessions") or []})
    when = f" on {days[0]}" if len(days) == 1 else f" between {days[0]} and {days[-1]}" if days else ""
    lines = ["# Benchmarks", "",
             "upstreamer against ten other web servers and reverse proxies, measured on one machine" + when + ". "
             "Every server gets the same two cores, the same network and the same requests. The harness lives in "
             "`bench/`, and [bench/README.md](../bench/README.md) describes every check a run must pass and how each "
             "competitor is configured.", ""]
    lines += comparison_section(summary)
    lines += origin_section(summary)
    lines += forward_section(summary)
    lines += cache_section(summary)
    lines += machine_section(summary, build)
    lines += paths_section(summary)
    loads = bool(summary.get("mix"))
    if loads:
        lines += mix_section(mix_inputs(summary, repo))
    lines += cells_section(summary)
    lines += micro_section(
        summary, "lan", "Every server, one thing at a time",
        "Each number is the median of three runs on `lan`, 10 seconds each after 3 of warm-up. The load is closed "
        "loop: each connection sends its next request as soon as the answer arrives, so requests per second is the "
        "most the server delivers at that concurrency. A run counts only if every request succeeded with the "
        "expected size, the origin saw as many requests as were sent (from a filled cache: none), and nothing else used "
        "the machine. Peak memory is what the server's processes held at their largest (PSS), without the kernel's." + (" Datagrams may get lost, and their tables say how many did." if _forwarded(summary) else ""))
    if loopback:
        lines += micro_section(
            loopback, "loopback", "Loopback (historical)",
            "Earlier closed-loop numbers over the host's loopback, 65,536-byte packets and no namespaces, "
            "kept for continuity with published results.")
    lines += method_section(loads, bool(_forwarded(summary)))
    lines += ["## Running it", "", "```sh",
              "# every test on this page; --plan prints the runs and their time first",
              "nix run .#bench -- full --paths lan,inet --deadline 06:30",
              "# this page and its charts from the results",
              "nix run .#bench -- report --label full --markdown docs/benchmarks.md --charts docs/img",
              "```", ""]
    return "\n".join(lines)
