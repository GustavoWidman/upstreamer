"""docs/benchmarks.md from a run's summary (`bench report --markdown PATH`).

The page covers the paths and why each one, the request mix and its sources, the mix cells
(proxy CPU and latency at equal offered load, capacity, memory against load), the
micro-scenarios on `lan`, and the method and what it favours. Every number comes from the
summary; the prose around them is fixed here. A loopback summary from an earlier run, if given,
adds its closed-loop tables as a historical section.
"""

import json
from pathlib import Path

from . import report
from .network import PATHS

PROTOCOL_NAMES = {"h1": "HTTP/1.1 over TLS", "h2": "HTTP/2", "h3": "HTTP/3"}
TYPE_ORDER = ("html", "css", "font", "js", "image")


def _kib(b: float) -> str:
    return f"{b / 1024:.2f}".rstrip("0").rstrip(".")


def mix_inputs(summary: dict, repo: Path) -> dict | None:
    """The trace inputs the mix cells ran with: from the summary, else the trace of a record,
    else the repository's defaults."""
    if summary.get("inputs"):
        return summary["inputs"]
    f = repo / "bench" / "client" / "inputs.json"
    return json.loads(f.read_text()) if f.exists() else None


def paths_section(summary: dict) -> list[str]:
    used = {c["path"] for c in summary.get("mix", [])} | {g.get("path") for g in summary.get("groups", [])}
    lines = ["## The network paths", "",
             "Every role runs in a network namespace of its own; the client reaches the proxy over an edge "
             "link that carries the path's MTU, delay and loss, and the proxy reaches the origin over a "
             "link with the MTU alone. No root is needed, and every server sees the same network.", "",
             "| path | MTU | round trip | loss each way | why |", "|---|---:|---:|---:|---|"]
    for name, p in PATHS.items():
        if name not in used and name != "lan":
            continue
        lines.append(f"| `{name}` | {p.mtu:,} | {p.rtt_ms:g} ms | {p.loss_pct:g}% | {p.description} |")
    lines += ["",
              "`lan` is a client next to the proxy, or a CDN or load balancer in front of it: Cloudflare (2025) "
              "measured a path MTU of 1,500 bytes at the median and at p90. `inet` is the median user: half of "
              "the sessions Facebook's edge saw in 2019 had a MinRTT under 39 ms, and Google's QUIC deployment "
              "(2017) saw no TCP retransmissions at the median. `inet-tail` is the user at the 80th percentile: "
              "a MinRTT of 78 ms at Facebook's edge, and the loss a light flow sees, which the FCC's Measuring "
              "Broadband America panel (2023) puts under 0.4% over a round trip for at least 85% of every ISP's "
              "panelists at peak hours. Loss is Bernoulli, each packet on its own. No mobile profile is "
              "included: no recent published split between fixed and mobile round trips was found.", ""]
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


def cells_section(summary: dict) -> list[str]:
    cells = summary.get("mix", [])
    if not cells:
        return []
    lines = ["## Mix cells", "",
             "Each server starts once per cell and repetition and climbs the cell's ladder of offered rates "
             "without restarting: 2 s to settle, 8 s measured per rung, until a rung is not sustained. A rung is "
             "sustained when at least 95% of its offered requests completed in the window, at most one in 10,000 failed, the "
             "request p99 stayed at or under 1 s, and nothing flagged the load generator, the host or the "
             "network. On a path with delay or loss the path sets much of each request's time, so a rung is "
             "held to the path instead: the requests of the sessions that started in the window must complete, "
             "the client waiting as long as the last of them could take, 40 round trips and its bytes at the "
             "path's loss-limited rate, and the request p99 may reach twice what the client measures against "
             "its own sink there. That leaves the fixed rule to `lan`. Each rung offers a third or a half more "
             "than the one before, up to the highest rate the client itself sustains against a sink "
             "(`direct`). A server that sustains the top rung, or whose climb ended only because the client "
             "fell behind its own schedule, is shown as at least that rate.", "",
             "The first tables compare servers at equal offered load: only the rungs every server with a "
             "capacity sustained. Proxy CPU per request is the cgroup's CPU time over the requests completed "
             "in the window; the kernel's packet work in softirq is charged to no cgroup and is not in it.", ""]
    order = {"lan": 0, "inet": 1, "inet-tail": 2}
    cells = sorted(cells, key=lambda c: (c["profile"], order.get(c["path"], 9), c["path"], c["protocol"]))
    for c in cells:
        c = dict(c, cell=f"{PROTOCOL_NAMES.get(c['protocol'], c['protocol'])} ({c['cell']})")
        lines += report.mix_markdown([c], level="###")
    return lines


def micro_section(summary: dict, path: str, title: str, intro: str) -> list[str]:
    groups = [g for g in summary.get("groups", []) if g.get("path", "loopback") == path and g["mode"] == "closed"]
    if not groups:
        return []
    md = report.markdown({"groups": groups, "rates": {}, "not_applicable": {}})
    body = md.split("\n", 2)[2]
    body = body.split("## Not applicable")[0].rstrip()
    body = body.replace("\n## ", "\n### ")
    return [f"## {title}", "", intro, "", body, ""]


def method_section() -> list[str]:
    return ["## Method and fairness", "",
            "- **Same network, mix and ladder for every server.** Paths change only the addresses in the "
            "configs, and each competitor keeps its vendor-documented production settings "
            "(`nix run .#bench -- tuning`).",
            "- **Repetitions.** Three, interleaved: each repetition runs every server once, in an order rotated "
            "by one, behind a gate that waits for the host to be quiet. A climb the host or the network "
            "disturbed is run again; every attempt stays in the records.",
            "- **MTU 1,500.** Loopback's 65,536-byte packets let some QUIC stacks send datagrams no network "
            "carries; at 1,500 every stack sends at most 1,472-byte UDP payloads, and TCP servers keep GSO "
            "as they would behind a NIC.",
            "- **Delayed paths segment in software.** tbf cuts every GSO packet into wire frames before netem "
            "delays or drops it, charged to the sender. The cost is the same per byte for every server, but "
            "CPU per request on `inet` and `inet-tail` is not comparable with `lan`.",
            "- **Where the packet work runs.** On a delayed path netem releases each direction's packets from a "
            "timer on the CPU that queued them, so receive work and the ACK-clocked TCP sends it triggers run in "
            "softirq on the load generator's and the proxy's CPUs, charged to no cgroup. TCP servers' CPU per "
            "request on delayed paths leaves that work out; QUIC servers send from their own processes and "
            "carry it. Receive packet steering would move it to a CPU of its own, but it needs CAP_NET_ADMIN "
            "in the host's initial namespace, and the harness runs without root. Each record holds every "
            "role's softirq share and softirqs per second.",
            "- **GRO is off** on the edge link: receivers see wire-sized frames and acknowledge every second "
            "one, more often than behind a NIC with GRO. Servers with costlier ACK processing pay more.",
            "- **Client libraries.** BoringSSL (also envoy's TLS), the `h2` crate (also ferron's HTTP/2, "
            "through hyper) and quiche (no server's). No upstreamer library is on the client side. quiche's "
            "QPACK uses no dynamic table, so HTTP/3 headers are larger than a browser's for every server.",
            "- **TLS resumption** at 40% helps servers that issue and accept tickets, as their deployments "
            "would; a server configured without tickets pays full handshakes.",
            "- **The client's ceiling.** The ladder stops at the highest rate the client sustains against its "
            "own sink, measured through the proxy's namespace. How late the client sends also depends on how a server "
            "paces its responses, so it can fall behind below that rate. Either way the capacity is a lower bound.",
            ""]


def page(summary: dict, repo: Path, loopback: dict | None = None) -> str:
    lines = ["# Benchmarks", "",
             "upstreamer against the other web servers and reverse proxies in `bench/`, over emulated network "
             "paths, with a browser-shaped request mix. [bench/README.md](../bench/README.md) describes every "
             "check a run must pass and how each competitor is configured.", ""]
    lines += paths_section(summary)
    lines += mix_section(mix_inputs(summary, repo))
    lines += cells_section(summary)
    lines += micro_section(
        summary, "lan", "Micro-scenarios on `lan`",
        "Each isolates one cost: handshakes, large bodies, uploads, idle connections, header keys, "
        "balancing, limits and metrics. Closed loop, three interleaved repetitions: each connection sends "
        "its next request as soon as the answer arrives, so requests per second is the most the server "
        "delivers at that concurrency. On `lan` the 1,500-byte MTU applies and no delay caps the loop.")
    if loopback:
        lines += micro_section(
            loopback, "loopback", "Loopback (historical)",
            "Earlier closed-loop numbers over the host's loopback, 65,536-byte packets and no namespaces, "
            "kept for continuity with published results.")
    lines += method_section()
    lines += ["## Running it", "", "```",
              "# everything above; prints the plan and its time first with --plan",
              "nix run .#bench -- full --deadline 06:30",
              "# this page from the results",
              "nix run .#bench -- report --label full --markdown docs/benchmarks.md",
              "```", ""]
    return "\n".join(lines)
