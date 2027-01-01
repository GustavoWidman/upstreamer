"""SVG charts of a run's results (`bench report --charts DIR`).

Five figures of small multiples: the micro-scenarios in two, the cache scenarios and the forwards, a
panel each, and the mix cells' capacities, a panel per path and protocol. A panel has a bar per
server, upstreamer's in the accent color, with its cache in memory or on disk, and every other
server's in gray. Bars start at zero and each panel has a scale of its own. Every server with a
result is drawn, whoever wins. GitHub shows an image without its page's styles, so
each figure is written twice, for a light and a dark page.
"""

from html import escape
from pathlib import Path

from .report import rate_label
from .scenarios import BUSY, CACHE_OBJECTS, IDLE, lookup
from .upstreamer import CONTROLS, OURS

SCENARIOS = (
    ("h1-tls", "http/1.1 over tls"),
    ("h2-tls", "http/2"),
    ("h3", "http/3"),
    ("static-h2", "static file, http/2"),
    ("tls-handshake", "a new tls connection per request"),
    ("large-upload", "1 MiB uploads"),
    ("large-response", "1 MiB responses, http/1.1 over tls"),
    ("large-response-h3", "1 MiB responses, http/3"),
    ("idle-tls", "10,000 idle tls connections"),
)
MORE = (
    ("h1-tls-10k", f"{BUSY:,} busy tls connections"),
    ("ws", "websocket messages, there and back"),
    ("static-large", "1 MiB static file, http/1.1 over tls"),
    ("gzip", "64 KiB page, compressed each time"),
    ("h1-log", "access logs on, http/1.1"),
    ("h1-all", "balancing, rate limit and metrics on"),
    ("idle-h2", f"{IDLE:,} idle http/2 connections"),
    ("idle-h3", f"{IDLE:,} idle http/3 connections"),
    ("idle-ws", f"{IDLE:,} idle websockets"),
)
CACHE = (
    ("cache-h1-tls", "1 KiB, http/1.1 over tls"),
    ("cache-h2-tls", "1 KiB, http/2"),
    ("cache-h3", "1 KiB, http/3"),
    ("cache-h1-many", f"1 KiB, one of {CACHE_OBJECTS:,}, http/1.1"),
    ("cache-64k", "64 KiB, http/1.1 over tls"),
    ("cache-gzip", "64 KiB page as gzip, http/1.1 over tls"),
    ("cache-1m", "1 MiB, http/1.1 over tls"),
)
FORWARDS = (
    ("tcp-small", "tcp, 1 KiB answers"),
    ("tcp-large", "tcp, 1 MiB answers"),
    ("tcp-connect", "tcp, a new connection per answer"),
    ("udp-small", "udp, 64 bytes, one at a time"),
    ("udp-burst", "udp, 64 bytes, 16 at a time"),
    ("udp-large", "udp, 1,400 bytes, 16 at a time"),
    ("udp-download", "udp, 43 answers of 1,400 bytes"),
    ("udp-clients", "udp, a new client per datagram"),
    ("idle-tcp", f"{IDLE:,} idle tcp connections"),
    ("idle-udp", f"{IDLE:,} idle udp clients"),
)
# What a panel shows other than a rate, all of it better when less.
LESS = {
    "idle-tls": "memory, less is better",
    "idle-h2": "memory, less is better",
    "idle-h3": "memory, less is better",
    "idle-ws": "memory with the kernel's, less is better",
    "udp-clients": "µs of proxy cpu per client, less is better",
    "idle-tcp": "memory with the kernel's, less is better",
    "idle-udp": "memory with the kernel's, less is better",
}
PATHS = (("lan", "same network"), ("inet", "40 ms away"))
PROTOCOLS = (("h1", "http/1.1"), ("h2", "http/2"), ("h3", "http/3"))
COLUMNS = 3
WIDTH = 900
GUTTER = 28
LABEL = 66
LETTER = 6.6
VALUE = 58
ROW = 18
BAR = 12
HEAD = 46
FOOT = 22

THEMES = {
    "light": {"text": "#191919", "muted": "#666666", "accent": "#257de0", "other": "#c4c8ce", "axis": "#d8dbe0"},
    "dark": {"text": "#efefef", "muted": "#9c9c9c", "accent": "#338ced", "other": "#4b5159", "axis": "#3a3f46"},
}
FONT = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif"


def number(v: float) -> str:
    """Three significant digits: 1.75M, 310k, 29.1k, 7,020."""
    for scale, unit in ((1e6, "M"), (1e3, "k")):
        if v >= 10_000 and v >= scale:
            x = v / scale
            return (f"{x:.0f}" if x >= 100 else f"{x:.1f}" if x >= 10 else f"{x:.2f}") + unit
    return f"{v:,.0f}"


Panel = tuple[str, str, list[tuple[str, float, str]]]


def bars(group: dict) -> list[tuple[str, float, str]]:
    """The bars of a micro-scenario."""
    memory, less = lookup(group["scenario"]).idle, group["scenario"] in LESS
    out = []
    for server, s in group["servers"].items():
        v = s.get("median")
        if server == "direct" or v is None:
            continue
        if memory:
            v /= 2**20
            label = f"{v:,.0f} MiB"
        else:
            label = ("≥" if s.get("fallback") == "loadgen_bound" else "") + number(v)
        out.append((server, v, label))
    return sorted(out, key=lambda b: b[1], reverse=not less)


def micro_panels(summary: dict, path: str, profile: str, scenarios=SCENARIOS) -> list[Panel]:
    groups = {
        g["scenario"]: bars(g)
        for g in summary.get("groups", [])
        if g["mode"] == "closed" and g.get("path") == path and g["profile"] == profile
    }
    return [
        (title, LESS.get(s, f"{lookup(s).unit}s per second"), groups[s])
        for s, title in scenarios
        if groups.get(s)
    ]


def capacity_bars(cell: dict) -> list[tuple[str, float, str]]:
    """The highest offered rate each server sustained in a mix cell: a lower bound where the
    ladder or the load client ended first. A server below the first rung has no bar, only the
    bound."""
    out = []
    for server, s in sorted(cell["servers"].items(), key=lambda kv: (not kv[1]["censored"], kv[0])):
        if server in ("direct", *CONTROLS):
            continue
        rate = s["capacity_rate"]
        if rate is None:
            out.append((server, 0.0, "<" + rate_label(cell["rungs"][0])))
        else:
            out.append((server, rate, ("≥" if s["censored"] else "") + rate_label(rate)))
    return sorted(out, key=lambda b: -b[1])


def mix_panels(summary: dict, profile: str) -> list[Panel]:
    cells = {(c["path"], c["protocol"]): capacity_bars(c) for c in summary.get("mix", []) if c["profile"] == profile}
    return [
        (f"{title}, {where}", "page requests per second, sustained", cells[path, protocol])
        for path, where in PATHS
        for protocol, title in PROTOCOLS
        if cells.get((path, protocol))
    ]


def label_width(panels: list[Panel]) -> int:
    return max(LABEL, *(round(LETTER * len(server)) for _, _, rows in panels for server, _, _ in rows))


def draw(panel: Panel, x: float, y: float, width: float, c: dict, names: int = LABEL) -> list[str]:
    title, unit, rows = panel
    top = max(v for _, v, _ in rows) or 1.0
    x0 = x + names + 8
    span = width - names - 8 - VALUE
    out = [
        f'<text x="{x:g}" y="{y + 14:g}" font-size="14" font-weight="600" fill="{c["text"]}">{escape(title)}</text>',
        f'<text x="{x:g}" y="{y + 31:g}" font-size="11" fill="{c["muted"]}">{unit}</text>',
        f'<path d="M{x0 - 0.5:g} {y + HEAD - 2:g}V{y + HEAD + ROW * len(rows) - 2:g}" stroke="{c["axis"]}"/>',
    ]
    for i, (server, v, label) in enumerate(rows):
        own = server in OURS
        cy = y + HEAD + i * ROW + BAR / 2 + 1
        w = max(1.0, span * v / top)
        r = min(3.0, w)
        ink, weight = (c["text"], ' font-weight="600"') if own else (c["muted"], "")
        out += [
            f'<text x="{x + names:g}" y="{cy + 4:g}" font-size="11" text-anchor="end" fill="{ink}"{weight}>{escape(server)}</text>',
            f'<path d="M{x0:g} {cy - BAR / 2:g}h{w - r:.1f}a{r:g} {r:g} 0 0 1 {r:g} {r:g}v{BAR - 2 * r:g}'
            f'a{r:g} {r:g} 0 0 1 -{r:g} {r:g}h-{w - r:.1f}z" fill="{c["accent"] if own else c["other"]}"/>',
            f'<text x="{x0 + w + 5:.1f}" y="{cy + 4:g}" font-size="11" fill="{ink}"{weight}>{escape(label)}</text>',
        ]
    return out


def figure(panels: list[Panel], theme: str) -> str:
    c = THEMES[theme]
    width = (WIDTH - GUTTER * (COLUMNS - 1)) / COLUMNS
    names = label_width(panels)
    body, y = [], 4.0
    for i in range(0, len(panels), COLUMNS):
        line = panels[i : i + COLUMNS]
        for k, p in enumerate(line):
            body += draw(p, k * (width + GUTTER), y, width, c, names)
        y += HEAD + ROW * max(len(rows) for _, _, rows in line) + FOOT
    height = y - FOOT + 4
    return "\n".join(
        [
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {height:g}" width="{WIDTH}" '
            f'height="{height:g}" role="img" font-family="{FONT}">',
            "<title>upstreamer against other web servers and reverse proxies</title>",
            *body,
            "</svg>",
            "",
        ]
    )


def write(summary: dict, directory: Path, path: str = "lan", profile: str = "fleet") -> list[Path]:
    """Writes the figures that have a result to draw."""
    directory.mkdir(parents=True, exist_ok=True)
    files = []
    figures = (
        ("benchmarks", micro_panels(summary, path, profile)),
        ("more", micro_panels(summary, path, profile, MORE)),
        ("cache", micro_panels(summary, path, profile, CACHE)),
        ("forwards", micro_panels(summary, path, profile, FORWARDS)),
        ("page-load", mix_panels(summary, profile)),
    )
    for name, panels in figures:
        for theme in THEMES if panels else ():
            f = directory / f"{name}-{theme}.svg"
            f.write_text(figure(panels, theme))
            files.append(f)
    return files
