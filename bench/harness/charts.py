"""SVG charts of a run's closed-loop results (`bench report --charts DIR`).

One figure, small multiples: a panel per scenario, a bar per server, upstreamer's in the accent
color and every other server's in gray. Bars start at zero and each panel has a scale of its own.
Every server with a result is drawn, whoever wins. GitHub shows an image without its page's
styles, so each figure is written twice, for a light and a dark page.
"""

from html import escape
from pathlib import Path

PANELS = (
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
COLUMNS = 3
WIDTH = 900
GUTTER = 28
LABEL = 66  # right edge of the server names
VALUE = 58  # room for the value beside the longest bar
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


def bars(group: dict) -> list[tuple[str, float, str]]:
    """(server, value, label) of every server that has a result, the best first."""
    memory = group["scenario"] == "idle-tls"
    out = []
    for server, s in group["servers"].items():
        v = s.get("median")
        if server == "direct" or v is None:
            continue
        if memory:
            v /= 2**20
            label = f"{v:,.0f} MiB"
        else:
            # The load generator gave out before the server did: the number is a lower bound.
            label = ("≥" if s.get("fallback") == "loadgen_bound" else "") + number(v)
        out.append((server, v, label))
    return sorted(out, key=lambda b: b[1], reverse=not memory)


def panel(title: str, group: dict, x: float, y: float, width: float, c: dict) -> list[str]:
    rows = bars(group)
    top = max(v for _, v, _ in rows)
    unit = "memory, less is better" if group["scenario"] == "idle-tls" else "requests per second"
    x0 = x + LABEL + 8
    span = width - LABEL - 8 - VALUE
    out = [
        f'<text x="{x:g}" y="{y + 14:g}" font-size="14" font-weight="600" fill="{c["text"]}">{escape(title)}</text>',
        f'<text x="{x:g}" y="{y + 31:g}" font-size="11" fill="{c["muted"]}">{unit}</text>',
        f'<path d="M{x0 - 0.5:g} {y + HEAD - 2:g}V{y + HEAD + ROW * len(rows) - 2:g}" stroke="{c["axis"]}"/>',
    ]
    for i, (server, v, label) in enumerate(rows):
        own = server == "upstreamer"
        cy = y + HEAD + i * ROW + BAR / 2 + 1
        w = max(1.0, span * v / top)
        r = min(3.0, w)
        ink, weight = (c["text"], ' font-weight="600"') if own else (c["muted"], "")
        out += [
            f'<text x="{x + LABEL:g}" y="{cy + 4:g}" font-size="11" text-anchor="end" fill="{ink}"{weight}>{escape(server)}</text>',
            f'<path d="M{x0:g} {cy - BAR / 2:g}h{w - r:.1f}a{r:g} {r:g} 0 0 1 {r:g} {r:g}v{BAR - 2 * r:g}'
            f'a{r:g} {r:g} 0 0 1 -{r:g} {r:g}h-{w - r:.1f}z" fill="{c["accent"] if own else c["other"]}"/>',
            f'<text x="{x0 + w + 5:.1f}" y="{cy + 4:g}" font-size="11" fill="{ink}"{weight}>{escape(label)}</text>',
        ]
    return out


def figure(summary: dict, path: str, profile: str, theme: str) -> str:
    c = THEMES[theme]
    groups = {
        g["scenario"]: g
        for g in summary["groups"]
        if g["mode"] == "closed" and g.get("path") == path and g["profile"] == profile and bars(g)
    }
    shown = [(title, groups[s]) for s, title in PANELS if s in groups]
    width = (WIDTH - GUTTER * (COLUMNS - 1)) / COLUMNS
    body, y = [], 4.0
    for i in range(0, len(shown), COLUMNS):
        line = shown[i : i + COLUMNS]
        for k, (title, g) in enumerate(line):
            body += panel(title, g, k * (width + GUTTER), y, width, c)
        y += HEAD + ROW * max(len(bars(g)) for _, g in line) + FOOT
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
    directory.mkdir(parents=True, exist_ok=True)
    files = []
    for theme in THEMES:
        f = directory / f"benchmarks-{theme}.svg"
        f.write_text(figure(summary, path, profile, theme))
        files.append(f)
    return files
