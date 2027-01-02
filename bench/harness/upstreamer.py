"""The one place that knows how to build, configure and launch upstreamer.

When upstreamer gains a new config format or protocols, change only this file:
CAPABILITIES, config(), _argv() and build().
"""

import json
import subprocess
import sys
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from . import topology as t
from .scenarios import (
    CLIENT_HEADER,
    GZIP_LEVEL,
    HEALTH_INTERVAL_S,
    HEALTH_PATH,
    LIMIT_CLIENT_RATE,
    LIMIT_CONST_RATE,
    METRICS_PATH,
    Feature,
    Forward,
)
from .servers import ALL, UDP_IDLE_S, UDP_IDLE_SHORT_S, Context, Server, trust_by_environment

NAME = "upstreamer"
ON_DISK = "upstreamer-disk"
COPY = "upstreamer-copy"
SLOWED = "upstreamer-slowed"
SLOWED_BY = 0.10
CONTROLS = (COPY, SLOWED)
OURS = frozenset({NAME, ON_DISK, *CONTROLS})

CAPABILITIES = ALL
CACHE_SIZE = "1GiB"
MAX_SESSIONS = 20_000
STORES_COMPRESSED = True
ENCODE = "an encode step with gzip before the proxy step; the cache keeps the compressed body beside the origin's"


def _site(name: str, port: int, routes: list[dict], ctx: Context, http3: bool | None = None) -> dict:
    """One virtual host on one address. TLS sites carry `localhost`, the SNI every client sends,
    so the certificate is chosen by name; `*` takes the Host headers that name the IP."""
    site = {
        "name": name,
        "hosts": ["*"],
        "listen": [f"{ctx.host}:{port}"],
        "routes": routes,
    }
    if http3 is not None:
        site["hosts"] = ["localhost", "*"]
        site["tls"] = {"cert": str(ctx.cert), "key": str(ctx.key), "redirectHttp": False, "http3": http3}
    return site


def _feature_routes(ctx: Context) -> list[dict]:
    """The proxy route of a feature scenario: a limit step, then the proxy step."""
    features = ctx.features
    origin = f"http://{ctx.origin_host}:{t.ORIGIN_PORT}"
    routes: list[dict] = []
    if Feature.LIMIT_CLIENT in features:
        key = None if Feature.TRUSTED in features else f"{{header.{CLIENT_HEADER}}}"
        limit = {"rate": f"{LIMIT_CLIENT_RATE}/s", "burst": LIMIT_CLIENT_RATE}
        routes.append({"limit": limit | ({"key": key} if key else {})})
    if Feature.LIMIT_CONST in features:
        routes.append({"limit": {"rate": f"{LIMIT_CONST_RATE}/s", "burst": LIMIT_CONST_RATE, "key": "all"}})
    proxy: dict | str = origin
    balance = {
        Feature.LB_ROUND_ROBIN: "roundRobin",
        Feature.LB_LEAST: "leastRequests",
        Feature.LB_HASH: {"hash": f"{{header.{CLIENT_HEADER}}}"},
    }
    for feature, policy in balance.items():
        if feature in features:
            proxy = {"to": [origin, f"http://{ctx.origin_host}:{t.ORIGIN_PORT2}"], "balance": policy}
    if Feature.CACHE in features:
        proxy = {"to": origin, "cache": True}
    if Feature.HEALTH in features:
        assert isinstance(proxy, dict), "health checks need a balanced proxy"
        proxy["health"] = {"active": {"path": HEALTH_PATH, "interval": f"{HEALTH_INTERVAL_S}s"}}
    if Feature.GZIP in features:
        routes.append({"encode": [{"gzip": ctx.gzip_level} if ctx.gzip_level else "gzip"]})
    routes.append({"proxy": proxy})
    return routes


def _forward(ctx: Context) -> dict:
    forward = {"name": "origin", "listen": [f"{ctx.host}:{t.H1_PORT}"], "to": f"{ctx.origin_host}:{t.ORIGIN_PORT}"}
    if ctx.forward is Forward.UDP:
        idle = UDP_IDLE_SHORT_S if ctx.scenario.arrivals else UDP_IDLE_S
        forward |= {"protocol": "udp", "maxSessions": MAX_SESSIONS, "timeouts": {"idle": f"{idle}s"}}
    return forward


def config(ctx: Context, on_disk: bool = False) -> dict:
    if ctx.forward:
        return {"version": 1, "workers": ctx.workers, "forwards": [_forward(ctx)]}
    features = ctx.features
    origin = "{origin_scheme}://{origin}".format(**ctx.values())
    proxy = _feature_routes(ctx) if features else [{"proxy": {"to": origin, "http2": True} if ctx.h2_origin else origin}]
    out = {
        "version": 1,
        "workers": ctx.workers,
        "sites": [
            _site("h1", t.H1_PORT, proxy, ctx),
            _site("tls", t.TLS_PORT, proxy, ctx, http3=True),
            _site("static", t.STATIC_PORT, [{"files": {"root": str(ctx.www)}}], ctx, http3=False),
        ],
    }
    if Feature.CACHE in features:
        out["cache"] = {"size": CACHE_SIZE} | ({"path": str(ctx.cache_dir)} if on_disk else {})
    if Feature.METRICS in features:
        out["sites"].append(
            _site("metrics", t.ADMIN_PORTS[0], [{"when": {"path": METRICS_PATH}, "metrics": {}}], ctx)
        )
    if Feature.ACCESS_LOG in features:
        out["sites"][0]["accessLog"] = ctx.values()["log"]
    if Feature.TRUSTED in features:
        out["trustedProxies"] = {"from": [f"{ctx.client_host}/32"], "header": "X-Forwarded-For"}
    return out


@dataclass(frozen=True)
class Build:
    binary: Path
    src: Path
    rev: str
    dirty: bool


_build: Build | None = None


def build(src: Path) -> Build:
    """Build upstreamer from a source tree with `nix build <tree>#default`: the flake's own
    derivation, so the tree's pinned toolchain (rust-toolchain.toml through fenix), its release
    profile, and the same binary the NixOS module deploys. Uncommitted edits to tracked files
    are part of the build and set `dirty`. The out-link `result-bench` in the tree is a garbage
    collector root, so an automatic collection cannot delete the binary while it is measured."""
    global _build
    src = src.resolve()
    out = subprocess.run(
        ["nix", "build", f"{src}#default", "--out-link", str(src / "result-bench"), "--print-out-paths"],
        cwd=src,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip().splitlines()[-1]
    rev = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=src, capture_output=True, text=True, check=False
    ).stdout.strip() or "unknown"
    dirty = bool(
        subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=no", "--", "src", "Cargo.toml", "Cargo.lock"],
            cwd=src,
            capture_output=True,
            text=True,
            check=False,
        ).stdout.strip()
    )
    _build = Build(Path(out) / "bin" / NAME, src, rev, dirty)
    return _build


def prebuilt(binary: Path) -> Build:
    """Run an upstreamer binary that was built elsewhere, such as in CI."""
    global _build
    binary = binary.resolve()
    _build = Build(binary, binary.parent, "prebuilt", False)
    return _build


def built() -> Build:
    if _build is None:
        raise RuntimeError("upstreamer.build() must run before upstreamer is launched")
    return _build


def _argv(ctx: Context, on_disk: bool = False) -> list[str]:
    ctx.config.write_text(json.dumps(config(ctx, on_disk), indent=2))
    return [str(built().binary), "run", "--config", str(ctx.config)]


def _argv_slowed(ctx: Context) -> list[str]:
    cpus = ",".join(map(str, t.parse_cpulist(ctx.cpus)))
    return [sys.executable, str(Path(__file__).with_name("burn.py")), f"{SLOWED_BY:g}", cpus, *_argv(ctx)]


def server() -> Server:
    return Server(
        name=NAME,
        tool=None,
        capabilities=CAPABILITIES,
        not_applicable={},
        features=frozenset(Feature),
        stores_compressed=STORES_COMPRESSED,
        template=None,
        argv=_argv,
        env=trust_by_environment,
        competitor=False,
        version_override="source build",
        tuning=(
            "nix build of the tree's flake package: pinned toolchain, release profile (fat LTO, one codegen unit, panic abort)",
            "workers = profile vCPUs, one pinned thread per vCPU of the proxy's affinity mask, SO_REUSEPORT listener per thread",
            "no access log; logs warnings and errors to stderr",
            "three sites on their own addresses: cleartext proxy, TLS proxy (HTTP/1.1, HTTP/2 and HTTP/3 with Alt-Svc), TLS static files",
            "tls with the given cert for SNI localhost; TLS 1.3 and 1.2 with rustls defaults; one session ticket per handshake; no HTTP->HTTPS redirect",
            "defaults kept: keep-alive 75 s, header timeout 10 s, 250 streams per HTTP/2 connection and 128 per HTTP/3 connection, pooled origin connections idle 2 m",
            "no response compression; static files from the static dir, no precompressed sidecars",
        ),
        feature_tuning=(
            "balanced cells: proxy.to lists both origin addresses with balance roundRobin, leastRequests or "
            "{hash = \"{header.X-Client}\"}; passive health and 1 retry at their defaults",
            f"health: active GET {HEALTH_PATH} every {HEALTH_INTERVAL_S}s",
            f"limits: a limit step before the proxy, {LIMIT_CLIENT_RATE}/s per {{header.X-Client}} key (or the "
            f"default {{remote_net}} key behind a trusted peer), or {LIMIT_CONST_RATE}/s on the constant key \"all\"; "
            "65536 buckets",
            f"metrics: a metrics step on its own loopback site, {METRICS_PATH} on the first admin port",
            f"cache: the top-level cache with size {CACHE_SIZE}, in memory, and cache = true on the proxy step",
            f"cache-gzip: {ENCODE}",
            "websocket: no setting; a proxy step passes an upgrade on by itself",
            f"gzip: the same encode step without the cache, at level {GZIP_LEVEL} (default 1)",
            "trusted: trustedProxies from the load generator's address (/32) with header X-Forwarded-For",
        ),
        access_log_tuning=("accessLog on the site, in the one format it has: a JSON object for each request",),
        origin_h2_tuning=("http2 = true on the proxy step",),
        origin_tls_tuning=("an https:// proxy target; upstreamer trusts what the system does, so the CA comes by SSL_CERT_FILE",),
        forward_tuning=(
            "one forward and no sites; TCP at its defaults",
            f"UDP: protocol udp, maxSessions {MAX_SESSIONS} (default 10000), timeouts.idle 60s (the default), 1s in udp-clients",
        ),
    )


def controls() -> list[Server]:
    def control(name: str, argv, how: str) -> Server:
        return Server(
            name=name,
            tool=None,
            capabilities=CAPABILITIES,
            not_applicable={},
            template=None,
            argv=argv,
            competitor=False,
            version_override="source build",
            control=True,
            tuning=(how,),
        )

    return [
        control(COPY, _argv, "the binary and the sites of upstreamer, a second time"),
        control(SLOWED, _argv_slowed, f"the binary and the sites of upstreamer, while another process takes {SLOWED_BY:.0%} of each of its CPUs"),
    ]


def server_on_disk() -> Server:
    return Server(
        name=ON_DISK,
        tool=None,
        capabilities=CAPABILITIES,
        not_applicable={},
        features=frozenset({Feature.CACHE, Feature.GZIP}),
        stores_compressed=STORES_COMPRESSED,
        template=None,
        argv=partial(_argv, on_disk=True),
        competitor=False,
        version_override="source build",
        cache_only=True,
        tuning=("the binary and the sites of upstreamer",),
        feature_tuning=(
            f"cache: the top-level cache with size {CACHE_SIZE} and path in the run's directory: bodies in files that "
            "are read through the page cache, keys and heads in memory (64 MiB, the default)",
            f"cache-gzip: {ENCODE}",
        ),
    )
