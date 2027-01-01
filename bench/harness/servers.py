"""Every server the harness can run, with what it supports and how it starts.

Configs live in bench/servers/ as templates; `{{name}}` placeholders are filled
from `Context.values()`. A capability a server lacks maps to the
reason it is n/a, which the report prints.
"""

import importlib
import pkgutil
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from . import topology as t
from .scenarios import METRICS_PATH, ORIGIN_IDLE, Feature, Forward, Scenario
from .scenarios import Capability as C
from .tools import tool

# How long a UDP session outlives its last datagram. Clients that never come back would fill the
# proxies' tables and local ports at the usual minute.
UDP_IDLE_S = 60
UDP_IDLE_SHORT_S = 1

ACCESS_LOG = "access.log"
# What a config needs besides its usual text to write that log. It leaves the rest as it is.
PLAIN = frozenset({Feature.ACCESS_LOG})

TEMPLATES = Path(__file__).resolve().parent.parent / "servers"
# The CA of the origin's certificate, next to the proxy's own, and a name the certificate is for.
ORIGIN_CA = "origin-ca.pem"
ORIGIN_NAME = "origin.bench.test"


@dataclass(frozen=True)
class Context:
    """Everything a config template or a command line may refer to."""

    run_dir: Path
    config: Path
    workers: int
    cpus: str
    cert: Path
    key: Path
    cert_and_key: Path
    www: Path
    pkg: Path
    scenario: Scenario | None = None
    host: str = t.HOST
    origin_host: str = t.HOST
    client_host: str = t.HOST

    @property
    def cache_dir(self) -> Path:
        """Where a server that keeps its cache in files keeps them: read through the page cache,
        and deleted when the server stops."""
        return self.run_dir / "cache"

    @property
    def log_dir(self) -> Path:
        """Where a server writes its access log, deleted when the server stops."""
        return self.run_dir / "access"

    @property
    def scratch(self) -> Path | None:
        """The directory the scenario has the server fill."""
        if self.scenario and self.scenario.cached:
            return self.cache_dir
        return self.log_dir if self.scenario and self.scenario.logged else None

    @property
    def features(self) -> frozenset[Feature]:
        return self.scenario.features if self.scenario else frozenset()

    @property
    def gzip_level(self) -> int | None:
        return self.scenario.gzip_level if self.scenario else None

    @property
    def h2_origin(self) -> bool:
        return self.scenario is not None and self.scenario.h2_origin

    @property
    def tls_origin(self) -> bool:
        return self.scenario is not None and self.scenario.origin_tls

    @property
    def origin_idle(self) -> int:
        """How many idle origin connections a server that has a limit is told to keep."""
        return self.scenario.connections if self.scenario and self.scenario.crowded else ORIGIN_IDLE

    @property
    def origin_ca(self) -> Path:
        """The certificate of the CA that signed the origin's."""
        return self.cert.with_name(ORIGIN_CA)

    @property
    def forward(self) -> Forward | None:
        return self.scenario.forward if self.scenario else None

    def values(self) -> dict[str, str]:
        origin_port = t.ORIGIN_TLS_PORT if self.tls_origin else t.ORIGIN_PORT
        return {
            "host": self.host,
            "client_host": self.client_host,
            "origin_host": self.origin_host,
            "origin_port": str(origin_port),
            "origin": f"{self.origin_host}:{origin_port}",
            "origin_scheme": "https" if self.tls_origin else "http",
            "origin_ca": str(self.origin_ca),
            "origin_name": ORIGIN_NAME,
            "origin_idle": str(self.origin_idle),
            "origin_port2": str(t.ORIGIN_PORT2),
            "origin2": f"{self.origin_host}:{t.ORIGIN_PORT2}",
            "h1_port": str(t.H1_PORT),
            "tls_port": str(t.TLS_PORT),
            "static_port": str(t.STATIC_PORT),
            "admin_port": str(t.ADMIN_PORTS[0]),
            "admin_port2": str(t.ADMIN_PORTS[1]),
            "workers": str(self.workers),
            "cpus": self.cpus,
            "cert": str(self.cert),
            "key": str(self.key),
            "cert_and_key": str(self.cert_and_key),
            "www": str(self.www),
            "run_dir": str(self.run_dir),
            "cache_dir": str(self.cache_dir),
            "log": str(self.log_dir / ACCESS_LOG),
            "config": str(self.config),
            "pkg": str(self.pkg),
            "idle_s": str(UDP_IDLE_SHORT_S if self.scenario and self.scenario.arrivals else UDP_IDLE_S),
        }


def render(text: str, values: dict[str, str]) -> str:
    def sub(m: re.Match) -> str:
        if m.group(1) not in values:
            raise KeyError(f"template placeholder {{{{{m.group(1)}}}}} has no value")
        return values[m.group(1)]

    return re.sub(r"\{\{(\w+)\}\}", sub, text)


@dataclass(frozen=True)
class Server:
    name: str
    tool: str | None
    capabilities: frozenset[C]
    not_applicable: dict[C, str]
    template: str | None
    argv: Callable[[Context], list[str]]
    env: Callable[[Context], dict[str, str]] = lambda ctx: {}
    tuning: tuple[str, ...] = ()
    sources: tuple[str, ...] = ()
    port_override: int | None = None
    competitor: bool = True
    launches: bool = True
    version_override: str | None = None
    meta: dict = field(default_factory=dict)
    features: frozenset[Feature] = frozenset()
    feature_na: dict[Feature, str] = field(default_factory=dict)
    scenario_na: dict[str, str] = field(default_factory=dict)
    feature_template: str | None = None
    feature_values: Callable[[Context], dict[str, str]] = lambda ctx: {}
    feature_tuning: tuple[str, ...] = ()
    access_log: str = ""
    no_access_log: str = ""
    access_log_tuning: tuple[str, ...] = ()
    origin_values: Callable[[Context], dict[str, str]] = lambda ctx: {}
    origin_h2_tuning: tuple[str, ...] = ()
    origin_tls_tuning: tuple[str, ...] = ()
    forward_templates: dict[Forward, str] = field(default_factory=dict)
    forward_values: Callable[[Context], dict[str, str]] = lambda ctx: {}
    forward_tuning: tuple[str, ...] = ()
    metrics_path: str = METRICS_PATH
    experimental: dict[Feature | C, str] = field(default_factory=dict)
    cache_tool: str | None = None
    stores_compressed: bool | None = None
    cache_only: bool = False
    control: bool = False

    @property
    def version(self) -> str:
        if self.version_override:
            return self.version_override
        return tool(self.tool).version if self.tool else "-"

    def version_for(self, scenario: Scenario) -> str:
        return tool(self.cache_tool).version if scenario.cached and self.cache_tool else self.version

    def supports(self, capability: C) -> bool:
        return capability in self.capabilities

    def proxies(self, capability: C) -> bool:
        """Whether it runs loads that all reach the origin over the capability's protocol."""
        return self.supports(capability) and not self.cache_only

    @property
    def caches_only(self) -> bool:
        """Whether it has a config for what a cache, a compressor or a tunnel does, and for none of the
        features that balance, limit or count requests."""
        return self.features <= {Feature.CACHE, Feature.GZIP, Feature.WEBSOCKET} | PLAIN

    def runs(self, scenario: Scenario) -> bool:
        return self.not_applicable_reason(scenario) is None

    def not_applicable_reason(self, scenario: Scenario) -> str | None:
        if self.control:
            return CONTROL
        if self.cache_only and not scenario.cached:
            return CACHE_ONLY
        if scenario.cached and Feature.CACHE not in self.features:
            return self.feature_na.get(Feature.CACHE, "no cache configuration")
        if scenario.name in self.scenario_na:
            return self.scenario_na[scenario.name]
        for capability in scenario.requires:
            if not self.supports(capability):
                return self.not_applicable.get(capability, "not supported")
        missing = sorted(scenario.features - self.features)
        if missing and not scenario.cached and self.caches_only and not set(missing) <= set(self.feature_na):
            return NO_FEATURES
        if missing:
            return "; ".join(f"{f}: {self.feature_na.get(f, 'not supported')}" for f in missing)
        return None

    def experimental_reason(self, scenario: Scenario) -> str | None:
        parts = [*sorted(scenario.features), *scenario.requires]
        return "; ".join(self.experimental[p] for p in parts if p in self.experimental) or None

    def template_for(self, scenario: Scenario | None) -> str | None:
        if scenario and scenario.forward:
            return self.forward_templates.get(scenario.forward)
        return self.feature_template if scenario and scenario.features - PLAIN else self.template

    def config_values(self, ctx: Context) -> dict[str, str]:
        if ctx.forward:
            return ctx.values() | self.forward_values(ctx)
        values = ctx.values()
        values |= {name: render(value, values) for name, value in self.origin_values(ctx).items()}
        logged = Feature.ACCESS_LOG in ctx.features
        values["access_log"] = render(self.access_log, values) if logged else self.no_access_log
        if ctx.features - PLAIN:
            values |= self.feature_values(ctx)
        return values

    def write_config(self, ctx: Context) -> None:
        template = self.template_for(ctx.scenario)
        if template:
            text = (TEMPLATES / template).read_text()
            ctx.config.write_text(render(text, self.config_values(ctx)))


def trust_by_environment(ctx: Context) -> dict[str, str]:
    """The CA of the origin's certificate for a proxy that trusts what the system does."""
    return {"SSL_CERT_FILE": str(ctx.origin_ca)} if ctx.tls_origin else {}


def exe(name: str, binary: str | None = None) -> str:
    return tool(name).exe(binary)


ALL = frozenset(C)
FORWARDS = frozenset({C.TCP_FORWARD, C.UDP_FORWARD})
NO_FILES = "proxy only; has no static file server"
CACHE_ONLY = "a cache; runs the cache scenarios only"
NO_FORWARDS = "forwards HTTP only, no plain TCP or UDP"
CONTROL = "a control of the page loads; runs those only"
NO_FEATURES = "feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik"

DIRECT = Server(
    name="direct",
    tool="origin",
    capabilities=frozenset({C.H1}) | FORWARDS,
    not_applicable={c: "the load has the origin's address without TLS" for c in ALL - FORWARDS - {C.H1, C.H2_ORIGIN, C.TLS_ORIGIN}}
    | dict.fromkeys((C.H2_ORIGIN, C.TLS_ORIGIN), "no proxy stands between the client and the origin"),
    template=None,
    feature_na={Feature.CACHE: "the origin has no cache in front of it"},
    scenario_na={"udp-clients": "it measures the proxy's CPU time, and there is none"}
    | dict.fromkeys(("idle-tcp", "idle-udp"), "it measures the proxy's memory, and there is none"),
    argv=lambda ctx: [],
    port_override=t.ORIGIN_PORT,
    competitor=False,
    launches=False,
)

def competitors() -> list[Server]:
    from . import competitors as pkg

    found = []
    for mod in sorted(pkgutil.iter_modules(pkg.__path__), key=lambda m: m.name):
        found.append(importlib.import_module(f"{pkg.__name__}.{mod.name}").SERVER)
    return found


def registry() -> dict[str, Server]:
    from . import upstreamer

    servers = {s.name: s for s in competitors()}
    servers[upstreamer.NAME] = upstreamer.server()
    servers[upstreamer.ON_DISK] = upstreamer.server_on_disk()
    servers |= {s.name: s for s in upstreamer.controls()}
    servers[DIRECT.name] = DIRECT
    return servers
