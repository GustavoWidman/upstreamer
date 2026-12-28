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
from .scenarios import METRICS_PATH, Feature, Scenario
from .scenarios import Capability as C
from .tools import tool

TEMPLATES = Path(__file__).resolve().parent.parent / "servers"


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
    # The run's scenario; a scenario with features renders the server's feature template.
    scenario: Scenario | None = None
    # The proxy's listening address, the origin's address, and the address client requests
    # arrive from (the trusted peer of the scenarios behind a trusted proxy). All three are
    # 127.0.0.1 on loopback; the network module gives each its own on a namespaced path.
    host: str = t.HOST
    origin_host: str = t.HOST
    client_host: str = t.HOST

    @property
    def cache_dir(self) -> Path:
        """Where a server that keeps its cache in files keeps them: read through the page cache,
        and deleted when the server stops."""
        return self.run_dir / "cache"

    @property
    def features(self) -> frozenset[Feature]:
        return self.scenario.features if self.scenario else frozenset()

    def values(self) -> dict[str, str]:
        return {
            "host": self.host,
            "client_host": self.client_host,
            "origin_host": self.origin_host,
            "origin_port": str(t.ORIGIN_PORT),
            "origin": f"{self.origin_host}:{t.ORIGIN_PORT}",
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
            "config": str(self.config),
            "pkg": str(self.pkg),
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
    # Features this server has an equivalent of, the reason for each it lacks, and the
    # template (with `feature_values` filling its feature placeholders) for a scenario that
    # turns any on. A scenario without features always renders `template`, byte for byte.
    features: frozenset[Feature] = frozenset()
    feature_na: dict[Feature, str] = field(default_factory=dict)
    # The reason for each scenario only this server lacks, by scenario name.
    scenario_na: dict[str, str] = field(default_factory=dict)
    feature_template: str | None = None
    feature_values: Callable[[Context], dict[str, str]] = lambda ctx: {}
    feature_tuning: tuple[str, ...] = ()
    metrics_path: str = METRICS_PATH
    # Features and protocols whose implementation the vendor calls unfinished, with what it says;
    # the report marks the cells.
    experimental: dict[Feature | C, str] = field(default_factory=dict)
    # The program that runs the cache scenarios, where the usual one has no cache built in.
    cache_tool: str | None = None
    # Whether its cache keeps the compressed body, so that a hit costs no compression, or keeps the
    # origin's and compresses each hit; None for a server that does not compress what it caches.
    stores_compressed: bool | None = None
    # A cache rather than a general proxy: it runs the cache scenarios and nothing else.
    cache_only: bool = False
    # A control of the page loads: it runs those and nothing else, and only when named.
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
        """Whether it has a config for the cache scenarios and for no other feature."""
        return self.features <= {Feature.CACHE, Feature.GZIP}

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
        if not self.supports(scenario.requires):
            return self.not_applicable.get(scenario.requires, "not supported")
        missing = sorted(scenario.features - self.features)
        if missing and not scenario.cached and self.caches_only:
            return NO_FEATURES
        if missing:
            return "; ".join(f"{f}: {self.feature_na.get(f, 'not supported')}" for f in missing)
        return None

    def experimental_reason(self, scenario: Scenario) -> str | None:
        parts = [*sorted(scenario.features), scenario.requires]
        return "; ".join(self.experimental[p] for p in parts if p in self.experimental) or None

    def template_for(self, ctx: Context) -> str | None:
        return self.feature_template if ctx.features else self.template

    def config_values(self, ctx: Context) -> dict[str, str]:
        values = ctx.values()
        if ctx.features:
            values |= self.feature_values(ctx)
        return values

    def write_config(self, ctx: Context) -> None:
        template = self.template_for(ctx)
        if template:
            text = (TEMPLATES / template).read_text()
            ctx.config.write_text(render(text, self.config_values(ctx)))


def exe(name: str, binary: str | None = None) -> str:
    return tool(name).exe(binary)


ALL = frozenset(C)
NO_FILES = "proxy only; has no static file server"
CACHE_ONLY = "a cache; runs the cache scenarios only"
CONTROL = "a control of the page loads; runs those only"
NO_FEATURES = "feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik"

DIRECT = Server(
    name="direct",
    tool="origin",
    capabilities=frozenset({C.H1}),
    not_applicable={c: "the origin speaks cleartext HTTP/1.1 only" for c in ALL - {C.H1}},
    template=None,
    feature_na={Feature.CACHE: "the origin has no cache in front of it"},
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
