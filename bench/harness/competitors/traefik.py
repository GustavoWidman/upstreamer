from ..scenarios import (
    CLIENT_HEADER,
    HEALTH_INTERVAL_S,
    HEALTH_PATH,
    LIMIT_CLIENT_RATE,
    LIMIT_CONST_RATE,
    Feature,
    Forward,
)
from ..scenarios import Capability as C
from ..servers import ALL, NO_FILES, PLAIN, TEMPLATES, Context, Server, exe, render

F = Feature


def _argv(ctx: Context) -> list[str]:
    kind = f"-{ctx.forward}" if ctx.forward else "-features" if ctx.features - PLAIN else ""
    name = f"traefik-dynamic{kind}.yml"
    dynamic = (TEMPLATES / name).read_text()
    (ctx.run_dir / name).write_text(render(dynamic, SERVER.config_values(ctx)))
    return [exe("traefik"), f"--configFile={ctx.config}"]


def features(ctx: Context) -> dict[str, str]:
    f = ctx.features
    v = ctx.values()
    out = dict.fromkeys(
        ["forwarded", "entrypoints_extra", "static_extra", "router_extra", "lb_extra", "servers_extra", "middlewares"], ""
    )
    if f & {F.LB_ROUND_ROBIN, F.LB_LEAST}:
        out["servers_extra"] = f'          - url: "http://{v["origin2"]}"'
    lb = []
    if F.LB_LEAST in f:
        lb.append("        strategy: p2c")
    if F.HEALTH in f:
        lb.append(f"        healthCheck:\n          path: {HEALTH_PATH}\n          interval: {HEALTH_INTERVAL_S}s")
    out["lb_extra"] = "\n".join(lb)
    if F.TRUSTED in f:
        out["forwarded"] = f'    forwardedHeaders:\n      trustedIPs: ["{v["client_host"]}/32"]'
    criterion = None
    if F.LIMIT_CLIENT in f:
        rate = LIMIT_CLIENT_RATE
        criterion = "ipStrategy:\n            depth: 1" if F.TRUSTED in f else f"requestHeaderName: {CLIENT_HEADER}"
    if F.LIMIT_CONST in f:
        rate, criterion = LIMIT_CONST_RATE, "requestHost: true"
    if criterion:
        out["router_extra"] = "      middlewares: [limit]"
        out["middlewares"] = (
            f"  middlewares:\n    limit:\n      rateLimit:\n        average: {rate}\n        period: 1s\n"
            f"        burst: {rate}\n        sourceCriterion:\n          {criterion}"
        )
    if F.GZIP in f:
        out["router_extra"] = "      middlewares: [gzip]"
        out["middlewares"] = "  middlewares:\n    gzip:\n      compress:\n        encodings: [gzip]"
    if F.METRICS in f:
        out["entrypoints_extra"] = f'  metrics:\n    address: "{v["host"]}:{v["admin_port"]}"'
        out["static_extra"] = "metrics:\n  prometheus:\n    entryPoint: metrics"
    return out


SERVER = Server(
    name="traefik",
    tool="traefik",
    capabilities=ALL - {C.STATIC},
    not_applicable={C.STATIC: NO_FILES},
    template="traefik.yml",
    argv=_argv,
    env=lambda ctx: {"GOMAXPROCS": str(ctx.workers)},
    features=frozenset(Feature) - {F.LB_HASH, F.CACHE},
    access_log="\naccessLog:\n  filePath: {{log}}\n  bufferingSize: 1000\n",
    access_log_tuning=("accessLog in the common format (the default) with bufferingSize 1000 lines (default 0: a write for each request)",),
    feature_na={
        F.LB_HASH: "no hash of a request header among its load-balancing strategies (wrr, p2c, leasttime, hrw on the client IP)",
        F.CACHE: "its HTTP cache middleware is part of Traefik Hub, not of the open source build",
    },
    feature_template="traefik-features.yml",
    feature_values=features,
    origin_values=lambda ctx: {
        "origin_tls": '  rootCAs: ["{{origin_ca}}"]\n' if ctx.tls_origin else "",
    }
    | ({"origin_scheme": "h2c"} if ctx.h2_origin else {}),
    origin_tls_tuning=("an https:// server URL in the service's loadBalancer; rootCAs in serversTransport",),
    forward_templates={Forward.TCP: "traefik-tcp.yml", Forward.UDP: "traefik-udp.yml"},
    forward_tuning=(
        "TCP: a router with HostSNI(`*`) on an entryPoint of its own",
        "UDP: a router on a /udp entryPoint, udp.timeout 60s (default 3s), 1s in udp-clients",
    ),
    origin_h2_tuning=("an h2c:// server URL in the service's loadBalancer",),
    feature_tuning=(
        "balanced cells: both origin addresses in the service's loadBalancer, strategy wrr (default) or p2c "
        "(two random choices, fewer in flight: the least-requests policy); passive health check at its default (off)",
        f"health: loadBalancer.healthCheck path {HEALTH_PATH}, interval {HEALTH_INTERVAL_S}s",
        "limits: the rateLimit middleware with average and burst equal to the rate, period 1s, sourceCriterion "
        "requestHeaderName X-Client (or ipStrategy depth 1 behind a trusted peer), or requestHost for one bucket",
        "metrics: metrics.prometheus on a loopback entryPoint, /metrics",
        "websocket: no setting; a router passes an upgrade on by itself",
        "gzip: the compress middleware with encodings gzip, which has no level to set",
        "trusted: entryPoints forwardedHeaders.trustedIPs <the load generator's address>/32",
    ),
    tuning=(
        "GOMAXPROCS = profile vCPUs",
        "no accessLog, api, metrics or ping; log level WARN; version check and usage reporting off",
        "entryPoint idleTimeout 75s; readTimeout and keepAliveMaxRequests at defaults (60s, unlimited)",
        "serversTransport maxIdleConnsPerHost 256, 10,000 in h1-tls-10k (default 200)",
        "TLS option minVersion VersionTLS13; default cipher suites and ALPN h2, http/1.1",
        "default store defaultCertificate, served when no SNI matches",
        "http3 on the TLS entryPoint; Alt-Svc advertised by default",
        "file provider with watch off",
    ),
    sources=(
        "https://doc.traefik.io/traefik/reference/routing-configuration/http/load-balancing/service/",
        "https://doc.traefik.io/traefik/reference/routing-configuration/http/middlewares/ratelimit/",
        "https://doc.traefik.io/traefik/reference/install-configuration/observability/metrics/",
        "https://doc.traefik.io/traefik/reference/install-configuration/entrypoints/",
        "https://doc.traefik.io/traefik/reference/install-configuration/observability/logs-and-accesslogs/",
        "https://doc.traefik.io/traefik/reference/routing-configuration/http/load-balancing/serverstransport/",
        "https://doc.traefik.io/traefik/reference/routing-configuration/http/tls/tls-options/",
        "https://doc.traefik.io/traefik/reference/routing-configuration/http/tls/tls-certificates/",
        "https://doc.traefik.io/traefik/reference/install-configuration/providers/others/file/",
        "https://doc.traefik.io/traefik/reference/routing-configuration/tcp/service/",
        "https://doc.traefik.io/traefik/reference/routing-configuration/udp/service/",
        "https://pkg.go.dev/runtime#hdr-Environment_Variables",
    ),
)
