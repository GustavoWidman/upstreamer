from ..scenarios import CLIENT_HEADER, GZIP_LEVEL, HEALTH_INTERVAL_S, HEALTH_PATH, METRICS_PATH, Feature
from ..servers import ALL, FORWARDS, Context, Server, exe

F = Feature
CACHE_BUILD = "caddy-cache"
NO_LIMIT = "rate limiting is the third-party caddy-ratelimit module, not in the pinned build"


def program(ctx: Context) -> str:
    """The build with the cache plugin where the scenario needs it, the vendor's own elsewhere."""
    return CACHE_BUILD if F.CACHE in ctx.features else "caddy"


def features(ctx: Context) -> dict[str, str]:
    f = ctx.features
    v = ctx.values()
    upstreams = [v["origin"]]
    glob, servers, handlers, proxy, sites = [], [], [], [], []
    if f & {F.LB_ROUND_ROBIN, F.LB_LEAST, F.LB_HASH}:
        upstreams.append(v["origin2"])
    if F.LB_ROUND_ROBIN in f:
        proxy.append("\t\tlb_policy round_robin")
    if F.LB_LEAST in f:
        proxy.append("\t\tlb_policy least_conn")
    if F.LB_HASH in f:
        proxy.append(f"\t\tlb_policy header {CLIENT_HEADER}")
    if F.HEALTH in f:
        proxy += [f"\t\thealth_uri {HEALTH_PATH}", f"\t\thealth_interval {HEALTH_INTERVAL_S}s"]
    if F.TRUSTED in f:
        servers += [f"\t\ttrusted_proxies static {v['client_host']}/32", "\t\tclient_ip_headers X-Forwarded-For"]
    if F.CACHE in f:
        glob.append("\tcache {\n\t\tttl 1h\n\t\totter {\n\t\t\tconfiguration {\n\t\t\t\tsize 65536\n\t\t\t}\n\t\t}\n\t}")
        handlers.append("\tcache")
    if F.GZIP in f:
        handlers.append(f"\tencode {{\n\t\tgzip {ctx.gzip_level}\n\t}}" if ctx.gzip_level else "\tencode gzip")
    if F.METRICS in f:
        glob.append("\tmetrics")
        sites.append(f"\nhttp://:{v['admin_port']} {{\n\tbind {v['host']}\n\tmetrics {METRICS_PATH}\n}}")
    return {
        "upstreams": " ".join(upstreams),
        "global_extra": "\n".join(glob),
        "servers_extra": "\n".join(servers),
        "handlers_extra": "\n".join(handlers),
        "proxy_extra": "\n".join(proxy),
        "sites_extra": "\n".join(sites),
    }


SERVER = Server(
    name="caddy",
    tool="caddy",
    capabilities=ALL - FORWARDS,
    not_applicable=dict.fromkeys(FORWARDS, "forwards TCP and UDP only with a third-party plugin, caddy-l4"),
    template="Caddyfile",
    cache_tool=CACHE_BUILD,
    argv=lambda ctx: [exe(program(ctx), "caddy"), "run", "--config", str(ctx.config), "--adapter", "caddyfile"],
    env=lambda ctx: {
        "GOMAXPROCS": str(ctx.workers),
        "XDG_CONFIG_HOME": str(ctx.run_dir),
        "XDG_DATA_HOME": str(ctx.run_dir),
    },
    features=frozenset({F.LB_ROUND_ROBIN, F.LB_LEAST, F.LB_HASH, F.HEALTH, F.METRICS, F.TRUSTED, F.CACHE, F.GZIP, F.ACCESS_LOG, F.WEBSOCKET}),
    access_log="\n\tlog {\n\t\toutput file {{log}} {\n\t\t\troll_disabled\n\t\t}\n\t}",
    access_log_tuning=("log with output file in its JSON format (the default); roll_disabled, so the file stays one",),
    feature_na={F.LIMIT_CLIENT: NO_LIMIT, F.LIMIT_CONST: NO_LIMIT},
    feature_template="Caddyfile-features",
    feature_values=features,
    origin_values=lambda ctx: {
        "origin_versions": "h2c" if ctx.h2_origin else "1.1",
        "origin_tls": "\t\t\ttls_trust_pool file {{origin_ca}}\n\t\t\ttls_server_name {{origin_name}}\n" if ctx.tls_origin else "",
    },
    origin_tls_tuning=("tls_trust_pool file and tls_server_name in the http transport, versions 1.1 as without TLS",),
    origin_h2_tuning=("reverse_proxy transport http versions h2c, the rest of the transport as for HTTP/1.1",),
    stores_compressed=True,
    feature_tuning=(
        "cache: caddy has no cache of its own; the cache scenarios run a build of the same version with the Caddy project's "
        "cache-handler plugin (Souin) and its otter storage, an in-memory cache, and no other scenario does",
        "cache: otter size 65536 entries (default 10000, not more than cache-h1-many's objects); ttl 1h, equal to the origin's max-age",
        "websocket: no setting; reverse_proxy passes an upgrade on by itself",
        f"gzip: encode with gzip at level {GZIP_LEVEL}",
        "cache-gzip: encode gzip at its default level. The plugin orders its cache directive before encode, so the cache is "
        "the outer of the two and stores the compressed body, by the Vary: Accept-Encoding that encode adds",
        "balanced cells: both origin addresses in reverse_proxy with lb_policy round_robin, least_conn, "
        "or header X-Client (rendezvous hashing); passive health at its default (off)",
        f"health: health_uri {HEALTH_PATH}, health_interval {HEALTH_INTERVAL_S}s",
        f"metrics: the global metrics option (HTTP request metrics) and the metrics handler at {METRICS_PATH} "
        "on a loopback site (the admin API stays off)",
        "trusted: servers trusted_proxies static <the load generator's address>/32 with client_ip_headers X-Forwarded-For",
    ),
    tuning=(
        "GOMAXPROCS = profile vCPUs",
        "admin off, persist_config off; storage and XDG dirs in the run dir",
        "no access log; runtime log level WARN",
        "auto_https disable_redirects: no HTTP->HTTPS redirect and no listener on port 80",
        "tls with the given cert, protocols tls1.3; default ciphers and session tickets",
        "server idle timeout 75s; default protocols h1 h2 h3 with Alt-Svc sent by default",
        "reverse_proxy transport http versions 1.1, keepalive 75s, keepalive_idle_conns(_per_host) 256, 10,000 in h1-tls-10k (default per host is 32)",
        "bodies stream: request_buffers and response_buffers left at 0",
        "static: file_server rooted at the static dir",
    ),
    sources=(
        "https://github.com/caddyserver/cache-handler",
        "https://docs.souin.io/docs/storages/otter/",
        "https://caddyserver.com/docs/caddyfile/directives/encode",
        "https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#load-balancing",
        "https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#active-health-checks",
        "https://caddyserver.com/docs/caddyfile/directives/metrics",
        "https://caddyserver.com/docs/caddyfile/options#metrics",
        "https://caddyserver.com/docs/caddyfile/options#trusted-proxies",
        "https://caddyserver.com/docs/caddyfile/options",
        "https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#the-http-transport",
        "https://caddyserver.com/docs/caddyfile/directives/tls",
        "https://caddyserver.com/docs/automatic-https#activation",
        "https://caddyserver.com/docs/caddyfile/directives/file_server",
        "https://caddyserver.com/docs/conventions#data-directory",
        "https://pkg.go.dev/runtime#hdr-Environment_Variables",
    ),
)
