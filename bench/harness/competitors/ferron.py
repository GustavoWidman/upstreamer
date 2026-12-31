from ..scenarios import Capability as C
from ..scenarios import Feature
from ..servers import ALL, FORWARDS, NO_FORWARDS, Context, Server, exe, trust_by_environment


def features(ctx: Context) -> dict[str, str]:
    cached = Feature.CACHE in ctx.features
    gzip = "dynamic_compressed" if Feature.GZIP in ctx.features else ""
    return {
        "cache_size": "    cache_max_entries 65536\n" if cached else "",
        "steps": ("    cache\n" if cached else "") + f"    {gzip}\n",
    }


SERVER = Server(
    name="ferron",
    tool="ferron",
    capabilities=ALL - FORWARDS - {C.H3},
    not_applicable={
        C.H3: "ferron 2.8.1 sends STOP_SENDING (code 0) on every HTTP/3 request stream; h2load counts each request as failed",
    }
    | dict.fromkeys(FORWARDS, NO_FORWARDS),
    template="ferron.kdl",
    features=frozenset({Feature.CACHE, Feature.GZIP, Feature.ACCESS_LOG, Feature.WEBSOCKET}),
    access_log='\n    log "{{log}}"',
    access_log_tuning=("log with its default format, combined",),
    feature_template="ferron-features.kdl",
    feature_values=features,
    stores_compressed=True,
    origin_values=lambda ctx: {"origin_protocol": "\n    proxy_http2_only" if ctx.h2_origin else ""},
    origin_h2_tuning=("proxy_http2_only on both proxy sites: HTTP/2 with prior knowledge to an http:// backend",),
    feature_tuning=(
        "cache: the built-in in-memory cache on both proxy sites; cache_max_entries 65536 (default 1024, fewer than "
        "cache-h1-many's objects); cache_max_response_size at its 2 MiB default",
        "websocket: no setting; proxy passes an upgrade on by itself",
        "gzip: dynamic_compressed, which has no level to set",
        "cache-gzip: dynamic_compressed on both proxy sites, which has no level to set. The cache module comes before the "
        "compression in ferron's order of modules, so it stores the compressed body, by its Vary: Accept-Encoding",
    ),
    env=trust_by_environment,
    origin_tls_tuning=("an https:// backend; ferron trusts what the system does, so the CA comes by SSL_CERT_FILE",),
    argv=lambda ctx: [exe("ferron"), "--config", str(ctx.config)],
    tuning=(
        "one request handler thread per CPU in the affinity mask (available_parallelism honours taskset); ferron has no thread directive",
        "no access log (default); error log to stderr",
        "protocols h1 h2 h3; Alt-Svc is sent by default when h3 is on",
        "upstream: proxy_keepalive on, HTTP/1.1, idle_timeout 60 s, proxy_concurrent_conns 16384, no per-backend limit (all defaults)",
        "buffer_request and buffer_response off (default): bodies stream",
        "TLS 1.3 only, default rustls cipher suites; ocsp_stapling off (the bench certificate has no responder)",
        "io_uring auto (default); listen backlog is net.core.somaxconn (ferron listens with -1)",
        "client keep-alive: hyper's 30 s header-read timeout closes idle connections; ferron does not expose it",
        "static: default etag and compression; h2load sends no Accept-Encoding, so files go out uncompressed",
    ),
    sources=(
        "https://github.com/ferronweb/ferron/blob/2.8.1/ferron-modules-builtin/src/optional/cache.rs",
        "https://ferron.sh/docs/v2/configuration/static-content#content-processing",
        "https://github.com/ferronweb/ferron/blob/2.8.1/ferron-build.yaml",
        "https://ferron.sh/docs/v2/configuration/core-directives",
        "https://ferron.sh/docs/v2/configuration/reverse-proxying",
        "https://ferron.sh/docs/v2/configuration/security-tls",
        "https://ferron.sh/docs/v2/configuration/observability-logging",
        "https://ferron.sh/docs/v2/configuration/static-content",
    ),
)
