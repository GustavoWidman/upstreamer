from ..scenarios import Capability as C
from ..scenarios import GZIP_LEVEL, Feature
from ..servers import ALL, FORWARDS, NO_FORWARDS, Server, exe

SERVER = Server(
    name="h2o",
    tool="h2o",
    capabilities=ALL - FORWARDS,
    not_applicable=dict.fromkeys(FORWARDS, NO_FORWARDS),
    feature_na={Feature.CACHE: "h2o has no cache for proxied responses"},
    template="h2o.yaml",
    features=frozenset({Feature.ACCESS_LOG, Feature.GZIP, Feature.WEBSOCKET}),
    feature_template="h2o.yaml",
    feature_tuning=(
        "websocket: proxy.tunnel ON (default OFF)",
        f"gzip: compress with gzip at quality {GZIP_LEVEL} (default 1) for the types it takes for compressible, text/html among them",
    ),
    access_log="access-log: {{log}}\n",
    access_log_tuning=("access-log with its default format, combined; it has no buffer to set, so every request is a write",),
    origin_values=lambda ctx: {
        "gzip": f"compress:\n  gzip: {ctx.gzip_level}\n" if ctx.gzip_level else "",
        "tunnel": "\nproxy.tunnel: ON" if Feature.WEBSOCKET in ctx.features else "",
        "origin_protocol": "\nproxy.http2.ratio: 100\nproxy.http2.force-cleartext: ON" if ctx.h2_origin
        else '\nproxy.ssl.cafile: "{{origin_ca}}"' if ctx.tls_origin else "",
    },
    origin_tls_tuning=("an https:// proxy.reverse.url with proxy.ssl.cafile; proxy.ssl.verify-peer ON (default)",),
    origin_h2_tuning=(
        "proxy.http2.ratio 100 with proxy.http2.force-cleartext ON, the only values that give a cleartext origin HTTP/2; "
        "proxy.http2.max-concurrent-streams 100 (default)",
    ),
    experimental={C.H2_ORIGIN: "h2o's documentation calls HTTP/2 to backend servers experimental"},
    argv=lambda ctx: [exe("h2o"), "-c", str(ctx.config)],
    tuning=(
        "num-threads = profile vCPUs; tcp-reuseport ON (default OFF)",
        "max-connections 65536 (default 1024 refuses most of the 10k idle-tls connections)",
        "no access-log; error-log to stderr",
        "proxy.timeout.keepalive 60000 ms (default 2000 drops pooled origin connections between bursts); upstream pool is unbounded",
        "http1-request-timeout and http1-request-io-timeout 75 s, http2-idle-timeout 75 s (defaults 10/5/10 s close idle keep-alive connections)",
        "listen backlog is compiled in as 65535 (H2O_SOMAXCONN), capped by net.core.somaxconn",
        "TLS 1.3 only via minimum-version; default cipher suites; default ssl-session-resumption (internal cache and tickets)",
        "HTTP/3 on a type: quic listener sharing the TLS listener's settings, with the alt-svc header the vendor example pairs with it",
        "request and response bodies stream in memory: temp-buffer-threshold (32 MiB default) is above the 1 MiB bodies",
    ),
    sources=(
        "https://h2o.examp1e.net/configure/base_directives.html",
        "https://h2o.examp1e.net/configure/proxy_directives.html#proxy.timeout.keepalive",
        "https://h2o.examp1e.net/configure/proxy_directives.html#proxy.http2.ratio",
        "https://h2o.examp1e.net/configure/http1_directives.html",
        "https://h2o.examp1e.net/configure/http2_directives.html#http2-idle-timeout",
        "https://h2o.examp1e.net/configure/http3_directives.html",
        "https://github.com/h2o/h2o/blob/master/examples/h2o/h2o.conf",
    ),
)
