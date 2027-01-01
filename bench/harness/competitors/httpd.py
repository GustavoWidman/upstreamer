import os

from ..scenarios import Capability as C
from ..scenarios import GZIP_LEVEL, Feature
from ..servers import ALL, FORWARDS, NO_FORWARDS, Context, Server, exe, render

# The event MPM closes every keep-alive connection of a child whose workers are
# all busy. 1024 threads per child absorb the burst of 10k TLS handshakes in
# idle-tls without closing the connections already admitted.
THREADS_PER_CHILD = 1024


def threads(ctx: Context) -> int:
    """The threads of each child. A WebSocket keeps one for as long as it is open, and a request until
    its response has left. The kernel does not spread the connections evenly."""
    sc = ctx.scenario
    if not sc or not (sc.websocket or sc.crowded):
        return THREADS_PER_CHILD
    return max(THREADS_PER_CHILD, 3 * sc.connections // (2 * ctx.workers))


def env(ctx) -> dict[str, str]:
    # httpd has no arithmetic in its config; derive the totals here and pass
    # them as ${VAR} references. One listener bucket per child process.
    return {
        "HTTPD_THREADS_PER_CHILD": str(threads(ctx)),
        "HTTPD_MAX_REQUEST_WORKERS": str(ctx.workers * threads(ctx)),
        "HTTPD_LISTEN_CORES_BUCKETS_RATIO": str(max(1, (os.cpu_count() or 1) // ctx.workers)),
    }


CACHE_MODULES = """LoadModule cache_module modules/mod_cache.so
LoadModule cache_disk_module modules/mod_cache_disk.so
"""
DEFLATE = """LoadModule filter_module modules/mod_filter.so
LoadModule deflate_module modules/mod_deflate.so
AddOutputFilterByType DEFLATE text/html"""
CACHE = """
CacheRoot {{cache_dir}}
CacheDirLevels 2
CacheDirLength 1
CacheMaxFileSize 4194304
CacheEnable disk /
EnableSendfile On
"""


def features(ctx: Context) -> dict[str, str]:
    gzip = DEFLATE if Feature.GZIP in ctx.features else ""
    if ctx.gzip_level:
        gzip += f"\nDeflateCompressionLevel {ctx.gzip_level}"
    cached = Feature.CACHE in ctx.features
    upgrade = " upgrade=websocket" if Feature.WEBSOCKET in ctx.features else ""
    return {"upgrade": upgrade, "gzip": gzip, "cache_modules": CACHE_MODULES if cached else "", "cache": render(CACHE, ctx.values()) if cached else ""}


ORIGIN_TLS = """SSLProxyEngine on
SSLProxyVerify require
SSLProxyCACertificateFile {{origin_ca}}
"""

SERVER = Server(
    name="httpd",
    tool="httpd",
    capabilities=ALL - FORWARDS - {C.H3},
    not_applicable={C.H3: "httpd has no HTTP/3 or QUIC support"} | dict.fromkeys(FORWARDS, NO_FORWARDS),
    template="httpd.conf",
    argv=lambda ctx: [exe("httpd"), "-DFOREGROUND", "-f", str(ctx.config)],
    env=env,
    features=frozenset({Feature.CACHE, Feature.GZIP, Feature.ACCESS_LOG, Feature.WEBSOCKET}),
    access_log="""
LoadModule log_config_module modules/mod_log_config.so
BufferedLogs On
LogFormat "%h %l %u %t \\"%r\\" %>s %b \\"%{Referer}i\\" \\"%{User-Agent}i\\"" combined
CustomLog {{log}} combined
""",
    access_log_tuning=("CustomLog in the combined format with BufferedLogs On (default Off: a write for each request)",),
    feature_template="httpd-features.conf",
    feature_values=features,
    stores_compressed=True,
    origin_values=lambda ctx: {
        "origin_module": "proxy_http2_module modules/mod_proxy_http2.so" if ctx.h2_origin
        else "proxy_http_module modules/mod_proxy_http.so",
        "origin_tls": ORIGIN_TLS if ctx.tls_origin else "",
    }
    | ({"origin_scheme": "h2c"} if ctx.h2_origin else {}),
    origin_tls_tuning=(
        "an https:// ProxyPass target with SSLProxyEngine on, SSLProxyVerify require (default none) and "
        "SSLProxyCACertificateFile; SSLProxyCheckPeerName on (default)",
    ),
    origin_h2_tuning=("mod_proxy_http2 with an h2c:// ProxyPass target; the connection pool as for mod_proxy_http",),
    experimental={C.H2_ORIGIN: "httpd's documentation calls mod_proxy_http2 experimental"},
    feature_tuning=(
        "cache: mod_cache with mod_cache_disk, the storage the caching guide describes for responses, in files under "
        "the run directory read through the page cache; CacheQuickHandler on (default) answers before any other phase",
        "cache: CacheMaxFileSize 4 MiB (default 1,000,000 bytes, below the 1 MiB response); CacheDirLevels 2 and "
        "CacheDirLength 1; EnableSendfile On for cleartext hits, EnableMMAP on (default)",
        "cache: mod_cache_socache is the other storage; it copies each response out of a shared-memory segment under a mutex and "
        "is documented for small responses (CacheSocacheMaxSize 100 KB by default), so one storage could not run every scenario",
        "websocket: upgrade=websocket on each ProxyPass; a WebSocket keeps a worker thread for as long as it is open, so with "
        "10,000 of them ThreadsPerChild is half as many again as each child's share",
        f"gzip: mod_deflate as in cache-gzip, without a cache, with DeflateCompressionLevel {GZIP_LEVEL} (default 6)",
        "cache-gzip: mod_deflate for text/html (AddOutputFilterByType) at zlib's default level. With CacheQuickHandler on, the "
        "cache saves a response behind every content filter, so it stores the compressed body, by its Vary: Accept-Encoding",
    ),
    tuning=(
        "event MPM: StartServers = ServerLimit = profile vCPUs, ThreadLimit = ThreadsPerChild 1024, MaxRequestWorkers = MaxSpareThreads = vCPUs x 1024, MinSpareThreads 1 (no process churn)",
        "h1-tls-10k: a request keeps a worker thread until its answer has left, so ThreadsPerChild is half as many again as each child's share of the 10,000",
        "AsyncRequestWorkerFactor 16: per-child connection cap 1024 + 16 x idle workers admits all 10k idle-tls connections even on one child",
        "MaxConnectionsPerChild 0; KeepAlive On, MaxKeepAliveRequests 0 (default 100 closes connections mid-run), KeepAliveTimeout 75",
        "ListenBacklog 4096; ListenCoresBucketsRatio = online cores / vCPUs so each child gets its own SO_REUSEPORT listener bucket",
        "no CustomLog (access log off); ErrorLog stderr at LogLevel warn",
        "mod_proxy_http pool: reuse on by default, max = ThreadsPerChild (1024) connections per child",
        "mod_proxy_http streams Content-Length request bodies and responses; LimitRequestBody default 1 GiB",
        "TLS 1.3 only (SSLProtocol -all +TLSv1.3); shmcb SSLSessionCache; session tickets on by default",
        "Protocols h2 http/1.1 on TLS listeners via mod_http2",
        "static: EnableSendfile On, mime types from the package's conf/mime.types",
    ),
    sources=(
        "https://httpd.apache.org/docs/2.4/caching.html",
        "https://httpd.apache.org/docs/2.4/mod/mod_cache.html",
        "https://httpd.apache.org/docs/2.4/mod/mod_cache_disk.html",
        "https://httpd.apache.org/docs/2.4/mod/mod_deflate.html",
        "https://httpd.apache.org/docs/2.4/mod/event.html#asyncrequestworkerfactor",
        "https://httpd.apache.org/docs/2.4/mod/mpm_common.html",
        "https://httpd.apache.org/docs/2.4/misc/perf-tuning.html",
        "https://httpd.apache.org/docs/2.4/mod/core.html#maxkeepaliverequests",
        "https://httpd.apache.org/docs/2.4/mod/mod_proxy.html#workers",
        "https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslsessioncache",
        "https://httpd.apache.org/docs/2.4/mod/mod_http2.html",
        "https://httpd.apache.org/docs/2.4/mod/mod_proxy_http2.html",
    ),
)
