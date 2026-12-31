from ..scenarios import Capability as C
from ..scenarios import GZIP_LEVEL, Feature, Forward
from ..servers import ALL, Server, exe

DEFLATE = """server.modules += ( "mod_deflate" )
deflate.mimetypes = ( "text/html" )
deflate.allowed-encodings = ( "gzip" )
deflate.params = ( "gzip.level" => %d )
"""

SERVER = Server(
    name="lighttpd",
    tool="lighttpd",
    capabilities=ALL - {C.H3, C.H2_ORIGIN, C.TLS_ORIGIN, C.UDP_FORWARD},
    not_applicable={
        C.H3: "lighttpd has no HTTP/3 or QUIC support",
        C.H2_ORIGIN: "mod_proxy speaks HTTP/1.1 to its backends",
        C.TLS_ORIGIN: "mod_proxy speaks no TLS to its backends",
        C.UDP_FORWARD: "mod_sockproxy forwards TCP only",
    },
    feature_na={Feature.CACHE: "lighttpd has no cache for proxied responses"},
    template="lighttpd.conf",
    features=frozenset({Feature.ACCESS_LOG, Feature.GZIP, Feature.WEBSOCKET}),
    feature_template="lighttpd.conf",
    origin_values=lambda ctx: {
        "stream": "0" if ctx.gzip_level else "2",
        "gzip": DEFLATE % ctx.gzip_level if ctx.gzip_level else "",
        "upgrade": 'proxy.header = ( "upgrade" => "enable" )\n' if Feature.WEBSOCKET in ctx.features else "",
    },
    feature_tuning=(
        'websocket: proxy.header with "upgrade" => "enable" (default disable)',
        f"gzip: mod_deflate for text/html with gzip.level {GZIP_LEVEL} (default 6); server.stream-response-body 0, as it "
        "compresses only responses it has whole",
    ),
    access_log='server.modules += ( "mod_accesslog" )\naccesslog.filename = "{{log}}"\n',
    access_log_tuning=("mod_accesslog with its default format, which is close to combined; it buffers its lines itself",),
    argv=lambda ctx: [exe("lighttpd"), "-D", "-f", str(ctx.config)],
    forward_templates={Forward.TCP: "lighttpd-tcp.conf"},
    forward_tuning=("mod_sockproxy, with the process and stream settings of the usual config",),
    tuning=(
        "server.max-worker = profile vCPUs (the vendor recommends 0, one event loop, but a single process cannot use a multi-vCPU profile)",
        "server.max-connections 16384 per worker process, server.max-fds 163840 (with HTTP/2 on, lighttpd lowers max-connections to a tenth of it); server.listen-backlog 4096",
        "server.max-keep-alive-requests 65535 (the setting's type maximum; default 1000 closes connections mid-run)",
        "server.max-keep-alive-idle 75 s (default 5 s), server.max-read-idle 60 s",
        "server.stream-request-body 2 and server.stream-response-body 2: stream 1 MiB bodies with minimal buffering instead of spooling to temp files",
        "mod_accesslog not loaded (access log off); errors to stderr in foreground mode",
        "mod_proxy speaks HTTP/1.1 to the origin but sends Connection: close on every request: lighttpd has no upstream keep-alive pool",
        "TLS 1.3 only via ssl.openssl.ssl-conf-cmd MinProtocol; default cipher suites and session tickets",
        "HTTP/2 built in and enabled by default (server.h2proto) on every TLS socket",
    ),
    sources=(
        "https://redmine.lighttpd.net/projects/lighttpd/wiki/Docs_Performance",
        "https://redmine.lighttpd.net/projects/lighttpd/wiki/Server_max-workerDetails",
        "https://redmine.lighttpd.net/projects/lighttpd/wiki/Server_max-keep-alive-requestsDetails",
        "https://redmine.lighttpd.net/projects/lighttpd/wiki/Server_stream-request-bodyDetails",
        "https://redmine.lighttpd.net/projects/lighttpd/wiki/Mod_proxy",
        "https://redmine.lighttpd.net/projects/lighttpd/wiki/Mod_sockproxy",
        "https://redmine.lighttpd.net/projects/lighttpd/wiki/Docs_SSL",
        "https://git.lighttpd.net/lighttpd/lighttpd1.4/src/tag/lighttpd-1.4.85/src/mod_proxy.c",
    ),
)
