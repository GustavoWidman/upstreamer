from ..scenarios import (
    GZIP_LEVEL,
    CLIENT_HEADER,
    HEALTH_INTERVAL_S,
    HEALTH_PATH,
    LIMIT_CLIENT_RATE,
    LIMIT_CONST_RATE,
    METRICS_PATH,
    Feature,
    Forward,
)
from ..scenarios import Capability as C
from ..servers import ALL, NO_FILES, Context, Server, exe

F = Feature


def features(ctx: Context) -> dict[str, str]:
    f = ctx.features
    v = ctx.values()
    glob, frontend, backend, sections = [], [], [], []
    check = f" check inter {HEALTH_INTERVAL_S}s" if F.HEALTH in f else ""
    if F.HEALTH in f:
        backend.append(f"    option httpchk GET {HEALTH_PATH}")
    if F.LB_ROUND_ROBIN in f:
        backend.append("    balance roundrobin")
    if F.LB_LEAST in f:
        backend.append("    balance leastconn")
    if F.LB_HASH in f:
        backend += [f"    balance hdr({CLIENT_HEADER})", "    hash-type consistent"]
    backend.append(f"    server origin {v['origin']}{check}")
    if f & {F.LB_ROUND_ROBIN, F.LB_LEAST, F.LB_HASH}:
        backend.append(f"    server origin2 {v['origin2']}{check}")
    if F.TRUSTED in f:
        frontend.append(f"    http-request set-src hdr_ip(x-forwarded-for,-1) if {{ src {v['client_host']} }}")
    if F.LIMIT_CLIENT in f:
        if F.TRUSTED in f:
            table, key = "type ip", "src"
        else:
            table, key = "type string len 32", f"req.hdr({CLIENT_HEADER})"
        sections.append(f"backend client_rate\n    stick-table {table} size 64k expire 10s store http_req_rate(1s)")
        frontend += [
            f"    http-request track-sc0 {key} table client_rate",
            f"    http-request deny deny_status 429 if {{ sc_http_req_rate(0) gt {LIMIT_CLIENT_RATE} }}",
        ]
    if F.LIMIT_CONST in f:
        sections.append("backend all_rate\n    stick-table type integer size 1 expire 10s store http_req_rate(1s)")
        frontend += [
            "    http-request track-sc0 int(1) table all_rate",
            f"    http-request deny deny_status 429 if {{ sc_http_req_rate(0) gt {LIMIT_CONST_RATE} }}",
        ]
    if F.CACHE in f:
        backend += ["    http-request cache-use responses", "    http-response cache-store responses"]
        sections.append("cache responses\n    total-max-size 1024\n    max-object-size 4194304\n    max-age 3600")
    if F.GZIP in f:
        backend += ["    compression algo gzip", "    compression type text/html"]
        if ctx.gzip_level:
            glob.append(f"    tune.comp.maxlevel {ctx.gzip_level}")
    if F.WEBSOCKET in f:
        backend.append("    timeout tunnel 1h")
    if F.METRICS in f:
        sections.append(
            f"frontend metrics\n    bind {v['host']}:{v['admin_port']}\n"
            f"    http-request use-service prometheus-exporter if {{ path {METRICS_PATH} }}"
        )
    return {
        "global_extra": "".join(f"\n{line}" for line in glob),
        "frontend_extra": "\n".join(frontend),
        "backend": "\n".join(backend),
        "sections_extra": "\n\n".join(sections),
    }


def _argv(ctx: Context) -> list[str]:
    argv = [exe("haproxy"), "-f", str(ctx.config), "-db"]
    if F.ACCESS_LOG in ctx.features:
        return ["/bin/sh", "-c", 'exec "$@" >>"$0"', ctx.values()["log"], *argv]
    return argv


ORIGIN_TLS = " ssl verify required ca-file {{origin_ca}} sni str({{origin_name}}) verifyhost {{origin_name}} alpn http/1.1"

SERVER = Server(
    name="haproxy",
    tool="haproxy",
    capabilities=ALL - {C.STATIC, C.UDP_FORWARD},
    not_applicable={C.STATIC: NO_FILES, C.UDP_FORWARD: "haproxy passes on no UDP but syslog and QUIC"},
    template="haproxy.cfg",
    argv=_argv,
    features=frozenset(Feature),
    access_log="\n    log global\n    option httplog",
    access_log_tuning=(
        "option httplog to stdout in the raw format, as in a container, and stdout is the file: haproxy itself writes "
        "to no file, and a syslog server would spend CPU time that no number here shows",
    ),
    feature_template="haproxy-features.cfg",
    feature_values=features,
    origin_values=lambda ctx: {
        "origin_reuse": "\n    http-reuse always" if ctx.h2_origin else "",
        "origin_protocol": " proto h2" if ctx.h2_origin else ORIGIN_TLS if ctx.tls_origin else "",
        "log_target": "\n    log stdout format raw local0 info" if F.ACCESS_LOG in ctx.features else "",
    },
    origin_tls_tuning=("ssl verify required on the server line, with ca-file, sni and verifyhost, and alpn http/1.1",),
    origin_h2_tuning=(
        "proto h2 on the server line",
        "http-reuse always: with safe, the default, a connection that carries HTTP/2 serves one client session at a time",
    ),
    forward_templates={Forward.TCP: "haproxy-tcp.cfg"},
    forward_tuning=("mode tcp with option splice-auto, which moves long transfers inside the kernel (off by default)",),
    stores_compressed=False,
    feature_tuning=(
        "balanced cells: both origin addresses in the backend with balance roundrobin (the default is random), leastconn, "
        "or hdr(X-Client) with hash-type consistent; passive health is haproxy's observe-less default",
        f"health: option httpchk GET {HEALTH_PATH}, check inter {HEALTH_INTERVAL_S}s on each server",
        "limits: a stick table storing http_req_rate(1s), tracked by track-sc0 on req.hdr(X-Client) (or src after "
        f"set-src), or on int(1) for one bucket; deny 429 above {LIMIT_CLIENT_RATE} or {LIMIT_CONST_RATE} per second",
        f"metrics: the built-in Prometheus exporter (USE_PROMEX) on a loopback frontend at {METRICS_PATH}",
        "cache: a cache section in shared memory, cache-use and cache-store in the backend; total-max-size 1024 MB; "
        "max-object-size 4 MiB (default a 256th of the size, set so that it does not follow the size); max-age 3600 "
        "(default 60 s, which would expire every object inside a run)",
        "websocket: timeout tunnel 1h (default: the client's and the server's timeout); haproxy passes an upgrade on by itself",
        f"gzip: compression algo gzip as in cache-gzip, with tune.comp.maxlevel {GZIP_LEVEL}",
        "cache-gzip: compression algo gzip for text/html in the backend, at the default level (tune.comp.maxlevel 1). Each hit "
        "is compressed: haproxy always compresses after the cache has stored the response, and stores none that is "
        "compressed before",
        "trusted: http-request set-src hdr_ip(x-forwarded-for,-1) if the peer is the load generator's address",
    ),
    tuning=(
        "nbthread = profile vCPUs",
        "global and frontend maxconn 100000 (frontend default is far below 10k idle connections)",
        "no log directive: no access or error logging",
        "bind backlog 4096 on TCP listeners",
        "option http-keep-alive with default http-reuse safe; server connections pooled without a cap",
        "timeout client / server / http-keep-alive 75s",
        "ssl-default-bind-options ssl-min-ver TLSv1.3; default ciphersuites and built-in session cache",
        "TCP bind alpn h2,http/1.1; QUIC bind quic4@ alpn h3 with alt-svc on TLS responses",
        "bodies stream through HTX; no http-buffer-request",
    ),
    sources=(
        "https://docs.haproxy.org/3.5/configuration.html#6",
        "https://www.haproxy.com/blog/accelerate-your-apis-by-using-the-haproxy-cache",
        "https://docs.haproxy.org/3.5/configuration.html#9.2",
        "https://docs.haproxy.org/3.5/configuration.html#4.2-balance",
        "https://docs.haproxy.org/3.5/configuration.html#4.2-stick-table",
        "https://docs.haproxy.org/3.5/configuration.html#4.4-track-sc0",
        "https://docs.haproxy.org/3.5/configuration.html#4.2-option%20httpchk",
        "https://www.haproxy.com/blog/haproxy-exposes-a-prometheus-metrics-endpoint",
        "https://www.haproxy.com/blog/four-examples-of-haproxy-rate-limiting",
        "https://docs.haproxy.org/3.5/configuration.html#3.1-nbthread",
        "https://docs.haproxy.org/3.5/configuration.html#3.2-maxconn",
        "https://docs.haproxy.org/3.5/configuration.html#5.1-backlog",
        "https://docs.haproxy.org/3.5/configuration.html#4.2-http-reuse",
        "https://docs.haproxy.org/3.5/configuration.html#3.1-ssl-default-bind-options",
        "https://docs.haproxy.org/3.5/configuration.html#2.9.3",
        "https://www.haproxy.com/blog/how-to-enable-quic-load-balancing-on-haproxy",
        "https://www.haproxy.com/blog/http-keep-alive-pipelining-multiplexing-and-connection-pooling",
        "https://docs.haproxy.org/3.5/management.html#3",
        "https://docs.haproxy.org/3.5/configuration.html#4.2-option%20splice-auto",
    ),
)
