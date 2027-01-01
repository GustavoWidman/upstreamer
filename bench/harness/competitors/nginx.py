from ..scenarios import (
    GZIP_LEVEL,
    CLIENT_HEADER,
    LIMIT_CLIENT_RATE,
    LIMIT_CONST_RATE,
    METRICS_PATH,
    Feature,
    Forward,
)
from ..servers import ALL, Context, Server, exe

F = Feature
HEADER_VAR = "$http_" + CLIENT_HEADER.lower().replace("-", "_")


def features(ctx: Context) -> dict[str, str]:
    f = ctx.features
    v = ctx.values()
    http, location, servers = [], [], []
    connection = ['            proxy_set_header Connection "";']
    upstream = [f"        server {v['origin']};"]
    if f & {F.LB_ROUND_ROBIN, F.LB_LEAST, F.LB_HASH}:
        upstream.append(f"        server {v['origin2']};")
    if F.LB_LEAST in f:
        upstream.insert(0, "        least_conn;")
    if F.LB_HASH in f:
        upstream.insert(0, f"        hash {HEADER_VAR} consistent;")
    if F.TRUSTED in f:
        http += [f"    set_real_ip_from {v['client_host']};", "    real_ip_header X-Forwarded-For;"]
    if F.LIMIT_CLIENT in f:
        key = "$binary_remote_addr" if F.TRUSTED in f else HEADER_VAR
        http.append(f"    limit_req_zone {key} zone=client:16m rate={LIMIT_CLIENT_RATE}r/s;")
        location.append(f"            limit_req zone=client burst={LIMIT_CLIENT_RATE} nodelay;")
    if F.LIMIT_CONST in f:
        http.append(f'    limit_req_zone "all" zone=all:1m rate={LIMIT_CONST_RATE}r/s;')
        location.append(f"            limit_req zone=all burst={LIMIT_CONST_RATE} nodelay;")
    if F.CACHE in f:
        http += [
            f"    proxy_cache_path {v['cache_dir']} levels=1:2 keys_zone=responses:32m max_size=1g inactive=60m use_temp_path=off;",
            "    open_file_cache max=20000 inactive=60m;",
        ]
        location.append("            proxy_cache responses;")
    if F.GZIP in f:
        http += ["    gzip on;", "    gzip_proxied any;", "    gzip_vary on;"]
        if ctx.gzip_level:
            http.append(f"    gzip_comp_level {ctx.gzip_level};")
    if F.WEBSOCKET in f:
        http.append("    map $http_upgrade $connection_upgrade { default upgrade; '' ''; }")
        connection = ["            proxy_set_header Upgrade $http_upgrade;", "            proxy_set_header Connection $connection_upgrade;"]
    if F.METRICS in f:
        servers.append(
            f"    server {{\n        listen {v['host']}:{v['admin_port']};\n"
            f"        location = {METRICS_PATH} {{\n            stub_status;\n        }}\n    }}"
        )
    return {
        "http_extra": "\n".join(http),
        "upstream": "\n".join(upstream),
        "connection": "\n".join(connection),
        "location_extra": "\n".join(location),
        "servers_extra": "\n".join(servers),
    }


ORIGIN_TLS = """
    proxy_ssl_verify on;
    proxy_ssl_trusted_certificate {{origin_ca}};
    proxy_ssl_server_name on;
    proxy_ssl_name {{origin_name}};
"""

SERVER = Server(
    name="nginx",
    tool="nginx",
    capabilities=ALL,
    not_applicable={},
    template="nginx.conf",
    argv=lambda ctx: [exe("nginx"), "-c", str(ctx.config), "-p", str(ctx.run_dir), "-e", "stderr"],
    tuning=(
        "worker_processes = profile vCPUs; worker_connections 65536; worker_rlimit_nofile",
        "access_log off; error_log at warn",
        "upstream keepalive 256 (10,000 in h1-tls-10k) with proxy_http_version 1.1 and an empty Connection header",
        "keepalive_requests 1000000 on client and upstream connections (default 1000 closes connections mid-run)",
        "listen ... reuseport backlog=4096 on every listener",
        "TLS 1.3 only, shared session cache; http2 on; http3 on with quic_gso and Alt-Svc",
        "proxy_request_buffering off and proxy_max_temp_file_size 0: stream bodies instead of spooling to disk",
        "static: sendfile, tcp_nopush, open_file_cache",
    ),
    features=frozenset(Feature),
    access_log="access_log {{log}} combined buffer=32k flush=1s;",
    no_access_log="access_log off;",
    access_log_tuning=("the combined format, with buffer=32k and flush=1s (default: a write for each request)",),
    feature_template="nginx-features.conf",
    feature_values=features,
    origin_values=lambda ctx: {
        "origin_http_version": "2" if ctx.h2_origin else "1.1",
        "origin_tls": ORIGIN_TLS if ctx.tls_origin else "",
    },
    origin_tls_tuning=(
        "proxy_pass https:// with proxy_ssl_verify on (default off), proxy_ssl_trusted_certificate, and proxy_ssl_name with "
        "proxy_ssl_server_name on; proxy_ssl_session_reuse on (default)",
    ),
    origin_h2_tuning=("proxy_http_version 2; the upstream block and its keepalive 256 as for HTTP/1.1",),
    forward_templates={Forward.TCP: "nginx-tcp.conf", Forward.UDP: "nginx-udp.conf"},
    forward_values=lambda ctx: {"responses": "\n        proxy_responses 1;" if ctx.scenario.arrivals else ""},
    forward_tuning=(
        "the stream module; listen ... reuseport, with backlog=4096 for TCP and 4 MiB socket buffers for UDP",
        "TCP: proxy_buffer_size 64k (default 16k); nginx copies through a buffer and does not splice",
        "UDP: one datagram for each system call, as nginx does without GRO or GSO; proxy_timeout 60s",
        "udp-clients: proxy_responses 1, which ends a session at its answer, and proxy_timeout 1s",
    ),
    stores_compressed=False,
    feature_tuning=(
        "balanced cells: both origin addresses in the upstream block (round robin by default), least_conn, "
        "or hash $http_x_client consistent (ketama); passive health at its defaults (max_fails 1, fail_timeout 10s)",
        "health: nginx open source has no active health checks (they are nginx Plus); its passive checks stand in",
        f"limits: limit_req_zone on $http_x_client (or $binary_remote_addr after realip) at {LIMIT_CLIENT_RATE}r/s, "
        f"or on a constant key at {LIMIT_CONST_RATE}r/s; limit_req with burst equal to the rate and nodelay",
        f"metrics: stub_status (nginx open source's only metrics) at {METRICS_PATH} on a loopback server",
        "cache: proxy_cache in files under the run directory, read through the page cache; keys_zone 32m (about 256k "
        "keys), max_size 1g, inactive 60m, use_temp_path off; no min_uses, so the first response is stored",
        "cache: open_file_cache keeps the cache files' descriptors; sendfile and tcp_nopush as in the usual config, so "
        "cleartext hits go out by sendfile; TLS hits are read into buffers, as kernel TLS is off in every server",
        "websocket: proxy_set_header Upgrade and Connection from the request, the latter by a map, as the vendor's WebSocket guide has it",
        f"gzip: gzip on as in cache-gzip, with gzip_comp_level {GZIP_LEVEL}",
        "cache-gzip: gzip on with gzip_proxied any and gzip_vary on; gzip_comp_level at its default of 1, gzip_types at its "
        "default of text/html. The cache holds the origin's body and each hit is compressed: gzip is a filter behind the "
        "cache, and its documentation has no way to store what it made short of a second server in front",
        "trusted: realip with set_real_ip_from <the load generator's address> and real_ip_header X-Forwarded-For",
    ),
    sources=(
        "https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_http_version",
        "https://nginx.org/en/docs/http/ngx_http_upstream_module.html#keepalive",
        "https://nginx.org/en/docs/http/ngx_http_upstream_module.html#hash",
        "https://nginx.org/en/docs/http/ngx_http_limit_req_module.html",
        "https://nginx.org/en/docs/http/ngx_http_stub_status_module.html",
        "https://nginx.org/en/docs/http/ngx_http_realip_module.html",
        "https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_path",
        "https://nginx.org/en/docs/http/ngx_http_core_module.html#open_file_cache",
        "https://nginx.org/en/docs/http/ngx_http_gzip_module.html",
        "https://blog.nginx.org/blog/nginx-caching-guide",
        "https://www.f5.com/company/blog/nginx/tuning-nginx",
        "https://www.f5.com/company/blog/nginx/socket-sharding-nginx-release-1-9-1",
        "https://nginx.org/en/docs/http/ngx_http_v3_module.html",
        "https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_request_buffering",
        "https://nginx.org/en/docs/stream/ngx_stream_core_module.html#listen",
        "https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html",
    ),
)
