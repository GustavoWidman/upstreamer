import os
import tempfile
from pathlib import Path

from .. import topology as t
from ..scenarios import Capability as C
from ..scenarios import Feature, Forward
from ..servers import FORWARDS, NO_FILES, Context, Server, exe


def _argv(ctx: Context) -> list[str]:
    # The command socket is a unix socket: run_dir paths exceed SUN_LEN (108 bytes).
    runtime = Path(os.environ.get("XDG_RUNTIME_DIR") or tempfile.gettempdir())
    sock = runtime / f"bench-sozu-{t.H1_PORT}.sock"
    sock.unlink(missing_ok=True)
    ctx.config.write_text(f'command_socket = "{sock}"\n' + ctx.config.read_text())
    return [exe("sozu"), "start", "--config", str(ctx.config)]


SERVER = Server(
    name="sozu",
    tool="sozu",
    capabilities=frozenset({C.H1, C.TLS, C.H2, C.H2_ORIGIN}) | FORWARDS,
    not_applicable={
        C.H3: "sozu has no QUIC listener",
        C.STATIC: NO_FILES,
        C.TLS_ORIGIN: "sozu speaks no TLS to its backends",
    },
    feature_na={Feature.CACHE: "sozu has no response cache", Feature.GZIP: "sozu does not compress responses"},
    template="sozu.toml",
    features=frozenset({Feature.ACCESS_LOG, Feature.WEBSOCKET}),
    feature_template="sozu.toml",
    feature_tuning=("websocket: no setting; an upgrade makes the session a pipe between the two sockets",),
    access_log='access_logs_target = "file://{{log}}"\n',
    access_log_tuning=(
        "access_logs_target with a file and the ascii format (the default); log_level info, the level it logs "
        "successful requests at",
    ),
    origin_values=lambda ctx: {
        "origin_protocol": "\nhttp2 = true" if ctx.h2_origin else "",
        "log_level": "info" if Feature.ACCESS_LOG in ctx.features else "warn",
    },
    origin_h2_tuning=("http2 = true on the cluster",),
    forward_templates={Forward.TCP: "sozu-tcp.toml", Forward.UDP: "sozu-udp.toml"},
    forward_values=lambda ctx: {"responses": "1" if ctx.scenario.arrivals else "0"},
    forward_tuning=(
        "TCP: a tcp listener and cluster; sozu's splice is a build option that its default build leaves off",
        "UDP: a udp listener, which sozu serves with one worker however many it has; max_flows 20000",
        "UDP: front_timeout and back_timeout 60 s (default 30), 1 s in udp-clients, where the cluster's responses is 1, "
        "which ends a flow at its answer",
    ),
    argv=_argv,
    tuning=(
        "worker_count = profile vCPUs; handle_process_affinity off (the harness pins with taskset)",
        "log_level warn (successful requests log at info, so none are written); disable_cluster_metrics, no [metrics] sink",
        "max_connections 20000 per worker (default 10000): 10k idle TLS sessions can land on one worker",
        "max_buffers 40000 = 2 x max_connections, the vendor's sizing rule; buffer_size 16393 (default)",
        "front_timeout 60 s (default), back_timeout 60 s (default 30)",
        "backend connections belong to one client session, which reuses them over HTTP/1.1; an HTTP/2 session opens one per stream in flight; no pool to size",
        "listeners use SO_REUSEPORT per worker; backlog fixed at 1024 in sozu, not configurable",
        "https listener: TLS 1.3 only, default ciphers and key exchange groups, default 4 TLS 1.3 tickets; ALPN h2 and http/1.1 (default)",
        "HTTP/2 at its defaults (100 concurrent streams, 16 MiB connection window, flood limits) except "
        "h2_max_header_fields 256 (default 128): each pair of a cookie counts as a field, and the page loads' "
        "largest cookies, 4 KiB, hold about 110",
        "the frontends match every host (hostname * with position POST; without it the wildcard takes names of one label)",
    ),
    sources=(
        "https://github.com/sozu-proxy/sozu/blob/2.3.8/doc/configure.md",
        "https://github.com/sozu-proxy/sozu/blob/2.3.8/bin/config.toml",
        "https://github.com/sozu-proxy/sozu/blob/2.3.8/lib/src/https.rs",
        "https://github.com/sozu-proxy/sozu/blob/2.3.8/lib/src/tls.rs",
        "https://github.com/sozu-proxy/sozu/blob/2.3.8/lib/src/socket.rs",
    ),
)
