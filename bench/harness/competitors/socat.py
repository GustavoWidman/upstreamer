from .. import topology as t
from ..scenarios import Capability as C
from ..scenarios import Feature, Forward
from ..servers import ALL, FORWARDS, UDP_IDLE_S, Context, Server, exe


def _argv(ctx: Context) -> list[str]:
    here = f"{t.H1_PORT},bind={ctx.host},fork,reuseaddr"
    if ctx.forward is Forward.TCP:
        return [exe("socat"), "-b", "65536", f"TCP-LISTEN:{here},nodelay,backlog=4096", f"TCP:{ctx.origin_host}:{t.ORIGIN_PORT},nodelay"]
    return [exe("socat"), "-b", "65536", "-T", str(UDP_IDLE_S), f"UDP-LISTEN:{here},rcvbuf=4194304", f"UDP:{ctx.origin_host}:{t.ORIGIN_PORT}"]


FORWARDS_ONLY = "forwards TCP and UDP and speaks no HTTP"
MIXES_CLIENTS = "takes datagrams of clients that arrive together for one client's, and answers only that one"

SERVER = Server(
    name="socat",
    tool="socat",
    capabilities=FORWARDS,
    not_applicable=dict.fromkeys(ALL - FORWARDS, FORWARDS_ONLY),
    feature_na={Feature.CACHE: FORWARDS_ONLY},
    scenario_na=dict.fromkeys(("udp-clients", "idle-udp"), MIXES_CLIENTS),
    template=None,
    argv=_argv,
    forward_tuning=(
        "fork: a process for each connection or UDP client, socat's way to serve more than one",
        "-b 65536 (default 8192), the most it copies with one call",
        "TCP: nodelay on both sides, backlog 4096 (default 5)",
        "UDP: a 4 MiB receive buffer on the listener; -T 60 ends a process whose client went quiet",
    ),
    sources=("http://www.dest-unreach.org/socat/doc/socat.html",),
)
