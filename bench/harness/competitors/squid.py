from pathlib import Path

from .. import topology as t
from ..scenarios import Capability as C
from ..scenarios import Feature
from ..servers import Context, Server, exe

# Where nix/bench.nix has squid keep the sockets its worker processes talk over. The path is
# compiled in; the service name tells instances apart.
STATE = Path("/tmp/bench-squid/run/squid")


def _argv(ctx: Context) -> list[str]:
    STATE.mkdir(parents=True, exist_ok=True)
    return [exe("squid"), "--foreground", "-n", f"bench{t.H1_PORT}", "-f", str(ctx.config)]


SERVER = Server(
    name="squid",
    tool="squid",
    cache_only=True,
    capabilities=frozenset({C.H1, C.TLS}),
    not_applicable={
        C.H2: "squid has no HTTP/2 support",
        C.H3: "squid has no HTTP/3 or QUIC support",
    },
    scenario_na={
        "cache-h1-many": "squid's shared memory cache keeps one object per hash slot and has one slot per 32 KiB of "
        "cache_mem, so at 1 GiB about a quarter of 10,000 objects displace each other",
        "cache-fill": "squid's shared memory cache does not store every response it could (memory_cache_shared): it held 85 to "
        "88% of the last 1,024 in this scenario, which asks for 90%",
    },
    template=None,
    features=frozenset({Feature.CACHE}),
    feature_na={Feature.GZIP: "squid does not compress responses; a gzip adapter for its eCAP interface is a third party's, not in the build"},
    feature_template="squid.conf",
    argv=_argv,
    feature_tuning=(
        "accelerator mode (http_port and https_port accel vhost) with the origin as its only cache_peer",
        "workers = profile vCPUs; the memory cache is shared among them (memory_cache_shared, on by default with workers)",
        "cache_mem 1024 MB and no cache_dir; maximum_object_size_in_memory 4 MB (default 512 KB, below the 1 MiB response)",
        "access_log none; client_db off, no per-client statistics; max_filedescriptors 65536",
        "TLS 1.3 only (options=NO_TLSv1_2; older versions are off by default in OpenSSL 3)",
        "built with its state directory under /tmp: worker processes need a writable one, and nixpkgs' is in the store",
    ),
    sources=(
        "https://wiki.squid-cache.org/ConfigExamples/Reverse/BasicAccelerator",
        "https://wiki.squid-cache.org/Features/SmpScale",
        "https://wiki.squid-cache.org/Features/eCAP",
        "https://www.squid-cache.org/Doc/config/cache_mem/",
        "https://www.squid-cache.org/Doc/config/memory_cache_shared/",
        "https://www.squid-cache.org/Doc/config/maximum_object_size_in_memory/",
    ),
)
