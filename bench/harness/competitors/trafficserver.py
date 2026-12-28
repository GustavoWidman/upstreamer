from .. import topology as t
from ..scenarios import Capability as C
from ..scenarios import Feature
from ..servers import Context, Server, exe

DIRS = ("sysconfdir", "localstatedir", "runtimedir", "logdir", "cachedir")


def _argv(ctx: Context) -> list[str]:
    """Traffic Server reads a directory of files. runroot.yaml moves its configuration, state,
    logs and cache into the run directory and leaves the programs in the store."""
    root = ctx.run_dir / "trafficserver"
    dirs = {d: root / d for d in DIRS} | {"cachedir": ctx.cache_dir}
    for d in dirs.values():
        d.mkdir(parents=True, exist_ok=True)
    etc = dirs["sysconfdir"]
    (etc / "records.yaml").write_text(ctx.config.read_text())
    (etc / "remap.config").write_text(f"map / http://{ctx.origin_host}:{t.ORIGIN_PORT}/\n")
    (etc / "storage.config").write_text(f"{ctx.cache_dir} 1G\n")
    (etc / "ssl_multicert.config").write_text(f"dest_ip=* ssl_cert_name={ctx.cert} ssl_key_name={ctx.key}\n")
    if Feature.GZIP in ctx.features:
        (etc / "compress.config").write_text("cache true\ncompressible-content-type text/*\n")
        (etc / "plugin.config").write_text(f"compress.so {etc / 'compress.config'}\n")
    # Without this file no client may connect.
    (etc / "ip_allow.yaml").write_text("ip_allow:\n  - {apply: in, ip_addrs: 0/0, action: allow, methods: ALL}\n")
    layout = {
        "prefix": ctx.pkg, "exec_prefix": ctx.pkg, "bindir": ctx.pkg / "bin", "sbindir": ctx.pkg / "bin",
        "libdir": ctx.pkg / "lib", "libexecdir": ctx.pkg / "libexec", "datadir": ctx.pkg / "share", **dirs,
    }
    runroot = root / "runroot.yaml"
    runroot.write_text("".join(f"{k}: {v}\n" for k, v in layout.items()))
    return [exe("trafficserver", "traffic_server"), f"--run-root={runroot}"]


def _env(ctx: Context) -> dict[str, str]:
    """Traffic Server gives each thread an affinity through hwloc, at the least to the whole machine,
    which undoes the harness's pinning. hwloc binds nothing on a made-up machine, and this one
    has as many CPUs as the profile."""
    return {"HWLOC_SYNTHETIC": f"pu:{ctx.workers}"}


SERVER = Server(
    name="trafficserver",
    tool="trafficserver",
    cache_only=True,
    capabilities=frozenset({C.H1, C.TLS, C.H2, C.H3}),
    not_applicable={},
    experimental={C.H3: "Traffic Server's documentation calls its QUIC support experimental and not ready for production"},
    template=None,
    features=frozenset({Feature.CACHE, Feature.GZIP}),
    stores_compressed=True,
    feature_template="trafficserver.yaml",
    argv=_argv,
    env=_env,
    feature_tuning=(
        "exec_thread.limit = profile vCPUs, affinity left to the harness (HWLOC_SYNTHETIC); "
        "exec_thread.listen 1, a SO_REUSEPORT listener per thread",
        "cache: ram_cache.size 1 GiB (default about 10 MB per GB of storage) over a 1 GiB storage file, which Traffic "
        "Server cannot run without; ram_cache_cutoff 4 MiB, LRU with its seen filter (defaults)",
        "cache-gzip: the compress plugin with cache true, which stores the body it compressed, for text/*: the documentation "
        "calls that type the default, but 10.2.2 compresses nothing unless one is set; gzip-compression-level at its default of 6",
        "reverse proxy with one remap rule; logging off; TLS 1.3 only",
        "HTTP/3 through OpenSSL's own QUIC, one listener per thread (default)",
    ),
    sources=(
        "https://docs.trafficserver.apache.org/en/10.2.x/admin-guide/performance/index.en.html",
        "https://docs.trafficserver.apache.org/en/10.2.x/admin-guide/files/records.yaml.en.html",
        "https://docs.trafficserver.apache.org/en/10.2.x/admin-guide/storage/index.en.html",
        "https://docs.trafficserver.apache.org/en/10.2.x/admin-guide/plugins/compress.en.html",
    ),
)
