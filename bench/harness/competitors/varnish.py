from .. import topology as t
from ..scenarios import Capability as C
from ..scenarios import Feature
from ..servers import NO_FILES, Context, Server, exe


def _argv(ctx: Context) -> list[str]:
    tls = ctx.run_dir / "tls.conf"
    tls.write_text(
        f'frontend = {{\n    host = "{ctx.host}"\n    port = "{t.TLS_PORT}"\n}}\n'
        f'pem-file = "{ctx.cert_and_key}"\ntls-protos = TLSv1.3\n'
    )
    return [
        exe("varnish", "varnishd"), "-F",
        "-n", str(ctx.cache_dir / "varnish"),
        "-j", "none",
        "-T", "none",
        "-a", f"{ctx.host}:{t.H1_PORT},HTTP",
        "-A", str(tls),
        "-f", str(ctx.config),
        "-s", "default=malloc,1g",
        "-p", "feature=+http2",
        "-p", "listen_depth=4096",
        "-p", "timeout_idle=75",
    ]


GZIP = """
sub vcl_backend_response {
    if (beresp.http.content-type ~ "text") {
        set beresp.do_gzip = true;
    }
}"""


SERVER = Server(
    name="varnish",
    tool="varnish",
    cache_only=True,
    capabilities=frozenset({C.H1, C.TLS, C.H2}),
    not_applicable={C.H3: "Varnish has no HTTP/3 or QUIC support", C.STATIC: NO_FILES},
    template=None,
    features=frozenset({Feature.CACHE, Feature.GZIP}),
    feature_template="varnish.vcl",
    feature_values=lambda ctx: {"gzip": GZIP if Feature.GZIP in ctx.features else ""},
    stores_compressed=True,
    argv=_argv,
    feature_tuning=(
        "cache: malloc storage of 1g, the storage in memory; the built-in VCL, which honours the origin's Cache-Control",
        "cache-gzip: beresp.do_gzip for text, as in the users guide: the body is compressed once, before it is stored; "
        "gzip_level at its default of 6",
        "TLS terminated by varnishd itself (-A, new in Varnish 9), TLS 1.3 only; feature +http2 (off by default)",
        "thread_pools 2, thread_pool_min 100 and thread_pool_max 5000, the defaults",
        "listen_depth 4096 (default 1024), timeout_idle 75 s (default 5 s); the shared-memory log stays on, as it "
        "always is, with no reader; no management port",
    ),
    sources=(
        "https://www.varnish.org/docs/users-guide/storage-backends/",
        "https://www.varnish.org/docs/users-guide/compression/",
        "https://www.varnish.org/docs/users-guide/performance/",
        "https://www.varnish.org/docs/reference/varnishd/",
    ),
)
