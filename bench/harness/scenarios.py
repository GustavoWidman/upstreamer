"""Named, versioned scenario definitions.

Bump a scenario's version whenever anything that changes its numbers changes
(sizes, concurrency, protocol, load generator flags). The report never mixes
versions.
"""

from dataclasses import dataclass, replace
from enum import StrEnum


class Capability(StrEnum):
    """What a server must support to run a scenario."""

    H1 = "h1"
    TLS = "tls"
    H2 = "h2"
    H3 = "h3"
    STATIC = "static"
    H2_ORIGIN = "h2-origin"
    TLS_ORIGIN = "tls-origin"
    TCP_FORWARD = "tcp-forward"
    UDP_FORWARD = "udp-forward"


class Feature(StrEnum):
    """A proxy feature a scenario turns on. A server runs the scenario only when it has an
    equivalent of every feature in it; otherwise the cell is n/a with the server's reason."""

    LB_ROUND_ROBIN = "lb-round-robin"
    LB_LEAST = "lb-least"
    LB_HASH = "lb-hash"
    HEALTH = "health"
    LIMIT_CLIENT = "limit-client"
    LIMIT_CONST = "limit-const"
    METRICS = "metrics"
    TRUSTED = "trusted"
    CACHE = "cache"
    GZIP = "gzip"
    ACCESS_LOG = "access-log"
    WEBSOCKET = "websocket"


# The programs of bench/origin and bench/client that make a load.
FORWARD_LOAD = "bench-forward"
CLIENT_LOAD = "bench-client"

LB = frozenset({Feature.LB_ROUND_ROBIN, Feature.LB_LEAST, Feature.LB_HASH})

CLIENT_HEADER = "X-Client"
CLIENT_KEYS = 1024
LIMIT_CLIENT_RATE = 1_000_000
LIMIT_CONST_RATE = 1_000_000
METRICS_PATH = "/metrics"
METRICS_SCRAPE_S = 5
HEALTH_PATH = "/bytes/2"
HEALTH_INTERVAL_S = 10
CACHE_OBJECTS = 10_000
CACHE_SKEW = 0.8
CACHE_ORIGIN_SHARE_MAX = 0.001


def client_key(header: str, k: int) -> str:
    """The k-th client key: an address in 10.0.0.0/22 for X-Forwarded-For, else `c<k>`."""
    if header == "X-Forwarded-For":
        return f"10.0.{k // 256}.{k % 256}"
    return f"c{k}"


class Endpoint(StrEnum):
    H1 = "h1"
    TLS = "tls"
    STATIC = "static"


class Protocol(StrEnum):
    H1 = "h1"
    H2 = "h2"
    H3 = "h3"


class Forward(StrEnum):
    """What a scenario has the proxy pass on without reading it."""

    TCP = "tcp"
    UDP = "udp"


SMALL = 1024
MEDIUM = 64 << 10
LARGE = 1 << 20
STATIC_FILE = "small.html"
LARGE_FILE = "large.html"
# upstreamer's level, which it has no setting for. The servers that have one get the same.
GZIP_LEVEL = 5
IDLE = 10_000
BUSY = 10_000
# The idle origin connections a server that has a limit keeps, unless more clients than that are busy.
ORIGIN_IDLE = 256


@dataclass(frozen=True)
class Scenario:
    name: str
    version: int
    description: str
    endpoint: Endpoint
    protocol: Protocol
    path: str
    response_bytes: int
    connections: int
    streams: int = 1
    method: str = "GET"
    request_bytes: int = 0
    close_per_request: bool = False
    idle: bool = False
    client_heavy: bool = False
    loadgen: str | None = None
    features: frozenset[Feature] = frozenset()
    key_header: str | None = None
    objects: int = 1
    # In a cache scenario: every request is for an object that nobody asked for before.
    fresh: bool = False
    origin_protocol: Protocol = Protocol.H1
    origin_tls: bool = False
    forward: Forward | None = None
    # Over UDP: the datagrams that answer one message, or 0 where the message itself comes back,
    # and the clients that arrive each second, or 0 where `connections` of them stay.
    answers: int = 0
    arrivals: int = 0

    @property
    def cached(self) -> bool:
        return Feature.CACHE in self.features

    @property
    def logged(self) -> bool:
        return Feature.ACCESS_LOG in self.features

    @property
    def websocket(self) -> bool:
        return Feature.WEBSOCKET in self.features

    @property
    def client_load(self) -> bool:
        """Whether bench-client makes the load."""
        return self.loadgen == CLIENT_LOAD or self.websocket or (self.idle and self.protocol is not Protocol.H1)

    @property
    def opens_first(self) -> bool:
        """Whether the load opens its connections before it is measured."""
        return self.client_load and not self.idle

    @property
    def crowded(self) -> bool:
        """Whether more connections are busy than a proxy usually keeps idle to the origin."""
        return not self.idle and not self.forward and self.connections > ORIGIN_IDLE

    @property
    def with_kernel_memory(self) -> bool:
        """Whether an idle scenario's result is the proxy's memory with what the kernel holds for it.
        That is most of it where each client has a connection to the origin as well."""
        return self.forward is not None or self.websocket

    @property
    def encoding(self) -> str | None:
        """What the clients accept (Accept-Encoding) and the server must compress with; a
        response's size is then the server's own, and `response_bytes` that of the page in it."""
        return "gzip" if Feature.GZIP in self.features else None

    def object_path(self, object_id: int) -> str:
        """The object `object_id` of a cache scenario."""
        return (page_path if self.encoding else cache_path)(object_id, self.response_bytes)

    @property
    def balanced(self) -> bool:
        return bool(self.features & LB)

    @property
    def proxied(self) -> bool:
        return self.endpoint is not Endpoint.STATIC

    @property
    def reaches_origin(self) -> bool:
        """Whether every request of the scenario is one at the origin."""
        return self.proxied and (not self.cached or self.fresh)

    @property
    def gzip_level(self) -> int | None:
        """The level to compress at, or None for each server's default. A cache compresses a page once,
        so there the level is no part of the load."""
        return GZIP_LEVEL if Feature.GZIP in self.features and not self.cached else None

    @property
    def in_flight(self) -> int:
        return self.connections * self.streams

    @property
    def h2_origin(self) -> bool:
        """Whether the proxy speaks HTTP/2 to the origin."""
        return self.origin_protocol is Protocol.H2

    @property
    def requires(self) -> tuple[Capability, ...]:
        """What the client's side of the scenario takes, then what the origin's side does."""
        if self.forward:
            return (Capability.TCP_FORWARD if self.forward is Forward.TCP else Capability.UDP_FORWARD,)
        if self.endpoint is Endpoint.STATIC:
            client = Capability.STATIC
        elif self.endpoint is Endpoint.H1:
            client = Capability.H1
        else:
            client = {
                Protocol.H1: Capability.TLS,
                Protocol.H2: Capability.H2,
                Protocol.H3: Capability.H3,
            }[self.protocol]
        origin = {Capability.H2_ORIGIN: self.h2_origin, Capability.TLS_ORIGIN: self.origin_tls}
        return (client, *(capability for capability, needed in origin.items() if needed))

    @property
    def unit(self) -> str:
        """What its rate counts."""
        if self.websocket:
            return "message"
        if self.forward is not Forward.UDP:
            return "request"
        return "download" if self.answers else "datagram"

    @property
    def open_loop(self) -> bool:
        return not self.idle and not self.forward and not self.websocket


SCENARIOS = {
    s.name: s
    for s in (
        Scenario(
            "h1",
            1,
            "HTTP/1.1 cleartext, keep-alive, 1 KiB response",
            Endpoint.H1,
            Protocol.H1,
            f"/bytes/{SMALL}",
            SMALL,
            connections=256,
        ),
        Scenario(
            "h1-tls",
            1,
            "HTTP/1.1 over TLS 1.3, keep-alive, 1 KiB response",
            Endpoint.TLS,
            Protocol.H1,
            f"/bytes/{SMALL}",
            SMALL,
            connections=256,
        ),
        Scenario(
            "h1-tls-10k",
            1,
            "h1-tls with 10,000 connections, each with a request in flight all the time",
            Endpoint.TLS,
            Protocol.H1,
            f"/bytes/{SMALL}",
            SMALL,
            connections=BUSY,
            loadgen=CLIENT_LOAD,
        ),
        Scenario(
            "h2-tls",
            3,
            "HTTP/2 over TLS 1.3, 32 connections x 8 streams, 1 KiB response",
            Endpoint.TLS,
            Protocol.H2,
            f"/bytes/{SMALL}",
            SMALL,
            connections=32,
            streams=8,
        ),
        Scenario(
            "h3",
            3,
            "HTTP/3 over QUIC, 32 connections x 8 streams, 1 KiB response",
            Endpoint.TLS,
            Protocol.H3,
            f"/bytes/{SMALL}",
            SMALL,
            connections=32,
            streams=8,
        ),
        Scenario(
            "tls-handshake",
            3,
            "HTTP/1.1 over TLS 1.3, full handshake per request (new connection each time)",
            Endpoint.TLS,
            Protocol.H1,
            f"/bytes/{SMALL}",
            SMALL,
            connections=64,
            close_per_request=True,
            client_heavy=True,
            # wrk's OpenSSL 3 client spends about 2.2 ms of CPU per handshake,
            # six times oha's rustls client, and saturated before any server.
            loadgen="oha",
        ),
        Scenario(
            "static-h2",
            3,
            "1 KiB static file over TLS 1.3 + HTTP/2, 32 connections x 8 streams",
            Endpoint.STATIC,
            Protocol.H2,
            f"/{STATIC_FILE}",
            SMALL,
            connections=32,
            streams=8,
        ),
        Scenario(
            "static-large",
            1,
            "1 MiB static file over TLS 1.3 + HTTP/1.1, keep-alive",
            Endpoint.STATIC,
            Protocol.H1,
            f"/{LARGE_FILE}",
            LARGE,
            connections=32,
        ),
        Scenario(
            "large-response",
            1,
            "HTTP/1.1 over TLS 1.3, keep-alive, 1 MiB response",
            Endpoint.TLS,
            Protocol.H1,
            f"/bytes/{LARGE}",
            LARGE,
            connections=32,
        ),
        Scenario(
            "large-response-h3",
            3,
            "HTTP/3 over QUIC, 32 connections, 1 MiB response",
            Endpoint.TLS,
            Protocol.H3,
            f"/bytes/{LARGE}",
            LARGE,
            connections=32,
        ),
        Scenario(
            "large-upload",
            1,
            "HTTP/1.1 over TLS 1.3, keep-alive, 1 MiB POST body, 2-byte response",
            Endpoint.TLS,
            Protocol.H1,
            "/bytes/2",
            2,
            connections=32,
            method="POST",
            request_bytes=LARGE,
        ),
        Scenario(
            "idle-tls",
            1,
            "10k TLS keep-alive connections, one request each, then idle; proxy memory",
            Endpoint.TLS,
            Protocol.H1,
            "/bytes/2",
            2,
            connections=IDLE,
            idle=True,
        ),
        Scenario(
            "idle-h2",
            1,
            "10k HTTP/2 connections over TLS, one request each, then idle; proxy memory",
            Endpoint.TLS,
            Protocol.H2,
            "/bytes/2",
            2,
            connections=IDLE,
            idle=True,
        ),
        Scenario(
            "idle-h3",
            1,
            "10k HTTP/3 connections, one request each, then idle; proxy memory",
            Endpoint.TLS,
            Protocol.H3,
            "/bytes/2",
            2,
            connections=IDLE,
            idle=True,
        ),
    )
}



def _h1_feature(
    name: str, description: str, features: set[Feature], key_header: str | None = None, version: int = 1
) -> Scenario:
    """The `h1` scenario with features on: its cost is read against plain `h1`."""
    return Scenario(
        name,
        version,
        description,
        Endpoint.H1,
        Protocol.H1,
        f"/bytes/{SMALL}",
        SMALL,
        connections=256,
        features=frozenset(features),
        key_header=key_header,
    )


ALL_FEATURES = {Feature.LB_ROUND_ROBIN, Feature.HEALTH, Feature.LIMIT_CLIENT, Feature.METRICS, Feature.TRUSTED}

FEATURE_SCENARIOS = (
    _h1_feature(
        "h1-hdr",
        f"h1 with the {CLIENT_HEADER} header ({CLIENT_KEYS} values), no feature",
        set(),
        CLIENT_HEADER,
    ),
    _h1_feature("h1-lb2", "h1, round robin over two origin addresses", {Feature.LB_ROUND_ROBIN}, version=2),
    _h1_feature("h1-lb2-least", "h1, fewest requests in flight over two origin addresses", {Feature.LB_LEAST}),
    _h1_feature(
        "h1-lb2-hash",
        f"h1, consistent hash of the {CLIENT_HEADER} header ({CLIENT_KEYS} values) over two origin addresses",
        {Feature.LB_HASH},
        CLIENT_HEADER,
    ),
    _h1_feature(
        "h1-limit",
        f"h1, rate limit keyed on the {CLIENT_HEADER} header ({CLIENT_KEYS} values), never rejecting",
        {Feature.LIMIT_CLIENT},
        CLIENT_HEADER,
    ),
    _h1_feature("h1-limit-const", "h1, rate limit with one bucket for every request, never rejecting", {Feature.LIMIT_CONST}),
    _h1_feature("h1-metrics", f"h1, request metrics on, scraped every {METRICS_SCRAPE_S} s", {Feature.METRICS}),
    _h1_feature("h1-log", "h1, every request written to an access log in the server's own format", {Feature.ACCESS_LOG}),
    _h1_feature(
        "h1-all",
        "h1, round robin over two health-checked origin addresses, per-client rate limit on the "
        f"address a trusted peer forwards in X-Forwarded-For ({CLIENT_KEYS} values), metrics scraped",
        ALL_FEATURES,
        "X-Forwarded-For",
        version=2,
    ),
    Scenario(
        "gzip",
        1,
        "HTTP/1.1 over TLS 1.3, keep-alive, 32 connections, one 64 KiB page of HTML from the origin, compressed with gzip "
        "for each response",
        Endpoint.TLS,
        Protocol.H1,
        f"/page/0/{MEDIUM}",
        MEDIUM,
        connections=32,
        features=frozenset({Feature.GZIP}),
    ),
    Scenario(
        "ws",
        1,
        "WebSocket over TLS 1.3, 256 connections, each sends a message of 1 KiB and waits until the origin's echo of it is back",
        Endpoint.TLS,
        Protocol.H1,
        "/echo",
        SMALL,
        connections=256,
        request_bytes=SMALL,
        loadgen=CLIENT_LOAD,
        features=frozenset({Feature.WEBSOCKET}),
    ),
    Scenario(
        "idle-ws",
        1,
        "10k WebSockets over TLS, one message each way, then idle; proxy memory with the kernel's for it",
        Endpoint.TLS,
        Protocol.H1,
        "/echo",
        64,
        connections=IDLE,
        request_bytes=64,
        idle=True,
        features=frozenset({Feature.WEBSOCKET}),
    ),
    Scenario(
        "h2-tls-all",
        3,
        "h2-tls, round robin over two health-checked origin addresses, per-client rate limit on the "
        "address a trusted peer forwards in X-Forwarded-For (one value), metrics scraped",
        Endpoint.TLS,
        Protocol.H2,
        f"/bytes/{SMALL}",
        SMALL,
        connections=32,
        streams=8,
        features=frozenset(ALL_FEATURES),
        key_header="X-Forwarded-For",
    ),
)
SCENARIOS |= {s.name: s for s in FEATURE_SCENARIOS}


def cache_path(object_id: int, nbytes: int) -> str:
    """The origin's cacheable object `object_id`, of `nbytes`."""
    return f"/cache/{object_id}/{nbytes}"


def page_path(object_id: int, nbytes: int) -> str:
    """The origin's cacheable page `object_id`: `nbytes` of HTML that compress as a web page does."""
    return f"/page/{object_id}/{nbytes}"


def _cached(
    name: str, description: str, endpoint: Endpoint, protocol: Protocol, nbytes: int, connections: int,
    streams: int = 1, objects: int = 1, version: int = 1, gzip: bool = False, fresh: bool = False,
) -> Scenario:
    return Scenario(
        name, version, description, endpoint, protocol, (page_path if gzip else cache_path)(0, nbytes), nbytes,
        connections, streams, features=frozenset({Feature.CACHE} | ({Feature.GZIP} if gzip else set())), objects=objects,
        fresh=fresh,
    )


CACHE_SCENARIOS = (
    _cached("cache-h1", "h1, one 1 KiB response from the cache", Endpoint.H1, Protocol.H1, SMALL, 256),
    _cached("cache-h1-tls", "h1-tls, one 1 KiB response from the cache", Endpoint.TLS, Protocol.H1, SMALL, 256),
    _cached("cache-h2-tls", "h2-tls, one 1 KiB response from the cache", Endpoint.TLS, Protocol.H2, SMALL, 32, 8, version=3),
    _cached("cache-h3", "h3, one 1 KiB response from the cache", Endpoint.TLS, Protocol.H3, SMALL, 32, 8, version=3),
    _cached(
        "cache-64k", "HTTP/1.1 over TLS 1.3, keep-alive, 32 connections, one 64 KiB response from the cache",
        Endpoint.TLS, Protocol.H1, MEDIUM, 32,
    ),
    _cached(
        "cache-gzip",
        "HTTP/1.1 over TLS 1.3, keep-alive, 32 connections, one 64 KiB page of HTML from the cache, compressed with "
        "gzip for clients that accept it",
        Endpoint.TLS, Protocol.H1, MEDIUM, 32, gzip=True,
    ),
    _cached("cache-1m", "large-response, one 1 MiB response from the cache", Endpoint.TLS, Protocol.H1, LARGE, 32),
    _cached(
        "cache-h1-many",
        f"h1, {CACHE_OBJECTS:,} distinct 1 KiB responses from the cache, their popularity Zipf with exponent {CACHE_SKEW}",
        Endpoint.H1, Protocol.H1, SMALL, 256, objects=CACHE_OBJECTS,
    ),
    _cached(
        "cache-fill", "h1, every request for a 1 KiB response that is not in the cache yet and is stored on its way",
        Endpoint.H1, Protocol.H1, SMALL, 256, fresh=True,
    ),
)
SCENARIOS |= {s.name: s for s in CACHE_SCENARIOS}

ORIGIN_H2_PAIRS = ("h1", "h2-tls", "large-response", "large-upload")


def over_h2_origin(name: str) -> Scenario:
    """The scenario `name` with HTTP/2 between the proxy and the origin, without TLS and with prior
    knowledge, as services that speak gRPC are reached. The load is the same, so the two compare."""
    pair = SCENARIOS[name]
    return replace(
        pair, name=f"{name}-origin-h2", description=f"{pair.description}; cleartext HTTP/2 to the origin",
        origin_protocol=Protocol.H2,
    )


ORIGIN_H2_SCENARIOS = tuple(over_h2_origin(name) for name in ORIGIN_H2_PAIRS)
SCENARIOS |= {s.name: s for s in ORIGIN_H2_SCENARIOS}

ORIGIN_TLS_PAIRS = ("h1-tls", "large-response")


def over_tls_origin(name: str) -> Scenario:
    """The scenario `name` with TLS between the proxy and the origin too, and an origin whose certificate
    the proxy checks. The load is the same, so the two compare."""
    pair = SCENARIOS[name]
    return replace(pair, name=f"{name}-origin-tls", description=f"{pair.description}; TLS 1.3 to the origin as well", origin_tls=True)


ORIGIN_TLS_SCENARIOS = tuple(over_tls_origin(name) for name in ORIGIN_TLS_PAIRS)
SCENARIOS |= {s.name: s for s in ORIGIN_TLS_SCENARIOS}

DATAGRAM = 1400
UDP_CLIENTS = 64
UDP_ARRIVALS = 5000


def _tcp(name: str, description: str, nbytes: int, connections: int, **load) -> Scenario:
    """HTTP/1.1 without TLS, which the proxy passes on as bytes."""
    return Scenario(
        name, 1, description, Endpoint.H1, Protocol.H1, f"/bytes/{nbytes}", nbytes, connections, forward=Forward.TCP, **load,
    )


def _udp(
    name: str, description: str, message: int, streams: int = 1, answers: int = 0, answer: int = 0,
    connections: int = UDP_CLIENTS, **load,
) -> Scenario:
    """Messages of `message` bytes, `streams` at once from each client."""
    return Scenario(
        name, 1, description, Endpoint.H1, Protocol.H1, "", answers * answer or message, connections, streams,
        request_bytes=message, loadgen=FORWARD_LOAD, forward=Forward.UDP, answers=answers, **load,
    )


FORWARD_SCENARIOS = (
    _tcp("tcp-small", "TCP forward, 256 connections that stay, 1 KiB per answer", SMALL, 256),
    _tcp("tcp-large", "TCP forward, 32 connections that stay, 1 MiB per answer", LARGE, 32),
    _tcp(
        "tcp-connect", "TCP forward, a new connection for each answer of 1 KiB, 64 at a time", SMALL, 64,
        close_per_request=True, loadgen=FORWARD_LOAD,
    ),
    _udp("udp-small", f"UDP forward, {UDP_CLIENTS} clients, one datagram of 64 bytes each way at a time", 64),
    _udp("udp-burst", f"UDP forward, {UDP_CLIENTS} clients, 16 datagrams of 64 bytes each way at a time", 64, streams=16),
    _udp(
        "udp-large", f"UDP forward, {UDP_CLIENTS} clients, 16 datagrams of {DATAGRAM:,} bytes each way at a time", DATAGRAM,
        streams=16,
    ),
    _udp(
        "udp-download",
        f"UDP forward, {UDP_CLIENTS} clients, each datagram of 64 bytes answered with 43 of {DATAGRAM:,} bytes", 64,
        answers=43, answer=DATAGRAM,
    ),
    _udp(
        "udp-clients", f"UDP forward, {UDP_ARRIVALS:,} new clients a second, one datagram of 64 bytes each way", 64,
        arrivals=UDP_ARRIVALS,
    ),
    _tcp(
        "idle-tcp", "TCP forward, 10k connections, one request each, then idle; proxy memory with the kernel's for it", 2,
        IDLE, idle=True,
    ),
    _udp(
        "idle-udp",
        "UDP forward, 10k clients, one datagram of 64 bytes each way, then idle; proxy memory with the kernel's for it", 64,
        connections=IDLE, idle=True,
    ),
)
SCENARIOS |= {s.name: s for s in FORWARD_SCENARIOS}

CHECKS = {
    s.name: s
    for s in (
        Scenario(
            "h1-small-direct",
            1,
            "HTTP/1.1 cleartext, 2-byte response (origin and load generator ceiling)",
            Endpoint.H1,
            Protocol.H1,
            "/bytes/2",
            2,
            connections=256,
        ),
    )
}


def lookup(name: str) -> Scenario:
    if name in SCENARIOS:
        return SCENARIOS[name]
    if name in CHECKS:
        return CHECKS[name]
    raise SystemExit(f"unknown scenario {name!r}; known: {', '.join([*SCENARIOS, *CHECKS])}")
