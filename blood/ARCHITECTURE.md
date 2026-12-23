# Architecture of the Blood implementation

This directory holds upstreamer written in [Blood](https://blood-lang.org). It reads the same
config, takes the same command line and answers requests the same way as the Rust program in
`../src`, and the black-box tests in `../tests` judge both. `../docs/config.md` is the
specification of its behaviour.

Out of scope: certificates issued in process (`tls.acme`), Kubernetes discovery, and replacing
the running program without a restart. `check` names the first two as unsupported.

## Shape

One thread per CPU. Each core has its own `SO_REUSEPORT` sockets, event loop, connections,
upstream pools, file catalog and plan. Cores share only tables of atomics: rate-limit buckets,
origin health and metric counters. The control loop is a thread of the same group; it compiles
plans, loads certificates and sends each core a generation it owns.

Blood has no `async`, and a struct cannot hold a borrow. Two rules follow, and they hold
everywhere:

- Protocol code is sans-IO. An engine takes bytes and gives bytes and events, and never touches
  a socket or a clock. The core moves bytes between engines and sockets.
- Data refers to data by span or index. A head owns one buffer and spans into it; expansions
  live in the exchange's arena; connections, exchanges and upstream connections live in slabs
  and name each other by index and generation.

## Packages

| package | owns |
|---|---|
| `pkg/msg` | request and response heads, fields, clean paths, statuses, HTTP dates |
| `pkg/plan` | the compiled plan's types, the compiler from a config, the host index, template parsing, the summary of `check` |
| `pkg/config` | JSON and TOML with positions, the strict schema, conversion between both |
| `pkg/exchange` | one request's state from its head to its accounting |
| `pkg/route` | matchers, template expansion, the step interpreter, trusted proxies, request keys |
| `pkg/limit` | rate-limit tables shared by the cores |
| `pkg/upstream` | picking an origin, Maglev tables, health cells, passive and active checks |
| `pkg/files` | the file catalog, conditionals, ranges, content types, precompressed files |
| `pkg/encode` | streaming zstd and gzip, and when to use them |
| `pkg/observe` | metric counters and their exposition, access log lines and writers |
| `pkg/h1` | HTTP/1.1 heads, framing and serialisation |
| `pkg/huffman`, `pkg/h2` | the Huffman code of HPACK and QPACK; the HTTP/2 connection engine |
| `pkg/pseudo` | request heads from the pseudo-header fields and fields of HTTP/2 and HTTP/3 |
| `pkg/tls13` | the TLS 1.3 handshake as messages, without records: server and client, resumption |
| `pkg/secure` | certificates and their selection, TLS records over TCP |
| `pkg/quic` | the QUIC v1 transport of a server |
| `pkg/h3` | HTTP/3 and QPACK on QUIC streams |
| `pkg/sys` | the operating system: sockets, polling, signals, files, clocks |
| `pkg/serve` | the core: event loop, connection drivers, pipeline, proxying, relays |
| `upstreamer` | command line, control loop, reload, notifications |

A package's `caps` is `[]` unless it is `sys`, `serve`, `upstreamer`, or names the reason it
needs more.

## Seams

The types of `msg`, `plan` and `exchange` are fixed in their `types.blood` and
`exchange.blood`. The functions the packages call on each other are these. `needs { sys.Os }`
marks the ones that make system calls; nothing else does.

### msg

```
msg.Status.text(code: u16) -> str                       msg.Method.from_bytes(d: [u8]) -> Method
msg.Known.from_lowercase(d: [u8]) -> Known              msg.HeaderName.parse(name: str) -> Option<HeaderName>
msg.Known.hop_by_hop(k) / framing(k) -> bool

RequestHead.new() / clear(mut h)
RequestHead.set_line(mut h, method: [u8], target: [u8], version) fails { msg.BadPath }
RequestHead.push_field(mut h, name: [u8], value: [u8])
RequestHead.set_host(mut h, authority: [u8])
RequestHead.path(h) / host(h) / raw_target(h) / method_bytes(h) -> [u8]      query(h) -> Option<[u8]>
RequestHead.rewrite_parts(mut h, path: [u8], query: Option<[u8]>) fails { msg.BadPath }
RequestHead.strip_prefix(mut h, prefix: [u8]) -> bool
RequestHead.write_upstream_target(h, mut out: Bytes)

Fields.get(f, tag: Known) -> Option<[u8]>               Fields.values: visit each live value
Fields.set / append / remove by HeaderName, set_known / append_known / remove_known by tag
Fields.has_token(f, tag, token: [u8]) -> bool           Fields.drop_connection_named(mut f)
Fields.next_known(f, tag, mut at) / next_value(f, name, mut at) -> Option<[u8]>      one value a call
Fields.append_with(mut f, name, tag, clean) { out => .. } / append_own / append_copy
Fields.checkpoint(f, mut c: msg.Checkpoint) / rollback(mut f, c)
msg.next_element(list: [u8], mut at) -> Option<[u8]>    msg.eq_ignore_case / trim_ows / is_token / is_authority
ResponseHead.new(status) / clear(mut h, status)

msg.date.write(unix_s: i64, mut out: Bytes)             msg.date.parse_at(d: [u8], now_s: i64) -> Option<i64>
                                                        msg.date.parse(d): the same, as of 2026
```

### config

```
config.Format.of(path: str) -> Format                   config.parse(format, d: [u8]) -> Config fails { config.Error }
config.convert(from: Format, d: [u8]) -> str fails { config.Error }
config.parse_fragment(format, d: [u8]) -> Fragment fails { config.Error }
config.document(format, d: [u8]) -> Option<Document>    config.locate(format, d, pointer: str) -> Option<(line, column)>
config.Document.locate(doc, pointer: str) -> Option<(line, column)>             TOML only
config.Document.place(doc, pointer: str) -> Place { site, step }                the names in a diagnostic
```

### plan

```
plan.load(path: str, generation: u64) -> Loaded { plan, warnings } needs { plan.Files } fails { plan.Invalid { diagnostics } }
plan.check(CheckInput { Config { path, expect: Option<ExpectedPorts { tcp, udp }> }, Fragment(path) }) -> CheckReport needs { plan.Files } fails { plan.Invalid }
plan.CheckReport.summary(r) -> str                      plan.Diagnostic.text(d) -> str
plan.HostIndex.lookup(x, host: [u8]) -> Option<u16>     plan.ListenerKind.text(k) -> str
plan.OriginSpec.same(a, b) -> bool / label(o) -> str    plan.TrustPlan.trusts(t, ip) -> bool
plan.client_field(name: [u8]) -> Option<u8>             plan.underscored(name: [u8]) -> Option<Written>
PathPatterns.matches(ps, path) / Glob.matches(g, s, fold) / MethodSet.contains(s, m, token) / StatusSet.contains(s, code) -> bool

service plan.Files { fn read(path: str) -> Vec<u8> fails { plan.Unreadable { why } } }      the program reads the disk
```
A fragment's path is absolute.

### route

```
route.run(p: plan.Plan, site: u16, mut x: Exchange, mut fx: route.Effects, limits: limit.Tables,
          probe: |[u8], [u8]| -> bool) -> route.Outcome
route.run_error(p, site, mut x, mut fx, limits, probe) -> Option<route.Outcome>   for x.error
route.step_at(p, at: route.StepRef) -> Option<view plan.Step>
route.request_headers(ops: Vec<plan.HeaderOp>, mut x: Exchange)      a proxy step's own header edits
route.expand(t: plan.Template, mut x: Exchange) -> msg.Span          into x.arena
route.expand_field(t, mut x) -> msg.Span                             control bytes become spaces
route.key_hash(k: plan.KeyPlan, mut x: Exchange, seed) -> Option<u64>
route.client_address(trust: plan.TrustPlan, mut x: Exchange)         sets x.client and x.trusted_peer
route.write_forwarded_for(req, conn, trusted_peer, mut out)          the chain a trusted peer sent, then the peer

struct Effects { now_s: i64, now_ns: u64, scratch for regexes }      one per core, made by Effects.new()
enum Outcome {
    Proxy { step: route.StepRef }, Files { step: route.StepRef, root: msg.Span },
    Respond { status: u16, body: msg.Span }, Redirect { status: u16, to: msg.Span },
    Error(u16), Metrics,
}
```

`probe` gets a root and a path below it and answers whether a file is there. The caller passes
`{ root, path => catalog.probe(root, path, now_ns) }`, so `route` needs neither `files` nor `sys`.
A closure borrows the whole struct it reads a field of, so `catalog` and `fx` have to be separate
`mut` parameters of the function that calls `route.run`, not two fields of one.

Routes that end without an answer give `Error(404)`. A `Redirect` holds the expansion as it is:
the caller answers 400 to one that starts with `//` or `/\` or holds a control character.

A `StepRef` names a step inside the plan by indices, since an outcome cannot hold a view. The
caller takes the terminal out of the step by a match:

    if step.action is .Answer { terminal: .Proxy(proxy), .. } { .. }

Blocks nest at most `route.MAX_NESTING` (12) deep below a site's routes; a request that reaches a
deeper one is answered 500.

`limit` steps call `limit.Tables.admit(t: limit.Tables, l: plan.LimitPlan, hash: u64, now_ns: u64) -> Option<u32>`,
which answers the seconds to wait when the request is refused.

### limit

```
limit.Tables: linear, one holder per core, the buckets shared between them
limit.Tables.empty() / share(t) -> Tables / release(move t)
limit.Tables.next(previous: Tables, specs: [plan.LimitSpec], now_ns, seed: u64) -> Tables      the next generation's
limit.Tables.seed(t, l: plan.LimitPlan) -> u64          what route.key_hash is given for this step's key
limit.Tables.evictions(t, table: u16) -> u64
```

### files

```
files.Catalog.new(seed: std.crypto.SipKey) -> Catalog
files.Catalog.probe(mut c, root: [u8], rel: [u8], now_ns) -> bool needs { sys.Os }
files.serve(mut c, f: plan.FilesPlan, x: Exchange, root: msg.Span, now_ns, now_s: i64, mut head: msg.ResponseHead)
    -> files.Served needs { sys.Os }
files.Catalog.bytes(c, entry: u32) -> [u8]                 the whole body a Served.Bytes takes its range from
files.Catalog.release(mut c, entry: u32) needs { sys.Os }  exactly once for every Served.Bytes and Served.File
files.Catalog.retain_immutable(mut c) needs { sys.Os }     on a new plan
files.Catalog.clear(mut c) needs { sys.Os }                before the catalog is dropped: closes its descriptors
files.pick_encoding(accept: Option<[u8]>, offered: plan.Encodings, available: u8) -> Option<plan.Encoding>
files.compressible(content_type: [u8]) -> bool

enum Served {
    Status(u16), Empty,
    Bytes { entry: u32, start: u64, end: u64 }, File { entry: u32, fd: i32, start: u64, end: u64 },
}
```

A body stays readable, and a descriptor open, until its `release`, whatever the catalog evicts or
reads again meanwhile. HEAD gets the body of its GET: the driver sends the length alone. The head
is written unless the answer is a `Status`, which goes through the error routes.
`head.vary_accept_encoding` asks the pipeline for `Vary: Accept-Encoding` after the header edits.

### encode

```
encode.strip_etag_suffix(set: plan.Encodings, mut req: msg.RequestHead) -> Option<plan.Encoding>
                                                        once routing is done and before the terminal; into x.pending.revalidates
encode.revalidated(e: plan.Encoding, mut head)          for a 304 with x.pending.revalidates
encode.decide(set: plan.Encodings, req: msg.RequestHead, head: msg.ResponseHead, len: Option<u64>) -> encode.Decision
enum Decision { Unchanged, Identity, Encode(plan.Encoding) }
encode.encoded(e: plan.Encoding, mut head)              Content-Encoding, ETag suffix; no Content-Length, no Accept-Ranges
encode.write_vary(mut head)                             writes the Vary that head.vary_accept_encoding asks for

encode.Encoders: the compressors of one core
    Encoders.new()
    open(mut c, e) -> Option<Stream>                    `.None`: 32 zstd or 256 gzip bodies are in progress already
    push(mut c, s: Stream, d: [u8], mut out: Bytes)     compresses; appends what fills a block
    flush(mut c, s, mut out)                            everything pushed is decodable from `out`
    finish(mut c, s, mut out)                           the end of the body; the compressor goes back
    abandon(mut c, s)                                   the same without an end; nothing after `finish`
    whole(mut c, e, d: [u8], mut out) -> bool           a body in memory, at once, with a length to announce
    live(c, e) -> u64
struct Stream                                           Copy; a job keeps it beside its source
```

After the header edits, `decide` with `x.pending.encode`; `len` is the length of the representation,
so for a HEAD proxied to an origin the Content-Length it declared. Then:

- `Unchanged`: nothing. `Identity`: `head.vary_accept_encoding = true`.
- `Encode(e)` for a HEAD: `encoded(e, head)`, and the length is unknown (no Content-Length).
- `Encode(e)` for a body in memory: `whole`, `encoded`, and the length of the output.
- `Encode(e)` for a file or an origin's body: `open`; `.None` leaves the response and its head as
  they are, else `encoded` and a body of unknown length.

`write_vary` comes last in every case. A driver pushes each piece of the source it reads and calls
`flush` before it waits for more of the source; while more is at hand it need not. It calls
`abandon` when the job ends early.

### h1

```
h1.Parser.new()        a head in pieces: the same head and the bytes from its start go into every call
h1.Parser.request(mut p, d: [u8], limits: h1.Limits, mut head: msg.RequestHead) -> h1.Parsed fails { h1.Bad }
h1.Parser.response(mut p, d: [u8], limits, method: msg.Method, mut head: msg.ResponseHead) -> h1.Parsed fails { h1.Bad }
h1.parse_request(d, limits, mut head) / parse_response(d, limits, method, mut head)      a head from its first byte
    Parsed: Incomplete, or Head(h1.Head { len, framing: h1.Framing, keep_alive, expect_continue, upgrade })
enum Framing { None, Length(u64), Chunked, Close }      h1.Bad.status(b) -> u16
h1.BodyReader.new(f: Framing) / next(mut b, d: [u8], mut at: u64) -> Option<(u64, u64)> fails { Bad }
    the next run of data in d, framing left out; scan(mut b, d) -> u64 passes over both; is_done, ends_at_close
h1.write_response(head, version, framing, keep_alive, date: Option<[u8]>, mut out)
h1.write_request(head, framing, upgrade, mut out)       h1.write_chunk_head(mut out, n) / CHUNK_END / LAST_CHUNK / CONTINUE
```

### huffman and pseudo

```
huffman.decode(coded: [u8], mut out: Bytes) fails { huffman.Error }     encode(plain: [u8], mut out: Bytes)     coded_len(plain: [u8]) -> u64

pseudo.Builder: a request head from the fields of an h2 or h3 field section, in order
    begin(mut b, mut head: msg.RequestHead, wire: .H2 | .H3, limits: pseudo.Limits { fields, size })
    field(mut b, mut head, name: [u8], value: [u8])     finish(mut b, mut head) -> pseudo.Verdict
enum Verdict { Run { length: Option<u64> }, Respond { status: u16 }, Malformed }
pseudo.is_trailer(wire, name, value) -> bool
```

### h2, h3

Both engines have the same face, so one driver shape serves them. A stream is named by its id, a
`u64`.

```
Engine.receive(mut e, d: [u8], now_ms) -> u64 fails { Fatal }    bytes from the client; answers how many were used
Engine.next_event(mut e) -> Option<Event>                        until it answers None, after every call that may make one
    Request { stream, end, length: Option<u64>, refused: Option<u16> }
                                 its head moves out with Engine.take_head(mut e, stream, mut head: msg.RequestHead);
                                 `length` is the declared content-length; with `refused`, answer that status without routing
    Body { stream, end }         its bytes come with Engine.read_body(mut e, stream, mut out: Bytes, max) -> u64;
                                 `end`: the client has sent all of it, and what is buffered is the rest
    Reset { stream }             the client gave up, or the engine gave up on it: drop its work
    Room { stream }              the stream may be written to again
Engine.send_interim(mut e, stream, head: msg.ResponseHead)       a 1xx ahead of the final head
Engine.send_head(mut e, stream, head: msg.ResponseHead, length: Option<u64>, date: Option<[u8]>, end: bool)
                                 the head's own Content-Length is replaced by `length`, its Date by `date`
Engine.room(mut e, stream) -> u64                                body bytes the stream takes now; after 0, Room follows
Engine.send_body(mut e, stream, d: [u8], end: bool) -> u64       takes what there is room for; after less than all, Room
                                 follows and `end` has not been sent
Engine.is_body_read(e, stream) -> bool   the client has sent all of the request body and it was read
Engine.reset(mut e, stream, code)
Engine.go_away(mut e, now_ms)    a graceful shutdown: streams in progress finish
Engine.is_idle(e) -> bool        no stream is in progress; Engine.in_progress(e) -> u64 counts them
Engine.is_over(e) -> bool        nothing is left to do but write the output and close
Engine.set_now(mut e, now_ms)    for a turn that only sends
Engine.begin_data(mut e, stream) -> u64  the room of one DATA frame, 0 as with `room`: the driver appends at most that
Engine.end_data(mut e, stream, end)      many bytes to `e.out` itself, so a file is read straight into the output
Engine.deadline(e) -> Option<u64>        when to call Engine.expire(mut e, now_ms)
Engine.trim(mut e)                       lets go of the memory a burst left behind
```

A stream is over for the driver once it has sent its `end`, reset it, or got `Reset`; calls that name
it after that do nothing. A request that cannot be answered is `reset`; one that is merely dropped
stays in progress. After `Fatal { reason }` the driver drops every stream's work; the reason is in
the output already.

h2 has one output, for the socket:

```
h2.Engine.new(cfg: h2.Config { max_streams, max_fields, header_timeout_ms, keep_alive_ms }, now_ms)
Engine.output(e) -> [u8]                 bytes for the socket, unwritten
Engine.wrote(mut e, n)                   the first n of them are written; events may follow, and receive takes bytes again
```

The bytes `receive` leaves unused are a frame that is not whole, or wait for output to be written:
the driver keeps them and offers them again with what follows. A driver stops reading its socket
while `Engine.is_congested(e)`. How long a client may leave written output unread is the driver's to
time. Once `is_over` holds and the output is written, the driver shuts its side down and reads what
the client still sends for up to a second or 64 KiB before it closes: a close with input unread
resets the connection, which can discard the last frames. `pkg/h2/examples/serve.blood` is a whole
driver.

h3 has one engine per QUIC connection, made at `Connected` when the ALPN is `h3`. It names the
operations it wants done to streams, and the driver does them with `quic.Endpoint`. `receive` is per
stream and answers nothing, as it uses every byte; `Fatal` holds a `code`, and `reset` takes an
`h3.Code`.

```
h3.Engine.new(cfg: h3.Config { max_fields, max_head, header_timeout_ms, keep_alive_ms }, now_ms)
Engine.next_op(mut e) -> Option<Op>      until it answers None, at the end of every turn that called the engine
Engine.receive(mut e, stream, d: [u8], end: bool, now_ms) fails { Fatal }
Engine.has_failed(e) -> bool             a connection error ended it, and `Op.Close` says so
```

`cfg.max_head` bounds a field section, encoded and decoded. The endpoint's `max_bidi_streams` is the
listener's limit of streams, its `max_uni_streams` at least 3, `max_idle_timeout_ms` the keep-alive
time, since the engine does not time a connection without streams, and `handshake_timeout_ms` the
header timeout: a handshake not done that long after its first datagram is dropped.

An event of the endpoint goes to the engine of its `conn`:

```
Readable { stream }        e.readable(stream)
Reset { stream, .. }       e.peer_reset(stream)            may fail with Fatal
Stopped { stream, .. }     e.peer_stopped(stream)
Writable { stream }        e.writable(stream)
Closed                     drop the engine and the work of all its streams, whatever the reason
```

Then the driver alternates `next_op` and `next_event` until both answer None. With `q` the endpoint:

```
Open                       e.opened(q.open_uni(conn))      None is an answer too: it asks again in a later turn
Read { stream, max }       buf.clear(); let got = q.read(conn, stream, mut buf, max)
                           e.receive(stream, buf, got.end, now_ms), also when nothing was read
Write { stream }           let n = q.write(conn, stream, e.output(stream)); e.wrote(stream, n)
                           after less than all of it the engine waits for `writable`
Finish { stream }          q.finish(conn, stream)
Reset { stream, code }     q.reset(conn, stream, code)
Stop { stream, code }      q.stop(conn, stream, code)
Close { code }             q.close(conn, code, "")
```

After `Fatal` the driver drops every stream's work and goes on with `next_op`, whose one answer is
`Close`. A turn that begins with `expire` or with work of the driver's own (`set_now`) ends with the
same loop, and `Endpoint.transmit` follows when all connections had their turn. The earlier of
`e.deadline()` and `q.deadline()` wakes the driver; the first is in milliseconds.

Once `is_over` holds without `has_failed`, every answer was handed to QUIC, which may still have to
send or repeat it, and `close` would drop it. The driver looks at `q.is_delivered(conn)` after each
turn and calls `q.close(conn, h3.Code.NoError.value(), "")` once it holds. A client that is gone
never acknowledges: the driver closes as well once `q.unanswered(conn)` is 3, three probe timeouts
in a row with no acknowledgement, and `q.heard(conn)` is a second old. A client on a path that loses
packets answers one probe of three rounds, one that pauses is heard again within the second, and
both keep the connection until the answer is whole.

### tls13 and secure

`tls13` is the handshake as messages. Its caller says at which level bytes arrived, and takes
the bytes to send at each level and the secrets of each level. It reads no clock and no random
source: `seed` is 32 fresh random bytes, `now_ms` the Unix time in milliseconds. `alpn` is a
protocol list as the wire spells it, each name led by its length (`tls13.ALPN_H2_H1`,
`tls13.ALPN_H3`).

```
enum tls13.Level { Initial, Handshake, Application }        Level.index(l) -> u64
struct tls13.Alert { code: u8 }                             the alert to send; QUIC closes with 0x0100 + code
struct tls13.Secrets { suite: tls.CipherSuite, client: [u8; 48], server: [u8; 48] }
    each secret is the first suite.hash().len() bytes; tls.hkdf_expand_label(suite.hash(), secret, "quic key", "", mut key)

tls13.Server.new(seed: [u8; 32], now_ms: u64, alpn: [u8], quic: bool) -> Server
Server.set_transport_params(mut h, d: [u8])                 QUIC: ours, before the ClientHello is fed
Server.feed(mut h, level: Level, d: [u8], ctx: tls13.Context) fails { tls13.Alert }
Server.take(mut h, level: Level, mut out: Bytes)            appends what to send at the level, and forgets it
Server.pending(h, level) -> u64
Server.secrets(h, level) -> Option<Secrets>                 Handshake after the ClientHello, Application with the server Finished
Server.is_complete(h) -> bool                               the client's Finished verified
Server.alpn(h) / server_name(h) / peer_transport_params(h) -> [u8]
Server.suite(h) -> tls.CipherSuite     Server.resumed(h) / compat(h) -> bool     Server.wipe(mut h)
Server.early_data(h) -> bool                                early data follows the ClientHello just fed: TCP drops it

tls13.Client.new(seed, now_ms, move name: tls.ServerName, alpn: [u8], quic: bool, move ticket: Option<tls13.Ticket>) -> Client
Client.feed(mut h, level, d: [u8], trust: tls13.Trust) fails { tls13.Alert }        Trust { roots: tls.TrustStore, verify: bool }
Client.take / pending / secrets / is_complete / alpn / peer_transport_params / suite / resumed / wipe, as the server's
Client.set_transport_params(mut h, d)      Client.retried(h) -> bool
Client.resumption(h) -> Option<tls13.Resumption>            Resumption.ticket(r, msg: [u8], now_ms) -> Option<Ticket> fails { Alert }

tls13.Context { identities: Vec<Identity>, tickets: TicketKeys, names }             what a server handshake reads
    Context.new(move tickets) ; push(mut c, move identity) -> u32 ; name(mut c, name: [u8], identity: u32)
    Context.find(c, sni: [u8]) -> Option<u32> ; configured(c, name) -> Option<u32> ; wipe(mut c)
tls13.Identity { chain: Vec<Vec<u8>>, key: tls13.Key }      Identity.from_pem(chain_pem, key_pem) fails { tls.ServerConfigError }
tls13.chain_from_pem(pem) -> Vec<Vec<u8>> fails { tls.ServerConfigError }      Key.from_pem(pem) fails { tls.ServerConfigError }
tls13.TicketKeys.new(id: [u8; 4], secret: [u8; 32], lifetime_secs: u32) ; rotated(k, id, secret) -> TicketKeys ; wipe(mut k)
    TicketKeys.seal(k, plain, nonce: [u8; 12], mut out) ; open(k, ticket, mut plain) -> bool     tickets of either version
```

`tls12` is the TLS 1.2 handshake (RFC 5246) as messages, for the peers on TCP that speak nothing
newer; QUIC never meets it. ECDHE on the groups of `tls13.GROUPS`, a certificate with an ECDSA,
Ed25519 or RSA key (RSA-PSS, or PKCS #1 v1.5 for a client that takes no PSS), AES-128-GCM,
ChaCha20-Poly1305 or AES-256-GCM in that order whatever the client's, the extended master secret
and `renegotiation_info` when offered, stateless tickets under the same `TicketKeys` (a ticket
resumes for its name, its suite and its kind of master secret, and never across versions), no
compression, and no second handshake on a connection. A server that also speaks TLS 1.3 ends its
random with the downgrade mark and refuses TLS_FALLBACK_SCSV. An engine has no levels: its caller
sends `take` in the keys of the moment, then a change_cipher_spec, then `take_finished` under
`keys`, and tells it when the peer's change_cipher_spec arrived. The client engine starts at the
ServerHello, from the ClientHello a `tls13.Client` wrote after `offer_tls12`; it asks for no
ticket and resumes nothing.

```
tls12.offers_tls13(client_hello: [u8]) -> bool              which engine a server gives the hello to
tls12.selects_tls12(server_hello: [u8]) -> bool             no supported_versions: the TLS 1.2 client judges it
tls12.Server.new(seed: [u8; 32], now_ms: u64, alpn: [u8], newer: bool) -> Server      newer: TLS 1.3 is spoken too
Server.feed(mut h, d: [u8], ctx: tls13.Context) fails { tls13.Alert }
Server.cipher_change(mut h) fails { tls13.Alert }           the peer's change_cipher_spec; out of place it is unexpected_message
Server.take(mut h, mut out: Bytes)                          ServerHello to ServerHelloDone; the NewSessionTicket
Server.take_finished(mut h, mut out: Bytes)                 empty until due: after the client's Finished, or with a resumed ServerHello
Server.keys(h) -> Option<tls12.Keys>                        Keys { suite: tls.CipherSuite, client_key, server_key: [u8; 32], client_iv, server_iv: [u8; 12] }
Server.is_complete / resumed -> bool    alpn / server_name -> [u8]    suite -> u16    wipe(mut h)
tls12.Client.new(seed, now_ms, move name: tls.ServerName, alpn: [u8], hello: [u8]) -> Client
Client.feed(mut h, d, trust: tls13.Trust) / cipher_change / take / take_finished / keys / is_complete / alpn / suite / wipe

tls13.Client.offer_tls12(mut h)        before the first take: the hello also offers tls13.OLDER_SUITES and version 0x0303
tls13.Client.hello(h) -> [u8]          the ClientHello as sent, for tls12.Client.new
tls13.Key.scheme12(k, offered: [u8]) -> Option<u16>         Key.sign_code(k, code: u16, msg, seed, mut out) fails { tls.BadSignature }
tls13.Ephemeral.new(seed, group) ; push_share(e, mut out) ; shared(e, peer, mut out: [u8; 48]) -> u64 fails { Alert } ; wipe
tls13.Transcript.new(hash) ; update(mut t, d) ; hash(t, mut out: [u8; 48])
tls13.sni_normal(name: [u8], mut out: Bytes) -> bool        tls13.certificate_key(der: [u8]) -> tls.PublicKey fails { tls13.Alert }
```

`secure` is TLS over TCP: records in and out of buffers, with the handshake of `tls13` or of
`tls12` inside. A server session takes the newest version a ClientHello offers; a client session
offers both and follows the ServerHello. Nothing older than TLS 1.2 is spoken: it draws
`protocol_version`. Its caller sees one `Session` whatever the version. A package that depends on
`tls13`, `tls12` or `secure` declares `caps: [.Fs]` and gives the dependency `caps: [.Fs]`, as
the `tls` package below them asks.

```
secure.Session: one TLS connection over TCP, either side
    Session.server(seed, now_ms) -> Session                 offers h2 and http/1.1
    Session.client(seed, now_ms, move name: tls.ServerName, alpn: [u8], move ticket: Option<tls13.Ticket>) -> Session
    feed(mut s, mut rx: Bytes, mut plain: Bytes, mut tx: Bytes, ctx: tls13.Context) fails { secure.Closed }      server side
    feed_client(mut s, mut rx, mut plain, mut tx, trust: tls13.Trust) fails { secure.Closed }                     client side
        whole records leave rx; their plaintext is appended to plain and what must be sent to tx.
        The first feed_client, with rx empty, writes the ClientHello.
    open(mut s, mut rx, mut plain, mut tx) fails { secure.Closed }      feed for a session that is ready: no context, no roots
    seal(mut s, d: [u8], mut tx: Bytes)     seal2(mut s, head: [u8], body: [u8], mut tx)      head and body share records
    close(mut s, mut tx)                    close_notify; nothing is sealed after it
    is_ready / peer_closed / resumed -> bool    alpn / server_name -> [u8]    suite -> Option<tls.CipherSuite>    wipe(mut s)
    version(s) -> u16                       0x0304 or 0x0303 once ready; under TLS 1.2 suite is the TLS 1.3 suite of the same AEAD
    take_ticket(mut s) -> Option<tls13.Ticket>              client side: the TLS 1.3 session to resume next time
struct secure.Closed { alert: u8, from_peer: bool }
    A failure ends the session. When the alert is ours it is already in tx, protected as the
    connection stands: write tx, then close. Later calls fail the same way and write nothing.
    TLS 1.2 keys cannot be replaced: when AES-GCM keys have sealed 2^24 records, seal writes a
    close_notify in place of the rest and the session fails with Closed { alert: 0 }.

secure.Certs { tls: tls13.Context, .. }                     pass `certs.tls` to feed
    Certs.new(move tickets) -> Certs                        no certificate: every handshake is refused
    Certs.load(sources: Vec<secure.Pair>, previous: Certs, move tickets, seed: [u8; 32], now_ms) -> (Certs, Vec<secure.CertProblem>)
        Pair { names: Vec<str>, cert_path, key_path: str, cert, key: Result<Vec<u8>, str> }    the caller reads the files
        CertProblem { source: u64, message: str, kept_previous: Vec<str>, self_signed: Vec<str> }
    Certs.get(c, sni: [u8]) / configured(c, name: [u8]) -> Option<secure.Slot>      Slot { identity: u32, origin: Origin { Files, SelfSigned } }
    Certs.set_tickets(mut c, move tickets)      Certs.wipe(mut c)
secure.self_signed(name: [u8], seed: [u8; 32], now_ms) -> tls13.Identity fails { SelfSignedError }

secure.ROOTS_ENV / ROOTS_FILES                              where the system's roots are looked for, in order
secure.roots(pem: [u8]) -> tls.TrustStore                   empty for a bundle without a certificate: try the next
secure.verifying(move roots) -> tls13.Trust     secure.unverified() -> tls13.Trust       tlsSkipVerify
secure.origin_name(server_name: Option<str>, ip: [u8]) -> Option<tls.ServerName>
```

Certificate and key files are read as the Rust program reads them: a chain is every `CERTIFICATE`
block of its file and a key the first private key block of its file, whatever text and other blocks
stand around them. A root bundle loses only the blocks that are not certificates.

The certificates of an origin are judged by `tls.verify_server_chain` of Blood's `tls` package, and
a path holds at most six certificate authorities between the leaf and its trust anchor
(`tls13.PATH_MAX`), as in the Rust program. That package reads a certificate by the letter of RFC
5280, where rustls-webpki, which the Rust program verifies with, reads only what it uses. An origin
with one of these is verified by the Rust program and refused here, unless it has `tlsSkipVerify`:

- on a leaf or an authority below the anchor:
  - keyUsage, which webpki does not read: a leaf without digitalSignature or with keyCertSign, an
    authority without keyCertSign, a value that is not minimal DER;
  - a leaf whose extKeyUsage is critical, or names anyExtendedKeyUsage beside serverAuth;
  - an authority whose basicConstraints is not critical, a pathLenConstraint without cA, a BOOLEAN
    written out as FALSE, an extensions list that is empty, a critical cRLDistributionPoints;
  - a serial number that is zero, negative or longer than 20 bytes, and a validity before 2050
    written as GeneralizedTime;
  - a subject or issuer with a string outside the characters of its type (a PrintableString with
    `*`, `@`, `_` or `&`) or with an attribute set that is not sorted;
  - an empty subject without a critical subjectAltName, and a subject beside a critical one;
  - a subjectAltName with an entry that is empty, not ASCII, or an address of neither 4 nor 16
    bytes, even when another entry names the origin; nameConstraints on a leaf;
  - a P-521 or ML-DSA key, and an RSA key with an exponent under 65537 or a modulus whose length
    in bits is not a multiple of 8;
  - a wildcard that would stand for a label that begins `xn--`;
  - a search that needs more than 32 signature checks or 1024 comparisons of name constraints;
- on a trust anchor, of which webpki reads the name, the key and the name constraints alone: one
  past its notAfter; one that is version 1 or carries an unknown critical extension, which
  `secure.roots` leaves out; one that is no authority (no cA, or a keyUsage without keyCertSign)
  and is not the origin's own certificate; an extKeyUsage without serverAuth; its
  pathLenConstraint.

The other way round, three things are taken here that the Rust program refuses: a certificate with
issuerUniqueID or subjectUniqueID, a key under `id-RSASSA-PSS`, and a path whose pathLenConstraint
holds only because a self-issued authority is not counted against it (RFC 5280 section 6.1.4).

### quic

`pkg/quic/api.blood` holds the types and `pkg/quic/endpoint.blood` the calls, as below. A
`Handle` is an index and a generation; a stream is its QUIC id (`u64`).

```
quic.Config { core: Option<u8>, secret: [u8; 32], seed: [u8; 32], max_idle_timeout_ms, handshake_timeout_ms,
    max_bidi_streams, max_uni_streams, stream_receive_window, receive_window, send_window, max_connections, retry_above,
    crypto_buffer_size, max_udp_payload, alpn: Vec<Vec<u8>>, epoch_ms }  every field has quinn's default
quic.Addr { hi: u64, lo: u64, port: u16 }        Addr.v4(a, b, c, d, port) / Addr.v6(ip: [u8; 16], port) / is_v4
    Addr.from_socket(std.sys.SocketAddr) -> Addr     a.socket() -> std.sys.SocketAddr     a.ip() -> std.sys.IpAddr
quic.Transmit { to: Addr, from: Addr, ecn: u8, len: u64, segment: u64 }  len bytes of out, cut every segment bytes
quic.Read { n: u64, end: bool }

Endpoint.new(move cfg: Config) -> Endpoint
Endpoint.receive(mut e, now_ns: u64, from: Addr, to: Addr, ecn: u8, mut d: [u8], certs: tls13.Context)
                                                 one datagram, which is opened in place
Endpoint.transmit(mut e, now_ns: u64, max_datagrams: u64, mut out: Bytes) -> Option<Transmit>
Endpoint.deadline(e) -> Option<u64>              Endpoint.expire(mut e, now_ns: u64)
Endpoint.next_event(mut e) -> Option<Event>
    Connected { conn }                           the handshake finished
    Readable { conn, stream }                    once until a read returns nothing; the first one opens a client's stream
    Writable { conn, stream }                    after a write that took less than it was given
    Stopped { conn, stream, code }               STOP_SENDING; the stream is reset without a call
    Reset { conn, stream, code }                 RESET_STREAM
    Closed { conn, reason: quic.Reason }         TimedOut, Peer { code, application }, Local, Reset, Error { code };
                                                 only for a connection that was Connected, and its last event
Endpoint.read(mut e, conn, stream, mut out: Bytes, max: u64) -> Read
Endpoint.write(mut e, conn, stream, d: [u8]) -> u64          Endpoint.room(e, conn, stream) -> u64
Endpoint.finish(mut e, conn, stream)             Endpoint.reset(mut e, conn, stream, code: u64)
Endpoint.stop(mut e, conn, stream, code: u64)    Endpoint.open_uni(mut e, conn) / open_bidi -> Option<u64>
Endpoint.close(mut e, conn, code: u64, reason: [u8])         Endpoint.close_all(mut e, code, reason)
Endpoint.is_delivered(e, conn) -> bool           the peer has acknowledged every stream byte and end written so far
Endpoint.unanswered(e, conn) -> u64              probe timeouts in a row with no acknowledgement from the peer
Endpoint.heard(e, conn) -> u64                   when the peer's last packet arrived
Endpoint.set_accepting(mut e, bool)              Endpoint.connections(e) -> u64, those in a handshake or closing too
Endpoint.remote(e, conn) -> Option<Addr>         Endpoint.server_name(e, conn, mut out: Bytes) / alpn -> bool
quic.core_of(secret: [u8; 32], d: [u8]) -> Option<u8>        the core a short-header datagram belongs to
quic.is_bidi(stream) / quic.by_client(stream) -> bool
```

The time is nanoseconds of a monotonic clock. `transmit` serves the connections that have
something to send in turn, one call each; the caller repeats it until `.None`, then sleeps until
`deadline` and calls `expire`. `certs` goes to `tls13.Server.feed` as it is. `Config.epoch_ms` is
the Unix time in milliseconds at the zero of that clock: the handshake dates its tickets with it.

`close` and `close_all` give `Closed` at once and leave the connection sending its
CONNECTION_CLOSE for three probe timeouts; a call with the handle of a connection that is closed
does nothing, and `is_delivered` is false for it. A stream's calls do nothing once the stream is
over. `segment` of a `Transmit` is the size of every datagram in `out` but the last, which may be
shorter: the buffer goes to the socket in one call with that as its segment size.

An endpoint's connection ids are eight bytes: `Config.core`, three random bytes, and four bytes
of a keyed hash of the first four, so `core_of` names the core of a short-header datagram without
a table and nobody else can aim one at a core. For a long header it answers `.None`: a handshake
stays on the core its first packet arrived at. A datagram for an id this core gave out and no
longer knows is answered with a stateless reset. With `retry_above` handshakes in progress a
first packet without a token gets a Retry, and with `max_connections` open or after
`set_accepting(false)` it is refused. The congestion controller is CUBIC with pacing, as quinn's
default is.

What `quic` asks of `tls13.Server`: handshake bytes in and out per encryption level (Initial,
Handshake, 1-RTT), with partial messages kept inside and bounded; the cipher suite and both
traffic secrets of a level as soon as they exist; the client's `quic_transport_parameters`
extension as bytes, and ours given at construction; the ALPN and server name; whether the
handshake is complete; an alert code on failure. No 0-RTT and no early data.

### upstream

Connections and requests are the core's: here they are `u64`s it chose. Times are the core's
monotonic milliseconds, and `now_s` whole seconds of a monotonic clock that all cores read alike.

```
upstream.Upstreams: linear; the origins' health and the pools' tables, one holder per core, health shared between them
    Upstreams.empty() / next(previous, origins: [plan.OriginSpec], pools: [plan.PoolPlan]) -> Upstreams   on the control thread
    share(up) -> Upstreams / release(move up)     eligible(up, origin: u16, now_s) -> bool

upstream.Pools: what a core keeps of its origins for as long as it lives
    Pools.new()
    adopt(mut l, move up, origins, seed, mut closing: Vec<u64>) -> Table      a new generation; close what is in `closing`
    retire(mut l, move t: Table)                                              once no request uses the generation
    opened / closed(mut l, slot)      every connection          began / ended(mut l, slot)      every attempt of a pool target
    checkout(mut l, slot) -> Option<u64>      checkin(mut l, slot, conn, now_ms) -> Kept | Handed { job } | Close
    forget(mut l, slot, conn) -> bool         an idle connection the poll found closed
    sweep(mut l, current: Table, now_ms, mut closing)      shed(mut l, mut closing) -> bool
    found_no_port(mut l, slot, now_ms) -> bool      held_back(mut l, slot, now_ms) -> Option<u64>
    wait(mut l, slot, job)     unwait(mut l, slot, job) -> bool
    resolved(l, slot, now_ms) -> [SocketAddr]       remember(mut l, slot, addrs, now_ms)
    refused(mut l, slot, addr)                      an address of the name that took no connection
upstream.Table: linear; one generation on one core. Table.slot(t, origin: u16) -> u32 is what connections carry
    pick(mut t, l: Pools, pool: u16, tried: [u16], hash: Option<u64>, now_s) -> Origin(u16) | None { retry_after }
        `hash` is route.key_hash(k, x, 0) under a `.Hash(k)` policy

upstream.Attempts: one request's attempts
    start(mut a, target: plan.Target)     is_pool(a) -> bool
    next(a, mut t, l, hash, now_s) -> Origin(u16) | Failed(Failure) | NoOrigin { retry_after }
    settle(mut a, t, mut l, origin, ended: Answered(status) | Failed(Failure), replayable, now_s) -> Settled { again, ejected_until }
upstream.replayable(method, body_read, hints_sent)     redials(failure, reused, response_began, replayable)     Failure.status(f) -> u16

upstream.Probes: a core's active checks
    Probes.new(core, cores, seed)     adopt(mut p, t, origins, now_ms)     deadline(p) -> Option<u64>
    next(mut p, now_ms) -> Option<ProbeStart { ticket, origin }>             until it answers none
    finished(mut p, current: Table, ticket, passed) -> Option<Verdict { origin, down }>
```

### observe

```
observe.Hub: linear; the totals of the process, by label, for as long as it runs; every holder adds to the same ones
Hub.new(version: str, started_us: u64) -> Hub           share(h) -> Hub           release(move h)
Hub.serving(h, generation: u64)                         before the reload's answer goes out
Hub.reloaded(h, ok: bool)                               every reload, applied or rejected

observe.Files: linear; the open log files of one generation, by the index in `Plan.access_logs`
Files.open(paths: [str], mut failures: Vec<observe.OpenFailure>) -> Files needs { sys.Os }     OpenFailure { path, errno }
Files.share(f) -> Files                                 Files.release(move f) needs { sys.Os }  the last one closes them

observe.Local: linear; one core's accounting of one generation, with or without metrics and logs
Local.new(hub: Hub, files: Files, p: plan.Plan) -> Local        takes shares of both; the control loop makes one per core
Local.tick(mut l, now_ns) -> u64 needs { sys.Os }       once a second for every generation a core still holds: adds the
                                                        counts to the hub, writes the lines, answers how many were dropped
Local.supersede(mut l) needs { sys.Os }                 when the core adopts the next generation, before its first request:
                                                        writes what is buffered; later lines are written at once
Local.release(move l, now_ns) needs { sys.Os }          with the generation; nothing counted is lost

observe.start(mut l, o: plan.Observe, mut x, now_ns) -> Started          Copy; before any rewrite; only for a site with `observe`
observe.upstream_started(mut x, now_ns)                 before the first attempt
observe.upstream_answered(mut x, status: u16, now_ns)   the last attempt's response head
observe.upstream_failed(mut x, cause: observe.Cause, now_ns)             Connect, Timeout, Tls, Reset, Status
observe.finish(mut l, s: Started, x, status: u16, bytes: u64, now_ns, unix_ms: u64) needs { sys.Os }
                                                        once, when the response or tunnel ends; the Local of its start
Local.accepted / closed(mut l, listener: plan.ListenerKey)      Local.handshake(mut l, listener, ok: bool)
                                                        any Local will do: use the current generation's
Local.began / ended(mut l, origin: u16)                 a request of a pool in flight; both on the same Local
Local.retried / hint_dropped(mut l, origin: u16)        an attempt moved off the origin; a 103 not passed on

observe.render(mut l, now_ns, process: observe.Process, healthy: |u16| -> bool, evictions: |u16| -> u64, mut out: Bytes)
                                                        the body of a `metrics` step, of type observe.CONTENT_TYPE;
                                                        `healthy` takes an origin, `evictions` a limit table
observe.series(p: plan.Plan) -> u64                     the most series a plan exposes, for `check`
observe.Process.read() -> Process needs { sys.Os }      the process's own figures, read for each scrape

observe.log.error / warn / info(text: str) needs { sys.Os }     one line on stderr with its journald priority
observe.log.debug(text)                                 callers ask `observe.log.wants_debug(UPSTREAMER_DEBUG)` once
```

A limit rejection is read from `x.refused`, the request's series from `x.route`, its origin from
`x.origin`. Counts are plain memory of the core; only `tick`, `release` and `render` lock the hub.

A package that uses it writes `Dep { name: "observe", allow_ffi: true }`, without which the tests of
`observe` may not provide `sys.Os`.

### sys

`provide { sys.Os }` stands in `main` and in tests only, and a package that has it needs
`Dep { name: "sys", allow_ffi: true }` and, in `package.blood`, `ffi: Ffi {}`.

```
sys.ignore_sigpipe()                                    first thing in main
Poller.open() / add(fd, token) / add_reader / modify / remove / wait(mut p, ms) -> u64 / event(i) -> Event
    Event { token, readable, writable, hangup }         edge-triggered
Poller.waker(p, token) -> Waker                         Copy; Waker.wake(w) from any thread
sys.listen_tcp(addr) -> i32        accept(listener) -> Accepted { fd, peer }
sys.connect_tcp(addr) -> i32       connect_result(fd) once it is writable
sys.read(fd, mut b: Bytes, max) -> u64      write(fd, d) / write2(fd, a, b) -> u64
sys.Gather: push slices, then write(g, fd) -> u64
sys.sendfile(sock, file, offset, len) -> u64            shutdown_write / close / local_addr / peer_addr
sys.pending(fd) -> Pending { Nothing, Bytes, Closed }   is_reusable(fd) -> bool   unsent(fd) -> Option<u64>
sys.open_read(root, rel) -> i32    facts(fd) / facts_at(root, rel) -> FileFacts { kind, size, mtime_ns, dev, ino }
sys.pread(fd, mut b: Bytes, offset, len) -> u64         open_append(path) -> i32   append(fd, d) -> u64
sys.Udp.open(addr) / fd(u) / local(u)
Udp.receive(mut u) -> u64          until would_block; datagram(i) -> Datagram { from, to, ecn, start, len }; data(mut u, d) -> [u8]
Udp.send(mut u, to, from: IpAddr, ecn, d: [u8], segment) -> u64     bytes that left: go on from there
sys.monotonic_ns() -> u64          wall_time() -> WallTime { s, ns }
sys.open_signals() -> i32          before any thread starts; next_signal(fd) -> Option<Signal { Hangup, Interrupt, Terminate }>
sys.listen_unix(path) / connect_unix(path) -> i32       remove_file(path)
sys.Notifier.open(name) / notify(n, state)              name is the value of NOTIFY_SOCKET
sys.open_questions() -> Channel<Question>               one per process; answer_questions(q) fills a thread of its own
sys.Lookups.new(waker) / ask(l, q, tag, host, port) / next(l) -> Option<Answer { tag, addrs, error }>
sys.literal_addr(host, port) -> Option<SocketAddr>      an address needs no lookup
sys.allowed_cpus() -> Vec<u32>     pin(cpu)             ProcessFacts.read() -> ProcessFacts
sys.would_block / is_reset / is_refused / is_exhausted / is_missing (e: std.os.Errno) -> bool
```

## The core

`serve.Core` owns every slab. An event handler takes the boxes it works on out of their slabs
(`Vec.replace` with `.None`), passes them down by `mut`, and puts them back when it returns. So
a function's arguments say exactly what it can touch, and nothing calls back into a connection
that is being handled: work for another connection goes on the core's ready queue, which the
loop drains before it polls again.

- `Client`: a socket, its transport (cleartext or `secure.Session`), its protocol (HTTP/1.1
  state, an `h2.Engine`, or a tunnel), bytes read and not used, bytes made and not sent.
- `Job`: an `exchange.Exchange`, where its response comes from (nothing, bytes, a file, an
  upstream connection), its compressor, its deadlines and its accounting. HTTP/1.1 has one at a
  time, HTTP/2 and HTTP/3 one per stream.
- `Up`: a socket to an origin, its transport, the parser of its response, and the job it serves.

Backpressure is a rule at both ends: a source is read only while the sink has room (a bounded
output buffer for HTTP/1.1, flow control windows for HTTP/2 and HTTP/3), and a sink that gets
room again puts its job on the ready queue. No body is ever held whole.

A job of an HTTP/2 connection that its origin moves adds to the connection's output and leaves the
write to the end of the loop's turn (`Rt.owe_run`), so what many origins answered in one turn goes
out in one write. Output past the engine's high mark is written at once.

Timers are one wheel of connection and job deadlines, checked once per turn of the loop. The
clock is read once per turn, but for the times of an observed request, which often begins and ends
in one turn: observe.blood reads the clock for each.

What only a driver knows it tells the accounting: `obs_handshake(r, listener, ok)` once for every TLS
handshake over TCP, `obs_hint_dropped(g, j)` for a 103 that a step with `earlyHints` did not pass on,
and `Rt.closed` gets the listener of every connection that ends. `j.sent` counts body bytes as
HTTP/1.1 frames them on the wire, and as DATA payload in HTTP/2 and HTTP/3.

A generation is owned by its core and counted by the jobs that use it. A job finishes under the
generation it started with; the next request of a connection takes the current one.

The package is cut so that each part has a file of its own, whose functions the rest calls at fixed
points:

| file | part |
| --- | --- |
| loop.blood, slab.blood, sock.blood, types.blood, face.blood | the loop, the slabs and timers, a stream socket, the types, the control loop's face |
| pipeline.blood | `handle`: site, routes, outcome, error routes, the final header edits |
| proxy.blood | attempts, origin connections, the response head, tunnels |
| compress.blood | compression of a response, in memory or piece by piece as its driver asks |
| client.blood | the HTTP/1.1 driver |
| drivers.blood | what the pipeline and the proxy ask of a client's protocol, by `Client.kind` |
| h2.blood, h3.blood | the HTTP/2 and HTTP/3 drivers; h3.blood also owns the UDP sockets |
| stream.blood | what those two share: a connection's jobs by stream (`Streams`), and one stream's response, bodies and early hints on an engine of either protocol (`Mux`) |
| tls.blood | `secure.Session` under a `Sock`, towards clients and origins, and what a generation holds for it |
| observe.blood | request records, the per-generation `observe.Local`, the `metrics` step |
| probes.blood | active health checks |
| names.blood | lookups of origins' names, and the dial both proxying and probes use |

### Sockets, encrypted or not

A driver reads a `Sock` with `fill` into `rx` and sends with `send_with` or `send2`, and does not
know whether the bytes are encrypted. It never writes to `tx` itself: over TLS `tx` holds records.
`Rt.lend(mut c.s)` before a read gives the socket its buffers from the core's spare ones, and
`Rt.take_back(mut c.s)` returns the empty ones when the connection goes idle. `Sock.end` closes a
connection between two messages, with the closure alert over TLS; setting `dead` alone closes one
that was cut off, without it.

### A response's body

When `client_respond` runs, `j.source` says where the body comes from and the rest is decided:

| `j.encoded` | `j.coder` | the driver |
| --- | --- | --- |
| false | none | sends the source; its length is `j.source_len()`, or the framing of `Source.Up` |
| true | set | announces no length and sends what `compress_file` or `compress_up` make |
| true | none | a HEAD: writes the head without a length |

```
compress_file(mut r, mut j, mut out: Bytes) -> Piece needs { sys.Os }            j.source is File
compress_up(mut r, mut j, mut u: Up, mut out: Bytes) -> Piece needs { sys.Os }   j.source is Up; in response_body
enum Piece { More, Wait, End, Broken }
```

Each call appends one piece to `out`, made of at most `RELAY_SIZE` bytes of the source and of what
`u.s.rx` holds. `More`: call again while the client takes the body, a few times a turn, then
`r.wake` the job. `Wait`: the origin has nothing now, and everything it sent is in `out`; the job's
token runs when more comes. `End`: `out` has the end of the body. `Broken`: the body cannot be
completed. `out` is the driver's: a client that takes nothing keeps no more than one piece waiting
when the driver calls only with `out` sent. What a stream of HTTP/2 or HTTP/3 has no room for waits in
`j.made`. `Rt.free_job` gives the compressor of a body that did
not end back.

### A connection to an origin

An attempt has one deadline, `j.deadline`, for the lookup of the name, every address it dials, the TLS
handshake and the waits below. An address that takes no connection is followed by the next one. When a
dial finds no free local port (`NO_PORT` of `Rt.dial`) and the core has connections to the origin,
the job waits in the queue of the pools (`j.waiting`): the next connection given back is its own, in
`UpPhase.Handed`, and after `NO_PORT_RETRY_MS` it dials again. A process out of file descriptors
closes the core's idle connections to origins, for a dial as for an accept.

`Rt.rng.next()` gives 32 bytes that no peer can guess, without a system call: seeds and keys of
handshakes come from it.

### QUIC listeners

A QUIC listener is, on each core, one UDP socket and one `quic.Endpoint` (`H3Sock`), and each of
its connections a `Client` without a descriptor whose `h3` holds its `h3.Engine`. One run of
`h3_event` reads the socket, runs the endpoint's timers, gives every event of the endpoint to the
engine of its connection, takes that connection's turn, and sends what the endpoint has. A job
that moves at another time takes its connection's turn at once and queues the socket's run
(`h3_queue`) for the end of the loop's turn. The endpoint's deadline is one entry of the core's
timers; the engines' deadlines are those of their clients.

The kernel picks a core's socket by a datagram's addresses, so a client whose address changed may
reach a core that does not have its connection. With a `Steer`, the endpoints issue connection ids
that name their core (`quic.Config.core`), a socket that reads a datagram with a short header and
another core's id appends it to that core's inbox and wakes it, and the owner takes its inbox when
its poller is woken (`h3_mail`). A handshake stays where its first packet arrived.

A listener that the plan drops, or a core that drains, stops taking connections
(`Endpoint.set_accepting`) and keeps its socket until the endpoint's last connection is gone. A
listener that comes back meanwhile takes the same socket again. The endpoint is built when the
socket is bound, with the stream limit and the idle timeout of the plan of that moment.

### What the control loop sees of a core

```
serve.run(index: u16, cores: u16, inbox: serve.Mailbox, reports: std.sync.Channel<serve.FromCore>,
          questions: std.sync.Channel<sys.Question>) -> i32 needs { sys.Os, std.sys.Clock }
    the body of core `index` of `cores`; returns 0 after Drained, an errno when it could not start

serve.Mailbox.new() / close(move b) needs { sys.Os }
Mailbox.install(b, move g: Generation) / drain(b, deadline_ns: u64) / stop(b)   needs { sys.Os }; each posts one ToCore
Mailbox.tickets(b, move k: tls13.TicketKeys)                                    the ticket keys rotated
serve.Generation.new(move p: plan.Plan) / release(move g)
Generation.with_limits(move g, move t: limit.Tables) / with_upstreams(move g, move up: upstream.Upstreams) -> Generation
Generation.with_observe(move g, move l: observe.Local) -> Generation needs { sys.Os }       this core's accounting
Generation.with_tls(move g, move certs: secure.Certs, move trust: Option<Shared<tls13.Trust>>, seed: [u8; 32]) -> Generation
    this core's copy of the certificates and ticket keys (`g.tls.certs.tls` is the `tls13.Context` of a
    server handshake), the roots for origins, and random bytes for the core's `Rng`
serve.Steer.new(secret: [u8; 32]) / share(s) -> Steer / release(move s)         one for the life of the process
Generation.with_steer(move g, move s: serve.Steer) -> Generation
    a share of what the cores share for QUIC: the secret their connection ids are made under and
    the inboxes through which they pass each other datagrams
serve.now_ns() -> u64
```

`questions` is where a core asks for the addresses of an origin's name (`sys.Lookups.ask`). Inside
the core, `r.names.ask(host, port)` answers the number of a lookup, one per name at a time, and
`read_answers` gives its addresses to every job (`j.lookup`) and probe that waits for that number. The
control loop holds that queue as `Group.questions`, runs `sys.answer_questions` on it in four threads
of the cores' group, and closes it when every core has ended.

```
linear enum ToCore { Install(Generation), Tickets(tls13.TicketKeys), Drain { deadline_ns: u64 }, Stop }
enum FromCore {
    Listening { core, generation }, BindFailed { core, generation, addr, errno },
    Adopted { core, generation }, Drained { core },
}
```

The control loop makes one `Mailbox` per core and keeps it for the life of the process; the
core's thread borrows it (`std.tasks.run_workers` with the mailboxes in a `Vec`). `post` queues
the message and wakes the core's poller, so a core asleep in its wait reads
its mailbox at once. A message to a core that has ended is released.

A `Generation` is linear and belongs to one core: its own clone of the plan and its handles on
what the cores share (limit tables, origin health, the metrics hub, certificates). The control
loop builds one per core for every load. Parts are added to it with `Generation.with_*`
functions as their packages exist, so `Generation.new(plan)` alone always works. A core keeps a
generation until the last request that started under it has ended, then releases it.

The order of a core's life:

1. The control loop posts `Install` with the first generation, then starts the thread. The core
   binds every listener of the plan with `SO_REUSEPORT` and reports `Listening`, or one
   `BindFailed` for each address that failed, and then ends: a start fails as a whole.
2. Each later `Install` makes the listeners match the new plan by `ListenerKey`: new ones are
   bound, dropped ones are closed and their connections live on. The core reports a
   `BindFailed` for each address it could not bind (it is tried again by the next install that
   still names it) and then `Adopted`. Requests in flight end under the generation they began
   with.
3. `Drain { deadline_ns }` closes the listeners and the idle connections; a request in flight
   is answered with `Connection: close` (HTTP/1.1) or after a GOAWAY (HTTP/2, HTTP/3). What is
   open at `deadline_ns`, a reading of `serve.now_ns()`, is cut. `Stop` is a drain whose
   deadline has passed. Either ends with `Drained`, the core's last report, and `run` returns.
