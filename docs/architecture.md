# Architecture

upstreamer is a reverse proxy and static file server. On NixOS you configure it with Nix options,
the module writes one JSON file, and `upstreamer check` validates that file when the system
builds. Anywhere else you write the same schema as a TOML file, which [config.md](config.md)
documents. At run time one thread per CPU serves HTTP/1.1, HTTP/2 and HTTP/3 over TLS, and every
protocol feeds the same request pipeline.

## The request path

Data moves through these types, in the order a request meets them:

1. `config::Config` is the JSON schema. It is the only definition of the config language.
2. `plan::compile::compile` turns a config into a `plan::Plan`. The plan is immutable and
   shared by every core through an `Arc`. Vars, regexes, origins and sites are indices in it,
   includes are spliced, and templates are parsed.
3. Each core builds a `runtime::CoreSnapshot` from the plan when a new generation arrives. The
   snapshot holds the core's own rustls configs.
4. A protocol driver (`proto::h1::server`, `proto::h2`, `proto::h3`) fills an
   `exchange::Exchange` with the request head (`msg::RequestHead`) and calls
   `pipeline::handle`.
5. `pipeline::handle` picks the site by listener and host, then runs `route::run`. The router is a
   pure function over the plan and the exchange. It returns a `route::Outcome`, with every
   template already expanded into the exchange's arena. At an auth step it stops with
   `Outcome::Auth`. `auth::run` then does the check and continues with `route::resume`.
6. The pipeline answers the outcome with `proxy::forward`, `cache::answer`, `files::serve`, a
   local response, a redirect or an error. An error status goes through the site's error routes.
7. `pipeline::finalize` applies the header edits in one fixed order, and the driver writes the
   `pipeline::Response`. Its `body::Body` is a closed enum, so each driver picks the cheapest
   transfer for each kind of body: writev, sendfile, an in-place relay, or DATA frames.
8. For a site that logs, or under a plan that collects metrics, the pipeline also returns an
   `observe::Started`, and the driver completes it with `observe::finish` once the response or
   tunnel is over.

Features the config does not name are absent from the plan, so the request path never tests for
them:

- A single origin without health settings is `plan::Target::Origin`.
- A site without a `limit` step has no `plan::Action::Limit`.
- A plan without a `metrics` step stores no route slot and gives no site an `Observe` for metrics.
- A plan without a cached step has no store, and its proxy steps are `plan::Terminal::Proxy`,
  never `Cached`.
- A plan without an auth step has no `identity`, and its requests' paths are not judged.
- A plan without `trustedProxies` has no `trust`.
- A plan without in-process ACME has no challenge step.

## Modules

The crate is one library with private modules. Its public items are `run`, `check`,
`reload`, `purge`, `convert`, `Diagnostic` and their argument and result types, in `src/lib.rs`. `src/main.rs` is the
command line.

| file | owns |
|---|---|
| `src/config/mod.rs` | the schema and its parsers (JSON or TOML by extension), with errors that carry the JSON pointer of the failing value |
| `src/config/toml.rs` | TOML to the JSON value of the same document, with positions for diagnostics |
| `src/config/toml/convert.rs` | the conversion in both directions. `upstreamer convert` reaches it through `upstreamer::convert` |
| `src/main.rs` | the command line: `run`, `check`, `reload`, `purge`, `example` and `convert`, and the summary `check` prints |
| `src/config/forward.rs`, `src/plan/compile/forward.rs` | the schema of `forwards`, and its lowering to `TcpPlan`s and `UdpPlan`s, listeners, origins and pools |
| `src/config/trust.rs`, `src/config/acme.rs` | the schema of `trustedProxies` and of in-process ACME |
| `src/plan/mod.rs` | the compiled plan's types and `Diagnostic` |
| `src/plan/load.rs` | reading a config into a plan for `run` and `check`, locating diagnostics, `check`'s costs |
| `src/plan/compile.rs` | config to plan: includes, var interning, templates, matchers, listeners |
| `src/plan/compile/upstream.rs` | proxy targets: origins by identity, pools by value |
| `src/plan/compile/limit.rs`, `src/plan/compile/key.rs` | `limit` steps, and the request keys of limits and hash balancing |
| `src/plan/compile/labels.rs` | route slots, the `metrics` step, each site's `Observe` |
| `src/plan/compile/trust.rs`, `src/plan/compile/acme.rs` | `trustedProxies`, and a site's `tls.acme` |
| `src/plan/cond.rs` | compiled matchers |
| `src/plan/host.rs` | host to site lookup per listener |
| `src/plan/template.rs` | template parsing and expansion |
| `src/route.rs` | the step interpreter and matcher evaluation |
| `src/msg.rs` | request and response heads, header fields, clean paths, rewrites |
| `src/interim.rs` | 1xx responses, from an origin or the proxy, on the way to the client |
| `src/exchange.rs` | per-request state, its arena, and the per-core exchange pool |
| `src/body.rs` | response and request bodies, and the count of a request body under a `maxBody` limit |
| `src/pipeline.rs` | site choice, error routes, header finalisation |
| `src/proto/h1/codec.rs` | HTTP/1.1 parsing, framing and serialisation, without IO |
| `src/proto/h1/server.rs` | the HTTP/1.1 connection driver |
| `src/proto/h1/client.rs` | the upstream request head |
| `src/proto/h2/` | the HTTP/2 connection engine (frames, HPACK, flow control, limits) and its driver |
| `src/proto/h2/client.rs`, `origin.rs` | the client side of an HTTP/2 connection without IO, and an origin's connection: its task and the streams that requests hold on it |
| `src/proto/h1/duplex.rs` | a response written to an HTTP/1.1 client while the rest of its request is read |
| `src/proto/h3/` | the HTTP/3 layer on QUIC streams: frames bounded by their declared length, the connection with its control and QPACK streams, request streams |
| `src/proto/h3.rs` | the HTTP/3 connection driver |
| `src/proto/head.rs`, `qpack.rs`, `huffman.rs` | the request head builder of HTTP/2 and HTTP/3, QPACK field sections, the Huffman code HPACK and QPACK share |
| `src/proxy/mod.rs` | forwarding to a target (one origin or a pool), dialling, the retry rule |
| `src/proxy/pool.rs` | per-core idle upstream connections, requests in flight and failures per origin, per-pool state, by `Upstreams` epoch |
| `src/proxy/http2.rs` | forwarding to an HTTP/2 origin: a request's try on a stream, what is left of its body beside the response |
| `src/proxy/http2/links.rs` | a core's HTTP/2 connections to one origin, and the one dial at a time that adds to them |
| `src/forward/origin.rs` | the search for an origin that takes a forward's client, and the client's hold on it |
| `src/forward/tcp.rs` | a forward's connection: dialling the origin, what it counts for, a health check |
| `src/forward/flow.rs` | the bytes of a connection on their way, both directions in one task |
| `src/forward/moving.rs` | a forward's connections that move during a handover, given and taken |
| `src/forward/proxy_protocol.rs` | the PROXY protocol header an origin can be sent |
| `src/forward/udp.rs` | a UDP forward's sessions on one core: opening them, passing answers on, ending them |
| `src/upstream/mod.rs` | `Upstreams` (the origins and pool members of an epoch) and the control thread's `Registry` |
| `src/upstream/balance.rs`, `health.rs`, `tables.rs`, `maglev.rs` | picking an origin, health cells and probes, per-policy member tables |
| `src/key.rs` | request keys for hash balancing and limits |
| `src/auth.rs` | auth steps: the fields no client may send, how the route goes on after a check, what a refusal leaves |
| `src/auth/forward.rs` | `forwardAuth`: the request to the auth server, what its answer does to the request and the response |
| `src/auth/basic.rs`, `logins.rs`, `password.rs` | `basicAuth`: the login in a request, the threads that hash, the logins that were right, bcrypt and argon2id hashes |
| `src/config/auth.rs`, `src/plan/compile/auth.rs`, `auth/basic.rs` | the schema of the auth steps, the lowering of `forwardAuth` to a proxy plan of its own, the users of `basicAuth` |
| `src/limit.rs` | rate-limit tables shared by every core |
| `src/metrics/` | per-snapshot counters, the hub cores publish to, the exposition |
| `src/observe.rs` | what a finished request records: its access log line and its metrics |
| `src/discover/` | discovery sources (Kubernetes behind the `kubernetes` feature) |
| `src/trust.rs` | the client address a trusted proxy forwards |
| `src/acme/` | in-process ACME: the client on the control thread and the validation answers |
| `src/proxy/relay.rs` | body relays and upgraded tunnels |
| `src/files/mod.rs` | the static file server |
| `src/files/catalog.rs` | the per-core cache of file facts, descriptors and small files |
| `src/files/negotiate.rs` | content coding choice, conditionals, ranges, content types |
| `src/encode.rs` | dynamic compression |
| `src/cache/policy.rs` | the rules of a shared cache, without IO or a clock: what may be stored, freshness and age, stale answers, the merge of a 304, Vary, `Cache-Status` |
| `src/cache/answer.rs` | how the cache answers a request: the key, hits, the one request that asks the origin for all, stale answers, invalidation |
| `src/cache/compressed.rs` | the compressed copy an `encode` step makes of a stored body, stored as an object of its own |
| `src/cache/slices.rs` | files stored in slices: the object stored in place of the file, which part an origin's 206 is, and the body that goes from slice to slice |
| `src/cache/copy.rs`, `record.rs` | an origin's body copied for the store as it passes to the client; the stored form of a head |
| `src/cache/purge.rs` | which responses `upstreamer purge` removes, by matching the URLs a visitor sees against keys and records |
| `src/cache/store/` | the store: a mapping of a fixed size in segments, the index in shards, each core's view of it, fills, eviction. It knows nothing of HTTP |
| `src/cache/store/disk/` | bodies in files, and the one thread that works on them: writing, eviction, the index a stop or a handover leaves, what a process invalidates after it has handed over |
| `src/cache/store/handover/` | sending the store in memory to the process that takes over: the stream's format, the thread that sends, the one that receives |
| `src/plan/compile/cache.rs` | `[cache]` and `proxy.cache` to plan: what the key is made of, which steps invalidate |
| `src/tls/mod.rs` | the certificate store, server and client configs, session tickets, handshakes |
| `src/tls/record.rs` | the record layer of an established TLS connection: its keys and sequence numbers, sealing and opening in the caller's buffers, a session as plain data and back |
| `src/tls/schedule.rs` | the TLS 1.3 key schedule after the handshake: the keys and secrets that follow from the traffic secrets rustls derived |
| `src/net/mod.rs` | sockets and transports |
| `src/net/queue.rs` | connections on a queue of Epitaph's kernel, in builds for Epitaph only |
| `src/net/queue/datagrams.rs` | the sockets of UDP forwards on that queue |
| `src/net/splice.rs` | moving bytes between two sockets inside the kernel through a pipe, and a core's spare pipes (Linux) |
| `src/net/udp.rs` | sockets whose datagrams go on to another socket: receiving and sending many with one call, runs of equal datagrams (Linux) |
| `src/net/listen.rs` | per-core listening sockets |
| `src/net/quic.rs` | a QUIC listener on one core: the driver of its socket, its timers and its sends, over `quinn-proto` |
| `src/net/quic/conn.rs`, `steer.rs` | QUIC connections and streams as tasks hold them; passing a datagram to the core that has its connection |
| `src/net/buf.rs` | per-core buffer pools |
| `src/descriptors.rs` | the limit on open files, and the kernel's table of them grown before it is needed |
| `src/runtime/mod.rs` | cores, generations, snapshots |
| `src/runtime/control.rs` | startup, reload, discovery and ACME publishes, shutdown, systemd notification |
| `src/runtime/image.rs` | on Linux, unmaps the program's code and constants after a start or a reload, so that only what serves comes back |
| `src/runtime/handover.rs` | replacing the running program: the document between the two processes, starting the successor, following the predecessor |
| `src/runtime/handover/channel.rs` | the channel a tunnel is sent on, a Unix stream socket between a core of each process: one length-prefixed message with the tunnel's two sockets as ancillary data, one byte of answer |
| `src/runtime/handover/moving.rs` | tunnels that move during a handover, on the core that sends one and on the core that takes it |
| `src/runtime/handover/tunnel.rs`, `stream.rs` | the bounded, versioned encodings of a tunnel and of a forward's connection without their sockets, each as one message |
| `src/runtime/handover/wire.rs` | the parts both messages are made of |
| `src/runtime/reload.rs` | the reload socket: its protocol, the control thread's end, and the client behind `upstreamer reload` and `upstreamer purge` |
| `src/access.rs` | access log line format, the files of a generation, and each core's buffered writer |
| `src/log.rs` | logging to stderr with journald priority prefixes |

## Shared types and signatures

Change one of these only together with every module that uses it.

- `msg`: `RequestHead`, `ResponseHead`, `Fields`, `Known`, `HeaderName`, `Status`, `Method`,
  `CleanPath`, `clean_path`. A head keeps everything in one buffer that its exchange recycles.
  Producers fill a request head with `set_line`, `push_field` and `set_host`.
- `exchange`: `Exchange`, `ConnInfo`, `Arena`, `ASpan`, `Pending`, `ExchangePool`.
- `body`: `Body` and `RequestBody`.
- `config`: every schema type, `Format`, `parse_config(format, bytes)` and
  `parse_fragment(format, bytes)`.
- `plan`: `Plan`, `SitePlan`, `Block`, `Step`, `Action`, `Terminal`, the `*Plan` types,
  `Target`, `OriginSpec` and `OriginKey`, `KeyPlan`, `RouteSlot`, `Observe`, `ListenerKey`,
  `CertSource`, `ServerParams` and the id types.
- `pipeline::handle(core, snapshot, exchange, body, interim, response) -> Option<observe::Started>`,
  which every driver calls, and `observe::finish(core, snapshot, exchange, started, status,
  bytes)`, which it calls once the response is sent.
- `upstream::{Upstreams, Origin, Members, Registry}`, `proxy::pool::{Pools, OriginLocal, Busy}`,
  `proxy::dial(core, upstreams, id, timeout)`.
- `runtime::{Generation, CoreSnapshot}` and `runtime::control::Live`: what each feature
  publishes to the cores and keeps across generations.
- `exchange::Exchange::{client, route, origin, refused, upstream}`.
- `net::Socket`: `from_fd`, `connect`, `read`, `write_all_vectored`, `readable`,
  `hung_up_or_readable`, `sendfile`, `fd`.
- `route::{run, run_error, Outcome, Effects}`, `files::serve`, `encode::{decide, wrap}`,
  `tls::{load, CertStore, server_config}`.

## Invariants the types carry

- Only `msg::clean_path` and the head's own edits make a `CleanPath`. It is decoded and has no
  `.` or `..` segment, so a file root joined with it cannot escape the root.
- `msg::Target::Original` means the client's request-target goes upstream byte for byte. Only
  `rewrite` and a `stripPrefix` the raw bytes cannot follow switch to `Target::Rebuilt`, so
  signed S3 requests keep their signature.
- A step has exactly one action. The schema rejects a second one, so a misspelt key is an
  error and never a different step.
- `{re.N}` reads the capture group of the regex in the same step's `when`. Captures are
  cleared before every step.
- Config header operations cannot name framing headers (`msg::Known::framing`). The codec
  writes those.
- Listeners are derived from the sites and the forwards, and certificate names from the sites.
- `route::Outcome` borrows only the plan, and everything per request lives in the exchange.

## Rules the compiler does not check

Each rule names what goes wrong when code breaks it.

Connections and buffers:

- `net::TlsStream::write_all_vectored` and `write_records` are not cancel-safe. A write dropped
  halfway leaves a partial record on the wire, and the client ends the connection.
- `net::queue::Lent` never lives across an `.await`. The core cannot move those bytes, so a task
  has them only between two waits. In `Queued`, `served` stays declared before the descriptor, so
  that the queue learns of the end first.
- A buffer from `BufPool::take_filled` goes back through `put_filled` only at its full length. Any
  other goes through `put`.
- `H1Body::raw` and `next_chunk` are not mixed on one body. `raw` returns chunk syntax, and
  `next_chunk` has read past it.
- A field is `clean` only when it holds no CR, LF or NUL. A parser that refuses them sets the
  flag, and so does the proxy for bytes of its own. The writer does not look again, so a wrong
  flag splits a header.
- `relay_records` asks the origin's socket for as much as the records hold, not for what is left of
  the body. A read that gets all it asked for leaves the socket marked readable, and the pool drops
  such a connection.

HTTP/2 origins:

- `h2::client::Client` decodes the field block of every stream, also of one that is gone. The
  compression state is the connection's, so a block left out garbles the heads of other requests.
- A protocol driver takes `Body::take_upload` before it writes a response, and runs it beside the
  body. A driver that leaves it there waits for an origin that waits for the rest of the request.
- Nothing about a request's body is retried once `Upload::begun` is set. Its bytes are gone, and a
  second origin would get a request without its start.

Response cache:

- Bytes in a segment are written once. The index says what is stored, and the answers of
  `Segment::is_retired` and `Store::stores` hold only under the lock of the key's shard.
- `Store::tell` comes after the removal in this process. In the other order, a handover between
  the two sends a response that is then removed.
- Each bit of `index::Used`, one for memory and one for disk, is cleared only by the code that
  evicts there, and only along with a new epoch.

Handover and restart:

- `control::promote` stops every core from accepting, then tells the service manager, then the
  successor. In another order this process gets connections that came after the reload was
  reported.
- `Core::pause` aborts the accept tasks, so `accept_loop` holds no connection at an `.await`.
- `control::SAVE` stays below the five seconds that `TimeoutStopSec` in `nix/module.nix` adds to
  the drain. Past them systemd kills the process before it has written the cache's index.

Steps and logins:

- `pipeline::finalize` keeps its order: `Alt-Svc` and HSTS, site headers, step headers,
  `Retry-After`, the fields of the auth steps, those of a 304, compression, `Vary`. So a site or a step can change or
  remove the first two, and compression sees the head as the steps left it.
- `files::find` answers 404 for a sidecar's own name and for a file's name with a slash at the end.
  Otherwise a step that guards the file by name does not match, and the file is served.
- `auth::forward::goes` keeps what a client claims about its request (`X-Forwarded-*`,
  `X-Original-*`, `X-Rewrite-URL`, in any spelling) from the auth server, which would believe that
  the proxy says it.
- `Logins::stand_in` picks a hash for an unknown name, so that its login takes as long as one with
  a known name.
- `acme::account_key` has no `.await`. With one, two tasks that share an account would both make a
  key.

## Threads and reload

`runtime` runs one thread per CPU in the process's affinity mask. Each runs a current-thread tokio
runtime and binds its own `SO_REUSEPORT` socket per address. Connections, upstream pools, buffer and
exchange pools, regex caches, the file catalog and the coarse clock belong to one core and are
`!Send`. Cores share only immutable `Arc`s.

On Epitaph each thread is pinned to its CPU. On Linux none is, because a pinned thread waits for
whatever else runs on its CPU, even while another CPU is idle. Beside one busy program on two CPUs
that takes the slowest answer in a hundred from 0.07 to 1.9 ms.

The kernel picks the core of a new connection by a hash. With many short connections nothing would
lead the cores back to even, and one of two would have nearly all of them at times. So a core that
has accepted four more than another one in the last eight seconds, and still has them, gives it the
next one (`runtime::arrivals`). Older connections mostly rest and do not count.

A core accepts up to 16 connections in a row, or 4 that start with a TLS handshake, and then runs
every other ready task once. So a core with more to do than it can keeps the rest in the listen
queue, where they cost little, and many that come together do not wait for each other.

The control thread is the main thread. It compiles plans, loads certificates and publishes a
`runtime::Generation` to every core. A connection reads `Core::snapshot` once per request, so
a reload applies to the next request of each connection, and a request in flight finishes
under the plan it started with. A reload whose config fails to parse or compile keeps the
running generation.

SIGHUP and the reload socket (`src/runtime/reload.rs`) both ask for a reload. The socket is a Unix
socket at the path of `run --reload-socket`. The control thread takes both in the same loop and
runs the same reload. It tells the socket's client the result.

The protocol is one JSON object per line. The server greets with `{"versions":[1,2]}`, and the
client asks `{"version":2,"request":"reload"}`. The answer is one of these:

- `{"result":"done","status":...}` once the reload is done
- `{"result":"failed","reason":...}` when the running generation was kept
- `{"result":"refused","reason":...}` for a request the server does not act on

Every version shares the greeting, so two versions of the program find the highest protocol
version both speak, or that there is none, before anything is asked. Version 2 adds the purge,
`{"version":2,"request":"purge","urls":[...]}` or `"all":true`. A client that wants a purge asks
nothing of a server that speaks version 1 alone. The control thread answers one client at a time
and accepts the next after the reload. A client that connects meanwhile waits in the socket's
queue.

## HTTP/2 origins

A core's connections to an HTTP/2 origin are its `proxy::http2::Links`, in the origin's slot of
the core's pools. A `proto::h2::Connection` is one of them: the `Client` engine, which holds the
protocol's state and does no IO, and a task of the core that owns the transport. A request opens
an `OriginStream`, whose drop resets the stream unless it is over, and talks to the engine through
it. What the requests of one turn of the core queue leaves in one write.

A request goes to the oldest connection with room, so the later ones fall idle and are closed. When
none has room one request dials and the others wait for it. A connection has no room while 256 KiB
of requests and replies wait for its origin to read them, and it is closed when 64 KiB still wait
and no stream is left that wants them. So the requests that clients give up on an origin that reads
slowly, or not at all, do not add up in memory. A connection counts as open once the origin's
SETTINGS arrived, which say how many streams it takes.

The response's head can come before the request's end. `http2::forward` then returns with the
rest of the request's body as an `Upload` in the response's body, since the client's connection
belongs to the protocol driver. The driver takes it out and runs both directions in the one task
of the request (`http2::alongside`; over HTTP/1.1, where they share a socket,
`proto::h1::duplex`). Neither holds more than a piece and what the windows allow: 256 KiB of a
response per stream, which the origin may refill once the client has been sent what came. While a
core has more than 128 exchanges open with HTTP/2 origins it is 64 KiB, about what a client that
does not read costs with an HTTP/1.1 origin (`client::Crowd`). An origin learns of it before the
next request, since it may have sent all that its windows allow before it reads anything. The
connection's own window is given back as bytes arrive, so a client that reads slowly holds up its
own stream and no other.

The kernel finds connections whose origin is gone without a word (TCP keepalive and
TCP_USER_TIMEOUT). No PING is sent, since gRPC servers close connections that send many. A
connection that stays silent through a request's `timeouts.responseHeader` gets no more requests.

## Forwards

A forward's listener has a kind of its own (`ListenerKind::Tcp`). An accepted connection is one
task from then on. It dials an origin, through the same balancing, health cells and pool of local
ports as a request (`balance::pick`, `proxy::reach`), and then carries bytes both ways
(`flow::Link::run`).

- **Taking turns.** Requests end within moments, connections of a forward stay for hours. A core
  sees few of them, so turns and open connections are counted over all cores: `Members::picks`
  and `Health::open` are atomics that only a connection's start and end touch. A connection that
  an origin refused goes to an ejected one before it goes to the same one again, where a request
  does the opposite.
- **Copying or splicing.** A direction starts by reading into a buffer of the core's pool and
  writing it out at once. A read that fills the buffer (64 KiB) says that more is waiting, and the
  direction goes on through a pipe with `splice`, which costs about half the CPU per byte. Below
  that size the two system calls more and the pipe cost as much as the copy saves. A pipe that
  comes back with less than 8 KiB ends it. When `splice` moves nothing, a read tells the end of
  the stream from an urgent byte, where `splice` stops for good.
- **Urgent bytes** end a read early too, so a short read says that the socket is empty only when
  none has come. On Linux epoll reports them (`EPOLLPRI`). Elsewhere a forward reads until the
  kernel says that nothing is left.
- **What it holds.** A direction takes bytes only when it holds none, and holds a buffer or a pipe
  only while the socket it writes to is full. An idle connection has neither. The kernel limits
  what a user has in pipes, so a core that gets no pipe copies for the next ten seconds.
- **The task** is what an idle connection takes most of its memory for here, next to the 8 KiB
  that its two sockets take in the kernel. It is as large as its largest phase, so those that
  last a moment (`tcp::connect`, `moving::give`, `Link::abort`) are boxed. `serve` and `carry` are
  plain functions around an `async move` block, since an `async fn` keeps its arguments twice.
- **The end of a direction** is passed on by shutting down the other socket's write side, once what
  was held is written. A failure ends both. A reset loses what is still in a socket's buffer, and
  a plain close would make a transfer that broke off look whole. So each end is reset once it has
  received what was sent to it, or has taken nothing for 10 seconds.
- **Short connections** cost what their system calls and packets cost. When a sender has finished,
  its last bytes and the end that follows them leave in one packet. The ACK that ends the
  handshake with an origin waits for the first bytes too (`TCP_QUICKACK`), and `Link::run` sends it
  by itself when the client has not said anything yet. TCP keepalive, which finds an origin that
  is gone without a word, is turned on once a connection is five seconds old.
- **A failure met by a write** is not seen by the next read, which says that the stream has ended.
  The direction that writes notes it for the other (`Stage::Lost`). `EPIPE` is the exception: the
  peer had finished sending before it closed, so the end that the read sees is one.
- **A turn** is at most 1 MiB in each direction. Then the core's other connections run.

On Epitaph both connections are on the core's queue, and a direction gives each piece that arrives
to the other connection as the kernel lent it (`Queued::poll_pass_on`). It copies nothing and has no
use for a pipe. While the receiver is behind, the piece stays where it is, and the sender gets no
more credit. A connection that moves to another process leaves the queue first, and what had arrived
is then held like any other bytes (`Link::leave_queue`).

### UDP

A UDP forward has one socket per core and address (`udp::Table`), and the kernel sends a client's
datagrams to the same one each time. The core keeps the sessions of that socket in a map by the
client's address and the one it sends to. A session is a connected socket, so that the kernel tells
the origin's datagrams apart and reports a refusal, and a record of 240 bytes. What clients send is
passed on by the table's task, which hands a session nothing but the datagram's place in the batch.

A session has a task until it has an origin. After that one task passes on the answers of all of
them (`Table::serve`). Each socket wakes it through a `Bell`, which leaves the session's number at
the `Door`, so the task reads those sockets alone that have something. Silence is timed by one alarm
for the session that is due next: a heap has the time at which to look at each, and a session that
was used meanwhile goes back into it. Traffic costs no timer anything. The core's clock counts whole
seconds, and the sessions of one second are spread over it by their numbers, because the clients
that come then would wait while all of them closed their sockets at once.

On Linux the socket to an origin outlives its session. The core parts up to 64 of them from their
origins, with which they give up their ports, and connects them again for the next clients
(`net::udp::Parted`). To open and to close a socket is most of what a client with one question costs
the kernel, and it does part of the closing later, in lumps that hold up whoever comes then. What
the last origin had sent is thrown away first, and a socket that an origin has refused is closed.

- **Many at once.** One call receives up to 32 messages into the core's one `Batch`, and what is
  received is sent on before the next call, so no datagram is ever copied or queued in user space. On
  Linux a message can be a run: datagrams of one size that the kernel has put together (GRO). A run
  goes out as it came (GSO), and single datagrams of one size to the same socket are sent as a run
  too. That saves the walk through the network stack for each, which is most of what a datagram
  costs. A device that takes no runs, or a run whose datagrams need fragments, gets them one by one.
- **One at a time.** A lone datagram goes out with a plain `sendto`. The kernel is asked which
  address a client has sent to only where the socket is bound to all of them.
- **Fragments.** Datagrams larger than the path takes go in fragments, and IPv4 routers on the way
  may make some too. Linux forbids them that unless told otherwise, and reports what one says about
  its size as an error on a connected socket, which could not be told from a refusal. IPv6 routers
  make none, so there the first datagram that is too large is lost, and the kernel fragments the
  later ones.
- **The trial.** UDP has no handshake that says whether an origin is there. Until it answers, or for
  five seconds, a session keeps the client's first datagrams (`Kept`), and hands them to the next
  origin if this one's machine refuses them. The kernel reports a refusal ahead of the answers that
  had come before it, so a session reads those before it goes by the refusal.
- **A full socket** loses the datagram, as a full queue in a router does. Holding it back would
  delay the later ones, which protocols over UDP take worse than a loss.
- **The cap** on sessions is counted over all cores in an atomic of the `Registry`, by the forward's
  name, so it goes on counting over a reload.
- **Leaving.** Once another process reads the socket, or none does, a session goes on until it has
  been quiet for two seconds. Its socket is still the one the client knows, so late answers arrive.
  When the address is no longer served, sessions end at once: each holds the socket, and the kernel
  would go on giving it datagrams that nobody reads. Those of a forward end too when another takes
  its address. For the same reason, HTTP/3 connections end when a forward takes theirs.

On Epitaph the sockets are on the core's queue (`net::queue::Datagrams`). The kernel lends what
arrives in runs of up to 512 datagrams, whether or not they were sent as one, and a run goes to the
other socket from where it lies: a send names the lent bytes and has a label of 64 bytes, which says
who gets them and how long each datagram is. The socket to an origin goes there only once it has
carried eight messages: to take one on costs more than the queue saves on a client that asks once.
A loss or a refusal is told in a later turn than the
send. A datagram of more than 65,472 bytes, which only fragments can carry, does not fit in what the
kernel lends and is lost.

The queue takes everything out of a socket that it serves, so it has to let go of one before another
process reads it (`udp::Table::rest`). Once a core's receiving task is gone, the table closes the
socket's place on the queue, passes on what the queue had told of by then, and sends late answers
through the plain socket. What comes after that stays in the socket.

## Response cache

`plan::Terminal::Cached` is a proxy step with `cache`. While any site has one, a plain proxy step
sends its unsafe methods through `cache::change`, which removes what they changed.
`cache::answer::lookup` answers a fresh hit without a wait, a lock or an allocation. Everything
else is `answer::fetch`, a boxed future, so that no other request's future carries its state.

The store is one `Arc<Cache>` that all cores share. Its bytes are in one mapping of `cache.size`,
cut into segments that are written once and read without a lock. A response on its way out holds
its segment, which a large body has to itself, so eviction and invalidation never cut one short.
The index has 1024 shards, each with a lock and an epoch. A core keeps a page of what the index
said of each URL it looked up lately, and trusts it while the shard's epoch is the same. So a hit
costs a map lookup and one atomic read.

Invalidation goes by a URL's hash, which is the same for every way to write its host. It is keyed
with a seed of the process, since a client picks the URLs. Under it, a response is found by its
whole key and by the values its `Vary` names. The key has the step's digest, the scheme, the host,
the client's fields that origins build URLs from, what the config writes into the request, and the
target. Keys are compared in full, never by hash alone.

One request at a time leads the fill of a key. The others wait for its end, on any core, for 5
seconds at most. The leader's `FillGuard` ends the fill however the request ends, so a client that
leaves wakes the next in line. The exception is a response that the origin has to confirm at each
use. Its requests would be answered one by one, so each leads its own fill, up to the 16 a key may
have.

A fill holds a copy of what its client was sent, and the copies in flight take at most an eighth
of `cache.size`. A fill stores its response only if it is still registered under the shard's lock,
and an invalidation removes the stored responses and the fills in one step. So a page that was
read before a `POST` is never stored after it.

A purge (`cache::purge`) goes by the URL a visitor sees. No hash leads to that URL, so the control
thread looks at every response and every fill, with one shard locked at a time. A key has the
scheme and the URL as the origin gets it. Where the client asked for another URL, as with a
rewrite, the fill names it, and so does the head's record, behind everything a hit reads. It stays
out of the key, so that two addresses rewritten to one share a copy. A key that is not of a
request, such as a compressed copy's, goes only with `--all`, since nothing leads to it once its
response is gone.

The store has one thread of its own, which evicts and has memory ready before a core needs it. A
core that finds none ready takes some that nothing was stored in yet. With none of that left it does
not wait: the response goes to its client, is not stored, and is counted in
`upstreamer_cache_no_room_total`. An evicted segment is free once the last body read
from it has been sent. So enough clients that read very slowly leave the thread nothing to make
ready until they are done. Hits go on.

A segment is an eighth of what the store holds, from 2 MiB up to 1/32 of `cache.size`, and one more
is ready behind the open one. So a store takes memory as it fills, and a full one has few segments:
each eviction looks at the whole index.

`Cache::carry` hands the store of a generation to the next one when the size is the same, or for a
store on disk the path. The control thread shuts a store down when a reload replaces it, so its
memory goes back while requests of the generation before still run.

A revalidation in the background is a task of the core and belongs to no client. It ends after 60
seconds, and a core has at most 64 of them.

A compressed copy of a stored body is an object like any other. No request can have its key, which
is the coding, the body's segment and the place in that segment (`Object::body_name`). No segment
gets the number of an earlier one, so the key says which bytes the copy was made of, and nothing
has to look for the copies of a response that goes. `answer` finds the stored response and hands
it to `pipeline::finalize` with the body (`cache::Original`), because what the client takes is
known only there. A body in one piece is compressed at once. A longer one is compressed by a
background task of the core, which lets other tasks run between two pieces, while the response
goes through a compressor of its own. That one is flushed when the body keeps the client waiting,
and every 128 KiB (`EncodedBody::next_chunk`): a page that is all there goes out as one chunk, and
of a slow one the client can read all that has come. For gzip, a body that ends before its first
flush goes through libdeflate, which takes less time but cannot stop and go on, and any other
through zlib-rs.

With `proxy.cache.slice` the leader of a key asks for one slice of a file, the one in which its
client's range begins. If a 206 comes back with a part of a file under a strong ETag, a
`slices::File` is stored under the key. It has the head of the whole file, the status 206 in its
record, which no other object has, and in place of a body the file's length, the slice size and a
random id. It is looked up, varied, validated, invalidated and purged as a response is. Each slice
is an object under that id and the slice's number. Once a file has changed, its id is gone, so no
request looks its slices up again, and they are evicted in their turn.

The response's body is a `Body::Sliced`: a range of the file, and an `Asker` with the snapshot,
the step and a request like the client's. Where a slice is missing it leads that slice's fill, or
waits for the one that does, with the 5 seconds that any follower has. It asks the origin of the
snapshot. The answer must be exactly that range of a file of the same length and ETag. If it is
not, the response ends early, and the file is removed unless another one is stored by then. The
first slice is there before the head is sent, so a file that has changed by then costs a request
and no response. A background task reads the rest of a slice that a client did not need. Where the
first 206 may not be stored, as for a client with a cookie, the body is the same without the
store, and it asks for what the client needs beyond that slice in one range.

### The store in memory at a handover

After the handover the predecessor sends its responses to the successor over a Unix stream socket.
The successor serves at once, with an open and empty store. The socket is one end of a pair that
the document names (`cacheSocket`). A thread of the predecessor, `cache-send`, takes every
response out of the index and writes them segment by segment, the oldest first. A segment is
unmapped once its last response is sent and nobody reads it. A thread of the successor,
`cache-receive`, stores each as a fill would. It checks lengths before it takes memory for them,
and computes hashes anew.

A shared mapping (`memfd`) would spare the copy, but it would fix the format of the index and of
every segment between versions, and two processes would write to one memory. A gigabyte is sent in
0.6 s in bodies of 1 MiB and in 1.9 s in bodies of 1 KiB. Meanwhile both processes together hold
at most a third more than one of them alone.

Whatever either process learns about a page once the successor may serve holds in the successor's
cache:

- The predecessor starts `cache-send` and begins to tell the successor what changes before it
  writes the byte that lets the successor serve. If the thread cannot start, it does not hand
  over. The predecessor first removes a URL's responses and then checks whether to tell. So either
  they were gone before the successor asked the origin for anything, or the URL goes over the
  socket. That is a URL that a request invalidated, or one that the origin has given another
  response for. The second counts even if that response is stored, because the successor may have
  stored an earlier one. A request that may invalidate and is dropped while the origin has it, as
  at the shutdown deadline, counts as one that did (`answer::Change`).
- The successor first notes a changed URL, its own or one it is told of, and then removes what is
  stored. A response that arrives goes into the index under the lock of its shard, and only if its
  URL is not noted. So either the removal finds it, or the note keeps it out. A purge is noted by
  what it picks. The notes are dropped once the last response has arrived. There are at most
  65,536 notes of URLs and 64 of purges. Past that, every response that still arrives is refused.
- When the origin answers the successor for a URL, other than with an error, that URL is noted
  too. What has arrived of it since the request began is older than the answer, so it is removed,
  whether the answer is stored or not. What arrives before the answer is served until then, so
  nothing is lost while the origin is down.
- The process reads the socket, not a store (`handover::Ear`). So a store that a reload makes
  while the predecessor runs, in memory or on disk, also hears what changes. Only the first store,
  if it is in memory, takes responses.
- Once the predecessor has nothing under way, it ends the stream with a word that says that
  everything was told. A stream that ends without that word, or that says what no predecessor
  would, empties the store, and empties it a second time when the predecessor has ended.
- A store on disk that hears a predecessor passes on what it hears in its own `gone-` file, which
  it empties when every URL has changed. If the process stops while the predecessor still runs, it
  leaves no index, because nobody would hear what changes from then on.

A predecessor that has nothing left to do waits for the sender: 60 s from the handover at most, or
until the shutdown deadline if that is later, and 3 s more. Once a write gets nothing through for
5 s, no more responses are sent, and what changes waits for the successor as long as the
predecessor has connections. A process that hands over while its own predecessor still runs sends
what it has, goes on listening, and passes on what it hears.

A compressed copy is not sent, because its key names a place in the predecessor's memory
(`Meta::travels`).

The stream starts with `FORMAT`, the number of the disk's index, since both hold the same bytes. A
successor says in its capabilities which number it reads. To one with another number the
predecessor sends changes but no responses. A successor that has its cache on disk, or none, says
0.

### Bodies on disk

With `cache.path` the store differs only in where bodies are. Keys and heads stay in memory, since
a lookup compares them under a lock. A segment of bodies is a file, `<16 hex digits>.seg`. It is
either a 32nd of `cache.size`, 256 MiB at most, and many responses share it, or it has the exact
length of one large response. **No byte of a file is ever written twice.** An evicted file is
unlinked. Its readers keep it through the descriptor their `Arc<Segment>` holds, so no reader, in
this process or another, ever gets bytes other than those that were stored.

A body of up to 64 KiB is read whole before its head is sent. A core keeps up to 8 MiB of them
beside its page of the index, so a hot one costs what a hit in memory does. A larger body is sent
as a static file is (`Body::File`). A file that cannot be read, or is shorter than it was, is
marked as failed, and its responses are absent from then on for every core. An error of `sendfile`
does not say which side failed, so one byte is then read from the file to find out.

**One thread, `cache-disk`, does everything else to the files**, one job after the other, and
cores only queue jobs. It writes a body and then puts the response into the index. It also evicts,
and it closes descriptors, which can take milliseconds for a large file. Since it alone hands out
room, nothing is evicted that is being written. A large body whose length is known is written
while it arrives, to a file of its own, so that one given up leaves no hole. Large means from 1 to
16 MiB on, by the size of the cache. Other bodies wait in memory for their end. At most 64 MiB
wait, and past that a response is not stored. The thread has the system write files out every 8
MiB and syncs them once they are full, or after 5 seconds.

| file | |
|---|---|
| `lock` | locked (`flock`) by the store that has the directory; another one waits for it |
| `*.seg` | bodies |
| `index` | what the files hold, as a stop or a handover left it, with a checksum |
| `gone-<token>` | the URLs a process invalidates after it has handed over |

A store starts in the phase `Loading`. Nothing is found, nothing is stored, and invalidations are
noted, purges among them. The thread takes the lock, reads the index **and deletes it before it
goes by it**, because from then on the file says less and less of what is true. It opens the
files, puts the responses into the index in memory, deletes every other file and removes what was
noted meanwhile. Then the phase is `Open`. Without an index, as after a crash, all files are
deleted. The thread opens only what is no link, belongs to the process's user and is writable for
nobody else. An index that fails this is as good as none.

A stop writes the index last, when no core serves any more, and names only files that are synced.
At a handover the predecessor first starts to drain and then leaves an index for the successor,
which waits for the lock meanwhile. The predecessor's last requests may still invalidate what that
index has. So both have a token, which the predecessor makes for the handover and passes in the
document:

- An index with a token is good only for the process that has it. Any other could not know what was
  invalidated after it was written.
- The predecessor makes `gone-<token>` and locks it before it writes the index. It first removes a
  URL's responses and then looks at its phase. If it has handed over by then, the URL goes to the
  file. So either the index was written without those responses, or the file names their URL.
- The successor reads the file before it opens, then every 100 ms, and a last time when the lock
  is free, which is when the predecessor has ended. A file that has grown past 1 MiB is emptied,
  which stands for "every URL, until the end". A file that nobody locks stands for the same if it
  lacks the mark a process writes when it has told everything. That process was killed, or its
  disk was too slow.
- A successor reads every such file of its user that it finds, with an index or without. It has
  asked the origin for pages that an older process may still change, even one from two upgrades
  before.
- The main process does a purge on the thread that also hands over, so a purge comes before a
  handover or after it. Before, the responses and the fills are out of the index that the
  predecessor leaves. After, the successor removes them from what it was left. It notes the purge
  if it is still loading, and the predecessor stores nothing any more.
- A process that hands over before it has got the directory still makes its file. It leaves no
  index.
- While a process still reads such a file, it leaves no index itself, because after a stop nobody
  would hear the rest.

`FORMAT` in `saved.rs` numbers the format of the index, and of what a store in memory sends at a
handover. It has to change with the bytes of a key, a head or an entry, and when the rules of what
may be stored or shared get stricter. `tests/fixtures/cache` holds what an earlier version left,
and a test serves it.

## Auth steps

The router is synchronous and a check is not. `route::run` ends at the step with `Outcome::Auth`,
whose `AuthPlan::at` is the step's place in every block around it, and `route::resume` goes on
after that place. The exchange holds everything the steps before it did, so the outcome is that of
a run that never stopped. A property test compares the two. `auth::run` does this for all the auth
steps of a request in one boxed future, so that no other request's future carries its state.

`AuthPlan::check` says how a step checks a request. For `forwardAuth` it is `proxy::forward` on a
fork of the exchange, with a `ProxyPlan` that the compiler builds from the step. So it has the
pools, TLS, timeouts and response parsing of a proxied request, and its `Response` can go to the
client as it is.

For `basicAuth` it is a hash that takes milliseconds to seconds and up to 256 MiB, which no core
can do. The process has one `auth::logins::Logins`: a queue of logins, one to four threads that
take logins from it, and a table of the logins that were right. All of it is behind one lock, so a
login is either remembered, being hashed, waiting or new. A request looks into its core's own
table first, which takes no lock, and then waits for the answer of a thread on a channel.

- A hash belongs to its thread and not to a request. A client that leaves drops its end of the
  channel. A login that nobody waits for is dropped from the queue, and one that is being hashed
  keeps its thread busy until the end. So the threads bound memory and work whatever clients do.
- Requests with one login share its place in the queue and its answer, and the bounds of the queue
  count logins.
- The key of a remembered login is an HMAC, with a key of the process, of the stored hash, the
  name and the password. A reload has nothing to clear, because another hash gives another key.
- An unknown name goes the whole way with the hash of a user picked by a keyed hash of the name, and
  the answer is no.
- The first plan with the step starts the threads, on the control thread, which is pinned to no
  CPU. They are never joined, so a process that ends does not wait for a hash.

Both steps are safe only because of what happens around them:

- `Plan::identity` has the fields that any auth step of the config writes. `auth::prepare` removes
  them from every request before `route::run`, by the spelling CGI servers read (`msg::folded`).
  `body::Allowance` cuts the trailers of a chunked body, which the HTTP/1.1 relay would pass on.
- `SitePlan::guarded` has the path judged. `msg::readings` makes the paths that origins read in
  the client's bytes, or refuses the request when there is no telling. There is one path, except
  where the client's has a `;` or an encoded `/`, `?` or `#`. Then `route::run_careful` picks the
  steps by every reading. Property tests run both against models of how origins read paths.
- Fields that a step writes carry the mark of what the config writes, which the cache's key is
  made of. An answer's cookies are kept in `Exchange::auth`, and `pipeline::finalize` adds them
  after the cache stored the response.

## Queues on Epitaph

`net::Socket` is a type alias. In a build for Linux or macOS it names `net::Polled`, a socket
registered with the core's reactor, and nothing of this section is compiled. In a build for
Epitaph (`cfg(target_os = "epitaph")`) it names `net::queue::Socket`, which is either a
connection on the core's queue or a `Polled` one.

A queue is one descriptor for many connections, and a turn is the only call. It takes a list of
operations (send these bytes, give back this memory, close) and returns a list of events (these
bytes arrived, this peer is done). Each core opens one queue before its tasks start and spawns
`queue::drive`, which takes a turn once every task that the last one woke has run. So a round of
the runtime is one call however many connections had something to do in it.

- Received bytes stay in memory that the kernel lends until the task that read them gives it back.
  `relay::pass_on` gives the piece of a response body to the client's connection instead, so the
  body is copied neither into the proxy nor out of it. A chunked body whose framing goes on
  unchanged takes the same way, because `Tracker::scan` only looks at it.
- Small writes are copied into the core's arena and leave with the next turn. A large write
  takes a turn at once, because its bytes belong to the caller.
- A connection that sends faster than its peer reads is told so (`BEHIND`) and waits for
  `ROOM`, within the same stall limit as a polled socket.
- The connections of TCP forwards are on the queue as those of requests are, and so are the
  sockets of UDP forwards.
- Listeners, QUIC, connections that move to another process and everything on the control thread
  use descriptors and the reactor. A connection that moves leaves the queue first. Turns go on until
  all that arrived for it is in the program, and then its descriptor is an ordinary socket again.
- Clients that do not read must not keep the queue's memory from the others, which then receive
  nothing. When the kernel asks for turns and has nothing to say several times in a row, unread
  bytes move to memory of the program, those that wait longest first. They count as unread until a
  task reads them, so a connection never holds more than 512 KiB in both places.

Each core asks the kernel for a queue once. A kernel that has none (Linux says `ENOSYS`), or has
another revision of the calls, leaves the core with polled sockets. One that has queues for
connections only leaves it with polled sockets for UDP. The first core logs which is in use.

## Replacing the running program

A reload reloads the config, unless the path the process was started from names another file than
the one it runs (`handover::Launch::replaced`, by device and inode). Then the process, the
predecessor, hands over to a process of that file, the successor (`src/runtime/handover.rs`):

1. The predecessor asks every core for a second descriptor of each of its listening sockets and
   starts the file with its own arguments. The successor inherits those descriptors, the read end
   of a pipe holding a JSON document that names them (`UPSTREAMER_HANDOVER` holds that pipe's
   number) and one end each of a `ready` pipe and a `control` pipe. It inherits the reload socket
   the same way. The document also carries the session ticket keys, and names one end of a Unix
   socket pair per core of the predecessor. These pairs are the channels a tunnel can be sent on
   (`src/runtime/handover/channel.rs`). A successor ignores a field it does not know, and refuses
   a document of a version it does not know.
2. The successor checks that each descriptor is the socket the document says, loads the config and
   starts its cores with every listener held (`runtime::Hold::All`), so it binds nothing and
   accepts nothing. It waits until its discovery sources have synced, since the predecessor serves
   their last endpoints and a fresh process has none. It writes `ready` to its pipe, or
   `failed <reason>`.

   After `ready`, on the same line, come the words that say what else the successor can do
   (`handover::Capabilities`). `tunnels=1` says that it continues the tunnels it is sent on the
   channels. `cache=<format>` says that it takes the responses of a cache in memory in that format
   and hears what changes in it (0 for the changes alone). A successor says a word only when the
   document asks for it, by naming channels or the cache's socket. So a predecessor of a version
   that knows no capability reads `ready` alone, the one line it takes for success. A predecessor
   ignores a word it does not know. It closes the channels or the cache's socket if the successor
   did not say the word for them.
3. On `ready` the predecessor starts to tell what changes in a response cache in memory, and
   refuses the successor if it cannot. Then every core stops taking new connections and says so
   (`ToCore::Pause`). It ends its accept loops and keeps its sockets, its QUIC endpoints answer no
   new connection, and each HTTP/1.1 response it sends from then on carries `Connection: close`.
   Then the predecessor sends systemd `MAINPID=<successor>` with `READY=1`, writes one byte to the
   control pipe and drains (`runtime::Drain`), each core with its channel when the successor takes
   tunnels.

   On a failure, an exit or 30 s without a word the predecessor kills the successor, which never
   touched a connection. It ends the reload with `READY=1` and a status that says why, and answers
   the client that asked with the same reason. Its cores never stopped accepting.

   A successor that is gone when the byte is written leaves the predecessor serving too. Its cores
   accept again (`ToCore::Resume`), the connections that queued meanwhile first, and keep HTTP/1.1
   connections open again. A connection answered while they were paused has closed, and its client
   connects again. HTTP/2 and HTTP/3 connections are not affected.
4. On the byte the successor gives each channel to one of its cores (`ToCore::Tunnels`),
   serves the TCP listeners on the inherited sockets, reports its status, and accepts on the
   reload socket, whose queue holds whoever asked meanwhile. Its QUIC listeners stay held
   until the control pipe closes.

The order of step 3 gives a reported reload its meaning. A connection made after the reload is
reported done (the `READY=1`, the reload command's exit) is served by the successor, because the
predecessor's cores had all stopped accepting before the report. They had also stopped keeping
connections open. So a request on an HTTP/1.1 connection kept from before is answered with
`Connection: close`, however long the drain takes to reach the cores. A connection that arrives
between that and the successor's first accept waits in its socket's queue (4096 connections per
socket). The queue never closes in between, because the successor has held its descriptors since
before it reported ready, and the predecessor's cores keep theirs until they drain.

Because the successor inherits the sockets and does not bind new ones next to them, no connection
is refused or reset, whatever `net.ipv4.tcp_migrate_req` says. The group of `SO_REUSEPORT` sockets
of an address does not change either, so the kernel keeps sending each client's packets to the
same socket. A successor with more cores than the predecessor binds the missing sockets. One with
fewer closes the extra ones, which then close for good when the predecessor drains. Only that case
needs `net.ipv4.tcp_migrate_req`, which the NixOS module turns on: what queued on such a socket
moves to a sibling socket, where it would otherwise be reset.

The successor waits for the control pipe to close because of QUIC. Every datagram on a UDP socket
goes to one reader, and the predecessor's QUIC connections live in its memory, so while it has one
it must be the only reader. Each of its cores holds a copy of the pipe's write end and drops it
once its endpoints are idle and have let go of the sockets (`Drain::released`). The last copy, or
the predecessor's exit, closes the pipe. In between, no process accepts a new QUIC connection. The
predecessor's endpoints answer an Initial packet with a stateless reset, which a client ignores,
and the client's retransmission reaches the successor.

A tunnel (an HTTP/1.1 connection answered 101) would otherwise hold the predecessor until its
shutdown deadline and be cut there. It moves instead (`src/runtime/handover/moving.rs`) when all
of it is two sockets and plain data. That is so when the client's side is cleartext or TLS, whose
records this program seals and opens itself (`src/tls/record.rs`), the origin's side is cleartext,
and neither side has closed. A tunnel to a TLS origin stays, because its session includes the part
of rustls that stores session tickets, which it does not give out as data.

- A draining core's tunnels take turns on the core's channel. A tunnel relays until its turn
  comes and both of its directions wait on their sockets (`relay::tunnel`'s `pause`). Then
  nothing of it is half done: a record being filled is sealed, and what was read and not
  written is in two buffers. It encodes itself (`handover::tunnel::Tunnel`): the TLS session
  (suite, sequence numbers, traffic secrets or keys), the sealed records received and not
  opened and those not yet written, the two buffers, the idle timeout and the time left of it,
  and what its request is accounted with (start time, status, bytes so far, listener, origin,
  the access log's path and fields, the metrics labels). The message goes out with the two
  sockets as ancillary data, and the tunnel waits for one byte of answer.
- The successor's core decodes the message, which bounds every length, and checks what it cannot
  trust: two descriptors, each a connected TCP socket; a listener of that address and kind in its
  own plan; a cipher suite it serves and keys of that suite's sizes; log fields that are part of
  one line. It registers the sockets, rebuilds the session and answers `accepted`, or closes its
  descriptors and answers `refused`. The tunnel then runs as a connection of its listener and a
  request in flight on its origin, and can move again. A move does not start the idle timeout
  again, so a quiet tunnel is cut when the time left of it runs out.
- On `accepted` the predecessor closes its descriptors and does nothing else: no
  `close_notify`, no FIN, no log line. On `refused`, or when the channel breaks, the tunnel
  goes on in the predecessor from the same buffers and is not offered again.

One process reads a tunnel's sockets at any time. The predecessor reads neither from the moment it
sends a tunnel until it has an answer or the channel is gone. The successor answers before its
first read, and reads only if the answer was written. A channel carries one tunnel at a time, so
an answer the successor wrote is the next thing the predecessor reads, and the predecessor never
gives up on an answer while the channel stands. So a tunnel is never resumed by one process and
continued by the other. The price is that a successor that accepts a tunnel and then dies takes
the tunnel with it, and that a tunnel relays nothing until the successor answers.

The request is accounted once, where the tunnel ends, with the bytes and the duration of the whole
tunnel (`observe::finish_account`). Its access log line goes to the file of the same path and its
metrics to the series of the same site, route and origin, where the successor's config has them.
The start time is read from the machine's monotonic clock, the same in both processes.

The message holds the session's keys. It exists in the two processes' memory, in buffers sized
once and zeroed when dropped (`zeroize`), and in the kernel's buffer of the socket pair that only
these two processes hold. Nothing writes it to a file or a log, and the reasons a successor logs
for refusing a tunnel contain no byte of it. A key log (`SSLKEYLOGFILE`) is never consulted.

A forward's connection moves on the same channels, in turn with the tunnels
(`src/forward/moving.rs`). Its message starts with another version byte (`stream::VERSION`), so a
successor that knows only tunnels refuses it and the connection stays. It carries the listener's
address, the origin's label, and for each direction what it holds and whether its sender has
finished. What is in a pipe is read back into the buffer first. One direction may have ended, and
the other goes on in the successor. The successor serves the connection under the forward its own
plan has at that address, and refuses it when there is none. A connection whose origin is no
longer in the config moves all the same and counts for no origin.

The systemd unit is `Type=notify-reload` with `ExecReload=upstreamer reload` and the default
`NotifyAccess=main`:

- `systemctl reload` runs the command, which asks on the reload socket. The control thread sends
  `RELOADING=1`, reloads, sends the `READY=1` that ends the reload, and only then answers the
  command, whose exit status makes the reload job succeed or fail. systemd reads its notification
  socket before it reaps a child, so by the time it sees the command exit it has both
  notifications. It knows the reload is over and sends no SIGHUP of its own
  (`service_enter_reload_signal` in systemd's `src/core/service.c`; systemd 259 and later). A
  command that exits 0 without the proxy having notified, as `reload` does when the two versions
  share no protocol version, makes systemd send the SIGHUP and wait for the same two
  notifications.
- A SIGHUP from anyone else runs the same reload, which systemd follows as a reload the
  service began itself.
- systemd hears only the main process, so `MAINPID=` comes from the predecessor, in the same
  datagram as the `READY=1` that ends the reload. The successor notifies only after the byte, and
  sends its status without `READY=1`. While the command still runs, systemd would take a second
  `READY=1` for the state of a service that never reloaded, and signal the successor once the
  command exits. The predecessor says nothing afterwards, not even `STOPPING=1`.
- systemd accepts as main process only a process of the unit's control group, and supervises it
  fully only if it is its own child. The successor is in the group from its start, and the
  predecessor starts it through a child that exits at once, so its parent is systemd.
- The predecessor drains as an ordinary process of the unit. A stop signals the whole group, so it
  reaches both processes. Each drains with its own deadline, and the unit's stop timeout covers
  the later one.

After a handover nothing waits for the process to exit. So the drain closes idle HTTP/1.1
keep-alive connections after half the shutdown deadline, and not at once as at a stop
(`Drain::idle_close`). A request that arrives on one before that is answered with
`Connection: close`.

A connection that has carried no request is idle in neither drain. Its client opened it to send
one, and that request can arrive a moment after the drain closed the idle connections, since over
TLS it leaves right behind the handshake. A client does not send a connection's first request
again. So the drain waits up to 2 s for it and answers it with `Connection: close`. A connection
that sends nothing in that time is closed like an idle one.

A process that hands over while it still holds the UDP sockets for its own predecessor hands those
on as well. It keeps its end of the control pipe open until that predecessor has let go, so the
wait passes down a chain of handovers.

The NixOS module starts the proxy from `/etc/upstreamer/upstreamer`, a link to the package's
program, and lists the package among the unit's reload triggers. A switch to another package
changes the link and the triggers and nothing else in the unit. `switch-to-configuration` restarts
a unit when anything but its reload triggers changed, so it reloads this one, after its activation
script has updated `/etc`. Two packages whose programs are one file in an optimised store are the
same program, and the reload reloads the config.

## Restarts

A restart cannot hand over, because systemd stops the process before it starts the next. systemd's
file descriptor store keeps the sockets open in between. The control thread stores a descriptor of
every listening socket (`control::Stored`: `FDSTORE=1` with one `FDNAME=` per address) after
startup, after a reload and after taking sockets over, and removes the names no listener has any
more. systemd passes the stored sockets to the next process (`LISTEN_FDS`), which serves its
listeners on them as on sockets handed over by a predecessor. The connections made while no
process ran are in their queues.

systemd keeps the store while a restart job runs or an automatic restart is pending, and
releases it when the unit is stopped. The NixOS module sets `FileDescriptorStoreMax` and
`stopIfChanged = false`, which makes a switch restart the unit in one job after activation
instead of stopping it before and starting it after.

## Access logs

A site with `accessLog` gets one JSON object per line for every request it answers and every
tunnel once it closes. `docs/config.md` documents the fields under `accessLog`, and so does the
NixOS option `accessLog.enable`.

The control thread opens the plan's log files in append mode at startup and at every reload,
and publishes them in the `runtime::Generation`. A reload therefore reopens every file, which
is how logrotate's rename and `postrotate` reload start a new one. A file that cannot be opened
does not fail the reload: the systemd status names it, and its lines are counted as dropped.

Only sites that log pay a cost per request. Once the pipeline has chosen such a site, it reads the
monotonic clock and formats the request's fields into the exchange's arena, before any rewrite.
When the response ends, the driver passes the status and the body bytes it sent. The core's
`access::Writer` adds the time, status, bytes, duration and origin, and appends the whole line to
its buffer for that file. Nothing allocates once the buffers have grown, and nothing makes a
syscall per request.

A buffer is written with a single `write(2)` once it passes 32 KiB, on the core's one-second clock
tick, before the core adopts a new generation's files, and when the core stops. Each buffer holds
whole lines and the file is in append mode, so lines of different cores never mix. A failed or
short write drops the lines it did not write. The core logs a warning with the count once a
second, and no request waits for the disk.

## TLS certificates

`tls::load` never fails as a whole. A site's certificate comes from files or from in-process ACME,
whose client writes what it issues where the site's certificate source points. For a source whose
pair is missing, unreadable or does not match its key, each name keeps its previous certificate
from files. A name that never had one gets an in-memory self-signed certificate for that name,
until a reload finds a usable pair. The NixOS module reloads the service when ACME renews a
certificate, and reload re-reads every pair.

## Configuration, TOML and Nix

JSON and TOML are two syntaxes of one schema. The format follows the file's extension
(`config::Format::of`). `config::parse_config` reads JSON straight from its bytes, so serde_json's
errors keep their line and column. For TOML it first converts the document to a
`serde_json::Value` (`config::toml::to_json`) and runs the same deserializer over that value. So
TOML cannot mean something JSON could not, and every diagnostic has the same pointer, site, step
and message in both. The conversion also records where each value starts in the text, by JSON
pointer. `Diagnostic::locate` appends the position of the value a pointer names, or of its nearest
ancestor that has one, so a key the schema missed points at its table.

There are two differences. A TOML table has no `null`, so a header removal is `false` (the schema
reads `null` and `false` alike there). And `serde_json::Value` orders keys alphabetically while a
JSON file keeps its own order, so when one table has several mistakes the TOML diagnostic names
the one that sorts first.

`upstreamer convert` runs the same conversion. A `.toml` input becomes JSON, and anything else
becomes TOML. It writes `null` as `false` in a header map and drops it elsewhere.
`upstreamer example` prints one of the files in `examples/`, which `include_str!` embeds in the
binary and the tests check.

The NixOS module lives in `nix/module.nix`. Virtual hosts are Nix options. Routes are JSON values
in the schema of `src/config/mod.rs`, and the module does not restate that schema in Nix. The
module writes the config with `builtins.toJSON` and runs `upstreamer check` on it, so a bad route
fails the build with its JSON pointer and step name. A package can generate route fragments at
build time, and a host names them with an `include` step, so Nix never reads the generated file.

The module's options for features beyond virtual hosts are these:

- `forwards`: ports of their own, which reach `check --expect-tcp` or, over UDP, `--expect-udp`. The
  firewall opens them only with a forward's `openFirewall`.
- `metrics.*`: a `_metrics` site on its own listener. The module passes the listener's port to
  `check --expect-tcp` and keeps it out of the firewall unless `metrics.openFirewall`.
- `kubernetes.*`: the package with the feature, and the kubeconfig as a systemd credential.
- `trustedProxies`.
- Per host `tls.acme`, with the top-level `acme.stateDirectory`: in-process ACME instead of a
  `security.acme` certificate, with the unit's `StateDirectory`.

A host sets one certificate source: `acme`, `acmeCert`, or `certFile` with `keyFile`. Load
balancing, health, limits and `cache` are keys of the route steps and need no option. The size of
the cache and its `path` are in `settings`, and the unit's `CacheDirectory` follows the path.

The flake is built from these files:

- `flake.nix` lists the inputs and imports the files below.
- `nix/toolchain.nix` pins Rust through `rust-toolchain.toml` with fenix.
- `nix/package.nix` builds the package with crane and defines the test, clippy and rustfmt
  checks. Its `epitaph` package is the build for Epitaph's target, with the compiler, the
  standard library and the `epitaph` crate of the flake's `epitaph` input. `Cargo.toml` names
  the input's commit too, and an evaluation fails while the two differ. To raise it, put the tag
  of the new release in `flake.nix` and its commit in `Cargo.toml`, run `nix flake lock` and
  `cargo update -p epitaph`, the latter in `fuzz/` too, and put the hashes of the
  release's kernels in `nix/epitaph-machine.nix`.
  Its `portable` package is the program a release carries: static on Linux, with nothing but
  macOS's own libraries on a Mac.
- `nix/pgo.nix` trains the profile that a Linux build is compiled with: the instrumented program
  serves a set of loads and counts what runs. The Epitaph build does so on Epitaph's kernel, in a
  machine that `nix/epitaph-machine.nix` boots. On ARM the machine is emulated and gets a tenth
  of each load. A profile fits one architecture only, because the names of the standard library's
  functions differ between them.
- `nix/shell.nix` is the dev shell.
- `nix/module.nix` is the NixOS module.
- `nix/examples/` holds example hosts and the checks that evaluate the module for them.
- `nix/tests/` holds the NixOS VM tests, and `epitaph.nix`, which boots the Epitaph build on a
  released Epitaph kernel.

`checks.<system>.module-eval` evaluates each example host without building anything. It
compares the certificates, groups, unit, firewall, the ports given to `check` and the kernel
modules the module derives with expected values, and the emitted config with
`tests/fixtures/config/<host>.json`. It also evaluates single options (the metrics site and its
ports, the Kubernetes credential, in-process ACME, trusted proxies) and the assertions that
reject conflicting settings. After you
change the module or an example host, run `fixtures` in the dev shell to rewrite those files.
On Linux, `checks.<system>.module-config` also builds each example's checked config file.

## Testing

Run these in the dev shell (`nix develop`):

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
nix flake check --no-build
```

`tests/e2e_upgrade.rs` (Linux) replaces the program file of a running proxy under load of every
protocol, and runs `upstreamer reload` against each way a reload ends.
`checks.<system>.vm-upgrade` does the same through a NixOS switch to another package, with systemd
in charge, and prints what the clients saw. `checks.<system>.vm-upgrade-failures` checks that a
switch fails when its reload fails, and that the running proxy goes on serving.
`checks.<system>.vm-cache` keeps a cache on disk through a restart, such a switch and a full file
system.

`tests/portable/` runs the program a release carries where there is no nix, with nothing but a
shell and a curl that speaks HTTP/3. `serve.sh` checks a config, serves every protocol, reloads
and, on Linux, upgrades under load. `distributions.sh` runs that in containers of several
distributions, and `systemd.sh` installs the program with the unit of
[install.md](install.md).
`.github/workflows/binaries.yml` runs them on the programs of a release before it is published,
once a day, and for the pull requests that change the dependencies or these scripts.

In CI, `.github/scripts/plan.py` names the checks a pull request runs from the paths it changes.
Give a new check a place in its table, and a new path a rule: a path without one runs
everything. `.github/workflows/daily.yml` runs every check on every system once a day.

`tests/check.rs` runs `check` on the example configs and on the generated fragments in
`tests/fixtures/site/upstreamer`, where `@out@` stands for the site package's store path. It
holds twenty mistakes that give the same diagnostics from JSON and from TOML, and the positions
TOML diagnostics must name. Compiling every fixture written as TOML to a plan equal to the JSON
one is a unit test in `src/plan/load.rs`. `tests/cli.rs` covers the command line: exit codes,
`.toml` files, `example` and `convert`.
