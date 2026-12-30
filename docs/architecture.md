# Architecture

upstreamer is a reverse proxy and static file server. On NixOS you configure it with Nix
options, the module writes one JSON file, and `upstreamer check` validates that file when the
system builds. Anywhere else you write the same schema as a TOML file, which
[config.md](config.md) documents. At run time one thread per CPU serves HTTP/1.1, HTTP/2 and HTTP/3 over
TLS, and every protocol feeds the same request pipeline.

Functions whose body is `todo!()` are not built yet. Their doc comments state the contract
that the implementation has to meet.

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
5. `pipeline::handle` picks the site by listener and host, then runs `route::run`. The router
   is a pure function over the plan and the exchange. It returns a `route::Outcome`, with
   every template already expanded into the exchange's arena. At an auth step it stops with
   `Outcome::Auth`; `auth::run` has it checked and goes on with `route::resume`.
6. The pipeline answers the outcome with `proxy::forward`, `cache::answer`, `files::serve`, a local response, a
   redirect or an error. An error status goes through the site's error routes.
7. `pipeline::finalize` applies the header edits in one fixed order, and the driver writes the
   `pipeline::Response`. Its `body::Body` is a closed enum, so each driver picks the cheapest
   transfer for each kind of body: writev, sendfile, an in-place relay, or DATA frames.
8. For a site that logs, or under a plan that collects metrics, the pipeline also returns an
   `observe::Started`, and the driver completes it with `observe::finish` once the response or
   tunnel is over.

Features the config does not name are absent from the plan, so the request path never tests
for them. A single origin without health settings is `plan::Target::Origin`; a site without a
`limit` step has no `plan::Action::Limit`; a plan without a `metrics` step stores no route
slot and gives no site an `Observe` for metrics; a plan without a cached step has no store, and
its proxy steps are `plan::Terminal::Proxy`, never `Cached`; a plan without an auth step has no
`identity`, and its requests' paths are not judged; a plan without `trustedProxies` has no
`trust`; a plan without in-process ACME has no challenge step.

## Modules

The crate is one library with private modules. Its public items are `run`, `check`,
`convert`, `Diagnostic` and their argument and result types, in `src/lib.rs`. `src/main.rs` is the
command line.

| file | owns |
|---|---|
| `src/config/mod.rs` | the schema and its parsers (JSON or TOML by extension), with errors that carry the JSON pointer of the failing value |
| `src/config/toml.rs` | TOML to the JSON value of the same document, with positions for diagnostics |
| `src/config/toml/convert.rs` | the conversion itself, and JSON to TOML: the library reads TOML through it, and `upstreamer convert` reaches it through `upstreamer::convert` |
| `src/main.rs` | the command line: `run`, `check`, `example` and `convert`, and the summary `check` prints |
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
| `src/exchange.rs` | per-request state, its arena, and the per-core exchange pool |
| `src/body.rs` | response and request bodies, and the count of a request body under a `maxBody` limit |
| `src/pipeline.rs` | site choice, error routes, header finalisation |
| `src/proto/h1/codec.rs` | HTTP/1.1 parsing, framing and serialisation, without IO |
| `src/proto/h1/server.rs` | the HTTP/1.1 connection driver |
| `src/proto/h1/client.rs` | the upstream request head |
| `src/proto/h2/` | the HTTP/2 connection engine (frames, HPACK, flow control, limits) and its driver |
| `src/proto/h3/` | the HTTP/3 layer on QUIC streams: frames bounded by their declared length, the connection with its control and QPACK streams, request streams |
| `src/proto/h3.rs` | the HTTP/3 connection driver |
| `src/proto/head.rs`, `qpack.rs`, `huffman.rs` | the request head builder of HTTP/2 and HTTP/3, QPACK field sections, the Huffman code HPACK and QPACK share |
| `src/proxy/mod.rs` | forwarding to a target (one origin or a pool), dialling, the retry rule |
| `src/proxy/pool.rs` | per-core idle upstream connections, requests in flight and failures per origin, per-pool state, by `Upstreams` epoch |
| `src/upstream/mod.rs` | `Upstreams` (the origins and pool members of an epoch) and the control thread's `Registry` |
| `src/upstream/balance.rs`, `health.rs`, `tables.rs`, `maglev.rs` | picking an origin, health cells and probes, per-policy member tables |
| `src/key.rs` | request keys for hash balancing and limits |
| `src/auth.rs` | auth steps: the fields no client may send, how the route goes on after a check, what a refusal leaves |
| `src/auth/forward.rs` | `forwardAuth`: the request to the auth server, what its answer does to the request and the response |
| `src/auth/basic.rs`, `logins.rs`, `password.rs` | `basicAuth`: the login in a request, the threads that hash and the logins they found right, bcrypt and argon2id hashes |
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
| `src/cache/answer.rs` | a request's way through the cache: the key, hits, the one request that asks the origin for all, stale answers, invalidation |
| `src/cache/compressed.rs` | what an `encode` step makes of a stored body, stored as an object of its own |
| `src/cache/slices.rs` | files that are stored in slices: what is stored in place of one, which part an origin's 206 is, and the body that goes from slice to slice |
| `src/cache/copy.rs`, `record.rs` | an origin's body copied for the store as it passes to the client; the stored form of a head |
| `src/cache/purge.rs` | which responses `upstreamer purge` removes: URLs as a visitor sees them against keys and records |
| `src/cache/store/` | the store: a mapping of a fixed size in segments, the index in shards, each core's view of it, fills, eviction. It knows nothing of HTTP |
| `src/cache/store/disk/` | bodies in files, and the thread that does all that is done to them: writing, eviction, the index a stop or a handover leaves, what a process that has handed over still invalidates |
| `src/cache/store/handover/` | the store in memory sent to the process that takes over: the stream's format, the thread that sends, the one that receives |
| `src/plan/compile/cache.rs` | `[cache]` and `proxy.cache` to plan: what the key is made of, which steps invalidate |
| `src/tls/mod.rs` | the certificate store, server and client configs, session tickets, handshakes |
| `src/tls/record.rs` | the record layer of an established TLS connection: its keys and sequence numbers, sealing and opening in the caller's buffers; a session exports as plain data and is built back from it |
| `src/tls/schedule.rs` | the TLS 1.3 key schedule after the handshake: the traffic secrets rustls derived, and the keys and secrets that follow from them |
| `src/net/mod.rs` | sockets and transports |
| `src/net/queue.rs` | connections on a queue of Epitaph's kernel, in builds for Epitaph only |
| `src/net/listen.rs` | per-core listening sockets |
| `src/net/quic.rs` | a QUIC listener on one core: the driver of its socket, its timers and its sends, over `quinn-proto` |
| `src/net/quic/conn.rs`, `steer.rs` | QUIC connections and streams as tasks hold them; the pass of a datagram to the core its connection is on |
| `src/net/buf.rs` | per-core buffer pools |
| `src/runtime/mod.rs` | cores, generations, snapshots |
| `src/runtime/control.rs` | startup, reload, discovery and ACME publishes, shutdown, systemd notification |
| `src/runtime/handover.rs` | replacing the running program: the document between the two processes, starting the successor, following the predecessor |
| `src/runtime/handover/channel.rs` | the channel a tunnel is sent on: a Unix stream socket between a core of each process, one length-prefixed message with the tunnel's two sockets as ancillary data, one byte of answer |
| `src/runtime/handover/moving.rs` | tunnels that move during a handover: a draining core sends each tunnel that can move on its channel and closes its descriptors once the successor accepted it; a successor core checks what it is sent, answers, and runs the tunnel to its end |
| `src/runtime/handover/tunnel.rs` | a tunnel without its sockets, as one message for another process: the client's TLS session and records in flight, the bytes not yet relayed, and what its request is accounted with; one bounded, versioned encoding |
| `src/runtime/reload.rs` | the reload socket: its protocol, the control thread's end, and the client behind `upstreamer reload` and `upstreamer purge` |
| `src/access.rs` | access log line format, the files of a generation, and each core's buffered writer |
| `src/log.rs` | logging to stderr with journald priority prefixes |

## Seams

Several modules are built at the same time against these types and signatures. Change one
only together with every module that uses it.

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
- `pipeline::handle(core, snapshot, exchange, body) -> (Response, Option<observe::Started>)`,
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
- Listeners and certificate names are derived from the sites. Nothing lists them twice.
- `route::Outcome` borrows only the plan, and everything per request lives in the exchange.

## Rules the compiler does not check

Code can break these and still build. Each one names what goes wrong.

Connections and buffers:

- `net::TlsStream::write_all_vectored` and `write_records` are not cancel-safe. A write dropped
  halfway leaves a partial record on the wire, and the client ends the connection.
- `net::queue::Lent` never lives across an `.await`: the core cannot move those bytes, so a task has
  them only between two waits. In `Queued`, `served` stays declared before the descriptor, so that
  the queue hears of the end first.
- A buffer from `BufPool::take_filled` goes back through `put_filled` only at its full length. Any
  other goes through `put`.
- `H1Body::raw` and `next_chunk` are not mixed on one body: one returns chunk syntax, the other
  has read past it.
- A field is `clean` only when it holds no CR, LF or NUL. A parser that refuses them sets it, or the
  proxy for bytes of its own. The writer does not look again, so a wrong one splits a header.
- `relay_records` asks the origin's socket for as much as the records hold, not for what is left of
  the body. A read that gets all it asked for leaves the socket marked readable, and the pool drops
  such a connection.

Response cache:

- Bytes in a segment are written once. The index says what is stored, and `Segment::is_retired` and
  `Store::stores` hold only under the lock of the key's shard.
- `Store::tell` comes after the removal in this process. The other way round, a handover in between
  sends the response that was just removed.
- Each bit of `index::Used` is cleared by the one that evicts there, memory or disk, and only along
  with a new epoch.

Handover and restart:

- `control::promote` stops every core from accepting, then tells the service manager, then the
  successor. Another order gives this process connections that came after the reload was reported.
- `Core::pause` aborts the accept tasks, so `accept_loop` holds no connection at an `.await`.
- `control::SAVE` stays below the five seconds that `TimeoutStopSec` in `nix/module.nix` adds to
  the drain. Past them systemd kills the process before it has written the cache's index.

Steps and logins:

- `pipeline::finalize` keeps its order: `Alt-Svc` and HSTS, site headers, step headers, `Retry-After`,
  the fields of a 304, compression, `Vary`. So a site or a step can change or remove the first two,
  and compression sees the head as the steps left it.
- `files::find` answers 404 for a sidecar's own name and for a file's name with a slash at the end.
  Otherwise a step that guards the file by name does not match, and the file is served.
- `auth::forward::goes` keeps what a client claims about its request (`X-Forwarded-*`,
  `X-Original-*`, `X-Rewrite-URL`, in any spelling) from the auth server, which takes these for the
  proxy's word.
- `Logins::stand_in` picks a hash for an unknown name, so that a login takes as long as for a known
  one.
- `acme::account_key` has no `.await`, or two tasks that share an account both make a key.

## Threads and reload

`runtime` runs one pinned thread per CPU in the process's affinity mask. Each thread runs a
current-thread tokio runtime and binds its own `SO_REUSEPORT` socket per address. Connections,
upstream pools, buffer and exchange pools, regex caches, the file catalog and the coarse clock
belong to one core and are `!Send`. Cores share only immutable `Arc`s.

The control thread is the main thread. It compiles plans, loads certificates and publishes a
`runtime::Generation` to every core. A connection reads `Core::snapshot` once per request, so
a reload applies to the next request of each connection, and a request in flight finishes
under the plan it started with. A reload whose config fails to parse or compile keeps the
running generation.

A reload is asked for by SIGHUP or on the reload socket (`src/runtime/reload.rs`), a Unix socket at
the path of `run --reload-socket`. The control thread takes both in the same loop and runs the same
reload; the socket's client is also told what came of it. One JSON object per line: the server
greets with `{"versions":[1,2]}`, the client asks `{"version":2,"request":"reload"}`, and the answer
is `{"result":"done","status":...}` once the reload is done, `{"result":"failed","reason":...}` when
the running generation was kept, or `{"result":"refused","reason":...}` for a request the server
does not act on. The greeting is the part every version shares, so two versions of the program find
the highest protocol version both speak, or find that there is none before anything is asked.
Version 2 adds the purge, `{"version":2,"request":"purge","urls":[...]}` or `"all":true`, so a
client that wants one asks nothing of a server that speaks version 1 alone. The control thread
answers one client at a time and accepts the next after the reload; a client that connects meanwhile
waits in the socket's queue.

## Response cache

`plan::Terminal::Cached` is a proxy step with `cache`, or a plain one of a site that has such a
step: the latter only removes what an unsafe method changed. `cache::answer::lookup` answers a
fresh hit without a wait, a lock or an allocation. Everything else is `answer::fetch`, a boxed
future, so the state it needs is in no other request's.

The store is one `Arc<Cache>` for all cores, the one table of responses there is. Its bytes are in
one mapping of `cache.size`, cut into segments that are written once and read without a lock; a
response on its way out holds its segment, or for a large body its own, so eviction and
invalidation never cut one short. The index has 1024 shards, each a lock and an epoch. A core keeps
a page of what the index said of each URL it looked up lately and trusts it while the shard's epoch
is the same, so a hit costs a map lookup and one atomic read.

A URL's hash is what invalidation goes by; the hash is keyed with a seed of the process, since a
client picks the URLs. Under it, a response is found by its whole key (the step's digest, the
scheme, the host, the client's fields that origins build URLs from, what the config writes into the
request, the target) and by the values its `Vary` names. Keys are compared in full, never by hash alone.

One request at a time leads the fill of a key; the others wait for its end, on any core, for 5
seconds at most. The leader's `FillGuard` ends the fill however the request ends: a client that
leaves wakes the next in line. A response that the origin has to confirm at each use is the
exception: its requests would be answered one by one, so each leads a fill of its own, up to the 16
a key may have. A fill holds a copy of what its client was sent, and the copies in flight take at
most an eighth of `cache.size`. A fill stores its response only if it is still registered under the
shard's lock, and an invalidation removes the stored responses and the fills in one step, so a page
that was read before a `POST` is never stored after it.

A purge (`cache::purge`) goes by the URL a visitor sees, which no hash leads to, so it looks at every
response and every fill: on the control thread, one shard locked at a time. A key has the scheme and
the URL as the origin gets it. Where the client asked for another, as with a rewrite, the head's
record says which behind everything a hit reads, and the fill says it too. It stays out of the key,
so that two addresses rewritten to one share a copy. A key that is not of a request, such as a
compressed copy's, goes only with `--all`: once its response is gone nothing leads to it.

The store has one thread of its own, which evicts and has memory ready before a core needs it. A
core that finds none ready does not wait: the response goes to its client, is not stored, and is
counted in `upstreamer_cache_no_room_total`. A segment that was evicted is free once the last body
read from it has been sent, so enough clients that read very slowly leave the thread nothing to make
ready until they are done. Hits do not need it and go on. `Cache::carry` hands the store of a
generation to the next one when the size is the same, or for one on disk the path. The control
thread shuts a store down when a reload replaces it, so its memory goes back while requests of the
generation before still run. A revalidation in the background is a task of the
core, belongs to no client and ends after 60 seconds, and a core has at most 64 of them.

A compressed copy of a stored body is an object like any other, under a key that no request can have:
the coding, and the segment and the place in it that the body has (`Object::body_name`). No segment
gets the number of an earlier one, so the name says which bytes the copy was made of, and nothing has
to look for the copies of a response that goes. `answer` finds the stored response and hands it to
`pipeline::finalize` with the body (`cache::Original`), since only there is it known what the client
takes. A body in one piece is compressed at once. A longer one is compressed by a background task of
the core, which lets other tasks run between two pieces, while the response goes through a compressor
of its own.

With `proxy.cache.slice` the leader of a key asks for one slice of a file, the one that its client's
range begins in. If a 206 comes back with a part of a file under a strong ETag, what is stored under
the key is a `slices::File`: an object with the head of the whole file, the status 206 in its record,
which nothing else has, and in place of a body the file's length, the slice size and a random id. It
is looked up, varied, validated, invalidated and purged as a response is. Each slice is an object
under the id and its number. Nothing has to find the slices of a file that changed: with the id gone,
no request looks them up again, and they make way in their turn.

`Body::Sliced` is the response's body: a range of the file, and an `Asker` with the snapshot, the step
and a request like the client's. Where a slice is missing it leads that slice's fill or waits for the
one that does, with the 5 seconds that any follower has, and asks the origin of the snapshot. The
answer must be exactly that range of a file of the same length and ETag. If it is not, the file is
removed, unless what is stored is another one by then, and the response ends early. The first slice
is there before the head is sent, so a file that turns out to be another by then costs a request and
no response. The rest of a slice that a client did not need is read by a background task. Where the
first 206 may not be stored, as for a client with a cookie, the body is the same without the store:
what the client needs beyond that slice is asked for in one range.

### The store in memory at a handover

The predecessor sends its responses to the successor over a Unix stream socket, after the handover
and beside everything else: the successor serves at once, with an open and empty store. The socket is
one end of a pair that the document names (`cacheSocket`). A thread of the predecessor, `cache-send`,
takes every response out of the index and writes them segment by segment, the oldest first; a segment
is unmapped once its last response is sent and nobody reads it. A thread of the successor,
`cache-receive`, stores each as a fill would. Lengths are checked before memory is taken for them, and
hashes are computed anew.

A shared mapping (`memfd`) would spare the copy, and would make the format of the index and of
every segment a contract between versions, with two processes writing to one memory. A
gigabyte is sent in 0.6 s in bodies of 1 MiB and in 1.9 s in bodies of 1 KiB, during which both
processes together held at most a third more than one of them alone.

Whatever either process learns about a page once the successor may serve holds in the successor's
cache:

- The predecessor starts `cache-send` and begins to tell before it writes the byte that lets the
  successor serve, and does not hand over if the thread cannot start. It removes a URL's responses
  first and asks second whether to tell, so either they were gone before the successor asked the
  origin for anything, or the URL goes over the socket. That is a URL that a request invalidated, or
  that the origin has given another response for, also if that one is stored: the successor may have
  asked before, and stored an earlier one. A request that may invalidate and is dropped while
  the origin has it, as at the shutdown deadline, counts as one that did (`answer::Change`).
- The successor notes a changed URL, its own or one it is told of, first and removes what is stored
  second. A response that arrives goes into the index under the lock of its shard, and only if its
  URL is not noted. So either the removal finds it, or the note keeps it out. A purge is noted by
  what it picks. The notes are dropped once the last response has arrived. There are at most 65,536,
  and 64 purges; past that, every response that still arrives is refused.
- A URL that the origin has answered the successor for, other than with an error, is noted too, and
  what has arrived of it since the request began is removed: it is older, whether the answer is
  stored or not. What arrives before the answer is served until then, so nothing is lost while the
  origin is down.
- The socket is heard by the process and not by a store (`handover::Ear`). A store that a reload
  makes while the predecessor runs, in memory or on disk, hears what changes. Only the first one, if
  it is in memory, takes responses.
- The stream ends with a word that says that everything was told, once the predecessor has nothing
  under way. A stream that ends without it, or says what none would, empties the store, a second
  time when the predecessor has ended.
- A store on disk that hears a predecessor passes on what it hears in its own `gone-` file, which it
  empties when every URL has changed. If the process stops while the predecessor still runs, it
  leaves no index: nobody would hear what changes from then on.

A predecessor that has nothing left to do waits for the sender: 60 s from the handover at most, or
the shutdown deadline if that is later, and 3 s more. Once a write gets nothing through for 5 s, no
more responses are sent, and what changes waits for the successor as long as the predecessor has
connections. A process that hands over while its own predecessor still runs sends what it has, goes
on listening, and passes on what it hears.

A compressed copy is not sent: its key names a place in the predecessor's memory (`Meta::travels`).

The stream starts with `FORMAT`, the number of the disk's index, since both hold the same bytes. A
successor says in its capabilities which one it reads; to one with another number the predecessor
sends changes but no responses, as to one that says 0, which has its cache on disk or none.

### Bodies on disk

With `cache.path` the store is the same but for where bodies are. Keys and heads stay in memory,
since a lookup compares them under a lock. A segment of bodies is a file, `<16 hex digits>.seg`: a
32nd of `cache.size` but 256 MiB at most, which many responses share, or the exact length of one
large response. **No byte of a file is ever written twice.** A file that is evicted is unlinked, and
whoever reads it still has it through the descriptor its `Arc<Segment>` holds, so no reader, in this
process or another, ever meets other bytes than those that were stored.

A body of up to 64 KiB is read whole before its head is sent, and a core keeps up to 8 MiB of them
beside its page of the index, so a hot one costs what a hit in memory does. A larger one is sent as
a static file is (`Body::File`). A file that cannot be read, or is shorter than it was, is marked as
failed: its responses are absent from then on for every core. After an error of `sendfile`, which
does not say which side failed, one byte is read from the file to find out.

**One thread, `cache-disk`, does everything else to the files**, one job after the other, and cores
only queue jobs. It writes a body and then puts the response into the index, evicts, and closes
descriptors, which can take milliseconds for a large file. Since it alone hands out room, nothing is
evicted that is being written. A body whose length is known, from 1 to 16 MiB on by the size of the
cache, is written while it arrives, to a file of its own, so that one given up leaves no hole.
Others wait in memory for their end. What waits is at most 64 MiB; past that, a response is not
stored. The thread has the system write files out every 8 MiB and syncs them once they are full, or
after 5 seconds.

| file | |
|---|---|
| `lock` | locked (`flock`) by the store that has the directory; another one waits for it |
| `*.seg` | bodies |
| `index` | what the files hold, as a stop or a handover left it, with a checksum |
| `gone-<token>` | the URLs a process invalidates after it has handed over |

A store starts in the phase `Loading`: nothing is found and nothing is stored, and invalidations are
noted, purges among them. The thread takes the lock, reads the index **and deletes it before it goes
by it**, because from then on it says less and less of what is true. It opens the files, puts the
responses into the index in memory, deletes every other file, removes what was noted meanwhile, and
the phase is `Open`. Without an index, as after a crash, there is nothing to load and all files are
deleted. What it opens is no link, belongs to the process's user and is writable for nobody else; an
index that is not is as good as none.

A stop writes the index last, when no core serves any more, and names only files that are synced. At
a handover the old process first starts to drain and then leaves an index for the new one, which
waits for the lock meanwhile. Its last requests may still invalidate what that index has, so both
have a token, which the old process makes for the handover and passes in the document:

- An index with a token is good only for the process that has it. Any other could not know what was
  invalidated after it was written.
- The old process makes `gone-<token>` and locks it before it writes the index. It removes a URL's
  responses first and looks at its phase second; if it has handed over by then, the URL goes to the
  file. So no change is lost: either the index was written without those responses, or the file
  names their URL.
- The new process reads the file before it opens, then every 100 ms, and a last time when the lock
  is free, which is when the old process has ended. A file that has grown past 1 MiB is emptied,
  which stands for "every URL, until the end". So does one that nobody locks and that lacks the mark
  a process writes when it has told everything: it was killed, or its disk was too slow.
- A new process reads every such file of its user that it finds, with an index or without. It has
  asked the origin for pages that an old process may still change, also one two upgrades before.
- A purge is done by the main process, on the thread that also hands over, so it comes before a
  handover or after it. Before, the responses and the fills are out of the index that the old
  process leaves. After, the new one removes them from what it was left: it notes the purge if it is
  still loading, and the old one stores nothing any more.
- A process that hands over before it has got the directory makes its file all the same. It leaves no
  index.
- While a process still reads such a file, it leaves no index itself: after a stop, nobody would hear
  the rest.

`FORMAT` in `saved.rs` numbers the format of the index, and of what a store in memory sends at a
handover. It has to change with the bytes of a key, a
head or an entry, and when the rules of what may be stored or shared get stricter:
`tests/fixtures/cache` holds what an earlier version left, and a test serves it.

## Auth steps

The router is synchronous and a check is not. `route::run` ends at the step with `Outcome::Auth`,
whose `AuthPlan::at` is the step's place in every block around it, and `route::resume` goes on after
that place. The exchange holds everything the steps before it did, so the outcome is that of a run
that never stopped (a property test compares the two). `auth::run` does this for all the auth steps of
a request in one boxed future: other requests' futures have no room for it.

`AuthPlan::check` says how a step finds out. For `forwardAuth` it is `proxy::forward` on a fork of the exchange, with a `ProxyPlan` that the compiler builds from
the step. So it has the pools, TLS, timeouts and response parsing of a proxied request, and its answer
is a `Response` that can go to the client as it is.

For `basicAuth` it is a hash that takes milliseconds to seconds and up to 256 MiB, which no core can
do. `auth::logins::Logins` is one for the process: one to four threads that take logins from a queue,
the queue, and a table of the logins that were right, all behind one lock, so that a login is either
remembered, being hashed, waiting or new. A request looks into its core's own table first, which takes
no lock, and then waits for the answer of a thread on a channel.

- A hash belongs to its thread and not to a request. A client that leaves drops its end of the channel:
  a login that nobody waits for is dropped from the queue, and one that is being hashed keeps its thread
  busy until the end. So the threads bound memory and work whatever clients do.
- Requests with one login share its place in the queue and its answer. The bounds of the queue count
  logins.
- The key of a remembered login is an HMAC, with a key of the process, of the stored hash, the name and
  the password. A reload has nothing to clear: with another hash the key is another one.
- An unknown name goes the whole way with the hash of a user picked by a keyed hash of the name, and
  the answer is no.
- The first plan with the step starts the threads, on the control thread, which is pinned to no CPU. They
  are never joined: a process that ends does not wait for a hash.

What makes both safe is not in the step but around it:

- `Plan::identity` has the fields that any auth step of the config writes. `auth::prepare` removes them
  from every request before `route::run`, by the spelling CGI servers read (`auth::folded`), and
  `body::Allowance` cuts the trailers of a chunked body, which the HTTP/1.1 relay would pass on.
- `SitePlan::guarded` has the path judged: `msg::readings` makes the paths that origins read in the
  client's bytes, or refuses the request when there is no telling. There is one, but for a path with a
  `;` or an encoded `/`, `?` or `#`, whose steps `route::run_careful` picks by every reading. Property
  tests run both against models of how origins read paths.
- Fields that a step writes carry the mark of what the config writes, which the cache's key is made
  of; an answer's cookies are kept in `Exchange::auth` and added by `pipeline::finalize`, after the cache
  stored the response.

## Queues on Epitaph

`net::Socket` is a type alias. In a build for Linux or macOS it names `net::Polled`, a socket
registered with the core's reactor, and nothing of this section is compiled. In a build for
Epitaph (`cfg(target_os = "epitaph")`) it names `net::queue::Socket`, which is either a
connection on the core's queue or a `Polled` one.

A queue is one descriptor for many connections, and a turn is the only call: it takes a list of
operations (send these bytes, give back this memory, close) and returns a list of events (these
bytes arrived, this peer is done). Each core opens one queue before its tasks start and spawns
`queue::drive`, which takes a turn once every task that the last one woke has run. So a round of
the runtime is one call however many connections had something to do in it.

- Received bytes stay in memory that the kernel lends until the task that read them gives it
  back. `relay::pass_on` gives the piece of a response body to the client's connection instead,
  so the body is copied neither into the proxy nor out of it. A chunked body whose framing goes
  on unchanged takes the same way, as `Tracker::scan` only looks at it.
- Small writes are copied into the core's arena and leave with the next turn. A large write
  takes a turn at once, because its bytes belong to the caller.
- A connection that sends faster than its peer reads is told so (`BEHIND`) and waits for
  `ROOM`, within the same stall limit as a polled socket.
- Listeners, QUIC, tunnels that move to another process and everything on the control thread use
  descriptors and the reactor. A tunnel that moves leaves the queue first: turns go on until all
  that arrived for it is in the program, and then its descriptor is an ordinary socket again.
- Clients that do not read must not keep the queue's memory from the others, which then hear
  nothing. When the kernel asks for turns and has nothing to say several times in a row, unread
  bytes move to memory of the program, those that wait longest first. It counts them as unread
  until a task reads them, so a connection never holds more than 512 KiB in both places.

The kernel is asked for a queue once per core. A kernel that has none (Linux says `ENOSYS`), or
has another revision of the calls, leaves the core with polled sockets, and the first core says
in the log which of the two is in use.

## Replacing the running program

A reload reloads the config unless the file at the path the process was started from is
another file than the one it runs (`handover::Launch::replaced`, by device and inode). Then the
process, the predecessor, hands over to a process of that file, the successor
(`src/runtime/handover.rs`):

1. The predecessor asks every core for a second descriptor of each of its listening sockets
   and starts the file with its own arguments. The successor inherits those descriptors, the
   read end of a pipe holding a JSON document that names them (`UPSTREAMER_HANDOVER` holds
   that pipe's number) and one end each of a `ready` pipe and a `control` pipe. It inherits
   the reload socket the same way. The document also carries the session ticket keys, and
   names one end of a Unix socket pair per core of the predecessor: the channels a tunnel
   can be sent on (`src/runtime/handover/channel.rs`). It is versioned: a field may be added
   and is ignored by a version that does not know it, and a successor refuses a version it
   does not know.
2. The successor checks that each descriptor is the socket the document says, loads the
   config and starts its cores with every listener held (`runtime::Hold::All`): it binds
   nothing and accepts nothing. It waits until its discovery sources have synced, since the
   predecessor serves their last endpoints and a fresh process has none. It writes `ready`
   to its pipe, or `failed <reason>`. After `ready`, on the same line, come the words that
   say what else the successor can do (`handover::Capabilities`): `tunnels=1`, that it
   continues the tunnels it is sent on the channels, and `cache=<format>`, that it takes the
   responses of a cache in memory in that format and hears what changes in it (0 for the
   changes alone). A successor says a word only when the document asks for it, by naming
   channels or the cache's socket, so a predecessor of a version that knows no capability
   reads `ready` alone, the one line it takes for success. A predecessor ignores a word it
   does not know, and closes the channels and the cache's socket towards a successor that did
   not say the word for them.
3. On `ready` the predecessor starts to tell what changes in a response cache in memory, and
   refuses the successor if it cannot. Then every core stops taking new connections and says
   so (`ToCore::Pause`): it ends its accept loops and keeps its sockets, its QUIC endpoints
   answer no new connection, and each HTTP/1.1 response it sends from then on carries
   `Connection: close`. Then the predecessor sends systemd `MAINPID=<successor>` with
   `READY=1`, writes one byte to the control pipe and drains (`runtime::Drain`), each core
   with its channel when the successor takes tunnels. On a
   failure, an exit or 30 s without a word it kills the successor, which never touched a
   connection, ends the reload with `READY=1` and a status that says why, and answers the
   client that asked with the same reason; its cores never stopped accepting. A successor
   that is gone when the byte is written leaves the predecessor serving too: its cores
   accept again (`ToCore::Resume`), the connections that queued meanwhile first, and keep
   HTTP/1.1 connections open again. A connection answered while they were paused has closed,
   and its client connects again; HTTP/2 and HTTP/3 connections never noticed.
4. On the byte the successor gives each channel to one of its cores (`ToCore::Tunnels`),
   serves the TCP listeners on the inherited sockets, reports its status, and accepts on the
   reload socket, whose queue holds whoever asked meanwhile. Its QUIC listeners stay held
   until the control pipe closes.

The order of step 3 is what a reported reload means: a connection made after the reload is
reported done (the `READY=1`, the reload command's exit) is served by the successor, never by
the predecessor, whose cores had all stopped accepting before the report. A request on an
HTTP/1.1 connection kept from before is answered by the predecessor with `Connection: close`,
however long the drain takes to reach its cores, which had all stopped keeping connections
open before the report too. A connection that arrives between that and the successor's first
accept waits in its socket's queue (4096 connections per socket). The queue is never closed in
between, because the socket never is: the successor has held its descriptors since before it
reported ready, and the predecessor's cores keep theirs until they drain.

Inheriting the sockets, rather than binding new ones next to them, is what makes this exact:
the kernel's queues of connections never close, so no connection is refused or reset whatever
`net.ipv4.tcp_migrate_req` says, and the group of `SO_REUSEPORT` sockets of an address does
not change, so the kernel keeps sending each client's packets to the same socket. A successor
with more cores than the predecessor binds the missing sockets; one with fewer closes the
extra ones, which then close for good when the predecessor drains. That is the one case that
leans on `net.ipv4.tcp_migrate_req`, which the NixOS module turns on: what queued on such a
socket moves to a sibling socket, where it would otherwise be reset.

QUIC is why the successor waits for the control pipe to close. Every datagram on a UDP socket
goes to one reader, and the predecessor's QUIC connections live in its memory, so while it has
one it must be the only reader. Each of its cores holds a copy of the pipe's write end and
drops it once its endpoints are idle and have let go of the sockets (`Drain::released`);
the last copy, or the predecessor's exit, closes the pipe. In between, no process answers a
new QUIC connection: the predecessor's endpoints answer an Initial packet with a stateless
reset, which a client ignores, and the client's retransmission reaches the successor.

A tunnel (an HTTP/1.1 connection answered 101) would otherwise hold the predecessor until
its shutdown deadline and be cut there. It moves instead (`src/runtime/handover/moving.rs`),
when all of it is two sockets and plain data: the client's side is cleartext or TLS, whose
records this program seals and opens itself (`src/tls/record.rs`), the origin's side is
cleartext, and neither side has closed. A tunnel to a TLS origin stays: that session is
rustls's, which gives no connection out as data.

- A draining core's tunnels take turns on the core's channel. A tunnel relays until its turn
  comes and both of its directions wait on their sockets (`relay::tunnel`'s `pause`). Then
  nothing of it is half done: a record being filled is sealed, and what was read and not
  written is in two buffers. It encodes itself (`handover::tunnel::Tunnel`): the TLS session
  (suite, sequence numbers, traffic secrets or keys), the sealed records received and not
  opened and those not yet written, the two buffers, the idle timeout and the time left of it,
  and what its request is accounted with (start time, status, bytes so far, listener, origin,
  the access log's path and fields, the metrics labels). The message goes out with the two
  sockets as ancillary data, and the tunnel waits for one byte of answer.
- The successor's core decodes the message, which bounds every length, and checks what it
  cannot trust: two descriptors, each a connected TCP socket; a listener of that address and
  kind in its own plan; a cipher suite it serves and keys of that suite's sizes; log fields
  that are part of one line. It registers the sockets, rebuilds the session and answers
  `accepted`, or closes its descriptors and answers `refused`. The tunnel then runs as a
  connection of its listener and a request in flight on its origin, and can move again. A
  quiet tunnel is cut when the time left of its idle timeout runs out: a move does not start
  that timeout again.
- On `accepted` the predecessor closes its descriptors and does nothing else: no
  `close_notify`, no FIN, no log line. On `refused`, or when the channel breaks, the tunnel
  goes on in the predecessor from the same buffers and is not offered again.

One process reads a tunnel's sockets at any time. The predecessor reads neither from the
moment it sends a tunnel until it has an answer or the channel is gone. The successor answers
before its first read, and reads only if the answer was written. A channel carries one tunnel
at a time, so an answer the successor wrote is the next thing the predecessor reads, and the
predecessor never gives up on an answer while the channel stands: a tunnel is never resumed
by one process and continued by the other. The price is that a successor which accepts a
tunnel and then dies takes the tunnel with it, and that a tunnel waits, relaying nothing, for
as long as the successor takes to answer.

The request is accounted once, where the tunnel ends: its access log line goes to the file of
the same path and its metrics to the series of the same site, route and origin, where the
successor's config has them, with the bytes and the duration of the whole tunnel
(`observe::finish_account`). The monotonic clock the start time is read from is the
machine's, the same in both processes.

The message holds the session's keys. It exists in the two processes' memory, in buffers
sized once and zeroed when dropped (`zeroize`), and in the kernel's buffer of the socket pair
that only these two processes hold. Nothing writes it to a file or a log, and the reasons a
successor logs for refusing a tunnel name no byte of it. A key log
(`SSLKEYLOGFILE`) is never consulted.

Towards systemd the unit is `Type=notify-reload` with `ExecReload=upstreamer reload` and the
default `NotifyAccess=main`:

- `systemctl reload` runs the command, which asks on the reload socket. The control thread
  sends `RELOADING=1`, reloads, sends the `READY=1` that ends the reload, and only then
  answers the command, whose exit status makes the reload job succeed or fail. systemd reads
  its notification socket before it reaps a child, so by the time it sees the command exit it
  has both notifications: it knows the reload is over and sends no SIGHUP of its own
  (`service_enter_reload_signal` in systemd's `src/core/service.c`; systemd 259 and later).
  A command that exits 0 without the proxy having notified, as `reload` does when the two
  versions share no protocol version, makes systemd send the SIGHUP and wait for the same
  two notifications.
- A SIGHUP from anyone else runs the same reload, which systemd follows as a reload the
  service began itself.
- Only the main process is heard, so `MAINPID=` comes from the predecessor, in the same
  datagram as the `READY=1` that ends the reload. The successor notifies only after the byte
  that tells it so, and sends its status without `READY=1`: while the command still runs,
  systemd would take a second `READY=1` for the state of a service that never reloaded, and
  signal the successor once the command exits. The predecessor says nothing afterwards,
  `STOPPING=1` included.
- systemd accepts as main process only a process of the unit's control group, and supervises
  it fully only if it is its own child. The successor is in the group by birth, and the
  predecessor starts it through a child that exits at once, so its parent is systemd.
- The predecessor drains as an ordinary process of the unit. A stop signals the whole group,
  so it reaches both processes; each drains with its own deadline, and the unit's stop timeout
  covers the later one.

A drain that follows a handover differs from a stop in one way: nothing waits for the process
to exit, so idle HTTP/1.1 keep-alive connections are closed after half the shutdown deadline
instead of at once (`Drain::idle_close`). A request that arrives on one before that is
answered with `Connection: close`, where a stop would have closed the connection under it.

A connection that has carried no request is not idle in either. Its client opened it to send
one, and over TLS that request leaves right behind the handshake, so it can arrive a moment
after the drain closed the idle connections. A client does not send a connection's first
request again, so the drain waits up to 2 s for it and answers it with `Connection: close`; a
connection that sends nothing in that time is closed like an idle one.

A process that hands over while it still holds the UDP sockets for its own predecessor hands
those on as well, and keeps its end of the control pipe open until that predecessor let go, so
the wait passes down a chain of handovers.

The NixOS module starts the proxy from `/etc/upstreamer/upstreamer`, a link to the package's
program, and lists the package among the unit's reload triggers. A switch to another package
changes the link and the triggers and nothing else in the unit, so
`switch-to-configuration` reloads the unit (it restarts a unit when anything but its reload
triggers changed) after its activation script has updated `/etc`. Two packages whose programs
are one file in an optimised store are the same program, and the reload reloads the config.

## Restarts

A restart cannot hand over: systemd stops the process before it starts the next. What bridges
the gap is systemd's file descriptor store. The control thread stores a descriptor of every
listening socket (`control::Stored`: `FDSTORE=1` with one `FDNAME=` per address) after
startup, after a reload and after taking sockets over, and removes the names no listener has
any more. The next process is passed the stored sockets (`LISTEN_FDS`) and serves its
listeners on them exactly as on sockets handed over by a predecessor, so the connections made
while no process ran are in their queues.

systemd keeps the store while a restart job runs or an automatic restart is pending, and
releases it when the unit is stopped. The NixOS module sets `FileDescriptorStoreMax` and
`stopIfChanged = false`, which makes a switch restart the unit in one job after activation
instead of stopping it before and starting it after.

## Access logs

A site with `accessLog` gets one JSON object per line for every request it answers and every
tunnel once it closes. `src/access.rs` documents the fields, and the NixOS option
`accessLog.enable` repeats them for the people who read the files.

The control thread opens the plan's log files in append mode at startup and at every reload,
and publishes them in the `runtime::Generation`. A reload therefore reopens every file, which
is how logrotate's rename and `postrotate` reload start a new one. A file that cannot be opened
does not fail the reload: the systemd status names it, and its lines are counted as dropped.

The per-request cost is paid only by sites that log. Once the pipeline has chosen such a site,
it reads the monotonic clock and formats the request's fields into the exchange's arena, before
any rewrite. When the response ends, the driver passes the status and the body bytes it sent.
The core's `access::Writer` adds the time, status, bytes, duration and origin, and appends the
whole line to its buffer for that file. Nothing allocates once the buffers have grown, and
nothing makes a syscall per request. A buffer is written with a single `write(2)` once it passes
32 KiB, on the core's one-second clock tick, before the core adopts a new generation's files,
and when the core stops. Each buffer holds whole lines and the file is in append mode, so lines
of different cores never interleave inside a line. A failed or short write drops the lines it
did not write. The core logs a warning with the count once a second, and no request waits for
the disk.

## TLS certificates

`tls::load` never fails as a whole. A site's certificate comes from files or from in-process
ACME, whose client writes what it issues where the site's certificate source points. For a source whose pair is missing, unreadable or does not
match its key, each name keeps its previous certificate from files. A name that never had one
gets an in-memory self-signed certificate for that name, until a reload finds a usable pair.
The NixOS module reloads the service when ACME renews a certificate, and reload re-reads every
pair.

## Configuration, TOML and Nix

One schema, two syntaxes. The format follows the file's extension (`config::Format::of`).
`config::parse_config` reads JSON straight from its bytes, so serde_json's errors keep their
line and column. For TOML it first converts the document to a `serde_json::Value`
(`config::toml::to_json`) and runs the same deserializer over that value, so TOML cannot mean
something JSON could not, and every diagnostic has the same pointer, site, step and message in
both. The conversion also records where each value starts in the text, by JSON pointer.
`Diagnostic::locate` appends the position of the value a pointer names, or of its nearest
ancestor that has one, so a key the schema missed points at its table.

The only two differences are inherent. A TOML table has no `null`, so a header removal is
`false` (the schema reads `null` and `false` alike there). And `serde_json::Value` orders keys
alphabetically while a JSON file keeps its own order, so when one table has several mistakes the
TOML diagnostic names the one that sorts first.

`upstreamer convert` is the same conversion exposed: a `.toml` input becomes JSON, anything else
becomes TOML, and it writes `null` as `false` in a header map and drops it elsewhere.
`upstreamer example` prints one of the files in `examples/`, which `include_str!` embeds in the
binary and the tests check.

The NixOS module lives in `nix/module.nix`. Virtual hosts are Nix options. Routes are JSON
values in the schema of `src/config/mod.rs`, and the module does not restate that schema in Nix.
The module writes the config with `builtins.toJSON` and runs `upstreamer check` on it while
the system builds, so a bad route fails the build with its JSON pointer and step name. A
package can generate route fragments at build time, and a host names them with an `include`
step, so Nix never reads the generated file.

The module's options for features beyond virtual hosts are `metrics.*` (a `_metrics` site on its
own listener, whose port the module passes to `check --expect-tcp` and keeps out of the
firewall unless `metrics.openFirewall`), `kubernetes.*` (the package with the feature, and the
kubeconfig as a systemd credential), `trustedProxies`, and per host `tls.acme` with the
top-level `acme.stateDirectory` (in-process ACME instead of a `security.acme` certificate, with
the unit's `StateDirectory`). A host sets one certificate source: `acme`, `acmeCert`, or
`certFile` with `keyFile`. Load balancing, health, limits and `cache` are keys of the route steps and
need no option; the size of the cache is in `settings`, and so is its `path`, which the unit's
`CacheDirectory` follows.

The flake is built from these files:

- `flake.nix` lists the inputs and imports the files below.
- `nix/toolchain.nix` pins Rust through `rust-toolchain.toml` with fenix.
- `nix/package.nix` builds the package with crane and defines the test, clippy and rustfmt
  checks. Its `epitaph` package is the build for Epitaph's target, with the compiler, the
  standard library and the `epitaph` crate of the flake's `epitaph` input. `Cargo.toml` names
  the input's commit too, and an evaluation fails while the two differ. To raise it, put the tag
  of the new release in `flake.nix` and its commit in `Cargo.toml`, run `nix flake lock` and
  `cargo update -p epitaph`, the latter in `fuzz/` too, and put the hash of the
  release's kernel in `nix/tests/epitaph.nix`.
  Its `portable` package is the program a release carries: static on Linux, with nothing but
  macOS's own libraries on a Mac.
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

`tests/e2e_upgrade.rs` (Linux) replaces the program file of a running proxy under load of
every protocol, and runs `upstreamer reload` against each way a reload ends.
`checks.<system>.vm-upgrade` does the same through a NixOS switch to another package, with
systemd in charge, and prints what the clients saw. `checks.<system>.vm-upgrade-failures`
checks that a switch whose reload fails fails while the running proxy serves on.
`checks.<system>.vm-cache` keeps a cache on disk through a
restart, such a switch and a full file system.

`tests/portable/` runs the program a release carries where there is no nix, with nothing but a
shell and a curl that speaks HTTP/3: `serve.sh` checks a config, serves every protocol, reloads
and, on Linux, upgrades under load, `distributions.sh` runs that in containers of several
distributions, and `systemd.sh` installs the program with the README's unit.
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
