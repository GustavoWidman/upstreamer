# Configuration reference

upstreamer reads one config file: JSON or TOML, by the file's extension (`.toml` is TOML,
anything else is JSON). Both are the same schema. The NixOS module writes it as JSON from Nix
options, and this page is the reference for everyone who writes it by hand. The schema is
strict: a misspelt key is an error, never ignored, and `upstreamer check` reports every mistake
with the JSON pointer of the value, the site and step it is in, and for TOML the line and
column.

- [A first config](#a-first-config)
- [How a request is answered](#how-a-request-is-answered)
- [Top level](#top-level)
- [Sites](#sites)
- [Steps and matchers](#steps-and-matchers)
- [Templates](#templates)
- [Actions](#actions)
- [Proxying, balancing and health](#proxying-balancing-and-health)
- [Response cache](#response-cache)
- [Forward auth](#forward-auth)
- [Rate limits](#rate-limits)
- [Request body limits](#request-body-limits)
- [Metrics](#metrics)
- [Kubernetes](#kubernetes)
- [Trusted proxies](#trusted-proxies)
- [Certificates](#certificates)
- [Value formats](#value-formats)
- [TOML](#toml)
- [Commands](#commands)
- [Running it](#running-it)

## A first config

```sh
upstreamer example > upstreamer.toml      # a commented config to start from
upstreamer check --config upstreamer.toml
upstreamer run --config upstreamer.toml
```

```toml
version = 1
listen.http = ["0.0.0.0:8080"]

[[sites]]
name = "app"
hosts = ["*"]
routes = [{ proxy = "http://127.0.0.1:3000" }]
```

`upstreamer example --list` names the other examples: HTTPS with certificates upstreamer issues
itself, load balancing with health checks, a response cache, an app behind a login, a
rate-limited API, metrics, the client address behind Cloudflare, and Kubernetes discovery. They
live in [`examples/`](../examples) and `check` passes on each of them.

## How a request is answered

A config is a list of **sites**. A site names the **hosts** it answers, where it listens, and
whether it serves HTTPS. A request goes to the site whose host matches its `Host` header (or
its server name, over HTTP/3), then runs the site's **routes**: an ordered list of
**steps**. Each step has an optional `when` matcher and one action. A step whose `when`
does not hold is skipped. Some actions change the request or the pending response and let the
next step run (`set`, `rewrite`, `headers`, `limit`, ...); others answer and end the routing
(`proxy`, `files`, `respond`, `redirect`, `error`, `metrics`). A request that reaches the end
of the routes without an answer gets 404.

When an answer is an error (an `error` step, a missing file, no origin to reach), the site's
**errors** run: error routes tried in order, the first whose `status` list holds the code
running its own steps, so an error page is an ordinary route.

Everything about a feature is a property of a step. A feature no step names costs nothing: a
config without a `limit` step does no rate limiting work, one without `metrics` counts nothing,
and a proxy step with one origin and no `balance`, `retries`, `failStatuses` or `health` takes
the direct path.

## Top level

| key | default | meaning |
|---|---|---|
| `version` | required | `1` |
| `workers` | one per CPU the process may run on | worker threads, each pinned to a CPU. `upstreamer run --workers N` overrides it |
| `listen.http` | `["0.0.0.0:80", "[::]:80"]` | addresses of plain HTTP sites and of the HTTP to HTTPS redirect |
| `listen.https` | `["0.0.0.0:443", "[::]:443"]` | addresses of TLS sites: HTTPS on TCP, and HTTP/3 on the same UDP ports |
| `http3` | `true` | serve HTTP/3 on every `https` address, for sites that do not turn it off |
| `timeouts` | see below | server-side timeouts |
| `limits` | see below | request size limits |
| `trustedProxies` | none | peers that may report the client's address, see [Trusted proxies](#trusted-proxies) |
| `cache` | see below | the store of the steps with `proxy.cache`, see [Response cache](#response-cache) |
| `acme` | none | settings shared by sites that get their certificate from in-process ACME, see [Certificates](#certificates) |
| `sites` | required | the list of sites |

Each of `listen.http` and `listen.https` has its own default, so `listen.http = [...]` alone is
valid. The wildcard defaults bind `[::]` as IPv6-only, so startup never waits for an interface
to have an address.

`timeouts`:

| key | default | meaning |
|---|---|---|
| `header` | `10s` | from the first byte of a request to the end of its head (the slowloris bound) |
| `keepAlive` | `75s` | how long a connection with no request in flight stays open: between requests on HTTP/1.1, without streams on HTTP/2, without packets on HTTP/3. Also how long a proxied request body may send nothing before the request fails with 502, how long an HTTP/3 request may send neither its body's first bytes nor its end after its head before it is answered 408, and how long a client may take nothing of a response before its connection is closed |
| `shutdown` | `10s` | after SIGTERM, how long requests in flight and open tunnels may run before they are cut |

`limits`:

| key | default | meaning |
|---|---|---|
| `maxHeadBytes` | 32 KiB | the largest request head |
| `maxHeaderFields` | 100 | the most header fields in a request (at most 256) |
| `maxStreams` | 128 | requests a client may have open at once on one HTTP/2 or HTTP/3 connection |
| `maxBody` | none | the largest request body a `proxy` step forwards, a [size](#value-formats), for every site. A `maxBody` step overrides it, see [Request body limits](#request-body-limits) |

## Sites

```toml
[[sites]]
name = "shop"
hosts = ["shop.example.com", "www.shop.example.com"]
tls = { cert = "/etc/ssl/shop/fullchain.pem", key = "/etc/ssl/shop/key.pem" }
headers = { Server = false, X-Frame-Options = "DENY" }
accessLog = "/var/log/upstreamer/shop.log"
routes = [...]
errors = [...]
```

| key | default | meaning |
|---|---|---|
| `name` | required | names the site in diagnostics, logs and the `site` label of metrics |
| `hosts` | required | exact names, `*.suffix` wildcards, or `*` (any host). Matched case-insensitively, without the port |
| `tls` | none | present: serve HTTPS. Absent: plain HTTP on `listen.http` |
| `listen` | the defaults | addresses of this site, instead of `listen.http` (plain) or `listen.https` (TLS). A TLS site with its own `listen` gets no HTTP redirect |
| `headers` | none | response headers set (a string, a [template](#templates)) or removed (`false`) on every response of the site, error responses and redirects included, before any step's `headers` |
| `routes` | none | the steps |
| `errors` | none | the error routes |
| `accessLog` | none | an absolute path; see below |

Two sites may not answer the same host on the same listener, and a plain site and a TLS
site's HTTPS redirect may not share a host either: `check` names both sites.

### `tls`

| key | default | meaning |
|---|---|---|
| `cert`, `key` | | PEM files: the certificate chain and its private key. Both, or `acme`, not both |
| `acme` | | `{ email, directory?, challenge? }`: the certificate is issued and renewed by this process, see [Certificates](#certificates) |
| `redirectHttp` | `true` | answer plain HTTP requests for the site's hosts, on `listen.http`, with a 308 redirect to HTTPS. Only for sites on the default addresses |
| `http3` | the top-level `http3` | serve HTTP/3 beside HTTPS and advertise it with `Alt-Svc` |
| `hsts` | on when `redirectHttp` is in effect | `true`, `false`, or `{ maxAge?, includeSubDomains?, preload? }`: the `Strict-Transport-Security` policy, see below |

`hsts` sends HTTP Strict Transport Security (RFC 6797): a browser that has seen it uses HTTPS
for the site's names, on every port, until `maxAge` runs out, and refuses to click through a
certificate warning. It goes on every response the site sends over HTTPS and HTTP/3 (errors,
redirects, files and proxied answers included) and never on plain HTTP. A response whose origin
sent its own `Strict-Transport-Security` keeps that one, and the site's or a step's `headers`
set or remove the field after both, so one part of a site can send another policy or none.

| key | default | meaning |
|---|---|---|
| `maxAge` | `31536000` (one year) | seconds a browser keeps the policy. `0` tells browsers to forget it: send that for a while before turning `hsts` off |
| `includeSubDomains` | `false` | the policy covers every name under the site's names too |
| `preload` | `false` | ask to be on the browsers' built-in list ([hstspreload.org](https://hstspreload.org)). `check` refuses it without `includeSubDomains` and a `maxAge` of at least a year, the list's own terms |

Left unset, `hsts` is on, with the defaults, exactly when the site's plain HTTP requests are
redirected: `redirectHttp` on, the site on the default addresses, and `listen.http` not empty.
A TLS site that serves plain HTTP on purpose, or listens on addresses of its own, sends none
unless it sets `hsts`, because the policy binds a name on every port and would break a plain
HTTP service under that name. `hsts = true` is the default policy, `hsts = false` sends none.

A certificate file that is missing, unreadable or that does not match its key does not fail the
config. The site's names keep the certificate they had, or get a self-signed one for each name,
until a reload finds a usable pair. A new host therefore never stops the others from serving,
and a reload re-reads every pair, so replacing a file and reloading renews a certificate.

### `accessLog`

One JSON object per line for every request the site answers, and for every WebSocket or other
upgraded connection once it closes: `ts` (UTC, RFC 3339, milliseconds), `remote_ip`,
`remote_port`, `host`, `method`, `target` (as the client sent it), `proto`, `user_agent`,
`referer`, `auth` (what came of the last auth step, [`forwardAuth`](#forward-auth) or
[`basicAuth`](#basic-auth): `passed`, `denied`, `failed`, or `null`), `user` (who that step says
it is, or `null`), `status`, `bytes`,
`duration` (seconds), `upstream` (the `host:port` of the last `proxy` step that ran, or `null`),
`cache` (how a cached step answered, see [Response cache](#seeing-what-it-does), or `null`).
Sites naming one path share one file. Each worker buffers lines and appends them in batches, at
the latest a second after the request ends, so a full disk drops lines (counted in the journal)
and never slows a request. A reload reopens the files, which is how log rotation starts a new
one.

## Steps and matchers

A step is `{ name?, when?, <one action> }`. A step with two actions, with none, or with an
unknown key is an error at its own position. `name` appears in diagnostics (`shop/cart`) and as
the `route` label of [metrics](#metrics).

`when` is a matcher: a set of tests that must **all** hold.

| key | holds when |
|---|---|
| `path` | the clean, decoded path matches one of the patterns (a string or a list): exact (`/blog`), prefix (`/api/*` matches everything under `/api/`), suffix (`*.etag`), or a glob with `*` inside. `*` matches any run of characters, `/` included. Letters compare ASCII case-insensitively |
| `pathRegex` | the path matches the regex. Its capture groups are `{re.N}` in this step's action |
| `method` | the method is one of those listed (a string or a list) |
| `header` | for each `{ Name = pattern or list }`: some value of the field, with the values joined by `, `, matches a glob. An absent field never matches |
| `headerRegex` | the same with a regex |
| `query` | for each `{ key = value or list }`: some value of the query argument (percent-decoded) equals one of the values |
| `value` with `in` or `regex` | the [template](#templates) `value` expands to one of the strings in `in`, or matches `regex` |
| `file` | `{ root, paths }`: one of `paths` (templates) names a regular file under `root`. A trailing `/` asks for a directory |
| `after` | the clock has passed this instant: unix seconds, or an RFC 3339 time with an offset (`2026-12-01T00:00:00Z`). A scheduled release |
| `all`, `any`, `none` | every one, at least one, or none of the listed matchers holds. They take lists, so merging Nix attribute sets cannot silently change a negation |

A step with several regexes in its `when` cannot say which one `{re.N}` means; `check` says so.

## Templates

Strings in `rewrite`, `redirect.to`, `respond.body`, `set`, `headers`, `requestHeaders`, a
proxy's `headers` and the `key` of a `limit` or a `hash` balance are templates. `{name}`
expands to a value of the request; `{{` and `}}` are literal braces. An unknown name is an
error found by `check`.

| placeholder | expands to |
|---|---|
| `{host}` | the host, lowercase, without the port |
| `{remote_host}` | the client's address: the peer's, or the one a [trusted proxy](#trusted-proxies) forwarded |
| `{remote_net}` | the client's IPv4 address, or its IPv6 /64 as `2001:db8:1:2::/64` |
| `{peer_host}` | the address of the connection's peer, always |
| `{remote_port}`, `{scheme}`, `{method}` | as named |
| `{path}`, `{query}`, `{?query}` | the clean path; the query; empty, or `?` and the query |
| `{uri}` | the request-target as it would go upstream |
| `{uri_escaped}` | `{uri}` encoded as one value of a query, as in `/login?back={uri_escaped}` |
| `{query.K}`, `{cookie.K}`, `{header.Name}` | an argument, a cookie, or a header field (values joined by `, `) |
| `{vars.k}` | a variable assigned by `set` |
| `{re.N}` | group N of the regex in the same step's `when` |
| `{err.status_code}`, `{err.status_text}` | the status being handled, inside an error route |
| `{err.retry_after}` | inside an error route, the seconds until a refused request may retry (a rate limit, a pool with no origin up, or too many logins at once); empty otherwise |

`{vars.x}` read before any `set` assigns it expands to nothing, and `check` warns. A key (for
`limit` and `balance.hash`) is computed from the request alone, so it may not read `{re.N}`,
`{err.*}`.

## Actions

Non-terminal, in the order they take effect:

| action | value | effect |
|---|---|---|
| `set` | `{ name = template, ... }` | assigns variables. All templates of one `set` see the variables as they were before it |
| `rewrite` | template | replaces the path (and the query, when the template contains a `?`). Starts with `/` |
| `stripPrefix` | literal path | removes the prefix from the path and from the target sent upstream |
| `tryFiles` | `{ root, paths }` | rewrites the path to the first of `paths` that exists under `root`. No change if none |
| `headers` | `{ Name = template or false }` | response header edits, applied after the handler wrote its headers |
| `requestHeaders` | `{ Name = template or false }` | request header edits, before the handler runs |
| `encode` | list of `br`, `zstd`, `gzip` | encodings a response may be compressed with, in preference order. A body that streams (from an origin, or a file too large to hold in memory) keeps a compressor until its end: a core runs at most 32 such zstd streams and 256 gzip ones at once, and a response beyond that goes out uncompressed. What it makes of a response from the [cache](#response-cache) is stored beside it |
| `routes` | list of steps | runs the steps in order |
| `firstOf` | list of steps | runs only the first step whose `when` holds |
| `include` | absolute path | splices the steps of a [fragment](#fragments) here |
| `limit` | see [Rate limits](#rate-limits) | takes a token, or answers 429 |
| `maxBody` | a [size](#value-formats), or `false` | the largest request body a later `proxy` step forwards, see [Request body limits](#request-body-limits). `false` lifts the limit |
| `forwardAuth` | an object | asks an auth server whether the request may go on, and answers it when it may not, see [Forward auth](#forward-auth) |
| `basicAuth` | an object | lets the request go on with the name and the password of a user, or answers 401, see [Basic auth](#basic-auth) |

Terminal:

| action | value | effect |
|---|---|---|
| `proxy` | URL, or an object | forwards to an origin, see [Proxying](#proxying-balancing-and-health) |
| `files` | `{ root, precompressed?, etagSidecar?, index? }` | serves files, see below |
| `respond` | `{ status?, body? }` | answers with this status (200 to 599; default 200, or the error's status inside an error route) and body (a template) |
| `redirect` | `{ to, status }` | redirects. `status` is 301, 302, 303, 307 or 308; `to` is a template |
| `error` | status 400 to 599 | answers an error through the site's error routes |
| `metrics` | `{}` | answers with the Prometheus exposition, see [Metrics](#metrics) |

Header names may not be framing or hop-by-hop headers (`Content-Length`, `Transfer-Encoding`,
`Connection`, ...): the protocol layer writes those. Header edits set a field with a string and
remove it with `false`. JSON also accepts `null` for removal; TOML has no `null`.

`files`:

| key | default | meaning |
|---|---|---|
| `root` | required | the directory served. The request path is cleaned (decoded, no `.` or `..`) before it is joined to it, so a request cannot leave the root |
| `precompressed` | none | sidecars tried in this order when the client accepts the encoding: `br` serves `<file>.br`, `zstd` `<file>.zst`, `gzip` `<file>.gz` |
| `etagSidecar` | none | an extension such as `.etag`: the content of `<file>.etag` is the file's ETag |
| `index` | `["index.html"]` | names tried for a directory |

Conditional requests, ranges and content types are handled. On a cleartext listener a large
file is sent with `sendfile`; over TLS it is read and encrypted in user space.

### Error routes

```toml
[[sites.errors]]
status = [502, 503, 504]          # absent: every error
routes = [
  { headers = { Cache-Control = "no-store" } },
  { respond = { body = "Try again in a minute.\n" } },
]
```

A response produced there keeps the error's status unless it names another. Error routes do
not run twice: an `error` step inside one answers its own status with no body, and a handler
that fails inside one (its origin is down) leaves the error it was handling to answer the same
way. `limit` and `maxBody` are not allowed inside an error route.

### Fragments

`include` names a JSON or TOML file (by extension) of the form
`{ "fragment": 1, "routes": [...], "headers": {...}, "errors": [...] }`. Its headers join the
including site's (the same name in both is an error) and its errors are appended to the site's.
A package can generate fragments at build time; `upstreamer check --fragment <file>` validates
one as if a site included it.

## Proxying, balancing and health

```toml
proxy = "http://127.0.0.1:3000"                      # one origin
proxy.to = ["http://10.0.0.1:3000", "http://10.0.0.2:3000"]   # several
```

`proxy` is a URL (`http://host:port`, or `https://host:port` to speak TLS to the origin), or an
object:

| key | default | meaning |
|---|---|---|
| `to` | required | one origin URL, a list of origins (each a URL or `{ url, weight }`), or a discovery source (`{ kubernetes = {...} }`) |
| `balance` | `"roundRobin"` | how a request picks an origin, see below. Ignored for a single origin |
| `retries` | `1` when the target can hold several origins, else `0` | further attempts, on other origins, of a request that may be replayed after a failed attempt |
| `failStatuses` | none | origin statuses that count as a failed attempt |
| `health` | see below | `passive` and `active` health checks |
| `tlsSkipVerify` | `false` | do not verify the origin's certificate |
| `earlyHints` | `false` | pass the origin's 103 Early Hints on to HTTP/2 and HTTP/3 clients, see below |
| `clientAddressHeaders` | `true` | set `X-Real-IP` and replace the other client address fields a request carries, see below |
| `headers` | see below | request header edits for the origin |
| `timeouts` | see below | `dial`, `responseHeader`, `idle`, `tunnelIdle` |
| `cache` | `false` | store responses and answer later requests with them, see [Response cache](#response-cache) |

The client's `Host` passes through. The proxy sets `X-Forwarded-For` (`{remote_host}`; behind
[trusted proxies](#trusted-proxies), the chain the trusted peer sent, then the peer),
`X-Forwarded-Proto` and `X-Forwarded-Host`, unless `headers` names the field. WebSocket and other
upgrades, streamed bodies and server-sent events pass through.

An origin can read the client's address from any field it likes, so the proxy makes sure none
of them holds one the client chose:

- `X-Real-IP` is set to `{remote_host}` on every request;
- `CF-Connecting-IP`, `True-Client-IP`, `X-Client-IP`, `Client-IP`, `Fastly-Client-IP`,
  `X-Cluster-Client-IP`, `X-Forwarded` and `Forwarded-For` become `{remote_host}` when the
  request carries them, and are not added when it does not;
- `Forwarded` (RFC 7239) is removed.

`{remote_host}` is the peer, or the client a [trusted proxy](#trusted-proxies) forwarded, so
behind Cloudflare an origin still reads the `CF-Connecting-IP` Cloudflare sent. A field that
`headers` names takes that edit instead. `clientAddressHeaders = false` turns all three off,
for an origin behind upstreamer that must see these fields as the client sent them;
`X-Forwarded-*` stay set either way.

A request field that spells one of these names, or an `X-Forwarded-*` one, with `_` for a `-`
(`X_Forwarded_For`, `X_Real_IP`) is removed whenever the step writes the field it spells: a
server that hands fields to its application as CGI variables reads both spellings as one.

An origin's interim (1xx) responses are dropped, and the final response is passed on. With
`earlyHints`, each 103 Early Hints the origin sends ahead of its final response goes on to an
HTTP/2 or HTTP/3 client as it arrives, without the fields for one hop, so a browser can start
loading what its `Link` fields name. HTTP/1.1 clients get none: some mishandle 1xx, and browsers
act on early hints over HTTP/2 and HTTP/3 only. A request passes on at most 8, each with a field
section (names, values and 32 bytes a field) no larger than `limits.maxHeadBytes`. The others are
dropped and counted in `upstreamer_upstream_early_hints_dropped_total`. Site headers, `headers`
steps and `encode` edit the final response only, and an error route answers with a final
response only. Once a 103 has gone to the client, a failed attempt is answered, not retried on a
fresh connection or another origin: the client holds the hints of the origin that sent them.

`timeouts`:

| key | default | meaning |
|---|---|---|
| `dial` | `5s` | getting a connection to the origin: connecting, or, while the host has no free local port for that address, waiting for a connection another request gives back |
| `responseHeader` | none | from the end of the request head to the end of the response head |
| `idle` | `2m` | how long a pooled idle connection to the origin lives. Each core keeps as many as it had requests in flight, so the next burst dials none, and gives them up when the process runs out of file descriptors. It belongs to the origin: two steps that proxy to one origin with different values are an error |
| `tunnelIdle` | none | an upgraded connection that carried nothing either way this long is closed |

### Weights and policies

A member is a URL or `{ url = "...", weight = 2 }` (weight 1 by default): an origin of weight 2
takes twice the share. A weight is at most 1000, and 0 takes the origin out of rotation while it
stays in the config; at least one member must weigh more than 0. An origin listed twice in one
`to` is an error, even when the two URLs differ only in case or a trailing `/`: give it one entry
with a weight. `balance` is one of:

| policy | picks |
|---|---|
| `"roundRobin"` | the members in turn, by weight |
| `"leastRequests"` | the member with the fewest requests in flight on this worker, ties broken round robin |
| `"p2c"` | two random members, the one with fewer requests in flight on this worker |
| `{ hash = "<template>" }` | by consistent (Maglev) hashing of the expanded template, such as `"{cookie.cart_session}"`: the same key reaches the same origin while it is healthy, and adding or removing an origin moves only that origin's share. An empty expansion falls back to round robin |

A hash key is hashed with a fixed seed, so it picks the same origin on every worker, across
restarts, and on every replica with the same members. When the origin a key lands on is out
(failing its probe, ejected, or already tried by this request), seven more slots derived from the
key are tried, and then the request falls back to round robin, not to the origin of some other
key. The key cannot read `{re.N}` or `{err.*}`.

The Maglev table has the smallest prime number of slots at or above 100 per member rounded up to
a power of two, at least 2048 and at most 65537: 2053 slots for up to 20 members, 4099 for up to
40, and so on. The size changes only when the member count crosses one of those powers of two, so
adding or removing a member within a band moves only the keys that Maglev has to move; crossing a
band reshuffles every key once.

In-flight counts are per worker, which is what a thread-per-core proxy can read without sharing
memory. A request that cannot be replayed is never retried.

### Retries and failure

An attempt fails when the connection is refused, times out or resets before the response head,
when the head is malformed, or when the origin answers a status in `failStatuses`. A failed
attempt moves to another origin, up to `retries` more times, only when the request can be sent
again unchanged: its method is idempotent (`GET`, `HEAD`, `OPTIONS`, `PUT`, `DELETE`, `TRACE`)
and none of its body has been read, which holds for any request without a body. Bodies are never
buffered to make a request replayable, so a `POST`, or a request whose body has started
upstream, gets the answer of its first attempt. A retry prefers an origin this request has not
tried; a pool whose every origin has been tried reuses one, on a fresh connection. Apart from
`retries`, a pooled connection that the origin closed while idle is retried once on a freshly
dialled one, for the same requests, with or without a pool.

When the last attempt gets a `failStatuses` response, that response, its body included, is
passed to the client: the origin's own error page beats one made up here. When the last attempt
failed otherwise, the answer is 502 (refused or reset) or 504 (timed out). When no origin can be
picked at all (every member fails its probe or weighs 0, or a discovery source has not reported
yet), the answer is 503 with `Retry-After`, through the site's error routes
(`{err.retry_after}` is the same number): the seconds until the first member could be back,
which is its remaining ejection or one probe interval, and 1 for a pool with no member yet.

### Health

`health.passive` ejects an origin that fails in a row; it is on by default for a target with
several origins:

| key | default | meaning |
|---|---|---|
| `maxFails` | `3` | consecutive failed attempts on one worker that eject the origin from every worker. `0` turns passive checks off |
| `cooldown` | `10s` | how long an ejection lasts. It doubles for each ejection in a row, up to 8x |

`health.active` probes the origin with a `GET`:

| key | default | meaning |
|---|---|---|
| `path` | required | the request path, with its query if any |
| `host` | see below | the `Host` header of the probe |
| `interval` | `10s` | between probes, jittered by up to 10% |
| `timeout` | `2s` | dial, TLS and response head together |
| `expect` | any 2xx or 3xx | statuses that pass |
| `healthyAfter` | `2` | consecutive passes that bring a failing origin back |
| `unhealthyAfter` | `3` | consecutive failures that take an origin out |

Without `host`, a probe of an origin from a URL sends the URL's host, with its port unless it is
the scheme's default and in brackets for IPv6 (`10.0.0.1:8080`, `storage.lan`, `[::1]`). A probe
of a Kubernetes source sends its `serverName` when it has one, else `<service>.<namespace>.svc`;
a source chosen by `selector` names no single host, so it must set `host`.

A probe belongs to the origin, not to a step: two steps that probe one origin differently are
an error, as two idle timeouts are. When every origin that passes its probes is also ejected by
passive checks, they are all eligible again; refusing everything on a correlated blip would turn
it into an outage. An origin that fails its probes stays out.

Detection is per worker: an origin is ejected after `maxFails` failures counted on one worker,
which with traffic spread over several workers can take more failures in all, and a success
writes no shared memory.

## Response cache

```toml
[cache]                   # optional: these are the defaults
size = "256MiB"
maxObject = "16MiB"
```

| key of `cache` | default | meaning |
|---|---|---|
| `size` | `256MiB` | room for stored responses, a [size](#value-formats) of at least 8 MiB: memory, or files with `path` |
| `maxObject` | a 16th of `size` | the largest response body stored, at most an eighth of `size`, which has to hold its head too |
| `path` | none | a directory to [keep them on disk](#keeping-responses-on-disk) in, absolute, for one upstreamer alone |
| `memory` | `64MiB`, or an 8th of `size` if that is less | with `path`: memory for what is not on disk, at least 8 MiB |

`cache` on a `proxy` step is `true`, `false`, or an object:

| key of `proxy.cache` | default | meaning |
|---|---|---|
| `ttl` | none | how long a response is fresh whose origin says nothing about it, for requests without a cookie: a duration for 200, 301 and 302, or a map from status to duration, `{ "200" = "10m", "404" = "5s" }` |
| `staleWhileRevalidate` | none | how long after that a response is still served while one request asks the origin again |
| `staleIfError` | none | how long after that a response stands in for an origin that fails |
| `by` | `[]` | templates whose values the response depends on, beside the request the origin gets |
| `maxObject` | `cache.maxObject` | the largest response body this step stores |
| `slice` | none | store files [in slices](#files-in-slices) of this size, from 64 KiB up to `maxObject` and a sixteenth of `cache.size` |
| `statusHeader` | `false` | add `Cache-Status` (RFC 9211) to the responses |

A cached step keeps responses in memory or on disk, shared by every worker, and answers later
requests with them. The origin decides what is kept and for how long with `Cache-Control`; the keys
above fill in what it leaves open. This is [`examples/cached.toml`](../examples/cached.toml), a
whole config:

```toml
# Responses kept in memory. An app that says how long its pages are good for (`Cache-Control`)
# needs `cache = true` and nothing else; the settings here are for one that does not.
#
#   curl -si http://localhost:8080/ | grep -i cache-status

version = 1

listen.http = ["0.0.0.0:8080"]

# Memory for every site together: 256 MiB when this is left out.
[cache]
size = "512MiB"

[[sites]]
name = "app"
hosts = ["*"]

# `ttl` below does not cover a request with a cookie, whose page may be made for one visitor.
# These paths are the same for everyone, so the origin is not told of cookies and `ttl` holds.
[[sites.routes]]
name = "assets"
when = { path = ["/assets/*", "/blog/*"] }
requestHeaders = { Cookie = false }

# A page without `Cache-Control` is fresh for a minute, is served for ten more while one request
# fetches the next, and stands in for a day for an origin that fails.
[[sites.routes]]
name = "pages"
[sites.routes.proxy]
to = "http://127.0.0.1:3000"
[sites.routes.proxy.cache]
ttl = { "200" = "1m", "404" = "10s" }
staleWhileRevalidate = "10m"
staleIfError = "24h"
statusHeader = true
```

**`ttl` does not cover a request with a `Cookie`.** Its page may be made for one visitor, and the
origin has not said otherwise, so the response is not stored, and a response stored because of `ttl`
does not answer it. If `ttl` is set and a browser sees no hits, a cookie is the likely reason: most
sites set one for something. Where cookies do not matter, take them out before the cached step, and
where one of them does, send only that one:

```toml
[[sites.routes]]          # the same page for everyone
when.path = "/blog/*"
requestHeaders = { Cookie = false }

[[sites.routes]]          # a page for each language
when.path = "/docs/*"
requestHeaders = { Cookie = "lang={cookie.lang}" }
```

What the config writes is part of what a request is compared by, so visitors with other languages
get other copies. `headers` of the `proxy` step do the same. The rest is the origin's word: a
response with a lifetime of its own, or with `no-cache` and an `ETag`, is shared by everyone, with a
cookie or without, unless it says `private` or varies on `Cookie`.

**A page that tells visitors apart by anything else is covered by `ttl`**, for example by their
address or by a field that a login proxy sets. Leave `ttl` out there, or see [what a stored response
answers](#what-a-stored-response-answers). Without `ttl`, a response whose origin says nothing about
it is not stored.

### What is stored

The answer to a `GET`, when its status is 200, 203, 204, 300, 301, 302, 307, 308, 404, 405, 410, 414
or 501 and it has a lifetime: the first of `X-Accel-Expires` (which is not passed on), `s-maxage`,
`max-age`, `Expires` and `ttl`. A response with `no-cache`, or one that is stale when it arrives, is
stored if it has an `ETag` or a `Last-Modified`, and the origin is asked about it at each use. What
is never stored:

- a response with `Cache-Control: no-store` or `private`, with `Set-Cookie`, or with `Vary: *`;
- the answer to a request with `Authorization`, unless the origin itself gives it a lifetime and
  says `public`, `s-maxage` or `must-revalidate`; a stored response without that never answers such
  a request;
- the answer to a request with a `Cookie` of the client's, unless the origin itself gives it a
  lifetime, or has it validated at each use (`no-cache`, `max-age=0`) and names it with an `ETag`. A
  `Last-Modified` is not enough: that one user's page has not changed says nothing of another's;
- the answer to a request with `Range` (but see [`slice`](#files-in-slices)), `Cache-Control:
  no-store`, `If-Match`, `If-Unmodified-Since` or a body, and an upgraded connection;
- an event stream, a body larger than `maxObject`, except in slices, and a body that was cut short
  or that ends where the connection does, since a cut in it cannot be seen;
- a response whose `Vary` names a field that holds the client's address, such as `X-Forwarded-For`:
  there would be a copy for each client.

A stored 200 answers `HEAD`, a request with `If-None-Match` or `If-Modified-Since`, and a `Range`.
**A `Range` that finds nothing stored is forwarded as it came, and its answer stores nothing**, so a
file that is only ever asked for in ranges is never stored, unless the step has a
[`slice`](#files-in-slices). A client's `Cache-Control: no-cache` or
`max-age` changes nothing: a client does not decide what the origin is asked.

A successful request with another method than `GET`, `HEAD`, `OPTIONS` and `TRACE`, through any
`proxy` step of the site, removes what is stored for its URL. So does one that an origin got and
never answered, or whose client left before that, since the origin may have acted on it. **The URL
is the one the origin gets**: a `POST` through a step that rewrites the path, or that sends another
`Host`, leaves what is stored under the path or the `Host` the client used. What changed without
such a request is removed with [`upstreamer purge`](#removing-what-is-stored). A cache in memory
starts empty after a restart, and after a reload with another `size`; one on disk after a reload
with another `path`. Both outlive an [upgrade](#upgrading-without-a-restart-linux).

### What a stored response answers

A request gets a stored response when it agrees with the one that stored it on all of:

- the step: its `to`, `headers`, `tlsSkipVerify` and `clientAddressHeaders`, and of `cache` its
  `by`, `ttl`, `staleWhileRevalidate` and `staleIfError`, by value, so a reload that changes one of
  these starts the step empty;
- the scheme and the `Host` the client used, port included, and the request-target and `Host` as the
  origin gets them, query included, byte for byte;
- what `headers` of the step and the `requestHeaders` and [`forwardAuth`](#forward-auth) steps before
  it write into the request. Of a value of `requestHeaders` that is only the client's address and
  constant text, the template is compared, not the address;
- the values of `by`;
- the request fields that the response's `Vary` names. `Accept-Encoding` is first reduced to which
  of `br`, `zstd` and `gzip` it accepts, so browsers that spell it differently share a copy. A
  response with a `Content-Encoding` counts as one that varies on it, said or not;
- the fields that origins build URLs from as a proxy in front of them would have seen them, and that
  browsers do not send: `X-Forwarded-Port`, `X-Forwarded-Prefix`, `X-Forwarded-Scheme`,
  `X-Forwarded-Ssl`, `X-Forwarded-Server`, `X-Original-URL`, `X-Rewrite-URL`, `X-Original-Host`,
  `X-Host` and `X-HTTP-Method-Override`, also when spelled with other signs than `-`, as in
  `X_Forwarded_Port`, and such spellings of `X-Forwarded-Host` and `X-Forwarded-Proto`.

**Nothing else of the request is compared.** An origin that reads a request field and does not name
it in `Vary` lets one client choose what the others get: with a page that puts `X-Theme` into its
links, whoever asks first sets the links for all. For each such field, either make the origin name
it in `Vary`, or take it out of the request with `requestHeaders = { X-Theme = false }`, or make its
value part of what is compared with `by = ["{header.X-Theme}"]`. The same goes for a cookie that an
origin reads while it gives the page a lifetime. The client's address is left out of the comparison,
so an origin whose pages differ by address needs `by = ["{remote_host}"]`, or no cache.

### Waiting, stale responses and failures

Of the requests that want one missing response, one asks the origin and the others wait for the
response it stores. They wait 5 seconds at most and then ask for themselves, so an origin that
stalls, or **a client that reads slowly, can hold others up for at most 5 seconds**. A request with
a cookie, to a page that only `ttl` could cover, waits until the origin has answered the one before
it and then asks for itself. When a response turns out not to be storable, requests for that URL
stop waiting for each other for the next two minutes. Requests for a stored response that has to be
validated at each use (`no-cache`, `max-age=0`) do not wait for each other either: each asks the
origin whether it still holds, up to 16 at a time, and more than that are forwarded as they came.

Within `staleWhileRevalidate` a stale response is served at once, and one request in the background
asks the origin whether it still holds. A worker has at most 64 of these at a time; past that the
stale response is served and a later request asks. Within `staleIfError` it is served when the
origin cannot be reached or answers 500, 502, 503 or 504; without a stale response to serve, the
failure goes through the [error routes](#error-routes) like any other. `stale-while-revalidate` and
`stale-if-error` from the origin come before the two keys, and `must-revalidate`, `proxy-revalidate`
or `no-cache` turn both off.

A hit runs the same steps as any request: it takes from a `limit`, `headers` edits it and `encode`
compresses it for its client. What is stored is the response as the origin sent it. `cache` is not
allowed inside an error route.

**What `encode` makes of a stored body is stored too**, once for each coding that clients ask for,
so a page is compressed for one hit and not for each. A body up to 64 KiB is compressed for the
first client that takes that coding. A longer one is compressed beside the requests, and until that
is done each response is compressed as it is sent. Such a copy takes its place in `size` and counts
as an object in the metrics. It is good for as long as the body it was made of: a response that the
origin confirms keeps its copies, and those of one that was replaced or removed are never served
again and make way in their turn.

A reload keeps a cache in memory unless `cache.size` changes. When the memory is full, the oldest
responses go, except those that were used since they were stored. The memory of a response that a
client is still reading is not given to others, so **enough very slow downloads at once keep new
responses from being stored until they end**. What is stored goes on being served, and
`upstreamer_cache_no_room_total` counts the responses that found no room.

`size` bounds the stored responses with their heads. The index comes on top, with about 220 bytes
for each: nothing beside a page of many kilobytes, but redirects and other very small responses can
take memory to about twice `size`.

### Files in slices

Videos, disk images and other large files are read in ranges and are larger than `maxObject`, so
neither rule above stores them. With `slice` a step asks the origin for that much of a file at a
time and stores each slice by itself:

```toml
[sites.routes.proxy]
to = "http://127.0.0.1:9000"
cache = { slice = "4MiB" }
```

A request gets the slices that are stored from the cache and has the origin asked for the others,
one after the other and only those that it needs: a player that skips to the middle of a film costs
the slices there. A slice is asked for once, however many clients want it, and is stored whole even
if a client needs ten bytes of it. A file may be as long as it wants. One that fits in a single
slice is stored as any response.

**The origin has to know ranges and give the file a strong `ETag`**, as object stores and web
servers do for files. The `ETag` is what says that two slices are of the same file. A longer file
without one, or whose ranges come back without their length, is forwarded as if there was no `slice`,
and stored if it fits into `maxObject`. Every other rule holds for the file as a whole: how long it
is fresh, `Vary`, what a client's cookie does, and one question to the origin when it is no longer
fresh, after which all its slices are good again.

**A file that changes while a client downloads it from here is cut**, since the bytes of two
versions do not make a file. The client sees a connection that ended early and asks again, and the
next request gets the new version. Origins behind one `to` that give the same file different `ETag`s
look like a file that changes all the time: once a response was cut within two minutes of the file
being stored, requests for it are forwarded as they came for the next two. nginx makes the `ETag` of
a file from its time and length, so copy files to such origins with their times.

Pick a slice that takes the origin much longer to send than to answer: each one that is missing
costs the client a round trip to the origin. 1 MiB to 8 MiB suits most files. The access log and the
metrics count one request, whatever the number of slices, with what the origin took to answer for
the first; `cache` is `miss` when that one was missing. A slice counts as an object in
`upstreamer_cache_objects`, and so in what `upstreamer purge --all` says it removed. A purge of the
URL counts one response: the slices are never served again and make way in their turn.

### Removing what is stored

A deploy, or an edit in a CMS on another host, changes pages without a request that the proxy sees.
`upstreamer purge` removes them from the cache of the running proxy:

```text
$ upstreamer purge https://example.com/blog/post
purged 3 responses
$ upstreamer purge 'https://example.com/blog/*' https://example.com/
purged 41 responses
$ upstreamer purge --all
purged 1207 responses
```

**A URL is the one a visitor sees**: the scheme, the host, the port if the visitor's has one, and
then the path and the query byte for byte as the browser sends them, so `/caf%C3%A9` and not
`/café`. Without a scheme it is for http and https. With a `*` as its last character it is for every
URL that starts so; quote it, or the shell may take it for file names. A `*` anywhere else is an
error. Every copy of a page goes: the variants of its `Vary` and of `by`, whichever step stored
them.

A page that a `rewrite` or `stripPrefix` step gives another path is found by the address the visitor
asked for, or by that host with the path the origin gets. **Addresses that are rewritten to one path
share a copy, which is found by the one that had it stored**, not by the others: name the origin's
path to be sure, as in `upstreamer purge https://example.com/index.php`.

Once the command has returned, no new request is answered with what it removed. What the origin was
being asked for at that moment still goes to the clients that wait for it, and is not stored.
Copies that browsers and other caches in front have are theirs.

The command asks on the [reload socket](#reloading-and-knowing-that-it-worked), so the proxy has to
run with `--reload-socket`, and only the proxy's own user and root can purge. No request over the
network can. It looks at `/run/upstreamer/reload`, where the NixOS module and the unit in the readme
have the socket; `--reload-socket PATH` names another. On NixOS the program is
`/etc/upstreamer/upstreamer`.

`--all` also counts the compressed copies that `encode` had stored, and each slice of a file. The
command exits 0 also when there was nothing to remove, 1 when the running config has no cache, 2
when a URL is none, and 3 when no proxy answers at the socket or the one there is too old to purge.
During a reload or an upgrade it waits for the end of it, up to 75 s, and the process that serves
then does the work.

### Keeping responses on disk

With `path` the bodies are files, so the cache can be much larger than the memory, and what it holds
is still there after a restart, a reload and an [upgrade](#upgrading-without-a-restart-linux). A
whole config:

```toml
version = 1

listen.http = ["0.0.0.0:8080"]

[cache]
path = "/var/cache/upstreamer"
size = "10GiB"

[[sites]]
name = "app"
hosts = ["*"]

[[sites.routes]]
[sites.routes.proxy]
to = "http://127.0.0.1:3000"
cache = true
```

The directory is made if it is not there, for the user upstreamer runs as and nobody else. The
bodies are in it as the origin sent them or compressed, and after a stop so are the heads and the
keys, with the values that `by` and the config's own headers put into those. In a systemd unit with
`DynamicUser` or `ProtectSystem`, `CacheDirectory=upstreamer` with `CacheDirectoryMode=0700` gives
the service `/var/cache/upstreamer` for itself. Without the mode everyone may read it, and whoever
can read the file `lock` there can hold it, which leaves the proxy without its cache. On NixOS the
module does that for any `path` under `/var/cache/`.

**Nobody else may write to the directory**, or they choose what is served. For a service with a
dynamic user, a directory elsewhere belongs to a group of its own with mode `0770`, and the unit has
that group in `SupplementaryGroups`. Files that another user owns or could have written to are not
loaded: the cache starts empty and logs why. So it does if the dynamic user has another number than
before.

**What takes memory** is each response's key and head, for which `memory` is the bound, with 220
bytes of index beside. At a kilobyte for both, the 64 MiB that are the default hold some 60,000
responses; when they are full, the oldest go, however much room the disk has. Give a cache of many
small responses more `memory`. On top of that, each worker keeps up to 8 MiB of the small bodies
(up to 64 KiB) that it has read, and up to 64 MiB (or an 8th of `size`) of bodies wait in memory for
the disk. The system keeps files in the memory that nothing else needs, so what
is asked for often is not read from the disk each time.

A body over 16 MiB (or an 8th of `size`) whose length the origin does not give is not stored, and
neither is a compressed copy as long as that. Nor is what arrives faster than the disk takes it,
which `upstreamer_cache_no_room_total` counts. Requests that wait for a response which the disk is
slow to take ask the origin after a tenth of a second.

**Every file is open** as long as its responses are stored. Short bodies share files, and a long one
has a file of its own: from 16 MiB on, or a 256th of `size` if that is less. In a cache under
256 MiB that is 1 MiB, and in one under 128 MiB a 128th of `size`, but at least 256 KiB. The cache
has at most half as many files as the process may have open (`process_max_fds`), and evicts the oldest for
the next one. The other half is for connections.

**One process at a time has the directory.** Another upstreamer with the same `path` is a proxy
without a cache until the first one ends, and so is any while it opens its cache at the start, which
takes moments.

- **A restart** keeps the cache. The stop takes up to 3 seconds more than `timeouts.shutdown` to
  write what is not on the disk yet, and what is not written by then is not kept.
- **A crash, a kill or a power cut** empties it: only a stop says what the files hold.
- **An upgrade** hands the cache to the new process, and with it what the old one's last requests
  change: a `POST` that the old process still answers removes the page from the new one's cache
  within a fraction of a second. A second upgrade or a stop while the old process still drains
  leaves an empty cache. A cache in memory is [handed over another
  way](#the-cache-in-memory-at-an-upgrade).
- **A reload** keeps it while `path` stays, and another `size` applies at once. Another `memory`
  applies at the next restart. With another `path`, or without a cached step, the files at the old
  one are deleted. When `path` changes over a restart or an upgrade instead, they stay: delete them
  by hand.

**What changes while no upstreamer with this cache runs is not seen.** A `POST` that reaches the
origin another way, or through an upstreamer started without the cache, leaves the page stored.

**To empty the cache**, run [`upstreamer purge --all`](#removing-what-is-stored). What is purged is
gone after a restart and an upgrade too. The files stay until their room is needed; to have that
back, stop upstreamer, delete the directory and start it again. A purge while upstreamer still opens
its cache cannot say how many responses there were, and says that instead: the cache opens without
them. If upstreamer is stopped before it has opened the cache, purge again after the start. If the
directory is deleted while upstreamer runs, what is stored is still served, and small responses are
still added to the last file. Once that is full no other is made until the next start, and it leaves
no cache to that start.

When the file system is full, the cache stays as large as it is for a minute and evicts for what is
new. Errors of the disk cost the responses they hit, never the proxy: they are logged, at most once
a minute, and counted in `upstreamer_cache_disk_errors_total`. A body that is not in memory is read
by the worker that serves it, as a static file is, so a disk that hangs holds up the requests of
that worker.

### Seeing what it does

With `statusHeader`, each response says how it was answered: `upstreamer; hit; ttl=42`, or
`upstreamer; fwd=uri-miss; stored; ttl=60`, where `fwd` is why the origin was asked (`uri-miss`,
`vary-miss`, `stale`, `method`, `bypass`). The [access log](#accesslog) has it as `cache`, and the
[metrics](#metrics) count the same results:

| result | the response came |
|---|---|
| `hit` | from the cache, fresh |
| `stale` | from the cache, stale, by `staleWhileRevalidate` or `staleIfError` |
| `revalidated` | from the cache, after the origin confirmed it for this request |
| `miss` | from the origin |
| `bypass` | from the origin, for a request the cache does not handle |

## Forward auth

A `forwardAuth` step asks an auth server about each request that reaches it, as `auth_request` of
nginx and `forwardAuth` of Traefik do. A 2xx answer lets the request go on to the next step, with
the fields of the answer that say who the user is. With any other answer, or none, the request ends
there. This is [`examples/forward-auth.toml`](../examples/forward-auth.toml), a whole config:

```toml
# An app behind a login. Authelia on port 9091 decides about every request to the app before the
# app gets it, and shows the login on a host of its own. Its configuration needs the two hosts:
#
#   session:
#     cookies:
#       - domain: 'example.com'
#         authelia_url: 'https://auth.example.com'
#
# The same step works with Authentik, oauth2-proxy and Tinyauth: see "Forward auth" in
# docs/config.md.

version = 1

acme.stateDirectory = "/var/lib/upstreamer"

[[sites]]
name = "auth"
hosts = ["auth.example.com"]
tls.acme.email = "ops@example.com"
routes = [{ proxy = "http://127.0.0.1:9091" }]

[[sites]]
name = "app"
hosts = ["app.example.com"]
tls.acme.email = "ops@example.com"

# Open to everyone, as it comes before the check.
[[sites.routes]]
name = "health"
when = { path = "/healthz" }
proxy = "http://127.0.0.1:3000"

# Everyone else gets here only when Authelia says so, or is sent to log in. The app is told who
# it is in these fields, and no client can send them itself, to this site or to any other.
[[sites.routes]]
name = "login"
[sites.routes.forwardAuth]
to = "http://127.0.0.1:9091/api/authz/forward-auth"
copyHeaders = ["Remote-User", "Remote-Groups", "Remote-Email", "Remote-Name"]
user = "Remote-User"

[[sites.routes]]
name = "app"
proxy = "http://127.0.0.1:3000"
```

| key | default | meaning |
|---|---|---|
| `to` | required | the URL that is asked: `http` or `https`, with a path and a query as the auth server wants them |
| `copyHeaders` | `[]` | the fields of a 2xx answer that the request goes on with: a list of names, or `{ "name in the request" = "name in the answer" }` |
| `user` | none | the field of the answer that the [access log](#accesslog) has as `user` |
| `timeout` | `10s` | how long to wait for a connection, then for the answer, then for the end of its body when the request waits for that: with a 2xx answer, and with a refusal under `denied = "errors"`. A refusal that goes to the client is bounded like the body of any response |
| `denied` | `"pass"` | what a refused client gets. `"pass"`: the auth server's answer. `"errors"`: what the site's [error routes](#error-routes) make of its status, when that is 400 or more |
| `headers` | none | edits of the request to the auth server; its templates read the client's request |
| `tlsSkipVerify` | `false` | do not verify the auth server's certificate |

The step guards what comes **after** it. Steps before it are open to everyone, and so is any request
that the step's own `when` does not match. To guard one part of a site, write both the directory and
what is in it, since `/admin/*` does not match `/admin`:

```toml
routes = [
  { when = { path = ["/admin", "/admin/*"] }, forwardAuth = { to = "http://127.0.0.1:9091/api/authz/forward-auth", copyHeaders = ["Remote-User"] } },
  { proxy = "http://127.0.0.1:3000" },
]
```

It is not allowed in an error route. Two steps in a row must both let a request through. In a
`firstOf`, the first whose `when` holds decides: a key for scripts, a login for everyone else, and
nothing for the local network.

```toml
routes = [
  { firstOf = [
    { when = { value = "{remote_host}", regex = '^192\.168\.1\.' }, set = { from = "lan" } },
    { when = { header = { X-Api-Key = "*" } }, forwardAuth = { to = "http://127.0.0.1:7000/key", copyHeaders = ["X-Service"] } },
    { forwardAuth = { to = "http://127.0.0.1:9091/api/authz/forward-auth", copyHeaders = ["Remote-User"] } },
  ] },
  { proxy = "http://127.0.0.1:3000" },
]
```

### What the auth server is asked

A `GET` with the client's fields, `Cookie` and `Authorization` among them, and these:

| field | value |
|---|---|
| `Host` | the host and port of `to` |
| `X-Forwarded-Method` | the client's method |
| `X-Forwarded-Proto` | `http` or `https`, as the client connected to upstreamer |
| `X-Forwarded-Host` | the host that picked the site, in lowercase and without a dot at its end, and the port if the client sent one. A `requestHeaders` that writes `Host` does not change it |
| `X-Forwarded-Uri` | the path and the query, before any `rewrite` or `stripPrefix`. The path is cleaned: decoded, resolved and encoded again, as the origin will read it. One that origins read in [several ways](#what-the-origin-may-believe) is the client's, as it was sent |
| `X-Forwarded-For`, `X-Real-IP` | the client's address, as [`proxy`](#proxying-balancing-and-health) writes them |

What the client itself says in those fields, in any `X-Forwarded-*` or `X-Original-*` field or in
`X-Rewrite-URL` is left out, and so are `Expect`, `Range`, the `If-*` and the `Content-*` fields.
The request's body stays where it is: the auth server gets none, and a client that waits to be told
to send it (`Expect: 100-continue`) is told once the request goes on.

`headers` come last. Behind something that ends TLS and speaks plain HTTP to upstreamer
(cloudflared, a load balancer), the scheme must be written there, or Authelia refuses every request:
`headers = { X-Forwarded-Proto = "https" }`.

### What the origin may believe

- **No client can send the fields that a `copyHeaders` or a `userHeader` of the config writes.**
  Every request to every site loses them before its first step, also where no step checks it, in
  every spelling that a server may take for one: `Remote_User` and `remote.user` as well. A
  request's trailers are dropped for the same reason. `Authorization` is the exception, since the
  step needs the client's. A `forwardAuth` that copies it replaces it on a pass, or removes it when
  the answer has none. A `basicAuth` removes it on a pass unless it has `forwardAuthorization`. On a
  site with a `basicAuth` it is gone before any error route runs, whatever failed.
- A field that the answer lacks is absent from the request, whatever an earlier step wrote.
- When a request is refused, what earlier steps wrote about its user is gone before an error route
  runs.
- **An origin must not be reachable around upstreamer.** Whoever can connect to it can send it any
  field.

On a site with an auth step, steps compare the path that origins act on, and one that origins
read in too many ways is answered 400 before any step: a segment `.` or `..`, encoded or not, a
`\`, a control byte, bytes that are not UTF-8 once decoded (`%FF`), and an encoded `/`, `?` or `#`
after a `;`.

Origins read four more things in one of two ways. `%2F` is a slash or a part of a name, a `;` ends
the name or is a part of it, and `%3F` and `%23` end the path or are a part of a name. So
`/public%2Fadmin` is a page under `/public/` for one origin and a page of its own for another. For
such a path, `path` and `pathRegex` compare every reading, and what lets nobody through wins:

- a step whose `when` holds for **all** readings runs, and one whose `when` holds for none does not;
  what follows is about a step that only **some** match,
- a `limit`, an `error`, a `respond`, a `redirect` and an auth step that writes nothing (a
  `forwardAuth` without `copyHeaders`, a `basicAuth` with `forwardAuthorization` and without
  `userHeader`) run: with them the request gets to no origin, or only after a check,
- any other step that answers is passed over, and so are `headers` and `encode`, which change only
  the response,
- everything else is answered 400: `set`, `requestHeaders`, `rewrite`, `stripPrefix`, `tryFiles`,
  `maxBody` and any other auth step, since later steps may go by what they write; a block with a
  step in it that is not passed over; and any step of a `firstOf` that does not answer the request.

So with `/public/*` open and an auth step for everything after it, `/public%2Fadmin` is checked.

The origin gets the path as the client sent it, and so does the auth server. Everything else in the
config has the first reading, with a slash for `%2F` and without what follows `;`, `%3F` or `%23`:
`{path}`, `files`, `rewrite`, `tryFiles` and `stripPrefix`. A static file with one of those
characters in its name cannot be reached there.

**Only `path` and `pathRegex` guard a path.** A `value` or a `file` that reads it compares one
spelling: `{uri}` has the client's own, where `/%61dmin` is not `/admin`, and `{path}` the first
reading only. So has a `{re.N}` of a `pathRegex`, and a variable or a field that was set from one of
them. A `pathRegex` tells `/Admin` from `/admin`, which `path` does not: for an origin that does not
either, begin it with `(?i)`.

Some origins take the path from a field and not from the request itself. `X-Original-URL` and
`X-Rewrite-URL` of a client, in any spelling, are dropped on such a site before the first step; a
`requestHeaders` can write them. No other field is: an origin behind a check on paths or methods
must not take either from `X-HTTP-Method-Override` or the like.

This holds for an origin that decodes a path once. **An origin that decodes it twice, or that
ignores dots and spaces at the end of a name as Windows does, finds pages that the steps did not
see**; guard the whole site for one, not some of its paths.

The same goes for `files` on a volume that ignores case, as those of macOS do. Steps take only the
ASCII letters `A` to `Z` for their lowercase, and such a volume knows more: `/ſecret` with a long s opens
`secret`, and the Kelvin sign is a `k`. Guard the whole site there.

An error route runs for the path of the refused request, without a check. With `proxy` it asks the
origin for that page, and with `files` on the same root it answers with the very file that the step
guards, as soon as the auth server is down. Give it a page that is nobody's secret: `rewrite` first,
or `respond`.

A site with a wildcard host or `*` tells the auth server whatever host the client names, unless it
has a character that names of hosts do not have, such as a comma: that is answered 400. An auth
server whose rules go by host must refuse the ones it does not know.

### What the client gets

With `denied = "pass"` the auth server's answer is the response: a redirect to the login, a form, a
401 with its challenge. With `denied = "errors"` its status goes through the error routes, which
know nothing else of the answer; the client still gets its `Set-Cookie` fields, and its
`WWW-Authenticate` when the final status is 401. A redirect is the client's with either.

**No answer lets nobody through.** An auth server that cannot be reached, breaks off or answers
nonsense is a 502, and one that is late a 504, through the error routes. There is no setting that
lets requests pass then.

A 2xx answer may set cookies, to renew a session for example. They go to the client with whatever
the request is answered with, and that response then says `Cache-Control: private, no-store`, so
that no cache on the way keeps one user's cookie for another.

A check runs for every request, hits of the [response cache](#response-cache) included. The fields
that a step writes are part of what a stored response is compared by: users whose fields differ
never share a page, and those whose fields are the same do. An origin that tells users apart by
anything else, such as a cookie of its own, has to say so with `Vary` or `private`, as without the
step.

### Auth servers

Each of these goes into the `routes` of the site it guards.

**Authelia** is the example above. Its `session.cookies` needs an entry with the `authelia_url`. A
page is redirected to the login, and a script gets a 401.

**Authentik** picks the application by the `Host` it is asked with, and its outpost answers under a
path of the guarded site:

```toml
routes = [
  { when = { path = "/outpost.goauthentik.io/*" }, proxy = "http://127.0.0.1:9000" },
  { forwardAuth = { to = "http://127.0.0.1:9000/outpost.goauthentik.io/auth/traefik", headers = { Host = "{host}" }, copyHeaders = ["X-authentik-username", "X-authentik-groups", "X-authentik-entitlements", "X-authentik-email", "X-authentik-name", "X-authentik-uid", "X-authentik-jwt"], user = "X-authentik-username" } },
  { proxy = "http://127.0.0.1:3000" },
]
```

**oauth2-proxy** says no more than 401, so an error route sends the browser to its sign-in page. Run
it with `--reverse-proxy --set-xauthrequest --trusted-proxy-ip=127.0.0.1/32`:

```toml
routes = [
  { when = { path = "/oauth2/*" }, proxy = "http://127.0.0.1:4180" },
  { forwardAuth = { to = "http://127.0.0.1:4180/oauth2/auth", denied = "errors", copyHeaders = ["X-Auth-Request-User", "X-Auth-Request-Email", "X-Auth-Request-Groups", "X-Auth-Request-Preferred-Username"], user = "X-Auth-Request-User" } },
  { proxy = "http://127.0.0.1:3000" },
]
errors = [
  { status = [401], routes = [{ redirect = { to = "/oauth2/sign_in?rd={uri_escaped}", status = 302 } }] },
]
```

**Tinyauth** needs `TINYAUTH_APPURL` with the URL of its login, on a site of its own as Authelia's,
and `TINYAUTH_AUTH_TRUSTEDPROXIES` with upstreamer's address:

```toml
routes = [
  { forwardAuth = { to = "http://127.0.0.1:3000/api/auth/traefik", copyHeaders = ["Remote-User", "Remote-Groups", "Remote-Email", "Remote-Name", "Remote-Sub"], user = "Remote-User" } },
  { proxy = "http://127.0.0.1:8080" },
]
```

An app that wants the user under a name of its own gets it with a map, as Grafana does:
`copyHeaders = { "X-WEBAUTH-USER" = "Remote-User" }`.

What the step does not do: send the auth server the client's method as its own or the body, choose
which of the client's fields it gets beyond removing one with `headers`, remember an answer for the
next request, verify the auth server with a private CA or show it a client certificate, and NTLM or
Negotiate, which authenticate a connection and not a request.

## Basic auth

A `basicAuth` step lets a request go on when it has the name and the password of one of the step's
users (HTTP Basic authentication, RFC 7617). Browsers ask for them in a window of their own, `curl`
takes them with `-u`. This is [`examples/basic-auth.toml`](../examples/basic-auth.toml), a whole
config:

```toml
# An app behind names and passwords that upstreamer checks itself.
#
# The password of alice is "wonderland" here. Make a hash of your own with
#
#   htpasswd -nBC 12 alice
#
# which prints `alice:` and the hash. To keep the hashes out of this file, put such lines into
# another one and name it: usersFile = "/etc/upstreamer/users" in the place of `users`.

version = 1

acme.stateDirectory = "/var/lib/upstreamer"

[[sites]]
name = "app"
hosts = ["app.example.com"]
tls.acme.email = "ops@example.com"

# Before the check, so that nobody guesses passwords faster than this. It counts every request of
# an address, with a password or without one: leave room for what a page loads at once.
[[sites.routes]]
name = "guesses"
limit = { rate = "10/s", burst = 100 }

# A browser asks for the name and the password, and sends them with every request from then on.
# The app is told the name in Remote-User, which no client can send itself, and not the password.
[[sites.routes]]
name = "login"
[sites.routes.basicAuth]
users = { alice = "$2y$12$9a.NIPFGngZW394y7eMGtuWHFMbnEUcW6G8hXEjZHjoBR1IqrVTai" }
realm = "app"
userHeader = "Remote-User"

[[sites.routes]]
name = "app"
proxy = "http://127.0.0.1:3000"
```

| key | default | meaning |
|---|---|---|
| `users` | | `{ name = "hash" }`, a map from names to the hashes of their passwords |
| `usersFile` | | instead of `users`, the absolute path of a file with a `name:hash` line for each user, as `htpasswd` writes it. Empty lines and those that start with `#` are left out |
| `realm` | `"restricted"` | what the password is for. Some browsers show it, and they may send a password that was right wherever the host asks with the same realm |
| `userHeader` | none | the request field that tells the origin the user's name |
| `forwardAuthorization` | `false` | leave the `Authorization` field, with the password, in the request to the origin |

One of `users` and `usersFile` is required, and `users` has at least one. A file is read at the start
and at each reload, and one that is missing or has a wrong line refuses the config, with the line's
number and the user's name. One without users is a warning, and nobody passes. `upstreamer check`
only warns of a file that it cannot read, since a config is often checked where the secrets are not.
In a config from the NixOS module, use `usersFile`: everyone on the host can read the store. The
service has to be able to read the file, by a group of its own for example.

As with [`forwardAuth`](#forward-auth), the step guards what comes after it, `when` picks the
requests it is for (`path = ["/admin", "/admin/*"]`), it is not allowed in an error route, and all of
[what the origin may believe](#what-the-origin-may-believe) holds. The name in `userHeader` is as safe
as a field of `copyHeaders`: no client can send it, to any site. To let either of two steps decide, put
both into a `firstOf`. Of two in a row, the second finds no password, unless the first has
`forwardAuthorization`.

**The origin of an open route on the same host gets the password too.** Once a browser has asked for
it, it sends it unasked with every request beside or below the path that wanted it, and the step
takes it out of those that it checks alone. Where such an origin is not to have it, remove it with
`requestHeaders = { Authorization = false }` on that route, or give the origin another host.

Each name is there once. A name has no `:`, no space at its start or end, and no character that nobody
sees, such as a zero-width space or a no-break one. It does not start with `$` and has no two of them,
so that a hash in the wrong place is not shown in a message. A byte order mark at the start of the file
is left out.

### Passwords

A hash is one of bcrypt (`$2y$`, `$2b$` or `$2a$`, with a cost of 4 to 15) or argon2id (`$argon2id$`,
with at most 256 MiB and 10 passes). Anything else is an error, a password that is not hashed first of
all. A thread takes the memory that an argon2id hash asks for while it works, and there are up to four.

```console
$ htpasswd -nBC 12 alice
$ read -rs password && printf %s "$password" | argon2 "$(openssl rand -hex 16)" -id -m 16 -t 3 -e
```

The first prints a line for `usersFile`, and `htpasswd -BC 12 /etc/upstreamer/users alice` writes it
into the file, in the place of the one that alice had. Without `-B`, `htpasswd` makes a hash of another
kind, which is refused. Give the cost: it takes 5 when it is not told, which is little work for someone
who got hold of the hash. bcrypt looks at no more than the first 72 bytes of a password, and a longer
one is always refused here.

Give all users of a step hashes of one kind and one cost. A name that nobody has takes the time of one
of them, so where they differ, the time of an answer tells something about who is a user.

**A weak password is guessed, whatever the hash.** The hash protects the passwords of someone who
steals the file. Someone who tries them one by one over the network is slowed down by the `limit` step,
and 10 a second are still 800,000 a day, from each address they have. A password that is in a list of
common ones does not last. Take one from a generator, and a login with a second factor, behind
`forwardAuth`, for what must not be lost. Without TLS, everyone on the way reads the password.

### What the client gets

A request without a password, or with a wrong one, gets a 401 through the site's
[error routes](#error-routes). It has the challenge that makes a browser ask, `WWW-Authenticate: Basic
realm="app", charset="UTF-8"`, unless an error route makes it another status. A name nobody has is
answered like a wrong password, after the same work if all hashes of the step [cost the
same](#passwords). So is more than one `Authorization` field, one of another scheme, or one that is not
written as RFC 7617 says, without the work. Names and passwords are compared byte by byte.

Hashing is slow by design, so it happens on up to four threads of its own, half as many as there are
CPUs, and no other request waits for it. A login that was right is remembered: only the first
request of a user costs a hash, and requests that come with it share that one. It is forgotten when a
reload changes or removes the user's hash; when upstreamer starts anew; and when 1024 others were used
since. Wrong logins are not remembered.

At most 8 logins of one network (`{remote_net}`) and 256 in all wait for a thread. The next one gets a
503 with `Retry-After: 1`, through the error routes. So a flood of wrong passwords from many
networks can keep a user from logging in, and does nothing to those who have. A login gets the same 503
when there is no memory for its argon2id hash, and the log says so, once a minute at most.

The [access log](#accesslog) has the name of a user as `user`, also when the password was wrong, and
never one that is not a user's, as people type passwords into the wrong field. Passwords, hashes and
`Authorization` are in no log and in no error message.

### Taking access away

Take the user out of `users` or the file, or change the hash, and reload. From then on the old login
gets a 401, on open connections too. A request that was let through before goes on until it ends, and
so does a tunnel (a WebSocket). A restart cuts those, after `timeouts.shutdown`.

**A reload that is refused takes nothing away.** One wrong line in the file, also that of another
user, and the config from before stays, with all of its users. `upstreamer reload` and `systemctl
reload` fail then, and the log has the file and the line in one that starts with `reload rejected:`.
Access has ended when it says `serving generation` after the reload.

## Rate limits

```toml
[[sites.routes]]
name = "login"
when = { path = "/v1/login", method = "POST" }
limit = { rate = "5/m", burst = 5 }
```

A `limit` step applies to the requests its `when` matches, at its place in the list. It takes one
token from the bucket of the request's key. When the bucket is empty, the request is answered
429 with `Retry-After`, through the site's error routes.

| key | default | meaning |
|---|---|---|
| `rate` | required | `<count>/s`, `<count>/m` or `<count>/h` |
| `burst` | the rate per second, rounded up, at least 1 | requests a key may make at once after being idle |
| `key` | `"{remote_net}"` | a [template](#templates); each distinct expansion has its own bucket. A constant such as `"all"` is one bucket for every request the step sees |
| `keys` | `65536` | buckets kept, 8 bytes each. When every bucket near a new key is in use, the least-limited one is replaced |

The limit is exact across workers: a client gets its rate however many connections it opens and
whichever worker serves them. Two keys that land on the same bucket and share a 24-bit
fingerprint share it, about 5 in 10 million new keys. Buckets survive a reload when the step's
site, position, key and size are unchanged, and are lost on restart. Limits are not shared
between proxy instances.

`check` warns about a constant-key `limit` with no `when` (on the step or a block around it)
that comes before a `metrics` step of the same site: every scrape would take a token from the
bucket the rest of the traffic drains, and be refused with it.

## Request body limits

```toml
version = 1
limits.maxBody = "1MiB"          # every site

[[sites]]
name = "app"
hosts = ["app.example.com"]
routes = [
  { maxBody = "10MiB" },                                        # this site
  { when = { path = "/upload/*" }, maxBody = "2GiB" },          # part of it
  { when = { path = "/registry/*" }, maxBody = false },         # no limit
  { proxy = "http://127.0.0.1:3000" },
]
errors = [
  { status = [413], routes = [{ respond = { body = "That file is too large.\n" } }] },
]
```

A `proxy` step forwards a request body of at most `maxBody` bytes and answers a larger one 413,
through the site's error routes. The limit is that of the last `maxBody` step that ran before
the `proxy` step, or `limits.maxBody` when none did. Without either there is no limit. A limit
of `0` admits only requests without a body. Steps that answer without reading the body
(`files`, `respond`, `redirect`, ...) ignore it, and an upgraded connection is not limited.

- A request that declares its length (`Content-Length`) is refused before an origin is picked
  or contacted, and before a client that sent `Expect: 100-continue` is told to go on.
- A body of undeclared length (chunked over HTTP/1.1, or HTTP/2 and HTTP/3 without a
  `content-length`) is counted as it streams, without the chunk syntax. The first byte past the
  limit ends the request: the connection to the origin closes, so the origin sees a body cut
  short, and the client gets 413. When the origin had already answered, the client gets that
  answer.

An HTTP/1.1 connection closes after the 413 unless what is left of the body is short enough to
skip. HTTP/2 and HTTP/3 connections go on. A body that is too large is not the origin's failure:
it is not retried, does not count towards `health.passive`, and is in no upstream metric.

## Metrics

A `metrics` step answers with the Prometheus text exposition (format 0.0.4), so the endpoint is
an ordinary site: put it on a loopback listener, or guard it with a `when`.

```toml
[[sites]]
name = "metrics"
hosts = ["*"]
listen = ["127.0.0.1:9100", "[::1]:9100"]
routes = [{ when.path = "/metrics", metrics = {} }]
```

Collection runs only while some site has a `metrics` step. `check` warns when a `metrics` step
without a `when` is reachable on a non-loopback address.

| family | type | labels |
|---|---|---|
| `upstreamer_requests_total` | counter | `site`, `route`, `code` (`2xx`...) |
| `upstreamer_request_duration_seconds` | histogram | `site`, `route` |
| `upstreamer_upstream_responses_total` | counter | `origin`, `code` |
| `upstreamer_upstream_failures_total` | counter | `origin`, `cause` (`connect`, `timeout`, `status`, `reset`, `tls`) |
| `upstreamer_upstream_response_seconds` | histogram | `origin` |
| `upstreamer_upstream_healthy` | gauge | `origin` (0 or 1; a count for a discovery source) |
| `upstreamer_upstream_retries_total` | counter | `origin` |
| `upstreamer_upstream_early_hints_dropped_total` | counter | `origin` |
| `upstreamer_auth_checks_total` | counter | `site`, `route`, `result` (`passed`, `denied`, `failed`) |
| `upstreamer_cache_requests_total` | counter | `site`, `route`, `result` (`hit`, `miss`, `stale`, `revalidated`, `bypass`) |
| `upstreamer_cache_bytes`, `upstreamer_cache_objects` | gauge | |
| `upstreamer_cache_evictions_total`, `upstreamer_cache_no_room_total` | counter | |
| `upstreamer_cache_disk_errors_total` | counter | (with `cache.path`) |
| `upstreamer_ratelimit_rejected_total` | counter | `site`, `route` |
| `upstreamer_ratelimit_evictions_total` | counter | `site`, `route` |
| `upstreamer_connections_open`, `upstreamer_connections_total` | gauge, counter | `listener` |
| `upstreamer_tls_handshakes_total` | counter | `listener`, `result` (`full`, `resumed`, `failed`) |
| `upstreamer_discovery_endpoints`, `upstreamer_discovery_synced` | gauge | `source` |
| `upstreamer_config_generation` | gauge | |
| `upstreamer_config_reloads_total` | counter | `result` (`ok`, `rejected`) |
| `upstreamer_build_info` | gauge | `version`, `features` |
| `process_cpu_seconds_total`, `process_resident_memory_bytes`, `process_open_fds`, `process_max_fds`, `process_start_time_seconds`, `process_threads` | | the standard process metrics. `process_max_fds` is the hard limit of the process: upstreamer raises the soft one to it when it starts |

The `route` label is the nearest enclosing step with a `name`; unnamed steps share `route=""`,
so name the steps whose traffic you want apart. The number of series is bounded by the config:
sites x named routes x status classes, origins named in the config, limits and listeners.
Origins discovered at run time aggregate under their source, never one series per pod. Counts
lag by up to a second, and survive reloads. `upstreamer check` prints the number of series the
config produces.

## Kubernetes

```toml
[[sites.routes]]
name = "web"
proxy.to.kubernetes = { namespace = "shop", service = "web", port = "http" }
proxy.balance = "p2c"
proxy.health.active = { path = "/readyz", interval = "5s" }
```

`proxy.to.kubernetes` makes the ready endpoints of a Service the members of the pool, by pod
IP, so requests go to pods directly and connections are pooled per worker. It needs a build with
the `kubernetes` cargo feature: the program of a release has it, and so has the flake's
`packages.<system>.kubernetes`. Another build fails `check` and says so.

| key | meaning |
|---|---|
| `namespace` | required |
| `service` or `selector` | exactly one: a Service name, or a label selector (`app=shop`) matching Services whose endpoints are merged into one pool |
| `port` | required: the EndpointSlice port, by name or by number |
| `scheme` | `http` (default) or `https` |
| `serverName` | the SNI and certificate name for `https` members; pod IPs have none of their own |

The client reads EndpointSlices (a list, then a watch that resumes from its version, with a
relist when the server forgets it). It authenticates with the pod's service account when the
process runs in a cluster, or a kubeconfig (`$KUBECONFIG`) holding a bearer token or a client
certificate; `exec` and OIDC plugins are not supported. When the API server is unreachable the
last known endpoints keep serving; before the first list a discovered pool answers 503.
[`docs/kubernetes-rbac.yaml`](kubernetes-rbac.yaml) holds the permissions it needs: `get`,
`list` and `watch` on `endpointslices` in each namespace a source names, nothing else.

## Trusted proxies

```toml
trustedProxies = { from = ["cloudflare", "10.0.0.0/8"], header = "CF-Connecting-IP" }
```

Behind a CDN or a load balancer the TCP peer is the proxy in front, not the client. `from` lists
the peers whose word is believed: CIDR ranges, and `cloudflare` for Cloudflare's published
ranges. `header` is the request header that carries the client's address: `CF-Connecting-IP`,
`X-Real-IP`, or `X-Forwarded-For` (its rightmost address that is not itself a trusted proxy).

For a request from a trusted peer, the address in the header becomes the client's address:
`{remote_host}` and `{remote_net}`, the access log, the metrics, and the keys of `limit` and
`balance.hash` all see it, and the `X-Forwarded-For` sent upstream appends correctly. A request
from any other peer keeps the peer's address, and its header is ignored. The peer stays
available as `{peer_host}`. See [trusted-proxies.md](trusted-proxies.md).

## Certificates

A TLS site's certificate comes from files (`tls.cert` and `tls.key`), from a tool that writes
files (certbot, lego, the NixOS ACME module: a reload re-reads them), or from upstreamer itself:

```toml
acme.stateDirectory = "/var/lib/upstreamer"

[[sites]]
name = "app"
hosts = ["app.example.com", "www.example.com"]
tls.acme = { email = "ops@example.com" }
```

| key | default | meaning |
|---|---|---|
| `tls.acme.email` | required | the contact address of the ACME account |
| `tls.acme.directory` | Let's Encrypt production | the CA's directory URL |
| `tls.acme.challenge` | `"http-01"` | `"http-01"`: the CA fetches a token over plain HTTP on port 80, which the proxy answers before routing on the `listen.http` addresses (so `check` rejects it when there are none). `"tls-alpn-01"`: the CA connects to the HTTPS port and the proxy offers a validation certificate for the `acme-tls/1` protocol |
| `acme.stateDirectory` | `/var/lib/upstreamer` | where the account key and the issued certificates are kept; the process must be able to write it |

The process runs an ACME client (RFC 8555): it creates an account, orders a certificate for the
site's hosts, answers the challenge, and renews at two thirds of the certificate's lifetime with
some jitter, backing off after a failure. Until the first issuance finishes, clients get a
self-signed certificate for the name, and the issued one replaces it without a reload. Wildcard
names and IP addresses cannot be issued this way, and `check` rejects them. See
[acme.md](acme.md).

## Value formats

- **Durations**: an integer and a unit, `ms`, `s`, `m` or `h`: `"300ms"`, `"5s"`, `"2m"`.
- **Sizes**: an integer of bytes, or a string of an integer and a unit: `KiB`, `MiB` and `GiB`
  are powers of 1024, `KB`, `MB` and `GB` powers of 1000. `1048576` and `"1MiB"` are the same.
- **Rates**: `"<count>/s"`, `"<count>/m"`, `"<count>/h"`.
- **Addresses**: `"host:port"` with an IP, IPv6 in brackets: `"0.0.0.0:80"`, `"[::1]:9100"`.
- **Times** (`after`): unix seconds, or an RFC 3339 time with an offset.
- **Header edits**: a string sets the field, `false` or `null` removes it; `true` is an error.

## TOML

A TOML file is the same schema with another syntax: tables are objects, arrays are arrays.
`upstreamer check` reports the same diagnostics for a TOML file as for the JSON of the same
config, plus the line and column of the value they name.

- TOML has no `null`; write `false` to remove a header.
- An offset date-time is a time: `after = 2026-12-01T00:00:00Z`. A date or time without an
  offset is an error, because the schema has no value for a time without a zone.
- TOML is strict about types: `burst = "5"` is a string where a number is wanted.
- When one table has several mistakes, TOML reports the key that sorts first and JSON the first
  in the file.
- YAML is not offered. Its implicit typing (`no` is a boolean, `010` is eight) would make the
  same text mean different values than the schema reads.

`upstreamer convert <file>` prints a JSON file as TOML, or a TOML file as JSON, for moving a
config over. It converts syntax only; `null` becomes `false` in a header map and is left out
anywhere else.

## Commands

```text
upstreamer run [--config] <file> [--workers N] [--reload-socket PATH]
upstreamer reload --reload-socket PATH
upstreamer purge [--reload-socket PATH] (URL.. | --all)
upstreamer check [--config] <file> [--expect-tcp PORT,..] [--expect-udp PORT,..]
upstreamer check --fragment <file>
upstreamer example [NAME | --list]
upstreamer convert <file>
upstreamer --version
```

`check` compiles the config exactly as `run` does, minus what touches the host: it opens no
socket and no certificate or static root. It reads the includes, so those files must exist. On
success it prints what the config holds and what its features cost:

```text
ok: 3 sites, 14 steps, 3 pools (7 origins, 2 probed), 2 limits (265 KiB), metrics on (212 series)
```

Warnings (an unreachable step, a variable read before it is set, an unguarded public metrics
endpoint) go to stderr and do not fail the check. `--expect-tcp` and `--expect-udp` compare the
ports a firewall opens with the ports the sites listen on, which is how the NixOS module keeps
its firewall and its listeners from drifting.

| exit code | meaning |
|---|---|
| 0 | success |
| 1 | invalid config: diagnostics on stderr, one per line, `file:/json/pointer: site/step: message (line L, column C)` |
| 2 | usage error |
| 3 | runtime failure (a port cannot be bound, a file cannot be read) |

`reload` exits 0 once the running proxy has reloaded, 1 when it tried and kept what it was
serving, and 3 when it could not be asked ([below](#reloading-and-knowing-that-it-worked)).
`purge` exits 0 once the responses are removed, however many there were, 1 when the running proxy has
no cache, and 3 when it could not be asked ([above](#removing-what-is-stored)).

## Running it

`upstreamer run` serves until SIGTERM or SIGINT, then drains for `timeouts.shutdown`. It exits
before that once the last response is delivered. On HTTP/3 that is when the client has
acknowledged it, and a client that sends nothing for 3 seconds is not waited for. A reload
reads the config and every certificate file again. A request in flight finishes under the
config it started with, and connections are not dropped. Health, rate-limit buckets of an
unchanged step, and metric counts continue across a reload.

### Reloading, and knowing that it worked

There are two ways to ask for a reload, and they do the same thing:

- `SIGHUP` reloads and tells its sender nothing. What came of it is in the log and, under
  systemd, in the unit's status.
- `upstreamer reload --reload-socket PATH` asks the proxy that runs with the same
  `--reload-socket PATH`, waits until the reload is done, prints the proxy's status line and
  exits 0. When the proxy kept what it was serving, it prints why on stderr and exits 1:

  ```text
  $ upstreamer reload --reload-socket /run/upstreamer/reload
  upstreamer: reload failed, still serving generation 4: /etc/upstreamer/config.json: key must be a string (line 1, column 3)
  ```

  It exits 3 when no proxy answers at the path, or when none answers within 75 s.

The socket is a Unix socket the proxy creates for its own user alone (mode 0600). It takes two
requests: a reload, which a signal from the same user asks for too, and a
[purge](#removing-what-is-stored) of the response cache. A socket file left
by a proxy that is gone is replaced at the next start.

These outcomes fail a reload, and leave the running generation serving:

- the config cannot be read, parsed or compiled (`upstreamer check` reports the same
  diagnostics beforehand);
- the program file was replaced and the new program does not take over
  ([below](#upgrading-without-a-restart-linux)): it cannot be started, exits, rejects the
  config, cannot sync a discovery source within 10 s, is not ready within 30 s, or is gone
  when the proxy hands over to it.

These do not. The reload succeeds, the proxy serves the new config without the part named,
and the status line `reload` prints and the log say which:

- a certificate or key file that is missing, unreadable or mismatched: its names keep the
  certificate they had, or get a self-signed one;
- an access log file that cannot be opened: its lines are dropped until a reload opens it;
- a new listener whose address cannot be bound: the other listeners serve.

### Upgrading without a restart (Linux)

A reload also looks at the program file: when the file at the path the proxy was started from
is no longer the file it runs (another device or inode), the proxy starts that file and hands
it the listening sockets, instead of reloading. The new process reads the config, takes the
sockets with whatever is queued on them, and becomes the service's main process; the old one
finishes its requests in flight for at most `timeouts.shutdown` and exits. No connection is
refused and no request fails:

- A request on an HTTP/1.1 connection kept from before the upgrade is answered by the old
  process, with `Connection: close`. A connection that stays idle is closed after half of
  `timeouts.shutdown`.
- A tunnel on an HTTP/1.1 connection (a WebSocket, or any other upgrade answered 101) moves
  to the new process and goes on there, when its origin is reached without TLS (`http://`).
  The client and the origin keep their connections and notice nothing; a client on TLS keeps
  its session, with no new handshake. Its request is logged and counted once, by the process
  the tunnel ends in, with the bytes and the duration of the whole tunnel: the access log line
  goes to the file of the same path if the new config still logs there, the metrics to the
  same site, route and origin. The new process also counts the tunnel as a connection of its
  listener.
- A tunnel that cannot move runs on in the old process and is cut at the deadline, as at a
  stop: one to an `https://` origin, one whose listener the new config no longer has, one of
  whose sides has closed, and every tunnel when either program is of a version that moves
  none.
- An HTTP/2 or HTTP/3 connection gets GOAWAY and its open streams finish. An HTTP/2 request
  the client sends just as the GOAWAY of an idle connection goes out is above the GOAWAY's
  last stream id: it was not processed, and the client may send it again (RFC 9113, section
  8.7). Browsers, curl, Go and httpx do; Rust's `h2` (under hyper and reqwest) reports it to
  the application instead.
- HTTP/3: the old process keeps the UDP sockets until its last QUIC connection has ended, and
  the new one answers QUIC from then on. A QUIC handshake begun in between is not answered
  until then; the client's retransmission completes it (about a second later with common
  clients), and a client that races TCP uses HTTP/2 meanwhile.

So replacing the binary at its path (a rename over it, or a changed link) and
`systemctl reload upstreamer` upgrade the proxy. On NixOS a switch to a new package does
exactly that. The program is started with the arguments and the environment of the running
one, inside the same unit, so anything of the unit itself (its user and groups, its sandbox,
its environment) changes only at a restart.

If the new program exits, rejects the config, cannot sync a discovery source within 10 s or is
not ready within 30 s, it is stopped before it took a connection and the reload fails like a
reload of an invalid config: the running process keeps serving, and `upstreamer reload` and
the unit's status say
`reload failed, still serving generation N: cannot hand over to <path>: <reason>`. Every later
reload tries again while the file at the path is still another one, so a reload for a renewed
certificate or a rotated log fails too until the program is replaced by one that runs.

The new process starts fresh, apart from the sockets, the tunnels, the response cache and the TLS
session ticket keys (a session of the old process resumes on the new one). What a reload keeps and
an upgrade does not: rate-limit buckets start full, origins start in rotation with no failures
counted and no probe results, upstream connections are opened anew, and the metric counters restart
from zero (`process_start_time_seconds` changes with them, as at a restart). Discovered origins are
looked up again, before the new process takes over: it waits until every discovery source has
synced.

Two versions of the program agree on the handover through a small versioned document. A
version that cannot read the running one's document refuses it, which fails the reload as
above; `systemctl restart` upgrades then, with the gap of a restart. Whether tunnels move is
agreed separately: the new program says that it takes them, and an old program that does not
know of that, or a new one that does not say it, leaves the upgrade as it is without them. The
response cache in memory is agreed on in the same way.

A moving tunnel's TLS keys pass from the old process to the new one over a socket pair that
only the two of them hold. They are never written to a file or logged.

`upstreamer reload` is the new program too, asking the old one. The proxy greets with the
versions of the reload protocol it speaks and `reload` asks in the highest one both speak. When
they share none, `reload` asks nothing and says so. Run by systemd as a unit's `ExecReload=`, it
then exits 0, and systemd sends the SIGHUP of `Type=notify-reload` itself: the reload happens,
and only the unit's status says whether it failed. Run by anything else, it exits 3.

On other systems than Linux, a reload always reloads the config.

Two upgrades in a row are fine: a process that hands over while the one before it still has
QUIC connections passes the wait on, and the last process answers QUIC once all before it
have let go.

#### The cache in memory at an upgrade

The new process serves at once, with an empty cache, and the old one sends it the stored responses
in the background, the oldest first: a gigabyte takes a second or two. Until a response has arrived,
a request for it goes to the origin. The old process gives its memory back as it sends, so the two
together need little more than one cache. It stores nothing more itself, and its last requests find
nothing stored.

- **What changes meanwhile holds.** A `POST` that either process answers, or that the old one has to
  cut at its shutdown deadline, or an [`upstreamer purge`](#removing-what-is-stored), removes the
  page from the new one's cache, and it does not come back with what still arrives. Nor does an
  earlier response of a page that the origin has answered the new process for.
- **A file in [slices](#files-in-slices)** goes along with those of its slices that are stored. The
  new process asks the origin for the others.
- **The compressed copies** that `encode` had stored stay behind. The new process compresses a page
  again for the first client that takes it so.
- **Another `cache.size`** in the new config is fine. With a smaller one the oldest responses make
  way, and those that are too large for it are left out.
- **A cache that moves** between memory and disk, or to another `cache.path`, starts empty. One that
  moved from memory to disk still hears what the old process changes, and is not kept if the new
  process stops while the old one runs. One that moved to memory or to another `cache.path` does not
  hear it: what the old process changes stays in it as it was until it expires.
- **The old process stays until everything is sent**, also when it has no connections left, but
  sends for 60 seconds at most, and what is left then is lost. A new process that takes nothing for
  5 seconds gets no more of it, and only hears what changes once it goes on. The old process never
  waits for the new one before it answers a request.
- **If the old process is killed**, the new one's cache is emptied, since nobody knows what the old
  one's last requests changed. The same happens when it has to exit before it could tell everything.
- **A second upgrade** while the first process still drains hands on what the second one has by
  then. The second process stays until the first has ended, and passes on what that one changes.
- **A reload with another `cache.size`** before the old process has ended starts an empty cache, as
  it does at any time. Nothing more arrives, but what the old process changes still holds.
- **Between versions that store responses in another form** the cache starts empty, and the log says
  so. So it does, without a word, when one of the two is of a version that hands no cache over.

### Restarts and crashes under systemd

With `FileDescriptorStoreMax=` in its unit, the proxy keeps its listening sockets in systemd's
file descriptor store. systemd holds them while the unit restarts (`systemctl restart`, a
restart after a crash with `Restart=`) and passes them to the next process, which serves what
queued on them. A connection made while no process ran therefore waits for the next one
instead of being refused. It can wait as long as the stop takes: requests in flight get
`timeouts.shutdown` to finish before the next process starts. A restart still closes the
connections kept open from before it, which an upgrade does not.

`systemctl stop` releases the store and with it the ports. A listener a reload removes leaves
the store too.

[The README](../README.md#without-nix) has a unit for a host without NixOS; the NixOS module
generates a hardened one from its options. Its `DynamicUser` must be able to read
`/etc/upstreamer/config.toml` and the certificates, and may write `/var/lib/upstreamer`, the
place for `acme.stateDirectory`. Without `DynamicUser`, give the service a user that can do both.
Binding ports 80 and 443 needs `CAP_NET_BIND_SERVICE`.
`ExecReload=` is what makes `systemctl reload upstreamer` fail when the reload did: systemd
runs the command, the proxy tells systemd that it reloads and when it is done (`RELOADING=1`,
`READY=1`, and `MAINPID=` when another process took over), and the command's exit status
decides the reload job. The unit stays active either way. Everything that reloads through
systemd gets that result: a deploy, a certificate renewal hook, logrotate's `postrotate`.
With `Type=notify-reload` and no `ExecReload=`, systemd sends SIGHUP and waits for the same
notifications, and a reload that failed counts as done. Keep the type with the command: it is
what lets systemd reload a proxy the command cannot ask. systemd 259 and later run the command
first and signal only a proxy that did not report a reload meanwhile; earlier ones signal as
they start the command, so the proxy reloads twice, and the command's result still decides.
A unit that takes no notifications, of `Type=simple` or without a `Type`, reloads its config on
SIGHUP but cannot be upgraded by it: systemd would stop the service as the old process exits.
There a reload that finds another program fails and says so, and the running process serves on
until `systemctl restart`.
The reload must fit in `TimeoutStartSec` (90 s by default), which the 30 s a new program gets
and the 75 s the command waits do. The default `NotifyAccess=main` and
`KillMode=control-group` are what the upgrade expects.

The NixOS module's unit is the README's, hardened. A switch whose reload fails therefore fails
(`switch-to-configuration` names `upstreamer.service` among the failed units and exits
non-zero) while the proxy that ran before serves on, and the module's certificate renewals
fail the same way instead of leaving a renewed certificate unserved without a word.

On NixOS, the module's options write this config for you: [the README](../README.md#nixos) shows
the common ones, and `services.upstreamer.settings` takes any top-level key of this page.
