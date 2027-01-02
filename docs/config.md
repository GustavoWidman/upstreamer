# Configuration reference

upstreamer reads one config file. A file that ends in `.toml` is TOML and any other is JSON,
with the same schema. The NixOS module writes it as JSON from Nix options, and this page is the
reference for everyone who writes it by hand. A misspelt key is an error, never ignored.
`upstreamer check` reports every mistake with the JSON pointer of the value, the site and step
it is in, and for TOML the line and column.

- [A first config](#a-first-config)
- [How a request is answered](#how-a-request-is-answered)
- [Top level](#top-level)
- [Sites](#sites)
- [Steps and matchers](#steps-and-matchers)
- [Templates](#templates)
- [Actions](#actions)
- [Proxying, balancing and health](#proxying-balancing-and-health)
- [Forwards](#forwards)
- [Response cache](#response-cache)
- [Forward auth](#forward-auth)
- [Basic auth](#basic-auth)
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
itself, load balancing with health checks, TCP and UDP forwards, a response cache, an app behind a login, basic auth, a
rate-limited API, metrics, the client address behind Cloudflare, and Kubernetes discovery. They
are in [`examples/`](../examples), and `check` passes on each.

## How a request is answered

A config is a list of **sites**. A site names the **hosts** it answers, where it listens, and
whether it serves HTTPS. A request goes to the site whose host matches its `Host` header
(`:authority` over HTTP/2 and HTTP/3) and runs the site's **routes**, an ordered list of **steps**.
Each step has one action and an optional `when` matcher, and is skipped when its `when` does
not hold. Some actions change the request or the pending response and let the next step run
(`set`, `rewrite`, `headers`, `limit`, ...). Others answer and end the routing (`proxy`,
`files`, `respond`, `redirect`, `error`, `metrics`). A request that reaches the end of the
routes without an answer gets 404.

When an answer is an error (an `error` step, a missing file, no origin to reach), the site's
**errors** run. They are error routes, tried in order, and the first whose `status` list holds
the code runs its own steps. An error page is an ordinary route.

A feature that no step names costs nothing. A config without a `limit` step does no rate
limiting work, one without `metrics` counts nothing, and a proxy step with one origin and no
`balance`, `retries`, `failStatuses` or `health` sends straight to that origin.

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
| `sites` | none | the list of sites |
| `forwards` | none | plain TCP connections and UDP datagrams to pass on, see [Forwards](#forwards) |

Each of `listen.http` and `listen.https` has its own default, so `listen.http = [...]` alone is
valid. The defaults are wildcard addresses, so startup never waits for an interface to have an
address. They bind `[::]` as IPv6-only.

`timeouts`:

| key | default | meaning |
|---|---|---|
| `header` | `10s` | from the first byte of a request to the end of its head (the slowloris bound) |
| `keepAlive` | `75s` | how long a connection with no request in flight stays open: between requests on HTTP/1.1, without streams on HTTP/2, without packets on HTTP/3. It bounds three stalls as well. A proxied request body that sends nothing for this long fails the request with 502. An HTTP/3 request that sends neither its body's first bytes nor its end for this long after its head is answered 408. A client that takes nothing of a response for this long has its connection closed |
| `shutdown` | `10s` | after SIGTERM, how long requests in flight and open tunnels may run before they are cut |

`limits`:

| key | default | meaning |
|---|---|---|
| `maxHeadBytes` | 32 KiB | the largest request head |
| `maxHeaderFields` | 100 | the most header fields in a request, and the most trailers after its body over HTTP/2 and HTTP/3 (at most 256) |
| `maxStreams` | 250 over HTTP/2, 128 over HTTP/3 | requests a client may have open at once on one HTTP/2 or HTTP/3 connection |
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
| `tls` | none | with it the site serves HTTPS, without it plain HTTP on `listen.http` |
| `listen` | the defaults | addresses of this site, instead of `listen.http` (plain) or `listen.https` (TLS). A TLS site with its own `listen` gets no HTTP redirect |
| `headers` | none | response headers set (a string, a [template](#templates)) or removed (`false`) on every response of the site, error responses and redirects included, before any step's `headers` |
| `routes` | none | the steps |
| `errors` | none | the error routes |
| `accessLog` | none | an absolute path; see below |

Two sites may not answer the same host on the same listener. Nor may a plain site share a host
with the HTTPS redirect of a TLS site. `check` names both sites.

### `tls`

| key | default | meaning |
|---|---|---|
| `cert`, `key` | | PEM files, the certificate chain and its private key. Set these two or `acme` |
| `acme` | | `{ email, directory?, challenge? }`: the certificate is issued and renewed by this process, see [Certificates](#certificates) |
| `redirectHttp` | `true` | answer plain HTTP requests for the site's hosts, on `listen.http`, with a 308 redirect to HTTPS. Only for sites on the default addresses |
| `http3` | the top-level `http3` | serve HTTP/3 beside HTTPS and advertise it with `Alt-Svc` |
| `hsts` | on when `redirectHttp` is in effect | `true`, `false`, or `{ maxAge?, includeSubDomains?, preload? }`: the `Strict-Transport-Security` policy, see below |

A client gets the certificate of the host name it asks for, and none without a name. So a TLS site
lists its names in `hosts`: `*` and IP addresses pick no certificate, and `check` warns when a site
has nothing else. `*` beside the names answers requests for other hosts on their connections.

`hsts` sends HTTP Strict Transport Security (RFC 6797). A browser that has seen it uses HTTPS
for the site's names, on every port, until `maxAge` runs out, and does not let anyone click
through a certificate warning. The field goes on every response over HTTPS and HTTP/3, errors,
redirects, files and proxied answers included, and never on plain HTTP. A response whose origin
sent its own `Strict-Transport-Security` keeps that one. The `headers` of the site or of a step
set or remove the field after both, so one part of a site can send another policy or none.

| key | default | meaning |
|---|---|---|
| `maxAge` | `31536000` (one year) | seconds a browser keeps the policy. `0` tells browsers to forget it. Send that for a while before turning `hsts` off |
| `includeSubDomains` | `false` | the policy covers every name under the site's names too |
| `preload` | `false` | ask to be on the browsers' built-in list ([hstspreload.org](https://hstspreload.org)). `check` refuses it without `includeSubDomains` and a `maxAge` of at least a year, which the list requires |

Left unset, `hsts` is on, with the defaults, exactly when the site's plain HTTP requests are
redirected: `redirectHttp` is on, the site is on the default addresses, and `listen.http` is
not empty. Any other TLS site sends no policy unless it sets `hsts`, because a policy covers a
name on every port and would break a plain HTTP service under that name. `hsts = true` is the
default policy, and `hsts = false` sends none.

A certificate file that is missing, unreadable or does not match its key does not fail the
config. The site's names keep the certificate they had, or get a self-signed one for each name,
until a reload finds a usable pair. A reload reads every pair again, so to renew a certificate,
replace its files and reload.

### `accessLog`

The log has one JSON object per line for every request the site answers, and for every
WebSocket or other upgraded connection once it closes. The fields are `ts` (UTC, RFC 3339,
milliseconds), `remote_ip`, `remote_port`, `host`, `method`, `target` (as the client sent it),
`proto`, `user_agent`, `referer`, `auth` (the result of the last auth step,
[`forwardAuth`](#forward-auth) or [`basicAuth`](#basic-auth): `passed`, `denied`, `failed`, or
`null`), `user` (who that step says it is, or `null`), `status`, `bytes`, `duration` (seconds),
`upstream` (the `host:port` of the last `proxy` step that ran, or `null`) and `cache` (how a
cached step answered, see [Response cache](#seeing-what-it-does), or `null`).

Sites that name one path share one file. Each worker buffers lines and appends them in batches,
at the latest a second after the request ends. A full disk drops lines, which the journal
counts, and never slows a request. A reload reopens the files, which is how log rotation starts
a new one.

## Steps and matchers

A step is `{ name?, when?, <one action> }`. A step with two actions, with none, or with an
unknown key is an error at its own position. `name` appears in diagnostics (`shop/cart`) and as
the `route` label of [metrics](#metrics).

`when` is a matcher, a set of tests that must **all** hold.

| key | holds when |
|---|---|
| `path` | the clean, decoded path matches one of the patterns (a string or a list): exact (`/blog`), prefix (`/api/*` matches everything under `/api/`), suffix (`*.etag`), or a glob with `*` inside. `*` matches any run of characters, `/` included. ASCII letters compare case-insensitively |
| `pathRegex` | the path matches the regex. Its capture groups are `{re.N}` in this step's action |
| `method` | the method is one of those listed (a string or a list) |
| `header` | for each `{ Name = pattern or list }`: some value of the field, with the values joined by `, `, matches a glob. An absent field never matches |
| `headerRegex` | the same with a regex |
| `query` | for each `{ key = value or list }`: some value of the query argument (percent-decoded) equals one of the values |
| `value` with `in` or `regex` | the [template](#templates) `value` expands to one of the strings in `in`, or matches `regex` |
| `file` | `{ root, paths }`: one of `paths` (templates) names a regular file under `root`. A trailing `/` asks for a directory |
| `after` | the clock has passed this instant: unix seconds, or an RFC 3339 time with an offset (`2026-12-01T00:00:00Z`). It schedules a release |
| `all`, `any`, `none` | every one, at least one, or none of the matchers in the list holds |

`{re.N}` reads the `pathRegex` or the `regex` that stands directly in the `when` of its step, never
one inside `all`, `any` or `none`. In a step with both, it is ambiguous, and `check` says so.

## Templates

Strings in `rewrite`, `redirect.to`, `respond.body`, `set`, `headers`, `requestHeaders`, a
proxy's `headers` and the `key` of a `limit` or a `hash` balance are templates. `{name}`
expands to a value of the request, and `{{` and `}}` are literal braces. `check` reports an
unknown name as an error.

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

A `{vars.x}` that is read before any `set` assigns it expands to nothing, and `check` warns. A
key (for `limit` and `balance.hash`) is computed from the request alone, so it may not read
`{re.N}` or `{err.*}`.

## Actions

These let the next step run. They take effect in the order the config lists them:

| action | value | effect |
|---|---|---|
| `set` | `{ name = template, ... }` | assigns variables. All templates of one `set` see the variables as they were before it |
| `rewrite` | template | replaces the path (and the query, when the template contains a `?`). Starts with `/` |
| `stripPrefix` | literal path | removes the prefix from the path and from the target sent upstream, which then starts with one slash |
| `tryFiles` | `{ root, paths }` | rewrites the path to the first of `paths` that exists under `root`. No change if none |
| `headers` | `{ Name = template or false }` | response header edits, applied after the handler wrote its headers |
| `requestHeaders` | `{ Name = template or false }` | request header edits, before the handler runs |
| `encode` | list of `br`, `zstd`, `gzip` | encodings a response may be compressed with, in preference order. upstreamer compresses with `zstd` and `gzip` only, and `br` is for the ready-made files of `precompressed`. `{ gzip = 6 }` in place of `gzip` sets the level, from 1, the fastest and the default, to 9, the smallest responses, as `gzip_comp_level` does in nginx. A core compresses at most 32 zstd and 256 gzip streams at once, and a response beyond that goes out uncompressed. A stream is a body from an origin, or a file too large to hold in memory. The compressed copy of a response from the [cache](#response-cache) is stored beside it |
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

A header name may not be a framing or hop-by-hop header (`Content-Length`, `Transfer-Encoding`,
`Connection`, `Content-Encoding`, ...). The protocol layer writes those. A string sets a field and `false` removes
it. JSON also accepts `null` for removal.

`files`:

| key | default | meaning |
|---|---|---|
| `root` | required | the directory served. The request path is cleaned (decoded, no `.` or `..`) before it is joined to it, so a request cannot leave the root. A value of the request in the template (`/srv/sites/{query.user}`) can name a directory below the one written, never one above it: a value that makes a `..`, or a root that comes out empty, finds no file |
| `precompressed` | none | sidecars tried in this order when the client accepts the encoding: `br` serves `<file>.br`, `zstd` `<file>.zst`, `gzip` `<file>.gz` |
| `etagSidecar` | none | an extension such as `.etag`: the content of `<file>.etag` is the file's ETag |
| `index` | `["index.html"]` | names tried for a directory |

Conditional requests, ranges and content types are handled. On a cleartext listener a large
file is sent with `sendfile`. Over TLS it is read and encrypted in user space.

### Error routes

```toml
[[sites.errors]]
status = [502, 503, 504]          # absent: every error
routes = [
  { headers = { Cache-Control = "no-store" } },
  { respond = { body = "Try again in a minute.\n" } },
]
```

A response from an error route keeps the error's status unless it names another. Error routes
do not run twice. An `error` step inside one answers its own status with no body. When a
handler inside one fails, because its origin is down for example, the client gets the original
error's status with no body. `limit`, `maxBody`, `cache`
and the auth steps are not allowed inside an error route.

### Fragments

`include` names a JSON or TOML file (by extension) of the form
`{ "fragment": 1, "routes": [...], "headers": {...}, "errors": [...] }`. Its headers join the
including site's, where the same name in both is an error, and its errors are appended to the
site's. A package can generate fragments at build time, and
`upstreamer check --fragment <file>` validates one as if a site included it.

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
| `http2` | `false` | speak HTTP/2 to the origins, as gRPC needs, see [HTTP/2 origins and gRPC](#http2-origins-and-grpc) |
| `earlyHints` | `false` | pass the origin's 103 Early Hints on to HTTP/2 and HTTP/3 clients, see below |
| `clientAddressHeaders` | `true` | set `X-Real-IP` and replace the other client address fields a request carries, see below |
| `headers` | see below | request header edits for the origin |
| `timeouts` | see below | `dial`, `responseHeader`, `idle`, `tunnelIdle` |
| `cache` | `false` | store responses and answer later requests with them, see [Response cache](#response-cache) |

The client's `Host` passes through, and so do WebSocket and other upgrades, streamed bodies and
server-sent events. The proxy sets `X-Forwarded-For`, `X-Forwarded-Proto` and
`X-Forwarded-Host`, unless `headers` names the field. `X-Forwarded-For` is `{remote_host}`.
Behind [trusted proxies](#trusted-proxies) it is the chain the trusted peer sent, then the
peer.

An origin may read the client's address from other fields too. The proxy makes sure that none
of them holds one the client chose:

- `X-Real-IP` is set to `{remote_host}` on every request;
- `CF-Connecting-IP`, `True-Client-IP`, `X-Client-IP`, `Client-IP`, `Fastly-Client-IP`,
  `X-Cluster-Client-IP`, `X-Forwarded` and `Forwarded-For` become `{remote_host}` when the
  request carries them, and are not added when it does not;
- `Forwarded` (RFC 7239) is removed.

`{remote_host}` is the peer, or the client a [trusted proxy](#trusted-proxies) forwarded, so
behind Cloudflare an origin still reads the `CF-Connecting-IP` Cloudflare sent. A field that
`headers` names takes that edit instead. `clientAddressHeaders = false` turns all three off,
for an origin that must see these fields as the client sent them. `X-Forwarded-*` stay set
either way.

Servers that hand fields to their application as CGI variables read `X_Real_IP` and `X.Real.IP` as
`X-Real-IP`. So a request field with one of these names, or an `X-Forwarded-*` one, spelled with
another sign for a `-` is removed whenever the step writes the field it spells. An edit of a
request field, in `headers` here or in a `requestHeaders` step, removes the other spellings of its
name too, after its templates read the request.

An origin's interim (1xx) responses are dropped. With `earlyHints`, each 103 Early Hints the
origin sends goes on to an HTTP/2 or HTTP/3 client as it arrives, without its hop-by-hop
fields, so a browser can start loading what its `Link` fields name. HTTP/1.1 clients get none,
because some mishandle 1xx, and browsers act on early hints over HTTP/2 and HTTP/3 only. A
request passes on at most 8, each with a field section (names, values and 32 bytes a field) no
larger than `limits.maxHeadBytes`. The others are dropped and counted in
`upstreamer_upstream_early_hints_dropped_total`.

Site headers, `headers` steps and `encode` edit the final response only, and an error route
passes on no hints. Once a 103 has gone to the client, a failed attempt is answered, not
retried on a fresh connection or another origin, because the client holds the hints of the
origin that sent them.

`timeouts`:

| key | default | meaning |
|---|---|---|
| `dial` | `5s` | getting a connection to the origin. While the host has no free local port for that address, that means waiting for a connection another request gives back |
| `responseHeader` | none | from the end of the request head to the end of the response head |
| `idle` | `2m` | how long a pooled idle connection to the origin lives. Each core keeps as many as it had requests in flight, and gives them up when the process runs out of file descriptors. The value belongs to the origin, so two steps that proxy to one origin with different values are an error |
| `tunnelIdle` | none | how long an upgraded connection may carry nothing either way before it is closed |

### Weights and policies

A member is a URL or `{ url = "...", weight = 2 }`. The default weight is 1, and an origin of
weight 2 takes twice the share. A weight is at most 1000. Weight 0 takes the origin out of
rotation while it stays in the config, and at least one member must weigh more than 0. An
origin listed twice in one `to` is an error, even when the two URLs differ only in case or a
trailing `/`. Give it one entry with a weight.

`balance` is one of:

| policy | picks |
|---|---|
| `"roundRobin"` | the members in turn, by weight |
| `"leastRequests"` | the member with the fewest requests in flight on this worker for its weight, ties broken round robin |
| `"p2c"` | two random members, the one with fewer requests in flight on this worker for its weight |
| `{ hash = "<template>" }` | by consistent (Maglev) hashing of the expanded template, such as `"{cookie.cart_session}"`. The same key reaches the same origin while it is healthy, and adding or removing an origin moves only that origin's share. An empty expansion falls back to round robin |

A key is hashed with a fixed seed, so it picks the same origin on every worker, across
restarts, and on every replica with the same members. When that origin is out (failing its
probe, ejected, or already tried by this request), seven more slots derived from the key are
tried, and then the request falls back to round robin.

The Maglev table has 100 slots per member, rounded up to a power of two and then to a prime, at
least 2048 and at most 65537. That is 2053 slots for up to 20 members, 4099 for up to 40, and
so on. Adding or removing a member moves only the keys that Maglev has to move, unless the
member count crosses one of those steps. Then every key is reshuffled once.

### Retries and failure

An attempt fails when the connection is refused, times out or resets before the response head,
when the head is malformed, or when the origin answers a status in `failStatuses`. The request
then moves to another origin, up to `retries` more times, if it can be sent again unchanged.
For that its method must be idempotent (`GET`, `HEAD`, `OPTIONS`, `PUT`, `DELETE`, `TRACE`) and
none of its body may have been read, which holds for any request without a body. Bodies are
never buffered for a retry, so a `POST`, or a request whose body has started upstream, gets the
answer of its first attempt. A retry prefers an origin this request has not tried. When every
origin has been tried, it reuses one, on a fresh connection.

Apart from `retries`, when the origin closed a pooled connection while it was idle, a request
that can be sent again is retried once on a new connection, with one origin or several.

When the last attempt gets a `failStatuses` response, the client gets that response, its body
included. When the last attempt failed otherwise, the answer is 502 (refused or reset) or 504
(timed out). When no origin can be picked at all (every member fails its probe or weighs 0, or
a discovery source has not reported yet), the answer is 503 with `Retry-After`, through the
site's error routes. `Retry-After` and `{err.retry_after}` are the seconds until the first
member could be back, which is its remaining ejection or one probe interval, and 1 for a pool
with no member yet.

### Health

`health.passive` ejects an origin after `maxFails` failed attempts in a row. It is on by
default for a target with several origins:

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

Without `host`, a probe of an origin from a URL sends the URL's host, in brackets for IPv6, and
its port unless that is the scheme's default (`10.0.0.1:8080`, `storage.lan`, `[::1]`). A probe
of a Kubernetes source sends its `serverName` when it has one, else
`<service>.<namespace>.svc`. A source chosen by `selector` names no single host, so it must set
`host`.

A probe belongs to the origin, not to a step, so two steps that probe one origin differently
are an error. When passive checks have ejected every origin that passes its probes, all of
those are eligible again. An origin that fails its probes stays out.

Each worker counts `maxFails` by itself, so with traffic spread over several workers an
ejection can take more failures in all.

### HTTP/2 origins and gRPC

Origins are spoken to in HTTP/1.1, unless the step says `http2 = true`. An `https://` origin then
has to choose `h2` by ALPN, and an `http://` one is taken to speak HTTP/2 without TLS (h2c with
prior knowledge). One that does not is answered for with 502, and the log says so. This is
[`examples/grpc.toml`](../examples/grpc.toml):

```toml
# A gRPC service on two origins, for clients over HTTP/2 and HTTP/3.

version = 1

[[sites]]
name = "grpc"
hosts = ["grpc.example.com"]
tls = { cert = "/etc/ssl/grpc/fullchain.pem", key = "/etc/ssl/grpc/key.pem" }

[[sites.routes]]
name = "orders"
when.path = "/shop.v1.Orders/*"
[sites.routes.proxy]
to = ["http://10.0.2.11:50051", "http://10.0.2.12:50051"]
http2 = true                    # `http://` is HTTP/2 without TLS, `https://` has to choose h2
balance = "leastRequests"       # every call counts, however few connections carry them
```

Trailers pass both ways between such an origin and HTTP/2 or HTTP/3 clients, as does
`TE: trailers`, and both bodies stream at once, so unary calls and streams of every kind work. A
call that either side cancels is cancelled on the other. HTTP/1.1 clients get the response
without its trailers, which gRPC cannot do without. HTTP/2 is served over TLS only, so a gRPC
client needs a site with `tls`.

A trailer that reads as Content-Length or Transfer-Encoding goes neither way. A client's trailers
also lose the fields that a proxy step writes (`X-Forwarded-*` and the client address fields) and
those that a `requestHeaders` step or a proxy step's `headers` of the config edits, in every
spelling that a server may take for one. Where the config has an auth step, they are dropped
whole, see [What the origin may believe](#what-the-origin-may-believe).

- The requests of a worker share a connection to the origin, up to as many as the origin takes at
  once (its SETTINGS_MAX_CONCURRENT_STREAMS); another is opened when none has room. `timeouts.idle`
  closes a connection that carries no request, and `timeouts.dial` bounds the wait for one with
  room.
- `timeouts.responseHeader` starts once the whole request has gone out. There is no limit on how
  long a stream may be silent in either direction.
- A request that the origin did not look at (it could not be reached, refused the stream, or was
  closing the connection) is retried whatever its method, if none of its body was read. Every
  other rule of [Retries and failure](#retries-and-failure) holds.
- An answer made by upstreamer is an HTTP status, which gRPC clients turn into a code of theirs:
  502, 503 and 504 into `UNAVAILABLE`. `failStatuses` compares HTTP statuses too, and gRPC servers
  answer 200 to a call that fails.
- `health.active` sends its `GET` in HTTP/2. Many gRPC servers answer one with an error status of
  their own: name it in `expect`, as in `expect = [415]`.
- With `maxBody`, everything a client sends in one call counts.

`cache` and `timeouts.tunnelIdle` are errors beside `http2`. A WebSocket upgrade goes on as an
ordinary request: such an origin needs a step without `http2`. A step with `http2` and one without
that name the same URL have two origins, each with its own connections and health.

## Forwards

A forward passes plain TCP connections on to an origin without reading them: a database, SSH,
a mail server, or TLS that the origin answers itself. With `protocol = "udp"` it passes datagrams
on, for DNS, a VPN or a game server, see [UDP](#udp).

```toml
[[forwards]]
name = "postgres"
listen = ["0.0.0.0:5432", "[::]:5432"]
to = ["10.0.0.5:5432", "10.0.0.6:5432"]
```

| key | default | meaning |
|---|---|---|
| `name` | required | names the forward in the log and in the metrics. Two forwards cannot share one |
| `protocol` | `"tcp"` | what is passed on: `"tcp"` or `"udp"` |
| `listen` | required | the [addresses](#value-formats) the forward is served on. An address belongs to the sites or to one forward |
| `to` | required | the origin as `"host:port"`, or a list of origins. A member of the list can be `{ address = "host:port", weight = 2 }`, with the [weights](#weights-and-policies) of a proxy step |
| `balance` | `"roundRobin"` | which origin of the list gets a new connection, see below |
| `health` | see below | taking origins out while they fail |
| `proxyProtocol` | none | `"v1"` or `"v2"` tells the origin the client's address in a [PROXY protocol](https://www.haproxy.org/download/3.2/doc/proxy-protocol.txt) header before the first byte. The origin has to expect it |
| `timeouts.dial` | `5s` | how long one origin may take to accept a connection |
| `timeouts.idle` | none | how long a connection may carry nothing either way before it is closed |

The origin is connected to as soon as the client is, so a server that speaks first works. Each
end can finish on its own: once a client has sent all it has, the origin's answer still arrives
whole. When one end resets the connection, the other is reset too, once it has what was sent to it.

On both sides the kernel notices a machine that vanished. That takes two minutes on a connection
at rest, and up to about 15 when bytes were on their way to it. An urgent byte (`MSG_OOB`) is not
passed on, and the bytes around it are. On macOS the urgent byte is passed on as an ordinary one,
since a macOS receiver that takes it out of the stream can lose other bytes with it.

On Linux a transfer that fills its buffer goes from one connection to the other inside the
kernel. That needs no setting.

`balance` is one of:

| policy | picks |
|---|---|
| `"roundRobin"` | the origins in turn, by weight |
| `"leastConnections"` | the origin with the fewest open connections for its weight, ties broken round robin |
| `{ hash = "{remote_host}" }` | by consistent hashing of the client's address, so a client keeps its origin while that is healthy. With `"{remote_net}"` that holds for the /64 of an IPv6 client |

The turns and the connections are counted over all workers together.

When an origin of a list refuses the connection or does not answer in time, the connection goes
to the next, until each has been tried. When none accepts it, the client's connection is reset.
A connection that is open never moves to another origin.

`health.passive` works as for a [proxy step](#health), and is on by default for a list of
origins: `maxFails` connections in a row that an origin did not accept take it out for
`cooldown`. `health.active` has the keys `interval`,
`timeout`, `healthyAfter` and `unhealthyAfter` with the same defaults, and a check passes once the
origin accepts a connection. With `proxyProtocol` the check sends the header that says it is one.
An origin in two forwards has one check, so two different ones are an error.

A reload keeps open connections with the origin they have, even when their forward is gone from
the config. An [upgrade](#upgrading-without-a-restart-linux) moves them to the new process. A stop
waits for them until `timeouts.shutdown` and then cuts them.

### UDP

```toml
[[forwards]]
name = "wireguard"
protocol = "udp"
listen = ["0.0.0.0:51820", "[::]:51820"]
to = "10.0.0.8:51820"
```

UDP has no connections, so a client is known by its address and port. Its first datagram opens a
**session**: a socket of its own to one origin, which hears nobody else. The client's datagrams go
out through it, and what the origin sends back goes to the client, from the address the client had
sent to. Datagrams keep their bounds. As everywhere with UDP, some can be lost when a machine or a
socket is full.

The keys are the ones above, but for these:

| key | default | meaning |
|---|---|---|
| `timeouts.idle` | `60s` | how long neither side may send anything before the session ends, at least `1s`. The client's next datagram opens another, which may go to another origin |
| `maxSessions` | `10000` | the most sessions the forward has at once. While it has that many, datagrams of new clients are dropped and counted, and a warning says so |
| `timeouts.dial`, `proxyProtocol`, `health.active` | | not for UDP, which has no connections to accept |

A session takes a local port, of which Linux has about 28,000 for all sessions together
(`net.ipv4.ip_local_port_range`). A DNS client asks from a new port each time, so a forward for DNS
does well with a short `timeouts.idle`, such as `"5s"`.

`balance` picks the origin of a new session, and counts sessions where it counts connections. When
an origin's machine says that nothing listens on the port, the session goes to the next origin with
what the client has sent so far, up to 64 datagrams or 64 KiB. That is a failure for
`health.passive` too. An origin that says nothing at all keeps its sessions, since silence is an
answer in some protocols. A session that has had an answer, or none for five seconds, stays with
its origin, and ends if that one refuses.

A reload keeps the sessions with the origins they have, and ends those of a forward whose name or
address is gone from the config. In an [upgrade](#upgrading-without-a-restart-linux) no datagram is
lost, but sessions do not move: the new process opens its own, so an origin hears from the client on
another port, and the old process passes on answers until a session has been quiet for two seconds.
A client keeps its origin over an upgrade with `balance = { hash = "{remote_host}" }`, or when there
is only one. After SIGTERM, too, answers are passed on until a session has been quiet for two
seconds.

## Response cache

```toml
[cache]                   # optional: these are the defaults
size = "256MiB"
maxObject = "16MiB"
```

| key of `cache` | default | meaning |
|---|---|---|
| `size` | `256MiB` | room for stored responses, in memory, or in files with `path`: a [size](#value-formats) of at least 8 MiB |
| `maxObject` | a 16th of `size` | the largest response body stored, at most an eighth of `size`. Its head has to fit in that eighth too |
| `path` | none | an absolute directory to [keep them on disk](#keeping-responses-on-disk) in, for one upstreamer alone |
| `memory` | `64MiB`, or an 8th of `size` if that is less | with `path`: memory for what is not on disk, at least 8 MiB |

`cache` on a `proxy` step is `true`, `false`, or an object:

| key of `proxy.cache` | default | meaning |
|---|---|---|
| `ttl` | none | how long a response is fresh when its origin says nothing about it, for requests without a cookie: a duration for 200, 301 and 302, or a map from status to duration, `{ "200" = "10m", "404" = "5s" }` |
| `staleWhileRevalidate` | none | how long after that a response is still served while one request asks the origin again |
| `staleIfError` | none | how long after that a response stands in for an origin that fails |
| `by` | `[]` | templates whose values the response depends on, beside the request the origin gets |
| `maxObject` | `cache.maxObject` | the largest response body this step stores |
| `slice` | none | store files [in slices](#files-in-slices) of this size, from 64 KiB up to `maxObject` and a sixteenth of `cache.size` |
| `statusHeader` | `false` | add `Cache-Status` (RFC 9211) to the responses |

A cached step keeps responses in memory or on disk, shared by every worker, and answers later
requests with them. The origin decides what is kept and for how long with `Cache-Control`. The keys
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

**`ttl` does not cover a request with a `Cookie`**, since its page may be made for one visitor. The
response is not stored, and a response stored because of `ttl` does not answer such a request. If
`ttl` is set and a browser sees no hits, a cookie is the likely reason. Where cookies do not matter,
take them out before the cached step. Where one of them does, send only that one:

```toml
[[sites.routes]]          # the same page for everyone
when.path = "/blog/*"
requestHeaders = { Cookie = false }

[[sites.routes]]          # a page for each language
when.path = "/docs/*"
requestHeaders = { Cookie = "lang={cookie.lang}" }
```

What the config writes is part of what a request is compared by, so visitors with other languages
get other copies. `headers` of the `proxy` step do the same. A response that the origin itself gives
a lifetime, or `no-cache` and an `ETag`, is shared by everyone, with a cookie or without, unless it
says `private` or varies on `Cookie`.

**A page that tells visitors apart by anything else is covered by `ttl`**, for example by their
address or by a field that a login proxy sets. Leave `ttl` out there, or see [what a stored response
answers](#what-a-stored-response-answers). Without `ttl`, a response whose origin says nothing about
it is not stored.

### What is stored

The answer to a `GET` is stored when its status is 200, 203, 204, 300, 301, 302, 307, 308, 404, 405,
410, 414 or 501 and it has a lifetime. The lifetime is the first of `X-Accel-Expires` (which is not
passed on), `s-maxage`, `max-age`, `Expires` and `ttl`. A response with `no-cache`, or one that is
stale when it arrives, is stored if it has an `ETag` or a `Last-Modified`, and the origin is asked
about it at each use. These are never stored:

- a response with `Cache-Control: no-store` or `private`, with `Set-Cookie`, or with `Vary: *`;
- the answer to a request with `Authorization`, unless the origin itself gives it a lifetime and
  says `public`, `s-maxage` or `must-revalidate`; a stored response without that never answers such
  a request;
- the answer to a request with a `Cookie` of the client's, unless the origin itself gives it a
  lifetime that is not over when it arrives, or has it validated at each use (`no-cache`,
  `max-age=0`) and names it with an `ETag`. A `Last-Modified` is not enough, since it does not tell
  one user's page from another's;
- the answer to a request with `Range` (but see [`slice`](#files-in-slices)), `Cache-Control:
  no-store`, `If-Match`, `If-Unmodified-Since` or a body, and an upgraded connection;
- an event stream, a body larger than `maxObject`, except in slices, and a body that was cut short
  or that ends where the connection does, since a cut in it cannot be seen;
- a response whose `Vary` names a field that holds the client's address, such as `X-Forwarded-For`,
  since there would be a copy for each client.

A stored 200 answers `HEAD`, a request with `If-None-Match` or `If-Modified-Since`, and a `Range`.
**A `Range` that finds nothing stored is forwarded as it came, and its answer stores nothing**, so a
file that is only ever asked for in ranges is never stored, unless the step has a
[`slice`](#files-in-slices). A client's `Cache-Control: no-cache` or `max-age` changes nothing.

A successful request with another method than `GET`, `HEAD`, `OPTIONS` and `TRACE`, through any
`proxy` step of any site, also in an [error route](#error-routes), removes what is stored for its
URL. So does one that an origin got and never answered, or whose client left before the answer, or
whose body turned out too large on the way, since the origin may have acted on it. **The URL is the
one the origin gets**, however the host in it is written (`A.test`, `a.test.` or `a.test:80`). A
`POST` through a step that rewrites the path, or that sends another `Host`, leaves what is stored
under the path or the `Host` the client used. What changed without such a request is removed with
[`upstreamer purge`](#removing-what-is-stored).

A cache in memory starts empty after a restart, and after a reload with another `size`. One on disk
starts empty after a reload with another `path`. Both outlive an
[upgrade](#upgrading-without-a-restart-linux).

### What a stored response answers

A request gets a stored response when it agrees with the one that stored it on all of:

- the step: its `to`, `headers`, `tlsSkipVerify` and `clientAddressHeaders`, and of `cache` its
  `by`, `ttl`, `staleWhileRevalidate`, `staleIfError` and `slice`, by value, so a reload that changes one of
  these starts the step empty;
- the scheme and the `Host` the client used, port included, and the request-target and `Host` as the
  origin gets them, query included, byte for byte;
- what `headers` of the step and the `requestHeaders` and [`forwardAuth`](#forward-auth) steps
  before it write into the request. When a value of `requestHeaders` holds only the client's address
  and constant text, the template is compared, not the address;
- the values of `by`. In a step with `by`, a request field that `by` reads, or a `when` or a `set`
  before the step, also counts when it is spelled with other signs than `-`, such as `X_Lang` for
  `X-Lang`;
- the request fields that the response's `Vary` names. One spelled with other signs counts too,
  together with its name, since some origins read `X_Lang` as `X-Lang` and others ignore it.
  `Accept-Encoding` is first reduced to which of `br`, `zstd` and `gzip` it accepts, so browsers
  that write it differently share a copy. A response with a `Content-Encoding` varies on it, whether
  it says so or not;
- the fields that origins build URLs from and that browsers do not send: `X-Forwarded-Port`,
  `X-Forwarded-Prefix`, `X-Forwarded-Scheme`, `X-Forwarded-Ssl`, `X-Forwarded-Server`,
  `X-Original-URL`, `X-Rewrite-URL`, `X-Original-Host`, `X-Host` and `X-HTTP-Method-Override`. They
  count when spelled with other signs than `-` too, as in `X_Forwarded_Port`.

**Nothing else of the request is compared.** An origin that reads a request field and does not name
it in `Vary` lets one client choose what the others get. When a page puts `X-Theme` into its links,
whoever asks first sets the links for all. For each such field, make the origin name it in `Vary`,
take it out of the request with `requestHeaders = { X-Theme = false }`, or compare its value too
with `by = ["{header.X-Theme}"]`. The same goes for a cookie that an origin reads while it gives the
page a lifetime. The client's address is left out of the comparison, so an origin whose pages differ
by address needs `by = ["{remote_host}"]`, or no cache.

### Waiting, stale responses and failures

When several requests want one missing response, one asks the origin and the others wait for the
response it stores. They wait 5 seconds at most and then ask for themselves, so an origin that
stalls, or **a client that reads slowly, can hold others up for at most 5 seconds**. A request with
a cookie, to a page that only `ttl` could cover, waits until the origin has answered the one before
it and then asks for itself. When a response turns out not to be storable, requests for that URL
stop waiting for each other for the next two minutes.

Requests for a stored response that has to be validated at each use (`no-cache`, `max-age=0`) do not
wait for each other either. Each asks the origin whether it still holds, up to 16 at a time, and the
rest are forwarded as they came.

Within `staleWhileRevalidate` a stale response is served at once, and one request in the background
asks the origin whether it still holds. A worker has at most 64 of these at a time. Past that the
stale response is served and a later request asks. Within `staleIfError` a stale response is served
when the origin cannot be reached or answers 500, 502, 503 or 504. Without one to serve, the failure
goes through the [error routes](#error-routes) like any other. `stale-while-revalidate` and
`stale-if-error` from the origin come before the two keys, and `must-revalidate`, `proxy-revalidate`
or `no-cache` turn both off. An `s-maxage` from the origin turns the two keys off.

A hit runs the same steps as any request: it takes from a `limit`, `headers` edits it and `encode`
compresses it for its client. What is stored is the response as the origin sent it. `cache` is not
allowed inside an error route.

**What `encode` makes of a stored body is stored too**, once for each coding that clients ask for. A
body up to 64 KiB is compressed for the first client that takes that coding. A longer one is
compressed in the background, and until that is done each response is compressed as it is sent. Such
a copy takes room in `size` and counts as an object in the metrics. It is good for as long as the
body it was made of. A response that the origin confirms keeps its copies. Those of one that was
replaced or removed are never served again and are evicted in their turn.

When the memory is full, the oldest responses are evicted, except those that were used since they
were stored. The memory of a response that a client is still reading is not given to others, so
**enough very slow downloads at once keep new responses from being stored until they end**. What is
stored goes on being served, and `upstreamer_cache_no_room_total` counts the responses that found no
room.

`size` bounds the stored responses with their heads. The index comes on top, with about 220 bytes
for each response. With redirects and other very small responses, that can take memory to about
twice `size`.

### Files in slices

Videos, disk images and other large files are read in ranges and are larger than `maxObject`, so the
rules above do not store them. With `slice` a step asks the origin for that much of a file at a time
and stores each slice by itself:

```toml
[sites.routes.proxy]
to = "http://127.0.0.1:9000"
cache = { slice = "4MiB" }
```

A request gets the slices that are stored from the cache, and the origin is asked for the others
that it needs, one after the other. A player that skips to the middle of a film loads only the
slices there. A slice is asked for once, however many clients want it, and is stored whole even if a
client needs ten bytes of it. A file may have any length. One that fits in a single slice is stored
like any other response.

**The origin has to know ranges and give the file a strong `ETag`**, as object stores and web
servers do for files. The `ETag` says that two slices are of the same file. A longer file without
one, or whose ranges come back without their length, is forwarded as if there was no `slice`, and
stored if it fits into `maxObject`. Every other rule holds for the file as a whole: how long it is
fresh, `Vary`, and what a client's cookie does. When the file is no longer fresh, one check with the
origin renews all its slices.

**A file that changes while a client downloads it from here is cut**, since the bytes of two
versions do not make a file. The client sees a connection that ended early, and its next request
gets the new version. Origins behind one `to` that give the same file different `ETag`s look like a
file that changes all the time. When a response is cut within two minutes of the file being stored,
requests for the file are forwarded as they came for the next two minutes. nginx makes the `ETag` of
a file from its time and length, so copy files to such origins with their times.

Each missing slice costs the client a round trip to the origin, so pick a size that takes the origin
much longer to send than to answer. 1 MiB to 8 MiB suits most files.

The access log and the metrics count one request, whatever the number of slices, with the time the
origin took to answer for the first. `cache` is `miss` when that one was missing. A slice counts as
an object in `upstreamer_cache_objects`, and so in what `upstreamer purge --all` says it removed. A
purge of the URL counts one response. Its slices are never served again and are evicted in their
turn.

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

**Give the URL that a visitor sees**: the scheme, the host, the port if there is one, then the path
and the query byte for byte as the browser sends them, so `/caf%C3%A9` and not `/café`. A URL
without a scheme stands for http and https. A `*` as the last character matches every URL that
starts with what is before it. Quote such a URL, or the shell may expand it to file names. A `*`
anywhere else is an error. The command removes every copy of a page, with all the variants of its
`Vary` and of `by`, whichever step stored it.

When a `rewrite` or `stripPrefix` step changes the path, name the address that the visitor asked
for, or that host with the path that the origin gets. **Addresses that are rewritten to one path
share a copy, and only the address whose request stored it finds it.** To be sure, name the origin's
path, as in `upstreamer purge https://example.com/index.php`.

Once the command has returned, no new request is answered with what it removed. A response that was
on its way from the origin at that moment still goes to the clients that wait for it, and is not
stored. Copies in browsers and in other caches in front stay.

The command talks to the proxy over the [reload socket](#reloading-and-knowing-that-it-worked), so
the proxy has to run with `--reload-socket`. Only the proxy's own user and root can purge, and no
request over the network can. The default path is `/run/upstreamer/reload`, where the NixOS module
and the unit in the readme have the socket. `--reload-socket PATH` names another. On NixOS the
program is `/etc/upstreamer/upstreamer`.

`--all` also counts the compressed copies that `encode` stored, and each slice of a file. The
command exits 0 even when there was nothing to remove, 1 when the running config has no cache, 2
when a URL is not valid, and 3 when no proxy answers at the socket or the one there is too old to
purge. During a reload or an upgrade it waits up to 75 s for the end of it, and the process that
serves then does the work.

### Keeping responses on disk

With `path` the bodies are files. The cache can then be much larger than the memory, and it survives
a restart, a reload and an [upgrade](#upgrading-without-a-restart-linux). A whole config:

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

upstreamer creates the directory if it is missing, for the user it runs as and nobody else. The
bodies are in it as the origin sent them or compressed. After a stop the heads and the keys are in
it too, with the values that `by` and the config's own headers put into them.

In a systemd unit with `DynamicUser` or `ProtectSystem`, `CacheDirectory=upstreamer` with
`CacheDirectoryMode=0700` gives the service `/var/cache/upstreamer` for itself. Without the mode
everyone may read it, and whoever can read the file `lock` there can hold it, which leaves the proxy
without its cache. On NixOS the module sets both for any `path` under `/var/cache/`.

**Let nobody else write to the directory**, or they choose what is served. For a service with a
dynamic user, a directory elsewhere needs a group of its own and mode `0770`, and the unit needs
that group in `SupplementaryGroups`. When another user owns the files or could have written to them,
the cache starts empty and logs why. The same happens when the dynamic user has another number than
before.

**What takes memory** is each response's key and head, which `memory` bounds, and 220 bytes of index
beside them. At a kilobyte for both, the default of 64 MiB holds some 60,000 responses. When it is
full, the oldest go, however much room the disk has, so give a cache of many small responses more
`memory`. On top of that, each worker keeps up to 8 MiB of the small bodies (up to 64 KiB) that it
has read, and up to 64 MiB (or an 8th of `size`) of bodies wait in memory for the disk. The system's
file cache keeps bodies that are asked for often in memory that nothing else needs.

A body over 16 MiB (or an 8th of `size`) is not stored when the origin does not give its length, and
neither is a compressed copy as long as that. A body that arrives faster than the disk takes it is
not stored either, and `upstreamer_cache_no_room_total` counts it. Requests that wait for a response
which the disk is slow to take ask the origin after a tenth of a second.

**Every file stays open** while its responses are stored. Short bodies share files. A long one has a
file of its own, from 16 MiB on, or from a 256th of `size` if that is less. In a cache under 256 MiB
the bound is 1 MiB, and in one under 128 MiB it is a 128th of `size`, but at least 256 KiB. The
cache has at most half as many files as the process may have open (`process_max_fds`), and evicts
the oldest for the next one. The other half is for connections.

**One process at a time uses the directory.** Another upstreamer with the same `path` serves without
a cache until the first one ends. Every upstreamer serves without a cache for the moments it takes
to open it at the start.

- **A restart** keeps the cache. The stop takes up to 3 seconds more than `timeouts.shutdown` to
  write what is not on the disk yet, and the rest is lost.
- **A crash, a kill or a power cut** empties it, since only a stop records what the files hold.
- **An upgrade** hands the cache to the new process. A `POST` that the old process still answers
  removes the page from the new one's cache within a fraction of a second. A second upgrade or a
  stop while the old process still drains leaves an empty cache. A cache in memory is [handed over
  another way](#the-cache-in-memory-at-an-upgrade).
- **A reload** keeps it while `path` stays. Another `size` applies at once, another `memory` at the
  next restart. A reload with another `path`, or without a cached step, deletes the files at the old
  one. When `path` changes over a restart or an upgrade instead, the files stay, so delete them by
  hand.

**What changes while no upstreamer with this cache runs is not seen.** A `POST` that reaches the
origin another way, or through an upstreamer started without the cache, leaves the page stored.

**To empty the cache**, run [`upstreamer purge --all`](#removing-what-is-stored). What is purged
does not come back after a restart or an upgrade. The files stay until their room is needed. To have
that room back, stop upstreamer, delete the directory and start it again.

A purge while upstreamer still opens its cache works, but cannot say how many responses there were.
If upstreamer is stopped before it has opened the cache, purge again after the start.

If the directory is deleted while upstreamer runs, what is stored is still served, and small
responses are still added to the last file. Once that file is full, no other is made until the next
start, and that start finds no cache.

When the file system is full, the cache does not grow for a minute and evicts for what is new. A
disk error loses the responses it hits and does not stop the proxy. Errors are logged at most once a
minute and counted in `upstreamer_cache_disk_errors_total`. A body that is not in memory is read by
the worker that serves it, as a static file is, so a disk that hangs holds up the requests of that
worker.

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
| `to` | required | the URL that is asked, `http` or `https`, with a path and a query as the auth server wants them |
| `copyHeaders` | `[]` | the fields of a 2xx answer that the request goes on with: a list of names, or `{ "name in the request" = "name in the answer" }` |
| `user` | none | the field of the answer that the [access log](#accesslog) has as `user` |
| `timeout` | `10s` | how long to wait for a connection, then for the answer, then for the end of its body. The request waits for the body of a 2xx answer, and of a refusal under `denied = "errors"`. A refusal that goes to the client is bounded like the body of any response |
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
`firstOf`, the first step whose `when` holds decides. Here scripts need a key, everyone else a
login, and the local network nothing:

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
| `X-Forwarded-Uri` | the path and the query, before any `rewrite` or `stripPrefix`. The path is decoded, resolved and encoded again, as the origin will read it. One that origins read in [several ways](#what-the-origin-may-believe) goes as the client sent it |
| `X-Forwarded-For`, `X-Real-IP` | the client's address, as [`proxy`](#proxying-balancing-and-health) writes them |

The client's own values of those fields, of any `X-Forwarded-*` or `X-Original-*` field and of
`X-Rewrite-URL` are left out, and so are `Expect`, `Range`, the `If-*` and the `Content-*` fields.
The auth server does not get the request's body. A client that waits to be told to send it
(`Expect: 100-continue`) is told once the request goes on.

`headers` come last. Behind something that ends TLS and speaks plain HTTP to upstreamer, such as
cloudflared or a load balancer, write the scheme there, or Authelia refuses every request:
`headers = { X-Forwarded-Proto = "https" }`.

### What the origin may believe

- **No client can send the fields that a `copyHeaders` or a `userHeader` of the config writes.**
  Every request to every site loses them before its first step, even where no step checks it. That
  covers every spelling that a server may take for one, such as `Remote_User` and `remote.user`. A
  request's trailers are dropped for the same reason.
- `Authorization` is the exception, since the step needs the client's. A `forwardAuth` that copies
  it replaces it on a pass, or removes it when the answer has none. A `basicAuth` removes it on a
  pass unless it has `forwardAuthorization`. On a site with a `basicAuth` it is gone before any
  error route runs, whatever failed.
- A field that the answer lacks is absent from the request, whatever an earlier step wrote.
- When a request is refused, what earlier steps wrote about its user is gone before an error route
  runs.
- **An origin must not be reachable around upstreamer.** Whoever can connect to it can send it any
  field.

On a site with an auth step, steps compare the path that origins act on. A path that origins read in
too many ways is answered 400 before any step. That is a path with a segment `.` or `..`, encoded or
not, a `\`, a control byte, bytes that are not UTF-8 once decoded (`%FF`), or an encoded `/`, `?` or
`#` after a `;`.

Origins read four more things in one of two ways. `%2F` is a slash or a part of a name, a `;` ends
the name or is a part of it, and `%3F` and `%23` end the path or are a part of a name. So
`/public%2Fadmin` is a page under `/public/` for one origin and a page of its own for another. For
such a path, `path` and `pathRegex` compare every reading, and the strictest one wins:

- A step whose `when` holds for **all** readings runs, and one whose `when` holds for none does not.
  The rest of this list is about a step that only **some** match.
- A `limit`, an `error`, a `respond`, a `redirect` and an auth step that writes nothing (a
  `forwardAuth` without `copyHeaders`, a `basicAuth` with `forwardAuthorization` and without
  `userHeader`) run. With them the request gets to no origin, or only after a check.
- Any other step that answers is passed over, and so are `headers` and `encode`, which change only
  the response.
- Everything else is answered 400: `set`, `requestHeaders`, `rewrite`, `stripPrefix`, `tryFiles`,
  `maxBody` and any other auth step, since later steps may go by what they write; a block with a
  step in it that is not passed over; and any step of a `firstOf` that does not answer the request.

So with `/public/*` open and an auth step for everything after it, `/public%2Fadmin` is checked.

The origin and the auth server get such a path as the client sent it. Everything else in the config
has the first reading, with a slash for `%2F` and without what follows `;`, `%3F` or `%23`. That is
`{path}`, `files`, `rewrite`, `tryFiles` and `stripPrefix`. A static file with one of those
characters in its name cannot be reached there.

**Only `path` and `pathRegex` guard a path.** A `value` or a `file` that reads the path compares one
spelling. `{uri}` has the client's own, where `/%61dmin` is not `/admin`. `{path}` and a `{re.N}` of
a `pathRegex` have the first reading only. A variable or a field that was set from one of these has
that one spelling too. `path` ignores case and `pathRegex` does not, so begin the regex with `(?i)`
for an origin that ignores case.

Some origins take the path from a field and not from the request itself. On a site with an auth
step, a client's `X-Original-URL` and `X-Rewrite-URL`, in any spelling, are dropped before the first
step. A `requestHeaders` can write them. No other field like them is dropped, so an origin behind a
check on paths or methods must not take either from `X-HTTP-Method-Override` or the like.

This holds for an origin that decodes a path once. **An origin that decodes it twice, or that
ignores dots and spaces at the end of a name as Windows does, finds pages that the steps did not
see.** For such an origin, guard the whole site and not some of its paths.

Do the same for `files` on a volume that ignores case, as those of macOS do. Steps ignore the case
of the ASCII letters only, and such a volume ignores more. `/ſecret` with a long s opens `secret`,
and the Kelvin sign is a `k`.

An error route runs for the path of the refused request, without a check. With `proxy` it asks the
origin for that page. With `files` on the same root it answers with the very file that the step
guards, as soon as the auth server is down. Give it a page that is nobody's secret, with a `rewrite`
first or with `respond`.

A site with a wildcard host or `*` tells the auth server whatever host the client names, so an auth
server whose rules go by host must refuse the ones it does not know. A host with a character that
host names do not have, such as a comma, is answered 400.

### What the client gets

With `denied = "pass"` the auth server's answer is the response: a redirect to the login, a form, a
401 with its challenge. With `denied = "errors"` its status goes through the error routes, which
know nothing else of the answer. The client still gets its `Set-Cookie` fields, and its
`WWW-Authenticate` when the final status is 401. A redirect goes to the client with either.

**Without an answer nobody gets through.** An auth server that cannot be reached, breaks off or
sends an answer that is not valid is a 502, and one that is late a 504, through the error routes. No
setting lets requests pass then.

A 2xx answer may set cookies, to renew a session for example. They go to the client with whatever
the request is answered with. That response then says `Cache-Control: private, no-store`, so that no
cache on the way keeps one user's cookie for another.

A check runs for every request, hits of the [response cache](#response-cache) included. The cache
compares the fields that a step writes, so users share a page only when those fields are the same.
An origin that tells users apart by anything else, such as a cookie of its own, has to say so with
`Vary` or `private`, as without the step.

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

**oauth2-proxy** answers only 401, so an error route sends the browser to its sign-in page. Run it
with `--reverse-proxy --set-xauthrequest --trusted-proxy-ip=127.0.0.1/32`:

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

**Tinyauth** needs `TINYAUTH_APPURL` with the URL of its login, which has a site of its own like
Authelia's, and `TINYAUTH_AUTH_TRUSTEDPROXIES` with upstreamer's address:

```toml
routes = [
  { forwardAuth = { to = "http://127.0.0.1:3000/api/auth/traefik", copyHeaders = ["Remote-User", "Remote-Groups", "Remote-Email", "Remote-Name", "Remote-Sub"], user = "Remote-User" } },
  { proxy = "http://127.0.0.1:8080" },
]
```

An app that wants the user under a name of its own gets it with a map, as Grafana does:
`copyHeaders = { "X-WEBAUTH-USER" = "Remote-User" }`.

The step does not:

- send the auth server the client's method as its own, or the body,
- choose which of the client's fields the auth server gets, beyond removing one with `headers`,
- remember an answer for the next request,
- verify the auth server with a private CA, or show it a client certificate,
- do NTLM or Negotiate, which authenticate a connection and not a request.

## Basic auth

A `basicAuth` step lets a request go on when it has the name and the password of one of the step's
users (HTTP Basic authentication, RFC 7617). Browsers ask for them in a window of their own, and
`curl` takes them with `-u`. This is [`examples/basic-auth.toml`](../examples/basic-auth.toml), a
whole config:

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
| `usersFile` | | instead of `users`, the absolute path of a file with a `name:hash` line for each user, as `htpasswd` writes it. Empty lines and those that start with `#` are ignored |
| `realm` | `"restricted"` | what the password is for. Some browsers show it. They may send a password that was right wherever the host asks with the same realm |
| `userHeader` | none | the request field that tells the origin the user's name |
| `forwardAuthorization` | `false` | leave the `Authorization` field, with the password, in the request to the origin |

One of `users` and `usersFile` is required, and `users` has at least one. The file is read at the
start and at each reload. A file that is missing or has a wrong line fails the config, and the error
has the line's number and the user's name. A file without users is a warning, and nobody passes.
`upstreamer check` only warns of a file that it cannot read, since a config is often checked where
the secrets are not. In a config from the NixOS module, use `usersFile`, because everyone on the
host can read the store. The service has to be able to read the file, by a group of its own for
example.

As with [`forwardAuth`](#forward-auth), the step guards what comes after it, `when` picks the
requests it is for (`path = ["/admin", "/admin/*"]`), it is not allowed in an error route, and all
of [what the origin may believe](#what-the-origin-may-believe) holds. No client can send the field
that `userHeader` names, to any site. To let either of two steps decide, put both into a `firstOf`.
Of two in a row, the second finds no password, unless the first has `forwardAuthorization`.

**The origin of an open route on the same host gets the password too.** Once a browser has the
password, it sends it unasked with every request beside or below the path that wanted it, and the
step removes it only from the requests that it checks. To keep it from such an origin, remove it
with `requestHeaders = { Authorization = false }` on that route, or give the origin another host.

Each name may appear once. A name has no `:`, no space at its start or end, and no invisible
character, such as a zero-width space or a no-break one. It does not start with `$` and has at most
one, so that a hash in the wrong place is not shown in a message. A byte order mark at the start of
the file is ignored.

### Passwords

A hash is one of bcrypt (`$2y$`, `$2b$` or `$2a$`, with a cost of 4 to 15) or argon2id
(`$argon2id$`, with at most 256 MiB and 10 passes). Anything else is an error, a password that is
not hashed included. Each of up to four threads takes the memory that an argon2id hash asks for
while it works.

```console
$ htpasswd -nBC 12 alice
$ read -rs password && printf %s "$password" | argon2 "$(openssl rand -hex 16)" -id -m 16 -t 3 -e
```

The first prints a line for `usersFile`, and `htpasswd -BC 12 /etc/upstreamer/users alice` writes it
into the file, in the place of the one that alice had. Without `-B`, `htpasswd` makes a hash of
another kind, which is refused. Give the cost, because the default of 5 is little work for someone
who got hold of the hash. bcrypt reads only the first 72 bytes of a password, so a longer one is
always refused with a bcrypt hash.

Give all users of a step hashes of one kind and one cost. A name that nobody has takes the time of
one of them, so where they differ, the time of an answer tells something about who is a user.

**A weak password is guessed, whatever the hash.** The hash protects the passwords from someone who
steals the file. The `limit` step slows down someone who tries them one by one over the network, but
10 a second are still 800,000 a day, from each address they have. Use passwords from a generator.
For what must not be lost, use a login with a second factor, behind `forwardAuth`. Without TLS,
everyone on the way reads the password.

### What the client gets

A request without a password, or with a wrong one, gets a 401 through the site's [error
routes](#error-routes). It has the challenge that makes a browser ask,
`WWW-Authenticate: Basic realm="app", charset="UTF-8"`, unless an error route changes the status. A
name nobody has is answered like a wrong password, after the same work if all hashes of the step
[cost the same](#passwords). More than one `Authorization` field, one of another scheme, or one that
is not written as RFC 7617 says gets the same answer without the work. Names and passwords are
compared byte by byte.

Passwords are hashed on up to four threads of their own, half as many as there are CPUs, so no other
request waits. A correct login is remembered, so only the first request of a user costs a hash, and
requests that come with it share that one. It is forgotten when a reload changes or removes the
user's hash, when upstreamer restarts, and when 1024 others were used since. Wrong logins are not
remembered.

At most 8 logins of one network (`{remote_net}`) and 256 in all wait for a thread. The next one gets
a 503 with `Retry-After: 1`, through the error routes. So a flood of wrong passwords from many
networks can keep a user from logging in, but does nothing to those who have. A login gets the same
503 when there is no memory for its argon2id hash, and the log says so, once a minute at most.

The [access log](#accesslog) has the name of a user as `user`, even when the password was wrong. A
name that is not a user's is not logged, as people type passwords into the wrong field. Passwords,
hashes and `Authorization` are in no log and in no error message.

### Taking access away

Take the user out of `users` or the file, or change the hash, and reload. From then on the old login
gets a 401, on open connections too. A request that was let through before goes on until it ends,
and so does a tunnel (a WebSocket). A restart cuts those, after `timeouts.shutdown`.

**A reload that is refused takes nothing away.** With one wrong line in the file, even another
user's, the running config stays, with all of its users. `upstreamer reload` and `systemctl reload`
fail then, and a log line that starts with `reload rejected:` has the file and the line. Access has
ended when the log says `serving generation` after the reload.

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

A client gets exactly its rate, however many connections it opens and whichever worker serves
them. Two keys that land on the same bucket and share a 24-bit fingerprint share it, about 5 in
10 million new keys. Buckets survive a reload when the step's site, position, key and size are
unchanged, and are lost on restart. Limits are not shared between proxy instances.

`check` warns about a constant-key `limit` with no `when` (on the step or a block around it)
that comes before a `metrics` step of the same site. Every scrape would take a token from the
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
  limit ends the request. The connection to the origin closes, so the origin sees a body cut
  short, and the client gets 413, or the origin's answer if that had already come.

An HTTP/1.1 connection closes after the 413 unless what is left of the body is short enough to
skip. HTTP/2 and HTTP/3 connections go on. A request with too large a body is not retried, does
not count towards `health.passive`, and is in no upstream metric.

## Metrics

A `metrics` step answers with the Prometheus text exposition (format 0.0.4). The endpoint is an
ordinary site, so put it on a loopback listener, or guard it with a `when`.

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
| `upstreamer_forward_connections_open` | gauge | `forward` |
| `upstreamer_forward_connections_total` | counter | `forward`, `result` (`connected`, `failed`) |
| `upstreamer_forward_bytes_total` | counter | `forward`, `to` (`origin`, `client`) |
| `upstreamer_forward_lost_datagrams_total` | counter | `forward` |
| `upstreamer_tls_handshakes_total` | counter | `listener`, `result` (`full`, `resumed`, `failed`) |
| `upstreamer_discovery_endpoints`, `upstreamer_discovery_synced` | gauge | `source` |
| `upstreamer_config_generation` | gauge | |
| `upstreamer_config_reloads_total` | counter | `result` (`ok`, `rejected`) |
| `upstreamer_build_info` | gauge | `version`, `features` |
| `process_cpu_seconds_total`, `process_resident_memory_bytes`, `process_open_fds`, `process_max_fds`, `process_start_time_seconds`, `process_threads` | | the standard process metrics. `process_max_fds` is the hard limit of the process. upstreamer raises the soft one to it when it starts |

The `route` label is the nearest enclosing step with a `name`. Unnamed steps share `route=""`,
so name the steps whose traffic you want apart. The config bounds the number of series: sites x
named routes x status classes, origins named in the config, limits, listeners and forwards. Origins
discovered at run time count under their source, never one series per pod. Counts lag by up to
a second, and survive reloads. `upstreamer check` prints the number of series the config
produces.

## Kubernetes

```toml
[[sites.routes]]
name = "web"
proxy.to.kubernetes = { namespace = "shop", service = "web", port = "http" }
proxy.balance = "p2c"
proxy.health.active = { path = "/readyz", interval = "5s" }
```

`proxy.to.kubernetes` makes the ready endpoints of a Service the members of the pool, by pod
IP, so requests go to pods directly and connections are pooled per worker. It needs a build
with the `kubernetes` cargo feature. The program of a release has it, and so has the flake's
`packages.<system>.kubernetes`. Another build fails `check` and says so.

| key | meaning |
|---|---|
| `namespace` | required |
| `service` or `selector` | exactly one: a Service name, or a label selector (`app=shop`) matching Services whose endpoints are merged into one pool |
| `port` | required, the EndpointSlice port by name or by number |
| `scheme` | `http` (default) or `https` |
| `serverName` | the SNI and certificate name for `https` members, as pod IPs have none of their own |

The client lists the EndpointSlices, then watches them from that version on, and lists them
again when the server forgets it. It authenticates with the pod's service account when the
process runs in a cluster, or with a kubeconfig that holds a bearer token or a client certificate.
`$KUBECONFIG` comes first, then the service account, then `~/.kube/config`. `exec` and OIDC plugins are not supported. When the API server is
unreachable the last known endpoints keep serving. Before the first list a discovered pool
answers 503. [`docs/kubernetes-rbac.yaml`](kubernetes-rbac.yaml) holds the permissions it
needs, `get`, `list` and `watch` on `endpointslices` in each namespace a source names, and
nothing else.

## Trusted proxies

```toml
trustedProxies = { from = ["cloudflare", "10.0.0.0/8"], header = "CF-Connecting-IP" }
```

Behind a CDN or a load balancer the TCP peer is the proxy in front, not the client. `from`
lists the peers that are trusted: CIDR ranges, and `cloudflare` for Cloudflare's published
ranges. `header` is the request header that carries the client's address: `CF-Connecting-IP`,
`X-Real-IP`, or `X-Forwarded-For` (its rightmost address that is not itself a trusted proxy).

For a request from a trusted peer, the address in the header becomes the client's address.
`{remote_host}` and `{remote_net}`, the access log, and the keys of `limit` and
`balance.hash` all use it, and the `X-Forwarded-For` sent upstream continues the chain that the
peer sent. A request from any other peer keeps the peer's address, and its header is ignored.
The peer stays available as `{peer_host}`. See [trusted-proxies.md](trusted-proxies.md).

## Certificates

A TLS site's certificate comes from files (`tls.cert` and `tls.key`) or from upstreamer itself.
Tools such as certbot, lego and the NixOS ACME module write the files, and a reload reads them
again. To have upstreamer get the certificate:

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

The process runs an ACME client (RFC 8555). It creates an account, orders a certificate for the
site's hosts, answers the challenge, and renews at two thirds of the certificate's lifetime
with some jitter, backing off after a failure. Until the first issuance finishes, clients get a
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

TOML is another syntax for the same schema, with tables for objects and arrays for arrays.
`upstreamer check` reports the same diagnostics for a TOML file as for the JSON of the same
config, plus the line and column of the value they name.

- TOML has no `null`. Write `false` to remove a header.
- An offset date-time is a time: `after = 2026-12-01T00:00:00Z`. A date or time without an
  offset is an error.
- TOML is strict about types: `burst = "5"` is a string where a number is wanted.
- When one table has several mistakes, TOML reports the key that sorts first and JSON the first
  in the file.
- YAML is not supported.

`upstreamer convert <file>` prints a JSON file as TOML, or a TOML file as JSON. It converts
syntax only. `null` becomes `false` in a header map and is left out anywhere else.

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

`check` compiles the config exactly as `run` does, but opens no socket and no certificate or
static root. It reads the includes, so those files must exist. On success it prints what the
config holds and what its features cost:

```text
ok: 3 sites, 14 steps, 3 pools (7 origins, 2 probed), 2 limits (265 KiB), metrics on (212 series)
```

Warnings (an unreachable step, a variable read before it is set, an unguarded public metrics
endpoint) go to stderr and do not fail the check. `--expect-tcp` and `--expect-udp` compare the
ports a firewall opens with the ports the config listens on. The NixOS module checks its firewall
with them.

| exit code | meaning |
|---|---|
| 0 | success |
| 1 | invalid config: diagnostics on stderr, one per line, `file:/json/pointer: site/step: message (line L, column C)` |
| 2 | usage error |
| 3 | runtime failure (a port cannot be bound, a file cannot be read) |

For `reload` and `purge`, 1 means that the running proxy did not do it, and 3 that it could not
be asked ([`reload`](#reloading-and-knowing-that-it-worked),
[`purge`](#removing-what-is-stored)).

## Running it

`upstreamer run` serves until SIGTERM or SIGINT, then drains for at most `timeouts.shutdown`
and exits once the last response is delivered. On HTTP/3 that is when the client has
acknowledged it, and a client that sends nothing for 3 seconds is not waited for.

A reload reads the config and every certificate file again. A request in flight finishes under
the config it started with, and connections are not dropped. Health, rate-limit buckets of an
unchanged step, and metric counts continue across a reload.

### Reloading, and knowing that it worked

There are two ways to ask for a reload:

- `SIGHUP` reloads and tells its sender nothing. The outcome is in the log and, under systemd,
  in the unit's status.
- `upstreamer reload --reload-socket PATH` asks the proxy that runs with the same
  `--reload-socket PATH`, waits until the reload is done, prints the proxy's status line and
  exits 0. When the proxy kept what it was serving, it prints why on stderr and exits 1:

  ```text
  $ upstreamer reload --reload-socket /run/upstreamer/reload
  upstreamer: reload failed, still serving generation 4: /etc/upstreamer/config.json: key must be a string (line 1, column 3)
  ```

  It exits 3 when no proxy answers at the path, or not within 75 s.

The proxy creates the Unix socket for its own user alone (mode 0600). The socket takes two
requests, a reload and a [purge](#removing-what-is-stored) of the response cache. A socket file
left by a proxy that is gone is replaced at the next start.

These outcomes fail a reload, and leave the running generation serving:

- The config cannot be read, parsed or compiled. `upstreamer check` reports the same
  diagnostics beforehand.
- The program file was replaced and the new program [does not take
  over](#upgrading-without-a-restart-linux).

These do not. The proxy serves the new config without the part named, and the status line that
`reload` prints and the log say which:

- A certificate or key file is missing, unreadable or mismatched. Its names keep the
  certificate they had, or get a self-signed one.
- An access log file cannot be opened. Its lines are dropped until a reload opens it.
- The address of a new listener cannot be bound. The other listeners serve.

### Upgrading without a restart (Linux)

A reload also looks at the program file. When the file at the path the proxy was started from
is no longer the file it runs (another device or inode), the proxy starts that file and hands
it the listening sockets, instead of reloading. The new process reads the config, takes the
sockets with whatever is queued on them, and becomes the service's main process. The old one
finishes its requests in flight for at most `timeouts.shutdown` and exits. No connection is
refused and no request fails:

- A request on an HTTP/1.1 connection kept from before the upgrade is answered by the old
  process, with `Connection: close`. A connection that stays idle is closed after half of
  `timeouts.shutdown`.
- A tunnel on an HTTP/1.1 connection (a WebSocket, or any other upgrade answered 101) moves to
  the new process when its origin is reached without TLS (`http://`). The client and the origin
  keep their connections, and a client on TLS keeps its session, with no new handshake. Its
  request is logged and counted once, by the process the tunnel ends in, with the bytes and the
  duration of the whole tunnel. The access log line goes to the file of the same path if the
  new config still logs there, and the metrics go to the same site, route and origin. The new
  process also counts the tunnel as a connection of its listener.
- A connection of a [forward](#forwards) moves in the same way, with the bytes that are on
  their way in it. The new process passes it on under the forward it has at the same address.
  Without one the connection stays, like a tunnel that cannot move.
- A tunnel that cannot move runs on in the old process and is cut at the deadline, as at a
  stop. That is a tunnel to an `https://` origin, one whose listener the new config no longer
  has, one with a side that has closed, and every tunnel when either program is of a version
  that moves none.
- An HTTP/2 or HTTP/3 connection gets GOAWAY and its open streams finish. An HTTP/2 request
  that the client sends just as the GOAWAY of an idle connection goes out is above the GOAWAY's
  last stream id. It was not processed, and the client may send it again (RFC 9113, section
  8.7). Browsers, curl, Go and httpx do. Rust's `h2` (under hyper and reqwest) reports it to
  the application instead.
- On HTTP/3 the old process keeps the UDP sockets until its last QUIC connection has ended, and
  the new one answers QUIC from then on. A QUIC handshake begun in between is not answered
  until then. The client's retransmission completes it, about a second later with common
  clients, and a client that races TCP uses HTTP/2 meanwhile.

So to upgrade the proxy, replace the binary at its path (a rename over it, or a changed link)
and run `systemctl reload upstreamer`. On NixOS a switch to a new package does exactly that.
The program is started with the arguments and the environment of the running one, inside the
same unit. Anything of the unit itself (its user and groups, its sandbox, its environment)
changes only at a restart.

The reload fails when the new program cannot be started, exits, rejects the config, cannot sync
a discovery source within 10 s, is not ready within 30 s, or is gone when the proxy hands over
to it. The new program is then stopped before it takes a connection. The running process keeps
serving, and `upstreamer reload` and the unit's status say
`reload failed, still serving generation N: cannot hand over to <path>: <reason>`. Every later
reload tries again while the file at the path is still another one, so a reload for a renewed
certificate or a rotated log fails too until the program is replaced by one that runs.

The new process takes over the sockets, the tunnels, the response cache and the TLS session
ticket keys, so a session of the old process resumes on the new one. The rest of what a reload
keeps starts fresh. Rate-limit buckets start full, origins start in rotation with no failures
counted and no probe results, upstream connections are opened anew, and the metric counters
restart from zero (`process_start_time_seconds` changes with them, as at a restart). Discovered
origins are looked up again, and the new process takes over only once every discovery source
has synced.

The old program describes the handover in a versioned document. A new program that cannot read
that version refuses it, which fails the reload as above. `systemctl restart` upgrades then,
with the gap of a restart.

A moving tunnel's TLS keys pass from the old process to the new one over a socket pair that
only the two of them hold. They are never written to a file or logged.

At an upgrade `upstreamer reload` is the new program too, and asks the old one in the highest
version of the reload protocol that both speak. When they share none, `reload` asks nothing and
says so. Run by systemd as a unit's `ExecReload=`, it then exits 0, and systemd sends the
SIGHUP of `Type=notify-reload` itself. The reload happens, and only the unit's status says
whether it failed. Run by anything else, `reload` exits 3.

On other systems than Linux, a reload always reloads the config.

Two upgrades in a row are fine. When the second comes while the first process still has QUIC
connections, the last process answers QUIC once all before it have ended theirs.

#### The cache in memory at an upgrade

The new process serves at once, with an empty cache, and the old one sends it the stored responses
in the background, the oldest first. A gigabyte takes a second or two. Until a response has arrived,
a request for it goes to the origin. The old process gives its memory back as it sends, so the two
together need little more than one cache. It stores nothing more itself, and its last requests find
nothing stored.

- **What changes meanwhile holds.** A `POST` that either process answers, one that the old process
  has to cut at its shutdown deadline, and an [`upstreamer purge`](#removing-what-is-stored) all
  remove the page from the new one's cache, and what still arrives does not bring it back. Nor does
  an earlier response replace a page that the origin has answered the new process for.
- **A file in [slices](#files-in-slices)** goes along with those of its slices that are stored. The
  new process asks the origin for the others.
- **The compressed copies** that `encode` stored stay behind. The new process compresses a page
  again for the first client that takes it so.
- **Another `cache.size`** in the new config is fine. With a smaller one the oldest responses make
  way, and those that are too large for it are left out.
- **A cache that moves** between memory and disk, or to another `cache.path`, starts empty. One that
  moved from memory to disk still hears what the old process changes, and is not kept if the new
  process stops while the old one runs. One that moved to memory or to another `cache.path` does not
  hear it, so a page that the old process changes stays in it as it was until it expires.
- **The old process stays until everything is sent**, even with no connections left. It sends for 60
  seconds at most, and what is left then is lost. A new process that takes nothing for 5 seconds
  gets no more of it, and only hears what changes once it goes on. The old process never waits for
  the new one before it answers a request.
- **If the old process is killed**, the new one's cache is emptied, since nobody knows what the old
  one's last requests changed. The same happens when it has to exit before it has told everything.
- **A second upgrade** while the first process still drains hands on what the second one has by
  then. The second process stays until the first has ended, and passes on what that one changes.
- **A reload with another `cache.size`** before the old process has ended starts an empty cache, as
  it does at any time. Nothing more arrives, but what the old process changes still holds.
- **Between versions that store responses in another form** the cache starts empty, and the log says
  so. It also starts empty when one of the two is of a version that hands no cache over, and then
  the log says nothing.

### Restarts and crashes under systemd

With `FileDescriptorStoreMax=` in its unit, the proxy keeps its listening sockets in systemd's
file descriptor store. systemd holds them while the unit restarts (`systemctl restart`, or a
restart after a crash with `Restart=`) and passes them to the next process. A connection made
while no process runs waits for the next one instead of being refused. It can wait as long as
the stop takes, since requests in flight get `timeouts.shutdown` to finish before the next
process starts. A restart still closes the connections kept open from before it, which an
upgrade does not.

`systemctl stop` releases the store and with it the ports. A listener a reload removes leaves
the store too.

[The README](../README.md#without-nix) has a unit for a host without NixOS. Its `DynamicUser`
must be able to read `/etc/upstreamer/config.toml` and the certificates, and may write
`/var/lib/upstreamer`, the place for `acme.stateDirectory`. Without `DynamicUser`, give the
service a user that can do both. Binding ports 80 and 443 needs `CAP_NET_BIND_SERVICE`.

`ExecReload=` makes `systemctl reload upstreamer` fail when the reload did. systemd runs the
command, the proxy tells systemd that it reloads and when it is done (`RELOADING=1`, `READY=1`,
and `MAINPID=` when another process took over), and the command's exit status decides the
reload job. The unit stays active either way. Everything that reloads through systemd gets that
result, such as a deploy, a certificate renewal hook or logrotate's `postrotate`.

With `Type=notify-reload` and no `ExecReload=`, systemd sends SIGHUP and waits for the same
notifications, and a reload that failed counts as done. Keep the type with the command, because
it lets systemd reload a proxy the command cannot ask. systemd 259 and later run the command
first and signal only a proxy that did not report a reload meanwhile. Earlier ones signal as
they start the command, so the proxy reloads twice, and the command's result still decides.

A unit that takes no notifications, of `Type=simple` or without a `Type`, reloads its config on
SIGHUP but cannot be upgraded by it, because systemd would stop the service as the old process
exits. There a reload that finds another program fails and says so, and the running process
serves on until `systemctl restart`.

The reload must fit in `TimeoutStartSec` (90 s by default). The 30 s a new program gets and the
75 s the command waits both do. The upgrade expects the default `NotifyAccess=main` and
`KillMode=control-group`.

On NixOS, the module generates the README's unit, hardened. A switch fails when its reload
does, while the proxy that ran before serves on. `switch-to-configuration` then names
`upstreamer.service` among the failed units and exits non-zero. The module's certificate
renewals fail the same way. The module's options write this config for you: [the
README](../README.md#nixos) shows the common ones, and `services.upstreamer.settings` takes any
top-level key of this page.
