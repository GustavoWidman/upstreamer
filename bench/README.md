# Proxy benchmark harness

Measures upstreamer against the popular reverse proxies on one Linux host, with
every tool pinned by the flake. It decides performance claims, so each run
records whether the proxy, the load generator or the origin limited it, whether
every request succeeded and reached the origin, and whether the host disturbed
it.

Run it on Linux only, never on macOS: the x86_64 bench VM with the `fleet` and
`wide` profiles, or a 2-vCPU aarch64 host (the fleet's own hardware) with the
`pair` profile. wrk2 does not build on aarch64, so only closed-loop runs work
there.

## Commands

All commands run through the flake app; `just bench <args>` is the same thing.
Results go to `--out` (default `$BENCH_OUT`, else `./bench-results`).

| Command | What it does |
|---|---|
| `nix run .#bench -- run --mode both` | Full matrix: every scenario, every server that supports it, `fleet` and `wide` profiles, 5 interleaved repetitions, closed loop, then open loop at rates derived from the closed loop. Writes `summary-<label>.md` and `.json`. |
| `nix run .#bench -- run --scenarios h1,h2-tls --servers nginx,haproxy --profiles fleet` | A subset. `--servers` takes `all`, `competitors` or a list. |
| `nix run .#bench -- refresh --scenarios h1 --mode both` | Re-measures the competitors (label `baseline`) and rewrites `summary-baseline.json`, the stored medians `quick` compares against. |
| `nix run .#bench -- quick --upstreamer-src ~/wt/u1 --against bench-results/summary-baseline.json --scenarios h1 --profiles fleet` | Builds upstreamer from that tree, runs only upstreamer (5 reps), prints its median and range next to the best stored competitor, with the margin and whether the ranges are disjoint. |
| `nix run .#bench -- profile --server upstreamer --scenario h1 --profile fleet` | Runs the scenario under `perf record` on the proxy's processes and writes `flamegraph.svg` and `stacks.folded` under `profiles/`. Profiled runs never enter the results. |
| `nix run .#bench -- serve --server caddy [--scenarios features] [--hold]` | Starts the origin and one server and probes every scenario it supports, restarting the server for each feature scenario's config. A cache scenario prints the origin's requests in each pass over objects the server has not seen: `1, 0` says it stored the response and answered the next request itself. Use it when writing a config. |
| `nix run .#bench -- report [--label baseline]` | Re-summarizes the stored JSONL. |
| `nix run .#bench -- tuning` | Every server's version, settings applied, sources and n/a reasons. |
| `nix run .#bench -- run --paths lan,inet --scenarios h1-tls,h3` | The same matrix over emulated network paths (see [Network paths](#network-paths)), one after the other. |
| `nix run .#bench -- netcheck` | Builds each emulated path and checks that it does what it claims: see [netcheck](#netcheck). |
| `nix run .#bench -- client --servers upstreamer,nginx --paths lan,inet --ladder 1000x6` | Replays a browser-shaped trace open loop with bench/client and climbs the offered rate until a server stops sustaining it: see [Open-loop client](#open-loop-client). |
| `nix run .#bench -- calibrate --profile fleet` | Measures bench/client's own ceiling against its sink on each mix cell and writes the cell's ladder to `bench/ladders.json`: see [Mix cells](#mix-cells). |
| `nix run .#bench -- mix --profile fleet` | Every server climbs every mix cell's ladder, three interleaved repetitions. |
| `nix run .#bench -- full --plan` | The whole benchmark in one command: see [The full run](#the-full-run). `--plan` prints the runs and their time; `--deadline 06:30` starts nothing that could end later. |
| `nix run .#bench -- report --label full --markdown docs/benchmarks.md --charts docs/img` | Writes the benchmarks page and the readme's charts from a run's results. |

`--scenarios` takes a comma list of scenarios and of these groups: `all`,
`features` (the feature scenarios and `h1-hdr`, their keyed reference), `cache`
(the cache scenarios), `origin-h2` (those with HTTP/2 to the origin),
`origin-tls` (those with [HTTPS to the origin](#https-to-the-origin)), `forward`
(the [TCP and UDP forwards](#tcp-and-udp-forwards)) and `core` (the scenarios in
none of the others).

Useful options: `--reps`, `--warmup` (s, default 3), `--duration` (s, default
10), `--label`, `--quiet-wait` (s to wait for a quiet host before each run,
default 3600, `0` skips), `--retries` (default 2), `--upstreamer-src` (default
the current directory), `--upstreamer-bin` (run that binary instead of
building one), `--rates FILE` (open-loop rates as `{profile: {scenario:
req/s}}`), `--paths` (network path profiles, default `loopback`).

## Topology

The proxy, the origin and the load generator share one host, on disjoint vCPU
sets, pinned with `taskset`. Each role runs in its own transient systemd user
scope, so CPU seconds and peak memory come from its cgroup and cover every
process and thread it spawns. A server can set an affinity of its own. Once it
answers, the harness reads which CPUs its threads may run on and fails the run
when one is not the role's.

| Profile | proxy | origin | load generator | spare (client-heavy scenarios) |
|---|---|---|---|---|
| `fleet` | 2-3 | 4-6 | 7-10 | 11-12 |
| `wide` | 2-4 | 5-7 | 8-11 | 12-14 |
| `single` | 2 | 4-6 | 7-10 | 11-12 (sensitivity check only) |
| `pair` | 1 | 0 | 0 | none (2-vCPU hosts) |

`fleet` mirrors the 2-core production hosts.

`wide` is 3 proxy vCPUs because the bench VM's 16 vCPUs share a power-limited
8-core mobile CPU. At 8 busy vCPUs a pinned spin loop runs at 0.68 of its
single-vCPU speed and the whole VM delivers about 5.5 single-vCPU equivalents.
Measured with nginx on `h1`, 3 proxy vCPUs gave 76k req/s with no steal on the
proxy and 20% idle left on the origin. 4 gave 87k, but with 10% steal on the
proxy's vCPUs and the origin under 10% idle, so the number measured the host. 6
and 8 fell to 72k and 74k.

`pair` is for a host with 2 vCPUs. Every server runs one worker on vCPU 1, and
the origin, the load generator and the harness itself share vCPU 0. Its
`loadgen_saturated` and `origin_saturated` flags both read vCPU 0, so they say
that the client side, not the proxy, set the number. `direct` on `h1` gives the
client side's own ceiling. The quiet gate and the `foreign_load` limit of `pair`
are 0.2 cores, since 1.5 foreign cores would be most of the host.

`custom:p=2-3:o=4-6:l=7-8` builds an ad-hoc layout for harness checks.

Each host has its own layout, picked by hostname (`MACHINES` in
`harness/topology.py`); a host without one gets the bench VM's table above.
`bench full` refuses a machine that a layout does not fit: a CPU that is not
online, a proxy thread that shares its core with another role, or a CPU on a
governor other than performance.

`desktop-nixos` is a bare-metal Intel i9-13900K: P-cores are CPUs 0-15 as SMT
sibling pairs (0,1), (2,3), ..., E-cores are CPUs 16-31. `setup-host.sh` sets every
CPU to the performance governor and leaves turbo on.

| Profile | proxy | origin | load generator |
|---|---|---|---|
| `fleet` | 2, 4 | 10-15 | 16-31 |
| `wide` | 2, 4, 6, 8 | 10-15 | 16-31 |
| `single` | 2 | 10-15 | 16-31 |

The proxy runs one thread per P-core and the sibling (3, 5, 7, 9) stays idle, so
it never shares a core. P-core 0 (CPUs 0, 1) is left to the harness, which is
started there with `taskset -c 0,1`. The origin has three whole P-cores and the
load generator every E-core, with no spare set.

Measured on this layout, direct-to-origin `h1` reaches 811k req/s with the
origin saturated, against 451k for the best proxy in `wide`. In `static-h2`,
h2load takes 4.46M req/s from upstreamer in `wide` with 23% of the E-cores idle.
Two `wide` cells reach the client side's ceiling, and the report flags each of
them. In `tls-handshake`, oha saturates the E-cores against lighttpd. In
`h2-tls`, the origin saturates under upstreamer at 691k req/s.

`bench-epyc-7443p` is a rented server with one AMD EPYC 7443P: 24 cores in
four groups of six (0-5, 6-11, 12-17, 18-23), each with an L3 cache of its own,
and CPU n+24 is the SMT sibling of CPU n.

| Profile | proxy | origin | load generator | harness |
|---|---|---|---|---|
| `fleet` | 6, 7 | 1-5, 25-29 | 12-23, 36-47 | 0, 24 |
| `wide` | 6-9 | 1-5, 25-29 | 12-23, 36-47 | 0, 24 |
| `single` | 6 | 1-5, 25-29 | 12-23, 36-47 | 0, 24 |

`bench-epyc-7313p` is the same with one AMD EPYC 7313P: 16 cores in four groups
of four (0-3, 4-7, 8-11, 12-15), and CPU n+16 is the SMT sibling of CPU n.

| Profile | proxy | origin | load generator | harness |
|---|---|---|---|---|
| `fleet` | 4, 5 | 1-3, 17-19 | 8-15, 24-31 | 0, 16 |
| `wide` | 4-7 | 1-3, 17-19 | 8-15, 24-31 | 0, 16 |
| `single` | 4 | 1-3, 17-19 | 8-15, 24-31 | 0, 16 |

On both the proxy runs one thread per core. The siblings of its cores and the
rest of its group stay idle, so no other role uses its L3 cache.

The origin (`bench/origin`) is a small server for HTTP/1.1 and cleartext
HTTP/2: one thread per vCPU, each with its own `SO_REUSEPORT` listener per
address. It answers on two addresses (ports 18080 and 18081), the second for the
scenarios that balance over two origins, and over TLS on a third (port 18443).

A connection that opens with the HTTP/2 preface is served as HTTP/2. A proxy
that multiplexes holds two or three of them, and the kernel may give them all to
one listener, so each goes to the thread that serves the fewest. A thread
answers 627,000 requests a second for 1 KiB on eight such connections (h2load on
lab). The origin trusts the proxies: it reads the method and the path of a
request and ignores what a server open to the world would refuse.

- `GET /bytes/<n>` returns n bytes.
- `GET /cache/<id>/<n>` returns n bytes with `Cache-Control: public,
  max-age=3600`, `Date` and a strong ETag made of the id and the size.
- `GET /page/<id>/<n>` returns n bytes of HTML that compress as a web page does,
  with the same headers.
- `/echo` takes the upgrade to a WebSocket and returns every message as it came.
  Each counts as a request.
- Request bodies (Content-Length or chunked) are read and discarded.
- `/__stats` reports request and byte counters, with the requests each address
  took and those over HTTP/2, the most connections open at once since the last
  reading, and each thread's CPU time. The harness reads it around every measured
  window.

### A new machine

`bench/setup-host.sh` turns a freshly installed Ubuntu 24.04 server into a bench
host. It sets the hostname that picks the layout, masks every timer and the
services that wake up on their own, loads the modules the network paths need,
lets unprivileged users make namespaces, allows UDP buffers of 4 MiB, sets every
CPU to the performance governor with turbo on, moves interrupts to the harness's
core, makes the user `bench` and installs nix:

    ssh root@HOST 'bash -s' -- bench-epyc-7443p < bench/setup-host.sh
    ssh bench@HOST
    git clone https://github.com/GustavoWidman/upstreamer && cd upstreamer
    nix run .#bench -- full --plan

A machine of another kind first needs its layout in `MACHINES`, with a name of
its own. A ladder counts only on the machine it was measured on, so the first
`full` on a new one starts with a calibration.

## Network paths

`--paths` picks the network between the load generator, the proxy and the
origin. The default, `loopback`, puts every role on 127.0.0.1 in the host's own
namespaces. Every other path puts each role in a network namespace of its own
and joins them with two veth links:

    client [edge] ---- [edge] proxy [back] ---- [back] origin
           10.71.0.2          10.71.0.1  10.72.0.1      10.72.0.2

| Path | MTU | Round trip | Loss each way | Source |
|---|---|---|---|---|
| `loopback` | 65,536 | 0 | 0 | |
| `lan` | 1,500 | 0 | 0 | Cloudflare 2025: path MTU 1,500 at the median and p90 |
| `inet` | 1,500 | 40 ms | 0 | Facebook IMC 2019: median MinRTT under 39 ms; Google QUIC 2017: 0% retransmissions at the median |
| `inet-tail` | 1,500 | 80 ms | 0.2% | Facebook IMC 2019: p80 MinRTT under 78 ms; FCC Measuring Broadband America 2023: at peak hours at least 85% of every ISP's panelists lose under 0.4% of a round trip's probes |
| `custom:rtt=20:loss=1:mtu=1500` | as given | as given | as given | for harness checks |

There is no mobile path, since no recent published split between fixed and
mobile round trips was found.

The edge link stands for the path from users to the proxy and carries the path's
MTU, delay and loss. The backend link stands for origins in containers behind a
bridge on the proxy's host and carries the MTU alone. The proxy's namespace
forwards between the two, so `direct` crosses the same edge link. A path changes
nothing in a server's config except the addresses it listens on, proxies to and
trusts.

The client's namespace sets `net.ipv4.tcp_tw_reuse=1`, so a local port whose
connection closed more than a second ago takes a new one. Linux does this on
loopback by default and not on other links. oha connects from one address, so in
`tls-handshake` a server that lets the client close first (nginx, lighttpd,
sozu) would leave it without free ports after two or three seconds. The proxy's
and the origin's namespaces keep the kernel's defaults.

`inet-tail`'s loss is what a light flow loses, drawn for each packet on its own
(Bernoulli). The FCC's panel measures it by echoing about 2,000 small UDP
packets an hour from each home, and under 0.4% over a round trip at p80 is under
0.2% each way. A TCP retransmission rate is a different number. Google's QUIC
paper (SIGCOMM 2017) reports 2% at p80, but from video playbacks, bulk flows
that fill a bottleneck's buffer and lose their own packets. The emulated path
has no bottleneck. Losing 2% of every flow's packets would hold each TCP flow
near 1 Mbit/s at 80 ms, the Mathis limit, whatever the server, and 23% of the
mix's responses would lose a packet. At 0.2%, 4.3% do. Google's web traffic
agrees with the lower figure (Flach et al., SIGCOMM 2013): its average
retransmission rate was 2.5%, yet only 6.1% of HTTP replies saw any loss.

Delay and loss come from netem on both ends of the edge link, half the round
trip each way. netem draws loss once per packet it is handed, and a GSO packet
stands for up to 64 wire packets. So netem sits under a tbf whose bucket holds
one full-size frame. tbf cuts every GSO packet into MTU-sized frames before
netem sees it, and its 1 Tbit/s rate never shapes. Loss then falls on wire
packets whatever a server batches. A path without delay or loss has no qdisc,
and GSO packets cross the veth whole, as a NIC with TSO and GRO delivers them.

A qdisc is one lock, and every CPU that sends waits for it, the proxy's behind
the load generator's too. With one qdisc on each end of the link, `direct` ended
at 54,000 requests/s over HTTP/2 on `inet` on the bench host while a third of
the load generator's CPU time was idle. Each end therefore has 16 transmit
queues with a tbf and a netem of their own under `mq`, and a flow keeps to one
of them by its hash.

No root is needed. A holder process (`harness/netns.py`) creates a user
namespace that maps the invoking user to its root, the three network namespaces,
and a nested user namespace that maps the user to itself. `ip` and `tc` run as
root of the first. Each server, origin and load generator joins its role's
network namespace and then the nested user namespace just before it executes, so
it runs under the user's own uid with no capability. The systemd user scope, the
`taskset` pinning and the cgroup accounting are those of a loopback run.

The host must provide what an unprivileged namespace cannot load itself: the
`veth` module, and `sch_tbf` and `sch_netem` for paths with delay or loss. The
harness asks the kernel for each before a path starts and stops with the names
of those it lacks. It never changes host settings, so a kernel that forbids
unprivileged user namespaces, or their network administration (Ubuntu's
`kernel.apparmor_restrict_unprivileged_userns`), stops it with that reason.

Each run reads the edge qdiscs' and links' counters and the host's input backlog
drops around its measured window and keeps them in the record under `network`. A
drop that the path's loss does not explain makes the run invalid
(`netem_overdrop` and `packet_drops` in [Flags](#flags)).

On `loopback` and `lan` a packet is received where it was sent, in softirq on
the sender's CPU, since no NIC interrupt exists to spread the work.

A path with delay or loss hands each packet over later, on whichever CPU runs
the edge qdisc at that moment, and veth queues it for that same CPU to receive.
Two packets of one flow handed over by two CPUs race, and the later one can win.
At 8,000 HTTP/2 requests/s over `inet` on the bench host, 4% of the packets the
client received were TCP segments ahead of an earlier one. QUIC takes a packet
that three others overtook for lost and halves its rate. So both ends of the
edge link use receive packet steering: every flow's packets go to one of the
load generator's CPUs, picked by the flow's hash, and none overtakes another.
The proxy's CPUs then do not receive for the client.

Writing a device's `rps_cpus` needs CAP_NET_ADMIN in the initial user namespace
(`store_rps_map` in `net/core/net-sysfs.c`), but the root of a network namespace
may write its `net.core.rps_default_mask`, which every device created afterwards
takes. The harness sets it in the client's and the proxy's namespaces before it
creates the edge link, and clears it before the backend link. That needs Linux
6.3 with `CONFIG_RPS`. A run on a path with delay and no loss in which more than
one packet in 10,000 still arrived out of order carries the note `reordered`.

### netcheck

`bench netcheck [--paths lan,custom:rtt=20:loss=1] [--profile fleet]
[--server upstreamer]` builds each path, starts the origin and the server as
`run` does, and checks:

- every process of the proxy's and the origin's scopes is in its role's
  network namespace, under the invoking uid, with no capability, on its role's
  CPUs;
- TCP connects from the client take the path's round trip (within 1 ms plus
  10%), and the kernel reports the path MTU and segments of MTU - 52 (IPv4 and
  TCP headers and the timestamp option);
- 32 responses of 1 MiB over HTTP/1.1 and TLS, then over HTTP/3, cross the edge
  link in frames of at most MTU + 14 bytes, counting each GSO segment as the
  frame a NIC would send; the server's TCP fills full-size frames, and none of
  its datagrams needs IP fragmentation;
- netem dropped the configured share in each direction, within four standard
  deviations either way, and nothing else dropped a packet;
- the proxy's and the origin's cgroups were charged CPU time and the proxy's
  peak memory, and the load generator's rusage CPU time.

It prints one line per check, writes `netcheck.json` to its session directory
and exits 1 if any check failed. The `vm-bench-net` NixOS test
(`nix/tests/bench-net.nix`) runs it as an unprivileged user, through the
`bench-net` package: the harness with upstreamer's load generators, the origin,
iproute2, nginx and h2o.

## Open-loop client

`bench client` drives `bench/client`, a load generator that behaves like
browsers. Users arrive as a Poisson process. Each opens one connection, sends a
page's worth of requests on it and leaves; some come back later and resume their
TLS session. On the namespaced paths each connection takes one of 250 source
addresses on the edge link (10.71.0.3 to 10.71.0.252). On `loopback` every
connection comes from 127.0.0.1.

### The trace

`bench-client trace --protocol h1|h2|h3 --rate R --duration S --ramp S --seed N
[--inputs F] --out T` draws every session up front, from a seed, so a run can be
inspected, repeated and replayed against each server unchanged. `bench-client
inputs` prints the default inputs, `bench/client/inputs.json`, whose `notes`
give each source in full:

| Input | Default | Source |
|---|---|---|
| `types` | html, js, css, image, font: shares 3, 22, 8, 20 and 4 of 57 requests; per-response size quantiles p10 to p90; a Pareto tail index per type | Web Almanac 2025, Page Weight, desktop home pages: request counts (Figure 14.33's data), response sizes (Figure 14.10's data), tails fitted to bytes per page over requests per page (Figure 14.6) |
| `requests_per_connection` | per protocol: a share of one request, then a Pareto tail with `alpha`, capped at `max`; HTTP/3 uses HTTP/2's, since none is published for it | Cloudflare 2025 and Facebook IMC 2019: HTTP/1.1 mean 3, median 1; HTTP/2 mean 8, median 1, p90 10 |
| `cookie_bytes` | p50 161, p95 681 bytes per user, capped at 4 KiB | Paul Calvano's 2020 HTTP Archive analysis |
| `returning_share`, `return_gap_s` | 0.4 of sessions belong to a user whose first session started at least 1 s earlier | Cloudflare 2017: about 40% of HTTPS connections resume |
| `source_addresses` | 250 client addresses | |
| `slow_readers` | share 0 (off); when on, a share of sessions reads at a drawn rate | |

A quantile list draws by interpolating between its points on a log scale, with
a Pareto tail above the last point, up to the input's cap. The tail's index is
the input's `tail_alpha`, or the one its last two points imply. Each attribute
draws from a stream of its own, so changing one input leaves the others' draws
as they were.

The request mix stands for the median desktop home page of HTTP Archive's July
2025 crawl, as the Web Almanac's Page Weight chapter and the data sheets behind
its figures publish it:

| Type | Requests per page | Share | Response size p10 / p25 / p50 / p75 / p90 (KiB) | Bytes per page | Mean (fitted) | Tail index |
|---|---:|---:|---|---:|---:|---:|
| html | 3 | 5.3% | 0 / 0 / 0.19 / 3.77 / 30.0 | 22 KB | 7.3 KiB | 2.41 |
| css | 8 | 14.0% | 0.24 / 0.64 / 1.73 / 6.89 / 25.4 | 82 KB | 10.3 KiB | 1.56 |
| font | 4 | 7.0% | 8.59 / 15.0 / 22.5 / 47.0 / 78.4 | 139 KB | 34.8 KiB | 3.67 |
| js | 22 | 38.6% | 0.43 / 1.20 / 4.70 / 21.9 / 84.6 | 697 KB | 31.7 KiB | 1.60 |
| image | 20 | 35.1% | 0.04 / 0.64 / 7.90 / 48.1 / 183 | 1,058 KB | 52.9 KiB | 2.38 |
| mix | 57 | | | 1,998 KB | 35.1 KiB | |

- The page makes 80 requests. The other 23 (JSON, video, audio, XML, text,
  WebAssembly and unclassified) have no type in the mix, so the shares are the
  five counts over 57. Video is the heaviest type left out.
- The size quantiles are per response (`respSize` by type, the data behind
  Figure 14.10). The chapter's own HTML and CSS size figures are per-page
  totals. Their CSS median, 83 KB, is the median page's 82 KB of CSS.
- The tables stop at p90. A tail through the last two points (index 0.44 to
  1.79) made the mean response 110 KiB, three times the page's own 2,862 KB over
  80 requests. Each tail is fitted instead so that its type's mean, with the 4
  MiB cap, matches the page's bytes of that type over its requests of that type.
  That ratio of medians stands in for the mean, which the chapter does not
  publish. The mix's mean is 35.1 KiB against 35.8 KB for the whole page, and a
  test in `trace.rs` holds each type and the mix within 10%.
- Facebook IMC 2019 reports over 50% of responses under 6 KB; 52% of the mix's
  are under 6,000 bytes.

The trace is JSON Lines. The first line is a header: `format`
(`bench-client-trace/1`), `protocol`, `seed`, `rate`, `duration_s`, `ramp_s`
(the seconds over which arrivals rise evenly from none to the rate),
`path_template`, the `inputs` it was drawn from and a `summary` (sessions,
requests, returning and slow sessions, users, response bytes, the histogram of
requests per connection with its mean against the expected one, and requests per
type). Every other line is one session in start order:

    {"t_us":1834512,"user":417,"returning":true,"src":38,"cookie":161,"read_bps":null,
     "requests":[{"type":"html","bytes":30441,"id":5120},{"type":"js","bytes":22110,"id":5121}]}

`t_us` is the intended start, `src` the source address's index in the pool,
`cookie` the length of the user's cookie header, `read_bps` a slow reader's rate
(null reads at full speed). Each request becomes `GET /bytes/<bytes>?u=<id>`,
and `id` is unique in the trace, so the origin's log can be matched against the
trace.

### The replay

`bench-client replay --trace T --target ADDR:PORT --cpus 4,5 --sources
10.71.0.3-252 --out R.json` sends the trace open loop. Each session starts at
its `t_us` whatever happened to the ones before it. Latency counts from the
instant a request was due. A server that falls behind therefore has the wait in
its latency, and a client that lags makes a server look slower, never faster.

- One thread per CPU, each pinned with its own single-threaded runtime. A user's
  sessions always land on the same thread, which keeps its session tickets.
- HTTP/1.1 over TLS and HTTP/2 use BoringSSL (`boring`) and `h2`; HTTP/3 uses
  quiche on the same BoringSSL. HTTP/1.1 sends a connection's requests one after
  another. HTTP/2 and HTTP/3 send the first alone, as a page's document, then
  the rest at once, up to the server's stream limit.
- Headers are Chrome 131's for each resource type (user-agent, accept,
  `sec-fetch-*`, `sec-ch-ua`, referer, accept-encoding, priority on HTTP/2 and
  HTTP/3), and the user's cookie, the same in each of their sessions.
- A returning user offers the ticket its last connection received, over TCP
  and over QUIC, and sends no early data.
- Each connection binds its session's source address, so the server sees many
  clients instead of one.
- A QUIC connection lets the server have no more on the way than its socket can
  hold, as TCP's receive window does. The paths have no bottleneck, so a fast
  server's slow start fills whatever it is granted. Chrome's windows (15 MiB for
  a connection, 6 MiB for a stream) would overflow any buffer an unprivileged
  process can have, and the run would measure how each server recovers from
  losses the client made. The socket asks for 4 MiB, or gets the host's
  `net.core.rmem_max` if that is less. The windows are three eighths of what
  Linux accounts for it, 3 MiB (`sys::udp_window`), which allows 600 Mbit/s for
  one connection on `inet`. The harness counts what the client's sockets drop
  (`network.udp` in a record, `loadgen_dropped` in [Flags](#flags)).
- Every response's status and body length are checked against the request.

Send lag is how late the client was at each instant the schedule fixes: a
session's start (the scheduler sleeps on a timerfd armed at that absolute time),
each later HTTP/1.1 request (due when its predecessor completed), and the start
of an HTTP/2 or HTTP/3 burst (due when the first response completed). The rest
of a burst follows as fast as the client builds it, one request after another,
as a browser does; that delay is reported apart as `burst_lag_us`. A request the
server's stream limit holds back is in no lag, since that wait is the server's
and its latency already shows it. `wake_lag_us` is how late the scheduler's
timer woke. Start lag well above it means the thread had other work ready; wake
lag itself means the thread was not running.

`loadgen_lagged` notes a send lag p99 over 1 ms (`--lag-limit-us`), or over a
twentieth of the path's round trip where that is more, and fails no run. A send
lag p99 over a twentieth of the latency limit, 50 ms where the limit is 1 s,
fails the run as `loadgen_behind`.

`--stall-us N` lists every poll of a session's tasks that held the thread for N
µs or more, with the step it was in (connect, handshake, read, write, shutdown,
close, the HTTP/2 connection or a stream), the thread's own CPU time and its
context switches over it, and every scheduler wake-up that late. A poll whose
CPU time matches its length was the client computing. One with voluntary
switches waited in a system call. One with neither lost its CPU to interrupt and
softirq work, often run inside its own socket calls. The replay keeps its polls
short: a task yields once its thread has read 128 KiB from its sockets, and
HTTP/2 yields every 16 requests while building a burst.

The result is one JSON object: requests, body bytes and errors by kind (connect,
handshake, protocol, status, size, closed, timeout, overload), full and resumed
handshakes against the returning sessions, connections, the histogram of
completed requests per connection, HDR histograms (percentiles and the
serialised histogram) of request latency, session latency, send lag, session
start lag, wake lag and burst lag, and the client's user and system CPU time and
its voluntary and involuntary context switches in the measured window. The
harness adds each role's CPUs' softirq share and softirqs per second. Only
sessions that start inside the window count, and the result carries what the
trace planned for those same sessions to compare with.

### Runs

`bench client --servers upstreamer,nginx --protocols h1,h2,h3 --paths lan,inet
--profile fleet --rates 500,1000,2000` starts the origin and each server once
per path, then replays a trace for each protocol and rate from the client
namespace on the load generator's CPUs. A trace covers `--warmup` and
`--duration` together, with `--seed` plus the repetition as its seed. It is
drawn once per protocol, rate and seed, into the session's `traces` folder, and
every server replays that file. The client prints a line as its window opens and
closes, and the harness reads every CPU counter at those lines.

A list of rates, or `--ladder START[xSTEPS]` (rates doubling from START), is a
climb that stops at the first rate a server does not sustain. Each run is a line
of the session's `client.jsonl`:

- CPU microseconds per completed request for the client, the proxy and the
  far end, and the client's against the proxy's;
- the flags of [Flags](#flags) where they apply, and `loadgen_lagged`,
  `loadgen_behind`, `loadgen_dropped`, `rate_missed` (too few requests completed
  in the window) and `slo_missed` (request p99 over the limit), with
  `completed_share` and the `ideal_requests` it is a share of, the limit as
  `slo_p99_ms` and the drain the client waited as `drain_s`;
- `work_mismatch` when the requests per connection differ from the trace's,
  when the origin served a different number of requests from those the client
  completed, or, with `--log-targets`, when the targets the origin logged differ
  from the trace's;
- `sustained`: valid, which allows one failed request in 10,000, and neither
  `rate_missed` nor `slo_missed`.

`rate_missed` compares the requests that completed in the window with those that
would complete in it on a server which takes no time, and is set under 95%. On
`lan` and loopback those are the requests offered in the window. A path with
delay sets much of a request's time itself. An HTTP/1.1 session of hundreds of
requests sends one per round trip and outlasts the window by seconds, so the
window holds the end of earlier sessions and not the end of its own. The harness
works out from the trace when every request would complete if only the path took
time (`client.completions`): two round trips to connect over TCP and TLS 1.3 and
one over QUIC, then for each response the round trips of slow start from a
window of ten segments. Against its own sink, on `inet` between 1,000 and 16,000
requests/s, the client completed within 0.1% of that over HTTP/1.1 and within 1%
over HTTP/2.

On a path without loss, what completes after the window does not count, because
an overloaded server slows its own clients down. A session's later requests wait
for the earlier ones, so less is offered, and the latency of what is sent can
stay within its limit while the server does three quarters of the work.

The path's delay and loss also change the limits of a run:

- The drain, how long the client waits for the sessions still open when the
  window closes, lasts `--drain` plus as long as the last session that started
  in the window could take past the window's end. That is 40 round trips, and
  with loss its bytes at half the loss-limited rate (`PathProfile.transfer_s`),
  at most what the trace's largest response, 4 MiB, takes: 1.6 s on `inet`,
  about 20 s on `inet-tail`. A session that still has not finished failed.
- The request p99 may reach 1 s. On a path with delay or loss the limit is twice
  the request p99 the client measures against its own sink at calibration's
  first rung, and never under 1 s, so the path's latency is not charged to the
  server. A climb with no stored limit, as in calibration or `bench client`,
  takes its first rate's p99 in place of the sink's.
- With loss, when a request completes depends on which packets are lost. TCP
  moves a response's bytes at its loss-limited rate, MSS / RTT · 1.22 / √p
  (Mathis), and a packet lost near a response's end waits for a retransmission
  timeout. There `rate_missed` counts the requests of the sessions that started
  in the window, completed by the drain's end, against what the trace planned
  for them.

`--log-targets` has the origin append every target it serves to a file, for
checking; leave it off for measurements. The `vm-bench-client` NixOS test
(`nix/tests/bench-client.nix`) runs `bench client` against upstreamer, nginx
and h2o, over HTTP/1.1, HTTP/2 and HTTP/3, on `lan` and on a path with a 20 ms
round trip, and holds every run to the trace: no error, the origin's targets
exactly the trace's, bytes and requests per connection as planned, returning
users resumed, send lag under its limit.

### The client's ceiling

A rate a server fails to sustain is only the server's limit if the client can
send it. `direct` measures the client alone. It replaces the proxy with
`bench-client sink`, which answers `/bytes/<n>` over HTTP/1.1 and HTTP/2 on TLS
and HTTP/3 on QUIC (the origin speaks cleartext HTTP/1.1 only) in the proxy's
namespace and on its address. The sink encrypts what a proxy would and must not
reach its limit before the client, so it runs on the origin's CPUs and the
proxy's, and on the bench host on the idle siblings of the proxy's too, 14 CPUs
in all. On the bench host, run:

    nix run .#bench -- client --servers direct --paths lan,inet,inet-tail \
      --protocols h1,h2,h3 --profile fleet --ladder 2000x8 --label ceiling

The highest rate each protocol and path sustains with neither
`loadgen_saturated` nor `sink_saturated` is the client's ceiling on that host;
a server run is meaningful up to it.

### What could favour one server

- The client's TLS is BoringSSL, as envoy's is; its HTTP/2 is the `h2` crate, as
  ferron's is. Both speak standard TLS 1.3 and HTTP/2 with servers on other
  libraries.
- BoringSSL offers X25519MLKEM768 first, as Chrome does, and X25519 beside it. A
  server that accepts the hybrid group pays its larger key exchange; one that
  does not picks X25519 without another round trip.
- quiche's QPACK never uses a dynamic table, so HTTP/3 headers travel as
  static-table references and literals for every server.
- accept-encoding advertises gzip, deflate, br and zstd, as Chrome does. No
  server's config enables response compression, so it costs every server the
  same header bytes.
- quiche acknowledges every second ack-eliciting packet or after its 25 ms
  maximum ack delay, QUIC's defaults. A server's own acknowledgement and pacing
  choices show up in HTTP/3 latency.
- The client's QUIC sends requests under BBR, not quiche's default CUBIC. CUBIC
  grows its window only when the last flight filled it, and quiche sends a
  request whole or not at all, so requests of most sizes would leave a gap and
  stay at ten datagrams a round trip. BBR governs the requests alone; a server's
  own congestion control governs its responses.
- TLS certificate verification is off on the client. No server can influence the
  chain checks it skips, and every server pays the same signature.
- On a path with delay, TCP's ACK-clocked sending runs in softirq on the CPU
  that receives each ACK, which is one of the load generator's ([Network
  paths](#network-paths)). The proxy's TCP sends its next segments, through tbf
  and its own netem, in that same softirq. That work is charged to no cgroup, so
  it is missing from the proxy's CPU per request over TCP and not over QUIC,
  whose servers send from their own processes. `usage.<role>.softirq_frac` in
  each record shows how much there was.

## Mix cells

A mix cell is one protocol (HTTP/1.1 over TLS, HTTP/2, HTTP/3) over one path
(`lan`, `inet`, `inet-tail`), replaying the trace of [The trace](#the-trace).
Each cell has a ladder of offered rates, each a third or a half more than the
one before, on the grid of 1000 · 2^k req/s and the midpoints between them
(2000, 3000, 4000, 6000). Every server climbs the same ladder, so the
rungs every server sustains are equal offered loads and compare directly.

`bench calibrate` sets the ladders. For each cell, in each of three repetitions,
it climbs the grid from `--from` (default 1000) with the client against its own
sink (`direct`) until a rate is not sustained. The ladder goes from 2000 to the
highest rate sustained in every repetition. `bench/ladders.json` keeps the
ladders by profile, path and protocol, with the evidence: the session, the
client's version, every climb and what stopped it, and the latency limit
([Runs](#runs)). `floor_p99_ms` is the client's request p99 against its sink at
the first rung (the median over repetitions), and `slo_p99_ms` is the limit,
1,000 on `lan`.

`bench mix` starts each server once per cell and repetition and climbs without
restarting it: 3 s to settle and 8 s measured per rung, stopping after the first
rung not sustained. The rungs are too far apart to tell two close servers from
each other, so the climb is then narrowed down. The server runs at the geometric
middle between the last rate it sustained and the first it did not, and again in
the half that is left, until the two are at most 5.5% apart
(`ladder.RESOLUTION`). That takes three runs from any rung, and the 95% of
`rate_missed` can tell no closer rates apart.

A server that was overloaded keeps the connections and the memory of it, so each
narrowing run has a server started for it. That server first serves 3 s of the
last sustained rate, unmeasured (`client.warm`). On the climb's rungs a server's
pool of origin connections, memory and table of descriptors have grown, and a
cold server fails at rates that a warm one holds.

A server near its limit has two states. With few connections open, an HTTP/1.1
request on `lan` costs upstreamer 33 µs of CPU. With thousands waiting it costs
42 to 52 µs, so the server does not work off the backlog at a rate it otherwise
holds, and a pause of some milliseconds decides a run. The benchmark therefore
causes no such pause itself. The load of a run rises evenly from none to its
rate over the first second (`--ramp` of the trace), and the client, its sink and
the origin allocate a table of 65,536 descriptors before they start their
threads. Linux doubles a full table, and in a process with several threads each
doubling holds up every thread that opens a socket, for 4 to 15 ms on an idle
machine and up to 100 ms on a busy one. Servers with several threads have these
pauses too, on their first way up the ladder.

Repetitions are interleaved and wait for a quiet host, as in [One
run](#one-run). Every start gets network namespaces of its own, so no connection
an earlier server closed holds a port. A climb that `foreign_load`, `steal`,
`packet_drops` or `netem_overdrop` disturbed runs again (`--retries`, default
2); every attempt stays in the session's `mix.jsonl`. A cell without a ladder
makes `mix` refuse and print the `calibrate` command that writes it; `--rates
500,1000` replaces the ladders with explicit rates.

Each run's record is a client run's ([Runs](#runs)) plus the climb, the rung,
which narrowing run it is (0 for a rung), the ladder and the quiet gate's wait.
It holds proxy CPU µs per request, every role's idle and softirq fractions, p50,
p99 and p99.9 per request and per session, errors, the proxy's peak cgroup
memory and PSS over the window, and the network counters.

The report, per cell, takes the last clean climb of each server in each
repetition, and gives medians over repetitions with their range:

- proxy CPU per request and latency at the rungs every server with a capacity
  sustained (equal load);
- capacity: the highest rate each repetition sustained, narrowed down, and the
  median of them, and "< " the first rung for a server that did not sustain its
  first rung. It carries "≥" where the server could do more: at the ladder's
  top, and where the next higher rate failed only because the load client
  reached its own limit;
- peak memory and PSS at every rung each server sustained.

### Controls

`bench mix --servers controls` tests whether the page load numbers mean anything
on a host. It climbs with upstreamer, `upstreamer-copy` (the same binary and
config) and `upstreamer-slowed` (the same, with another process taking 10% of
each of the proxy's CPUs, `harness/burn.py`). The copy must come out at
upstreamer's number and the slowed one about a tenth below. `all` leaves the two
out, `--servers all,controls` runs them in the same rotation as every server,
and the benchmarks page then has a table of what they got.

## The full run

`bench full` runs the whole benchmark and writes the report: netcheck of each
path, calibration of the cells without a ladder, the mix cells, then the
micro-scenarios closed loop on `lan` with three repetitions, the cache scenarios
the same way and the idle scenarios on `lan`. `--micro-paths loopback` runs the
micro-scenarios on loopback instead, for tables comparable with earlier results.
`bench run` keeps its own defaults.

`--plan` prints every run and the estimated time without running anything. On
the `fleet` profile with every server, before calibration:

| step | runs | expected | worst |
|---|---:|---:|---:|
| netcheck | 3 | 0.10 h | 0.10 h |
| calibration | 27 | 2.00 h | 4.81 h |
| mix ladders | 261 | 17.56 h | 39.49 h |
| micro-scenarios, closed loop | 933 | 5.44 h | 5.44 h |
| cache scenarios, closed loop | 276 | 2.38 h | 2.38 h |
| idle scenarios | 159 | 1.77 h | 1.77 h |
| re-queued runs (up to 10%) | | 2.92 h | 5.40 h |
| **total** | 1659 | **32.17 h** | **59.39 h** |

With `--paths lan,inet`, the paths of the benchmarks page, `desktop-nixos` needs
no calibration and the total is 21.24 h, or 30.85 h at worst.

The mix estimate expects a climb to run seven rungs and three narrowing runs,
each with half of the path's longest drain ([Runs](#runs)). The worst case runs
every rung of the ladder and adds the full drain to each.

The whole run takes more than one night, so it accepts a deadline: `--deadline
06:30` (the next time the host clock reads it) or `--deadline 2027-01-10T06:30`
starts no run whose worst case could end after it, and closes the session
cleanly. The same command with the same `--out` and `--label` resumes it: climbs
and runs that finished clean are skipped, the rest run.

On the bench host:

    nix run .#bench -- full --plan
    nix run .#bench -- full --deadline 06:30
    nix run .#bench -- report --label full --markdown docs/benchmarks.md --charts docs/img

`report --charts DIR` draws five figures as SVG bars, each in one file per page
theme: nine of the `lan` micro-scenarios, a panel per scenario
(`benchmarks-light.svg`, `benchmarks-dark.svg`), nine more (`more-light.svg`,
`more-dark.svg`), seven of the cache scenarios (`cache-light.svg`,
`cache-dark.svg`), the forwards (`forwards-light.svg`, `forwards-dark.svg`), and
the highest rate each server sustained in the `lan` and `inet` mix cells
(`page-load-light.svg`, `page-load-dark.svg`).

`report --markdown` writes the benchmarks page: the charts, upstreamer against
the best other server of each test, the machine and versions, and every server's
numbers. `--build TEXT` is what its version table says of upstreamer, `--summary
FILE` builds it from a stored summary JSON, and `--loopback-summary FILE` adds
an earlier loopback run's closed-loop tables as a historical section.

## Scenarios

Each has a name and a version. Bump the version when anything that moves its
numbers changes; the report never mixes versions.

| Scenario | What | Load generator |
|---|---|---|
| `h1` | HTTP/1.1 cleartext, keep-alive, 1 KiB response, 256 connections | wrk / wrk2 |
| `h1-tls` | Same over TLS 1.3 | wrk / wrk2 |
| `h1-tls-10k` | `h1-tls` with 10,000 connections, each with a request in flight all the time | `bench-client load` |
| `h2-tls` | HTTP/2 over TLS 1.3, 32 connections x 8 streams | h2load |
| `h3` | HTTP/3, 32 connections x 8 streams | h2load (ngtcp2) |
| `tls-handshake` | Full TLS 1.3 handshake per request (new connection each time), 64 concurrent | oha (rustls) on load generator plus spare vCPUs |
| `static-h2` | 1 KiB file from the server's own file server over TLS + HTTP/2 | h2load |
| `static-large` | 1 MiB file from the server's own file server over TLS + HTTP/1.1, 32 connections | wrk / wrk2 |
| `large-response` | 1 MiB response over TLS, keep-alive, 32 connections | wrk / wrk2 |
| `large-response-h3` | 1 MiB response over HTTP/3, 32 connections | h2load (ngtcp2) |
| `large-upload` | 1 MiB POST body over TLS, keep-alive, 32 connections | wrk / wrk2 |
| `idle-tls` | 10,000 TLS keep-alive connections, one request each, held idle; proxy memory | `harness.idle_client` |
| `idle-h2` | 10,000 HTTP/2 connections over TLS, one request each, held idle; proxy memory | `bench-client idle` |
| `idle-h3` | 10,000 HTTP/3 connections, one request each, held idle; proxy memory | `bench-client idle` |

`h1-tls-10k` is `h1-tls` with forty times the clients, so its number against that
of `h1-tls` is what a proxy loses with many of them busy at once. The load
generator opens all 10,000 connections and gets an answer on each before the
window starts, so no handshake is in the number. Every connection waits for its
turn, so the mean response time is 10,000 divided by the requests per second, and
the p99 is to be read against that. A proxy that keeps a limited number of idle
connections to the origin would open and close the others all the time: nginx,
caddy and traefik keep 256 elsewhere and 10,000 here. httpd needs a thread for
every request in flight, so here it runs with 15,000. The others have no such
limit.

### Feature scenarios

These scenarios run the load of `h1` (or `h2-tls`) with proxy features on, so a
feature's cost is the ratio of its cell to the plain one. A scenario that sends
a client key reads its cost against `h1-hdr`, which sends the same key header
with no feature on. The proxy parses and forwards that header whether a feature
reads it or not, so against plain `h1` the ratio would charge the feature for
it.

| Scenario | Features |
|---|---|
| `h1-hdr` | none; every request carries `X-Client` as in `h1-limit` (the reference of `h1-lb2-hash` and `h1-limit`) |
| `h1-lb2` | round robin over the origin's two addresses |
| `h1-lb2-least` | fewest requests in flight over the two addresses |
| `h1-lb2-hash` | consistent hash of the `X-Client` header over the two addresses |
| `h1-limit` | a rate limit with one bucket per `X-Client` value, never rejecting |
| `h1-limit-const` | a rate limit with one bucket for every request, never rejecting |
| `h1-metrics` | request metrics on, the endpoint scraped every 5 s during the run |
| `h1-log` | an access log with a line for every request, in each server's own format |
| `h1-all` | round robin over two health-checked addresses, a per-client limit keyed on the address a trusted peer forwards in `X-Forwarded-For`, metrics scraped |
| `gzip` | every response compressed with gzip: one 64 KiB page of HTML from the origin over TLS 1.3, 32 connections, the load of `cache-gzip` |
| `ws` | WebSockets: 256 connections over TLS 1.3, each sends a message of 1 KiB and waits for its echo |
| `idle-ws` | 10,000 WebSockets over TLS 1.3, one message each way, held idle; proxy memory with the kernel's |
| `h2-tls-all` | `h1-all` over HTTP/2 |

wrk sends each request with the next of 1024 client keys (`X-Client: c<k>`, or
`X-Forwarded-For: 10.0.x.y`), from a Lua `request()` that picks one of 1024
requests formatted in `init`. h2load sends fixed headers, so `h2-tls-all` has
one client for the whole run. The limits run at 1,000,000 req/s, per key and for
the single bucket (the most upstreamer accepts), about five times what the host
can drive, so a run measures the bookkeeping and never a refusal (a 429 is an
error). Active health checks probe `GET /bytes/2` every 10 s.

A server takes part only if it has an equivalent of every feature in the
scenario. upstreamer, nginx, haproxy, caddy, envoy and traefik have feature
configs (`servers/*-features*`, filled per scenario by the server's module). A
scenario without features renders each server's usual config byte for byte.

`h1-log` runs on every server, with the usual config plus the lines that turn the
log on. Each writes the format it has by default, so the lines differ in length:
87 bytes in nginx, 299 in upstreamer, 453 in caddy. A server that can collect
lines before it writes them does so. haproxy writes to no file, so its log goes to
standard output, which is one. The file lies in the run's directory and is deleted
after the run. It must hold a line for at least 99.9% of the requests the origin
answered, those in flight at the end aside, or the run fails.

`gzip` is what compressing a page costs when no cache keeps the result. The level
decides that cost, so every server that has a setting for it compresses at 5.
traefik and ferron have no setting and keep their own,
and the table shows the size each server sends. A server that compresses a page as
it arrives makes every response a little different in length, so a response may be
5% off the size of the ones checked before the window; the rest of the checks are
those of [the compressed page](#cache-scenarios). sozu does not compress.

`ws` is the load of `h1-tls` with messages in place of requests, in messages per
second: what a proxy does for a connection once it has passed the upgrade on.
`bench-client load` sends them, one thread per CPU of the load generator, and the
origin's `/echo` returns each. It opens every connection before the window
starts. The client masks a message as RFC 6455 asks, so the echo has other bytes
than what went out, and compares every echo with its message, which carries a
count. The origin counts messages as requests, and both counts must agree. `idle-ws` holds what `idle-tcp` does, a connection to the client and one to the
origin each, so its number has the kernel's memory in it too. httpd keeps a thread for
every WebSocket, so there it runs with enough of them.

Each balanced run must send at least 20% of the requests to each origin
address, and each scrape must answer 200 with a body; otherwise the run is
flagged `work_mismatch`.

### HTTP/2 to the origin

These scenarios are four of the others with HTTP/2 between the proxy and the
origin, without TLS and with prior knowledge, as services that speak gRPC are
reached. The client's side is the same to the last flag, so `h1-origin-h2`
against `h1` is what the origin's protocol changes.

| Scenario | Its pair |
|---|---|
| `h1-origin-h2` | `h1` |
| `h2-tls-origin-h2` | `h2-tls`, HTTP/2 on both sides |
| `large-response-origin-h2` | `large-response` |
| `large-upload-origin-h2` | `large-upload` |

| Server | HTTP/2 to the origin | Requests on one origin connection |
|---|---|---|
| upstreamer | `http2 = true` on the proxy step | many at once |
| nginx | `proxy_http_version 2` | one at a time |
| haproxy | `proto h2` on the server line, `http-reuse always` | many at once |
| caddy | `versions h2c` in the http transport | many at once |
| envoy | `http2_protocol_options` in the cluster | many at once |
| traefik | an `h2c://` server URL | many at once |
| h2o | `proxy.http2.ratio: 100` and `proxy.http2.force-cleartext: ON`. **Experimental** in its documentation | many at once |
| httpd | `mod_proxy_http2` with an `h2c://` target. **Experimental** in its documentation | one at a time |
| ferron | `proxy_http2_only` | one at a time |
| sozu | `http2 = true` on the cluster | those of one client connection |

lighttpd speaks only HTTP/1.1 to its backends. With haproxy's default,
`http-reuse safe`, an origin connection serves one client connection at a time.
On lab that cost it 26% more CPU per request in `h1-origin-h2` and 13% more in
`h2-tls-origin-h2`.

The report has the connections each server held to the origin beside its number.
A run whose requests reached the origin over another protocol than the
scenario's is flagged `work_mismatch`, in every scenario that proxies.

### HTTPS to the origin

These scenarios are two of the others with TLS between the proxy and the origin
too, as where the network between them is not trusted. The client's side is the
same to the last flag, so `h1-tls-origin-tls` against `h1-tls` is what the second
TLS costs.

| Scenario | Its pair |
|---|---|
| `h1-tls-origin-tls` | `h1-tls` |
| `large-response-origin-tls` | `large-response` |

The origin speaks TLS 1.3 with one cipher suite, AES-128-GCM, and one key exchange,
X25519, and HTTP/1.1 only, so every proxy decrypts the same. Its certificate comes
from a CA the harness makes, and every proxy checks it. Some do so only when told to:

| Server | HTTPS to the origin | Checks the certificate by default |
|---|---|---|
| upstreamer | an `https://` target, the CA by `SSL_CERT_FILE` | yes |
| nginx | `proxy_pass https://`, `proxy_ssl_verify on`, `proxy_ssl_trusted_certificate`, `proxy_ssl_name` | no |
| haproxy | `ssl verify required ca-file ... sni ... verifyhost ...` on the server line | yes |
| caddy | `tls_trust_pool` and `tls_server_name` in the http transport | yes |
| envoy | a TLS transport socket on the cluster with a validation context, and TLS 1.3 allowed, which a cluster does not by default | no |
| traefik | an `https://` server URL and `rootCAs` in `serversTransport` | yes |
| h2o | an `https://` target and `proxy.ssl.cafile` | yes |
| httpd | an `https://` target, `SSLProxyEngine on`, `SSLProxyVerify require` | no |
| ferron | an `https://` backend, the CA by `SSL_CERT_FILE` | yes |

The origin has an address and no name that resolves. The certificate is for a name
that some servers take as a setting, and for the address, as an address and as a
name, since httpd and h2o compare the target with the certificate's names alone.
lighttpd and sozu speak no TLS to their backends.

### TCP and UDP forwards

In these scenarios the proxy passes on bytes or datagrams it does not read, as in
front of a database, a DNS server or a game server.

| Scenario | Load | Load generator |
|---|---|---|
| `tcp-small` | 256 connections that stay, 1 KiB per answer | wrk |
| `tcp-large` | 32 connections that stay, 1 MiB per answer | wrk |
| `tcp-connect` | a new connection for each answer of 1 KiB, 64 at a time | bench-forward |
| `udp-small` | 64 clients, one datagram of 64 bytes each way at a time | bench-forward |
| `udp-burst` | 64 clients, 16 datagrams of 64 bytes each way at a time | bench-forward |
| `udp-large` | 64 clients, 16 datagrams of 1,400 bytes each way at a time | bench-forward |
| `udp-download` | 64 clients, each datagram of 64 bytes answered with 43 of 1,400 bytes | bench-forward |
| `udp-clients` | 5,000 new clients a second, one datagram of 64 bytes each way | bench-forward |
| `idle-tcp` | 10,000 connections, one request each, held idle; proxy memory | `harness.idle_client` |
| `idle-udp` | 10,000 clients, one datagram of 64 bytes each way, held idle; proxy memory | `harness.idle_client` |

Over TCP the bytes are HTTP/1.1 without TLS, so the origin, its counters and the
checks are those of `h1`, and `tcp-small` against `h1` is what reading the
requests costs. In `tcp-connect` the origin closes first and the client last, so
no closed connection holds one of the client's ports.

`bench-forward` is a program of `bench/origin`, for Linux. In `udp-small`,
`udp-burst`, `udp-large` and `udp-download` a client sends its datagrams
together, waits for every answer and starts over. Each datagram names its client,
round and place, so an answer that comes twice, late or to the wrong client is
noticed. What is missing after 100 ms counts as lost and the client starts over,
so a loss lowers the proxy's rate, and the tables give the share. Before the load
begins the clients send a single datagram each, one client after another, and wait
until it comes back, so a proxy knows them all by then.

Datagrams sent together leave as one run (`UDP_SEGMENT`), cross the veth links
whole and reach a socket that asks for runs (`UDP_GRO`) as one. A socket that does
not ask gets them one by one. Datagrams that arrive together at a NIC with GRO
fare the same. It favours the proxies that ask, which are upstreamer and envoy.

The clients of `udp-clients` never come back. Each has a source port of its own,
taken in order, so that none returns while a proxy still knows it. The sessions
they leave behind end after a second, or at their one answer where a server can
be told to expect one. The rate is fixed, because a proxy takes a local port for
each session and has 28,000 of them: at full speed the servers that keep sessions
for a second would run out. So the number is the proxy's CPU time for each client,
and less is better.

`idle-tcp` and `idle-udp` measure what the proxy and the kernel hold for it, read
from its cgroup: `anon`, `kernel` and `sock` of `memory.stat`. Most of an idle
forward's memory is the kernel's, two sockets for each connection or client, and a
proxy that moves bytes with `splice` may keep pipes there too, which the PSS of
`idle-tls`, `idle-h2` and `idle-h3` does not count. `idle-ws` is read the same way.
The page shows both numbers for those three: an HTTP/3 connection has no socket of
its own at the proxy, so what the kernel holds for a TCP connection is part of the
comparison. At the end the client asks on every TCP connection for an answer that
closes it, so the origin closes first and no closed connection holds one of the
proxy's ports in the next run.

| Server | TCP | UDP |
|---|---|---|
| upstreamer | `[[forwards]]` | `[[forwards]]` with `protocol = "udp"` |
| nginx | the stream module | the stream module, `listen ... udp` |
| haproxy | `mode tcp` with `option splice-auto` | n/a |
| envoy | the `tcp_proxy` filter | the `udp_proxy` filter |
| traefik | a TCP router | a UDP router |
| sozu | a `tcp` listener | a `udp` listener, served by one worker of the two |
| lighttpd | `mod_sockproxy` | n/a |
| socat | `TCP-LISTEN` with `fork` | `UDP-LISTEN` with `fork` |

traefik and sozu lose some of every burst: they have no setting for the size of
their receive buffer, and the kernel's default holds less than 64 clients send at
once.

socat takes part in these scenarios only, and not in `udp-clients` or `idle-udp`.
Its new clients share one socket until it has forked a process for the first of
them, and that process keeps what the others sent meanwhile, so clients that
arrive together get no answer or another's.

caddy forwards TCP and UDP with a third-party plugin, and ferron, h2o and httpd
forward HTTP only.

### Cache scenarios

These scenarios measure how fast a server answers from its own cache. Each has
the connections and streams of the one that proxies the same response, so
`cache-h1` against `h1` is what the cache saves.

| Scenario | What | Compare with |
|---|---|---|
| `cache-h1` | one 1 KiB response, HTTP/1.1 cleartext, 256 connections | `h1` |
| `cache-h1-tls` | the same over TLS 1.3 | `h1-tls` |
| `cache-h2-tls` | the same over HTTP/2, 32 connections x 8 streams | `h2-tls` |
| `cache-h3` | the same over HTTP/3, 32 connections x 8 streams | `h3` |
| `cache-64k` | one 64 KiB response over TLS 1.3, 32 connections | |
| `cache-gzip` | one 64 KiB page of HTML that the server compresses with gzip, over TLS 1.3, 32 connections | `cache-64k` |
| `cache-1m` | one 1 MiB response over TLS 1.3, 32 connections | `large-response` |
| `cache-h1-many` | 10,000 distinct 1 KiB responses, HTTP/1.1 cleartext, 256 connections | `cache-h1` |
| `cache-fill` | 1 KiB responses that nobody asked for before, HTTP/1.1 cleartext, 256 connections | `h1` |

`cache-h1-many` asks for object k with weight k^-0.8, a Zipf distribution whose
exponent lies in the 0.64 to 0.83 that Breslau et al. (INFOCOM 1999) fitted to
six proxy traces. Each wrk thread draws a fixed sequence of 131,072 requests before
the run, from its own seed, and walks it from a Lua `request()`; the first 100
objects take 30% of the requests. The Lua call costs the load generator, not the
server.

`cache-fill` is the other side: every request is for a new object, which the server
fetches from the origin and stores, so against `h1` it is what storing costs. Each
wrk thread counts through ids of its own, and the warm-up and the window through
different ones. A fast server stores more than its cache holds, so from then on
the number has the cost of making room in it. After the window the harness asks again for 64
objects of each thread from shortly before the end, and at least 90% must come from
the cache; a server that stopped storing fails the run.

The origin's responses are fresh for an hour, longer than any run, so a cache
has no reason to ask again.

**Filling.** Before the warm-up, the harness requests every object of the
scenario once over the scenario's protocol, under the host name the load
sends, since the host is part of a cache's key. It checks each status and body
size and reads the origin's request counter around the pass, and repeats until
a whole pass sends the origin nothing. A server that still asks after ten
passes does not cache the scenario, and its run fails.

**The validity rule.** A cache that works sends the origin nothing in the timed
window, `cache-fill` aside. When the origin's request counter moved by more than one in a thousand
of the requests answered in it, the run is flagged `cache_missed` and is
invalid: it enters no median, and the report's fallback for host ceilings does
not take it either. The limit leaves room for a stray request, and is low enough
that misses costing ten times a hit would move the number by 1%. The status and
body-size checks of every other scenario apply too.

**The compressed page.** `cache-gzip` asks with `Accept-Encoding: gzip` for a page
that the origin serves uncompressed (`GET /page/<id>/<n>`), the same bytes in every
run, about 4.5 times smaller at gzip's level 6. Each server compresses at its default
level, so the size of a response is the server's own. After the fill the harness reads 16
responses on one connection. Each must be a 200 with `Content-Encoding: gzip`
that decompresses to the origin's page, all must have the same size, and none may
reach the origin; otherwise the run fails. In the window wrk's Lua `response()` holds
every response to status 200, that exact size and gzip's first two bytes, and a
single one that differs flags the run `work_mismatch`. The record keeps the
size and the headers (`answer`), and the report has the bytes per response.

What a hit costs depends on what the cache holds:

| Server | With gzip | A hit |
|---|---|---|
| upstreamer, upstreamer-disk | an `encode` step before the proxy step | is stored compressed, beside the origin's body |
| nginx | `gzip on`, a filter behind the cache | is compressed |
| haproxy | `compression algo gzip`, always after the cache | is compressed |
| envoy | the compressor filter in front of the cache filter; behind it the response has a `Vary` header, and Envoy 1.40.2 crashes when it stores one | is compressed |
| httpd | `mod_deflate`, whose output `mod_cache` saves | is stored compressed |
| caddy | `encode gzip` inside the plugin's cache | is stored compressed |
| ferron | `dynamic_compressed` | is stored compressed |
| varnish | `beresp.do_gzip` | is stored compressed |
| trafficserver | the compress plugin with `cache true` | is stored compressed |

squid does not compress, so the scenario is n/a for it.

**What is compared.** Every cache is held in memory or in files read through the
page cache, with room for 1 GiB, or for 65,536 responses where the server counts
entries, so none evicts but in `cache-fill`. File caches live in the run's directory and are
deleted when the server stops. Access logs are off, as everywhere.

| Server | Cache |
|---|---|
| upstreamer | its in-memory cache, `cache = true` on the proxy step |
| upstreamer-disk | the same binary and step with `cache.path`: bodies in files, keys and heads in memory |
| nginx | `proxy_cache` in files, `open_file_cache`, `sendfile` |
| haproxy | a `cache` section in shared memory |
| httpd | `mod_cache` with `mod_cache_disk`, `sendfile` |
| caddy | the cache-handler plugin with its in-memory otter storage; a separate build of the same caddy version, which no other scenario runs |
| ferron | its in-memory cache |
| envoy | the HTTP cache filter with its in-memory storage. **Experimental**: Envoy lists both as work in progress, and the report marks the cells |
| varnish | `malloc` storage; Varnish 9, which terminates TLS itself |
| squid | `cache_mem`, shared by its workers. It keeps one object per hash slot and has 32,768 slots at 1 GiB, so about a quarter of 10,000 objects displace each other and `cache-h1-many` is n/a. It does not store every response it could, and `cache-fill` is n/a: it held 85 to 88% of the last 1,024 |
| trafficserver | the RAM cache, over a storage file it cannot run without. Over HTTP/3 it is **experimental**: its documentation calls its QUIC support not ready for production, and the report marks the cell |

varnish, squid, trafficserver and upstreamer-disk run these scenarios and no
other. Compare upstreamer-disk with nginx and httpd, which keep their caches in
files too. traefik, sozu, h2o and lighttpd have no cache for proxied responses.

### Load generators

Every TLS client sends SNI `localhost`, names the same host in its requests
and negotiates TLS 1.3 with the default groups (X25519MLKEM768 where both sides
support it). All servers use the same ECDSA P-256 certificate.

**Closed loop** (`--mode closed`) measures maximum throughput.
**Open loop** (`--mode open`) offers a fixed rate, half the slowest
competitor's closed-loop median for that scenario and profile, and ranks by
p99. wrk2 and oha (`--latency-correction`) correct latency for coordinated
omission; h2load does not.

h2load runs without `--log-file`. Every thread would write a line per request
to one file, and the lock on that file caps the client at about 1.77M req/s
whatever the server. The harness reads `--output-file` instead, which h2load
writes when the load is over. It holds the counts and an even sample of a
million request times, so p99.9 rests on a thousand requests and `max` is the
largest of the sample.

The handshake scenario uses oha, since wrk's OpenSSL 3 client spends about 2.2
ms of CPU per full handshake against about 0.37 ms for oha's rustls client.
Measured against nginx on 6 vCPUs, wrk made 2.4k handshakes/s on 5.4 busy vCPUs
and oha 3.8k/s on 1.4. wrk stays on keep-alive scenarios, where it handshakes
once per connection.

## Servers

Competitors live in `harness/competitors/<name>.py` with their config template
in `servers/`: nginx (mainline), haproxy, caddy, envoy (upstream binary),
traefik, h2o, Apache httpd (event MPM), lighttpd, sozu, ferron, for the cache
scenarios Varnish, Squid and Apache Traffic Server, and for the forwards socat. `nix run .#bench --
tuning` prints each one's settings, the vendor documentation behind them, and
why it is n/a where it is. `direct` sends the load straight at the origin and
gives the ceiling every proxy is measured under.

upstreamer is launched by `harness/upstreamer.py`, the only file that knows its
build command, config format and capabilities.

To add a competitor, add its package to `nix/bench.nix`, a template to
`servers/`, and a module exposing `SERVER` to `harness/competitors/`; `serve`
must print `ok` for every scenario it claims.

### Versions

Every competitor runs its newest stable release (h2o, which makes none, its
newest packaged commit). Most come from the flake's `nixpkgs-bench` input, which
names one commit so that the published numbers can be measured again with the same
programs. `nix flake update` does not move it. `nix/bench.nix` builds what nixpkgs
has only an older release of.

Before a run whose numbers are published:

1. Point `nixpkgs-bench` in `flake.nix` at the head of `nixos-unstable` and run
   `nix flake lock`.
2. Compare `nix eval --json .#legacyPackages.x86_64-linux.bench-tools --apply
   'builtins.mapAttrs (_: tool: tool.version or "")'` with each project's release
   page. Override what is behind in `nix/bench.nix`, and drop the overrides nixpkgs
   has caught up with.
3. Run `cargo update` in `bench/client` and `bench/origin`, which keep lockfiles
   of their own, and raise the client's version if that changed its libraries.
4. Read each project's changes between the two versions for settings that were
   renamed or changed their default, and for protocols it has gained. Update its
   file in `harness/competitors/` and raise the version of the scenarios this moves.
5. Probe every server in every scenario with `nix run .#bench -- serve`.
6. Measure every server again. Numbers of two versions of a server, or of two
   configurations of the machine, never share a table.

## One run

1. Wait until the host's task CPU use (everything except the idle origin) is
   under 1 core (0.2 on `pair`) for 2 s (lab is shared).
2. Start the server in its scope; probe the scenario's protocol and path with
   4 requests until all return 2xx with the expected body size. For a cache
   scenario, fill the cache and prove it full ([Cache scenarios](#cache-scenarios)).
3. Warm up for `--warmup` seconds with the same load, then measure for
   `--duration` seconds while sampling the proxy's PSS and cgroup memory.
4. Stop the server and append one JSON record to the session's `results.jsonl`.
   A session file is created exclusively and never rewritten.

Repetitions are interleaved: for each repetition, every scenario runs every
server once, in an order rotated by one each repetition, so warm-up, drift
and thermal state favour no server. Runs the host disturbed are re-queued at
the end of the profile, and every attempt stays in the JSONL.

## What a record holds

- Requests, req/s, bytes/s, latency p50/p99/p99.9/max/mean, errors (connect,
  read, write, timeout, non-2xx, stream), datagrams lost over UDP (`lost` and
  `lost_share`), origin request and body-byte deltas,
  the most connections the origin had open at once and the CPU share of its
  busiest thread.
- Per role (proxy, origin, load generator), the cgroup CPU seconds, utilisation,
  and the idle, softirq, steal and foreign fractions of the role's vCPUs from
  `/proc/stat`.
- The proxy's peak PSS and cgroup memory, load average before and after,
  host-wide foreign and steal cores, and the quiet-gate wait.
- The tool versions (`session.json`), the harness git rev and, for upstreamer,
  its source rev and dirty flag.
- The path profile (`path`) and, on an emulated path, the packet and drop
  counters of the window (`network`).
- In `cache-gzip`, the size and headers of the checked response (`answer`).

Softirq time (loopback and veth packet processing) is charged to no cgroup, so a
role's saturation is read from its vCPUs' idle fraction, not from its cgroup
CPU time alone.

## Flags

A run is valid only without these:

- `errors`: any failed, timed-out or non-2xx request; on a mix cell, more than one
  in 10,000. Over UDP, any answer to the wrong client, and without a proxy more than
  one datagram in 1,000 lost.
- `work_mismatch`: bytes per response off the expected body size (in
  `cache-gzip` and `gzip`: any response off the size checked before the window), the origin's
  request count off the load generator's by more than twice the in-flight window
  plus 1% of the requests and what got lost over UDP,
  upload bytes missing at the origin, requests at the origin over another protocol
  than the scenario's, or (static) requests reaching the origin.
  For the idle scenarios: fewer than 10,000 connections or clients answered. One
  that closed during the hold counts under `errors`.
- `cache_missed`: in a cache scenario, the origin saw more than one in a
  thousand of the window's requests.
- `loadgen_saturated`: the load generator's vCPUs were under 10% idle, in a closed loop and
  in open-loop `client` and mix runs.
- `loadgen_failed`: the load generator exited non-zero.
- `loadgen_behind`: `bench/client` sent so late that it can decide the latency
  limit ([The replay](#the-replay)).
- `loadgen_dropped`: `bench/client`'s UDP sockets dropped over one datagram in
  10,000.
- `foreign_load`: other processes used over 1.5 cores (0.2 on `pair`) host-wide, or (closed
  loop) over 10% of the proxy's vCPUs. The host-wide count is the CPU time of every
  top-level cgroup less the run's own.
- `steal`: hypervisor steal over 5% of the proxy's vCPUs.
- `packet_drops`: on an emulated path, a link, tbf or a CPU's input backlog
  dropped a packet.
- `netem_overdrop`: on an emulated path, netem dropped more in one direction
  than the configured loss plus four standard deviations (binomial), which only
  a full queue does.

These are notes and leave a run valid:

- `proxy_below_saturation`: the proxy's vCPUs were over 10% idle in closed loop,
  so the proxy was not the limiter. `udp-clients` never has it, since its rate is
  fixed.
- `origin_saturated`: the origin's vCPUs were under 20% idle, or one of its threads
  used over 80% of its own.
- `loadgen_lagged`: `bench/client` sent later than it aims to.
- `reordered`: TCP segments overtook each other on a path that lost none
  ([Network paths](#network-paths)).
- `rate_missed`: open loop achieved under 95% of the target; excluded from
  open-loop ranking.

## Report

The report gives, per scenario, profile, path and mode, each server's median and
range over valid runs, `n` valid and `bad` runs, latency medians, proxy
utilisation and CPU microseconds per request, and the load generator's peak
utilisation. The winner is the best median. upstreamer's margin to the best
competitor is reported with the combined spread (half of each range, summed) and
a verdict: better or worse with disjoint ranges, or no separation.

Some scenarios overcommit the VM by themselves. In `wide` `tls-handshake` the
client spends about as much CPU per handshake as the server, and the fastest
server's vCPUs see 7 to 9% steal on every attempt. When a server has no clean
run and its runs failed only on such a host ceiling, the report summarizes those
runs and labels the row (with the steal level, or as a lower bound when the load
generator saturated), instead of dropping the fastest server from the ranking.
Next to clean runs, those that saturated the load generator count too, since the
clean ones alone would be the server's slowest, and the median is a lower bound
unless they are all above it.

## Instructions per request

`python3 -m harness.gate` (with the bench app's `PATH`, `BENCH_TOOLS` and
`PYTHONPATH`) compares upstreamer binaries by the user-space instructions the
proxy retires per request, A/B/B/A, under the same topology and configs:

```
python3 -m harness.gate --bin base=<a>/bin/upstreamer --bin head=<b>/bin/upstreamer \
  --scenarios h1,h1-tls,h2-tls,static-h2 --reps 6 --out bench-results --repo .
```

Instructions per request vary by about 0.1% from run to run, where req/s
needs disjoint ranges, so a regression of a few nanoseconds per request shows.
A proxied scenario counts the requests at the origin over a 10 s window; a
static or cache one counts the load generator's requests, with perf wrapping the load
generator. Runs go to `gate.jsonl` in the session, never to the matrix's
results.

## Counts per request

`bench counts` measures what one request costs the proxy in numbers that do
not move with the host's speed or load, so a shared CI runner can compare two
binaries. A pull request whose title starts with `perf`, or that has the
label `bench`, gets them: `.github/workflows/bench.yml` builds main at the
pull request's base and the pull request, counts both, and keeps one comment
on the pull request up to date with the result. Throughput stays with
`bench run` on the bench host.

The binary measured is `upstreamer-unguided`: the release profile (fat LTO, one
codegen unit, panic abort) without profile guidance. A guided build trains on a
load whose timing decides part of the profile, so two guided builds of one
source differ, and the counts would charge the pull request for that. An
unguided build also takes the cached dependencies, where a guided one rebuilds
everything after a training run.

| Metric | What it is | How |
|---|---|---|
| instructions | instructions executed, every thread, libc and the TLS library's assembly included | cachegrind |
| heap allocations | calls to an allocation entry point: mimalloc's (the Rust heap and aws-lc) and glibc's (other C code) | bpftrace uprobes |
| bytes allocated | the sizes those calls asked for | bpftrace uprobes |
| syscalls | system calls of every thread, with each call's own count below the table | bpftrace, `raw_syscalls:sys_enter` |
| anonymous PSS per idle connection | `idle-tls` only: the proxy's anonymous proportional set size with the connections idle, less before they opened, over their count: what the connections add to the PSS `docs/benchmarks.md` reports for 10,000 connections | `Pss_Anon` in `/proc/<pid>/smaps_rollup` |
| heap held per idle connection | `idle-tls` only: bytes and blocks allocated while connections open and make one request each, and still live once they sit idle | bpftrace uprobes and uretprobes |
| binary size | the release binary's file size | |

DHAT does not see mimalloc's calls, so allocations come from uprobes on the
binary itself.

Each scenario drives the proxy with one client on one connection, one request at
a time, so a run does the same work in the same order every time. The cost of a
request is marginal: after a warm-up connection, a connection of 2N requests is
measured against one of N, and the difference divided by N is what one more
request costs. Startup, config loading and connection setup cancel out.
cachegrind needs two proxy processes for it. The bpftrace run goes at full
speed, so it takes five times the requests, three 5N/10N pairs in one process,
and gives the median of the three. Its counters are read at a marker (the
harness's `kill(pid, 0)` on the proxy) after each connection. `tls-handshake`
opens a new connection per request, so its cost includes the full handshake.
`h1-all` runs its health probes once an hour, since how many land in a run
follows its length, not its requests.

| Scenario | N (cachegrind) | Scenario | N (cachegrind) |
|---|---|---|---|
| `h1`, `h1-tls`, `h1-all`, `h1-log` | 200 | `tls-handshake` | 50 |
| `h2-tls`, `static-h2`, `h3` | 200 | `large-response`, `large-response-h3`, `large-upload` | 40 |
| `h1-origin-h2` | 200 | `large-response-origin-h2` | 40 |
| `idle-tls` | 500 connections | | |

aws-lc's CPU jitter entropy source samples the clock until it has jittered
enough, so its instruction count follows the host. On identical binaries it
moved `h1` by up to 16%. Its functions are left out of the instruction count.

### Profiles

The same runs say where the instructions go. cachegrind's two runs give each
function's own instructions per request, for both binaries, by the same
difference of 2N and N requests; `cg_annotate --diff` prints that difference as
cachegrind's own report. The head also runs twice under callgrind, for each
function's inclusive instructions per request (the function and everything it
calls) and what each caller spends in it. That adds about two cachegrind runs'
time per scenario. An inlined function is counted in the one that holds it. The
measured binary is stripped, but `upstreamer-unguided` keeps its line tables in
a `debug` output, which the job installs where valgrind looks for them by build
ID, so cachegrind also counts each source file and line, inlined code in its own
file.

The job writes two files per scenario and uploads them as the `counts` artifact:

- `profiles/<scenario>.md`: the top 100 functions by own and by inclusive
  instructions, what changed against main, the top 100 source files and lines,
  and the callers of the 15 costliest functions.
- `profiles/<scenario>-<base|head>.cg_annotate.txt`: cachegrind's report, whose
  head copy also annotates the checkout's hottest source lines.

The comment lists the 10 costliest functions of each scenario, folded, with the
five whose own instructions moved most.

### Noise

The table gives the spread (largest less smallest) of two builds of one source
against each other, measured on GitHub's x86_64 runners with four repetitions
each, eight samples per cell. Instructions take the larger spread of two such
runs. The two HTTP/3 rows come from re-running CI's counts job on one commit
that leaves the proxy unchanged. Each run is a pair on a runner of its own, so
two samples: `h3` has 12 samples from six runs, `large-response-h3` eight from
four. The two rows with HTTP/2 to the origin take the spread over four runners
together, two repetitions of the pair on each, 16 samples per cell.

| Scenario | instructions | allocations | bytes | syscalls |
|---|---|---|---|---|
| `h1` | 26 (0.12%) | 0 | 0 | 0.00 |
| `h1-tls` | 54 (0.19%) | 0.00 | 0.1 | 0.01 |
| `h1-all` | 23 (0.09%) | 0.00 | 0.0 | 0.00 |
| `h2-tls` | 52 (0.17%) | 0.00 | 0.5 | 0.00 |
| `static-h2` | 86 (0.45%) | 0.00 | 0.1 | 0.00 |
| `h3` | 986 (1.58%) | 0.13 | 5.5 | 0.14 |
| `tls-handshake` | 8,127 (0.77%) | 0.00 | 0.4 | 0.01 |
| `large-response` | 55,745 (1.57%) | 0.04 | 9.9 | 10.9 |
| `large-response-h3` | 201,098 (2.49%) | 38.6 | 7,274 | 2.58 |
| `large-upload` | 4,487 (0.12%) | 0.02 | 658 | 13.7 |
| `h1-origin-h2` | 45 (0.20%) | 0.00 | 0.0 | 0.01 |
| `large-response-origin-h2` | 6,086 (0.11%) | 8.83 | 320,477 | 4.69 |

`idle-tls` held 3,456 bytes in 7 blocks per connection on every run. Its
anonymous PSS per connection spread 16 bytes (2,466 to 2,482, 0.66%) over eight
samples on an AMD Ryzen 7 5800U VM: two 4 KiB pages over 500 connections. The
whole PSS cannot be compared, since its file-backed part, the binary's and the
libraries' pages, is divided among every process that maps the same files. On a
host running other copies of the binary it moved by megabytes between two
readings, more than 500 connections add.

HTTP/3 moves with QUIC's timers and acknowledgements, and the 1 MiB bodies with
how many bytes each read finds, which follows the timing of client, proxy and
origin. A 1 KiB response over HTTP/3 takes about 7 allocations and 62,000
instructions per request, which held within 0.13 allocations and 1.6%. Both
causes together, in `large-response-h3`, move the allocations: about 300 per
request, from 304 to 342 on identical binaries. In `large-response-origin-h2`,
14 of the 16 samples lie between 23.3 and 24.3 allocations; the other two, one
repetition on one runner, took 30 and 32.

The comment marks a change with ⚠️ when it exceeds twice its cell's spread and
the metric's floor: 20 instructions, half an allocation, 16 bytes, half a
syscall, 64 bytes of anonymous PSS per idle connection, 4 KiB of binary. One
more heap allocation per request therefore shows in every scenario but
`large-response-h3` and `large-response-origin-h2`; one more syscall shows
everywhere but the 1 MiB bodies. The syscalls of `large-response` and
`large-upload` are shown and never flagged. Between two runners, identical
binaries moved `large-upload` from 119 to 193 syscalls per request, far beyond
the spread four repetitions on one pair of runners gave. The other two took 147
to 150 (`large-response-h3`) and 58 to 62 (`large-response-origin-h2`) on four
runners and are flagged against their spread.

`NOISE` in `harness/counts.py` holds the spreads and `UNFLAGGED` the metrics
left out; `bench counts --reps 4` with two builds of one source as base and head
prints the spreads again.

### Running it

Counts need Linux, and root for bpftrace, which the harness runs through `sudo
-n`:

```
nix build .#upstreamer-unguided -o head && nix build github:GustavoWidman/upstreamer#upstreamer-unguided -o base
nix run .#bench-counts -- counts --base base/bin/upstreamer --head head/bin/upstreamer
```

`--scenarios` takes a comma list, `--reps` repeats everything and reports
medians. Without `--base` it reports the head's counts alone. `--no-trace` runs
no bpftrace and needs no root: instructions, profiles and PSS, with allocations,
bytes, syscalls and heap held left out of the report. valgrind looks for the
binaries' line tables under `/usr/lib/debug/.build-id`; without root, link the
`debug` outputs' `lib/debug/.build-id` into one directory and pass it as
`VALGRIND_OPTS=--extra-debuginfo-path=<dir>`. Results go to
`<out>/counts/counts.json` and `counts.md`; `bench counts-report` merges the
`counts.json` of several runs over disjoint scenarios into one report.

`bench-counts` is the same harness as `bench` with only the tools counts
need, from the flake's nixpkgs: valgrind, bpftrace, and the h2load and origin
the package's profile trains with.

## Known noise

- Total load sets the clock of the VM's shared CPU ([Topology](#topology)), so
  absolute numbers do not transfer to other machines. The harness decides
  rankings under equal conditions.
- Other jobs on lab (CI runners, builds, a deployment daemon's dry-run
  builds). The quiet gate and the `foreign_load` and `steal` flags keep them
  out of the medians.
- The ports of an earlier run. A proxy that closes a connection to the origin
  holds its local port for 60 s, and the kernel hands out 28,232 of them per
  origin address. Every server runs from the same address, so before a run the
  harness waits until at most 500 are held.
