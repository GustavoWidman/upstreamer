# Proxy benchmark harness

Measures upstreamer against the popular reverse proxies on one Linux host, with
every tool pinned by the flake. It decides performance claims, so each run
records enough to answer, after the fact: what limited it, whether every
request succeeded and reached the origin, whether the load generator or the
origin was the bottleneck, and whether the host was disturbing it.

Run it on Linux only: the x86_64 bench VM with the `fleet` and `wide`
profiles, or a 2-vCPU aarch64 host (the fleet's own hardware) with the `pair`
profile. Never benchmark on macOS. On aarch64 the toolchain has no wrk2, which
does not build there, so only closed-loop runs work.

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
| `nix run .#bench -- netcheck` | Builds each emulated path and proves it does what it claims: see [netcheck](#netcheck). |
| `nix run .#bench -- client --servers upstreamer,nginx --paths lan,inet --ladder 1000x6` | Replays a browser-shaped trace open loop with bench/client and climbs the offered rate until a server stops sustaining it: see [Open-loop client](#open-loop-client). |
| `nix run .#bench -- calibrate --profile fleet` | Measures bench/client's own ceiling against its sink on each mix cell and writes the cell's ladder to `bench/ladders.json`: see [Mix cells](#mix-cells). |
| `nix run .#bench -- mix --profile fleet` | Every server climbs every mix cell's ladder, three interleaved repetitions. |
| `nix run .#bench -- full --plan` | The whole benchmark in one command: netcheck, calibration where a ladder is missing, the mix cells, the micro-scenarios on `lan` and idle-tls. `--plan` prints the runs and their time; `--deadline 06:30` starts nothing that could end later. See [The full run](#the-full-run). |
| `nix run .#bench -- report --label full --markdown docs/benchmarks.md --charts docs/img` | Writes the benchmarks page and the readme's charts from a run's results. |

`--scenarios` takes a comma list of scenarios and of these groups: `all`, `core`
(the scenarios without proxy features), `features` (the feature scenarios and
`h1-hdr`, their keyed reference) and `cache` (the cache scenarios).

Useful options: `--reps`, `--warmup` (s, default 3), `--duration` (s, default
10), `--label`, `--quiet-wait` (s to wait for a quiet host before each run,
default 3600, `0` skips), `--retries` (default 2), `--upstreamer-src` (default
the current directory), `--upstreamer-bin` (run that binary instead of
building one), `--rates FILE` (open-loop rates as `{profile: {scenario:
req/s}}`), `--paths` (network path profiles, default `loopback`).

## Topology

One host, three roles on disjoint vCPU sets, pinned with `taskset`. Each role
runs in its own transient systemd user scope, so CPU seconds and peak memory
come from its cgroup and cover every process and thread it spawns.
A server can undo the pinning by setting an affinity of its own, so once it
answers, the harness reads which CPUs its threads may run on, and the run fails
when one is not the role's.

| Profile | proxy | origin | load generator | spare (client-heavy scenarios) |
|---|---|---|---|---|
| `fleet` | 2-3 | 4-6 | 7-10 | 11-12 |
| `wide` | 2-4 | 5-7 | 8-11 | 12-14 |
| `single` | 2 | 4-6 | 7-10 | 11-12 (sensitivity check only) |
| `pair` | 1 | 0 | 0 | none (2-vCPU hosts) |

`fleet` mirrors the 2-core production hosts. `wide` is 3 proxy vCPUs because
the bench VM's 16 vCPUs share a power-limited 8-core mobile CPU: at 8 busy
vCPUs a pinned spin loop runs at 0.68 of its single-vCPU speed and the
whole VM delivers about 5.5 single-vCPU equivalents. Measured with nginx on
`h1`: 3 proxy vCPUs gave 76k req/s with no steal on the proxy and 20% idle
left on the origin. 4 gave 87k, but with 10% steal on the proxy's vCPUs and
the origin under 10% idle, so the number measured the host. 6 and 8 fell to
72k and 74k.
`pair` is for a host with 2 vCPUs: every server runs one worker on vCPU 1,
and the origin, the load generator and the harness itself share vCPU 0. Its
`loadgen_saturated` and `origin_saturated` flags both read vCPU 0, so they say
the client side, not the proxy, set the number; compare against `direct` on
`h1` for the client side's own ceiling. Its quiet gate and `foreign_load`
limit are 0.2 cores, since 1.5 foreign cores would be most of the host.
`custom:p=2-3:o=4-6:l=7-8` builds an ad-hoc layout for harness checks.

Each host has its own layout, picked by hostname (`MACHINES` in
`harness/topology.py`); a host without one gets the bench VM's table above.
`bench full` refuses a machine that a layout does not fit: a CPU that is not
online, a proxy thread that shares its core with another role, or a CPU on a
governor other than performance.

`desktop-nixos` is a bare-metal Intel i9-13900K: P-cores are CPUs 0-15 as SMT
sibling pairs (0,1), (2,3), ..., E-cores are CPUs 16-31. Runs set every CPU to
the performance governor and leave turbo on.

| Profile | proxy | origin | load generator |
|---|---|---|---|
| `fleet` | 2, 4 | 10-15 | 16-31 |
| `wide` | 2, 4, 6, 8 | 10-15 | 16-31 |
| `single` | 2 | 10-15 | 16-31 |

The proxy runs one thread per P-core and the sibling (3, 5, 7, 9) stays idle,
so it never shares a core. P-core 0 (CPUs 0, 1) is left to the harness, which
is started there with `taskset -c 0,1`. The origin has three whole P-cores and
the load generator every E-core, with no spare set. Measured on this layout:
direct-to-origin `h1` reaches 811k req/s with the origin saturated, against
451k for the best proxy in `wide`. In `static-h2`, h2load takes 4.46M req/s
from upstreamer in `wide` with 23% of the E-cores idle. Two `wide` cells reach
the client side's ceiling: in `tls-handshake`, oha saturates the E-cores against
lighttpd, and in `h2-tls`, the origin saturates under upstreamer at 691k req/s.
The report flags each of these cells.

`bench-epyc-7443p` is a rented server with one AMD EPYC 7443P: 24 cores in
four groups of six (0-5, 6-11, 12-17, 18-23), each with an L3 cache of its own,
and CPU n+24 is the SMT sibling of CPU n.

| Profile | proxy | origin | load generator | harness |
|---|---|---|---|---|
| `fleet` | 6, 7 | 1-5, 25-29 | 12-23, 36-47 | 0, 24 |
| `wide` | 6-9 | 1-5, 25-29 | 12-23, 36-47 | 0, 24 |
| `single` | 6 | 1-5, 25-29 | 12-23, 36-47 | 0, 24 |

The proxy runs one thread per core. The siblings of its cores and the rest of
its group stay idle, so no other role uses its L3 cache.

The origin (`bench/origin`) is a small HTTP/1.1 server: one thread per vCPU,
each with its own `SO_REUSEPORT` listener per address. It answers on two
addresses (ports 18080 and 18081), the second for the scenarios that balance
over two origins. `GET /bytes/<n>` returns n bytes, `GET /cache/<id>/<n>`
returns n bytes with `Cache-Control: public, max-age=3600`, `Date` and a strong
ETag made of the id and the size, `GET /page/<id>/<n>` returns n bytes of HTML with
the same headers, which compress as a web page does, request bodies
(Content-Length or chunked) are read and discarded, and `/__stats` reports
request and byte counters, with the requests each address took, which the
harness reads around every measured window.

### A new machine

`bench/setup-host.sh` turns a freshly installed Ubuntu 24.04 server into a
bench host. It sets the hostname that picks the layout, masks every timer and
the services that wake up on their own, loads the modules the network paths
need, lets unprivileged users make namespaces, sets every CPU to the performance
governor with turbo on, moves interrupts to the harness's core, makes the user
`bench` and installs nix:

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
namespaces: 65,536-byte packets, no delay, no loss. Every other path puts each
role in a network namespace of its own and joins them with two veth links:

    client [edge] ---- [edge] proxy [back] ---- [back] origin
           10.71.0.2          10.71.0.1  10.72.0.1      10.72.0.2

| Path | MTU | Round trip | Loss each way | Source |
|---|---|---|---|---|
| `loopback` | 65,536 | 0 | 0 | |
| `lan` | 1,500 | 0 | 0 | Cloudflare 2025: path MTU 1,500 at the median and p90 |
| `inet` | 1,500 | 40 ms | 0 | Facebook IMC 2019: median MinRTT under 39 ms; Google QUIC 2017: 0% retransmissions at the median |
| `inet-tail` | 1,500 | 80 ms | 0.2% | Facebook IMC 2019: p80 MinRTT under 78 ms; FCC Measuring Broadband America 2023: at peak hours at least 85% of every ISP's panelists lose under 0.4% of a round trip's probes |
| `custom:rtt=20:loss=1:mtu=1500` | as given | as given | as given | for harness checks |

The edge link carries the path's MTU, delay and loss, as the path from users
to the proxy does. The backend link carries the MTU and nothing more, like
origins in containers behind a bridge on the proxy's host. The proxy's
namespace forwards between the two, so `direct` crosses the same edge link.
Every server sees the same network: the paths change nothing in their
configs except the addresses they listen on, proxy to and trust.

The client's namespace sets `net.ipv4.tcp_tw_reuse=1`: a local port whose
connection closed more than a second ago takes a new one. Linux does this on
loopback by default and not on other links. oha connects from one address, so
in `tls-handshake` a server that lets the client close first (nginx, lighttpd,
sozu) would leave it without free ports after two or three seconds. The
proxy's and the origin's namespaces keep the kernel's defaults.

`inet-tail`'s loss is the path's own: what a light flow loses, as the FCC's
panel measures it by echoing about 2,000 small UDP packets an hour from each
home. Under 0.4% over a round trip at p80 is under 0.2% each way. A TCP
retransmission rate is a different number: Google's QUIC paper (SIGCOMM 2017)
reports 2% at p80, but from video playbacks, bulk flows that fill a bottleneck's
buffer and lose their own packets. The emulated path has no bottleneck, so
loss imposed on every packet at that rate would hold each TCP flow near
1 Mbit/s at 80 ms, the Mathis limit, whatever the server. Google's web traffic
agrees with the lower figure (Flach et al., SIGCOMM 2013): its average
retransmission rate was 2.5%, yet only 6.1% of HTTP replies saw any loss. At 2%
on every packet 23% of the mix's responses would lose one; at 0.2%, 4.3% do.

Delay and loss come from netem on both ends of the edge link, half the round
trip each way. netem draws loss once per packet it is handed, and a GSO packet
stands for up to 64 wire packets, so netem sits under a tbf whose bucket holds
one full-size frame: tbf cuts every GSO packet into MTU-sized frames before
netem sees it, and its 1 Tbit/s rate never shapes. Loss then falls on wire
packets whatever a server batches. A path without delay or loss has no qdisc:
GSO packets cross the veth whole, as a NIC with TSO and GRO delivers them.

A qdisc is one lock, which every CPU that sends would wait for, the proxy's
behind the load generator's too: with one on each end of the link, `direct`
ended at 54,000 requests/s over HTTP/2 on `inet` on the bench host while a third
of the load generator's CPU time was idle. Each end therefore has 16 transmit
queues with a tbf and a netem of their own under `mq`, and a flow keeps to one
of them by its hash.

No root is needed. A holder process (`harness/netns.py`) creates a user
namespace that maps the invoking user to its root, the three network
namespaces, and a nested user namespace that maps the user to itself. `ip` and
`tc` run as root of the first. Each server, origin and load generator joins
its role's network namespace and then the nested user namespace just before
it executes, so it runs under the user's own uid with no capability. The
systemd user scope, the `taskset` pinning and the cgroup accounting are those
of a loopback run: joining a namespace changes neither the process nor its
cgroup.

The host must provide what an unprivileged namespace cannot load itself: the
`veth` module, and `sch_tbf` and `sch_netem` for paths with delay or loss. The
harness asks the kernel for each before a path starts and stops with the names
of those it lacks. It never changes host settings, so a kernel that forbids
unprivileged user namespaces, or their network administration (Ubuntu's
`kernel.apparmor_restrict_unprivileged_userns`), stops it with that reason.

Each run reads the edge qdiscs' and links' counters and the host's input
backlog drops around its measured window and keeps them in the record under
`network`. netem's drops in each direction must stay within the configured
loss plus four standard deviations (binomial), else the run is flagged
`netem_overdrop`; any drop by a link, by tbf or by a CPU's input backlog flags
it `packet_drops`. Both make the run invalid.

On `loopback` and `lan` a packet is received where it was sent: in softirq on
the sender's CPU, since no NIC interrupt exists to spread the work.

A path with delay or loss hands each packet over later, on whichever CPU runs
the edge qdisc at that moment, and veth queues it for that same CPU to receive.
Two packets of one flow handed over by two CPUs race, and the later one can
win. At 8,000 HTTP/2 requests/s over `inet` on the bench host, 4% of the
packets the client received were TCP segments ahead of an earlier one; QUIC
takes a packet that three others overtook for lost and halves its rate. So both
ends of the edge link use receive packet steering: every flow's packets go to
one of the load generator's CPUs, picked by the flow's hash, and none
overtakes another. The proxy's CPUs then do not receive for the client.
Writing a device's `rps_cpus` needs CAP_NET_ADMIN in the initial user namespace
(`store_rps_map` in `net/core/net-sysfs.c`), but the root of a network
namespace may write its `net.core.rps_default_mask`, which every device created
afterwards takes: the harness sets it in the client's and the proxy's
namespaces before it creates the edge link, and clears it before the backend
link. That needs Linux 6.3 with `CONFIG_RPS`. A run on a path with delay and no
loss in which more than one packet in 10,000 still arrived out of order carries
the note `reordered`.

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
`bench-net` package: the harness with upstreamer's load generators, the origin
and iproute2, and no competitor.

## Open-loop client

`bench client` drives `bench/client`, a load generator shaped like browsers
rather than like a benchmark tool: users arrive as a Poisson process, each opens
one connection, sends a page's worth of requests on it and leaves; some come
back later and resume their TLS session. It runs on any path; on the
namespaced ones each connection takes one of 250 source addresses on the edge
link (10.71.0.3 to 10.71.0.252), on `loopback` every connection comes from
127.0.0.1.

### The trace

`bench-client trace --protocol h1|h2|h3 --rate R --duration S --ramp S --seed N
[--inputs F] --out T` draws every session up front, from a seed, so a run can be
inspected, repeated and replayed against each server unchanged. Its inputs
(`bench-client inputs` prints the defaults, `bench/client/inputs.json`, whose
`notes` give each source in full) are:

| Input | Default | Source |
|---|---|---|
| `types` | html, js, css, image, font: shares 3, 22, 8, 20 and 4 of 57 requests; per-response size quantiles p10 to p90; a Pareto tail index per type | Web Almanac 2025, Page Weight, desktop home pages: request counts (Figure 14.33's data), response sizes (Figure 14.10's data), tails fitted to bytes per page over requests per page (Figure 14.6) |
| `requests_per_connection` | per protocol: a share of one request, then a Pareto tail with `alpha`, capped at `max`; HTTP/3 uses HTTP/2's | Cloudflare 2025 and Facebook IMC 2019: HTTP/1.1 mean 3, median 1; HTTP/2 mean 8, median 1, p90 10 |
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

- The page makes 80 requests; the other 23 (JSON, video, audio, XML, text,
  WebAssembly and unclassified) have no type in the mix, so the shares are the
  five counts over 57. Video, the heaviest of them, is left out with the rest.
- The size quantiles are per response (`respSize` by type, the data behind
  Figure 14.10). The chapter's own HTML and CSS size figures are per-page totals:
  their CSS median, 83 KB, is the median page's 82 KB of CSS.
- The tables stop at p90. A tail through the last two points (index 0.44 to
  1.79) made the mean response 110 KiB, three times the page's own 2,862 KB over
  80 requests. Each tail is fitted instead so its type's mean, with the 4 MiB
  cap, matches the page's bytes of that type over its requests of that type,
  a ratio of medians standing in for the mean the chapter does not publish. The
  mix's mean is 35.1 KiB against 35.8 KB for the whole page, and a test in
  `trace.rs` holds each type and the mix within 10%.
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
`cookie` the length of the user's cookie header, `read_bps` a slow reader's
rate (null reads at full speed). Each request becomes `GET
/bytes/<bytes>?u=<id>`, and `id` is unique in the trace, so every target is
distinct and the origin's log can be matched against the trace.

### The replay

`bench-client replay --trace T --target ADDR:PORT --cpus 4,5 --sources
10.71.0.3-252 --out R.json` sends the trace open loop: each session starts at
its `t_us` whatever happened to the ones before it, and latency counts from
that intended time, so a server that falls behind pays for the queue it built.

- One thread per CPU, each pinned with its own single-threaded runtime; a user's
  sessions always land on the same thread, which keeps its session tickets.
- HTTP/1.1 over TLS and HTTP/2 use BoringSSL (`boring`) and `h2`; HTTP/3 uses
  quiche on the same BoringSSL. HTTP/1.1 sends a connection's requests one after
  another; HTTP/2 and HTTP/3 send the first alone, as a page's document, then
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
  server's slow start fills whatever it is granted; Chrome's windows (15 MiB for a
  connection, 6 MiB for a stream) overflow any buffer an unprivileged process can
  have, and a run then measures how each server recovers from losses the client
  made. The socket asks for 4 MiB, or gets the host's `net.core.rmem_max` if that is
  less, and the windows are three eighths of what Linux accounts for it, 3 MiB
  (`sys::udp_window`): 600 Mbit/s for one connection on `inet`. The harness counts what
  the client's sockets drop (`network.udp` in a record), and more than one datagram in
  10,000 flags the run `loadgen_dropped`.
- Every response's status and body length are checked against the request.

Send lag is how late the client was at each instant the schedule fixes:
a session's start (the scheduler sleeps on a timerfd armed at that absolute
time), each later HTTP/1.1 request (due when its predecessor completed), and
the start of an HTTP/2 or HTTP/3 burst (due when the first response
completed). The rest of a burst follows as fast as the client builds it, one
request after another, as a browser does; that delay is reported apart as
`burst_lag_us`. `wake_lag_us` is how late the scheduler's timer woke: start
lag well above it means the thread had other work ready, wake lag itself means
the thread was not running. A request the server's stream limit holds back is
in no lag: that wait is the server's, and its latency already shows it.
Latency counts from the instant a request was due, so a client that lags makes
a server look slower, never faster. `loadgen_lagged` notes a send lag p99 over
1 ms (`--lag-limit-us`), or over a twentieth of the path's round trip where
that is more, and fails no run. Only a lag that eats more than a twentieth of the
latency limit does, as `loadgen_behind`: 50 ms where the limit is 1 s. The result also carries the client's user and system time
and its voluntary and involuntary context switches over the window, and the
harness adds each role's CPUs' softirq share and softirqs per second.

`--stall-us N` lists every poll of a session's tasks that held the thread for
N µs or more, with the step it was in (connect, handshake, read, write,
shutdown, close, the HTTP/2 connection or a stream), the thread's own CPU time
and its context switches over it, and every scheduler wake-up that late. A
poll whose CPU time matches its length was the client computing; one with
voluntary switches waited in a system call; one with neither lost its CPU to
interrupt and softirq work, often run inside its own socket calls. The replay
keeps its polls short: a task yields once its thread has read 128 KiB from its
sockets, and HTTP/2 yields every 16 requests while building a burst.

The result is one JSON object: requests, body bytes and errors by kind
(connect, handshake, protocol, status, size, closed, timeout, overload), full
and resumed handshakes against the returning sessions, connections, the
histogram of completed requests per connection, HDR histograms (percentiles and
the serialised histogram) of request latency, session latency, send lag,
session start lag, wake lag and burst lag, and the client's CPU time in the
measured window. Only
sessions that start inside the window count, and the result carries what the
trace planned for those same sessions to compare with.

### Runs

`bench client --servers upstreamer,nginx --protocols h1,h2,h3 --paths lan,inet
--profile fleet --rates 500,1000,2000` starts the origin and each server once
per path, then for each protocol and rate draws a trace of `--warmup` +
`--duration` seconds (seed `--seed` + repetition) and replays it from the client
namespace on the load generator's CPUs. The client prints a line as its window
opens and closes, and the harness reads every CPU counter at those lines. A
list of rates, or `--ladder START[xSTEPS]` (rates doubling from START), is a
climb that stops at the first rate a server does not sustain. Each run is a
line of the session's `client.jsonl`:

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
- `sustained`: valid, and neither `rate_missed` nor `slo_missed`.

`rate_missed` means that the window saw under 95% of the requests complete that
a server which takes no time would complete in it. On `lan` and loopback those are
the requests offered in the window. A path with delay sets much of a request's
time itself: an HTTP/1.1 session of hundreds of requests sends one per round trip
and outlasts the window by seconds, so the window holds the end of earlier
sessions and not the end of its own. The harness works out from the trace when
every request would complete if only the path took time (`client.completions`): two
round trips to connect over TCP and TLS 1.3 and one over QUIC, then for each
response the round trips of slow start from a window of ten segments. Against its
own sink, on `inet` between 1,000 and 16,000 requests/s, the client completed within
0.1% of that over HTTP/1.1 and within 1% over HTTP/2.

Completions inside the window matter because an overloaded server slows its
own clients down: a session's later requests wait for the earlier ones, so less is
offered, and the latency of what is sent can stay within its limit while the
server does three quarters of the work. Counting what completes after the window
would hide that.

The rest of the path's time is accounted for like this:

- the drain, how long the client waits for the sessions still open when the window
  closes, lasts `--drain` plus as long as the last session that started in
  the window could take past the window's end: 40 round trips, and with loss
  its bytes at half the loss-limited rate (`PathProfile.transfer_s`), at most
  what the trace's largest response, 4 MiB, takes (1.6 s on `inet`, about
  20 s on `inet-tail`); a session that still has not finished failed;
- `slo_missed` on a path with delay or loss uses the cell's limit: twice the
  request p99 the client measures against its own sink at calibration's first
  rung, and never under 1 s. A climb with no stored limit, as in calibration or
  `bench client`, takes its first rate's p99 as that floor;
- with loss, when a request completes depends on which packets are lost: TCP moves
  a response's bytes at its loss-limited rate, MSS / RTT · 1.22 / √p (Mathis), and a
  packet lost near a response's end waits for a retransmission timeout. There
  `rate_missed` counts the requests of the sessions that started in the window,
  completed by the drain's end, against what the trace planned for them.

`--log-targets` has the origin append every target it serves to a file, for
checking; leave it off for measurements. The `vm-bench-client` NixOS test
(`nix/tests/bench-client.nix`) runs `bench client` against upstreamer, nginx
and h2o, over HTTP/1.1, HTTP/2 and HTTP/3, on `lan` and on a path with a 20 ms
round trip, and holds every run to the trace: no error, the origin's targets
exactly the trace's, bytes and requests per connection as planned, returning
users resumed, send lag under its limit.

A trace is drawn once per protocol, rate and seed, into the session's `traces`
folder, and every server replays that file.

### The client's ceiling

A rate a server fails to sustain is only the server's limit if the client can
send it. `direct` measures the client alone: it replaces the proxy with
`bench-client sink`, which answers `/bytes/<n>` over HTTP/1.1 and HTTP/2 on TLS
and HTTP/3 on QUIC (the origin speaks cleartext HTTP/1.1 only) in the proxy's
namespace and on its address. It runs on the origin's CPUs and the proxy's, and
on the bench host on the idle siblings of the proxy's too, 14 CPUs in all: the
sink encrypts what a proxy would, and must not give out before the client. On
the bench host, run:

    nix run .#bench -- client --servers direct --paths lan,inet,inet-tail \
      --protocols h1,h2,h3 --profile fleet --ladder 2000x8 --label ceiling

The highest rate each protocol and path sustains with neither
`loadgen_saturated` nor `sink_saturated` is the client's ceiling on that host;
a server run is meaningful up to it.

### What could favour one server

- The client's TLS is BoringSSL, as envoy's is; its HTTP/2 is the `h2` crate,
  as ferron's is. The handshakes they hold with servers on other libraries are
  standard TLS 1.3 and HTTP/2 throughout.
- BoringSSL offers X25519MLKEM768 first, as Chrome does, and X25519 beside
  it; a server that accepts the hybrid group pays its larger key exchange, one
  that does not picks X25519 without another round trip.
- quiche's QPACK never uses a dynamic table, so HTTP/3 headers travel as
  static-table references and literals for every server.
- accept-encoding advertises gzip, deflate, br and zstd, as Chrome does; no
  server's config enables response compression, so it costs every server the
  same header bytes and nothing more.
- quiche acknowledges every second ack-eliciting packet or after its 25 ms
  maximum ack delay, QUIC's defaults; a server's own acknowledgement and pacing
  choices show up in HTTP/3 latency.
- The client's QUIC sends requests under BBR, not quiche's default CUBIC, which
  grows its window only when the last flight filled it: quiche sends a request
  whole or not at all, so requests of most sizes would leave a gap and stay at
  ten datagrams a round trip. It governs the requests alone; a server's own
  congestion control governs its responses.
- TLS certificate verification is off on the client: every server pays the
  same signature, and the client skips chain checks no server can influence.
- On a path with delay, TCP's ACK-clocked sending runs in softirq on the CPU
  that receives each ACK, which is one of the load generator's
  ([Network paths](#network-paths)): the proxy's TCP sends its next segments,
  through tbf and its own netem, in that same softirq. That work is charged to
  no cgroup, so it is missing from the proxy's CPU per request over TCP and not
  over QUIC, whose servers send from their own processes.
  `usage.<role>.softirq_frac` in each record shows how much there was.

## Mix cells

A mix cell is one protocol (HTTP/1.1 over TLS, HTTP/2, HTTP/3) over one path
(`lan`, `inet`, `inet-tail`), replaying the trace of [The trace](#the-trace).
Each cell has a ladder of offered rates, each a third or a half more than the
one before, on the grid of 1000 · 2^k req/s and the midpoints between them
(2000, 3000, 4000, 6000). Every server climbs the same ladder, so the
rungs every server sustains are equal offered loads and compare directly.

`bench calibrate` sets the ladders. For each cell, in each of three
repetitions, it climbs the grid from `--from` (default 1000) with the client
against its own sink (`direct`) until a rate is not sustained. The ladder goes from
2000 to the highest rate sustained in every repetition. `bench/ladders.json`
keeps the ladders by profile, path and
protocol, with the evidence: the session, the client's version, every climb and
what stopped it, and the latency limit: `floor_p99_ms`, the client's request
p99 against its sink at the first rung (the median over repetitions), and
`slo_p99_ms`, 1,000 on `lan` and twice the floor, at least 1,000, on a path
with delay or loss. A server that sustains the top rung has a capacity of at least
that rate, and the report says so ("≥").

`bench mix` starts each server once per cell and repetition and climbs without
restarting it: 3 s to settle and 8 s measured per rung, stopping after the
first rung not sustained. The rungs are too far apart to tell two close servers
from each other, so the climb is then narrowed down: the server runs at the
geometric middle between the last rate it sustained and the first it did not, and
again in the half that is left, until the two are at most 5.5% apart
(`ladder.RESOLUTION`), which takes three runs from any rung. A server that was
overloaded keeps the connections and the memory of it, so each of these runs has a
server started for it. That server first serves 3 s of the last sustained rate,
unmeasured (`client.warm`): the climb's rungs have a server whose pool of origin
connections, memory and table of descriptors have grown, and a cold one gives
way at rates that a warm one holds.

A server near its limit has two states. With few connections open, an HTTP/1.1
request on `lan` costs upstreamer 33 µs of CPU; with thousands waiting, 42 to 52
µs, so that it does not work off the backlog at a rate it otherwise holds. A
pause of some milliseconds then decides a run. So nothing in the benchmark gives
such a push: the load of a run rises evenly from none to its rate over the first
second (`--ramp` of the trace), and the client, its sink and the origin allocate
a table of 65,536 descriptors before they start their threads. Linux doubles a
full table, and in a process with several threads each doubling holds up every
thread that opens a socket, for 4 to 15 ms on an idle machine and up to 100 ms
on a busy one. Servers with several threads have these pauses too, on their
first way up the ladder.

A run is sustained when at least 95% of the window's completions were made, at most
one request in 10,000 failed, the request p99 stayed within the limit, and the
client neither gave out nor dropped datagrams ([Runs](#runs)). Every start gets
network namespaces of its own, so no connection an earlier server closed holds
a port. The repetitions run outside the
server loop, every server once per repetition in an order rotated by one,
behind the quiet gate. A climb that `foreign_load`, `steal`, `packet_drops` or
`netem_overdrop` disturbed runs again (`--retries`, default 2); every attempt
stays in the session's `mix.jsonl`. A cell without a ladder makes `mix` refuse
and print the `calibrate` command that writes it; `--rates 500,1000` replaces
the ladders with explicit rates.

Each run's record is a client run's (see [Runs](#runs)) plus the climb, the
rung, which narrowing run it is (0 for a rung), the ladder and the quiet gate's
wait: proxy CPU µs per request, every
role's idle and softirq fractions, p50, p99 and p99.9 per request and per
session, errors, the proxy's peak cgroup memory and PSS over the window, and
the network counters.

The report, per cell, takes the last clean climb of each server in each
repetition, and gives medians over repetitions with their range:

- proxy CPU per request and latency at the rungs every server with a capacity
  sustained (equal load);
- capacity: the highest rate each repetition sustained, narrowed down, and the
  median of them, and "< " the first rung for a server that did not sustain its
  first rung. It carries "≥" where the server could do more: at the ladder's top, and
  where the next higher rate failed only because the load client gave out;
- peak memory and PSS at every rung each server sustained.

### Controls

`bench mix --servers controls` climbs with upstreamer, `upstreamer-copy` (the same
binary and config) and `upstreamer-slowed` (the same, with another process taking 10%
of each of the proxy's CPUs, `harness/burn.py`). They answer whether the numbers of
page loads mean anything on a host: the copy must come out at upstreamer's
number and the slowed one about a tenth below. `all` leaves the two out,
`--servers all,controls` runs them in the same rotation as every server, and the
benchmarks page then has a table of what they got.

## The full run

`bench full` runs the whole benchmark: netcheck of each path, calibration of
the cells without a ladder, the mix cells, then the micro-scenarios closed
loop on `lan` with three repetitions, the cache scenarios the same way and
idle-tls on `lan`, and writes the report. `--micro-paths loopback` runs the
micro-scenarios on loopback instead, for tables comparable with earlier
results. `bench run` keeps its own defaults.

`--plan` prints every run and the estimated time without running anything. On
the `fleet` profile with every server, before calibration:

| step | runs | expected | worst |
|---|---:|---:|---:|
| netcheck | 3 | 0.10 h | 0.10 h |
| calibration | 27 | 1.76 h | 4.65 h |
| mix ladders | 252 | 9.06 h | 20.90 h |
| micro-scenarios, closed loop | 426 | 2.48 h | 2.48 h |
| cache scenarios, closed loop | 243 | 2.09 h | 2.09 h |
| idle-tls | 33 | 0.37 h | 0.37 h |
| re-queued runs (up to 10%) | | 1.59 h | 3.06 h |
| **total** | 984 | **17.45 h** | **33.65 h** |

The mix estimate expects a climb to run seven rungs and three narrowing runs; the
worst case runs every rung of the ladder and adds the client's full drain to each. On `inet` that drain includes 40 round
trips, 1.6 s a rung; on `inet-tail` what the trace's largest response takes at
half the loss-limited rate, about 20 s a rung; the expected case half of it. That is more than one night, so the run
takes a deadline: `--deadline 06:30` (the next time the host clock reads it)
or `--deadline 2027-01-10T06:30` starts no run whose worst case could end after
it, and closes the session cleanly. Run the same command again with the same
`--out` and `--label` and it resumes: climbs and runs that finished clean are
skipped, the rest run.

On the bench host:

    nix run .#bench -- full --plan
    nix run .#bench -- full --deadline 06:30
    nix run .#bench -- report --label full --markdown docs/benchmarks.md --charts docs/img

`report --charts DIR` draws three figures as SVG bars, each in one file per page
theme: the `lan` micro-scenarios, a panel per scenario (`benchmarks-light.svg`,
`benchmarks-dark.svg`), seven of the cache scenarios (`cache-light.svg`,
`cache-dark.svg`), and the highest rate each server sustained in the `lan` and
`inet` mix cells (`page-load-light.svg`, `page-load-dark.svg`).
`report --markdown` writes the benchmarks page: the charts, upstreamer against
the best other server of each test, the machine and versions, and every server's
numbers. `--build TEXT` is what its version table says of upstreamer,
`--summary FILE` builds it from a stored summary JSON, and
`--loopback-summary FILE` adds an earlier loopback run's closed-loop tables as a
historical section.

### Decisions

- Paths: `lan`, `inet` and `inet-tail`, and no mobile profile: no recent
  published split between fixed and mobile round trips was found.
- Loss is Bernoulli, each packet on its own, at the rate a light flow sees
  (0.2% each way on `inet-tail`), not a bulk flow's retransmission rate.
- Slow readers are optional and off.
- HTTP/3 uses HTTP/2's requests per connection; none is published for it.
- 40% of sessions resume TLS or QUIC; none sends early data.
- Sustained: at least 95% of what a server that takes no time completes in the
  window, at most one request in 10,000 failed, request p99 at most 1 s. On a path
  with delay or loss the p99 may reach twice the client's own against its sink on
  the cell, so the path's latency is not charged to the server.
- A capacity is narrowed down to about 5%, the most that the 95% rule can tell apart.
- Micro-scenarios run on `lan` with three repetitions; loopback results stay as
  a historical table.
- The client's libraries are BoringSSL, the `h2` crate and quiche.

## Scenarios

Each has a name and a version. Bump the version when anything that moves its
numbers changes; the report never mixes versions.

| Scenario | What | Load generator |
|---|---|---|
| `h1` | HTTP/1.1 cleartext, keep-alive, 1 KiB response, 256 connections | wrk / wrk2 |
| `h1-tls` | Same over TLS 1.3 | wrk / wrk2 |
| `h2-tls` | HTTP/2 over TLS 1.3, 32 connections x 8 streams | h2load |
| `h3` | HTTP/3, 32 connections x 8 streams | h2load (ngtcp2) |
| `tls-handshake` | Full TLS 1.3 handshake per request (new connection each time), 64 concurrent | oha (rustls) on load generator plus spare vCPUs |
| `static-h2` | 1 KiB file from the server's own file server over TLS + HTTP/2 | h2load |
| `large-response` | 1 MiB response over TLS, keep-alive, 32 connections | wrk / wrk2 |
| `large-response-h3` | 1 MiB response over HTTP/3, 32 connections | h2load (ngtcp2) |
| `large-upload` | 1 MiB POST body over TLS, keep-alive, 32 connections | wrk / wrk2 |
| `idle-tls` | 10,000 TLS keep-alive connections, one request each, held idle; proxy memory | `harness.idle_client` |

### Feature scenarios

The same load as `h1` (or `h2-tls`) with proxy features on, so a feature's
cost is the ratio of its cell to the plain one, and the comparison covers only
the servers that ship the feature. A scenario that sends a client key reads
its cost against `h1-hdr`, which sends the same key header with no feature
on: the proxy parses and forwards that header whether a feature reads it or
not, so against plain `h1` the ratio would also charge the feature for it.

| Scenario | Features |
|---|---|
| `h1-hdr` | none; every request carries `X-Client` as in `h1-limit` (the reference of `h1-lb2-hash` and `h1-limit`) |
| `h1-lb2` | round robin over the origin's two addresses |
| `h1-lb2-least` | fewest requests in flight over the two addresses |
| `h1-lb2-hash` | consistent hash of the `X-Client` header over the two addresses |
| `h1-limit` | a rate limit with one bucket per `X-Client` value, never rejecting |
| `h1-limit-const` | a rate limit with one bucket for every request, never rejecting |
| `h1-metrics` | request metrics on, the endpoint scraped every 5 s during the run |
| `h1-all` | round robin over two health-checked addresses, a per-client limit keyed on the address a trusted peer forwards in `X-Forwarded-For`, metrics scraped |
| `h2-tls-all` | `h1-all` over HTTP/2 |

wrk sends each request with the next of 1024 client keys (`X-Client: c<k>`,
or `X-Forwarded-For: 10.0.x.y`), from a Lua `request()` that picks one of 1024
requests formatted in `init`. h2load sends fixed headers, so `h2-tls-all` has
one client for the whole run. The limits run at 1,000,000 req/s, per key and
for the single bucket (the most upstreamer accepts), about five times what
the host can drive:
the bookkeeping is measured, never a refusal (a 429 is an error). Active
health checks probe `GET /bytes/2` every 10 s.

A server takes part only if it has an equivalent of every feature in the
scenario. upstreamer, nginx, haproxy, caddy, envoy and traefik have feature
configs (`servers/*-features*`, filled per scenario by the server's module);
`tuning` lists what each one runs and why a feature is n/a. A scenario
without features renders each server's usual config byte for byte.

Each balanced run must send at least 20% of the requests to each origin
address, and each scrape must answer 200 with a body; otherwise the run is
flagged `work_mismatch`.

### Cache scenarios

How fast a server answers from its own cache. Each scenario has the connections
and streams of the one that proxies the same response, so `cache-h1` against
`h1` is what the cache saves.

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

`cache-h1-many` asks for object k with weight k^-0.8, a Zipf distribution whose
exponent lies in the 0.64 to 0.83 that Breslau et al. (INFOCOM 1999) fitted to
six proxy traces. Each wrk thread draws a fixed sequence of 131,072 requests before
the run, from its own seed, and walks it from a Lua `request()`; the first 100
objects take 30% of the requests. The Lua call costs the load generator, not the
server.

The origin's responses are fresh for an hour, longer than any run, so a cache
has no reason to ask again.

**Filling.** Before the warm-up, the harness requests every object of the
scenario once over the scenario's protocol, under the host name the load
sends, since the host is part of a cache's key. It checks each status and body
size and reads the origin's request counter around the pass, and repeats until
a whole pass sends the origin nothing. A server that still asks after ten
passes does not cache the scenario, and its run fails.

**The validity rule.** The harness reads the origin's request counter around the
timed window. When the origin saw more than one in a thousand of the requests
answered in it, the run is flagged `cache_missed` and is invalid: it enters no
median, and the report's fallback for host ceilings does not take it either.
A cache that works sends the origin nothing in the window. The limit
leaves room for a stray request, and is low enough that misses costing
ten times a hit would move the number by 1%. The status and body-size checks
of every other scenario apply too.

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
entries, so none evicts. File caches live in the run's directory and are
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
| squid | `cache_mem`, shared by its workers. It keeps one object per hash slot and has 32,768 slots at 1 GiB, so about a quarter of 10,000 objects displace each other and `cache-h1-many` is n/a |
| trafficserver | the RAM cache, over a storage file it cannot run without. Over HTTP/3 it is **experimental**: its documentation calls its QUIC support not ready for production, and the report marks the cell |

varnish, squid and trafficserver are caches first: they run these scenarios and
no other. So does upstreamer-disk, which has nothing else to add to upstreamer's
own runs; nginx and httpd, which keep their caches in files too, are what it
compares with. traefik, sozu, h2o and lighttpd have no cache for proxied responses.
`nix run .#bench -- tuning` prints every setting, its source, and why a server
is n/a.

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

wrk's OpenSSL 3 client spends about 2.2 ms of CPU per full handshake, against
about 0.37 ms for oha's rustls client (measured against nginx on 6 vCPUs: 2.4k
handshakes/s with wrk on 5.4 busy vCPUs, 3.8k/s with oha on 1.4), so the
handshake scenario uses oha; wrk stays on keep-alive scenarios, where it
handshakes once per connection.

## Servers

Competitors live in `harness/competitors/<name>.py` with their config template
in `servers/`. nginx (mainline), haproxy, caddy, envoy (upstream binary),
traefik, h2o, Apache httpd (event MPM), lighttpd,
sozu, ferron, and for the cache scenarios Varnish, Squid and Apache Traffic
Server. `nix run .#bench -- tuning` prints each one's settings, the
vendor documentation behind them, and why it is n/a where it is. `direct`
sends the load straight at the origin and gives the ceiling every proxy is
measured under.

upstreamer is launched by `harness/upstreamer.py`, the only file that knows
its build command, config format and capabilities. A rebuilt upstreamer with
a new config format, TLS, HTTP/2, HTTP/3 or a file server plugs in by changing
that file alone.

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
4. Stop the server and append one JSON record to the session's
   `results.jsonl`. Records are only appended; a session file is created
   exclusively and never rewritten.

Repetitions are interleaved: for each repetition, every scenario runs every
server once, in an order rotated by one each repetition, so warm-up, drift
and thermal state favour no server. Runs the host disturbed are re-queued at
the end of the profile, and every attempt stays in the JSONL.

## What a record holds

Requests, req/s, bytes/s, latency p50/p99/p99.9/max/mean, errors (connect,
read, write, timeout, non-2xx, stream), origin request and body-byte deltas,
and per role (proxy, origin, load generator) the cgroup CPU seconds,
utilisation, and the idle, softirq, steal and foreign fractions of the role's
vCPUs from `/proc/stat`. Also the proxy's peak PSS and cgroup memory, load
average before and after, host-wide foreign and steal cores, the quiet-gate
wait, the tool versions (`session.json`), the harness git rev and, for
upstreamer, its source rev and dirty flag. The path profile (`path`) and, on
an emulated path, the packet and drop counters of the window (`network`). In
`cache-gzip`, the size and headers of the checked response (`answer`).

Softirq time (loopback and veth packet processing) is charged to no cgroup, so a
role's saturation is read from its vCPUs' idle fraction, not from its cgroup
CPU time alone.

## Flags

A run is valid only without these:

- `errors`: any failed, timed-out or non-2xx request; on a mix cell, more than one
  in 10,000.
- `work_mismatch`: bytes per response off the expected body size (in
  `cache-gzip`: any response off the size checked before the window), the origin's
  request count off the load generator's by more than the in-flight window,
  upload bytes missing at the origin, or (static) requests reaching the origin.
  For `idle-tls`: fewer than 10,000 connections answered, or one closed
  during the hold.
- `cache_missed`: in a cache scenario, the origin saw more than one in a
  thousand of the window's requests.
- `loadgen_saturated`: the load generator's vCPUs were under 10% idle (closed loop).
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
- `netem_overdrop`: on an emulated path, netem dropped more than the configured
  loss explains (four standard deviations), which only a full queue does.

Informational: `proxy_below_saturation` (proxy vCPUs over 10% idle in closed
loop, so the proxy was not the limiter), `origin_saturated` (origin vCPUs
under 20% idle), `loadgen_lagged` (`bench/client` sent later than it aims to),
`reordered` (TCP segments overtook each other on a path that lost none:
[Network paths](#network-paths)), `rate_missed` (open loop achieved under 95% of the target; excluded from open-loop
ranking).

## Report

Per scenario, profile, path and mode: each server's median and range over valid
runs, `n` valid and `bad` runs, latency medians, proxy utilisation and CPU
microseconds per request, and the load generator's peak utilisation. The
winner is the best median. upstreamer's margin to the best competitor is
reported with the combined spread (half of each range, summed) and a verdict:
better or worse with disjoint ranges, or no separation.

Some scenarios overcommit the VM by themselves: in `wide` `tls-handshake`
the client spends about as much CPU per handshake as the server, and the
fastest server's vCPUs see 7 to 9% steal on every attempt.
When a server has no clean run and its runs failed only on such a host
ceiling, the report summarizes those runs and labels the row (with the steal
level, or as a lower bound when the load generator saturated), instead of
dropping the fastest server from the ranking. Next to clean runs, those that
saturated the load generator count too, since the clean ones alone would be the
server's slowest, and the median is a lower bound unless they are all above it.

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
binaries. Every pull request gets them: bench.yml's `bench counts` jobs run
main's binary at the pull request's base against the pull request's and keep
one comment on the pull request up to date with the result. Throughput stays
with `bench run` on the bench host.

The binary measured is `upstreamer-unguided`: the release profile (fat LTO,
one codegen unit, panic abort) without profile guidance. A guided build trains
on a load whose timing decides part of the profile, so two guided builds of
one source differ, and that difference would show in the counts as if the
pull request had made it. Unguided, the counts follow the code alone, and the
build takes the cached dependencies and the one crate where a guided one
rebuilds everything after a training run. CI's `build unguided x86_64-linux`
job builds it once per run. main's stays in the Actions cache for each of its
commits; a pull request's goes to the counts jobs as an artifact of the run,
which the cache cannot evict between the two jobs. The counts jobs only fetch
the two binaries.

| Metric | What it is | How |
|---|---|---|
| instructions | instructions executed, every thread, libc and the TLS library's assembly included | cachegrind |
| heap allocations | calls to an allocation entry point: mimalloc's three (the Rust heap) and glibc's (the C code under rustls) | bpftrace uprobes |
| bytes allocated | the sizes those calls asked for | bpftrace uprobes |
| syscalls | system calls of every thread, with each call's own count below the table | bpftrace, `raw_syscalls:sys_enter` |
| anonymous PSS per idle connection | `idle-tls` only: the proxy's anonymous proportional set size with the connections idle, less before they opened, over their count: what the connections add to the PSS `docs/benchmarks.md` reports for 10,000 connections | `Pss_Anon` in `/proc/<pid>/smaps_rollup` |
| heap held per idle connection | `idle-tls` only: bytes and blocks allocated while connections open and make one request each, and still live once they sit idle | bpftrace uprobes and uretprobes |
| binary size | the release binary's file size | |

DHAT would give instructions and allocations in one run, but the binary's
global allocator is mimalloc, whose calls DHAT does not see, so allocations
come from uprobes on the binary itself.

Each scenario drives the proxy with one client on one connection, one request
at a time, so a run does the same work in the same order every time. The cost
of a request is marginal: after a warm-up connection, a connection of 2N
requests is measured against one of N, and the difference divided by N is
what one more request costs, with startup, config loading and connection
setup cancelled out. cachegrind needs two proxy processes for it. The bpftrace
run goes at full speed, so it takes five times the requests: its counters are
read at a marker (the harness's `kill(pid, 0)` on the proxy) after each
connection, three 5N/10N pairs in one process, median of the three.
`tls-handshake` opens a new connection per request, so its cost includes the
full handshake. `h1-all` runs its health probes once an hour, since how many
land in a run follows its length, not its requests.

| Scenario | N (cachegrind) | Scenario | N (cachegrind) |
|---|---|---|---|
| `h1`, `h1-tls`, `h1-all` | 200 | `tls-handshake` | 50 |
| `h2-tls`, `static-h2`, `h3` | 200 | `large-response`, `large-response-h3`, `large-upload` | 40 |
| `idle-tls` | 500 connections | | |

aws-lc's CPU jitter entropy source samples the clock until it has jittered
enough, so its instruction count follows the host: on identical binaries it
moved `h1` by up to 16%. Its functions are left out of the instruction count.

### Profiles

The same runs say where the instructions go. cachegrind's two runs give each function's own
instructions per request, for both binaries, by the same difference of 2N and N requests;
`cg_annotate --diff` prints that difference as cachegrind's own report. The head also runs
twice under callgrind, for each function's inclusive instructions per request (the function
and everything it calls) and what each caller spends in it. A function inlined into another
is counted in it. The measured binary is stripped, but `upstreamer-unguided` keeps its line
tables in a `debug` output, which the job installs where valgrind looks for them by build ID,
so cachegrind also counts each source file and line, inlined code in its own file.

Each counts job writes `profiles/<scenario>.md` (the top 100 functions by own and by inclusive
instructions, what changed against main, the top 100 source files and lines, and the callers of
the 15 costliest functions) and `profiles/<scenario>-<base|head>.cg_annotate.txt`, cachegrind's
report, whose head copy also annotates the checkout's hottest source lines, and uploads them as
the `profiles <group>` artifact. The comment lists the 10 costliest functions of each scenario,
folded, with the five whose own instructions moved most. callgrind adds about two cachegrind runs' time per scenario.

### Noise

Measured on GitHub's x86_64 runners: two builds of one source against each
other, four repetitions each, eight samples per cell, the spread (largest less
smallest). Instructions take the larger spread of two such runs. The two HTTP/3
rows were measured by re-running CI's counts job on one commit, a pull request
that leaves the proxy unchanged: base and head are builds of one source, each
run a pair on a runner of its own, so each run is two samples. `h3` has 12
samples from six runs, `large-response-h3` eight from four.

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

`idle-tls` held 3,456 bytes in 7 blocks per connection on every run. Its
anonymous PSS per connection spread 16 bytes (2,466 to 2,482, 0.66%) over
eight samples on an AMD Ryzen 7 5800U VM: two 4 KiB pages over 500
connections. The whole PSS is no use as a difference: its file-backed part,
the binary's and the libraries' pages, is divided among every process that
maps the same files, and on a host running other copies of the binary it
moved by megabytes between two readings, more than 500 connections add. HTTP/3
moves with QUIC's timers and acknowledgements, and the 1 MiB bodies with how
many bytes each read finds, which follows the timing of client, proxy and
origin. A 1 KiB response over HTTP/3 takes about 7 allocations and 62,000
instructions per request, which held within 0.13 allocations and 1.6%. Both at once,
in `large-response-h3`, move the allocations: about 300 per request, from 304 to
342 on identical binaries.

The comment marks a change with ⚠️ when it exceeds twice its cell's spread
and the metric's floor: 20 instructions, half an allocation, 16 bytes, half a
syscall, 64 bytes of anonymous PSS per idle connection, 4 KiB of binary. One more heap allocation per request therefore shows
in every scenario but `large-response-h3`; one more syscall shows everywhere
but the 1 MiB bodies. The syscalls of the 1 MiB bodies over TLS are
shown and never flagged: between two
runners, identical binaries moved `large-upload` from 119 to 193 syscalls per
request, far beyond the spread four repetitions on one pair of runners gave.
Over HTTP/3 the same bodies took 147 to 150 syscalls on four runners, which
`large-response-h3` flags against its spread.
`NOISE` in `harness/counts.py` holds the spreads and `UNFLAGGED` the metrics
left out; `bench counts --reps 4` with two builds of one source as base and
head prints the spreads again.

### Running it

Linux only, with root for bpftrace (the harness runs it through `sudo -n`):

```
nix build .#upstreamer-unguided -o head && nix build github:GustavoWidman/upstreamer#upstreamer-unguided -o base
nix run .#bench-counts -- counts --base base/bin/upstreamer --head head/bin/upstreamer
```

`--scenarios` takes a comma list, `--reps` repeats everything and reports
medians. `--no-trace` runs no bpftrace and needs no root: instructions,
profiles and PSS, with allocations, bytes, syscalls and heap held left out
of the report. valgrind looks for the binaries' line tables under
`/usr/lib/debug/.build-id`; without root, link the `debug` outputs'
`lib/debug/.build-id` into one directory and pass it as
`VALGRIND_OPTS=--extra-debuginfo-path=<dir>`. Without `--base` it reports the head's counts alone. Results go to
`<out>/counts/counts.json` and `counts.md`; `bench counts-report` merges the
`counts.json` of several runs over disjoint scenarios into one report, which
is how CI's three jobs become one comment.

`bench-counts` is the same harness as `bench` with only the tools counts
need, from the flake's nixpkgs: valgrind, bpftrace, and the h2load and origin
the package's profile trains with.

## Known noise

- The VM's vCPUs share a power-limited mobile CPU; total load sets the clock,
  so absolute numbers do not transfer to other machines. Rankings under equal
  conditions are what the harness decides.
- Other jobs on lab (CI runners, builds, a deployment daemon's dry-run
  builds). The quiet gate and the `foreign_load` and `steal` flags keep them
  out of the medians.
- The ports of an earlier run. A proxy that closes a connection to the origin
  holds its local port for 60 s, and the kernel hands out 28,232 of them per
  origin address. Every server runs from the same address, so before a run the
  harness waits until at most 500 are held.
