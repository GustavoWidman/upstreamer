# Benchmarks

upstreamer against ten other web servers and reverse proxies, measured on one machine on 2026-12-16. Every server gets the same two cores, the same network and the same requests. The harness lives in `bench/`, and [bench/README.md](../bench/README.md) describes every check a run must pass and how each competitor is configured.

## Page loads

Simulated browsers open connections, load a page's worth of mixed files and leave. The offered load rises in steps until the server fails more than one request in 10,000, completes less than 95% of them or gets slow. The number is the highest load it sustained, in requests per second.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="img/page-load-dark.svg">
  <img alt="the highest page-load rate each server sustained, per protocol, on the same network and 40 ms away" src="img/page-load-light.svg">
</picture>

| page loads | upstreamer | best of the rest | difference |
|---|--:|--:|--:|
| HTTP/1.1 over TLS, same network | 48,000 | 32,000 (h2o) | +50% |
| HTTP/2, same network | 64,000 | 48,000 (h2o) | +33% |
| HTTP/3, same network | ≥ 32,000 | 24,000 (h2o) | at least +33% |
| HTTP/1.1 over TLS, 40 ms away | ≥ 32,000 | 24,000 (h2o) | at least +33% |
| HTTP/2, 40 ms away | ≥ 24,000 | ≥ 32,000 (h2o) | unknown |
| HTTP/3, 40 ms away | ≥ 24,000 | 16,000 (h2o) | at least +50% |

A number with ≥ is a lower bound: the test client reached its own limit before the server did. Where both servers outlasted the client, the difference is unknown.

## One thing at a time

Each test repeats one kind of request as fast as the server answers it, so it shows what that one thing costs. Requests per second, except the last row, which is memory.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="img/benchmarks-dark.svg">
  <img alt="requests per second of each server in eight tests, and its memory for 10,000 idle connections" src="img/benchmarks-light.svg">
</picture>

| test | upstreamer | best of the rest | difference |
|---|--:|--:|--:|
| HTTP/1.1 without TLS | 420,270 | 353,052 (nginx) | +19% |
| HTTP/1.1 over TLS | 386,125 | 278,268 (sozu) | +39% |
| HTTP/2 | 664,121 | 388,624 (h2o) | +71% |
| HTTP/3 | 501,118 | 361,468 (nginx) | +39% |
| Static file, HTTP/2 | ≥ 1,793,277 | 1,577,410 (h2o) | at least +14% |
| A new TLS connection per request | 30,919 | 21,857 (h2o) | +41% |
| 1 MiB uploads | 8,191 | 5,348 (sozu) | +53% |
| 1 MiB responses, HTTP/1.1 over TLS | 8,270 | 5,703 (sozu) | +45% |
| 1 MiB responses, HTTP/3 | 4,424 | 3,585 (nginx) | +23% |
| 10,000 idle TLS connections | 19.7 MiB | 67.0 MiB (h2o) | -71% |

## The machine

`desktop-nixos` is a bare-metal Intel i9-13900K running NixOS with Linux 7.3.8. CPUs 0-15 are its P-cores as SMT sibling pairs, and CPUs 16-31 are its E-cores. Every CPU runs the performance governor with turbo on, and the kernel's BPF JIT is on. Each role has CPUs of its own, pinned with `taskset`:

| role | CPUs |
|---|---|
| proxy | 2,4 |
| origin | 10-15 |
| load generator | 16-31 |

The proxy gets two P-cores, one thread on each, like the two-core hosts upstreamer runs on. Their SMT siblings stay idle. The harness runs on CPUs 0 and 1.

Every server presents the same ECDSA P-256 certificate over TLS 1.3, and every proxy forwards to the same origin, a small HTTP/1.1 server in `bench/origin` that answers with the number of bytes asked for. Each competitor runs the settings its vendor documents for production, and `nix run .#bench -- tuning` prints them with their sources.

The upstreamer measured is the nix package. The Linux programs of a release are the same code linked statically with the same C library, and no number on this page was measured on one. Compared with the package on GitHub's 4-core runners, with one worker, they served between 1.2% fewer and 2.5% more requests per second in nine tests on x86_64 and aarch64, and a second copy of the package differed from the first by up to 1.7%. With 4,000 idle TLS connections both held 13.4 MiB of resident memory.

| server | version |
|---|---|
| **upstreamer** | commit `d0f20f2d` |
| caddy | 2.11.2 |
| envoy | 1.37.2 |
| ferron | 2.7.0 |
| h2o | 2.3.0-rolling-2026-04-15 |
| haproxy | 3.3.6 |
| httpd | 2.4.66 |
| lighttpd | 1.4.82 |
| nginx | 1.29.7 |
| sozu | 1.1.1 |
| traefik | 3.7.19 |

| load generator | drives |
|---|---|
| client 0.1.1 | page loads (`bench/client`) |
| wrk 4.2.0 | HTTP/1.1 |
| h2load 1.68.1 | HTTP/2 and HTTP/3 |
| oha 1.14.0 | full handshakes |

## The network paths

Every role runs in a network namespace of its own; the client reaches the proxy over an edge link that carries the path's MTU, delay and loss, and the proxy reaches the origin over a link with the MTU alone. No root is needed, and every server sees the same network.

| path | MTU | round trip | loss each way | why |
|---|---:|---:|---:|---|
| `lan` | 1,500 | 0 ms | 0% | 1500-byte MTU, no delay or loss: a client on the proxy's own network, or a CDN or load balancer next to it |
| `inet` | 1,500 | 40 ms | 0% | 1500-byte MTU, 40 ms round trip, no loss: the median user |

`lan` is a client next to the proxy, or a CDN or load balancer in front of it: Cloudflare (2025) measured a path MTU of 1,500 bytes at the median and at p90. `inet` is the median user: half of the sessions Facebook's edge saw in 2019 had a MinRTT under 39 ms, and Google's QUIC deployment (2017) saw no TCP retransmissions at the median. No mobile profile is included: no recent published split between fixed and mobile round trips was found.

## The request mix

bench/client replays the same browser-shaped trace against every server: users arrive as a Poisson process, each opens one connection, sends a page's worth of requests on it and leaves. Over HTTP/1.1 the requests follow one another; over HTTP/2 and HTTP/3 the first goes alone, as the page's document, and the rest follow at once. Every request is distinct (`/bytes/<n>?u=<id>`), so no cache helps.

| type | share of requests | response size p10 / p25 / p50 / p75 / p90 (KiB) | tail index |
|---|---:|---|---:|
| html | 5.3% | 0 / 0 / 0.19 / 3.77 / 30 | 2.41 |
| css | 14.0% | 0.24 / 0.64 / 1.73 / 6.89 / 25.43 | 1.56 |
| font | 7.0% | 8.59 / 14.98 / 22.55 / 47 / 78.42 | 3.67 |
| js | 38.6% | 0.43 / 1.2 / 4.7 / 21.9 / 84.63 | 1.6 |
| image | 35.1% | 0.04 / 0.64 / 7.9 / 48.08 / 183.36 | 2.38 |

Requests per connection: one with probability 0.5, else a Pareto tail (HTTP/1.1: mean 3, median 1; HTTP/2: mean 8, median 1, p90 10, Cloudflare 2025). HTTP/3 has no published distribution and uses HTTP/2's. 40% of sessions belong to returning users, who resume TLS and QUIC sessions with their last ticket and send no early data (Cloudflare 2017: about 40% of HTTPS connections resume). Cookies follow Paul Calvano's HTTP Archive analysis (median 161 B, p95 681 B). Slow readers are off.

Sources of the mix: the Web Almanac 2025 Page Weight chapter and the data behind its figures, desktop home pages of HTTP Archive's July 2025 crawl. The shares are the median page's requests per type (3 HTML, 8 CSS, 4 font, 22 JavaScript, 20 image of its 80; the other 23, JSON, video, audio, XML, text and the rest, are left out). The sizes are the per-response quantiles of each type. The tables stop at p90, so each tail is fitted to the page's bytes of that type over its requests of that type; the mix's mean response is 35.1 KiB, against 35.8 KB for the whole page. Facebook (IMC 2019) reports over half of all responses under 6 KB; 52% of the mix's are.

## Every server's page loads

Each server starts once per test and repetition and climbs a ladder of offered rates without restarting: 2 seconds to settle and 8 measured per rate, until it does not sustain one. Each rate is a third or a half more than the one before. The number is the median of three climbs.

A rate is sustained when at least 95% of its offered requests completed in the window, at most one in 10,000 failed, the request p99 stayed within its limit, and nothing flagged the load generator, the host or the network. The limit is 1 second on `lan`. On a path with delay the path sets much of each request's time, so the limit is twice what the client measures against its own sink there, if that is more, and the client waits for the window's sessions to end before it counts their requests.

The ladder stops at the highest rate the client itself sustains against a sink. A server that sustains that rate, or whose climb ended only because the client fell behind its own schedule, could do more, and its number carries ≥.

Proxy CPU is the CPU time of the proxy's processes over the requests completed in the window. The kernel's packet work in softirq is charged to no process, so it is not in it.

### HTTP/1.1 over TLS, same network (`lan`)

| server | sustained, req/s | each climb |
|---|--:|--:|
| **upstreamer** | 48,000 | 32k, 48k, 48k |
| h2o | 32,000 | 32k, 32k, 32k |
| envoy | 24,000 | 16k, 24k, 24k |
| ferron | 24,000 | 24k, 24k, 24k |
| nginx | 24,000 | 24k, 24k, 24k |
| haproxy | 16,000 | 16k, 16k, 16k |
| httpd | 16,000 | 16k, 16k, 16k |
| lighttpd | 16,000 | 16k, 16k, 16k |
| caddy | 12,000 | 12k, 12k, 12k |
| traefik | 12,000 | 12k, 12k, 12k |
| sozu | 4,000 | 4k, 4k, 4k |

Request p99, in ms, at each rate:

| server | 3k/s | 4k/s | 6k/s | 8k/s | 12k/s | 16k/s | 24k/s | 32k/s | 48k/s |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| **upstreamer** | 0.7 | 0.6 | 0.6 | 0.6 | 0.6 | 0.7 | 0.8 | 0.9 | 2.5 |
| h2o | 0.7 | 0.6 | 0.6 | 0.6 | 0.7 | 0.7 | 1.1 | 197.4 | - |
| envoy | 0.7 | 0.7 | 0.7 | 0.7 | 1.0 | 1.2 | 10.8 | - | - |
| ferron | 0.8 | 0.7 | 0.8 | 0.8 | 0.9 | 1.1 | 3.7 | - | - |
| nginx | 0.8 | 0.8 | 0.8 | 0.9 | 1.1 | 1.6 | 81.9 | - | - |
| haproxy | 1.1 | 1.1 | 1.2 | 1.2 | 1.6 | 3.4 | - | - | - |
| httpd | 0.9 | 0.9 | 1.0 | 1.2 | 2.6 | 15.1 | - | - | - |
| lighttpd | 0.7 | 0.7 | 0.7 | 0.8 | 0.9 | 1.2 | - | - | - |
| caddy | 0.9 | 1.0 | 1.4 | 2.5 | 6.4 | - | - | - | - |
| traefik | 0.9 | 1.0 | 1.4 | 2.4 | 10.5 | - | - | - | - |
| sozu | 0.7 | 1.6 | - | - | - | - | - | - | - |

Proxy CPU per request, in µs, at each rate:

| server | 3k/s | 4k/s | 6k/s | 8k/s | 12k/s | 16k/s | 24k/s | 32k/s | 48k/s |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| **upstreamer** | 38.0 | 37.6 | 36.8 | 36.3 | 35.2 | 34.6 | 34.0 | 33.7 | 32.7 |
| h2o | 49.8 | 49.1 | 47.2 | 46.6 | 45.2 | 45.0 | 44.2 | 43.7 | - |
| envoy | 81.1 | 81.1 | 79.9 | 78.6 | 76.7 | 75.6 | 73.1 | - | - |
| ferron | 70.5 | 70.0 | 68.5 | 67.9 | 66.5 | 66.7 | 63.5 | - | - |
| nginx | 79.7 | 79.6 | 78.8 | 78.4 | 76.3 | 75.8 | 74.9 | - | - |
| haproxy | 104.3 | 103.0 | 101.9 | 100.9 | 98.4 | 97.3 | - | - | - |
| httpd | 113.5 | 112.7 | 112.8 | 112.4 | 111.5 | 110.5 | - | - | - |
| lighttpd | 77.4 | 77.3 | 76.9 | 76.1 | 74.2 | 73.7 | - | - | - |
| caddy | 135.2 | 134.5 | 131.4 | 127.3 | 118.1 | - | - | - | - |
| traefik | 126.7 | 125.3 | 121.4 | 117.5 | 102.4 | - | - | - | - |
| sozu | 49.0 | 133.2 | - | - | - | - | - | - | - |

Peak proxy memory (PSS), in MiB, at each rate:

| server | 3k/s | 4k/s | 6k/s | 8k/s | 12k/s | 16k/s | 24k/s | 32k/s | 48k/s |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| **upstreamer** | 8 | 8 | 8 | 8 | 8 | 9 | 25 | 16 | 17 |
| h2o | 27 | 31 | 36 | 34 | 36 | 40 | 45 | 60 | - |
| envoy | 58 | 58 | 58 | 58 | 62 | 62 | 73 | - | - |
| ferron | 32 | 32 | 33 | 34 | 37 | 98 | 127 | - | - |
| nginx | 66 | 66 | 66 | 66 | 66 | 66 | 71 | - | - |
| haproxy | 38 | 38 | 38 | 38 | 39 | 53 | - | - | - |
| httpd | 249 | 258 | 266 | 273 | 284 | 338 | - | - | - |
| lighttpd | 9 | 9 | 9 | 9 | 9 | 11 | - | - | - |
| caddy | 49 | 50 | 51 | 53 | 56 | - | - | - | - |
| traefik | 96 | 98 | 100 | 103 | 121 | - | - | - | - |
| sozu | 12 | 12 | - | - | - | - | - | - | - |

### HTTP/2, same network (`lan`)

| server | sustained, req/s | each climb |
|---|--:|--:|
| **upstreamer** | 64,000 | 48k, 64k, 64k |
| h2o | 48,000 | 48k, 48k, 48k |
| ferron | 32,000 | 32k, 32k, 32k |
| haproxy | 32,000 | 32k, 32k, 32k |
| nginx | 32,000 | 32k, 32k, 32k |
| lighttpd | 24,000 | < 4k, 24k, 24k |
| envoy | 16,000 | 12k, 16k, 16k |
| httpd | 16,000 | 6k, 16k, 16k |
| caddy | 12,000 | 12k, 12k, 12k |
| traefik | 12,000 | 12k, 12k, 12k |

Request p99, in ms, at each rate:

| server | 4k/s | 6k/s | 8k/s | 12k/s | 16k/s | 24k/s | 32k/s | 48k/s | 64k/s |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| **upstreamer** | 15.1 | 15.6 | 15.4 | 15.8 | 17.8 | 18.6 | 20.8 | 31.4 | 739.6 |
| h2o | 15.2 | 15.8 | 15.8 | 17.2 | 18.0 | 24.2 | 38.4 | 220.0 | - |
| ferron | 19.9 | 20.2 | 20.7 | 22.0 | 23.1 | 32.9 | 80.8 | - | - |
| haproxy | 16.5 | 17.5 | 17.4 | 17.9 | 18.8 | 24.6 | 28.9 | - | - |
| nginx | 18.2 | 18.6 | 19.1 | 20.5 | 21.1 | 22.6 | 31.4 | - | - |
| lighttpd | 25.1 | 25.7 | 27.9 | 31.6 | 40.1 | 119.6 | - | - | - |
| envoy | 81.2 | 82.3 | 137.6 | 217.3 | 489.0 | - | - | - | - |
| httpd | 25.7 | 28.0 | 30.7 | 52.6 | 155.1 | - | - | - | - |
| caddy | 39.8 | 46.1 | 53.2 | 77.2 | - | - | - | - | - |
| traefik | 43.1 | 48.0 | 56.3 | 81.1 | - | - | - | - | - |

Proxy CPU per request, in µs, at each rate:

| server | 4k/s | 6k/s | 8k/s | 12k/s | 16k/s | 24k/s | 32k/s | 48k/s | 64k/s |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| **upstreamer** | 24.1 | 23.4 | 22.5 | 22.5 | 22.5 | 22.2 | 21.9 | 21.8 | 26.0 |
| h2o | 32.2 | 31.1 | 30.1 | 30.6 | 30.4 | 30.0 | 29.7 | 30.9 | - |
| ferron | 51.7 | 50.2 | 49.0 | 49.3 | 49.1 | 48.7 | 49.0 | - | - |
| haproxy | 51.5 | 50.4 | 49.3 | 50.3 | 50.2 | 49.8 | 49.2 | - | - |
| nginx | 46.9 | 46.0 | 45.1 | 46.1 | 46.2 | 46.0 | 45.5 | - | - |
| lighttpd | 54.8 | 54.3 | 54.0 | 53.3 | 52.5 | 54.2 | - | - | - |
| envoy | 78.7 | 80.8 | 82.6 | 83.8 | 89.1 | - | - | - | - |
| httpd | 91.9 | 90.0 | 94.6 | 94.5 | 95.2 | - | - | - | - |
| caddy | 113.9 | 109.8 | 107.2 | 107.6 | - | - | - | - | - |
| traefik | 105.0 | 99.3 | 97.3 | 97.4 | - | - | - | - | - |

Peak proxy memory (PSS), in MiB, at each rate:

| server | 4k/s | 6k/s | 8k/s | 12k/s | 16k/s | 24k/s | 32k/s | 48k/s | 64k/s |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| **upstreamer** | 15 | 18 | 19 | 22 | 24 | 27 | 32 | 47 | 243 |
| h2o | 75 | 85 | 96 | 110 | 122 | 153 | 185 | 419 | - |
| ferron | 120 | 124 | 132 | 149 | 163 | 227 | 458 | - | - |
| haproxy | 42 | 42 | 43 | 44 | 46 | 47 | 50 | - | - |
| nginx | 70 | 73 | 73 | 73 | 76 | 74 | 76 | - | - |
| lighttpd | 10 | 10 | 10 | 10 | 11 | 14 | - | - | - |
| envoy | 76 | 82 | 83 | 95 | 127 | - | - | - | - |
| httpd | 429 | 532 | 630 | 805 | 1,044 | - | - | - | - |
| caddy | 76 | 80 | 89 | 97 | - | - | - | - | - |
| traefik | 176 | 182 | 196 | 229 | - | - | - | - | - |

### HTTP/3, same network (`lan`)

| server | sustained, req/s | each climb |
|---|--:|--:|
| **upstreamer** | ≥ 32,000 | 32k, 32k, 32k |
| h2o | 24,000 | 24k, 24k, 24k |
| haproxy | 16,000 | 16k, 16k, 16k |
| nginx | 16,000 | 16k, 16k, 16k |
| traefik | 12,000 | 8k, 12k, 12k |
| caddy | 8,000 | 6k, 8k, 8k |
| envoy | 8,000 | 8k, 8k, 12k |

Request p99, in ms, at each rate:

| server | 1.5k/s | 2k/s | 3k/s | 4k/s | 6k/s | 8k/s | 12k/s | 16k/s | 24k/s | 32k/s |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| **upstreamer** | 49.5 | 44.2 | 41.1 | 44.1 | 45.0 | 49.0 | 52.4 | 57.6 | 86.2 | 347.6 |
| h2o | 45.6 | 45.6 | 41.0 | 45.1 | 49.2 | 55.7 | 62.3 | 74.6 | 168.8 | - |
| haproxy | 54.2 | 52.7 | 49.6 | 53.2 | 55.2 | 62.4 | 75.6 | 140.8 | - | - |
| nginx | 53.7 | 58.2 | 53.4 | 56.8 | 58.4 | 73.2 | 95.6 | 185.0 | - | - |
| traefik | 61.1 | 57.1 | 57.5 | 70.8 | 88.6 | 147.6 | 394.6 | - | - | - |
| caddy | 82.7 | 77.6 | 82.9 | 97.0 | 124.5 | 723.5 | - | - | - | - |
| envoy | 435.5 | 365.1 | 334.1 | 346.4 | 394.0 | 370.7 | - | - | - | - |

Proxy CPU per request, in µs, at each rate:

| server | 1.5k/s | 2k/s | 3k/s | 4k/s | 6k/s | 8k/s | 12k/s | 16k/s | 24k/s | 32k/s |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| **upstreamer** | 54.5 | 51.8 | 51.7 | 48.3 | 47.2 | 46.1 | 45.2 | 44.6 | 43.2 | 41.7 |
| h2o | 58.2 | 55.2 | 55.0 | 52.4 | 51.3 | 50.2 | 49.9 | 49.3 | 48.1 | - |
| haproxy | 98.5 | 96.3 | 98.5 | 93.9 | 92.6 | 89.3 | 86.9 | 85.7 | - | - |
| nginx | 84.2 | 81.6 | 82.4 | 77.2 | 75.8 | 74.8 | 75.9 | 78.1 | - | - |
| traefik | 153.4 | 148.3 | 149.3 | 138.6 | 130.7 | 124.8 | 122.5 | - | - | - |
| caddy | 174.8 | 175.9 | 169.5 | 166.1 | 166.2 | 158.4 | - | - | - | - |
| envoy | 149.0 | 146.1 | 146.5 | 138.4 | 136.5 | 133.3 | - | - | - | - |

Peak proxy memory (PSS), in MiB, at each rate:

| server | 1.5k/s | 2k/s | 3k/s | 4k/s | 6k/s | 8k/s | 12k/s | 16k/s | 24k/s | 32k/s |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| **upstreamer** | 40 | 47 | 47 | 51 | 52 | 58 | 72 | 79 | 124 | 270 |
| h2o | 100 | 163 | 264 | 381 | 548 | 750 | 1,040 | 1,377 | 1,792 | - |
| haproxy | 44 | 44 | 44 | 45 | 45 | 46 | 50 | 64 | - | - |
| nginx | 83 | 85 | 90 | 95 | 105 | 111 | 140 | 179 | - | - |
| traefik | 136 | 136 | 138 | 149 | 166 | 176 | 290 | - | - | - |
| caddy | 204 | 406 | 669 | 1,087 | 1,599 | 2,731 | - | - | - | - |
| envoy | 80 | 83 | 89 | 95 | 108 | 117 | - | - | - | - |

### HTTP/1.1 over TLS, 40 ms away (`inet`)

| server | sustained, req/s | each climb |
|---|--:|--:|
| **upstreamer** | ≥ 32,000 | 32k, 32k, 32k |
| h2o | 24,000 | 24k, 24k, 24k |
| envoy | 16,000 | 16k, 16k, 16k |
| ferron | 16,000 | 16k, 16k, 16k |
| lighttpd | 16,000 | 16k, 16k, 16k |
| nginx | 16,000 | 16k, 16k, 16k |
| haproxy | 12,000 | 12k, 12k, 12k |
| caddy | 8,000 | 8k, 8k, 8k |
| httpd | 8,000 | 8k, 8k, 8k |
| traefik | 8,000 | 8k, 8k, 8k |
| sozu | 3,000 | 3k, 3k, 3k |

Request p99, in ms, at each rate:

| server | 1.5k/s | 2k/s | 3k/s | 4k/s | 6k/s | 8k/s | 12k/s | 16k/s | 24k/s | 32k/s |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| **upstreamer** | 280.8 | 280.6 | 280.6 | 280.6 | 280.6 | 280.8 | 280.8 | 281.1 | 281.9 | 825.3 |
| h2o | 280.8 | 280.8 | 280.6 | 280.6 | 280.8 | 280.8 | 280.8 | 296.2 | 321.8 | - |
| envoy | 280.8 | 280.6 | 280.6 | 280.6 | 280.8 | 280.8 | 284.2 | 283.4 | - | - |
| ferron | 280.8 | 280.8 | 280.8 | 280.8 | 280.8 | 280.8 | 281.1 | 282.6 | - | - |
| lighttpd | 280.8 | 280.8 | 280.6 | 280.6 | 280.8 | 280.8 | 281.1 | 284.2 | - | - |
| nginx | 280.8 | 280.8 | 280.8 | 280.8 | 280.8 | 280.8 | 465.2 | 340.0 | - | - |
| haproxy | 281.1 | 281.1 | 281.1 | 281.1 | 281.1 | 281.1 | 282.9 | - | - | - |
| caddy | 280.8 | 280.8 | 280.8 | 280.8 | 280.8 | 282.1 | - | - | - | - |
| httpd | 280.8 | 280.8 | 280.8 | 280.8 | 280.8 | 280.8 | - | - | - | - |
| traefik | 280.8 | 280.8 | 280.8 | 280.8 | 280.8 | 282.6 | - | - | - | - |
| sozu | 280.8 | 280.8 | 281.1 | - | - | - | - | - | - | - |

Proxy CPU per request, in µs, at each rate:

| server | 1.5k/s | 2k/s | 3k/s | 4k/s | 6k/s | 8k/s | 12k/s | 16k/s | 24k/s | 32k/s |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| **upstreamer** | 49.4 | 47.4 | 46.1 | 45.0 | 45.0 | 44.7 | 45.3 | 45.8 | 46.2 | 55.4 |
| h2o | 62.0 | 59.5 | 57.9 | 56.8 | 56.8 | 57.4 | 57.8 | 56.5 | 57.8 | - |
| envoy | 99.7 | 97.7 | 96.6 | 95.4 | 96.8 | 95.8 | 96.1 | 94.6 | - | - |
| ferron | 87.7 | 85.7 | 84.6 | 83.8 | 84.3 | 83.8 | 81.6 | 79.9 | - | - |
| lighttpd | 95.7 | 94.1 | 94.0 | 92.8 | 94.1 | 94.0 | 95.2 | 93.0 | - | - |
| nginx | 96.6 | 94.7 | 94.3 | 92.0 | 92.8 | 92.7 | 92.0 | 92.6 | - | - |
| haproxy | 119.1 | 116.5 | 115.8 | 114.4 | 115.3 | 115.3 | 113.8 | - | - | - |
| caddy | 154.8 | 151.6 | 149.9 | 147.7 | 145.0 | 135.8 | - | - | - | - |
| httpd | 133.5 | 129.3 | 128.8 | 127.8 | 130.3 | 131.6 | - | - | - | - |
| traefik | 142.1 | 139.5 | 137.6 | 135.3 | 130.9 | 119.8 | - | - | - | - |
| sozu | 63.2 | 61.9 | 159.2 | - | - | - | - | - | - | - |

Peak proxy memory (PSS), in MiB, at each rate:

| server | 1.5k/s | 2k/s | 3k/s | 4k/s | 6k/s | 8k/s | 12k/s | 16k/s | 24k/s | 32k/s |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| **upstreamer** | 11 | 12 | 15 | 19 | 28 | 36 | 53 | 64 | 102 | 679 |
| h2o | 36 | 43 | 52 | 60 | 68 | 78 | 97 | 128 | 177 | - |
| envoy | 62 | 63 | 66 | 68 | 76 | 79 | 126 | 126 | - | - |
| ferron | 46 | 49 | 59 | 66 | 87 | 96 | 164 | 326 | - | - |
| lighttpd | 14 | 16 | 19 | 23 | 29 | 35 | 69 | 73 | - | - |
| nginx | 71 | 73 | 76 | 79 | 86 | 91 | 116 | 117 | - | - |
| haproxy | 43 | 44 | 47 | 50 | 56 | 61 | 88 | - | - | - |
| caddy | 59 | 62 | 68 | 74 | 88 | 104 | - | - | - | - |
| httpd | 266 | 296 | 329 | 358 | 403 | 447 | - | - | - | - |
| traefik | 108 | 112 | 121 | 130 | 155 | 187 | - | - | - | - |
| sozu | 18 | 20 | 23 | - | - | - | - | - | - | - |

### HTTP/2, 40 ms away (`inet`)

| server | sustained, req/s | each climb |
|---|--:|--:|
| h2o | ≥ 32,000 | 32k, 32k, 32k |
| **upstreamer** | ≥ 24,000 | 24k, 24k, 32k |
| ferron | 24,000 | 24k, 24k, 24k |
| haproxy | 24,000 | 24k, 24k, 24k |
| nginx | 24,000 | 24k, 24k, 24k |
| envoy | 12,000 | 12k, 12k, 12k |
| httpd | 12,000 | 12k, 12k, 12k |
| caddy | 8,000 | 8k, 8k, 8k |
| traefik | 8,000 | 8k, 8k, 12k |
| lighttpd | < 1,500 | < 1.5k, < 1.5k, < 1.5k |

Request p99, in ms, at each rate:

| server | 1.5k/s | 2k/s | 3k/s | 4k/s | 6k/s | 8k/s | 12k/s | 16k/s | 24k/s | 32k/s |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| h2o | 642.0 | 603.6 | 602.6 | 603.6 | 603.1 | 603.1 | 603.1 | 604.2 | 680.4 | 978.4 |
| **upstreamer** | 565.2 | 566.8 | 527.4 | 529.4 | 530.9 | 566.3 | 533.0 | 568.8 | 577.0 | - |
| ferron | 525.8 | 525.3 | 525.3 | 526.8 | 525.8 | 527.4 | 528.9 | 534.0 | 804.4 | - |
| haproxy | 606.2 | 605.7 | 566.3 | 566.3 | 568.3 | 569.9 | 573.4 | 577.0 | 628.7 | - |
| nginx | 567.3 | 567.3 | 565.2 | 567.8 | 529.4 | 532.5 | 539.6 | 568.3 | 587.8 | - |
| envoy | 567.8 | 568.8 | 567.3 | 539.6 | 563.7 | 566.3 | 615.9 | - | - | - |
| httpd | 566.3 | 570.4 | 569.3 | 570.9 | 538.6 | 574.5 | 709.1 | - | - | - |
| caddy | 526.3 | 527.9 | 525.3 | 525.3 | 526.8 | 533.5 | - | - | - | - |
| traefik | 525.8 | 529.4 | 497.4 | 528.4 | 526.8 | 536.1 | - | - | - | - |

Proxy CPU per request, in µs, at each rate:

| server | 1.5k/s | 2k/s | 3k/s | 4k/s | 6k/s | 8k/s | 12k/s | 16k/s | 24k/s | 32k/s |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| h2o | 43.8 | 42.0 | 42.3 | 40.8 | 40.7 | 40.6 | 41.0 | 41.8 | 41.9 | 43.8 |
| **upstreamer** | 35.5 | 33.3 | 33.6 | 32.4 | 32.4 | 31.9 | 32.1 | 32.5 | 32.8 | - |
| ferron | 64.5 | 60.9 | 61.2 | 59.8 | 59.5 | 59.3 | 58.9 | 60.0 | 61.5 | - |
| haproxy | 64.7 | 62.8 | 64.8 | 64.7 | 64.1 | 61.1 | 61.4 | 62.6 | 63.4 | - |
| nginx | 59.7 | 57.9 | 59.6 | 57.6 | 57.0 | 56.8 | 57.6 | 58.3 | 58.1 | - |
| envoy | 76.1 | 74.6 | 75.6 | 75.3 | 76.1 | 77.5 | 81.1 | - | - | - |
| httpd | 113.6 | 109.6 | 111.6 | 108.2 | 107.5 | 107.9 | 111.0 | - | - | - |
| caddy | 124.9 | 123.2 | 123.4 | 120.0 | 117.2 | 112.2 | - | - | - | - |
| traefik | 117.4 | 114.5 | 114.7 | 111.0 | 110.9 | 106.6 | - | - | - | - |

Peak proxy memory (PSS), in MiB, at each rate:

| server | 1.5k/s | 2k/s | 3k/s | 4k/s | 6k/s | 8k/s | 12k/s | 16k/s | 24k/s | 32k/s |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| h2o | 69 | 85 | 104 | 123 | 154 | 174 | 237 | 283 | 453 | 655 |
| **upstreamer** | 24 | 27 | 33 | 37 | 47 | 54 | 68 | 92 | 122 | - |
| ferron | 115 | 127 | 152 | 188 | 224 | 282 | 344 | 481 | 1,233 | - |
| haproxy | 49 | 52 | 56 | 58 | 65 | 73 | 87 | 106 | 179 | - |
| nginx | 81 | 82 | 87 | 90 | 99 | 105 | 123 | 137 | 168 | - |
| envoy | 75 | 78 | 84 | 89 | 97 | 101 | 129 | - | - | - |
| httpd | 411 | 519 | 615 | 718 | 846 | 1,010 | 1,353 | - | - | - |
| caddy | 95 | 107 | 120 | 138 | 170 | 186 | - | - | - | - |
| traefik | 173 | 204 | 219 | 242 | 309 | 325 | - | - | - | - |

### HTTP/3, 40 ms away (`inet`)

| server | sustained, req/s | each climb |
|---|--:|--:|
| **upstreamer** | ≥ 24,000 | 24k, 24k, 24k |
| h2o | 16,000 | 16k, 16k, 24k |
| nginx | 16,000 | 12k, 16k, 16k |
| haproxy | 12,000 | 12k, 12k, 12k |
| caddy | 8,000 | 6k, 8k, 8k |
| envoy | 8,000 | 6k, 8k, 8k |
| traefik | 8,000 | 8k, 8k, 8k |

Request p99, in ms, at each rate:

| server | 1k/s | 1.5k/s | 2k/s | 3k/s | 4k/s | 6k/s | 8k/s | 12k/s | 16k/s | 24k/s |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| **upstreamer** | 798.2 | 798.2 | 774.1 | 1,696.8 | 773.1 | 745.0 | 978.9 | 762.9 | 889.3 | 1,066.0 |
| h2o | 5,546.0 | 5,476.4 | 4,853.8 | 4,698.1 | 4,210.7 | 4,333.6 | 3,694.6 | 3,854.3 | 4,821.0 | - |
| nginx | 6,754.3 | 4,175.9 | 3,659.8 | 3,414.0 | 3,303.4 | 3,293.2 | 3,094.5 | 2,893.8 | 4,235.3 | - |
| haproxy | 1,924.1 | 1,944.6 | 1,858.6 | 1,924.1 | 1,813.5 | 1,838.1 | 1,927.2 | 3,684.4 | - | - |
| caddy | 736.8 | 802.8 | 844.3 | 1,691.6 | 897.0 | 3,153.9 | 6,889.5 | - | - | - |
| envoy | 746.0 | 765.4 | 739.3 | 1,421.3 | 756.2 | 766.5 | 854.0 | - | - | - |
| traefik | 739.3 | 751.6 | 967.2 | 1,725.4 | 852.0 | 1,424.4 | 5,472.3 | - | - | - |

Proxy CPU per request, in µs, at each rate:

| server | 1k/s | 1.5k/s | 2k/s | 3k/s | 4k/s | 6k/s | 8k/s | 12k/s | 16k/s | 24k/s |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| **upstreamer** | 69.7 | 63.5 | 61.8 | 62.2 | 59.7 | 59.1 | 59.6 | 60.2 | 61.3 | 62.4 |
| h2o | 71.2 | 70.1 | 66.2 | 65.0 | 63.7 | 63.4 | 63.2 | 62.8 | 62.1 | - |
| nginx | 102.3 | 96.7 | 93.9 | 96.2 | 94.3 | 95.2 | 95.2 | 96.9 | 100.1 | - |
| haproxy | 137.0 | 128.7 | 130.2 | 135.9 | 133.1 | 137.4 | 138.6 | 144.4 | - | - |
| caddy | 255.3 | 245.0 | 245.8 | 253.8 | 246.0 | 207.9 | 220.7 | - | - | - |
| envoy | 183.1 | 170.6 | 165.3 | 168.4 | 163.5 | 162.5 | 167.3 | - | - | - |
| traefik | 226.0 | 205.0 | 200.0 | 200.7 | 189.4 | 165.7 | 166.9 | - | - | - |

Peak proxy memory (PSS), in MiB, at each rate:

| server | 1k/s | 1.5k/s | 2k/s | 3k/s | 4k/s | 6k/s | 8k/s | 12k/s | 16k/s | 24k/s |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| **upstreamer** | 47 | 57 | 70 | 95 | 96 | 124 | 174 | 222 | 287 | 474 |
| h2o | 137 | 200 | 282 | 360 | 507 | 694 | 918 | 1,205 | 1,516 | - |
| nginx | 115 | 133 | 143 | 171 | 199 | 257 | 321 | 460 | 640 | - |
| haproxy | 57 | 62 | 69 | 78 | 89 | 112 | 133 | 272 | - | - |
| caddy | 163 | 317 | 520 | 817 | 1,196 | 2,123 | 2,924 | - | - | - |
| envoy | 96 | 103 | 116 | 132 | 145 | 178 | 197 | - | - | - |
| traefik | 145 | 162 | 170 | 194 | 210 | 367 | 688 | - | - | - |

## Every server, one thing at a time

Each number is the median of three runs on `lan`, 10 seconds each after 3 of warm-up. The load is closed loop: each connection sends its next request as soon as the answer arrives, so requests per second is the most the server delivers at that concurrency. A run counts only if every request succeeded with the expected size, the origin saw as many requests as were sent, and nothing else used the machine.

### `h1`

HTTP/1.1 cleartext, keep-alive, 1 KiB response.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| direct (no proxy) | 1,038,504 | 1,037,436 | 1,040,396 | 0.28 |  |
| **upstreamer** | 420,270 | 419,216 | 421,350 | 0.65 | 2.9 |
| nginx | 353,052 | 352,603 | 353,540 | 0.77 | 3.8 |
| h2o | 298,675 | 296,447 | 298,730 | 1.10 | 4.9 |
| sozu | 295,603 | 294,680 | 296,437 | 0.92 | 4.9 |
| haproxy | 252,101 | 250,780 | 252,165 | 1.20 | 6.0 |
| lighttpd | 136,773 | 136,339 | 137,953 | 2.02 | 8.1 |
| ferron | 123,753 | 108,435 | 132,333 | 3.89 | 13.1 |
| httpd | 111,146 | 103,969 | 111,491 | 10.70 | 15.5 |
| envoy | 107,541 | 106,775 | 107,736 | 2.59 | 16.5 |
| traefik \* | 74,253 | 73,490 | 74,563 | 9.10 | 18.4 |
| caddy | 67,376 | 66,184 | 67,588 | 8.68 | 26.0 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

### `h1-tls`

HTTP/1.1 over TLS 1.3, keep-alive, 1 KiB response.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 386,125 | 385,861 | 386,846 | 0.73 | 3.3 |
| sozu | 278,268 | 276,931 | 278,677 | 0.97 | 5.2 |
| nginx | 275,309 | 274,546 | 275,377 | 1.00 | 5.4 |
| h2o | 265,864 | 264,162 | 265,971 | 1.26 | 5.7 |
| haproxy | 201,233 | 199,948 | 202,304 | 1.49 | 7.9 |
| ferron | 121,434 | 107,244 | 127,203 | 2.94 | 13.9 |
| lighttpd | 121,070 | 120,503 | 121,449 | 2.33 | 9.8 |
| envoy | 100,539 | 100,354 | 101,214 | 2.71 | 17.8 |
| httpd | 93,205 | 93,167 | 93,595 | 11.36 | 18.8 |
| traefik \* | 68,709 | 67,396 | 69,218 | 9.86 | 19.7 |
| caddy | 63,404 | 63,282 | 63,445 | 9.66 | 27.3 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

### `h2-tls`

HTTP/2 over TLS 1.3, 32 connections x 8 streams, 1 KiB response.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 664,121 | 657,588 | 665,019 | 0.44 | 2.0 |
| h2o | 388,624 | 384,548 | 390,612 | 0.94 | 4.0 |
| nginx | 319,640 | 317,040 | 320,804 | 0.89 | 4.7 |
| haproxy | 234,828 | 233,717 | 236,768 | 1.33 | 6.9 |
| lighttpd | 141,168 | 140,395 | 141,359 | 2.73 | 8.1 |
| envoy | 111,431 | 111,043 | 111,726 | 3.09 | 16.6 |
| ferron \* | 78,614 | 78,569 | 79,446 | 4.13 | 16.4 |
| httpd | 77,174 | 76,589 | 77,836 | 9.45 | 24.0 |
| traefik | 53,499 | 52,956 | 54,550 | 12.35 | 32.7 |
| caddy | 48,564 | 48,227 | 49,237 | 11.66 | 37.1 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| sozu | sozu 1.1.1 advertises only http/1.1 in ALPN; its HTTP/2 frontend is compiled out |

### `h3`

HTTP/3 over QUIC, 32 connections x 8 streams, 1 KiB response.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 501,118 | 495,675 | 501,634 | 0.72 | 2.9 |
| nginx | 361,468 | 357,982 | 366,337 | 0.99 | 4.4 |
| haproxy | 187,145 | 186,285 | 187,307 | 3.03 | 9.0 |
| traefik | 59,853 | 59,570 | 60,350 | 10.43 | 30.8 |
| envoy | 52,233 | 52,018 | 52,512 | 6.96 | 35.1 |
| caddy | 46,537 | 46,500 | 47,142 | 10.91 | 39.9 |
| h2o \* | 11,025 | 11,000 | 11,314 | 26.09 | 5.9 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| ferron | ferron 2.7.0 sends STOP_SENDING (code 0) on every HTTP/3 request stream; h2load counts each request as failed |
| httpd | httpd has no HTTP/3 or QUIC support |
| lighttpd | lighttpd has no HTTP/3 or QUIC support |
| sozu | sozu has no QUIC listener |

### `tls-handshake`

HTTP/1.1 over TLS 1.3, full handshake per request (new connection each time).

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 30,919 | 30,847 | 30,986 | 4.09 | 57.9 |
| h2o | 21,857 | 21,751 | 22,027 | 6.13 | 83.5 |
| sozu | 19,641 | 19,640 | 19,661 | 6.62 | 87.9 |
| envoy | 17,101 | 17,078 | 17,151 | 6.74 | 108.7 |
| ferron | 14,815 | 14,795 | 14,884 | 7.63 | 120.7 |
| lighttpd | 13,127 | 13,028 | 13,133 | 7.96 | 137.8 |
| nginx | 12,286 | 12,266 | 12,410 | 9.73 | 154.1 |
| traefik | 10,078 | 10,068 | 10,086 | 13.59 | 185.1 |
| caddy | 9,909 | 9,904 | 9,920 | 13.16 | 189.2 |
| haproxy | 9,886 | 9,831 | 9,931 | 6.83 | 188.4 |
| httpd | 9,350 | 8,850 | 9,372 | 20.89 | 203.1 |

### `static-h2`

1 KiB static file over TLS 1.3 + HTTP/2, 32 connections x 8 streams.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** † | 1,793,277 | 1,765,759 | 1,824,263 | 0.14 | 0.7 |
| h2o | 1,577,410 | 1,576,464 | 1,577,450 | 0.20 | 1.1 |
| lighttpd | 1,353,781 | 1,353,487 | 1,358,435 | 0.25 | 1.3 |
| nginx | 423,030 | 419,258 | 425,067 | 0.65 | 4.1 |
| httpd | 94,371 | 94,306 | 94,650 | 8.76 | 20.5 |
| ferron \* | 87,230 | 86,705 | 165,164 | 3.54 | 12.4 |
| caddy | 62,816 | 62,766 | 62,986 | 9.16 | 29.8 |

† the load generator saturated in every run, so this is a lower bound.

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| envoy | proxy only; has no static file server |
| haproxy | proxy only; has no static file server |
| sozu | proxy only; has no static file server |
| traefik | proxy only; has no static file server |

### `large-response`

HTTP/1.1 over TLS 1.3, keep-alive, 1 MiB response.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 8,270 | 8,264 | 8,270 | 5.57 | 175.6 |
| sozu | 5,703 | 5,696 | 5,765 | 7.78 | 261.6 |
| h2o | 5,372 | 5,363 | 5,406 | 9.46 | 312.8 |
| traefik | 4,939 | 4,887 | 5,151 | 18.45 | 303.7 |
| nginx | 4,586 | 4,560 | 4,616 | 14.99 | 348.3 |
| caddy \* | 4,554 | 4,542 | 4,564 | 20.79 | 307.5 |
| ferron \* | 4,515 | 3,026 | 5,258 | 13.31 | 307.4 |
| envoy | 4,316 | 4,314 | 4,332 | 9.00 | 348.3 |
| lighttpd | 4,014 | 4,014 | 4,015 | 9.69 | 367.6 |
| haproxy | 3,723 | 3,673 | 3,749 | 12.40 | 403.0 |
| httpd | 3,295 | 3,288 | 3,295 | 36.34 | 495.8 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

### `large-response-h3`

HTTP/3 over QUIC, 32 connections, 1 MiB response.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 4,424 | 4,420 | 4,424 | 8.19 | 395.9 |
| nginx | 3,585 | 3,581 | 3,589 | 10.13 | 488.6 |
| h2o | 3,191 | 3,187 | 3,207 | 59.52 | 518.7 |
| caddy | 1,970 | 1,968 | 1,980 | 27.39 | 895.5 |
| haproxy | 1,915 | 1,904 | 1,915 | 19.08 | 900.0 |
| traefik | 1,817 | 1,808 | 1,819 | 29.77 | 969.2 |
| envoy | 1,688 | 1,682 | 1,696 | 21.19 | 1,089.3 |

| left out | why |
|---|---|
| ferron | ferron 2.7.0 sends STOP_SENDING (code 0) on every HTTP/3 request stream; h2load counts each request as failed |
| httpd | httpd has no HTTP/3 or QUIC support |
| lighttpd | lighttpd has no HTTP/3 or QUIC support |
| sozu | sozu has no QUIC listener |

### `large-upload`

HTTP/1.1 over TLS 1.3, keep-alive, 1 MiB POST body, 2-byte response.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 8,191 | 8,153 | 8,207 | 4.24 | 188.0 |
| sozu | 5,348 | 5,339 | 5,427 | 6.83 | 280.9 |
| envoy | 5,193 | 5,158 | 5,195 | 7.45 | 334.0 |
| h2o | 4,992 | 4,982 | 5,013 | 8.71 | 370.4 |
| haproxy | 4,660 | 4,645 | 4,672 | 7.65 | 339.7 |
| traefik | 4,305 | 4,278 | 4,413 | 21.35 | 338.2 |
| caddy \* | 4,087 | 4,081 | 4,103 | 23.23 | 348.8 |
| nginx | 4,033 | 4,027 | 4,051 | 10.80 | 374.5 |
| ferron | 3,650 | 3,580 | 4,077 | 20.18 | 416.0 |
| httpd | 3,185 | 3,165 | 3,214 | 23.62 | 435.8 |
| lighttpd | 1,953 | 1,946 | 1,974 | 18.01 | 855.0 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

### `idle-tls`

10k TLS keep-alive connections, one request each, then idle; proxy memory.

| server | proxy memory (PSS) | lowest | highest | per connection |
|---|--:|--:|--:|--:|
| **upstreamer** | 19.7 MiB | 19.4 MiB | 20.4 MiB | 1.3 KiB |
| h2o | 67.0 MiB | 67.0 MiB | 67.1 MiB | 5.5 KiB |
| sozu | 207.4 MiB | 207.3 MiB | 207.5 MiB | 20.1 KiB |
| envoy | 248.0 MiB | 247.9 MiB | 248.2 MiB | 19.6 KiB |
| lighttpd | 261.8 MiB | 261.7 MiB | 262.0 MiB | 26.1 KiB |
| haproxy | 324.1 MiB | 324.0 MiB | 324.1 MiB | 29.4 KiB |
| nginx | 349.4 MiB | 349.3 MiB | 349.4 MiB | 29.2 KiB |
| caddy | 424.3 MiB | 423.1 MiB | 430.0 MiB | 39.0 KiB |
| ferron | 483.1 MiB | 482.3 MiB | 484.8 MiB | 47.4 KiB |
| traefik | 551.4 MiB | 526.1 MiB | 566.4 MiB | 47.9 KiB |
| httpd | 1,108.2 MiB | 1,106.3 MiB | 1,108.5 MiB | 106.2 KiB |

### `h1-hdr`

h1 with the X-Client header (1024 values), no feature.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| direct (no proxy) | 1,036,289 | 1,035,494 | 1,042,057 | 0.31 |  |
| **upstreamer** | 417,118 | 415,675 | 419,097 | 0.63 | 3.0 |
| nginx | 349,631 | 348,311 | 351,080 | 0.76 | 3.9 |
| h2o | 297,747 | 296,373 | 297,884 | 1.08 | 4.9 |
| sozu | 288,183 | 287,261 | 288,893 | 1.02 | 5.0 |
| haproxy | 250,424 | 248,553 | 250,789 | 1.21 | 6.1 |
| lighttpd | 137,126 | 132,835 | 138,713 | 2.29 | 8.1 |
| ferron | 132,130 | 128,593 | 133,497 | 2.91 | 13.0 |
| httpd | 110,590 | 110,092 | 111,922 | 9.95 | 15.6 |
| envoy | 107,087 | 105,625 | 107,245 | 2.69 | 16.7 |
| traefik \* | 72,971 | 71,722 | 74,025 | 9.24 | 18.7 |
| caddy | 65,204 | 64,937 | 65,803 | 9.05 | 26.7 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

### `h1-lb2`

h1, round robin over two origin addresses.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 416,314 | 415,980 | 418,353 | 0.65 | 3.0 |
| nginx | 353,754 | 351,572 | 355,025 | 0.77 | 3.8 |
| haproxy | 252,853 | 251,127 | 253,834 | 1.19 | 6.0 |
| envoy | 107,650 | 106,196 | 107,715 | 2.68 | 16.5 |
| traefik \* | 75,026 | 73,859 | 76,678 | 9.12 | 18.3 |
| caddy | 67,291 | 67,284 | 67,835 | 8.73 | 25.8 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| ferron | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| h2o | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| httpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| lighttpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| sozu | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |

### `h1-lb2-least`

h1, fewest requests in flight over two origin addresses.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 415,057 | 414,966 | 416,521 | 0.64 | 3.0 |
| nginx | 353,529 | 350,257 | 354,035 | 0.79 | 3.8 |
| haproxy | 240,742 | 239,214 | 240,873 | 1.26 | 6.4 |
| envoy | 107,323 | 106,551 | 107,650 | 2.56 | 16.6 |
| traefik \* | 75,330 | 75,014 | 75,807 | 9.20 | 18.3 |
| caddy | 66,766 | 66,319 | 67,242 | 8.88 | 26.1 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| ferron | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| h2o | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| httpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| lighttpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| sozu | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |

### `h1-lb2-hash`

h1, consistent hash of the X-Client header (1024 values) over two origin addresses.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 409,182 | 408,514 | 410,536 | 0.67 | 3.0 |
| nginx | 341,996 | 339,813 | 342,264 | 0.82 | 4.0 |
| haproxy | 248,452 | 246,813 | 249,995 | 1.22 | 6.1 |
| envoy | 104,015 | 103,197 | 104,389 | 2.78 | 17.2 |
| caddy | 64,863 | 64,655 | 65,689 | 9.19 | 26.8 |

| left out | why |
|---|---|
| ferron | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| h2o | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| httpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| lighttpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| sozu | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| traefik | lb-hash: no hash of a request header among its load-balancing strategies (wrr, p2c, hrw on the client IP) |

### `h1-limit`

h1, rate limit keyed on the X-Client header (1024 values), never rejecting.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 411,967 | 410,351 | 412,715 | 0.69 | 3.0 |
| nginx | 334,527 | 331,802 | 334,638 | 0.85 | 4.1 |
| haproxy | 241,005 | 238,941 | 241,317 | 1.26 | 6.4 |
| envoy | 99,281 | 99,147 | 99,288 | 2.85 | 18.1 |
| traefik \* | 70,319 | 70,070 | 70,645 | 9.83 | 20.3 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| caddy | limit-client: rate limiting is the third-party caddy-ratelimit module, not in the pinned build |
| ferron | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| h2o | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| httpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| lighttpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| sozu | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |

### `h1-limit-const`

h1, rate limit with one bucket for every request, never rejecting.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 415,886 | 414,532 | 415,908 | 0.70 | 3.0 |
| nginx | 349,851 | 349,454 | 350,620 | 0.79 | 3.9 |
| haproxy | 246,832 | 246,097 | 248,032 | 1.22 | 6.2 |
| envoy | 103,886 | 103,816 | 105,236 | 2.80 | 17.2 |
| traefik \* | 72,157 | 71,303 | 72,837 | 9.54 | 19.7 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| caddy | limit-const: rate limiting is the third-party caddy-ratelimit module, not in the pinned build |
| ferron | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| h2o | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| httpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| lighttpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| sozu | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |

### `h1-metrics`

h1, request metrics on, scraped every 5 s.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 415,845 | 413,558 | 415,956 | 0.69 | 3.0 |
| nginx | 355,229 | 354,369 | 355,496 | 0.74 | 3.8 |
| haproxy | 253,166 | 253,106 | 253,343 | 1.19 | 6.0 |
| envoy | 107,911 | 106,929 | 108,283 | 2.54 | 16.5 |
| traefik \* | 65,638 | 64,138 | 66,888 | 10.62 | 24.0 |
| caddy | 61,883 | 61,704 | 62,824 | 9.37 | 28.5 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| ferron | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| h2o | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| httpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| lighttpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| sozu | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |

### `h1-all`

h1, round robin over two health-checked origin addresses, per-client rate limit on the address a trusted peer forwards in X-Forwarded-For (1024 values), metrics scraped.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 399,281 | 399,131 | 402,030 | 0.70 | 3.2 |
| nginx | 322,700 | 320,235 | 324,918 | 0.87 | 4.3 |
| haproxy | 235,240 | 234,644 | 235,528 | 1.29 | 6.6 |
| envoy | 99,347 | 98,524 | 99,885 | 2.70 | 18.1 |
| traefik \* | 60,540 | 60,441 | 60,619 | 11.69 | 25.9 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| caddy | limit-client: rate limiting is the third-party caddy-ratelimit module, not in the pinned build |
| ferron | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| h2o | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| httpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| lighttpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| sozu | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |

### `h2-tls-all`

h2-tls, round robin over two health-checked origin addresses, per-client rate limit on the address a trusted peer forwards in X-Forwarded-For (one value), metrics scraped.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 612,036 | 612,000 | 615,238 | 0.53 | 2.3 |
| nginx | 305,526 | 305,152 | 307,111 | 0.99 | 5.0 |
| haproxy | 225,086 | 223,141 | 226,877 | 1.42 | 7.2 |
| envoy | 104,430 | 103,664 | 104,910 | 3.27 | 17.8 |
| traefik | 44,880 | 44,094 | 45,239 | 13.77 | 40.1 |

| left out | why |
|---|---|
| caddy | limit-client: rate limiting is the third-party caddy-ratelimit module, not in the pinned build |
| ferron | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| h2o | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| httpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| lighttpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| sozu | sozu 1.1.1 advertises only http/1.1 in ALPN; its HTTP/2 frontend is compiled out |

## Method and fairness

- **Same network, mix and ladder for every server.** Paths change only the addresses in the configs, and each competitor keeps its vendor-documented production settings (`nix run .#bench -- tuning`).
- **Repetitions.** Three, interleaved: each repetition runs every server once, in an order rotated by one, behind a gate that waits for the host to be quiet. A climb the host or the network disturbed is run again; every attempt stays in the records.
- **MTU 1,500.** Loopback's 65,536-byte packets let some QUIC stacks send datagrams no network carries; at 1,500 every stack sends at most 1,472-byte UDP payloads, and TCP servers keep GSO as they would behind a NIC.
- **Delayed paths segment in software.** tbf cuts every GSO packet into wire frames before netem delays or drops it, charged to the sender. The cost is the same per byte for every server, but CPU per request on `inet` and `inet-tail` is not comparable with `lan`.
- **Where the packet work runs.** On a delayed path netem releases each direction's packets from a timer on the CPU that queued them, so receive work and the ACK-clocked TCP sends it triggers run in softirq on the load generator's and the proxy's CPUs, charged to no cgroup. TCP servers' CPU per request on delayed paths leaves that work out; QUIC servers send from their own processes and carry it. Receive packet steering would move it to a CPU of its own, but it needs CAP_NET_ADMIN in the host's initial namespace, and the harness runs without root. Each record holds every role's softirq share and softirqs per second.
- **GRO is off** on the edge link: receivers see wire-sized frames and acknowledge every second one, more often than behind a NIC with GRO. Servers with costlier ACK processing pay more.
- **Client libraries.** BoringSSL (also envoy's TLS), the `h2` crate (also ferron's HTTP/2, through hyper) and quiche (no server's). No upstreamer library is on the client side. quiche's QPACK uses no dynamic table, so HTTP/3 headers are larger than a browser's for every server.
- **TLS resumption** at 40% helps servers that issue and accept tickets, as their deployments would; a server configured without tickets pays full handshakes.
- **Ports to the origin.** Every proxy has one address to reach the origin's one address from, so it has 28,232 local ports, and one whose connection closed stays taken for a minute. sozu opens an origin connection for each client connection. In the page loads over HTTP/1.1 it runs out of ports, marks the origin as down and fails requests, so its number there is that limit and not its speed.
- **h2o in `h3`.** Its cores are idle about 95% of the time there: each of the 256 requests in flight takes about 25 ms. The page loads over HTTP/3 show what it does when many connections come and go.
- **The client's ceiling.** The ladder stops at the highest rate the client sustains against its own sink, measured through the proxy's namespace. How late the client sends also depends on how a server paces its responses, so it can fall behind below that rate. Either way the capacity is a lower bound.

## Running it

```sh
# every test on this page; --plan prints the runs and their time first
nix run .#bench -- full --paths lan,inet --deadline 06:30
# this page and its charts from the results
nix run .#bench -- report --label full --markdown docs/benchmarks.md --charts docs/img
```
