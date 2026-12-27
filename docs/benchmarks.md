# Benchmarks

upstreamer against ten other web servers and reverse proxies, measured on one machine on 2026-12-27. Every server gets the same two cores, the same network and the same requests. The harness lives in `bench/`, and [bench/README.md](../bench/README.md) describes every check a run must pass and how each competitor is configured.

## One thing at a time

Each test repeats one kind of request as fast as the server answers it, so it shows what that one thing costs. Requests per second, except the last row, which is memory.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="img/benchmarks-dark.svg">
  <img alt="requests per second of each server in eight tests, and its memory for 10,000 idle connections" src="img/benchmarks-light.svg">
</picture>

| test | upstreamer | best of the rest | difference |
|---|--:|--:|--:|
| HTTP/1.1 without TLS | 418,192 | 355,004 (nginx) | +18% |
| HTTP/1.1 over TLS | 383,717 | 276,555 (sozu) | +39% |
| HTTP/2 | 661,321 | 390,653 (h2o) | +69% |
| HTTP/3 | 487,440 | 359,098 (nginx) | +36% |
| Static file, HTTP/2 | ≥ 1,764,677 | 1,581,081 (h2o) | at least +12% |
| A new TLS connection per request | 30,977 | 21,900 (h2o) | +41% |
| 1 MiB uploads | 8,225 | 5,344 (sozu) | +54% |
| 1 MiB responses, HTTP/1.1 over TLS | 8,229 | 5,672 (sozu) | +45% |
| 1 MiB responses, HTTP/3 | 4,378 | 3,579 (nginx) | +22% |
| 10,000 idle TLS connections | 20.9 MiB | 67.2 MiB (h2o) | -69% |

## Answers from the cache

Every response is stored before the test begins and stays fresh past its end, so the origin gets no request. Requests per second.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="img/cache-dark.svg">
  <img alt="requests per second of each server that answers from its cache, in six tests" src="img/cache-light.svg">
</picture>

upstreamer's cache in memory, against every server with a cache of its own, wherever that keeps it:

| test | upstreamer | best of the rest | difference |
|---|--:|--:|--:|
| 1 KiB, HTTP/1.1 without TLS | 807,096 | 451,455 (nginx) | +79% |
| 1 KiB, one of 10,000, HTTP/1.1 without TLS | 752,333 | 413,358 (nginx) | +82% |
| 1 KiB, HTTP/1.1 over TLS | 717,993 | 345,346 (nginx) | +108% |
| 1 KiB, HTTP/2 | ≥ 1,764,178 | 429,023 (nginx) | at least +311% |
| 1 KiB, HTTP/3 | 1,127,226 | 518,965 (nginx) | +117% |
| 64 KiB, HTTP/1.1 over TLS | 137,028 | 79,985 (ferron) | +71% |
| 1 MiB, HTTP/1.1 over TLS | 9,579 | 6,104 (trafficserver) | +57% |

upstreamer's cache on disk (`cache.path`), against the servers that keep theirs in files. The files are in the page cache, so this is no test of the disk:

| test | upstreamer | best of the rest | difference |
|---|--:|--:|--:|
| 1 KiB, HTTP/1.1 without TLS | 804,716 | 451,455 (nginx) | +78% |
| 1 KiB, one of 10,000, HTTP/1.1 without TLS | 719,099 | 413,358 (nginx) | +74% |
| 1 KiB, HTTP/1.1 over TLS | 719,355 | 345,346 (nginx) | +108% |
| 1 KiB, HTTP/2 | ≥ 1,762,401 | 429,023 (nginx) | at least +311% |
| 1 KiB, HTTP/3 | 1,130,310 | 518,965 (nginx) | +118% |
| 64 KiB, HTTP/1.1 over TLS | 137,646 | 73,116 (nginx) | +88% |
| 1 MiB, HTTP/1.1 over TLS | 8,213 | 5,397 (nginx) | +52% |

## The machine

`desktop-nixos` is a bare-metal Intel i9-13900K running NixOS with Linux 7.3.9. CPUs 0-15 are its P-cores as SMT sibling pairs, and CPUs 16-31 are its E-cores. Every CPU runs the performance governor with turbo on, and the kernel's BPF JIT is on. Each role has CPUs of its own, pinned with `taskset`:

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
| **upstreamer** | release 0.19.1 |
| caddy | 2.11.2 |
| envoy | 1.37.2 |
| ferron | 2.7.0 |
| h2o | 2.3.0-rolling-2026-04-15 |
| haproxy | 3.3.6 |
| httpd | 2.4.66 |
| lighttpd | 1.4.82 |
| nginx | 1.29.7 |
| sozu | 1.1.1 |
| squid | 7.5 |
| traefik | 3.7.19 |
| trafficserver | 9.2.11 |
| varnish | 9.1.1 |

| load generator | drives |
|---|---|
| wrk 4.2.0 | HTTP/1.1 |
| h2load 1.68.1 | HTTP/2 and HTTP/3 |
| oha 1.14.0 | full handshakes |

## The network

Every role runs in a network namespace of its own; the client reaches the proxy over an edge link that carries the path's MTU, delay and loss, and the proxy reaches the origin over a link with the MTU alone. No root is needed, and every server sees the same network.

| path | MTU | round trip | loss each way | why |
|---|---:|---:|---:|---|
| `lan` | 1,500 | 0 ms | 0% | 1500-byte MTU, no delay or loss: a client on the proxy's own network, or a CDN or load balancer next to it |

## Every server, one thing at a time

Each number is the median of three runs on `lan`, 10 seconds each after 3 of warm-up. The load is closed loop: each connection sends its next request as soon as the answer arrives, so requests per second is the most the server delivers at that concurrency. A run counts only if every request succeeded with the expected size, the origin saw as many requests as were sent (from the cache: none), and nothing else used the machine.

### `h1`

HTTP/1.1 cleartext, keep-alive, 1 KiB response.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| direct (no proxy) | 1,035,835 | 1,032,962 | 1,040,174 | 0.33 |  |
| **upstreamer** | 418,192 | 417,302 | 420,034 | 0.64 | 2.9 |
| nginx | 355,004 | 354,433 | 355,178 | 0.79 | 3.8 |
| h2o | 301,690 | 299,132 | 301,910 | 1.10 | 4.8 |
| sozu | 295,032 | 293,771 | 295,320 | 0.94 | 4.9 |
| haproxy | 251,464 | 251,290 | 253,289 | 1.20 | 6.0 |
| lighttpd | 138,111 | 137,551 | 138,292 | 2.04 | 7.9 |
| ferron | 131,213 | 108,066 | 132,914 | 2.78 | 12.8 |
| httpd | 111,079 | 111,072 | 111,804 | 10.19 | 15.4 |
| envoy | 108,099 | 106,968 | 108,108 | 2.56 | 16.4 |
| traefik \* | 75,260 | 73,121 | 75,438 | 9.03 | 18.3 |
| caddy | 67,929 | 67,774 | 68,428 | 8.68 | 25.6 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| squid | a cache; runs the cache scenarios only |
| trafficserver | a cache; runs the cache scenarios only |
| upstreamer-disk | a cache; runs the cache scenarios only |
| varnish | a cache; runs the cache scenarios only |

### `h1-tls`

HTTP/1.1 over TLS 1.3, keep-alive, 1 KiB response.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 383,717 | 383,058 | 384,586 | 0.74 | 3.3 |
| sozu | 276,555 | 275,552 | 277,274 | 0.99 | 5.2 |
| nginx | 273,061 | 269,871 | 275,347 | 1.02 | 5.4 |
| h2o | 266,960 | 265,671 | 268,459 | 1.29 | 5.6 |
| haproxy | 201,215 | 199,952 | 202,500 | 1.49 | 7.9 |
| ferron | 123,120 | 123,047 | 128,520 | 3.67 | 13.6 |
| lighttpd | 121,747 | 120,649 | 122,463 | 2.28 | 9.7 |
| envoy | 100,724 | 100,443 | 101,668 | 2.73 | 17.8 |
| httpd | 93,190 | 91,308 | 94,024 | 12.62 | 18.8 |
| traefik \* | 68,537 | 67,643 | 69,476 | 9.80 | 19.5 |
| caddy | 64,077 | 63,695 | 64,294 | 9.50 | 27.1 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| squid | a cache; runs the cache scenarios only |
| trafficserver | a cache; runs the cache scenarios only |
| upstreamer-disk | a cache; runs the cache scenarios only |
| varnish | a cache; runs the cache scenarios only |

### `h2-tls`

HTTP/2 over TLS 1.3, 32 connections x 8 streams, 1 KiB response.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 661,321 | 660,908 | 663,772 | 0.42 | 2.0 |
| h2o | 390,653 | 387,808 | 392,233 | 0.86 | 4.0 |
| nginx | 317,578 | 315,628 | 318,249 | 1.00 | 4.7 |
| haproxy | 236,355 | 235,584 | 236,610 | 1.30 | 6.8 |
| lighttpd | 141,711 | 139,701 | 142,387 | 2.60 | 8.0 |
| envoy | 111,534 | 111,484 | 111,548 | 3.11 | 16.6 |
| ferron \* | 79,076 | 78,674 | 121,713 | 4.59 | 16.2 |
| httpd | 77,533 | 76,222 | 77,770 | 9.56 | 23.8 |
| traefik | 54,359 | 54,341 | 54,404 | 11.63 | 32.8 |
| caddy | 48,349 | 48,332 | 48,585 | 11.70 | 36.9 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| sozu | sozu 1.1.1 advertises only http/1.1 in ALPN; its HTTP/2 frontend is compiled out |
| squid | a cache; runs the cache scenarios only |
| trafficserver | a cache; runs the cache scenarios only |
| upstreamer-disk | a cache; runs the cache scenarios only |
| varnish | a cache; runs the cache scenarios only |

### `h3`

HTTP/3 over QUIC, 32 connections x 8 streams, 1 KiB response.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 487,440 | 485,562 | 488,261 | 0.74 | 3.0 |
| nginx | 359,098 | 358,579 | 363,218 | 0.83 | 4.4 |
| haproxy | 188,163 | 187,343 | 189,315 | 3.02 | 8.9 |
| traefik | 59,341 | 59,221 | 59,731 | 10.55 | 30.9 |
| envoy | 51,827 | 51,468 | 51,972 | 7.02 | 35.3 |
| caddy | 46,609 | 46,516 | 46,726 | 11.16 | 40.0 |
| h2o \* | 10,877 | 10,691 | 11,025 | 26.10 | 5.9 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| ferron | ferron 2.7.0 sends STOP_SENDING (code 0) on every HTTP/3 request stream; h2load counts each request as failed |
| httpd | httpd has no HTTP/3 or QUIC support |
| lighttpd | lighttpd has no HTTP/3 or QUIC support |
| sozu | sozu has no QUIC listener |
| squid | a cache; runs the cache scenarios only |
| trafficserver | a cache; runs the cache scenarios only |
| upstreamer-disk | a cache; runs the cache scenarios only |
| varnish | a cache; runs the cache scenarios only |

### `tls-handshake`

HTTP/1.1 over TLS 1.3, full handshake per request (new connection each time).

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 30,977 | 30,900 | 31,003 | 4.12 | 57.6 |
| h2o | 21,900 | 21,765 | 22,130 | 6.02 | 83.6 |
| sozu | 19,672 | 19,612 | 19,672 | 6.63 | 87.9 |
| envoy | 17,075 | 17,069 | 17,082 | 6.78 | 108.9 |
| ferron | 14,845 | 14,647 | 14,871 | 7.74 | 120.6 |
| lighttpd | 13,125 | 13,087 | 13,142 | 7.96 | 137.9 |
| nginx | 12,356 | 12,336 | 12,357 | 9.67 | 153.2 |
| traefik | 10,126 | 10,022 | 10,221 | 13.58 | 184.8 |
| caddy | 9,967 | 9,929 | 9,974 | 12.86 | 188.5 |
| haproxy | 9,940 | 9,919 | 9,946 | 6.81 | 187.3 |
| httpd | 9,044 | 8,938 | 9,262 | 17.16 | 204.0 |

| left out | why |
|---|---|
| squid | a cache; runs the cache scenarios only |
| trafficserver | a cache; runs the cache scenarios only |
| upstreamer-disk | a cache; runs the cache scenarios only |
| varnish | a cache; runs the cache scenarios only |

### `static-h2`

1 KiB static file over TLS 1.3 + HTTP/2, 32 connections x 8 streams.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** † | 1,764,677 | 1,759,132 | 1,774,194 | 0.14 | 0.7 |
| h2o | 1,581,081 | 1,577,558 | 1,590,782 | 0.21 | 1.0 |
| lighttpd | 1,354,302 | 1,347,796 | 1,354,791 | 0.22 | 1.3 |
| nginx | 423,248 | 411,614 | 423,718 | 0.74 | 4.1 |
| ferron | 163,823 | 87,027 | 166,166 | 2.78 | 11.3 |
| httpd | 93,701 | 93,324 | 94,269 | 8.85 | 20.7 |
| caddy | 63,161 | 63,077 | 63,218 | 9.08 | 29.7 |

† the load generator saturated, so this is a lower bound.

| left out | why |
|---|---|
| envoy | proxy only; has no static file server |
| haproxy | proxy only; has no static file server |
| sozu | proxy only; has no static file server |
| squid | a cache; runs the cache scenarios only |
| traefik | proxy only; has no static file server |
| trafficserver | a cache; runs the cache scenarios only |
| upstreamer-disk | a cache; runs the cache scenarios only |
| varnish | a cache; runs the cache scenarios only |

### `large-response`

HTTP/1.1 over TLS 1.3, keep-alive, 1 MiB response.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 8,229 | 8,218 | 8,315 | 5.80 | 175.9 |
| sozu | 5,672 | 5,573 | 5,698 | 8.20 | 263.3 |
| h2o | 5,358 | 5,348 | 5,382 | 9.39 | 312.4 |
| ferron | 5,037 | 4,165 | 5,155 | 12.63 | 309.0 |
| traefik | 5,003 | 4,985 | 5,075 | 16.49 | 304.7 |
| nginx | 4,660 | 4,563 | 4,671 | 15.75 | 346.5 |
| caddy \* | 4,550 | 4,531 | 4,589 | 20.90 | 306.8 |
| envoy | 4,359 | 4,330 | 4,363 | 9.99 | 346.3 |
| lighttpd | 4,021 | 4,011 | 4,138 | 9.62 | 366.8 |
| haproxy | 3,707 | 3,700 | 3,717 | 12.42 | 403.6 |
| httpd | 3,279 | 3,277 | 3,292 | 36.70 | 498.6 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| squid | a cache; runs the cache scenarios only |
| trafficserver | a cache; runs the cache scenarios only |
| upstreamer-disk | a cache; runs the cache scenarios only |
| varnish | a cache; runs the cache scenarios only |

### `large-response-h3`

HTTP/3 over QUIC, 32 connections, 1 MiB response.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 4,378 | 4,362 | 4,472 | 9.21 | 399.8 |
| nginx | 3,579 | 3,563 | 3,586 | 10.76 | 489.5 |
| h2o | 3,190 | 3,187 | 3,210 | 61.76 | 519.4 |
| caddy | 1,963 | 1,961 | 1,980 | 27.24 | 895.7 |
| haproxy | 1,912 | 1,911 | 1,912 | 19.25 | 901.1 |
| traefik | 1,812 | 1,804 | 1,826 | 29.29 | 971.4 |
| envoy | 1,690 | 1,672 | 1,694 | 27.42 | 1,087.2 |

| left out | why |
|---|---|
| ferron | ferron 2.7.0 sends STOP_SENDING (code 0) on every HTTP/3 request stream; h2load counts each request as failed |
| httpd | httpd has no HTTP/3 or QUIC support |
| lighttpd | lighttpd has no HTTP/3 or QUIC support |
| sozu | sozu has no QUIC listener |
| squid | a cache; runs the cache scenarios only |
| trafficserver | a cache; runs the cache scenarios only |
| upstreamer-disk | a cache; runs the cache scenarios only |
| varnish | a cache; runs the cache scenarios only |

### `large-upload`

HTTP/1.1 over TLS 1.3, keep-alive, 1 MiB POST body, 2-byte response.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 8,225 | 8,200 | 8,239 | 4.99 | 187.6 |
| sozu | 5,344 | 5,299 | 5,389 | 7.63 | 281.0 |
| envoy | 5,151 | 5,130 | 5,191 | 8.04 | 337.4 |
| h2o | 4,958 | 4,948 | 5,016 | 8.47 | 372.5 |
| haproxy | 4,651 | 4,641 | 4,659 | 7.68 | 340.7 |
| traefik | 4,234 | 4,135 | 4,275 | 21.49 | 339.1 |
| caddy \* | 4,114 | 4,096 | 4,173 | 22.62 | 348.3 |
| nginx | 4,016 | 4,008 | 4,032 | 12.06 | 375.7 |
| ferron | 3,754 | 3,526 | 3,772 | 22.26 | 414.5 |
| httpd | 3,167 | 3,152 | 3,193 | 25.89 | 436.8 |
| lighttpd | 1,963 | 1,957 | 1,967 | 18.81 | 842.1 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| squid | a cache; runs the cache scenarios only |
| trafficserver | a cache; runs the cache scenarios only |
| upstreamer-disk | a cache; runs the cache scenarios only |
| varnish | a cache; runs the cache scenarios only |

### `idle-tls`

10k TLS keep-alive connections, one request each, then idle; proxy memory.

| server | proxy memory (PSS) | lowest | highest | per connection |
|---|--:|--:|--:|--:|
| **upstreamer** | 20.9 MiB | 20.9 MiB | 20.9 MiB | 1.4 KiB |
| h2o | 67.2 MiB | 67.0 MiB | 67.2 MiB | 5.5 KiB |
| sozu | 207.5 MiB | 207.4 MiB | 207.5 MiB | 20.1 KiB |
| envoy | 247.8 MiB | 247.7 MiB | 248.0 MiB | 19.6 KiB |
| lighttpd | 261.7 MiB | 261.7 MiB | 261.8 MiB | 26.1 KiB |
| haproxy | 324.0 MiB | 324.0 MiB | 324.1 MiB | 29.4 KiB |
| nginx | 349.4 MiB | 349.1 MiB | 349.5 MiB | 29.2 KiB |
| caddy | 436.3 MiB | 405.7 MiB | 442.6 MiB | 40.2 KiB |
| ferron | 483.7 MiB | 483.0 MiB | 484.1 MiB | 47.5 KiB |
| traefik | 558.2 MiB | 521.7 MiB | 559.4 MiB | 48.6 KiB |
| httpd | 1,103.6 MiB | 1,103.2 MiB | 1,103.6 MiB | 105.8 KiB |

| left out | why |
|---|---|
| squid | a cache; runs the cache scenarios only |
| trafficserver | a cache; runs the cache scenarios only |
| upstreamer-disk | a cache; runs the cache scenarios only |
| varnish | a cache; runs the cache scenarios only |

### `h1-hdr`

h1 with the X-Client header (1024 values), no feature.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| direct (no proxy) | 1,036,519 | 1,034,586 | 1,038,669 | 0.29 |  |
| **upstreamer** | 414,230 | 414,227 | 415,215 | 0.67 | 3.0 |
| nginx | 347,868 | 347,728 | 350,169 | 0.79 | 3.9 |
| h2o | 298,592 | 298,553 | 300,491 | 1.07 | 4.9 |
| sozu | 287,856 | 287,719 | 287,968 | 0.96 | 5.0 |
| haproxy | 250,022 | 248,656 | 250,173 | 1.21 | 6.1 |
| lighttpd | 137,560 | 136,247 | 138,137 | 2.07 | 8.0 |
| ferron | 131,378 | 129,718 | 132,067 | 2.72 | 13.0 |
| httpd | 110,711 | 110,710 | 111,415 | 8.96 | 15.5 |
| envoy | 105,767 | 105,497 | 106,794 | 2.69 | 16.9 |
| traefik \* | 75,288 | 72,644 | 76,195 | 9.14 | 18.8 |
| caddy | 66,493 | 65,817 | 66,666 | 8.87 | 26.5 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| squid | a cache; runs the cache scenarios only |
| trafficserver | a cache; runs the cache scenarios only |
| upstreamer-disk | a cache; runs the cache scenarios only |
| varnish | a cache; runs the cache scenarios only |

### `h1-lb2`

h1, round robin over two origin addresses.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 414,362 | 414,157 | 417,266 | 0.68 | 3.0 |
| nginx | 353,250 | 351,843 | 356,313 | 0.78 | 3.8 |
| haproxy | 250,611 | 250,412 | 252,013 | 1.21 | 6.0 |
| envoy | 107,969 | 107,660 | 108,047 | 2.65 | 16.5 |
| traefik \* | 75,638 | 74,000 | 75,891 | 9.04 | 18.1 |
| caddy | 67,441 | 67,180 | 67,951 | 8.72 | 25.8 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| ferron | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| h2o | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| httpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| lighttpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| sozu | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| squid | a cache; runs the cache scenarios only |
| trafficserver | a cache; runs the cache scenarios only |
| upstreamer-disk | a cache; runs the cache scenarios only |
| varnish | a cache; runs the cache scenarios only |

### `h1-lb2-least`

h1, fewest requests in flight over two origin addresses.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 415,609 | 413,637 | 416,942 | 0.66 | 3.0 |
| nginx | 352,293 | 351,215 | 353,302 | 0.77 | 3.8 |
| haproxy | 240,632 | 239,598 | 240,872 | 1.26 | 6.3 |
| envoy | 107,825 | 106,986 | 107,913 | 2.54 | 16.5 |
| traefik \* | 75,313 | 75,121 | 75,567 | 9.05 | 18.1 |
| caddy | 67,653 | 66,962 | 68,132 | 8.90 | 25.7 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| ferron | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| h2o | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| httpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| lighttpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| sozu | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| squid | a cache; runs the cache scenarios only |
| trafficserver | a cache; runs the cache scenarios only |
| upstreamer-disk | a cache; runs the cache scenarios only |
| varnish | a cache; runs the cache scenarios only |

### `h1-lb2-hash`

h1, consistent hash of the X-Client header (1024 values) over two origin addresses.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 409,252 | 408,337 | 409,506 | 0.67 | 3.0 |
| nginx | 340,791 | 338,145 | 344,749 | 0.83 | 4.0 |
| haproxy | 247,916 | 247,549 | 248,631 | 1.22 | 6.1 |
| envoy | 104,527 | 103,292 | 105,094 | 2.76 | 17.1 |
| caddy | 65,433 | 65,242 | 65,611 | 9.01 | 26.7 |

| left out | why |
|---|---|
| ferron | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| h2o | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| httpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| lighttpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| sozu | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| squid | a cache; runs the cache scenarios only |
| traefik | lb-hash: no hash of a request header among its load-balancing strategies (wrr, p2c, hrw on the client IP) |
| trafficserver | a cache; runs the cache scenarios only |
| upstreamer-disk | a cache; runs the cache scenarios only |
| varnish | a cache; runs the cache scenarios only |

### `h1-limit`

h1, rate limit keyed on the X-Client header (1024 values), never rejecting.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 409,546 | 409,539 | 411,288 | 0.66 | 3.0 |
| nginx | 335,711 | 334,851 | 336,282 | 0.81 | 4.1 |
| haproxy | 239,273 | 238,663 | 239,315 | 1.27 | 6.4 |
| envoy | 100,041 | 98,411 | 100,172 | 2.76 | 18.0 |
| traefik \* | 71,592 | 70,269 | 72,510 | 9.61 | 20.1 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| caddy | limit-client: rate limiting is the third-party caddy-ratelimit module, not in the pinned build |
| ferron | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| h2o | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| httpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| lighttpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| sozu | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| squid | a cache; runs the cache scenarios only |
| trafficserver | a cache; runs the cache scenarios only |
| upstreamer-disk | a cache; runs the cache scenarios only |
| varnish | a cache; runs the cache scenarios only |

### `h1-limit-const`

h1, rate limit with one bucket for every request, never rejecting.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 413,408 | 411,520 | 413,596 | 0.68 | 3.0 |
| nginx | 349,399 | 348,180 | 349,787 | 0.80 | 3.9 |
| haproxy | 246,823 | 246,778 | 247,528 | 1.22 | 6.2 |
| envoy | 104,672 | 104,536 | 104,716 | 2.60 | 17.0 |
| traefik \* | 72,382 | 71,519 | 72,732 | 9.48 | 19.6 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| caddy | limit-const: rate limiting is the third-party caddy-ratelimit module, not in the pinned build |
| ferron | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| h2o | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| httpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| lighttpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| sozu | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| squid | a cache; runs the cache scenarios only |
| trafficserver | a cache; runs the cache scenarios only |
| upstreamer-disk | a cache; runs the cache scenarios only |
| varnish | a cache; runs the cache scenarios only |

### `h1-metrics`

h1, request metrics on, scraped every 5 s.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 412,676 | 411,353 | 416,298 | 0.67 | 3.0 |
| nginx | 351,379 | 350,137 | 353,153 | 0.78 | 3.8 |
| haproxy | 251,810 | 250,155 | 252,601 | 1.20 | 6.0 |
| envoy | 108,519 | 107,668 | 108,543 | 2.57 | 16.4 |
| traefik \* | 64,899 | 64,324 | 65,386 | 10.79 | 23.9 |
| caddy | 62,381 | 62,077 | 62,973 | 9.28 | 28.3 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| ferron | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| h2o | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| httpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| lighttpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| sozu | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| squid | a cache; runs the cache scenarios only |
| trafficserver | a cache; runs the cache scenarios only |
| upstreamer-disk | a cache; runs the cache scenarios only |
| varnish | a cache; runs the cache scenarios only |

### `h1-all`

h1, round robin over two health-checked origin addresses, per-client rate limit on the address a trusted peer forwards in X-Forwarded-For (1024 values), metrics scraped.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 398,440 | 396,807 | 400,001 | 0.69 | 3.2 |
| nginx | 323,466 | 323,389 | 323,708 | 0.85 | 4.3 |
| haproxy | 234,707 | 233,962 | 234,952 | 1.30 | 6.5 |
| envoy | 100,516 | 99,654 | 100,754 | 2.79 | 17.9 |
| traefik \* | 61,108 | 60,470 | 62,154 | 11.50 | 25.9 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| caddy | limit-client: rate limiting is the third-party caddy-ratelimit module, not in the pinned build |
| ferron | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| h2o | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| httpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| lighttpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| sozu | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| squid | a cache; runs the cache scenarios only |
| trafficserver | a cache; runs the cache scenarios only |
| upstreamer-disk | a cache; runs the cache scenarios only |
| varnish | a cache; runs the cache scenarios only |

### `h2-tls-all`

h2-tls, round robin over two health-checked origin addresses, per-client rate limit on the address a trusted peer forwards in X-Forwarded-For (one value), metrics scraped.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 611,824 | 608,032 | 612,890 | 0.47 | 2.3 |
| nginx | 306,502 | 305,908 | 307,339 | 1.04 | 4.9 |
| haproxy | 223,272 | 222,731 | 223,991 | 1.46 | 7.3 |
| envoy | 104,118 | 103,996 | 104,673 | 3.15 | 17.9 |
| traefik | 44,518 | 44,253 | 44,567 | 14.33 | 40.3 |

| left out | why |
|---|---|
| caddy | limit-client: rate limiting is the third-party caddy-ratelimit module, not in the pinned build |
| ferron | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| h2o | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| httpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| lighttpd | feature scenarios cover upstreamer, nginx, haproxy, caddy, envoy and traefik |
| sozu | sozu 1.1.1 advertises only http/1.1 in ALPN; its HTTP/2 frontend is compiled out |
| squid | a cache; runs the cache scenarios only |
| trafficserver | a cache; runs the cache scenarios only |
| upstreamer-disk | a cache; runs the cache scenarios only |
| varnish | a cache; runs the cache scenarios only |

### `cache-h1`

h1, one 1 KiB response from the cache.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 807,096 | 805,725 | 808,486 | 0.35 | 1.6 |
| upstreamer-disk | 804,716 | 803,431 | 804,907 | 0.34 | 1.6 |
| nginx | 451,455 | 446,322 | 452,191 | 0.58 | 3.5 |
| haproxy | 406,031 | 403,435 | 407,379 | 0.70 | 3.9 |
| trafficserver | 294,078 | 293,054 | 295,537 | 1.56 | 5.8 |
| ferron | 252,531 | 251,809 | 254,892 | 1.35 | 6.9 |
| varnish | 236,169 | 235,979 | 236,344 | 2.15 | 7.5 |
| envoy ‡ | 179,695 | 179,361 | 180,283 | 1.61 | 10.1 |
| httpd | 167,272 | 166,981 | 167,340 | 8.72 | 10.9 |
| squid § | 141,119 | 141,100 | 141,137 | 1.85 | 12.0 |
| caddy | 3,791 | 3,776 | 3,829 | 902.45 | 520.6 |

‡ its vendor calls the feature this test measures unfinished.

§ some of its runs failed a check, and the numbers are from the others.

| left out | why |
|---|---|
| h2o | h2o has no cache for proxied responses |
| lighttpd | lighttpd has no cache for proxied responses |
| sozu | sozu has no response cache |
| traefik | its HTTP cache middleware is part of Traefik Hub, not of the open source build |

### `cache-h1-tls`

h1-tls, one 1 KiB response from the cache.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| upstreamer-disk | 719,355 | 719,000 | 720,817 | 0.40 | 1.9 |
| **upstreamer** | 717,993 | 717,767 | 718,420 | 0.38 | 1.9 |
| nginx | 345,346 | 341,088 | 355,390 | 0.81 | 4.9 |
| haproxy | 295,612 | 294,859 | 296,177 | 0.99 | 5.7 |
| ferron | 231,259 | 225,920 | 231,405 | 1.35 | 7.7 |
| trafficserver | 210,867 | 210,126 | 212,268 | 2.04 | 7.9 |
| varnish | 206,362 | 202,209 | 207,918 | 3.33 | 8.7 |
| envoy ‡ | 166,313 | 165,207 | 166,865 | 1.79 | 11.0 |
| squid | 126,896 | 125,567 | 128,097 | 2.05 | 14.1 |
| httpd | 121,257 | 120,981 | 121,352 | 14.64 | 15.1 |
| caddy | 3,767 | 3,760 | 3,771 | 991.28 | 525.5 |

‡ its vendor calls the feature this test measures unfinished.

| left out | why |
|---|---|
| h2o | h2o has no cache for proxied responses |
| lighttpd | lighttpd has no cache for proxied responses |
| sozu | sozu has no response cache |
| traefik | its HTTP cache middleware is part of Traefik Hub, not of the open source build |

### `cache-h2-tls`

h2-tls, one 1 KiB response from the cache.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** † | 1,764,178 | 1,719,515 | 1,789,076 | 0.14 | 0.8 |
| upstreamer-disk † | 1,762,401 | 1,749,284 | 1,767,666 | 0.14 | 0.8 |
| nginx | 429,023 | 424,540 | 429,118 | 0.71 | 4.0 |
| haproxy | 395,148 | 391,125 | 395,383 | 0.77 | 4.4 |
| trafficserver | 232,094 | 229,655 | 234,077 | 2.27 | 8.4 |
| ferron | 227,338 | 225,810 | 228,522 | 1.95 | 8.2 |
| envoy ‡ | 198,882 | 198,263 | 200,000 | 1.48 | 9.8 |
| httpd | 99,459 | 98,790 | 99,584 | 8.07 | 19.4 |
| varnish | 77,601 | 77,472 | 79,010 | 6.52 | 23.3 |
| caddy | 3,260 | 3,242 | 3,291 | 238.42 | 600.0 |

† the load generator saturated, so this is a lower bound.

‡ its vendor calls the feature this test measures unfinished.

| left out | why |
|---|---|
| h2o | h2o has no cache for proxied responses |
| lighttpd | lighttpd has no cache for proxied responses |
| sozu | sozu has no response cache |
| squid | squid has no HTTP/2 support |
| traefik | its HTTP cache middleware is part of Traefik Hub, not of the open source build |

### `cache-h3`

h3, one 1 KiB response from the cache.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| upstreamer-disk | 1,130,310 | 1,128,289 | 1,132,218 | 0.35 | 1.6 |
| **upstreamer** | 1,127,226 | 1,110,265 | 1,132,030 | 0.36 | 1.6 |
| nginx | 518,965 | 517,502 | 522,341 | 0.59 | 3.7 |
| haproxy | 281,100 | 274,710 | 284,216 | 2.76 | 6.5 |
| envoy ‡ | 93,974 | 93,194 | 94,763 | 3.07 | 20.0 |
| caddy | 3,054 | 3,008 | 3,055 | 197.50 | 645.0 |

‡ its vendor calls the feature this test measures unfinished.

| left out | why |
|---|---|
| ferron | ferron 2.7.0 sends STOP_SENDING (code 0) on every HTTP/3 request stream; h2load counts each request as failed |
| h2o | h2o has no cache for proxied responses |
| httpd | httpd has no HTTP/3 or QUIC support |
| lighttpd | lighttpd has no cache for proxied responses |
| sozu | sozu has no response cache |
| squid | squid has no HTTP/3 or QUIC support |
| traefik | its HTTP cache middleware is part of Traefik Hub, not of the open source build |
| trafficserver | HTTP/3 is experimental in Traffic Server 9.2 and nixpkgs builds it without QUIC |
| varnish | Varnish has no HTTP/3 or QUIC support |

### `cache-64k`

HTTP/1.1 over TLS 1.3, keep-alive, 32 connections, one 64 KiB response from the cache.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| upstreamer-disk | 137,646 | 136,843 | 137,706 | 0.31 | 10.5 |
| **upstreamer** | 137,028 | 135,885 | 137,502 | 0.29 | 10.6 |
| ferron | 79,985 | 38,957 | 80,025 | 0.54 | 21.0 |
| trafficserver | 73,875 | 73,510 | 74,164 | 0.56 | 21.8 |
| nginx | 73,116 | 72,808 | 73,187 | 0.49 | 22.5 |
| varnish | 68,218 | 68,207 | 68,614 | 0.91 | 23.8 |
| envoy ‡ | 63,379 | 63,121 | 63,437 | 0.61 | 26.0 |
| haproxy | 61,602 | 61,383 | 61,703 | 0.90 | 26.0 |
| httpd | 40,846 | 40,568 | 40,912 | 7.52 | 41.3 |
| squid | 25,894 | 25,317 | 25,923 | 1.26 | 53.6 |
| caddy | 2,992 | 2,952 | 3,022 | 49.41 | 642.3 |

‡ its vendor calls the feature this test measures unfinished.

| left out | why |
|---|---|
| h2o | h2o has no cache for proxied responses |
| lighttpd | lighttpd has no cache for proxied responses |
| sozu | sozu has no response cache |
| traefik | its HTTP cache middleware is part of Traefik Hub, not of the open source build |

### `cache-1m`

large-response, one 1 MiB response from the cache.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 9,579 | 9,533 | 9,595 | 4.07 | 155.1 |
| upstreamer-disk | 8,213 | 8,204 | 8,278 | 4.45 | 187.7 |
| trafficserver | 6,104 | 6,096 | 6,125 | 5.86 | 257.1 |
| varnish | 6,041 | 6,038 | 6,094 | 16.00 | 259.0 |
| nginx | 5,397 | 5,396 | 5,424 | 7.74 | 302.2 |
| envoy ‡ | 5,190 | 5,174 | 5,204 | 7.63 | 314.8 |
| haproxy | 4,346 | 4,345 | 4,352 | 8.41 | 347.0 |
| httpd | 3,778 | 3,742 | 3,806 | 692.74 | 428.6 |
| ferron \* | 3,197 | 3,186 | 6,328 | 10.16 | 260.5 |
| squid § | 1,863 | 1,863 | 1,863 | 17.49 | 702.5 |
| caddy | 1,339 | 1,328 | 1,350 | 114.30 | 1,332.9 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

‡ its vendor calls the feature this test measures unfinished.

§ some of its runs failed a check, and the numbers are from the others.

| left out | why |
|---|---|
| h2o | h2o has no cache for proxied responses |
| lighttpd | lighttpd has no cache for proxied responses |
| sozu | sozu has no response cache |
| traefik | its HTTP cache middleware is part of Traefik Hub, not of the open source build |

### `cache-h1-many`

h1, 10,000 distinct 1 KiB responses from the cache, their popularity Zipf with exponent 0.8.

| server | req/s | lowest | highest | p99 ms | proxy CPU µs/req |
|---|--:|--:|--:|--:|--:|
| **upstreamer** | 752,333 | 752,275 | 752,863 | 0.41 | 1.8 |
| upstreamer-disk | 719,099 | 718,666 | 719,539 | 0.42 | 2.0 |
| nginx | 413,358 | 412,839 | 414,148 | 0.66 | 4.0 |
| haproxy | 395,309 | 394,355 | 395,773 | 0.74 | 4.2 |
| trafficserver | 291,618 | 291,614 | 294,492 | 1.71 | 6.0 |
| ferron | 251,526 | 248,762 | 253,286 | 1.19 | 7.2 |
| varnish | 235,596 | 235,442 | 237,131 | 2.18 | 7.7 |
| envoy ‡ | 175,842 | 174,964 | 175,987 | 1.63 | 10.7 |
| httpd | 165,064 | 163,835 | 165,667 | 9.35 | 11.4 |
| caddy | 2,188 | 2,031 | 2,195 | 1,274.54 | 939.3 |

‡ its vendor calls the feature this test measures unfinished.

| left out | why |
|---|---|
| h2o | h2o has no cache for proxied responses |
| lighttpd | lighttpd has no cache for proxied responses |
| sozu | sozu has no response cache |
| squid | squid's shared memory cache keeps one object per hash slot and has one slot per 32 KiB of cache_mem, so at 1 GiB about a quarter of 10,000 objects displace each other |
| traefik | its HTTP cache middleware is part of Traefik Hub, not of the open source build |

## Method and fairness

- **Same network and requests for every server.** Paths change only the addresses in the configs, and each competitor keeps its vendor-documented production settings (`nix run .#bench -- tuning`).
- **Repetitions.** Three, interleaved: each repetition runs every server once, in an order rotated by one, behind a gate that waits for the host to be quiet. A run the host or the network disturbed is run again; every attempt stays in the records.
- **MTU 1,500.** Loopback's 65,536-byte packets let some QUIC stacks send datagrams no network carries; at 1,500 every stack sends at most 1,472-byte UDP payloads, and TCP servers keep GSO as they would behind a NIC.
- **h2o in `h3`.** Its cores are idle about 95% of the time there: each of the 256 requests in flight takes about 25 ms.

## Running it

```sh
# every test on this page; --plan prints the runs and their time first
nix run .#bench -- full --paths lan,inet --deadline 06:30
# this page and its charts from the results
nix run .#bench -- report --label full --markdown docs/benchmarks.md --charts docs/img
```
