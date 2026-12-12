# Benchmarks

These are upstreamer 0.10.0's numbers against ten other web servers and reverse proxies,
measured on one machine on 2026-12-11. The binary is the x86_64-linux package of release 0.10.0 from
`https://cache.r3dlust.com`, the profile-guided build that the NixOS module deploys. The harness
lives in `bench/`, and [bench/README.md](../bench/README.md) describes every scenario, every
check a run must pass and how each competitor is configured.

## The machine

`desktop-nixos` is a bare-metal Intel i9-13900K running NixOS with Linux 7.3.6. CPUs 0-15 are
its P-cores as SMT sibling pairs, and CPUs 16-31 are its E-cores. Every CPU runs the performance
governor with turbo on. The proxy, the origin and the load generator each get CPUs of their own,
pinned with `taskset`:

| layout | proxy | origin | load generator |
|---|---|---|---|
| `fleet` | 2, 4 | 10-15 | 16-31 |
| `wide` | 2, 4, 6, 8 | 10-15 | 16-31 |

The proxy runs one worker thread on each of its P-cores, and their SMT siblings stay idle.
`fleet` gives it two cores, like the production hosts upstreamer runs on. The harness and the
rest of the system stay on CPUs 0 and 1.

## How each number is made

Each cell is the median of five runs, with the range of the five beside it. A run starts the
server, warms it up for 3 seconds, then measures 10 seconds of closed-loop load. Every connection
sends its next request as soon as the previous answer arrives, so requests per second is the
most the server delivers at that concurrency. The five repetitions are interleaved. Each
repetition runs every server once, in an order rotated by one, so warm-up, drift and heat favour
no server.

A run counts only if every request succeeded, every response had the expected size, the origin
saw as many requests as the load generator sent, the load generator kept at least 10% of its
CPUs idle, and no other process took more than 1.5 cores of the host or 10% of the proxy's CPUs.
Every run in these tables passed, except in the cells marked †, where the load generator was the
limit.

Every server presents the same ECDSA P-256 certificate over TLS 1.3, and every proxy forwards to
the same origin, a small HTTP/1.1 server in `bench/origin` that answers with the number of bytes
asked for. Each competitor runs the settings its vendor documents for production, and
`nix run .#bench -- tuning` prints them with their sources. `direct` sends the load straight to
the origin and shows the ceiling of the client side. `proxy cpu µs/req` is the CPU time the
proxy's processes spent per request. The kernel's loopback work is charged to no process, so it
is not in that column.

| server | version |
|---|---|
| caddy | 2.11.2 |
| envoy | 1.37.2 |
| ferron | 2.7.0 |
| h2o | 2.3.0-rolling-2026-04-15 |
| haproxy | 3.3.6 |
| httpd (event MPM) | 2.4.66 |
| lighttpd | 1.4.82 |
| nginx | 1.29.7 |
| sozu | 1.1.1 |
| traefik | 3.7.19 |

The load comes from wrk 4.2.0 for HTTP/1.1, h2load 1.68.1 for HTTP/2 and HTTP/3, oha 1.14.0 for
the handshakes, and the harness's own client for the idle connections.

## Two proxy cores (`fleet`)

### `h1`

HTTP/1.1, keep-alive, a 1 KiB response, 256 connections.

| server | req/s | range | p99 ms | proxy cpu µs/req |
|---|--:|--:|--:|--:|
| direct (no proxy) | 811,085 | 805,324 to 813,267 | 0.42 |  |
| **upstreamer** | 226,588 | 224,274 to 228,181 | 1.18 | 5.0 |
| nginx | 203,980 | 201,915 to 207,865 | 1.37 | 5.9 |
| h2o | 190,772 | 189,302 to 190,829 | 1.75 | 6.7 |
| sozu | 187,164 | 186,178 to 188,526 | 1.44 | 6.8 |
| haproxy | 168,629 | 167,807 to 169,792 | 1.79 | 7.9 |
| ferron | 96,899 | 87,072 to 99,428 | 3.33 | 15.0 |
| httpd | 93,212 | 91,805 to 93,895 | 10.72 | 16.9 |
| envoy | 89,302 | 88,006 to 89,455 | 3.16 | 18.4 |
| lighttpd | 66,482 | 66,102 to 66,742 | 4.13 | 13.3 |
| traefik * | 63,922 | 61,525 to 64,864 | 10.69 | 20.6 |
| caddy | 58,677 | 58,223 to 59,284 | 10.08 | 27.7 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

### `h1-tls`

The same over TLS 1.3.

| server | req/s | range | p99 ms | proxy cpu µs/req |
|---|--:|--:|--:|--:|
| **upstreamer** | 214,248 | 213,679 to 214,944 | 1.31 | 5.4 |
| sozu | 178,499 | 178,187 to 179,465 | 1.62 | 7.2 |
| nginx | 175,527 | 171,850 to 177,662 | 1.55 | 7.4 |
| h2o | 173,370 | 173,002 to 173,568 | 1.93 | 7.6 |
| haproxy | 142,784 | 142,084 to 143,559 | 2.08 | 10.0 |
| ferron * | 90,436 | 82,067 to 93,701 | 3.43 | 15.5 |
| envoy | 83,345 | 82,895 to 84,050 | 3.37 | 19.8 |
| httpd | 79,929 | 78,561 to 81,001 | 11.35 | 20.3 |
| lighttpd | 61,896 | 60,562 to 62,210 | 4.68 | 15.2 |
| traefik * | 57,688 | 56,847 to 59,046 | 11.63 | 21.9 |
| caddy | 55,491 | 54,855 to 57,042 | 11.00 | 29.2 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

### `h2-tls`

HTTP/2 over TLS 1.3, 32 connections with 8 streams each, a 1 KiB response.

| server | req/s | range | p99 ms | proxy cpu µs/req |
|---|--:|--:|--:|--:|
| **upstreamer** | 365,027 | 361,782 to 366,893 | 0.89 | 3.3 |
| h2o | 273,944 | 271,573 to 274,557 | 1.44 | 5.0 |
| nginx | 190,037 | 188,176 to 191,170 | 1.58 | 6.7 |
| haproxy | 155,451 | 154,688 to 157,206 | 2.17 | 9.0 |
| envoy | 98,672 | 98,318 to 98,949 | 3.32 | 17.9 |
| lighttpd | 72,274 | 72,199 to 72,676 | 4.62 | 12.3 |
| httpd | 69,666 | 69,446 to 70,545 | 10.56 | 25.3 |
| ferron * | 65,904 | 62,687 to 94,453 | 4.86 | 16.7 |
| traefik | 45,206 | 45,005 to 46,516 | 14.49 | 35.7 |
| caddy | 41,275 | 40,777 to 42,189 | 14.71 | 39.7 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| sozu | sozu 1.1.1 advertises only http/1.1 in ALPN; its HTTP/2 frontend is compiled out |

### `h3`

HTTP/3, 32 connections with 8 streams each, a 1 KiB response.

| server | req/s | range | p99 ms | proxy cpu µs/req |
|---|--:|--:|--:|--:|
| **upstreamer** | 274,684 | 272,725 to 276,255 | 1.25 | 4.9 |
| nginx | 189,473 | 166,393 to 194,491 | 3.71 | 7.2 |
| haproxy | 140,190 | 139,626 to 140,680 | 4.03 | 10.8 |
| traefik | 54,155 | 53,904 to 55,208 | 11.58 | 32.6 |
| caddy | 43,091 | 42,943 to 43,707 | 12.63 | 41.4 |
| envoy | 39,808 | 39,236 to 40,249 | 10.85 | 42.8 |
| h2o * | 11,125 | 11,001 to 11,245 | 26.10 | 7.2 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| ferron | ferron 2.7.0 sends STOP_SENDING (code 0) on every HTTP/3 request stream; h2load counts each request as failed |
| httpd | httpd has no HTTP/3 or QUIC support |
| lighttpd | lighttpd has no HTTP/3 or QUIC support |
| sozu | sozu has no QUIC listener |

### `static-h2`

A 1 KiB file from the server's own file server, HTTP/2 over TLS 1.3. The origin is not involved.

| server | req/s | range | p99 ms | proxy cpu µs/req |
|---|--:|--:|--:|--:|
| **upstreamer** | 1,734,910 | 1,712,089 to 1,741,732 | 0.15 | 0.9 |
| h2o | 1,423,325 | 1,419,677 to 1,432,726 | 0.22 | 1.2 |
| lighttpd | 1,238,148 | 1,237,426 to 1,243,529 | 0.28 | 1.4 |
| nginx | 275,223 | 272,691 to 277,130 | 1.16 | 5.0 |
| ferron | 124,336 | 68,596 to 130,198 | 4.31 | 13.4 |
| httpd | 91,697 | 90,485 to 92,614 | 8.77 | 20.8 |
| caddy | 54,518 | 54,073 to 54,945 | 11.33 | 32.1 |

| left out | why |
|---|---|
| envoy | proxy only; has no static file server |
| haproxy | proxy only; has no static file server |
| sozu | proxy only; has no static file server |
| traefik | proxy only; has no static file server |

### `tls-handshake`

A new connection and a full TLS 1.3 handshake for every request, 64 at a time.

| server | req/s | range | p99 ms | proxy cpu µs/req |
|---|--:|--:|--:|--:|
| **upstreamer** | 23,942 | 23,843 to 23,982 | 5.30 | 66.1 |
| h2o | 18,694 | 18,661 to 18,735 | 7.23 | 90.1 |
| sozu | 14,928 | 14,781 to 14,989 | 8.99 | 99.3 |
| envoy | 14,871 | 14,867 to 14,922 | 7.79 | 116.4 |
| ferron | 12,044 | 12,020 to 12,067 | 9.33 | 132.9 |
| nginx | 11,008 | 10,921 to 11,052 | 11.02 | 162.2 |
| lighttpd | 10,673 | 10,442 to 10,729 | 8.48 | 152.6 |
| traefik | 9,148 | 9,098 to 9,202 | 15.64 | 192.6 |
| caddy | 9,015 | 8,991 to 9,068 | 15.11 | 196.0 |
| haproxy | 8,453 | 8,437 to 8,477 | 7.89 | 204.9 |
| httpd | 8,314 | 8,014 to 8,542 | 21.85 | 215.9 |

### `large-response`

A 1 MiB response over HTTP/1.1 and TLS 1.3, keep-alive, 32 connections.

| server | req/s | range | p99 ms | proxy cpu µs/req |
|---|--:|--:|--:|--:|
| **upstreamer** | 4,820 | 4,739 to 4,924 | 15.08 | 273.9 |
| h2o | 4,527 | 4,501 to 4,537 | 10.41 | 345.4 |
| ferron * | 3,840 | 3,541 to 4,012 | 15.28 | 345.3 |
| sozu | 3,683 | 3,671 to 3,692 | 11.06 | 338.0 |
| haproxy | 3,667 | 3,594 to 3,685 | 14.27 | 382.0 |
| traefik | 3,323 | 3,242 to 3,362 | 23.86 | 387.6 |
| nginx | 2,904 | 2,882 to 2,930 | 20.60 | 429.4 |
| envoy | 2,898 | 2,843 to 2,952 | 13.43 | 445.7 |
| caddy | 2,864 | 2,819 to 2,928 | 30.89 | 388.3 |
| lighttpd | 2,617 | 2,608 to 2,634 | 14.51 | 473.9 |
| httpd | 2,146 | 2,131 to 2,166 | 65.60 | 633.0 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

### `large-response-h3`

A 1 MiB response over HTTP/3, 32 connections.

| server | req/s | range | p99 ms | proxy cpu µs/req |
|---|--:|--:|--:|--:|
| nginx | 3,648 | 3,627 to 3,672 | 11.99 | 414.5 |
| h2o | 2,483 | 2,476 to 2,524 | 93.36 | 597.1 |
| **upstreamer** | 2,392 | 2,378 to 2,417 | 15.78 | 628.2 |
| caddy | 1,573 | 1,565 to 1,577 | 32.11 | 1,002.0 |
| traefik | 1,496 | 1,489 to 1,516 | 35.04 | 1,080.8 |
| haproxy | 1,456 | 1,451 to 1,460 | 25.12 | 1,061.9 |
| envoy | 1,432 | 1,424 to 1,435 | 27.29 | 1,196.0 |

| left out | why |
|---|---|
| ferron | ferron 2.7.0 sends STOP_SENDING (code 0) on every HTTP/3 request stream; h2load counts each request as failed |
| httpd | httpd has no HTTP/3 or QUIC support |
| lighttpd | lighttpd has no HTTP/3 or QUIC support |
| sozu | sozu has no QUIC listener |

### `large-upload`

A 1 MiB request body over HTTP/1.1 and TLS 1.3, keep-alive, 32 connections.

| server | req/s | range | p99 ms | proxy cpu µs/req |
|---|--:|--:|--:|--:|
| **upstreamer** | 5,703 | 5,659 to 5,803 | 6.71 | 276.0 |
| h2o | 4,503 | 4,483 to 4,519 | 12.14 | 394.2 |
| envoy | 4,014 | 3,960 to 4,075 | 9.89 | 389.1 |
| sozu | 3,430 | 3,372 to 3,526 | 10.93 | 376.0 |
| traefik | 3,190 | 3,065 to 3,219 | 28.05 | 422.9 |
| haproxy | 3,183 | 3,164 to 3,275 | 12.84 | 440.8 |
| caddy * | 3,066 | 3,027 to 3,096 | 29.67 | 434.2 |
| ferron | 2,988 | 2,934 to 3,094 | 43.52 | 488.4 |
| nginx | 2,496 | 2,483 to 2,545 | 19.96 | 527.2 |
| httpd | 2,150 | 2,112 to 2,161 | 35.45 | 543.8 |
| lighttpd | 1,631 | 1,610 to 1,642 | 22.11 | 956.0 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

### `idle-tls`

10,000 TLS connections that each make one request and then sit idle. The number is the proxy's memory (PSS) while they are open.

| server | proxy memory (PSS) | range | per connection |
|---|--:|--:|--:|
| h2o | 64.7 MiB | 64.6 MiB to 64.8 MiB | 5.5 KiB |
| **upstreamer** | 66.4 MiB | 66.1 MiB to 66.9 MiB | 6.1 KiB |
| sozu | 207.8 MiB | 207.6 MiB to 207.9 MiB | 20.1 KiB |
| envoy | 247.8 MiB | 247.5 MiB to 247.9 MiB | 19.6 KiB |
| lighttpd | 262.3 MiB | 262.1 MiB to 262.3 MiB | 26.1 KiB |
| haproxy | 324.0 MiB | 324.0 MiB to 324.1 MiB | 29.4 KiB |
| nginx | 349.4 MiB | 349.4 MiB to 349.5 MiB | 29.2 KiB |
| caddy | 431.3 MiB | 411.7 MiB to 435.2 MiB | 39.7 KiB |
| ferron | 483.1 MiB | 482.0 MiB to 484.9 MiB | 47.4 KiB |
| traefik | 547.3 MiB | 500.4 MiB to 550.1 MiB | 47.3 KiB |
| httpd | 1,113.7 MiB | 1,113.6 MiB to 1,117.0 MiB | 106.8 KiB |

## Four proxy cores (`wide`)

`wide` has no `large-upload` or `idle-tls` cells. The session ended before it reached them.

### `h1`

HTTP/1.1, keep-alive, a 1 KiB response, 256 connections.

| server | req/s | range | p99 ms | proxy cpu µs/req |
|---|--:|--:|--:|--:|
| direct (no proxy) | 807,048 | 802,298 to 812,541 | 0.40 |  |
| **upstreamer** | 451,384 | 450,414 to 451,822 | 0.65 | 5.0 |
| nginx | 416,895 | 415,582 to 417,820 | 0.71 | 5.7 |
| sozu | 368,139 | 367,512 to 368,876 | 0.80 | 6.9 |
| h2o | 362,116 | 360,778 to 363,349 | 1.09 | 7.1 |
| haproxy | 321,149 | 319,592 to 322,100 | 1.07 | 8.5 |
| ferron | 192,574 | 191,426 to 195,325 | 3.85 | 15.6 |
| httpd | 171,913 | 171,133 to 172,250 | 6.49 | 18.6 |
| envoy | 167,044 | 166,052 to 168,869 | 1.70 | 19.7 |
| traefik | 145,714 | 145,038 to 146,604 | 5.60 | 22.3 |
| lighttpd | 129,235 | 129,069 to 129,514 | 2.66 | 13.6 |
| caddy | 110,708 | 110,193 to 111,196 | 6.22 | 30.2 |

### `h1-tls`

The same over TLS 1.3.

| server | req/s | range | p99 ms | proxy cpu µs/req |
|---|--:|--:|--:|--:|
| **upstreamer** | 431,056 | 430,884 to 431,707 | 0.65 | 5.4 |
| sozu | 357,040 | 356,496 to 358,612 | 0.83 | 7.2 |
| nginx | 354,015 | 353,245 to 355,591 | 0.83 | 7.3 |
| h2o | 336,207 | 334,144 to 337,225 | 1.25 | 7.9 |
| haproxy | 279,769 | 278,760 to 281,077 | 1.14 | 10.2 |
| ferron | 182,923 | 182,301 to 189,631 | 4.24 | 16.5 |
| envoy | 158,356 | 157,859 to 158,944 | 1.83 | 21.0 |
| httpd | 147,978 | 141,591 to 148,982 | 7.55 | 22.2 |
| traefik | 138,459 | 136,166 to 138,692 | 5.96 | 23.5 |
| lighttpd | 121,389 | 121,265 to 121,793 | 2.62 | 15.3 |
| caddy | 106,844 | 106,381 to 106,998 | 6.63 | 31.5 |

### `h2-tls`

HTTP/2 over TLS 1.3, 32 connections with 8 streams each, a 1 KiB response.

| server | req/s | range | p99 ms | proxy cpu µs/req |
|---|--:|--:|--:|--:|
| **upstreamer** ‡ | 690,665 | 688,615 to 695,786 | 0.51 | 3.5 |
| h2o | 535,031 | 529,661 to 540,026 | 0.67 | 5.2 |
| nginx | 370,596 | 367,490 to 372,170 | 1.01 | 6.8 |
| haproxy | 305,446 | 304,132 to 305,991 | 1.26 | 9.1 |
| envoy | 184,389 | 183,670 to 185,998 | 2.04 | 19.2 |
| ferron | 163,624 | 151,794 to 186,533 | 3.02 | 17.9 |
| lighttpd | 137,078 | 105,581 to 137,344 | 2.97 | 13.0 |
| httpd | 128,862 | 126,221 to 129,826 | 6.12 | 27.5 |
| traefik | 86,244 | 85,762 to 86,278 | 8.57 | 38.7 |
| caddy | 75,844 | 75,443 to 76,252 | 9.06 | 44.1 |

‡ the origin saturated in most runs, so the number is the origin's limit, not the proxy's.

| left out | why |
|---|---|
| sozu | sozu 1.1.1 advertises only http/1.1 in ALPN; its HTTP/2 frontend is compiled out |

### `h3`

HTTP/3, 32 connections with 8 streams each, a 1 KiB response.

| server | req/s | range | p99 ms | proxy cpu µs/req |
|---|--:|--:|--:|--:|
| **upstreamer** | 537,684 | 536,283 to 540,750 | 0.95 | 5.1 |
| nginx | 317,066 | 289,522 to 356,315 | 1.46 | 8.5 |
| haproxy | 266,875 | 265,167 to 268,151 | 2.51 | 11.2 |
| traefik | 99,749 | 99,287 to 100,327 | 7.06 | 35.4 |
| caddy | 77,887 | 77,779 to 78,123 | 8.07 | 45.7 |
| envoy | 73,737 | 72,514 to 73,987 | 5.35 | 46.6 |
| h2o * | 11,126 | 10,928 to 11,444 | 26.07 | 7.7 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| ferron | ferron 2.7.0 sends STOP_SENDING (code 0) on every HTTP/3 request stream; h2load counts each request as failed |
| httpd | httpd has no HTTP/3 or QUIC support |
| lighttpd | lighttpd has no HTTP/3 or QUIC support |
| sozu | sozu has no QUIC listener |

### `static-h2`

A 1 KiB file from the server's own file server, HTTP/2 over TLS 1.3. The origin is not involved.

| server | req/s | range | p99 ms | proxy cpu µs/req |
|---|--:|--:|--:|--:|
| h2o † | 1,784,514 | 1,755,177 to 1,829,750 | 0.14 | 1.4 |
| **upstreamer** † | 1,774,903 | 1,728,939 to 1,813,164 | 0.13 | 1.0 |
| lighttpd † | 1,768,166 | 1,727,688 to 1,804,534 | 0.14 | 1.4 |
| nginx | 547,913 | 546,289 to 552,348 | 0.64 | 5.0 |
| ferron * | 201,902 | 137,208 to 257,580 | 2.36 | 14.2 |
| httpd | 169,234 | 167,948 to 170,635 | 5.13 | 22.6 |
| caddy | 101,546 | 101,518 to 101,850 | 8.91 | 34.1 |

† the load generator saturated in every run, so this is a lower bound.

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| envoy | proxy only; has no static file server |
| haproxy | proxy only; has no static file server |
| sozu | proxy only; has no static file server |
| traefik | proxy only; has no static file server |

### `tls-handshake`

A new connection and a full TLS 1.3 handshake for every request, 64 at a time.

| server | req/s | range | p99 ms | proxy cpu µs/req |
|---|--:|--:|--:|--:|
| **upstreamer** | 45,487 | 45,356 to 45,530 | 3.69 | 67.8 |
| h2o * | 28,817 | 27,589 to 30,154 | 9.06 | 91.9 |
| sozu | 27,789 | 27,543 to 27,916 | 6.07 | 104.1 |
| envoy | 26,613 | 26,539 to 26,652 | 5.51 | 125.8 |
| ferron * | 21,201 | 20,814 to 22,356 | 8.19 | 134.6 |
| nginx | 20,856 | 20,676 to 20,950 | 7.55 | 168.2 |
| traefik | 17,041 | 17,006 to 17,111 | 10.33 | 201.9 |
| haproxy | 16,396 | 16,304 to 16,458 | 4.35 | 211.4 |
| lighttpd † | 16,051 | 15,878 to 16,242 | 10.99 | 158.5 |
| caddy | 15,930 | 15,849 to 16,043 | 12.33 | 210.1 |
| httpd | 14,551 | 14,432 to 14,597 | 6.91 | 230.7 |

† the load generator saturated in every run, so this is a lower bound.

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

### `large-response`

A 1 MiB response over HTTP/1.1 and TLS 1.3, keep-alive, 32 connections.

| server | req/s | range | p99 ms | proxy cpu µs/req |
|---|--:|--:|--:|--:|
| **upstreamer** | 8,987 | 8,822 to 9,037 | 8.04 | 293.2 |
| h2o | 8,568 | 8,543 to 8,602 | 6.46 | 363.0 |
| ferron * | 7,655 | 7,125 to 7,699 | 8.83 | 359.6 |
| sozu | 7,357 | 7,273 to 7,392 | 7.19 | 339.9 |
| haproxy | 6,734 | 6,727 to 6,864 | 6.82 | 414.3 |
| traefik | 6,090 | 6,019 to 6,139 | 15.05 | 406.8 |
| envoy | 5,662 | 5,628 to 5,710 | 7.45 | 448.8 |
| caddy | 5,579 | 5,390 to 5,611 | 17.83 | 401.4 |
| nginx | 5,557 | 5,503 to 5,685 | 10.32 | 447.1 |
| lighttpd | 4,991 | 4,974 to 5,000 | 9.99 | 499.6 |
| httpd | 4,187 | 4,137 to 4,193 | 32.30 | 647.5 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

### `large-response-h3`

A 1 MiB response over HTTP/3, 32 connections.

| server | req/s | range | p99 ms | proxy cpu µs/req |
|---|--:|--:|--:|--:|
| nginx | 7,236 | 7,207 to 7,359 | 7.57 | 415.1 |
| h2o | 4,735 | 4,709 to 4,785 | 36.39 | 642.3 |
| **upstreamer** | 4,713 | 4,590 to 4,765 | 10.58 | 639.7 |
| haproxy | 2,849 | 2,794 to 2,881 | 15.47 | 1,078.8 |
| envoy * | 2,529 | 2,268 to 2,705 | 44.21 | 1,231.7 |
| traefik * | 2,190 | 2,185 to 2,198 | 26.69 | 1,137.3 |
| caddy * | 2,184 | 2,175 to 2,201 | 26.91 | 1,101.9 |

\* its cores were more than 10% idle in most runs, so something other than its CPU set its number.

| left out | why |
|---|---|
| ferron | ferron 2.7.0 sends STOP_SENDING (code 0) on every HTTP/3 request stream; h2load counts each request as failed |
| httpd | httpd has no HTTP/3 or QUIC support |
| lighttpd | lighttpd has no HTTP/3 or QUIC support |
| sozu | sozu has no QUIC listener |

## Running it

The harness runs on Linux, with every server and tool pinned by the flake. A host gets its CPU
layout by hostname, and a host without one gets the bench VM's layout from
[bench/README.md](../bench/README.md#topology).

```sh
# every scenario without proxy features, on both layouts, every server, five repetitions
nix run .#bench -- run --mode closed --scenarios core --servers all --reps 5

# summarize the stored results again
nix run .#bench -- report
```
