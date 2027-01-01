# upstreamer

![rust](https://img.shields.io/badge/rust-2024-orange?logo=rust)
![license](https://img.shields.io/badge/license-MIT-blue)

a reverse proxy and static file server that does the boring parts of caddy, configured with nix options or one small toml file.

it terminates tls, speaks http/1.1, http/2 and http/3, proxies to your apps and serves static files. it runs one thread per cpu, each with its own sockets and connection pools, so nothing is locked on the way through a request. it reloads on `SIGHUP` without dropping a connection, and a config that fails to compile leaves the running one alone. on linux the same signal upgrades it: a new binary at the old path takes the listening sockets over, so no connection is refused and no request fails.

## what it does

- tls with certificates from nixos acme, from files, or issued by upstreamer itself over acme (`http-01` or `tls-alpn-01`). a site whose certificate doesn't exist yet gets a self-signed one until it does, so a new host never delays the others.
- reverse proxying with websockets and other upgrades, streamed bodies and server-sent events.
- load balancing over several origins: round robin, least requests, power of two choices, or consistent hashing of a cookie or header. origins can be weighted, retried on another origin when a request may be replayed, and ejected by passive and active health checks.
- plain tcp and udp forwarding for what isn't http, such as a database, ssh, dns or a vpn, with the same balancing. on linux the kernel moves large tcp transfers from one socket to the other without copying them through the proxy, and takes udp datagrams by the dozen. open tcp connections survive an upgrade of the proxy.
- kubernetes service discovery from endpointslices, in the programs of a release and in the nix package `kubernetes`.
- rate limits that are exact across workers: a client gets its rate however many connections it opens, and the answer is a 429 with `Retry-After` that goes through your own error routes.
- a response cache in memory or on disk, shared by every worker, that keeps what the origin's `cache-control` allows. one request fetches a page for everyone who is waiting for it, and a stale one can stand in while the next is fetched or while the origin is down. one on disk is still full after a restart or an upgrade.
- a login in front of any app: a route step asks authelia, authentik, oauth2-proxy or tinyauth about each request, and the app is told who the user is in headers no client can fake. an auth server that is down lets nobody through.
- or no auth server at all: a step with names and password hashes of its own, bcrypt or argon2id, or an `htpasswd` file. hashing has threads of its own, so guessing passwords slows nobody else down.
- request body limits, for everything or per route, answered with a 413. a body that doesn't say how long it is gets counted on the way through.
- a prometheus endpoint, as a route step, so it sits on a loopback listener or behind a matcher like any other site. nothing is counted until a site has one.
- the real client address behind cloudflare or another proxy, for logs, limits and hashing, from a list of trusted peers.
- static files with precompressed sidecars, etag sidecars and conditional requests.
- routes as an ordered list of steps, such as `proxy`, `files`, `rewrite`, `headers` and `redirect`, each with an optional `when` matcher.

a feature no step names is absent from the compiled plan. a config with one origin and no limits does exactly what it did before they existed.

## how fast

upstreamer against nginx, haproxy, caddy, envoy, traefik, h2o, apache httpd, lighttpd, sozu and ferron, measured with `nix run .#bench` on an i9-13900K running nixos. the proxy gets two cores, like the machines it runs on in production, and the origin and the load generator get cores of their own. every server presents the same certificate and runs the settings its vendor documents, and every proxy forwards to the same origin. upstreamer is release 0.19.1.

the build measured is the nix package. the linux programs of a release are the same code linked statically, and no number here comes from one. compared with the package on github's runners, they served between 1.2% fewer and 2.5% more requests per second, and a second copy of the package differed from the first by up to 1.7%.

each test repeats one kind of request as fast as the server answers it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/benchmarks-dark.svg">
  <img alt="bar charts of every server's requests per second in eight tests and its memory for 10,000 idle connections. upstreamer is first in all nine." src="docs/img/benchmarks-light.svg">
</picture>

| what | upstreamer | best of the rest | difference |
|---|--:|--:|--:|
| http/1.1 | 418,192 | 355,004 (nginx) | +18% |
| http/1.1 over tls | 383,717 | 276,555 (sozu) | +39% |
| http/2 | 661,321 | 390,653 (h2o) | +69% |
| http/3 | 487,440 | 359,098 (nginx) | +36% |
| static file, http/2 | ≥ 1,764,677 | 1,581,081 (h2o) | at least +12% |
| a new tls connection per request | 30,977 | 21,900 (h2o) | +41% |
| 1 MiB uploads, http/1.1 over tls | 8,225 | 5,344 (sozu) | +54% |
| 1 MiB responses, http/1.1 over tls | 8,229 | 5,672 (sozu) | +45% |
| 1 MiB responses, http/3 | 4,378 | 3,579 (nginx) | +22% |
| memory for 10,000 idle tls connections | 20.9 MiB | 67.2 MiB (h2o) | 69% less |

each number is the median of three runs, in requests per second except the last row. ≥ means the load generator reached its own limit first, so the server can do at least that much. h2o sits about 95% idle in the http/3 test, waiting about 25 ms for each answer, so its bar there is no measure of what its cores can do.

with a [response cache](docs/config.md#response-cache) the origin sits out. every response is stored before the test starts, and what's left is how fast a server hands out what it already has. varnish, apache traffic server and squid join for this one, and servers without a cache of their own are not in it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/cache-dark.svg">
  <img alt="bar charts of the requests per second each server answered from its cache in six tests. upstreamer is first in all six, with its cache in memory and on disk." src="docs/img/cache-light.svg">
</picture>

| from the cache | upstreamer | best of the rest | difference |
|---|--:|--:|--:|
| 1 KiB, http/1.1 over tls | 717,993 | 345,346 (nginx) | +108% |
| 1 KiB, http/2 | ≥ 1,764,178 | 429,023 (nginx) | at least +311% |
| 1 KiB, http/3 | 1,127,226 | 518,965 (nginx) | +117% |
| 1 KiB, one of 10,000, http/1.1 | 752,333 | 413,358 (nginx) | +82% |
| 64 KiB, http/1.1 over tls | 137,028 | 79,985 (ferron) | +71% |
| 1 MiB, http/1.1 over tls | 9,579 | 6,104 (traffic server) | +57% |

upstreamer's column is its cache in memory. `upstreamer-disk` in the chart keeps the bodies in files, which the system has in memory anyway while they are in use, so it answers about as fast: 4% slower with 10,000 responses to pick from and 14% slower with 1 MiB ones. nothing here waits for a disk.

[docs/benchmarks.md](docs/benchmarks.md) has every server's numbers with their latency, cpu and memory, the machine and the versions, and how to run it yourself.

## nixos

```nix
{
  imports = [ upstreamer.nixosModules.default ];

  security.acme = {
    acceptTerms = true;
    defaults = {
      email = "admin@example.com";
      dnsProvider = "cloudflare";
      environmentFile = "/run/secrets/acme.env";
    };
  };

  services.upstreamer = {
    enable = true;
    metrics.enable = true;
    virtualHosts."app.example.com".proxy = "http://127.0.0.1:8080";
    virtualHosts."www.example.com".routes = [
      { when.path = "/api/*"; proxy = "http://127.0.0.1:9000"; }
      { files.root = "/srv/www"; }
    ];
  };
}
```

each virtual host gets tls with an acme certificate named after it unless you say otherwise. certificates come from dns-01 challenges, so the host sets its lego dns provider. the module creates the certificates, opens the firewall, and runs `upstreamer check` on the generated config while the system builds, so a bad route fails the build.

a host that has no dns provider can have the proxy get its own certificate:

```nix
services.upstreamer.virtualHosts."app.example.com" = {
  tls.acme.email = "ops@example.com";
  proxy = "http://127.0.0.1:8080";
};
```

a switch that changes the config or the package reloads the unit and nothing is dropped: the proxy reads the new config, or hands its sockets to the new package's binary, which is why the unit starts it from `/etc/upstreamer/upstreamer`. the reload is `upstreamer reload`, which waits for the proxy and fails when the reload did, so a switch the proxy did not take fails instead of looking fine, and the old proxy keeps serving. a switch that changes the unit itself restarts it, with the listening sockets parked in systemd's file descriptor store, so connections made in between wait instead of being refused. [the config reference](docs/config.md#upgrading-without-a-restart-linux) says what an upgrade keeps and what it does not.

`metrics.enable` adds a site on `127.0.0.1:9100`. its port reaches `check` but not the firewall, because metrics are for a scraper on the same machine until you say `metrics.openFirewall`. `kubernetes.enable` picks the package built with kubernetes support and `kubernetes.kubeconfig` hands the kubeconfig to the unit as a systemd credential. `trustedProxies` takes the cidrs of whatever sits in front of you, or `cloudflare`.

on a host that runs [epitaph](https://github.com/GustavoWidman/epitaph-os) beside nixos (`boot.epitaph.enable`), the system for that kernel gets another package, `packages.<system>.epitaph`. it's the same proxy compiled for epitaph's own target, and it hands every connection to a queue of the kernel: one call per round sends what all connections wrote and brings what arrived for any of them, in memory the kernel lends, and a response body goes from the origin to the client without being copied into the proxy, as do the bytes of a tcp or udp forward. the linux half of that host keeps the linux package. the epitaph build also runs on linux, where it finds no queues, says so in its log and uses epoll like the linux package does. its profile comes from a training run on epitaph's kernel, so on linux the linux package is still the one you want.

load balancing, health checks and rate limits are keys of the route steps, so they have no module options. the module types routes as plain json and `check` validates them.

## without nix

every release carries one program for each system, and it needs nothing else on the machine. on linux it is linked statically, so the distribution and its age don't matter. on a mac it wants apple silicon and macos 14.

```sh
# linux, x86_64 or aarch64. on a mac: file=upstreamer-aarch64-darwin
file=upstreamer-$(uname -m)-linux
curl -fL --remote-name-all "https://github.com/GustavoWidman/upstreamer/releases/latest/download/{$file,SHA256SUMS}"

# check it and install it. on a mac: `shasum -a 256 -c` for `sha256sum -c`
grep "$file" SHA256SUMS | sha256sum -c && sudo install -m 755 "$file" /usr/local/bin/upstreamer
```

the same config is a toml file. start from an example, check it, run it:

```sh
# print a commented config to start from, or see the others
upstreamer example > upstreamer.toml
upstreamer example --list

# validate it: every mistake with its json pointer, its site and step, and its line
upstreamer check --config upstreamer.toml

# serve it, and `kill -HUP` to reload
upstreamer run --config upstreamer.toml

# or reload it and learn whether that worked
upstreamer run --config upstreamer.toml --reload-socket /run/upstreamer.sock
upstreamer reload --reload-socket /run/upstreamer.sock
```

```toml
version = 1
listen.http = ["0.0.0.0:8080"]

[[sites]]
name = "app"
hosts = ["*"]
routes = [{ proxy = "http://127.0.0.1:3000" }]
```

`.toml` is toml and anything else is json, and both are one schema, so a toml file means exactly what the json the module writes would mean. a misspelt key is an error. [docs/config.md](docs/config.md) lists every key with its default, and `upstreamer convert` turns a json file into toml and back.

to have systemd run it, put the config at `/etc/upstreamer/config.toml` and this at `/etc/systemd/system/upstreamer.service`. it runs as a user of its own that may bind ports 80 and 443 and nothing else.

```ini
[Unit]
Description=upstreamer
After=network.target

[Service]
Type=notify-reload
ExecStart=/usr/local/bin/upstreamer run --config /etc/upstreamer/config.toml --reload-socket %t/upstreamer/reload
ExecReload=/usr/local/bin/upstreamer reload --reload-socket %t/upstreamer/reload
Restart=on-failure
DynamicUser=yes
RuntimeDirectory=upstreamer
RuntimeDirectoryMode=0700
StateDirectory=upstreamer
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
LimitNOFILE=1048576
FileDescriptorStoreMax=4096

[Install]
WantedBy=multi-user.target
```

`sudo systemctl enable --now upstreamer` starts it, now and at every boot, and `sudo systemctl reload upstreamer` reloads it and fails when the reload did. an upgrade is that same reload, after installing the new program over the old one. systemd older than 253 warns that it doesn't know `notify-reload`, then does all of this anyway.

## command line

```sh
upstreamer check <config> [--expect-tcp 80,443] [--expect-udp 443]
upstreamer check --fragment <fragment>
upstreamer run <config> [--workers N] [--reload-socket <path>]
upstreamer reload --reload-socket <path>
upstreamer purge [--reload-socket <path>] (<url>.. | --all)
upstreamer example [name | --list]
upstreamer convert <file>
upstreamer --version
```

`check` ends with what the config costs at run time, for the features it uses:

```text
ok: 3 sites, 14 steps, 3 pools (7 origins, 2 probed), 2 limits (265 KiB), metrics on (212 series)
```

## development

```sh
nix develop
cargo test
cargo clippy --all-targets -- -D warnings
nix flake check --no-build
```

a pull request runs the checks its changes can affect, which the table in [`.github/scripts/plan.py`](.github/scripts/plan.py) decides path by path; a path it does not know runs them all. a change to the proxy gets the lints, the tests on x86_64-linux (with caddy, h2load, an http/3 curl, pebble, promtool, h2spec and python's h2 in the sandbox, so the differential suite against caddy runs instead of skipping), nixos vm tests of a switch, of a renewed certificate and of the part it touches, the epitaph build on a released epitaph kernel in qemu, and a minute of fuzzing. a change to the kubernetes discovery adds its tests and two kind clusters, a change of dependencies adds the programs for machines without nix, and a change to a readme gets nothing. nothing runs again on `main`. what a pull request leaves out runs once a day: the other vm tests, the tests on aarch64-linux and aarch64-darwin, the epitaph build's own tests, and the program each release carries, run in containers of eight distributions, as a systemd service and on a mac, none of them with nix. the toolchain and the compiled dependencies come from the github actions cache.

a pull request's commits must follow conventional commits. the version lives in `Cargo.toml`, with `Cargo.lock` agreeing, and a pull request must raise it unless labeled `no-release`. a push to `main` that brings a version with no release yet builds upstreamer for x86_64-linux, aarch64-linux, aarch64-darwin, x86_64-epitaph and aarch64-epitaph, pushes it to `https://cache.r3dlust.com` (key `cache.r3dlust.com-1:Wdkf9mes2ued0P7C7CL3Jax1b4KPuJwQpM3h4G/Z+yI=`) pinned as `upstreamer-<target>`, then tags it `v<version>`, releases it with the programs for machines without nix, and moves the `stable` branch to it. a flake input of `github:GustavoWidman/upstreamer/stable` follows releases only, so its package comes from the cache instead of a build.

[docs/config.md](docs/config.md) is the reference for the config, and [docs/architecture.md](docs/architecture.md) maps the modules, the request path and the nix side.

## license

[MIT](LICENSE)
