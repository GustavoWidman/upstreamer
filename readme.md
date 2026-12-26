<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/img/machine-still.webp">
  <img src="docs/img/machine.webp" alt="upstreamer: a fast reverse proxy in rust. nginx had a good run. beside the words a turbine drawn in lit characters, with a salmon colored rotor turning inside its housing">
</picture>

<h1 align="center">upstreamer</h1>

<p align="center">one program in front of your apps, set up with one small file.</p>

<p align="center">
  <a href="https://github.com/GustavoWidman/upstreamer/releases/latest"><img src="https://img.shields.io/github/v/release/GustavoWidman/upstreamer?label=release&color=f2785f" alt="latest release"></a>
  <a href="https://github.com/GustavoWidman/upstreamer/actions/workflows/daily.yml"><img src="https://img.shields.io/github/actions/workflow/status/GustavoWidman/upstreamer/daily.yml?branch=main&label=checks" alt="the daily checks on main"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-mit-2c4d44" alt="license: mit"></a>
</p>

upstreamer sits between the internet and your apps. it takes the connection, does the tls, works out which site a request is for, and then forwards it to an app, sends a file or answers by itself. it speaks http/1.1, http/2 and http/3, and it gets and renews its own certificates.

it does the boring parts of caddy, it beat ten other servers in the tests [below](#how-fast), and it's what serves [my own site](https://guswid.com).

## try it

it's one file with nothing to install around it. this puts it on port 8080, in front of something on port 3000:

```sh
# linux, x86_64 or aarch64. on a mac with apple silicon: file=upstreamer-aarch64-darwin
file=upstreamer-$(uname -m)-linux
curl -fL -o upstreamer "https://github.com/GustavoWidman/upstreamer/releases/latest/download/$file"
chmod +x upstreamer

# an app to put it in front of, if you don't have one running
python3 -m http.server 3000 &

# a commented config to start from, and there it goes
./upstreamer example > upstreamer.toml
./upstreamer run upstreamer.toml
```

`curl -i http://localhost:8080` in another terminal goes through it. then break the file on purpose and send the process a `SIGHUP`, which asks for a reload:

```text
reload rejected: upstreamer.toml:/versoin: unknown field `versoin`,
expected one of `version`, `workers`, `listen`, ... (line 9, column 11)
```

it tells you where the mistake is and goes on serving the config it had.

`./upstreamer example --list` names nine more to start from: https, load balancing, a cache, a login, rate limits and so on.

## every step is a part you fit

![three parts on one shaft, drawn in characters: limit, 50 a second for each client. proxy, to the least busy app. files, from a folder](docs/img/steps.webp)

a site is a list of steps, and a request goes down the list until one of them answers. this is that picture as a config:

```toml
version = 1

[[sites]]
name = "shop"
hosts = ["shop.example.com"]
tls.acme.email = "you@example.com"

[[sites.routes]]
when.path = "/api/*"
limit = { rate = "50/s", key = "{remote_net}" }

[[sites.routes]]
when.path = "/api/*"
proxy.balance = "leastRequests"
proxy.to = ["http://10.0.0.1:3000", "http://10.0.0.2:3000"]

[[sites.routes]]
files.root = "/srv/shop"
```

`limit` lets a request pass or answers it with a 429. `proxy` takes what's left of `/api/*`, and `files` takes the rest. the email is enough for https: the certificate comes from let's encrypt, http/3 is on, and plain http gets a redirect.

`check` compiles a config the way the server does, without starting anything:

```text
$ upstreamer check shop.toml
ok: 1 site, 3 steps, 1 pool (2 origins, 0 probed), 1 limit (512 KiB)
```

that line is also the bill. a feature no step names isn't in the compiled plan, so you don't pay for the ones you leave out.

## how fast

upstreamer against ten other servers, nginx, haproxy, caddy, envoy and h2o among them. every one gets the same two cores of an i9-13900K, the same certificate, the same origin and the settings its own vendor documents.

first, one kind of request, repeated as fast as the server answers it:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/benchmarks-dark.svg">
  <img alt="bar charts of every server's requests per second in eight tests and its memory for 10,000 idle connections. upstreamer is first in all nine." src="docs/img/benchmarks-light.svg">
</picture>

≥ means the test client gave up first, so the server can do at least that much. and h2o's bar for http/3 says little about h2o: its cores sat about 95% idle there.

then the [cache](docs/config.md#response-cache). every answer is stored before the test starts, so the app behind it never gets a request, and what's left is how fast a server hands out what it already has. varnish, apache traffic server and squid join in, and the servers without a cache sit this one out.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/cache-dark.svg">
  <img alt="bar charts of the requests per second each server answered from its cache in six tests. upstreamer is first in all six, with its cache in memory and on disk." src="docs/img/cache-light.svg">
</picture>

`upstreamer-disk` keeps the cache in files. linux holds those in memory while they're in use, so nothing here waits for a disk.

[docs/benchmarks.md](docs/benchmarks.md) has every server's numbers, latency and memory, the versions, which bars to take with a grain of salt, and how to run all of it yourself.

## what it does

- **[certificates](docs/config.md#certificates)** from files, or from let's encrypt by itself. a site whose certificate isn't there yet gets a self-signed one until it is, so a new host never holds up the others.
- **[proxying](docs/config.md#proxying-balancing-and-health)** with websockets, streamed bodies, server-sent events and [grpc](docs/config.md#http2-origins-and-grpc). it speaks http/1.1 or http/2 to your apps.
- **load balancing** by round robin, least requests, two random choices or a hash of a cookie or header, with weights, retries, and health checks that take a sick origin out.
- **[plain tcp and udp](docs/config.md#forwards)** for what isn't http, such as a database, ssh, dns or a vpn.
- **[a cache](docs/config.md#response-cache)** in memory or on disk. one request fetches a page for everyone waiting for it, and an old copy can stand in while your app is down. `upstreamer purge` throws out the pages you name.
- **[a login in front of any app](docs/config.md#forward-auth)**, asked of authelia, authentik, oauth2-proxy or tinyauth. or [names and passwords](docs/config.md#basic-auth) of its own, with no auth server at all.
- **[rate limits](docs/config.md#rate-limits)** that are exact across cpus, however many connections a client opens, and [size limits](docs/config.md#request-body-limits) for uploads.
- **static files** with precompressed copies, etags and conditional requests.
- **[metrics](docs/config.md#metrics)** for prometheus, and access logs in json.
- **[the real client address](docs/config.md#trusted-proxies)** behind cloudflare or another proxy.
- **[kubernetes](docs/config.md#kubernetes)** discovery, for origins that come and go.

## how it works

### one thread per cpu

```mermaid
flowchart LR
  n(["new connections"]) --> k["the kernel<br>spreads them"]
  subgraph p["one compiled config, read by all"]
    a["thread 1"]
    b["thread 2"]
    c["thread 3"]
  end
  k --> a & b & c
  a & b & c --> o(["your apps"])
```

each thread has its own listening sockets, its own connections to your apps and its own buffers, and a connection stays on its thread until it closes. a thread that got more new connections than the others passes the next one on. what they share is the compiled config, which never changes, so the threads hardly ever wait for each other.

the three protocols fill in the same request and then run the same code, so a route does the same thing whichever one the browser picked.

### swapping the program while it runs

on linux a reload can also replace the program. put the new one where the old one was, and:

```mermaid
sequenceDiagram
  participant s as systemctl reload
  participant o as the old program
  participant n as the new program
  s->>o: reload
  o->>n: starts it, hands over the sockets
  n->>n: reads the config
  n->>o: ready
  Note over n: takes every new connection
  Note over o: finishes what it had, and leaves
```

no connection is refused and no request fails. websockets move over and stay open, if their app is reached over plain http, and so do forwarded tcp connections. if the new program doesn't start or doesn't like the config, the reload fails and the old one keeps going as if nothing happened.

## running it for real

[docs/install.md](docs/install.md) checks the download, puts it in place and gives you a systemd unit.

on nixos, the module does all of that:

```nix
# with inputs.upstreamer.url = "github:GustavoWidman/upstreamer/stable"
{
  imports = [ upstreamer.nixosModules.default ];

  services.upstreamer = {
    enable = true;
    virtualHosts."app.example.com" = {
      tls.acme.email = "you@example.com";
      proxy = "http://127.0.0.1:8080";
    };
  };
}
```

it opens the firewall, and a config with a mistake in it fails the build instead of the server. [docs/nixos.md](docs/nixos.md) has the rest.

## sharp edges

- **no plugins, no cgi, no fastcgi.** what it does is in [docs/config.md](docs/config.md), and an app behind a site has to speak http.
- **no wildcard certificates by itself.** those need a dns challenge, so get them with another tool, or the nixos module, and hand it the files.
- **swapping the program is for linux.** on a mac a reload only reads the config again.
- **`leastRequests` counts per cpu.** each thread knows about the requests it's holding, not about everyone's. rate limits do count across all of them.
- **a password prompt doesn't stop guessing.** put a `limit` step before it, like `upstreamer example basic-auth` does.

## hacking on it

```sh
nix develop
cargo test
cargo clippy --all-targets -- -D warnings
nix flake check --no-build
```

- [docs/architecture.md](docs/architecture.md) follows a request through the code.
- [docs/conformance/](docs/conformance) goes through the http rfcs one requirement at a time, with the test that holds each.
- [bench/](bench/README.md) is the benchmark, and [fuzz/](fuzz) feeds nonsense to the parsers.
- [docs/releasing.md](docs/releasing.md) says what a pull request runs and how a version gets out.

---

[MIT](LICENSE). keep your fingers away from the blades.
