# running it on nixos

take the flake as an input. `stable` follows releases only, so the package comes from the cache instead of a build:

```nix
{
  inputs.upstreamer.url = "github:GustavoWidman/upstreamer/stable";

  nixConfig = {
    extra-substituters = [ "https://cache.r3dlust.com" ];
    extra-trusted-public-keys = [ "cache.r3dlust.com-1:Wdkf9mes2ued0P7C7CL3Jax1b4KPuJwQpM3h4G/Z+yI=" ];
  };
}
```

then, on the host:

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

## certificates

each virtual host gets tls with an acme certificate named after it unless you say otherwise. certificates come from dns-01 challenges, so the host sets its lego dns provider. the module creates the certificates, opens the firewall, and runs `upstreamer check` on the generated config while the system builds, so a bad route fails the build.

a host that has no dns provider can have the proxy get its own certificate:

```nix
services.upstreamer.virtualHosts."app.example.com" = {
  tls.acme.email = "ops@example.com";
  proxy = "http://127.0.0.1:8080";
};
```

## switching

a switch that changes the config or the package reloads the unit and nothing is dropped: the proxy reads the new config, or hands its sockets to the new package's binary, which is why the unit starts it from `/etc/upstreamer/upstreamer`. the reload is `upstreamer reload`, which waits for the proxy and fails when the reload did, so a switch the proxy did not take fails instead of looking fine, and the old proxy keeps serving. a switch that changes the unit itself restarts it, with the listening sockets parked in systemd's file descriptor store, so connections made in between wait instead of being refused. [the config reference](config.md#upgrading-without-a-restart-linux) says what an upgrade keeps and what it does not.

## options worth knowing

- `metrics.enable` adds a site on `127.0.0.1:9100`. its port reaches `check` but not the firewall, because metrics are for a scraper on the same machine until you say `metrics.openFirewall`.
- `trustedProxies` takes the cidrs of whatever sits in front of you, or `cloudflare`.
- `kubernetes.enable` picks the package built with kubernetes support, and `kubernetes.kubeconfig` hands the kubeconfig to the unit as a systemd credential.
- `settings` takes any top-level key of [the config reference](config.md).

load balancing, health checks and rate limits are keys of the route steps, so they have no module options. the module types routes as plain json and `check` validates them.

## on epitaph

a host that runs [epitaph](https://github.com/GustavoWidman/epitaph-os) with `boot.epitaph.compiled.enable` gets another package, `packages.<system>.epitaph`. it's the same proxy compiled for epitaph's own target, and it hands every connection to a queue of the kernel: one call per round sends what all connections wrote and brings what arrived for any of them, in memory the kernel lends, and a response body goes from the origin to the client without being copied into the proxy, as do the bytes of a tcp or udp forward. the epitaph build also runs on linux, where it finds no queues, says so in its log and uses epoll like the linux package does. its profile comes from a training run on epitaph's kernel, so on linux the linux package is still the one you want.
