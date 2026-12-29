# NixOS VM tests: each boots services.upstreamer and checks what a host serves. The proxy is the
# plain build (legacyPackages.plain): the same program, compiled without profile guidance or
# link-time optimisation. They need KVM; build one with
# `nix build .#checks.x86_64-linux.vm-<name>`.
#
# - vm-acme: certificates from a test ACME server (pebble, DNS-01): the answer before the first
#   issuance, the switch to the issued chain, renewal under a live keep-alive connection, a
#   failed issuance next to a working one, and a renewal that fails because the proxy could
#   not reload.
# - vm-acme-inprocess: certificates the proxy orders itself (`tls.acme`) from pebble over HTTP-01
#   and TLS-ALPN-01: the retry after an unreachable CA, the issued chains served without a
#   restart, private state files, renewal in the same process, and a restart from stored files.
# - vm-proxy: h1, h2 and h3 from another machine through the firewall, the HTTPS redirect, a
#   WebSocket, a config switch that reloads under load, and the unit's sandbox.
# - vm-heimdall: heimdall's virtual host (its NixOS module's routes) over a fixture web build and
#   a stub API.
# - vm-forward-auth: Authelia and oauth2-proxy guarding a host each: the way to the login and back
#   with curl, the user the backend is told of, faked user fields on guarded and open paths, and
#   an auth server that is down.
# - vm-upgrade: a switch to another package under h1, h2 and h3 load (the new program takes the
#   sockets over: nothing refused, no request failed, the unit active with a new main process),
#   a stop during the handover, a config-only switch, a unit change, and a crash.
# - vm-upgrade-failures: switches whose reload fails (a package that cannot serve, a config that
#   does not load), which fail and leave the running proxy serving.
# - vm-cache: the response cache on disk: its directory under the unit's sandbox, a restart with the
#   origin gone, a switch to another package that keeps what is stored, a kill, and a file system
#   that is full.
# - vm-bench-net: the benchmark's emulated network, built and checked by an unprivileged user
#   (`bench netcheck`), and a short `bench run` of upstreamer across it.
# - vm-bench-client: bench/client, the open-loop load generator, against upstreamer, nginx and h2o
#   over HTTP/1.1, HTTP/2 and HTTP/3 on two paths: targets, sizes, requests per connection,
#   resumption and the send schedule match the trace.
# - vm-epitaph (x86_64-linux): the Epitaph build on a released Epitaph kernel, its connections on
#   the kernel's queues, over HTTP/1.1 and HTTP/2.
{ self, epitaph, ... }:
{
  perSystem =
    {
      pkgs,
      lib,
      self',
      ...
    }:
    let
      package = self'.legacyPackages.plain.upstreamer;
      args = {
        inherit pkgs lib package;
        module = {
          imports = [ self.nixosModules.default ];
          services.upstreamer.package = lib.mkDefault package;
        };
        tls = import ./tls.nix { inherit pkgs; };
      };
      test = file: pkgs.testers.runNixOSTest (import file args);
      clock = { boot.kernelParams = lib.mkAfter [ "clocksource=kvm-clock" ]; };
      quiet = {
        boot.consoleLogLevel = lib.mkForce 4;
        services.journald.settings.Journal.MaxLevelConsole = lib.mkForce "info";
      };
      lean = {
        nix.enable = false;
        systemd.oomd.enable = false;
        systemd.coredump.enable = false;
        systemd.services.systemd-journal-catalog-update.enable = false;
        systemd.services.systemd-update-done.enable = false;
      };
      mark = text: { environment.etc.mark.text = text; };
      variants = {
        clock = clock;
        quiet = { imports = [ clock quiet ]; };
        nopoll = { imports = [ clock quiet (mark "nopoll") ]; };
        lean = { imports = [ clock quiet lean ]; };
      };
    in
    {
      legacyPackages.vmlab = lib.mapAttrs (_: defaults: let
        t = module: pkgs.testers.runNixOSTest { imports = [ module ]; inherit defaults; };
        f = file: t (import file args);
      in {
        a = f ./acme.nix; b = f ./acme-inprocess.nix; c = f ./proxy.nix; d = f ./heimdall.nix;
        e = f ./forward-auth.nix; f = f ./upgrade.nix; g = f ./cache.nix;
        h = t (import ./upgrade.nix (args // { failures = true; }));
      }) variants;
      checks = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        vm-acme = test ./acme.nix;
        vm-acme-inprocess = test ./acme-inprocess.nix;
        vm-proxy = test ./proxy.nix;
        vm-heimdall = test ./heimdall.nix;
        vm-forward-auth = test ./forward-auth.nix;
        vm-upgrade = test ./upgrade.nix;
        vm-upgrade-failures = pkgs.testers.runNixOSTest (
          import ./upgrade.nix (args // { failures = true; })
        );
        vm-cache = test ./cache.nix;
        vm-bench-net = pkgs.testers.runNixOSTest (
          import ./bench-net.nix (args // { bench = self'.packages.bench-net; })
        );
        vm-bench-client = pkgs.testers.runNixOSTest (
          import ./bench-client.nix (args // { bench = self'.packages.bench-net; })
        );
      }
      // lib.optionalAttrs (pkgs.stdenv.hostPlatform.system == "x86_64-linux") {
        vm-epitaph = import ./epitaph.nix {
          inherit pkgs lib epitaph;
          package = self'.legacyPackages.plain.epitaph;
        };
      };
    };
}
