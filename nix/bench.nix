# Benchmark toolchain: the origin, every load generator and every competing
# proxy, pinned by the flake's nixpkgs-bench input. `nix run .#bench -- <command>` runs
# the harness in bench/harness with BENCH_TOOLS pointing at a JSON manifest of
# store paths and versions, so each result records exactly what it ran.
{ nixpkgs-bench, ... }:
{ lib, ... }:
{
  perSystem =
    {
      system,
      config,
      inputs',
      ...
    }:
    let
      # The bench hosts: lab (x86_64) and the fleet's 2-vCPU aarch64 proxies.
      supported = {
        x86_64-linux = true;
        aarch64-linux = true;
      };
      pkgs = import nixpkgs-bench { inherit system; };
      origin = pkgs.rustPlatform.buildRustPackage {
        pname = "bench-origin";
        version = "0.1.0";
        src = ../bench/origin;
        cargoLock.lockFile = ../bench/origin/Cargo.lock;
      };
      client = pkgs.callPackage ./bench-client.nix { };

      harness = lib.fileset.toSource {
        root = ../bench;
        fileset = lib.fileset.unions [
          ../bench/harness
          ../bench/servers
        ];
      };

      h2load = pkgs.nghttp2.override { enableHttp3 = true; };

      # The pinned nixpkgs carries a traefik early-access build; benchmark the
      # vendor's current stable release binary instead.
      traefikRelease =
        {
          x86_64-linux = {
            arch = "amd64";
            sha256 = "1gl95yhsiwhhnpjwfk8i22n1d0kwwgpyrbgjs0vp222s6dl4llwp";
          };
          aarch64-linux = {
            arch = "arm64";
            sha256 = "06l8g2kfz9zz54xpg6mdfqv61ksz3gzvzwgsn8dw7j6kp10nqybd";
          };
        }
        .${system};
      traefik = pkgs.stdenvNoCC.mkDerivation rec {
        pname = "traefik-bin";
        version = "3.7.19";
        src = pkgs.fetchurl {
          url = "https://github.com/traefik/traefik/releases/download/v${version}/traefik_v${version}_linux_${traefikRelease.arch}.tar.gz";
          inherit (traefikRelease) sha256;
        };
        sourceRoot = ".";
        installPhase = "install -Dm755 traefik $out/bin/traefik";
        meta.platforms = builtins.attrNames supported;
      };

      # nixpkgs marks sozu broken off x86_64 over kawa's SSE4.2 parser, which
      # imports std::arch::x86_64. That parser sits behind kawa's `simd` feature,
      # and sozu 1.1.1 does not enable it, so aarch64 builds the portable parser.
      sozu = pkgs.sozu.overrideAttrs (old: {
        meta = old.meta // {
          broken = false;
        };
      });

      # caddy's cache is a plugin: the cache scenarios run this build, every other the plain one.
      # The storage module's version is the one of the core module cache-handler asks for.
      cacheHandler = "0.16.0";
      caddy-cache =
        pkgs.caddy.withPlugins {
          plugins = [
            "github.com/caddyserver/cache-handler@v${cacheHandler}"
            "github.com/darkweak/storages/otter/caddy@v0.0.15"
          ];
          hash = "sha256-g/qZuW0YCzw7FFpjkNA48gKby0aRTPH4pi52HgUYQrI=";
        }
        // {
          version = "${pkgs.caddy.version} with cache-handler ${cacheHandler}";
        };

      # squid's worker processes talk over sockets in the state directory compiled into it, which
      # nixpkgs leaves in the read-only store. The harness creates this one.
      squid = pkgs.squid.overrideAttrs (old: {
        configureFlags = old.configureFlags ++ [ "--localstatedir=/tmp/bench-squid" ];
        postInstall = builtins.replaceStrings [ "rm -r $out/var" ] [ "" ] old.postInstall;
        doCheck = false;
      });

      # nixpkgs' varnish 8.0 is past its end of life and has no TLS. Varnish 9 terminates it; its
      # sources name two directories differently, which the package's own steps refer to.
      varnish = pkgs.varnish.overrideAttrs (old: rec {
        version = "9.1.1";
        src = pkgs.fetchurl {
          url = "https://github.com/varnish/varnish/releases/download/varnish-${version}/varnish-${version}.tar.gz";
          hash = "sha256-To+jC6FTN5im4e/1qdwOoiF+PCixHoP022tlz7tsRjw=";
        };
        buildInputs = old.buildInputs ++ [ pkgs.openssl ];
        postPatch = builtins.replaceStrings [ "bin/varnishtest" ] [ "bin/vinyltest" ] old.postPatch;
        postInstall = builtins.replaceStrings [ "bin/varnishd/vhp" ] [ "bin/vinyld/vhp" ] old.postInstall;
      });

      servers = {
        nginx = pkgs.nginxMainline;
        haproxy = pkgs.haproxy;
        caddy = pkgs.caddy;
        envoy = pkgs.envoy-bin;
        inherit traefik;
        h2o = pkgs.h2o;
        httpd = pkgs.apacheHttpd;
        inherit sozu;
        ferron = pkgs.ferron;
        lighttpd = pkgs.lighttpd;
        inherit caddy-cache squid varnish;
        inherit (pkgs) trafficserver;
      };

      tools = servers // {
        inherit origin h2load client;
        inherit (pkgs)
          wrk
          oha
          openssl
          perf
          inferno
          python3
          rustc
          cargo
          iproute2
          ethtool
          ;
      }
      # wrk2, the open-loop HTTP/1.1 client, does not build for aarch64, so the
      # aarch64 toolchain runs closed-loop scenarios only.
      // lib.optionalAttrs pkgs.wrk2.meta.available { inherit (pkgs) wrk2; };

      manifestOf =
        pkgs: tools:
        pkgs.writeText "bench-tools.json" (
          builtins.toJSON (
            lib.mapAttrs (_: pkg: {
              path = "${pkg}";
              bin = "${lib.getBin pkg}/bin";
              version = pkg.version or "unknown";
            }) tools
          )
        );
      manifest = manifestOf pkgs tools;

      # `bench counts` (bench/harness/counts.py) needs a few tools and none of the competitors,
      # so it has an app of its own on the flake's nixpkgs: a CI job downloads little, and its h2load
      # and origin are the ones the package's profile trains with, which that job's cache entry
      # already holds.
      main = inputs'.nixpkgs.legacyPackages;
      countsManifest = manifestOf main {
        inherit (config.legacyPackages.load) h2load origin;
        inherit (main)
          valgrind
          bpftrace
          openssl
          python3
          ;
        # unistd_64.h names the syscall numbers bpftrace reports.
        linux-headers = main.linuxHeaders;
      };
      counts = main.writeShellApplication {
        name = "bench-counts";
        runtimeInputs = [ main.python3 ];
        text = ''
          export BENCH_TOOLS=${countsManifest}
          export PYTHONPATH=${harness}''${PYTHONPATH:+:$PYTHONPATH}
          exec python3 -m harness "$@"
        '';
      };

      # `bench netcheck`, `bench run` of upstreamer over an emulated path, and `bench client`
      # against upstreamer, nginx and h2o: the load generators, the origin, iproute2 and those
      # two servers on the flake's nixpkgs, for the NixOS tests that prove the network model
      # (nix/tests/bench-net.nix) and the open-loop client (nix/tests/bench-client.nix).
      netManifest = manifestOf main {
        inherit (config.legacyPackages.load) h2load origin client;
        nginx = main.nginxMainline;
        inherit (main)
          h2o
          wrk
          oha
          openssl
          python3
          iproute2
          ethtool
          ;
      };
      net = main.writeShellApplication {
        name = "bench-net";
        runtimeInputs = with main; [
          python3
          util-linux
          git
        ];
        text = ''
          export BENCH_TOOLS=${netManifest}
          export PYTHONPATH=${harness}''${PYTHONPATH:+:$PYTHONPATH}
          exec python3 -m harness "$@"
        '';
      };

      bench = pkgs.writeShellApplication {
        name = "bench";
        runtimeInputs = with pkgs; [
          python3
          rustc
          cargo
          gcc
          gnumake
          pkg-config
          util-linux
          procps
          git
          curl
        ];
        text = ''
          export BENCH_TOOLS=${manifest}
          export PYTHONPATH=${harness}''${PYTHONPATH:+:$PYTHONPATH}
          exec python3 -m harness "$@"
        '';
      };
    in
    lib.mkIf (supported ? ${system}) {
      packages = {
        bench-origin = origin;
        bench-client = client;
        bench-h2load = h2load;
        inherit bench;
        bench-counts = counts;
        bench-net = net;
      };

      # The harness's unit tests (bench/harness/tests): ladder and deadline arithmetic, the
      # sustained rule, the report's equal-load rungs and censoring, and the benchmarks page.
      checks.bench-harness = pkgs.runCommand "bench-harness-tests" { nativeBuildInputs = [ pkgs.python3 ]; } ''
        cd ${harness}
        python3 -B -m unittest discover -s harness/tests -t . -v
        touch $out
      '';

      apps.bench = {
        type = "app";
        program = lib.getExe bench;
      };
      apps.bench-counts = {
        type = "app";
        program = lib.getExe counts;
      };

      devShells.bench = pkgs.mkShell {
        packages = [
          bench
          origin
          client
          h2load
          pkgs.curl
          pkgs.wrk
        ]
        ++ lib.optional pkgs.wrk2.meta.available pkgs.wrk2
        ++ [
          pkgs.oha
          pkgs.openssl
          pkgs.perf
          pkgs.inferno
        ]
        # Two caddy builds would both put a `caddy` on the path.
        ++ builtins.attrValues (removeAttrs servers [ "caddy-cache" ]);
        BENCH_TOOLS = manifest;
      };
    };
}
