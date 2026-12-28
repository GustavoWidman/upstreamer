# Benchmark toolchain: the origin, every load generator and every competing
# proxy, from the flake's nixpkgs-bench input or, where nixpkgs lags behind the newest
# stable release, from a package here. `nix run .#bench -- <command>` runs the harness
# in bench/harness with BENCH_TOOLS pointing at a JSON manifest of store paths and
# versions, so each result records exactly what it ran.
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
        version = "0.1.2";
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

      # nixpkgs has sozu 2.3.6, and marks it broken off x86_64 over kawa's SSE4.2 parser, which
      # imports std::arch::x86_64. That parser sits behind kawa's `simd` feature, which sozu does
      # not enable by default, so aarch64 builds the portable parser.
      sozu = pkgs.sozu.overrideAttrs (
        final: old: {
          version = "2.3.8";
          src = pkgs.fetchFromGitHub {
            owner = "sozu-proxy";
            repo = "sozu";
            tag = final.version;
            hash = "sha256-/enQLGvii1550BdraYU5rwdAxqHPhsAxi8QH3WPkbtQ=";
          };
          cargoDeps = pkgs.rustPlatform.fetchCargoVendor {
            inherit (final) pname version src;
            hash = "sha256-1Hr7kcwjFaxEpncRjjsYgPjo3stFs5i5wI4Yfc6rFDc=";
          };
          # nixpkgs' cargo hook asks for a system aws-lc. sozu's own builds compile the crate's.
          preBuild = "unset AWS_LC_SYS_USE_SYSTEM";
          meta = old.meta // {
            broken = false;
          };
        }
      );

      # nixpkgs stops at Traffic Server 9.2, which needs the first pcre and is marked broken for it.
      # Version 10 builds with cmake.
      trafficserver = pkgs.stdenv.mkDerivation (final: {
        pname = "trafficserver";
        version = "10.2.2";
        src = pkgs.fetchzip {
          url = "mirror://apache/trafficserver/trafficserver-${final.version}.tar.bz2";
          hash = "sha256-ECtJMC+YYqgb6G9q820lyYfatz+kl3Jy6SCgWL+06gk=";
        };
        nativeBuildInputs = with pkgs; [
          cmake
          ninja
          perl
          pkg-config
          python3
        ];
        buildInputs = with pkgs; [
          brotli
          curl
          hwloc
          libcap
          libunwind
          ncurses
          openssl
          pcre2
          xz
          zlib
          zstd
        ];
        cmakeFlags = [
          (lib.cmakeBool "BUILD_TESTING" false)
          (lib.cmakeBool "BUILD_REGRESSION_TESTING" false)
          # Left to itself it reads the host's /usr/include, which a sandboxed build does not have.
          (lib.cmakeFeature "ENABLE_TPROXY" "NO")
        ];
        # The directories it writes to belong to an installed service. The harness gives each run its own.
        postInstall = "rm -rf $out/var";
        meta.platforms = builtins.attrNames supported;
      });

      # caddy's cache is a plugin: the cache scenarios run this build, every other the plain one.
      # The storage module's version is the one of the core module cache-handler asks for.
      cacheHandler = "0.17.0";
      caddy-cache =
        pkgs.caddy.withPlugins {
          plugins = [
            "github.com/caddyserver/cache-handler@v${cacheHandler}"
            "github.com/darkweak/storages/otter/caddy@v0.0.20"
          ];
          hash = "sha256-x2UNxSg6VhhcYHfg9Jo9eWsUJkKqDNhFxZpWgmWjPG8=";
        }
        // {
          version = "${pkgs.caddy.version} with cache-handler ${cacheHandler}";
        };

      # squid's worker processes talk over sockets in the state directory compiled into it, which
      # nixpkgs leaves in the read-only store. The harness creates this one.
      squid = pkgs.squid.overrideAttrs (old: {
        version = "7.8";
        src = pkgs.fetchurl {
          url = "https://github.com/squid-cache/squid/releases/download/SQUID_7_8/squid-7.8.tar.xz";
          hash = "sha256-Us1xb1aPrMvT4jfXf9NRjL/hVI36Lr2IcbWhEuirAGM=";
        };
        configureFlags = old.configureFlags ++ [ "--localstatedir=/tmp/bench-squid" ];
        postInstall = builtins.replaceStrings [ "rm -r $out/var" ] [ "" ] old.postInstall;
        doCheck = false;
      });

      # nixpkgs has Vinyl Cache, the project Varnish Cache became, and no longer Varnish, which its
      # company goes on with. Varnish terminates TLS itself. The two share their build, so this is
      # the package of the one with the sources of the other, whose installed programs keep their names.
      varnish = pkgs.vinyl-cache_9.overrideAttrs (old: rec {
        pname = "varnish";
        version = "9.1.1";
        src = pkgs.fetchurl {
          url = "https://github.com/varnish/varnish/releases/download/varnish-${version}/varnish-${version}.tar.gz";
          hash = "sha256-To+jC6FTN5im4e/1qdwOoiF+PCixHoP022tlz7tsRjw=";
        };
        patches = [ ];
        buildInputs = old.buildInputs ++ [ pkgs.openssl ];
        # The state directory belongs to a running server, not to the package.
        postPatch = old.postPatch + ''
          sed -i '/install_sh.*_STATE_DIR/d' Makefile.in
        '';
        postInstall = builtins.replaceStrings [ "sbin/vinyld" ] [ "sbin/varnishd" ] old.postInstall;
      });

      servers = {
        nginx = pkgs.nginxMainline;
        haproxy = pkgs.haproxy;
        caddy = pkgs.caddy;
        envoy = pkgs.envoy-bin;
        traefik = pkgs.traefik;
        h2o = pkgs.h2o;
        httpd = pkgs.apacheHttpd;
        inherit sozu;
        ferron = pkgs.ferron;
        lighttpd = pkgs.lighttpd;
        inherit
          caddy-cache
          squid
          varnish
          trafficserver
          ;
      };

      tools =
        servers
        // {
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

      # Each tool under its own name, for building one at a time.
      legacyPackages.bench-tools = tools;

      # The harness's unit tests (bench/harness/tests): ladder and deadline arithmetic, the
      # sustained rule, the report's equal-load rungs and censoring, and the benchmarks page.
      checks.bench-harness =
        pkgs.runCommand "bench-harness-tests" { nativeBuildInputs = [ pkgs.python3 ]; }
          ''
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
