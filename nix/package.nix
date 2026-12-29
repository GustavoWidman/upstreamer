{
  crane,
  epitaph,
  fenix,
  ...
}:
{
  perSystem =
    {
      pkgs,
      lib,
      self',
      system,
      ...
    }:
    let
      toolchain = import ./toolchain.nix { inherit fenix pkgs; };
      craneLib = (crane.mkLib pkgs).overrideToolchain toolchain;
      root = ../.;

      # The crate only: bench/ holds its own projects.
      cargoFiles = [
        ../Cargo.toml
        ../Cargo.lock
        ../src
        ../benches
        ../examples/bench-backend.rs
      ];

      args = {
        src = lib.fileset.toSource {
          inherit root;
          # `upstreamer example` embeds the example configs; a test holds docs/config.md to
          # the schema.
          fileset = lib.fileset.unions (
            cargoFiles
            ++ [
              ../.config/nextest.toml
              ../clippy.toml
              ../tests
              (lib.fileset.fileFilter (file: file.hasExt "toml") ../examples)
              ../docs/config.md
            ]
          );
        };
        strictDeps = true;
        cargoVendorDir = vendor;
      };

      # The crates of the lockfile, one directory for every build. The epitaph crate, which only
      # Epitaph's targets compile, is taken from the flake input: a build fetches the input and
      # never the repository again, and the crate is of the commit its toolchain is of.
      vendor = craneLib.vendorCargoDeps {
        inherit (args) src;
        overrideVendorGitCheckout =
          crates: checkout:
          if lib.any (crate: crate.name == "epitaph") crates then
            assert lib.assertMsg (lib.all (crate: lib.hasSuffix "#${epitaph.rev}" crate.source) crates)
              "Cargo.lock takes the epitaph crate from another commit than flake.lock (${epitaph.rev})";
            checkout.overrideAttrs { src = epitaph; }
          else
            checkout;
      };

      # The dependency build sees upstreamer itself at version 0.0.0: the manifest loses its
      # version and the lockfile's own entry is rewritten to match. Without this every version
      # bump would rebuild every dependency instead of fetching them from the binary cache.
      ownVersion = (lib.importTOML ../Cargo.toml).package.version;
      depsLock =
        let
          lock = builtins.unsafeDiscardStringContext (builtins.readFile ../Cargo.lock);
          entry = version: "name = \"upstreamer\"\nversion = \"${version}\"\n";
        in
        assert lib.hasInfix (entry ownVersion) lock;
        builtins.toFile "Cargo.lock" (
          builtins.replaceStrings [ (entry ownVersion) ] [ (entry "0.0.0") ] lock
        );
      # RUSTFLAGS reach the dependencies too, so profile-guided builds instrument and optimise
      # them along with upstreamer itself.
      #
      # `extra` selects a variant: cargoExtraArgs with the cargo features it builds, the cargo
      # profile (`dev` below) where it is not the release profile, and RUSTFLAGS of its own, which
      # go before those of the step (`rustflags`).
      flagsOf =
        extra: rustflags:
        let
          flags = lib.filter (flag: flag != null) [
            (extra.RUSTFLAGS or null)
            rustflags
          ];
        in
        lib.optionalAttrs (flags != [ ]) { RUSTFLAGS = lib.concatStringsSep " " flags; };
      depsWith =
        extra: rustflags:
        craneLib.buildDepsOnly (
          removeAttrs args [ "src" ]
          # A package's build takes nothing but compiled dependencies: no check metadata and no
          # test builds, which only the dev profile's tests and lints use.
          // lib.optionalAttrs ((extra.CARGO_PROFILE or "release") == "release") {
            doCheck = false;
            cargoCheckCommand = "true";
          }
          // extra
          // flagsOf extra rustflags
          // {
            pname = "upstreamer";
            version = "0.0.0";
            dummySrc = craneLib.mkDummySrc {
              # Without Cargo.lock, which depsLock stands in for.
              src = lib.fileset.toSource {
                inherit root;
                fileset = lib.fileset.difference (lib.fileset.unions cargoFiles) ../Cargo.lock;
              };
              cargoLock = depsLock;
              cleanCargoTomlFilter =
                path: lib.concatStringsSep "." path != "package.version" && craneLib.filters.cargoTomlDefault path;
            };
          }
        );

      cargoArtifacts = depsWith { } null;

      packageWith =
        extra: rustflags:
        craneLib.buildPackage (
          args
          // extra
          // flagsOf extra rustflags
          // {
            cargoArtifacts = depsWith extra rustflags;
            # checks.upstreamer-test runs the tests.
            doCheck = false;
            meta = {
              description = "A reverse proxy and static file server for NixOS hosts";
              license = lib.licenses.mit;
              mainProgram = "upstreamer";
            };
          }
        );

      # Linux builds are profile-guided (nix/pgo.nix). The instrumented build writes its counters
      # where LLVM_PROFILE_FILE says when the training runs. Each variant trains its own profile.
      instrumentedFlags = "-Cprofile-generate=/build/pgo";
      profileOf =
        extra:
        import ./pgo.nix {
          inherit pkgs craneLib;
          inherit (toolchain) llvm-tools;
          instrumented = packageWith extra instrumentedFlags;
        };
      variant =
        extra:
        if pkgs.stdenv.hostPlatform.isLinux then
          packageWith extra "-Cprofile-use=${profileOf extra}"
        else
          packageWith extra null;
      # What a variant is made with, all but its own compile: on Linux, the dependencies of its
      # instrumented build and what trains it.
      guided =
        extra:
        if pkgs.stdenv.hostPlatform.isLinux then
          [
            toolchain.llvm-tools
            (depsWith extra instrumentedFlags)
            (profileOf extra).h2load
            (profileOf extra).origin
          ]
        else
          [ (depsWith extra null) ];
      upstreamer = variant { };
      # The release profile without profile guidance: what `bench counts` measures. Its
      # dependencies build once and come from the cache, where a guided build's follow the
      # profile, which changes with the source; and two guided builds of one source differ
      # where the training run's timing did. Its line tables go to a `debug` output, found by
      # build ID, so the counts' profiles name source lines while the binary they measure is
      # stripped like a shipped one.
      upstreamer-unguided = (packageWith { } null).overrideAttrs { separateDebugInfo = true; };

      # Origins from Kubernetes EndpointSlices (`proxy.to.kubernetes`): the default build with
      # the `kubernetes` cargo feature, which adds the discovery thread and its API client.
      kubernetesArgs = {
        cargoExtraArgs = "--locked --features kubernetes";
      };
      kubernetes = variant kubernetesArgs;

      # The program a release carries for a machine without nix: nothing it needs is in the
      # store. It has the `kubernetes` feature, which adds 350 KB and no cost to a request, so that
      # a system has one program and not two.
      portableArgs =
        kubernetesArgs
        // (
          if pkgs.stdenv.hostPlatform.isLinux then
            {
              # Linked statically with the default build's own glibc, which makes it as fast as that
              # build. On musl it serves 6% to 22% fewer requests per second over HTTP/2 and HTTP/3
              # on x86_64. Naming the target keeps the flags from build scripts and proc macros,
              # which run here and stay dynamic.
              CARGO_BUILD_TARGET = pkgs.stdenv.hostPlatform.rust.rustcTarget;
              RUSTFLAGS = "-Ctarget-feature=+crt-static -Lnative=${pkgs.glibc.static}/lib";
            }
          else
            {
              # The standard library links libiconv, the store's here, and nothing calls it. What
              # is left is macOS's own libSystem.
              RUSTFLAGS = "-Clink-arg=-Wl,-dead_strip_dylibs";
            }
        );
      portable = variant portableArgs;

      # The build for hosts that run the Epitaph kernel: its target, compiled by its toolchain,
      # with the connections on the kernel's queues (src/net/queue.rs). Its standard library
      # has no profiler runtime, so the build cannot be instrumented, and the Linux build's
      # counters name other symbols and hold none for the queues: it is not profile-guided.
      # Everything else is the release profile.
      epitaphArgs = {
        CARGO_BUILD_TARGET = "${pkgs.stdenv.hostPlatform.parsed.cpu.name}-unknown-epitaph";
        preConfigure = epitaph.devShells.${system}.epitaph.shellHook;
      };

      # The same programs built plainly: the release profile without profile guidance or
      # link-time optimisation, one parallel compile where a guided build is an instrumented build,
      # a training run and an optimised build linked as one unit. The NixOS VM tests and
      # module-config run these, as they check what the program does, not how fast.
      plainArgs = {
        CARGO_PROFILE_RELEASE_LTO = "off";
        CARGO_PROFILE_RELEASE_CODEGEN_UNITS = "16";
      };
      plain = {
        upstreamer = packageWith plainArgs null;
        # The portable program: linked as the released one, without nix on the machine it runs on.
        portable = packageWith (plainArgs // portableArgs) null;
      }
      // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        epitaph = packageWith (plainArgs // epitaphArgs) null;
      };

      # Tests and lints check the code, not the optimiser: in the dev profile, with line tables
      # only, a test binary links in a second instead of going through link-time optimisation.
      dev =
        extra:
        extra
        // {
          CARGO_PROFILE = "dev";
          CARGO_PROFILE_DEV_DEBUG = "line-tables-only";
        };
      # The dependencies of the default build and of the `kubernetes` one, which share all but a
      # dozen crates, in one directory: what cargo check makes of them, which clippy reads, and
      # what the tests link.
      devDeps = depsWith (
        dev { }
        // {
          buildPhaseCargoCommand = ''
            for features in "" "--features kubernetes"; do
              cargo check --profile dev --locked --all-targets $features
              cargo test --profile dev --locked --no-run $features
            done
          '';
          doCheck = false;
        }
      ) null;
      devDepsEpitaph = depsWith (dev epitaphArgs) null;

      # The tests run under nextest (.config/nextest.toml, profile `ci`): each in a process of its
      # own, those of every test binary side by side.
      testWith =
        extra:
        craneLib.cargoNextest (
          args
          // dev { }
          // {
            cargoArtifacts = devDeps;
            doInstallCargoArtifacts = false;
            cargoNextestExtraArgs = "--profile ci";
            env.NEXTEST_SHOW_PROGRESS = "none";
          }
          // extra
        );

      # What the tests drive besides the proxy: Caddy for the differential suite, h2load, curl
      # over HTTP/3, pebble, promtool, h2spec, h3spec, and httpx over Python's h2. A test whose
      # program is missing skips; the UPSTREAMER_REQUIRE_* variables make it fail instead.
      testPython = pkgs.python3.withPackages (ps: [
        ps.httpx
        ps.h2
      ]);
      # h3spec as its releases ship it, for the two systems they are built for: nixpkgs'
      # haskellPackages.h3spec does not build, its quic needing a newer tls than nixpkgs has.
      h3spec =
        let
          version = "0.1.15";
          release =
            {
              x86_64-linux = {
                file = "h3spec-linux-x86_64";
                hash = "sha256-w8X0lxU/S6gfggI3kbp/mkvEbUFBIR5hQZbxQcWZaDA=";
              };
              aarch64-darwin = {
                file = "h3spec-mac-arm64";
                hash = "sha256-qMpWkqvYL/4JyfhZW5G4ehcArNaQBhe4HYQ0VYAGrDI=";
              };
            }
            .${pkgs.stdenv.hostPlatform.system} or null;
        in
        lib.mapNullable (
          { file, hash }:
          pkgs.stdenv.mkDerivation {
            pname = "h3spec";
            inherit version;
            src = pkgs.fetchurl {
              url = "https://github.com/kazu-yamamoto/h3spec/releases/download/v${version}/${file}";
              inherit hash;
            };
            dontUnpack = true;
            # The macOS build is signed: stripping it would void the signature.
            dontStrip = true;
            nativeBuildInputs = lib.optional pkgs.stdenv.hostPlatform.isLinux pkgs.autoPatchelfHook;
            buildInputs = lib.optionals pkgs.stdenv.hostPlatform.isLinux [
              pkgs.gmp
              pkgs.zlib
            ];
            installPhase = "install -Dm755 $src $out/bin/h3spec";
          }
        ) release;
      testTools = [
        pkgs.caddy
        (lib.getBin pkgs.nghttp2)
        (lib.getBin pkgs.curl)
        pkgs.pebble
        pkgs.prometheus.cli
        pkgs.h2spec
      ]
      ++ lib.optional (h3spec != null) h3spec;
    in
    {
      packages = {
        inherit
          upstreamer
          kubernetes
          portable
          upstreamer-unguided
          ;
        default = upstreamer;
      }
      // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        epitaph = packageWith epitaphArgs null;
        # The `kubernetes` build as a container image: tests/kubernetes runs it as a pod.
        kubernetes-image = pkgs.dockerTools.buildLayeredImage {
          name = "upstreamer";
          tag = "kubernetes";
          compressor = "none";
          config.Entrypoint = [ (lib.getExe self'.legacyPackages.kind) ];
        };
      };

      checks = {
        inherit upstreamer kubernetes;
        upstreamer-test = testWith (
          {
            nativeBuildInputs = testTools;
            UPSTREAMER_PYTHON = "${testPython}/bin/python3";
            UPSTREAMER_REQUIRE_H2SPEC = "1";
            UPSTREAMER_REQUIRE_PROMTOOL = "1";
            UPSTREAMER_REQUIRE_PYTHON_H2 = "1";
          }
          // lib.optionalAttrs (h3spec != null) { UPSTREAMER_REQUIRE_H3SPEC = "1"; }
        );
        upstreamer-clippy = craneLib.cargoClippy (
          args
          // dev { }
          // {
            cargoArtifacts = devDeps;
            doInstallCargoArtifacts = false;
            cargoClippyExtraArgs = "--all-targets -- --deny warnings";
          }
        );
        upstreamer-test-kubernetes = testWith kubernetesArgs;
        upstreamer-clippy-kubernetes = craneLib.cargoClippy (
          args
          // dev { }
          // {
            cargoArtifacts = devDeps;
            doInstallCargoArtifacts = false;
            cargoClippyExtraArgs = "--all-targets --all-features -- --deny warnings";
          }
        );
        # The default build carries no Kubernetes client: saphyr, its YAML parser, is not in
        # the default graph. Nor does the proxy carry an HTTP/3 crate: src/proto/h3 is its
        # own, and h3 and h3-quinn are the client its tests drive it with.
        upstreamer-tree = craneLib.mkCargoDerivation (
          args
          // {
            pnameSuffix = "-tree";
            cargoArtifacts = null;
            doInstallCargoArtifacts = false;
            buildPhaseCargoCommand = ''
              cargo tree --locked --edges normal > tree
              if grep saphyr tree; then
                echo "the default build depends on the Kubernetes client" >&2
                exit 1
              fi
              if grep --extended-regexp '(^| )h3(-quinn)? v' tree; then
                echo "the proxy depends on an HTTP/3 crate" >&2
                exit 1
              fi
            '';
            installPhaseCommand = "touch $out";
          }
        );
        upstreamer-fmt = craneLib.cargoFmt { inherit (args) src; };
      }
      // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        inherit (self'.packages) epitaph;
        # The tests of the Epitaph build on this machine's kernel: on Linux, which has no queues,
        # it serves with epoll.
        upstreamer-test-epitaph = testWith (epitaphArgs // { cargoArtifacts = devDepsEpitaph; });
        upstreamer-clippy-epitaph = craneLib.cargoClippy (
          args
          // dev epitaphArgs
          // {
            cargoArtifacts = devDepsEpitaph;
            doInstallCargoArtifacts = false;
            cargoClippyExtraArgs = "--all-targets -- --deny warnings";
          }
        );
      };

      legacyPackages = {
        inherit plain;
        lab = lib.mapAttrs (_: toml: let
          patch = { postPatch = "cat >> Cargo.toml <<'EOF'\n${toml}\nEOF\n"; };
          deps = depsWith (dev { } // patch // {
            buildPhaseCargoCommand = "cargo test --profile dev --locked --no-run";
            doCheck = false;
          }) null;
        in craneLib.mkCargoDerivation (args // dev { } // patch // {
          pnameSuffix = "-lab";
          cargoArtifacts = deps;
          doInstallCargoArtifacts = false;
          nativeBuildInputs = testTools ++ [ pkgs.cargo-nextest ];
          UPSTREAMER_PYTHON = "${testPython}/bin/python3";
          UPSTREAMER_REQUIRE_H2SPEC = "1";
          UPSTREAMER_REQUIRE_PROMTOOL = "1";
          UPSTREAMER_REQUIRE_PYTHON_H2 = "1";
          buildPhaseCargoCommand = ''
            date +"compile start %T"
            cargo nextest run --no-run --cargo-profile dev --locked --profile ci
            date +"compile end %T"
            for threads in 8 12 8 12 8; do
              echo "=== threads $threads"
              time cargo nextest run --cargo-profile dev --locked --profile ci --test-threads $threads || true
            done
          '';
          installPhaseCommand = "touch $out";
        } // lib.optionalAttrs (h3spec != null) { UPSTREAMER_REQUIRE_H3SPEC = "1"; })) {
          deps2 = "[profile.dev.package.\"*\"]\nopt-level = 2";
          deps2own1 = "[profile.dev]\nopt-level = 1\n[profile.dev.package.\"*\"]\nopt-level = 2";
        };
        # The HTTP/3 h2load and the origin the profile trains with, which `bench counts` drives
        # too, and bench/client, the open-loop load generator, on the same nixpkgs.
        load = {
          inherit (profileOf { }) h2load origin;
          client = pkgs.callPackage ./bench-client.nix { };
        };
        # What tests/kubernetes runs, from one compile: the client's unit tests and the proxy.
        kind = craneLib.mkCargoDerivation (
          args
          // dev kubernetesArgs
          // {
            pnameSuffix = "-kind";
            cargoArtifacts = devDeps;
            doInstallCargoArtifacts = false;
            nativeBuildInputs = [ pkgs.jq ];
            # Building any test of tests/ builds the program too.
            buildPhaseCargoCommand = ''
              cargo test --profile dev --no-run --locked --features kubernetes --lib --test cli \
                --message-format json > messages
            '';
            installPhaseCommand = ''
              tests=$(jq -r 'select(.target.kind == ["lib"]) | .executable // empty' messages)
              install -Dm755 "$tests" $out/bin/upstreamer-tests
              install -Dm755 target/debug/upstreamer $out/bin/upstreamer
            '';
            meta.mainProgram = "upstreamer";
          }
        );
        # What CI builds that no public cache holds and that few changes touch: the toolchain,
        # the vendored crates, the compiled dependencies and the load generators.
        # .github/actions/nix keeps each list as one entry of the GitHub Actions cache, under a
        # key made from its derivations, so a job builds them again only when they change.
        ci = {
          common = [
            toolchain
            vendor
          ];
          # What tests and lints compile against.
          dev = [ devDeps ];
          # What the shipped builds compile against.
          package = guided { };
          portable = guided portableArgs;
        }
        // lib.optionalAttrs (system == "x86_64-linux") {
          # What the NixOS VM tests take besides nixpkgs.
          plain = [
            (depsWith plainArgs null)
            self'.legacyPackages.load.h2load
            self'.legacyPackages.load.origin
            self'.legacyPackages.load.client
          ];
          # Epitaph's compiler, its standard library and clang come with the text that names them.
          epitaph = [
            (depsWith (plainArgs // epitaphArgs) null)
            (pkgs.writeText "epitaph-toolchain" epitaphArgs.preConfigure)
          ];
          # What `bench counts` measures compiles against.
          unguided = [ (depsWith { } null) ];
          fuzz = [ toolchain.nightly ];
        };
      };
    };
}
