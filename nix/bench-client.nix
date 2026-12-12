# bench/client, the benchmark's load generator. boring-sys builds the BoringSSL it ships with
# cmake and generates its bindings with bindgen; quiche links that same BoringSSL through the
# boring crate, so the client holds one TLS library. boring-sys applies its post-quantum patch
# to that source with git.
{
  lib,
  rustPlatform,
  cmake,
  git,
}:
let
  root = ../bench/client;
in
rustPlatform.buildRustPackage {
  pname = "bench-client";
  version = "0.1.0";
  src = lib.fileset.toSource {
    inherit root;
    fileset = lib.fileset.unions [
      (root + "/Cargo.toml")
      (root + "/Cargo.lock")
      (root + "/inputs.json")
      (root + "/src")
    ];
  };
  cargoLock.lockFile = root + "/Cargo.lock";
  nativeBuildInputs = [
    cmake
    git
    rustPlatform.bindgenHook
  ];
  # cmake is for boring-sys's build script, not for configuring this package.
  dontUseCmakeConfigure = true;
  meta.mainProgram = "bench-client";
}
