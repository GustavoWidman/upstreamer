# The toolchain pinned in rust-toolchain.toml, shared by the package and the dev shell, the
# LLVM tools of the same release (llvm-profdata for profile-guided builds), and the nightly
# compiler fuzz/ needs.
{ fenix, pkgs }:
let
  fenixPkgs = fenix.packages.${pkgs.stdenv.hostPlatform.system};
  file = ../rust-toolchain.toml;
  sha256 = "sha256-MFHoWVcPZKjFrLnQnodCXbUsfZcofGfo9tV9fTTvklg=";
  inherit ((pkgs.lib.importTOML file).toolchain) channel;
in
fenixPkgs.fromToolchainFile { inherit file sha256; }
// {
  llvm-tools = (fenixPkgs.toolchainOf { inherit channel sha256; }).llvm-tools;
  # cargo-fuzz needs a nightly compiler (-Zsanitizer, sancov). The fenix input pins which
  # nightly; the stable toolchain stays the default everywhere else.
  nightly = fenixPkgs.latest.withComponents [
    "cargo"
    "rustc"
    "rust-src"
    "rust-std"
    "llvm-tools-preview"
  ];
}
