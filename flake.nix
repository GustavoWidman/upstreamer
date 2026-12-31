{
  description = "upstreamer: a reverse proxy and static file server for NixOS hosts";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
    fenix = {
      url = "github:nix-community/fenix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    crane.url = "github:ipetkov/crane";
    flake-parts.url = "github:hercules-ci/flake-parts";
    devshell.url = "github:numtide/devshell";
    # The toolchain of Epitaph's targets and the crate for its queues. A release and no branch, as
    # Cargo.toml names its commit too: both move together, by hand.
    epitaph = {
      url = "github:GustavoWidman/epitaph-os/v0.294.0";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    # The benchmark's load generators and competing proxies, held at the revision the published
    # numbers were measured with. `nix flake update` does not move it: before every published run,
    # move it by hand and measure everything again (bench/README.md, "Versions").
    nixpkgs-bench.url = "github:nixos/nixpkgs/08188e72276848880a783b2a36619fe3766f3173";
  };

  outputs =
    inputs@{ flake-parts, devshell, ... }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      imports = [
        devshell.flakeModule
        (import ./nix/shell.nix inputs)
        (import ./nix/package.nix inputs)
        (import ./nix/module.nix inputs)
        (import ./nix/bench.nix inputs)
        (import ./nix/tests inputs)
      ];
    };
}
