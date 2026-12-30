{
  host,
  flake ? builtins.getFlake "git+file://${toString ../../..}",
}:
let
  system = flake.inputs.nixpkgs.lib.nixosSystem {
    modules = [
      flake.nixosModules.default
      ./common.nix
      (./. + "/${host}.nix")
    ];
  };
  settings = system.config.services.upstreamer.generatedSettings;
in
builtins.fromJSON (builtins.unsafeDiscardStringContext (builtins.toJSON settings))
