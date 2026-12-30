{ pkgs, ... }:
{
  boot.isContainer = true;
  system.stateVersion = "26.05";
  nixpkgs.hostPlatform = "aarch64-linux";
  services.upstreamer.package = pkgs.writeShellScriptBin "upstreamer" "";

  security.acme = {
    acceptTerms = true;
    defaults = {
      email = "admin@example.com";
      dnsProvider = "cloudflare";
      environmentFile = "/run/secrets/acme.env";
    };
  };
}
