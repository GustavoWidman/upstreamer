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
      # The test driver boots with clocksource=acpi_pm, where each reading of the clock leaves the
      # VM for QEMU. On a runner, a VM itself, that is over a quarter of the time the tests take.
      run =
        test:
        pkgs.testers.runNixOSTest {
          imports = [ test ];
          defaults.boot.kernelParams = lib.mkAfter [ "clocksource=kvm-clock" ];
        };
      test = file: run (import file args);
    in
    {
      checks =
        lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          vm-acme = test ./acme.nix;
          vm-acme-inprocess = test ./acme-inprocess.nix;
          vm-proxy = test ./proxy.nix;
          vm-heimdall = test ./heimdall.nix;
          vm-forward-auth = test ./forward-auth.nix;
          vm-upgrade = test ./upgrade.nix;
          vm-upgrade-failures = run (import ./upgrade.nix (args // { failures = true; }));
          vm-cache = test ./cache.nix;
          vm-bench-net = run (import ./bench-net.nix (args // { bench = self'.packages.bench-net; }));
          vm-bench-client = run (import ./bench-client.nix (args // { bench = self'.packages.bench-net; }));
        }
        // lib.optionalAttrs (pkgs.stdenv.hostPlatform.system == "x86_64-linux") {
          vm-epitaph = import ./epitaph.nix {
            inherit pkgs lib;
            package = self'.legacyPackages.plain.epitaph;
            machine = import ../epitaph-machine.nix { inherit pkgs epitaph; };
          };
        };
    };
}
