{ fenix, ... }:
{
  perSystem =
    { pkgs, system, ... }:
    let
      toolchain = import ./toolchain.nix { inherit fenix pkgs; };
    in
    {
      devshells.default = {
        motd = "";
        packages = [
          toolchain
          pkgs.jq
        ];
        commands = [
          {
            name = "fixtures";
            help = "rewrite tests/fixtures/config from the example hosts in nix/examples";
            command = ''
              set -eu
              cd "$PRJ_ROOT"
              for host in $(nix eval --raw ".#checks.${system}.module-eval.hosts" --apply 'hs: toString (builtins.attrNames hs)'); do
                nix eval --json ".#checks.${system}.module-eval.hosts.$host" | jq --sort-keys . > "tests/fixtures/config/$host.json"
              done
            '';
          }
        ];
      };

      devshells.fuzz = {
        motd = "";
        packages = [
          toolchain.nightly
          pkgs.cargo-fuzz
        ];
      };
    };
}
