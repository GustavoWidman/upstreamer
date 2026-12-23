# The programs some tests drive the proxy with (caddy, pebble, promtool, h2spec, h3spec, nghttp2,
# curl and a Python with httpx and h2), exactly those of the flake's `upstreamer-test` check:
#
#   nix build --impure --file blood/suite/tools.nix --out-link TOOLS
{
  system ? builtins.currentSystem,
  flake ? builtins.getFlake "git+file://${toString ../..}",
}:
let
  pkgs = flake.inputs.nixpkgs.legacyPackages.${system};
  test = flake.checks.${system}.upstreamer-test;
  names = [
    "caddy"
    "curl"
    "h2spec"
    "h3spec"
    "nghttp2"
    "pebble"
    "prometheus"
  ];
in
pkgs.runCommand "upstreamer-suite-tools" { } ''
  mkdir -p $out/bin
  for dir in ${
    toString (builtins.filter (p: builtins.elem (pkgs.lib.getName p) names) test.nativeBuildInputs)
  }; do
    ln -s $dir/bin/* $out/bin/
  done
  ln -s ${test.UPSTREAMER_PYTHON} $out/bin/python-h2
''
