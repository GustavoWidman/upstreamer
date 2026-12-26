# from a pull request to a release

`main` only changes through pull requests, merged by rebase. commits follow conventional commits. the version lives in `Cargo.toml`, with `Cargo.lock` agreeing, and a pull request must raise it unless it is labeled `no-release`.

## what a pull request runs

the checks its changes can affect. the table in [`.github/scripts/plan.py`](../.github/scripts/plan.py) decides path by path, and a path it does not know runs them all. a page of documentation usually runs nothing. a change to the proxy takes about five minutes:

- the lints.
- the tests, on x86_64-linux. caddy, h2load, an http/3 curl, pebble, promtool, h2spec and python's h2 are in the sandbox, so the differential suite against caddy runs instead of skipping.
- nixos vm tests of a switch to another version, of a renewed certificate and of the part that changed.
- the epitaph build, on a released epitaph kernel in qemu, serving over its queues.
- a minute of fuzzing.

a change to the kubernetes discovery adds its tests and two kind clusters. a change of dependencies adds the programs a release carries, where there is no nix: in containers of eight distributions, as a systemd service installed the way [install.md](install.md) says, and on a mac.

the toolchain and the compiled dependencies come from the github actions cache.

## what runs once a day

nothing runs again on `main`. what pull requests leave out runs once a day: the other vm tests, the tests on aarch64-linux and aarch64-darwin, the epitaph build's own tests and the programs of a release. every fuzz target gets 15 minutes.

## what a new version does

a push to `main` that brings a version with no release yet:

1. builds upstreamer for x86_64-linux, aarch64-linux, aarch64-darwin, x86_64-epitaph and aarch64-epitaph.
2. pushes each to `https://cache.r3dlust.com`, pinned as `upstreamer-<target>`. the key is `cache.r3dlust.com-1:Wdkf9mes2ued0P7C7CL3Jax1b4KPuJwQpM3h4G/Z+yI=`.
3. builds the programs for machines without nix, and runs each where there is none.
4. tags it `v<version>` and releases it with those programs.
5. moves the `stable` branch to it. a flake input of `github:GustavoWidman/upstreamer/stable` follows releases only, so its package comes from the cache instead of a build.
