# upstreamer in Blood

A second implementation of upstreamer, the reverse proxy and static file server of this
repository, written in [Blood](https://blood-lang.org) 0.0.19. It reads the same config
(`docs/config.md`), takes the same command line and speaks the same protocols. The Rust program in
`src/` is the reference for its behaviour. `ARCHITECTURE.md` has the packages, the interfaces
between them and the rules of a core.

- `upstreamer/`: the program: command line, control loop, reload socket
- `pkg/`: the packages it is made of; `pkg/serve` is the event loop of a core
- `suite/`: runs the black-box tests in `tests/*.rs` against any `upstreamer` program

## Build

    ./build.sh OUT                               # this machine, release settings
    ./build.sh OUT x86_64-unknown-linux-musl     # a static program for x86-64 Linux

`blood` comes from `PATH` or `~/.blood/bin`. The Linux build also needs `ld.lld` in `PATH`, and
`BLOOD_MUSL_SYSROOT` must name a directory with musl's `include` and `lib`. A debug build is
`blood build upstreamer.main -o OUT`.

`upstreamer/examples.blood` holds the files of `examples/`. After a change there, run
`python3 upstreamer/embed.py`; `build.sh` refuses to build with old copies.

## Check and test

    blood pkg lock                # after a change to a package.blood
    blood check                   # every package; `blood check NAME` for one
    blood test NAME [--release]   # the unit tests of a package

The black-box tests take the program from `UPSTREAMER_BIN`. `suite/run.py run --help` lists what
they need. `suite/in-process.json` names the tests that call the Rust library and so say nothing
about another program.

    python3 pkg/secure/bogo/run.py    # BoringSSL's TLS test runner against pkg/secure; needs nix or Go

It fetches BoringSSL at a fixed commit into a cache folder, and takes well under a minute once that
is there. `pkg/secure/bogo/config.json` says which of the runner's tests are turned off, and why.

## Run

    OUT check config.json
    OUT run config.json --workers 4 --reload-socket /run/upstreamer.sock
    OUT reload /run/upstreamer.sock

SIGHUP reloads, SIGTERM and SIGINT drain, a second one of those stops at once.

## Not supported

- ACME: a site with `tls.acme` is rejected. Give it `cert` and `key` files.
- Kubernetes discovery: a target that names it is rejected.
- Handing over to a new program file without closing connections, and systemd's descriptor store.
- More than 59 workers.
