# The black-box suite

The tests in `tests/*.rs` start the `upstreamer` program that `UPSTREAMER_BIN` names. `run.py` runs
them, built once, against any such program, and compares two runs. It needs Python 3 and no Cargo.

Build the test programs and fetch the tools they use, from the root of the repository. Build again
when `tests/` or `src/` changes.

```sh
S=~/.cache/upstreamer-blood; mkdir -p $S/suite
CARGO_TARGET_DIR=$S/target CARGO_PROFILE_DEV_DEBUG=0 nix develop -c \
  cargo test --locked --no-run --message-format=json > $S/suite/programs.jsonl
nix build --impure --file blood/suite/tools.nix --out-link $S/suite/tools
export SUITE_PROGRAMS=$S/suite/programs.jsonl SUITE_TOOLS=$S/suite/tools
```

Run the suite, one test file, tests by a part of their name, or a mix:

```sh
blood/suite/run.py run --bin PROGRAM --out blood.json
blood/suite/run.py run --bin PROGRAM conformance_h1
blood/suite/run.py run --bin PROGRAM cli::reload range_is_ignored
blood/suite/run.py compare blood/suite/rust-0.11.0-macos.json blood.json
```

`run` exits with 1 when a test did not pass. `--logs DIR` keeps what the proxies wrote to stderr,
such as why one did not start. `--repeat 3` runs everything three times, and a test whose outcome
varies is `flaky`. `--jobs` and `--threads` bound the test programs at a time and the tests in each.

A test program that exceeds `--timeout` or dies loses the tests it had not finished; each of those
runs again in a process of its own, for at most `--test-timeout`. Every process a test program
leaves behind is killed. A test that lacks a tool, and passes without checking, is `skipped`.
`lifecycle` opens enough connections to use up the loopback ports of macOS for 30 s, so it runs
alone at the end; `run` waits for free ports and names the test files that ran short of them.

`in-process.json` lists the tests that pass whatever program is named: they call the Rust library
(most of `check.rs`) or test the test code. `compare` leaves them out.

`rust-0.11.0-macos.json` and `rust-0.11.0-linux.json` are three runs each of the released Rust
program. `e2e_upgrade` and the tests that read `/proc` exist only on Linux.
