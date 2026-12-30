#!/usr/bin/env python3
"""Names the checks a change can affect, from the paths it touches.

    plan.py changes <base> [<head>]   what differs between two commits
    plan.py paths <path>...           the paths themselves
    plan.py whole                     every check that daily.yml runs, whatever changed

Prints step outputs for check.yml: `checks` and `jobs`, JSON lists of names from JOBS, and `fuzz`,
the fuzz targets to run. The first rule that matches a path names the checks that read it. A path
without a rule runs every check, so what is new is checked in full until a rule says otherwise.
What the rules leave out waits for daily.yml.
"""
from fnmatch import fnmatchcase
import json
import re
import subprocess
import sys

# The NixOS VM tests, by the names of the flake's checks. vm-upgrade is two of them, and
# nix/tests/upgrade-release.py, which needs no VM.
VMS = {
    "vm-upgrade",
    "vm-acme",
    "vm-acme-inprocess",
    "vm-cache",
    "vm-proxy",
    "vm-forward-auth",
    "vm-heimdall",
}
# The jobs of check.yml and the checks each runs when they are named here.
JOBS = {
    # `systems`: the tests on arm64 and macOS too.
    "test": {"lint", "advisories", "test", "systems"},
    "vm": VMS | {"module"},
    "epitaph": {"epitaph"},
    "fuzz": {"fuzz"},
    "kubernetes": {"kubernetes"},
    "bench": {"bench"},
    "bench-client": {"bench-client"},
    # `guided`: the programs as they are released, with their profile-guided builds.
    "programs": {"programs", "guided"},
}
# `systems` runs every day, whatever changed, and for no pull request.
CHECKS = set().union(*JOBS.values()) - {"systems"}
# What every change to the crate can break.
CRATE = {"lint", "test"}
# What also runs it as a program: on NixOS, where a switch replaces it and a renewed certificate
# reloads it, on Epitaph, and under the fuzzer. The other VM tests go with the parts they test.
PROGRAM = CRATE | {"vm-upgrade", "vm-acme", "module", "epitaph", "fuzz"}
# advisories.yml and fuzz.yml run every day by themselves, and bench-client tests a program that
# changes with bench/client alone.
WHOLE = CHECKS - {"fuzz", "bench-client", "advisories"} | {"systems"}

# `*` matches `/` too.
RULES = [
    # The documents that a check reads, then the others and what no check reads.
    ("docs/config.md", {"test"}),
    ("docs/kubernetes-rbac.yaml", {"kubernetes"}),
    ("*.md", set()),
    ("docs/*", set()),
    ("LICENSE", set()),
    (".github/dependabot.yml", set()),
    ("*.gitignore", set()),
    ("justfile", set()),
    ("scripts/*", set()),
    ("nix/shell.nix", set()),
    ("nix/LICENSE-glibc.txt", set()),
    # The benchmark. Its origin also trains the profile of the shipped builds.
    ("bench/origin/*", {"bench", "guided"}),
    ("bench/client/*", {"bench", "bench-client"}),
    ("nix/bench-client.nix", {"bench", "bench-client"}),
    ("nix/tests/bench-client.nix", {"bench-client"}),
    ("nix/tests/bench-net.nix", {"bench"}),
    ("bench/*", {"bench"}),
    ("nix/bench.nix", {"bench"}),
    # New inputs compile the load generator again, for `bench`, and change no line of it. The
    # benchmark itself takes the nixpkgs that flake.nix pins.
    ("flake.lock", CHECKS - {"bench-client"}),
    # Tests, each with what it tests.
    ("fuzz/*", {"fuzz"}),
    ("tests/kubernetes/*", {"kubernetes"}),
    ("tests/portable/*", {"programs"}),
    ("tests/fixtures/config/*", CRATE | {"module"}),
    ("tests/*", CRATE),
    ("src/discover/*tests.rs", CRATE | {"kubernetes"}),
    ("src/discover/kube/kind.rs", CRATE | {"kubernetes"}),
    ("src/*tests.rs", CRATE),
    ("src/*/tests/*", CRATE),
    ("benches/*", {"lint"}),
    ("examples/bench-backend.rs", {"lint"}),
    ("clippy.toml", {"lint"}),
    (".config/nextest.toml", {"test"}),
    ("nix/tests/epitaph.nix", {"epitaph"}),
    ("nix/tests/upgrade*", {"vm-upgrade"}),
    ("nix/tests/acme.nix", {"vm-acme"}),
    ("nix/tests/acme-inprocess.nix", {"vm-acme-inprocess"}),
    ("nix/tests/cache*", {"vm-cache"}),
    ("nix/tests/proxy.nix", {"vm-proxy"}),
    ("nix/tests/forward-auth.nix", {"vm-forward-auth"}),
    ("nix/tests/heimdall.nix", {"vm-heimdall"}),
    ("nix/tests/*", VMS),
    # The crate.
    ("src/acme/*", PROGRAM | {"vm-acme-inprocess"}),
    ("src/auth/*", PROGRAM | {"vm-forward-auth"}),
    ("src/cache/*", PROGRAM | {"vm-cache"}),
    ("src/runtime/*", PROGRAM | {"vm-cache"}),
    ("src/files/*", PROGRAM | {"vm-heimdall"}),
    ("src/discover/*", PROGRAM | {"kubernetes"}),
    ("src/*", PROGRAM),
    ("examples/*", CRATE | {"module"}),
    ("Cargo.toml", PROGRAM | VMS | {"kubernetes", "programs", "advisories"}),
    ("Cargo.lock", PROGRAM | VMS | {"kubernetes", "programs", "advisories"}),
    # The module and the profile of the shipped builds.
    ("nix/module.nix", VMS | {"module"}),
    ("nix/examples/*", {"module"}),
    ("nix/pgo.nix", {"guided"}),
    # What runs the checks. Workflows that check.yml does not call check nothing here.
    (".github/workflows/binaries.yml", {"programs"}),
    (".github/workflows/advisories.yml", {"advisories"}),
    (".github/workflows/check.yml", CHECKS - {"guided"}),
    (".github/workflows/*", set()),
    (".github/scripts/fuzz", {"fuzz"}),
    (".github/scripts/plan.py", CHECKS - {"guided"}),
    (".github/scripts/*", set()),
]

# The fuzz targets that reach a part of the crate, for the parts that few of them reach. Any other
# part, and anything else that selects `fuzz`, runs them all.
CONNECTIONS = {"h1_conn", "h2_conn"}
FUZZ = [
    ("src/acme/*", {"acme"}),
    ("src/cache/*", {"cache_policy", "cache_index", "cache_handover"}),
    ("src/discover/*", {"kube"}),
    ("src/files/*", {"files"} | CONNECTIONS),
    ("src/net/quic*", {"h3_conn"}),
    ("src/proto/h1/*", {"request", "response", "chunked", "h1_conn", "route"}),
    ("src/proto/h2/*", {"h2_frames", "h2_hpack", "h2_conn"}),
    ("src/proto/h3*", {"h3_conn"}),
    ("src/proto/qpack.rs", {"h3_conn"}),
    ("src/runtime/handover*", {"tunnel", "cache_handover"}),
    ("src/tls/*", {"tls", "tunnel"}),
    ("src/trust*", {"trust", "route"} | CONNECTIONS),
]


def first(rules, path, otherwise):
    return next((names for pattern, names in rules if fnmatchcase(path, pattern)), otherwise)


def checks_of(paths):
    return set().union(*(first(RULES, path, CHECKS) for path in paths))


def targets_of(paths):
    """The fuzz targets for a change to `paths`, or `all`."""
    reached = [first(FUZZ, path, None) for path in paths if "fuzz" in first(RULES, path, CHECKS)]
    return "all" if None in reached else " ".join(sorted(set().union(*reached)))


def git(*arguments):
    return subprocess.check_output(["git", *arguments], text=True)


def without_version(text):
    """The crate's manifest or lockfile without its own version, which every release raises."""
    return re.sub(r'(?m)^(name = "upstreamer"\nversion = )"[^"]*"$', r"\1", text)


def changed(base, head="HEAD"):
    return [
        path
        for path in git("diff", "--name-only", "--no-renames", base, head).splitlines()
        if path not in ("Cargo.toml", "Cargo.lock")
        or without_version(git("show", f"{base}:{path}")) != without_version(git("show", f"{head}:{path}"))
    ]


def stale():
    """The patterns that match no file, and the fuzz targets that do not exist."""
    files = git("ls-files").splitlines()
    targets = set().union(*(targets for _, targets in FUZZ))
    return [pattern for pattern, _ in RULES + FUZZ if not any(fnmatchcase(file, pattern) for file in files)] + [
        target for target in sorted(targets) if f"fuzz/fuzz_targets/{target}.rs" not in files
    ]


def main():
    match sys.argv[1:]:
        case ["whole"]:
            checks, fuzz = WHOLE, ""
        case ["changes", base, *head] if len(head) < 2:
            if gone := stale():
                raise SystemExit(f"::error file=.github/scripts/plan.py::rules for what is gone: {', '.join(gone)}")
            paths = changed(base, *head)
            checks, fuzz = checks_of(paths), targets_of(paths)
        case ["paths", *paths]:
            checks, fuzz = checks_of(paths), targets_of(paths)
        case _:
            raise SystemExit(__doc__)
    print(f"checks={json.dumps(sorted(checks))}")
    print(f"jobs={json.dumps([job for job, runs in JOBS.items() if runs & checks])}")
    print(f"fuzz={fuzz}")


if __name__ == "__main__":
    main()
