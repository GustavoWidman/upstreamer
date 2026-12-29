#!/usr/bin/env python3
"""Names the checks a change can affect, from the paths it touches.

    plan.py --base <commit> [--head <commit>]   what differs between the two
    plan.py --paths <path>...                   the paths themselves

Prints one `<check>=true|false` line per check of check.yml, as $GITHUB_OUTPUT takes them. The
first rule that matches a path names the checks that read it. A path without a rule runs every
check, so what is new is checked in full until a rule says otherwise. What a rule leaves out runs
in daily.yml, whatever changed.
"""
import argparse
from fnmatch import fnmatchcase
import re
import subprocess

# The crate as every pull request's tests see it.
CRATE = {"lint", "test"}
# The crate as a program: in machines, on Epitaph, under the fuzzer, behind the NixOS module.
PROGRAM = CRATE | {"vm", "epitaph", "fuzz", "module"}
CHECKS = PROGRAM | {"kubernetes", "bench", "bench_client", "programs", "advisories"}

# `*` matches `/` too.
RULES = [
    # The documents that a check reads, then the others and what no check reads.
    ("docs/config.md", {"test"}),
    ("docs/kubernetes-rbac.yaml", {"kubernetes"}),
    ("*.md", set()),
    ("docs/*", set()),
    ("LICENSE", set()),
    ("*.gitignore", set()),
    ("justfile", set()),
    ("scripts/*", set()),
    ("nix/shell.nix", set()),
    # The benchmark, whose origin also trains the profile of the shipped builds.
    ("bench/origin/*", {"bench", "programs"}),
    ("bench/client/*", {"bench", "bench_client"}),
    ("nix/bench-client.nix", {"bench", "bench_client"}),
    ("nix/tests/bench-client.nix", {"bench_client"}),
    ("nix/tests/bench-net.nix", {"bench"}),
    ("bench/*", {"bench"}),
    ("nix/bench.nix", {"bench"}),
    # Tests, each with what it tests.
    ("fuzz/*", {"fuzz"}),
    ("tests/kubernetes/*", {"kubernetes"}),
    ("tests/portable/*", {"programs"}),
    ("tests/fixtures/config/*", CRATE | {"module"}),
    ("tests/*", CRATE),
    ("benches/*", {"lint"}),
    ("examples/bench-backend.rs", {"lint"}),
    ("clippy.toml", {"lint"}),
    (".config/nextest.toml", {"test"}),
    ("nix/tests/epitaph.nix", {"epitaph"}),
    ("nix/tests/*", {"vm"}),
    # The crate.
    ("src/discover/*", PROGRAM | {"kubernetes"}),
    ("src/*", PROGRAM),
    ("examples/*", PROGRAM),
    ("Cargo.toml", PROGRAM | {"kubernetes", "programs", "advisories"}),
    ("Cargo.lock", PROGRAM | {"kubernetes", "programs", "advisories"}),
    # The module and the packages.
    ("nix/module.nix", {"vm", "module"}),
    ("nix/examples/*", {"module"}),
    ("nix/pgo.nix", {"programs"}),
    ("nix/LICENSE-glibc.txt", set()),
    # Workflows that check.yml does not call.
    (".github/workflows/binaries.yml", {"programs"}),
    (".github/workflows/check.yml", CHECKS),
    (".github/workflows/*", set()),
    (".github/scripts/release-tag.sh", set()),
    (".github/scripts/publish-cache", set()),
]


def checks_of(path):
    return next((checks for pattern, checks in RULES if fnmatchcase(path, pattern)), CHECKS)


def git(*arguments):
    return subprocess.check_output(["git", *arguments], text=True)


def without_version(text):
    """A manifest or lockfile of the crate without the crate's own version, which every release
    raises."""
    return re.sub(r'(?m)^(name = "upstreamer"\nversion = )"[^"]*"$', r"\1", text)


def changed(base, head):
    paths = git("diff", "--name-only", "--no-renames", base, head).splitlines()
    return [
        path
        for path in paths
        if path not in ("Cargo.toml", "Cargo.lock")
        or without_version(git("show", f"{base}:{path}")) != without_version(git("show", f"{head}:{path}"))
    ]


def main():
    parser = argparse.ArgumentParser()
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--base")
    source.add_argument("--paths", nargs="*")
    parser.add_argument("--head", default="HEAD")
    args = parser.parse_args()
    paths = changed(args.base, args.head) if args.base else args.paths
    selected = set().union(*map(checks_of, paths))
    for check in sorted(CHECKS):
        print(f"{check}={'true' if check in selected else 'false'}")


if __name__ == "__main__":
    main()
