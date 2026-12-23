#!/usr/bin/env python3
"""Runs BoringSSL's TLS test runner against `secure`, and counts.

usage: run.py [--work DIR] [--workers N] [--test PATTERN] [--all] [--list] [-v]

Clones BoringSSL at COMMIT into DIR/boringssl unless it is there, builds its runner and the shim,
runs every test that `config.json` does not turn off, and says what passed, failed, was skipped and
was turned off, out of all that the runner knows. DIR/results.json holds the outcome of each test,
with the runner's own account of each failure.

--test   only the tests whose names match, `;` between patterns
--all    also the tests that config.json turns off by name
--list   run nothing: say what is turned off, and why
-v       the account of each failure, and every flag that skipped a test

Needs git and python3, `go` or `nix` for the runner, and `blood` as `blood/build.sh` does. The runner
listens on 127.0.0.1 alone. Exits with 1 when a test failed.
"""
import argparse
import collections
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PACKAGES = os.path.dirname(os.path.dirname(HERE))
URL = "https://boringssl.googlesource.com/boringssl"
COMMIT = "887a56d68bdec6e6b5c7e50d8039aa0a6b958a68"
RUNNER = "ssl/test/runner"

# The runner is compiled with these changes laid over its sources, which stay as they were cloned:
# it listens on 127.0.0.1 instead of [::1], lists its tests when BOGO_LIST names a file, and prints
# what the shim says of a test it does not take. None touches what it sends or expects.
CHANGES = {
    "shim_dispatcher.go": [(
        'net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv6loopback})',
        'net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IP{127, 0, 0, 1}})',
    )],
    "runner.go": [(
        "\tcheckTests()\n\n",
        '\tcheckTests()\n\tif path := os.Getenv("BOGO_LIST"); path != "" {\n'
        "\t\tlistTests(path)\n\t\tos.RemoveAll(tmpDir)\n\t\treturn\n\t}\n\n",
    ), (
        "\t\tcase 89:\n\t\t\treturn errUnimplemented\n",
        '\t\tcase 89:\n\t\t\tfmt.Printf("SKIPPED %s %s\\n", test.name, strings.TrimSpace(shim.stderr.String()))\n'
        "\t\t\treturn errUnimplemented\n",
    )],
}
SKIPPED = re.compile(r"SKIPPED (\S+) not supported: (.*)")
LIST = """package runner

import (
	"encoding/json"
	"os"
)

func listTests(path string) {
	f, err := os.Create(path)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	out := json.NewEncoder(f)
	for i := range testCases {
		t := &testCases[i]
		var resumeMax, resumeVersion uint16
		if t.resumeConfig != nil {
			resumeMax = t.resumeConfig.MaxVersion
		}
		if t.resumeExpectations != nil {
			resumeVersion = t.resumeExpectations.version
		}
		out.Encode(map[string]any{
			"name": t.name, "protocol": t.protocol.String(), "server": t.testType == serverTest,
			"versions": []uint16{t.config.MaxVersion, t.expectations.version, resumeMax, resumeVersion},
			"flags": t.flags,
		})
	}
}
"""


def run(cmd, **kw):
    done = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **kw)
    if done.returncode:
        sys.exit(f"run.py: {' '.join(cmd[:6])} failed\n{done.stdout[-4000:]}")
    return done.stdout


def build_runner(work):
    src = f"{work}/boringssl"
    if not os.path.isdir(src):
        run(["git", "init", "-q", src])
        run(["git", "-C", src, "fetch", "-q", "--depth", "1", URL, COMMIT])
        run(["git", "-C", src, "checkout", "-q", "FETCH_HEAD"])
    if run(["git", "-C", src, "rev-parse", "HEAD"]).strip() != COMMIT or run(["git", "-C", src, "status", "--porcelain"]):
        sys.exit(f"run.py: {src} is not a clean checkout of {COMMIT}")
    over = f"{work}/overlay"
    os.makedirs(over, exist_ok=True)
    laid = {}
    for name, changes in CHANGES.items():
        with open(f"{src}/{RUNNER}/{name}") as f:
            laid[name] = f.read()
        for old, new in changes:
            if laid[name].count(old) != 1:
                sys.exit(f"run.py: {name} of the runner is not what CHANGES expects")
            laid[name] = laid[name].replace(old, new)
    laid["list.go"] = LIST
    for name, text in laid.items():
        with open(f"{over}/{name}", "w") as f:
            f.write(text)
    with open(f"{over}/overlay.json", "w") as f:
        json.dump({"Replace": {f"{src}/{RUNNER}/{n}": f"{over}/{n}" for n in laid}}, f)
    go = ["nix", "shell", "nixpkgs#go", "-c", "go"] if shutil.which("nix") else ["go"]
    env = dict(os.environ, GOPATH=f"{work}/go/path", GOCACHE=f"{work}/go/cache", GOFLAGS="-modcacherw", GOTOOLCHAIN="local")
    run(go + ["test", "-c", "-overlay", f"{over}/overlay.json", "-o", f"{work}/runner", f"./{RUNNER}"], cwd=src, env=env)


def build_shim(work):
    """Builds the shim in a workspace of its own, on copies of the packages it stands on."""
    ws = f"{work}/ws"
    os.makedirs(f"{ws}/pkg", exist_ok=True)
    for package, source in (("tls13", "tls13"), ("tls12", "tls12"), ("secure", "secure"), ("bogo_shim", "secure/bogo")):
        shutil.rmtree(f"{ws}/pkg/{package}", ignore_errors=True)
        if os.path.isdir(f"{PACKAGES}/{source}"):
            skip = shutil.ignore_patterns("*_tests.blood", "examples", "bogo", "__pycache__")
            shutil.copytree(f"{PACKAGES}/{source}", f"{ws}/pkg/{package}", ignore=skip)
    with open(f"{PACKAGES}/../workspace.blood") as f:
        toolchain = next(line for line in f if "toolchain" in line)
    with open(f"{ws}/workspace.blood", "w") as f:
        f.write('Workspace {\n    members: ["pkg/*"]\n' + toolchain + "}\n")
    env = dict(os.environ, PATH=f"{os.environ['PATH']}:{os.path.expanduser('~/.blood/bin')}")
    run(["blood", "pkg", "lock"], cwd=ws, env=env)
    run(["blood", "build", "bogo_shim.main", "--release", "-o", f"{work}/shim"], cwd=ws, env=env)


def flag_value(flags, name):
    return int(flags[flags.index(name) + 1]) if name in flags else None


def older(test, oldest):
    """Whether a test speaks nothing as new as `oldest`: the runner offers less, or the shim is
    told to, or less must be agreed on. A test that holds the shim to newer versions and offers it
    an older one is not among them, since refusing that is what it asks for."""
    flags = test["flags"] or []
    if (flag_value(flags, "-min-version") or 0) >= 0x0304 or ("-no-tls12" in flags and "-no-tls13" not in flags):
        return False
    versions = test["versions"] + [flag_value(flags, "-max-version"), flag_value(flags, "-expect-version")]
    if "-no-tls13" in flags:
        versions.append(0x0302 if "-no-tls12" in flags else 0x0303)
    return any(v and v < oldest for v in versions)


def turned_off(config, tests, by_name):
    """The tests the configuration turns off, each with the first reason that holds. Those it names
    one by one are among them when `by_name`."""
    off = {}
    for t in tests:
        for protocol, reason in config["Protocols"].items():
            if t["protocol"] == protocol:
                off.setdefault(t["name"], reason)
        for oldest, reason in config["OlderThan"].items():
            if older(t, int(oldest, 16)):
                off.setdefault(t["name"], reason)
        for pattern, reason in config["DisabledTests"].items() if by_name else ():
            if fnmatch.fnmatchcase(t["name"], pattern):
                off.setdefault(t["name"], reason)
    return off


def cause(said):
    """The flag that the shim does not take, without what it is told to do to one connection alone.
    A version or a group is kept: another value may be one it takes."""
    words = said.split()
    if words[0].startswith("-"):
        words[0] = re.sub("^-on-(initial|resume)", "", words[0])
        return " ".join(words[:2] if words[0] in ("-max-version", "-min-version", "-curves") else words[:1])
    return "the certificate or the key" if said.startswith("the certificate") else said


def other_alert(config, name, result):
    """The reason for which a test that failed did so by the alert alone, if config.json has one: it
    had to fail, and did, with the alert named there instead of BoringSSL's."""
    for pattern, (alert, reason) in config["Alerts"].items():
        if fnmatch.fnmatchcase(name, pattern):
            error = result.get("error", "")
            if error.startswith("unexpected error") and f"stderr:\n\t\t{alert}\n" in error:
                return reason
    return None


def main():
    p = argparse.ArgumentParser(usage=__doc__)
    p.add_argument("--work", default=os.path.expanduser("~/.cache/upstreamer-blood/work/bogo"))
    p.add_argument("--workers", type=int, default=2)
    p.add_argument("--test", default="")
    p.add_argument("--all", action="store_true")
    p.add_argument("--list", action="store_true")
    p.add_argument("--shim", help=argparse.SUPPRESS)
    p.add_argument("-v", action="store_true")
    a = p.parse_args()
    work = os.path.abspath(a.work)
    os.makedirs(work, exist_ok=True)
    with open(f"{HERE}/config.json") as f:
        config = json.load(f)
    build_runner(work)
    build_shim(work)

    base = [f"{work}/runner", "-shim-path", a.shim or f"{work}/shim"]
    at = f"{work}/boringssl/{RUNNER}"
    run(base, cwd=at, env=dict(os.environ, BOGO_LIST=f"{work}/tests.jsonl"))
    with open(f"{work}/tests.jsonl") as f:
        tests = [json.loads(line) for line in f]
    off = turned_off(config, tests, not a.all)
    reasons = collections.Counter(off.values())
    unmatched = [w for w in [*config["DisabledTests"], *config["Alerts"]] if not any(fnmatch.fnmatchcase(t["name"], w) for t in tests)]
    for pattern in unmatched:
        print(f"config.json: no test is named {pattern}")
    if a.list:
        for reason, n in reasons.most_common():
            print(f"{n:6} {reason}")
        print(f"{len(off):6} of {len(tests)} turned off")
        return 0

    with open(f"{work}/shim-config.json", "w") as f:
        json.dump({"DisabledTests": off, "ErrorMap": config["ErrorMap"]}, f, indent=1)
    cmd = base + ["-shim-config", f"{work}/shim-config.json", "-num-workers", str(a.workers), "-allow-unimplemented",
                  "-pipe", "-json-output", f"{work}/results.json"]
    if a.test:
        cmd += ["-test", a.test]
    if os.path.exists(f"{work}/results.json"):
        os.remove(f"{work}/results.json")
    done = subprocess.run(cmd, cwd=at, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if not os.path.exists(f"{work}/results.json"):
        sys.exit(f"run.py: the runner failed\n{done.stdout[-4000:]}")
    with open(f"{work}/results.json") as f:
        results = json.load(f)["tests"]

    by = collections.defaultdict(list)
    for name, r in results.items():
        by[r["actual"]].append(name)
    others = {n: other_alert(config, n, results[n]) for n in by["FAIL"]}
    others = {n: reason for n, reason in others.items() if reason}
    by["FAIL"] = [n for n in by["FAIL"] if n not in others]
    for name in sorted(by["FAIL"]):
        print(f"FAILED {name}")
        if a.v:
            print(results[name].get("error", ""))
    unchecked = set(run([f"{work}/shim", "-unchecked"]).split())
    flags = {t["name"]: {f.replace("-on-initial-", "-").replace("-on-resume-", "-") for f in t["flags"] or []} for t in tests}
    partly = sum(1 for name in by["PASS"] if flags[name] & unchecked)
    print(f"{len(tests)} tests known to the runner at {COMMIT[:12]}")
    print(f"{len(by['PASS']):6} passed, {partly} of them with an expectation that the shim cannot check")
    print(f"{len(others):6} refused what they had to, with another alert than BoringSSL's:")
    for reason, n in collections.Counter(others.values()).most_common():
        print(f"{n:12} {reason}")
    print(f"{len(by['FAIL']):6} failed")
    print(f"{len(by['SKIP']):6} skipped: the shim does not take a flag of theirs, the first of which is")
    said = dict(SKIPPED.findall(done.stdout))
    causes = collections.Counter(cause(said.get(n, "not said")) for n in by["SKIP"])
    for flag, n in causes.most_common(None if a.v else 12):
        print(f"{n:12} {flag}")
    if len(causes) > 12 and not a.v:
        print(f"{sum(causes.values()) - sum(n for _, n in causes.most_common(12)):12} {len(causes) - 12} others, which -v lists")
    print(f"{len(off):6} turned off by config.json:")
    for reason, n in reasons.most_common():
        print(f"{n:12} {reason}")
    rest = len(tests) - len(results) - len(off)
    if rest:
        print(f"{rest:6} not run: --test left them out")
    return 1 if by["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
