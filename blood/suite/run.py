#!/usr/bin/env python3
"""Runs the black-box tests of tests/*.rs against any `upstreamer` program; see README.md."""

import argparse
import collections
import concurrent.futures
import datetime
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PROGRAMS = os.environ.get("SUITE_PROGRAMS", "")
TOOLS = os.environ.get("SUITE_TOOLS", "")
OUTCOMES = ["passed", "failed", "flaky", "timed out", "skipped", "ignored"]
BAD = {"failed", "flaky", "timed out"}
# Started first, so that the run does not end with one of them on its own.
SLOW = ["differential", "e2e_upgrade", "e2e_acme", "e2e_h3", "conformance_h1"]
# Run after all others and one at a time: it opens so many connections that macOS runs out of ports.
LAST = ["lifecycle"]
MESSAGE_LINES = 8
# The TCP sockets macOS may hold, closing ones included, and the seconds to wait for fewer.
PORTS = 12000
PORTS_WAIT = 120
RESULT = re.compile(r"^test (\S+)(?: - should panic)? \.\.\. (ok|FAILED|ignored)(?:, (.*))?$", re.M)
SECTION = re.compile(r"^---- (\S+) stdout ----$", re.M)
# What a test prints that lacks a program it needs and returns early.
SKIPS = re.compile(r"^(?:skipped: |\S+ not found; skipping ).*$", re.M)


def programs(path):
    """The test programs in Cargo's JSON messages: name to (executable, package directory)."""
    found = {}
    with open(path) as lines:
        for line in lines:
            if not line.startswith("{"):
                continue
            message = json.loads(line)
            if message.get("executable") and "test" in message["target"]["kind"]:
                directory = os.path.dirname(message["manifest_path"])
                found[message["target"]["name"]] = (message["executable"], directory)
    if not found:
        sys.exit(f"run.py: no test programs in {path}")
    return found


def listed(executable, *flags):
    out = subprocess.run(
        [executable, "--list", "--format", "terse", *flags], capture_output=True, text=True, check=True
    )
    return [line[: -len(": test")] for line in out.stdout.splitlines() if line.endswith(": test")]


def select(names, wanted):
    """The tests of each program that `wanted` names, all of them without any.

    A word is a program (`cli`), a program and a part of a test's name (`cli::reload`), or a part
    of a test's name in any program.
    """
    chosen = {}
    used = set()
    for program, tests in names.items():
        picked = set() if wanted else set(tests)
        for word in wanted:
            head, _, rest = word.partition("::")
            if head in names:
                hits = [t for t in tests if program == head and rest in t]
            else:
                hits = [t for t in tests if word in t]
            if hits:
                used.add(word)
                picked.update(hits)
        if picked:
            chosen[program] = [t for t in tests if t in picked]
    unknown = [word for word in wanted if word not in used]
    if unknown:
        sys.exit(f"run.py: no test matches {', '.join(unknown)}")
    return chosen


def sweep(mark):
    """Kills what a test program left behind: every process with `mark` in its environment or
    arguments. The tests give each proxy a process group of its own."""
    pids = []
    if os.path.isdir("/proc/self"):
        for pid in filter(str.isdigit, os.listdir("/proc")):
            try:
                with open(f"/proc/{pid}/environ", "rb") as env:
                    if mark.encode() in env.read():
                        pids.append(int(pid))
            except OSError:
                pass
    else:
        out = subprocess.run(["ps", "eww", "-x", "-o", "pid=,command="], capture_output=True)
        for line in out.stdout.decode(errors="replace").splitlines():
            if mark in line:
                pids.append(int(line.split()[0]))
    for pid in pids:
        if pid != os.getpid():
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass


def ports_short():
    """Whether macOS is about to run out of loopback ports: it hands out 16,384, a closed
    connection keeps its port for 30 s, and the load of `lifecycle` alone uses them all up."""
    if sys.platform != "darwin":
        return False
    out = subprocess.run(["sysctl", "-n", "net.inet.tcp.pcbcount"], capture_output=True, text=True)
    return int(out.stdout or 0) > PORTS


def first_lines(text):
    lines = [line.rstrip()[:300] for line in text.splitlines() if line.strip()]
    return "\n".join(line for line in lines if "RUST_BACKTRACE" not in line)[:4000].splitlines()[:MESSAGE_LINES]


def parse(out):
    """libtest's report: test to (outcome, message)."""
    results = {}
    for name, result, reason in RESULT.findall(out):
        outcome = {"ok": "passed", "FAILED": "failed", "ignored": "ignored"}[result]
        results[name] = (outcome, reason)
    parts = SECTION.split(out)
    for name, body in zip(parts[1::2], parts[2::2]):
        # The last section runs into the list of names that follows them.
        body = re.split(r"^(?:successes|failures):$", body, flags=re.M)[0]
        outcome, _ = results.get(name, ("failed", ""))
        if outcome == "failed":
            results[name] = ("failed", "\n".join(first_lines(body)))
        elif outcome == "passed" and (skip := SKIPS.search(body)):
            results[name] = ("skipped", skip.group().strip())
    return results


class Runner:
    def __init__(self, args, built):
        self.args = args
        self.built = built
        self.env = dict(os.environ, UPSTREAMER_BIN=args.bin)
        if args.tools:
            tools = os.path.abspath(args.tools) + "/bin"
            self.env.update(
                PATH=tools + os.pathsep + self.env["PATH"],
                PEBBLE=tools,
                UPSTREAMER_PYTHON=tools + "/python-h2",
            )
        self.marks = set()
        self.stopped = False
        # The programs beside which the machine was short of ports.
        self.short = set()

    def execute(self, program, tests, timeout):
        """One process of the program: its results, and whether it ran out of time."""
        executable, directory = self.built[program]
        scratch = tempfile.mkdtemp(prefix="ut.")
        self.marks.add(scratch)
        command = [executable, "--show-output", "--test-threads", str(self.args.threads)]
        if tests is not None:
            command += ["--exact", *tests]
        log = None
        if self.args.logs:
            log = open(f"{self.args.logs}/{program}.log", "ab")
        late = False
        try:
            with open(scratch + "/report", "w+b") as report:
                child = subprocess.Popen(
                    command,
                    cwd=directory,
                    env=dict(self.env, TMPDIR=scratch),
                    stdin=subprocess.DEVNULL,
                    stdout=report,
                    stderr=log or subprocess.DEVNULL,
                    start_new_session=True,
                )
                try:
                    child.wait(timeout)
                except subprocess.TimeoutExpired:
                    late = True
                sweep(scratch)
                child.wait()
                report.seek(0)
                out = report.read()
            if log:
                log.write(out)
        finally:
            if log:
                log.close()
            shutil.rmtree(scratch, ignore_errors=True)
            self.marks.discard(scratch)
        return parse(out.decode(errors="replace")), late, child.returncode

    def program(self, program, tests, whole):
        """All results of a program's tests. A program that runs out of time or dies takes the
        tests it had not finished with it; each of those then runs in a process of its own."""
        patience = time.monotonic() + PORTS_WAIT
        while ports_short() and time.monotonic() < patience and not self.stopped:
            time.sleep(1)
        started = time.monotonic()
        results, _, _ = self.execute(program, None if whole else tests, self.args.timeout)
        results = {name: result for name, result in results.items() if name in tests}
        # A failure without a message is one whose report the program did not get to print.
        rest = [n for n in tests if results.get(n, ("failed", "")) == ("failed", "")]

        def alone(name):
            if self.stopped:
                return ("failed", "not run")
            found, late, code = self.execute(program, [name], self.args.test_timeout)
            limit = f"no result within {self.args.test_timeout:g} s"
            died = f"the test program died with status {code}"
            result = found.get(name, ("timed out", limit) if late else ("failed", died))
            if name in results and result[0] not in BAD:
                return ("failed", "passed when run alone")
            return result

        with concurrent.futures.ThreadPoolExecutor(self.args.threads) as pool:
            results.update(zip(rest, pool.map(alone, rest)))
        seconds = time.monotonic() - started
        if program not in LAST and ports_short():
            self.short.add(program)
        return results, seconds

    def suite(self, chosen, whole):
        order = sorted(chosen, key=lambda p: (SLOW.index(p) if p in SLOW else len(SLOW), -len(chosen[p])))
        results, seconds = {}, {}
        for jobs, part in (
            (self.args.jobs, [p for p in order if p not in LAST]),
            (1, [p for p in order if p in LAST]),
        ):
            with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
                try:
                    running = {pool.submit(self.program, p, chosen[p], whole): p for p in part}
                    for done in concurrent.futures.as_completed(running):
                        program = running[done]
                        found, seconds[program] = done.result()
                        results.update({f"{program}::{name}": r for name, r in found.items()})
                        count = collections.Counter(outcome for outcome, _ in found.values())
                        counts = ", ".join(f"{count[o]} {o}" for o in OUTCOMES if count[o])
                        print(f"{seconds[program]:6.1f} s  {program}: {counts}", flush=True)
                except BaseException:
                    self.stopped = True
                    pool.shutdown(wait=False, cancel_futures=True)
                    for mark in list(self.marks):
                        sweep(mark)
                    raise
        return results, seconds


def run(args):
    if not args.programs:
        sys.exit("run.py: name Cargo's messages with --programs or SUITE_PROGRAMS")
    args.bin = os.path.abspath(args.bin)
    if not os.access(args.bin, os.X_OK):
        sys.exit(f"run.py: {args.bin} is not a program")
    if args.logs:
        args.logs = os.path.abspath(args.logs)
        os.makedirs(args.logs, exist_ok=True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    built = programs(args.programs)
    names = {program: listed(executable) for program, (executable, _) in sorted(built.items())}
    chosen = select(names, args.tests)
    runner = Runner(args, built)
    started = datetime.datetime.now(datetime.timezone.utc)
    runs = []
    for number in range(args.repeat):
        if args.repeat > 1:
            print(f"run {number + 1} of {args.repeat}", flush=True)
        begun = time.monotonic()
        results, seconds = runner.suite(chosen, whole=not args.tests)
        runs.append((results, seconds, time.monotonic() - begun))

    tests = {}
    for program in sorted(chosen):
        for name in chosen[program]:
            key = f"{program}::{name}"
            outcomes = [results[key][0] for results, _, _ in runs]
            entry = {"outcome": outcomes[0] if len(set(outcomes)) == 1 else "flaky"}
            if entry["outcome"] == "flaky":
                entry["outcomes"] = outcomes
            # A failure's message says more than that of a run that skipped or passed.
            told = sorted((r[key] for r, _, _ in runs if r[key][1]), key=lambda r: r[0] not in BAD)
            if told:
                entry["message"] = told[0][1]
            tests[key] = entry
    with open(args.bin, "rb") as binary:
        digest = hashlib.sha256(binary.read()).hexdigest()
    document = {
        "binary": args.bin,
        "sha256": digest,
        "system": f"{platform.system()} {platform.release()} {platform.machine()}",
        "started": started.isoformat(timespec="seconds"),
        "jobs": args.jobs,
        "threads": args.threads,
        "seconds": [round(total, 1) for _, _, total in runs],
        "programs": {p: [round(s[p], 1) for _, s, _ in runs] for p in sorted(chosen)},
        "short_of_ports": sorted(runner.short),
        "selected": args.tests,
        "tests": tests,
    }
    if args.out:
        with open(args.out, "w") as out:
            json.dump(document, out, indent=1, ensure_ascii=False)
            out.write("\n")
    bad = {name: entry for name, entry in tests.items() if entry["outcome"] in BAD}
    for name, entry in bad.items():
        print(f"\n{entry['outcome']}: {name}")
        print("    " + entry.get("message", "").replace("\n", "\n    "))
    count = collections.Counter(entry["outcome"] for entry in tests.values())
    if bad and runner.short:
        print("\nThe machine ran short of ports beside: " + ", ".join(sorted(runner.short)))
        print("Failures to connect there may not be the program's; run those again.")
    print("\n" + ", ".join(f"{count[o]} {o}" for o in OUTCOMES if count[o]), end="")
    print(f" in {' + '.join(str(s) for s in document['seconds'])} s")
    return 1 if bad else 0


def compare(args):
    """Two result files as Markdown: counts by test file, then the tests that differ."""
    documents = []
    for path in (args.a, args.b):
        with open(path) as file:
            documents.append(json.load(file))
    a, b = (document["tests"] for document in documents)
    with open(HERE + "/in-process.json") as file:
        in_process = set(json.load(file))
    names = a.keys() | b.keys()
    for document in documents:
        # A run of some tests is compared on those.
        if document["selected"]:
            names &= document["tests"].keys()
    names = sorted(names)
    judged = [n for n in names if n not in in_process]
    kinds = [o for o in OUTCOMES if any(t.get(n, {}).get("outcome") == o for t in (a, b) for n in judged)]
    print(f"A is `{documents[0]['binary']}` on {documents[0]['system']}.  ")
    print(f"B is `{documents[1]['binary']}` on {documents[1]['system']}.\n")
    print("| test file | " + " | ".join(f"{side} {kind}" for side in "AB" for kind in kinds) + " |")
    print("| --- |" + " ---: |" * (2 * len(kinds)))
    files = sorted({name.partition("::")[0] for name in judged})
    for file in [*files, "total"]:
        cells = []
        for tests in (a, b):
            count = collections.Counter(
                tests[n]["outcome"] for n in judged if n in tests and file in ("total", n.partition("::")[0])
            )
            cells += [str(count[kind] or "") for kind in kinds]
        print(f"| {file} | " + " | ".join(cells) + " |")
    left_out = len(names) - len(judged)
    if left_out:
        print(f"\nNot counted: {left_out} tests that call the Rust library or no program at all.")
    absent = {"outcome": "absent"}
    differ = [n for n in judged if a.get(n, absent)["outcome"] != b.get(n, absent)["outcome"]]
    print(f"\n{len(differ)} tests differ.\n")
    if differ:
        print("| test | A | B | message |\n| --- | --- | --- | --- |")
    for name in differ:
        sides = [a.get(name, absent), b.get(name, absent)]
        worst = next((s for s in reversed(sides) if s["outcome"] in BAD), sides[1])
        lines = [x for x in worst.get("message", "").splitlines() if not re.match(r"thread '.*' .*panicked at", x)]
        message = (lines[0] if lines else "")[:160].replace("|", "\\|")
        print(f"| {name} | {sides[0]['outcome']} | {sides[1]['outcome']} | {message} |")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    command = commands.add_parser("run", help="run tests against a program")
    command.add_argument("--bin", required=True, help="the upstreamer program to judge")
    command.add_argument("--programs", default=PROGRAMS, help="Cargo's JSON messages (or SUITE_PROGRAMS)")
    command.add_argument("--tools", default=TOOLS, help="the result of tools.nix (or SUITE_TOOLS)")
    command.add_argument("--out", help="write the results to this JSON file")
    command.add_argument("--logs", help="append each test program's output and the proxies' to files here")
    command.add_argument("--jobs", type=int, default=4, help="test programs at a time (%(default)s)")
    command.add_argument("--threads", type=int, default=4, help="tests at a time in each (%(default)s)")
    command.add_argument("--timeout", type=float, default=300, help="seconds for a program (%(default)s)")
    command.add_argument("--test-timeout", type=float, default=120, help="seconds for a test run alone (%(default)s)")
    command.add_argument("--repeat", type=int, default=1, help="runs; a test whose outcome varies is flaky")
    command.add_argument("tests", nargs="*", help="PROGRAM, PROGRAM::PART or PART of a test's name")
    command.set_defaults(call=run)
    command = commands.add_parser("compare", help="two result files as a Markdown table")
    command.add_argument("a")
    command.add_argument("b")
    command.set_defaults(call=compare)
    args = parser.parse_args()
    sys.exit(args.call(args))


if __name__ == "__main__":
    main()
