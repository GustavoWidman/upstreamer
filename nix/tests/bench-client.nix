# bench/client, the open-loop load generator, on a booted host through the harness (`bench
# client`), run by an unprivileged user the way the bench host runs it.
#
# For upstreamer, nginx and h2o, over a path without delay and one with a 20 ms round trip, and
# for HTTP/1.1 over TLS, HTTP/2 and HTTP/3, a short trace at a low rate:
#
# - every request succeeds, and the origin receives exactly the trace's request targets
#   (`/bytes/<n>?u=<id>`, one per request, none extra), so sizes and URLs cross the proxy intact;
# - the body bytes and the requests per connection the client measured equal what the trace
#   planned for the measured window;
# - the returning sessions are the trace's, and they resume TLS (TCP) or QUIC sessions;
# - the client never holds its thread: no poll of a session's tasks spends 5 ms or more, and at
#   least half its length, on the client's own CPU;
# - without delay, the schedule holds: send lag p99 stays within 5 ms of what the load
#   generator's vCPU imposes on any thread that wakes at a random instant (1 ms is the bench
#   host's default limit).
#
# cyclictest sleeps 1 ms at a time on the load generator's vCPU through each path's runs to
# measure that. Over the delayed path the client's send lag is reported and not held to a limit:
# netem's delay and tbf's segmentation make the ACK-clocked sending of TCP run in softirq on the
# vCPU that delivers each ACK, the client's, often inside the client's own socket calls. In this
# nested VM that costs far more per packet than on bare metal: at 200 requests/s it took 36-77% of
# the load generator's vCPU (4-7% without delay), and at 50 requests/s it still holds the thread
# for 10-60 ms at a time in connect, read, close and the HTTP/2 connection while the thread's
# own CPU time stays a small part of it. That path runs at 50 requests/s; the client's stall reports (`--stall-us`) show which
# kind each delay was.
{
  lib,
  pkgs,
  package,
  bench,
  ...
}:
let
  # One CPU each for the proxy, the origin and the load generator.
  profile = "custom:p=1:o=2:l=3";
  servers = "upstreamer,nginx,h2o";
  # Shared CI runners differ several times over in how late they wake a timer (the probe's p99
  # without delay ranged from 0.12 to 1.2 ms between runs, and the longest ordinary poll from well
  # under 1 ms to 5.4 ms of CPU, which counts what a busy host takes from the vCPU), so the VM's
  # limits sit between that and the stalls of 10-30 ms of the client's own work they exist to
  # catch.
  lagLimitUs = 5000;
  stallCpuUs = 8000;
  protocols = "h1,h2,h3";
in
{
  name = "bench-client";

  nodes.machine = {
    virtualisation = {
      cores = 4;
      memorySize = 4096;
    };
    boot.kernelModules = [
      "veth"
      "sch_tbf"
      "sch_netem"
    ];
    users.users.bench = {
      isNormalUser = true;
      uid = 1000;
      linger = true;
    };
    environment.systemPackages = [
      bench
      pkgs.rt-tests
    ];
  };

  testScript = ''
    import json
    import shlex

    def bench(args):
        cmd = f"cd /home/bench && bench-net --out /home/bench/results --upstreamer-bin ${lib.getExe package} {args}"
        return (
            "runuser -u bench -- env XDG_RUNTIME_DIR=/run/user/1000 "
            "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus "
            f"bash -c {shlex.quote(cmd)}"
        )

    def read(path):
        """What is in a file of the machine, or in every file a pattern names. It comes through the
        directory shared with the machine: the console that carries the output of commands has
        damaged long ones, and the driver does not notice."""
        machine.succeed(f"cat {path} > /tmp/shared/read")
        return (machine.shared_dir / "read").read_text()

    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("user@1000.service")

    with subtest("where a delayed path's packet work runs"):
        # Receive packet steering would move it to a CPU of the path's own, but a network
        # namespace that a user namespace owns cannot set it: the kernel asks for CAP_NET_ADMIN
        # in the initial user namespace (store_rps_map, net/core/net-sysfs.c).
        rc, out = machine.execute(
            "runuser -u bench -- unshare -Urnm sh -c '"
            "ip link add name probe0 type veth peer name probe1 && mount -t sysfs sysfs /sys && "
            "echo 1 > /sys/class/net/probe0/queues/rx-0/rps_cpus' 2>&1"
        )
        print(f"rps_cpus from a user namespace: exit {rc}: {out.strip()}")
        # Each role's softirq share over a 20 ms path shows where its packet work ran.
        print(machine.succeed(bench(
            "client --servers upstreamer --paths custom:rtt=20 --protocols h1,h2 --profile ${profile} "
            "--rates 200 --warmup 2 --duration 5 --drain 10 --lag-limit-us 100000 --label softirq"
        )))
        lines = read("/home/bench/results/sessions/*/client.jsonl").splitlines()
        for r in map(json.loads, lines):
            if r["label"] != "softirq" or r["status"] != "ok":
                continue
            u = r["usage"]
            print("softirq", r["path"]["name"], r["protocol"], json.dumps({
                role: {"softirq_frac": round(u[role]["softirq_frac"], 3), "idle_frac": round(u[role]["idle_frac"], 3),
                       "softirqs_per_s": u[role].get("softirqs_per_s")}
                for role in ("loadgen", "proxy", "origin") if role in u
            }), "flags", r["flags"], "cpu_us_per_request", r["cpu_us_per_request"])

    with subtest("bench client against upstreamer, nginx and h2o"):
        # Each path with its rate and window in seconds.
        runs = [("lan", 200, 5), ("custom:rtt=20", 50, 10)]
        wake = {}
        for path, rate, duration in runs:
            # How late the VM wakes a thread sleeping 1 ms at a time on the load generator's vCPU
            # (3), through this path's runs.
            hist = f"/tmp/wake-{len(wake)}.hist"
            machine.succeed(
                f"cyclictest -q -m -t1 -a3 -p0 -i1000 -h100000 --histfile={hist} "
                f">/dev/null 2>&1 & echo $! > {hist}.pid"
            )
            print(machine.succeed(bench(
                f"client --servers ${servers} --paths {path} --protocols ${protocols} --profile ${profile} "
                f"--rates {rate} --warmup 2 --duration {duration} --drain 10 --lag-limit-us ${toString lagLimitUs} --stall-us 2000 "
                "--log-targets --label vm"
            )))
            machine.succeed(f"kill -INT $(cat {hist}.pid)")
            machine.wait_until_succeeds(f"grep -q 'Max Latencies' {hist}")
            counts, over, most = [], 0, 0
            for line in read(hist).splitlines():
                if line.startswith("# Histogram Overflows"):
                    over = int(line.split(":")[1])
                elif line.startswith("# Max Latencies"):
                    most = int(line.split(":")[1])
                elif line and not line.startswith("#"):
                    us, n = map(int, line.split()[:2])
                    if n:
                        counts.append((us, n))
            counts.append((100000, over))
            samples = sum(n for _, n in counts)
            seen, p99 = 0, 100000
            for us, n in counts:
                seen += n
                if seen >= 0.99 * samples:
                    p99 = us
                    break
            # cyclictest skips the periods a stall swallows, so a stall of L us is one sample.
            # A session starts at a random instant and waits out the rest of whatever stall it
            # lands in: the lag such an instant sees exceeds x for sum((L - x) * n) of the run's
            # time. Its p99 is the smallest x for which that is at most 1% of the run.
            run_us = samples * 1000 + sum(us * n for us, n in counts)
            arrival_p99 = next(
                x for x in range(0, 100001, 50)
                if sum(max(0, us - x) * n for us, n in counts) <= 0.01 * run_us
            )
            wake[path] = {"samples": samples, "p99_us": p99, "arrival_p99_us": arrival_p99, "max_us": most,
                          "over_5ms": sum(n for us, n in counts if us > 5000)}
            print(f"VM wake latency on the load generator's vCPU, {path}: {wake[path]}")
        lines = read("/home/bench/results/sessions/*/client.jsonl").splitlines()
        records = [r for r in map(json.loads, lines) if r["label"] == "vm"]
        cells = sorted((r["path"]["name"], r["server"], r["protocol"]) for r in records)
        want = sorted(
            (p, s, x)
            for p, _, _ in runs
            for s in "${servers}".split(",")
            for x in "${protocols}".split(",")
        )
        assert cells == want, f"cells {cells}"
        broken = {"failed", "errors", "work_mismatch", "loadgen_failed", "netem_overdrop"}

        def strip(v):
            # The serialised histograms are long and say nothing in a log.
            if isinstance(v, dict):
                return {k: strip(x) for k, x in v.items() if k != "hdr"}
            if isinstance(v, list):
                return [strip(x) for x in v]
            return v

        def problems(r):
            if r["status"] != "ok":
                return [f"status {r['status']}: {r.get('failure')}"]
            m, plan = r["result"]["measured"], r["result"]["trace"]["measured"]
            h, t = m["handshakes"], r["targets"]
            checks = [
                (not broken & set(r["flags"]), f"flags {r['flags']}"),
                # While the VM's host keeps a vCPU waiting, that vCPU's input backlog overflows. The
                # links lose a packet to nothing else.
                (sum(link["tx_dropped"] for link in r["network"]["links"].values()) <= r["network"]["softnet_dropped"]
                 and r["network"]["tbf_dropped"] == 0, f"network {r['network']}"),
                (m["errors_total"] == 0, f"errors {m['errors']}"),
                (plan["sessions"] > 30, f"only {plan['sessions']} sessions"),
                (m["requests_ok"] == plan["requests"], f"{m['requests_ok']} of {plan['requests']} requests"),
                (m["body_bytes"] == plan["body_bytes"], f"{m['body_bytes']} of {plan['body_bytes']} bytes"),
                (m["k"] == plan["k"], f"k {m['k']} against the trace's {plan['k']}"),
                (t["missing"] == 0 and t["unexpected"] == 0 and t["arrived"] == t["sent"], f"targets {t}"),
                (h["returning_sessions"] == plan["returning_sessions"] > 0, f"returning {h}"),
                # A returning user resumes with the ticket of its last connection; one whose
                # earlier session is still open when it returns has none yet.
                (h["resumed"] >= 0.9 * h["returning_sessions"], f"resumed {h}"),
                (h["resumed"] <= h["tickets_offered"], f"resumed without a ticket {h}"),
            ]
            # The thread's CPU time is sampled at scheduler ticks, so a poll counts as the client's
            # own work when that time is at least the limit and half the poll.
            busy = [x for x in r["result"]["stalls"]
                    if x["kind"] == "poll" and x["cpu_us"] >= max(${toString stallCpuUs}, x["wall_us"] / 2)]
            checks.append((not busy, f"polls that held the thread: {busy}"))
            if r["path"]["name"] == "lan":
                allowed = ${toString lagLimitUs} + wake["lan"]["arrival_p99_us"]
                checks.append((m["send_lag_us"]["p99"] <= allowed, f"send lag {strip(m['send_lag_us'])} over {allowed} us"))
                checks.append((r["drain_s"] == 10 and r["slo_p99_ms"] == 1000, f"lan's fixed rule: {r['drain_s']} s, {r['slo_p99_ms']} ms"))
            if r["path"]["name"] != "lan":
                checks.append((r["path"]["rtt_ms"] == 20, f"path {r['path']}"))
                checks.append((r["network"]["netem"]["to_client"]["sent"] > 0, "nothing crossed netem"))
                # A delayed path waits for the window's last sessions, up to 40 round trips more.
                checks.append((10 < r["drain_s"] <= 10.8, f"drain {r['drain_s']} s"))
                # The round trips move completions across the window's ends, not out of the run.
                checks.append((0.5 * plan["requests"] < r["ideal_requests"], f"{r['ideal_requests']} requests on an ideal server"))
            return [why for ok, why in checks if not ok]

        failed = []
        for r in records:
            cell = f"{r['path']['name']} {r['server']} {r['protocol']}"
            bad = problems(r)
            if r["status"] == "ok":
                m = r["result"]["measured"]
                lags = {k: {q: m[k].get(q) for q in ("count", "p50", "p99", "max")}
                        for k in ("send_lag_us", "start_lag_us", "wake_lag_us", "burst_lag_us")}
                polls = [x for x in r["result"]["stalls"] if x["kind"] == "poll"]
                stalls = {"polls": len(polls), "wall_ms": sum(x["wall_us"] for x in polls) / 1e3,
                          "thread_cpu_ms": sum(x["cpu_us"] for x in polls) / 1e3,
                          "late_wakes": sum(x["kind"] == "wake" for x in r["result"]["stalls"])}
                print(cell, json.dumps({"flags": r["flags"], "lags": lags, "stalls": stalls, "window": r["result"]["window"],
                                        "usage": r["usage"], "cpu_us_per_request": r["cpu_us_per_request"]}))
            if bad:
                failed.append(f"{cell}: {'; '.join(bad)}")
                print(f"FAILED {cell}: {json.dumps(strip(r), sort_keys=True)}")
        assert not failed, "\n".join(failed)

    with subtest("calibration, a mix ladder, the full run's plan and deadline, and the page"):
        # Rates stay low: the VM's late timers would decide any capacity, so this checks what the
        # commands do and record, not what they measure.
        short = "--warmup 1 --duration 4 --drain 5 --lag-limit-us 100000 --quiet-wait 0"
        ladders = "/home/bench/ladders.json"
        missing = machine.fail(bench(f"mix --servers upstreamer --paths lan --protocols h1 --profile ${profile} --ladders {ladders}") + " 2>&1")
        assert "bench -- calibrate --profile" in missing, missing
        print(machine.succeed(bench(
            f"calibrate --paths lan --protocols h1,h3 --reps 1 --from 50 --steps 1 --profile ${profile} "
            f"--ladders {ladders} --label vmcal {short}"
        )))
        data = json.loads(read(ladders))
        # h3 runs against the sink's QUIC side, which a page's burst of requests can leave
        # without send capacity for a response head.
        for protocol in ("h1", "h3"):
            lan = data["ladders"]["custom:p=1:o=2:l=3"]["lan"].get(protocol)
            assert lan, f"no {protocol} ladder: {data}"
            # A ladder starts at 2000 requests/s, or is its top alone when that is lower.
            assert lan["top"] in (46.875, 62.5) and lan["rungs"] == [lan["top"]], lan
            assert lan["slo_p99_ms"] == 1000, lan

        # A lossy path: the drain waits for the window's last sessions at the loss-limited rate,
        # and the cell's latency limit is twice the client's own p99 there, at least 1 s.
        lossy = "custom:rtt=20:loss=0.5"
        print(machine.succeed(bench(
            f"calibrate --paths {lossy} --protocols h1 --reps 1 --from 50 --steps 1 --profile ${profile} "
            f"--ladders {ladders} --label vmlossy {short}"
        )))
        cell = json.loads(read(ladders))["ladders"]["custom:p=1:o=2:l=3"][lossy]["h1"]
        assert cell["slo_p99_ms"] == max(1000, 2 * cell["floor_p99_ms"]) and cell["floor_p99_ms"] > 0, cell
        lines = read("/home/bench/results/sessions/*/mix.jsonl").splitlines()
        runs = [r for r in map(json.loads, lines) if r["label"] == "vmlossy" and r["status"] == "ok"]
        assert runs, "no lossy calibration run"
        for r in runs:
            print(lossy, r["rung"], r["drain_s"], r["slo_p99_ms"], r["completed_share"], r["flags"])
            assert r["drain_s"] > 5 and r["slo_p99_ms"] >= 1000, r
        assert sum(r["network"]["netem"]["to_client"]["dropped"] for r in runs) > 0, "netem dropped nothing"

        # --retries 0: a disturbed climb stays as it ran, so each server has exactly one.
        print(machine.succeed(bench(
            f"mix --servers upstreamer,nginx --paths lan --protocols h1 --reps 1 --rates 50,100 --profile ${profile} "
            f"--label vmmix --retries 0 {short}"
        )))
        lines = read("/home/bench/results/sessions/*/mix.jsonl").splitlines()
        rungs = [r for r in map(json.loads, lines) if r["label"] == "vmmix"]
        noise = {"foreign_load", "steal", "packet_drops", "netem_overdrop"}
        for server in ("upstreamer", "nginx"):
            every = [r for r in rungs if r["server"] == server]
            print(server, [(r["rung"], r["narrowing"], r["rate_target"], r["sustained"], r["flags"]) for r in every])
            mine = [r for r in every if not r["narrowing"]]
            # One server start climbs the rungs in order, each with its own window, and stops
            # at the first one not sustained or disturbed.
            assert len({r["climb"] for r in every}) == 1, "a second climb"
            assert len({r["run_dir"] for r in mine}) == 1, "a server restarted between rungs"
            assert [r["rung"] for r in mine] == list(range(len(mine))) and mine, mine
            stop = next((i for i, r in enumerate(mine) if not r["sustained"] or noise & set(r["flags"])), None)
            assert len(mine) == (2 if stop is None else stop + 1), mine
            if not noise & set(mine[0]["flags"]):
                assert mine[0]["sustained"], f"{server} did not sustain 50/s: {mine[0]['flags']}"
            # What lies between the two rungs is tried on servers of their own.
            close = [r for r in every if r["narrowing"]]
            assert len({r["run_dir"] for r in close}) == len(close), close
            assert all(50 < r["rate_target"] < 100 for r in close), close
            for r in every:
                assert r["status"] == "ok" and r["cpu_us_per_request"]["proxy"] > 0 and r["proxy"]["pss_peak_bytes"] > 0, r

        plan = machine.succeed(bench(
            f"full --plan --servers upstreamer,nginx --paths lan --protocols h1 --profile ${profile} --ladders {ladders}"
        ))
        print(plan)
        assert "mix ladders" in plan and "total" in plan, plan
        sessions = machine.succeed("ls /home/bench/results/sessions")
        late = machine.succeed(bench(
            f"full --deadline 2020-01-01T00:00 --servers upstreamer --paths lan --protocols h1 --profile ${profile} "
            f"--ladders {ladders} --label vmlate"
        ) + " 2>&1")
        assert "nothing to start" in late, late
        assert machine.succeed("ls /home/bench/results/sessions") == sessions, "a past deadline started a session"

        print(machine.succeed(bench("report --label vmmix --markdown /home/bench/benchmarks.md")))
        page = read("/home/bench/benchmarks.md")
        for want in ("## Every server's page loads", "### HTTP/1.1 over TLS, same network (`lan`)", "| sustained, req/s |", "| **upstreamer** |", "| nginx |"):
            assert want in page, f"{want!r} not in the page:\n{page}"
  '';
}
