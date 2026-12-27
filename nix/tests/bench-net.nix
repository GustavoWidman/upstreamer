# The benchmark's emulated network (bench/harness/network.py) on a booted host, run by an
# unprivileged user the way the bench host runs it: through systemd user scopes, with no root
# and no capability outside the user's own namespaces.
#
# - Without sch_netem loaded, a path with delay stops before any run and names the module.
# - `bench netcheck` over a 1500-byte path without delay and over one with a 20 ms round trip
#   and 1% loss each way: every process sits in its role's namespace with no capability; TCP
#   connects take the round trip and see the path MTU; HTTP/1.1 over TLS and HTTP/3 responses
#   cross the edge link in frames that fit the MTU; netem drops the configured share; the
#   cgroups of the proxy and the origin are charged CPU time.
# - `bench run` of upstreamer over a delayed path records a valid run for each load generator
#   the harness drives: wrk over cleartext and TLS, h2load over HTTP/2 and HTTP/3, oha with a
#   full TLS handshake per request.
{
  lib,
  package,
  bench,
  ...
}:
let
  # One CPU each for the proxy, the origin and the load generator.
  profile = "custom:p=1:o=2:l=3";
  scenarios = "h1,h1-tls,h2-tls,h3,tls-handshake";
in
{
  name = "bench-net";

  nodes.machine = {
    virtualisation = {
      cores = 4;
      memorySize = 4096;
    };
    # The test loads it itself once the harness has named it.
    boot.blacklistedKernelModules = [ "sch_netem" ];
    boot.kernelModules = [
      "veth"
      "sch_tbf"
    ];
    users.users.bench = {
      isNormalUser = true;
      uid = 1000;
      linger = true;
    };
    environment.systemPackages = [ bench ];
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

    with subtest("sch_netem is a module and not loaded"):
        machine.succeed("modinfo -F filename sch_netem | grep -v builtin")
        machine.fail("test -e /sys/module/sch_netem")

    with subtest("a delayed path names the missing module"):
        status, out = machine.execute(bench("netcheck --profile ${profile} --paths custom:rtt=20"))
        print(out)
        assert status != 0, "netcheck passed without sch_netem"
        assert "sch_netem" in out and "modprobe" in out, "the failure does not name sch_netem"
        machine.fail("test -e /sys/module/sch_netem")

    machine.succeed("modprobe sch_netem")

    with subtest("netcheck: entry, round trip, MTU, frames, loss and accounting"):
        print(machine.succeed(bench("netcheck --profile ${profile} --paths lan,custom:rtt=20:loss=1")))

    with subtest("bench run over a delayed path"):
        print(machine.succeed(bench(
            "run --profiles ${profile} --paths custom:rtt=10 --servers upstreamer "
            "--scenarios ${scenarios} --reps 1 --warmup 1 --duration 3 --quiet-wait 0 "
            "--retries 0 --label net"
        )))
        lines = read("/home/bench/results/sessions/*/results.jsonl").splitlines()
        records = [r for r in map(json.loads, lines) if r["label"] == "net"]
        print(json.dumps([{k: r.get(k) for k in ("scenario", "status", "flags", "network")} for r in records], indent=2))
        assert sorted(r["scenario"] for r in records) == sorted("${scenarios}".split(",")), "a scenario has no record"
        broken = {"failed", "errors", "work_mismatch", "loadgen_failed", "packet_drops", "netem_overdrop", "reordered"}
        for r in records:
            assert r["status"] == "ok", f"{r['scenario']}: {r.get('failure')}"
            assert r["path"]["rtt_ms"] == 10, f"{r['scenario']}: path {r['path']}"
            assert r["result"]["requests"] > 0, f"{r['scenario']}: no requests"
            assert not broken & set(r["flags"]), f"{r['scenario']}: flags {r['flags']}"
            assert r["network"]["netem"]["to_client"]["sent"] > 0, f"{r['scenario']}: nothing crossed netem"
  '';
}
