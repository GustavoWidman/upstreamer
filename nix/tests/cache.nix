# The response cache on disk under the unit's sandbox: the directory the module gives it, a restart
# with the origin gone, a switch to another package while a request changes what is stored and a
# client reads slowly, a kill, and a file system with less room than the cache may take.
{
  pkgs,
  lib,
  module,
  package,
  ...
}:
let
  host = "cache.example.test";
  cache = path: {
    inherit path;
    size = "256MiB";
    # The largest body here is 20 MB.
    maxObject = "24MiB";
  };
in
{
  name = "upstreamer-cache";

  nodes.server =
    let
      gid = 4000;
      # The same program as another file in another store path. The appended bytes keep it
      # another file where the store links files of equal content together.
      next = pkgs.runCommand "upstreamer-next" { meta.mainProgram = "upstreamer"; } ''
        install -D ${lib.getExe package} "$out/bin/upstreamer"
        printf next >> "$out/bin/upstreamer"
      '';
    in
    {
      imports = [ module ];
      virtualisation.cores = 2;
      virtualisation.memorySize = 2048;
      virtualisation.diskSize = 2048;
      virtualisation.fileSystems."/small" = {
        device = "tmpfs";
        fsType = "tmpfs";
        # The unit's user is a dynamic one, so the directory is a group's that the unit is in.
        options = [
          "size=48M"
          "mode=0770"
          "gid=${toString gid}"
        ];
      };
      users.groups.pages = { inherit gid; };
      systemd.services.upstreamer.serviceConfig.SupplementaryGroups = [ "pages" ];
      networking.hosts."127.0.0.1" = [ host ];
      environment.systemPackages = [ pkgs.curl ];

      services.upstreamer = {
        enable = true;
        metrics.enable = true;
        settings = {
          cache = cache "/var/cache/upstreamer";
          # The old process waits for the test.
          timeouts.shutdown = "60s";
        };
        virtualHosts.${host} = {
          tls.enable = false;
          proxy = {
            to = "http://127.0.0.1:8000";
            cache = true;
          };
        };
      };

      specialisation = {
        upgraded.configuration.services.upstreamer.package = next;
        small.configuration.services.upstreamer.settings.cache = lib.mkForce (cache "/small");
      };

      systemd.services.origin = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig.ExecStart = "${lib.getExe pkgs.python3} ${./cache-origin.py}";
      };
    };

  testScript = ''
    import time

    url = "http://${host}"
    directory = "/var/cache/upstreamer"

    def unit(prop):
        return server.succeed(f"systemctl show upstreamer.service -P {prop}").strip()

    def get(path):
        """The body's checksum, and whether it came from the cache."""
        out = server.succeed(
            f"curl -sf --max-time 30 -D /tmp/head -o /tmp/body {url}{path} && "
            "sha256sum < /tmp/body && cat /tmp/head"
        )
        checksum, *head = out.splitlines()
        return checksum, any(line.lower().startswith("age:") for line in head)

    def stored(path):
        """Asks until the cache, which opens in its own time, answers. The checksum."""
        for _ in range(100):
            checksum, hit = get(path)
            if hit:
                return checksum
            time.sleep(0.1)
        raise AssertionError(f"{path} is never stored")

    def files(directory):
        return set(server.succeed(f"find {directory}/ -name '*.seg'").split())

    def metric(name):
        out = server.succeed(f"curl -sf http://127.0.0.1:9100/metrics | grep '^{name} '")
        return int(out.split()[1])

    server.wait_for_unit("upstreamer.service")
    server.wait_for_open_port(80)
    server.wait_for_open_port(8000)
    base = server.succeed("readlink -f /run/current-system").strip()

    def switch(specialisation):
        system = f"{base}/specialisation/{specialisation}"
        server.succeed(f"{system}/bin/switch-to-configuration test >&2")

    paths = ["/500/a", "/200000/b", "/20000000/c"]
    first = {path: stored(path) for path in paths}

    with subtest("the files are the service's alone"):
        assert server.succeed(f"stat -L -c %a {directory}").strip() == "700"
        modes = server.succeed(f"stat -c %a {directory}/*.seg").split()
        assert set(modes) == {"600"}, modes

    with subtest("a restart keeps what is stored, and needs no origin for it"):
        server.succeed("systemctl stop origin.service")
        server.succeed("systemctl restart upstreamer.service")
        server.wait_until_succeeds(f"curl -sf -o /dev/null {url}{paths[0]}", timeout=30)
        for path in paths:
            assert get(path) == (first[path], True), path
        server.succeed("systemctl start origin.service")
        server.wait_for_open_port(8000)

    with subtest("a new program takes the cache over"):
        changed, kept, large = paths
        old = unit("MainPID")
        server.succeed(
            f"(curl -sf --limit-rate 1M -D /tmp/slow.head {url}{large} | sha256sum > /tmp/slow.sum;"
            " touch /tmp/slow.done) >/dev/null 2>&1 &"
        )
        server.succeed(f"(curl -sf -d x {url}{changed}; touch /tmp/post.done) >/dev/null 2>&1 &")
        server.wait_until_succeeds("test -e /tmp/reached && test -s /tmp/slow.head", timeout=30)
        switch("upgraded")
        assert unit("MainPID") != old
        server.succeed(f"test -e /proc/{old}")
        assert stored(kept) == first[kept]
        assert get(changed) == (first[changed], True)
        # The old process answers this one, and the new one hears of it.
        server.succeed("touch /tmp/release")
        server.wait_until_succeeds("test -e /tmp/post.done", timeout=30)
        for _ in range(50):
            if not get(changed)[1]:
                break
            time.sleep(0.1)
        else:
            raise AssertionError("the new process still has what the old one changed")
        assert get(kept) == (first[kept], True)
        server.wait_until_succeeds("test -e /tmp/slow.done", timeout=60)
        assert server.succeed("cat /tmp/slow.sum").strip() == first[large]
        server.wait_until_succeeds(f"! test -e /proc/{old}", timeout=70)
        server.wait_until_succeeds(f"! ls {directory}/ | grep -q gone", timeout=10)

    with subtest("after a kill the cache starts empty and leaves no file behind"):
        before = files(directory)
        assert before
        server.succeed("systemctl kill -s KILL upstreamer.service")
        server.wait_until_succeeds(f"curl -sf -o /dev/null {url}/500/x", timeout=30)
        stored("/500/x")
        assert not get(kept)[1]
        assert not before & files(directory)

    with subtest("a full file system costs the client nothing"):
        switch("small")
        stored("/500/x")
        pid = unit("MainPID")

        def ask(numbers):
            for i in numbers:
                path = f"/4000000/{i}"
                direct = server.succeed(f"curl -sf http://127.0.0.1:8000{path} | sha256sum")
                assert get(path) == (direct.strip(), False), path

        ask(range(40))
        # It evicts for the later ones.
        assert get("/4000000/39")[1]
        assert metric("upstreamer_cache_evictions_total") > 0
        # Someone else takes the rest.
        server.execute("dd if=/dev/zero of=/small/other bs=1M")
        ask(range(40, 60))
        assert metric("upstreamer_cache_disk_errors_total") == 0
        assert unit("MainPID") == pid
  '';
}
