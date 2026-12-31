{
  pkgs,
  lib,
  module,
  tls,
  ...
}:
let
  python = pkgs.python3.withPackages (ps: [ ps.aiohttp ]);
  host = "app.example.test";
in
{
  name = "upstreamer-proxy";

  nodes = {
    server = {
      imports = [ module ];
      services.upstreamer = {
        enable = true;
        metrics.enable = true;
        virtualHosts.${host} = {
          tls = {
            certFile = "${tls}/cert.pem";
            keyFile = "${tls}/key.pem";
          };
          proxy = "http://127.0.0.1:8000";
        };
        forwards.backend = {
          listen = [ "0.0.0.0:7000" ];
          to = "127.0.0.1:8000";
          openFirewall = true;
        };
        forwards.datagrams = {
          protocol = "udp";
          listen = [ "0.0.0.0:7000" ];
          to = "127.0.0.1:8000";
          openFirewall = true;
        };
        forwards.narrow = {
          protocol = "udp";
          listen = [ "0.0.0.0:7001" ];
          to = "10.9.1.2:8000";
          openFirewall = true;
        };
      };
      services.prometheus = {
        enable = true;
        listenAddress = "127.0.0.1";
        globalConfig.scrape_interval = "1s";
        scrapeConfigs = [
          {
            job_name = "upstreamer";
            static_configs = [ { targets = [ "127.0.0.1:9100" ]; } ];
          }
        ];
      };
      environment.systemPackages = [
        pkgs.curl
        pkgs.jq
      ];

      specialisation.extra.configuration.services.upstreamer.virtualHosts.${host}.routes = [
        {
          when.path = "/extra";
          respond.body = "extra";
        }
      ];

      systemd.services.backend = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig = {
          ExecStart = "${lib.getExe python} ${./backend.py} 0.0.0.0 8000";
          DynamicUser = true;
        };
      };
    };

    client =
      { nodes, ... }:
      {
        networking.hosts.${nodes.server.networking.primaryIPAddress} = [ host ];
        environment.systemPackages = [
          pkgs.curl
          python
        ];
      };
  };

  testScript = ''
    import re
    import shlex
    import time

    ca = "${tls}/ca.pem"
    url = "https://${host}"

    def curl(args):
        return client.succeed(f"curl -sf --cacert {ca} --max-time 10 {args}")

    def unit(prop):
        return server.succeed(f"systemctl show upstreamer.service -P {prop}").strip()

    start_all()
    server.wait_for_unit("upstreamer.service")
    server.wait_for_unit("backend.service")
    server.wait_for_open_port(443)
    server.wait_for_open_port(8000)
    client.wait_for_unit("multi-user.target")

    with subtest("h1, h2 and h3 reach the backend"):
        for flag, version in [("--http1.1", "1.1"), ("--http2", "2"), ("--http3-only", "3")]:
            out = curl(f"{flag} -w '\\n%{{http_version}}' {url}/v?q=1")
            body, seen = out.rsplit("\n", 1)
            assert seen == version, f"{flag}: answered over HTTP/{seen}"
            assert body == "backend GET /v?q=1", f"{flag}: {body}"
        head = curl(f"--http2 -D - -o /dev/null {url}/").lower()
        assert 'alt-svc: h3=":443"' in head, head
        assert "strict-transport-security: max-age=31536000\r\n" in head, head

    with subtest("plain HTTP is redirected to HTTPS"):
        out = client.succeed(
            "curl -s -o /dev/null -w '%{http_code} %{redirect_url}' 'http://${host}/a/b?c=d'"
        )
        assert out == "308 https://${host}/a/b?c=d", out
        head = client.succeed("curl -s -D - -o /dev/null 'http://${host}/'").lower()
        assert "strict-transport-security" not in head, head

    with subtest("metrics: the exposition answers on loopback and Prometheus scrapes it"):
        server.wait_for_unit("prometheus.service")
        server.wait_for_open_port(9100)
        exposition = server.succeed("curl -sf http://127.0.0.1:9100/metrics")
        assert "# TYPE upstreamer_requests_total counter" in exposition, exposition
        assert "# TYPE upstreamer_request_duration_seconds histogram" in exposition, exposition
        assert "process_resident_memory_bytes" in exposition, exposition
        status = server.succeed("curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:9100/other")
        assert status == "404", f"a path other than /metrics answered {status}"

        def prometheus(query):
            return server.succeed(
                "curl -sf --get http://127.0.0.1:9090/api/v1/query --data-urlencode "
                + shlex.quote("query=" + query)
                + " | jq -r '.data.result[0].value[1] // \"none\"'"
            ).strip()

        def eventually(query, want):
            for _ in range(60):
                if prometheus(query) == want:
                    return
                time.sleep(1)
            raise Exception(f"{query}: {prometheus(query)}, want {want}")

        eventually('up{job="upstreamer"}', "1")
        eventually('sum(upstreamer_requests_total{site="${host}",code="2xx"}) >= bool 3', "1")

    with subtest("a WebSocket upgrade is proxied both ways"):
        client.succeed(f"python3 ${./websocket.py} wss://${host}/ws {ca}")

    with subtest("a forward passes connections on, and a large transfer goes through a pipe"):
        out = client.succeed("curl -sf 'http://server:7000/v?q=1'")
        assert out == "backend GET /v?q=1", out
        pipes = f"ls -l /proc/{unit('MainPID')}/fd | grep 'pipe:'"
        server.fail(pipes)
        size = 32 << 20
        client.succeed(
            f"curl -sf --limit-rate 8M 'http://server:7000/zeros?size={size}' -o /tmp/zeros"
            " > /dev/null 2>&1 &"
        )
        server.wait_until_succeeds(pipes, timeout=20)
        client.wait_until_succeeds(f"test $(stat -c %s /tmp/zeros) = {size}", timeout=60)

    with subtest("a forward passes datagrams on, and those that go in fragments too"):
        client.succeed("python3 ${./datagrams.py} server 7000")

    with subtest("datagrams reach an origin behind a link that takes only smaller ones"):
        server.succeed(
            "ip netns add router && ip netns add far",
            "ip link add near type veth peer name eth0 netns router",
            "ip -n router link add eth1 mtu 1400 type veth peer name eth0 mtu 1400 netns far",
            "ip addr add 10.9.0.1/24 dev near && ip link set near up",
            "ip -n router addr add 10.9.0.2/24 dev eth0 && ip -n router link set eth0 up",
            "ip -n router addr add 10.9.1.1/24 dev eth1 && ip -n router link set eth1 up",
            "ip -n far addr add 10.9.1.2/24 dev eth0 && ip -n far link set eth0 up",
            "ip netns exec router sysctl -w net.ipv4.ip_forward=1",
            "ip route add 10.9.1.0/24 via 10.9.0.2",
            "ip -n far route add default via 10.9.1.1",
            "systemd-run --unit=far-backend -p NetworkNamespacePath=/run/netns/far"
            " ${lib.getExe python} ${./backend.py} 10.9.1.2 8000",
        )
        server.wait_until_succeeds("ip netns exec far ss -Hlun 'sport = :8000' | grep 8000")
        client.succeed("python3 ${./datagrams.py} server 7001")

    with subtest("more requests at once than local ports to the backend are all answered"):
        ports = server.succeed("sysctl -n net.ipv4.ip_local_port_range").strip()
        server.succeed("sysctl -w net.ipv4.ip_local_port_range='40000 40031'")
        codes = client.succeed(
            "curl -s --http1.1 --parallel --parallel-immediate --parallel-max 200 --max-time 30"
            f" --cacert {ca} -o /dev/null -w '%{{http_code}}\\n' '{url}/[1-200]?wait=0.2'"
            " | sort | uniq -c"
        )
        server.succeed(f"sysctl -w net.ipv4.ip_local_port_range='{ports}'")
        assert codes.split() == ["200", "200"], codes

    with subtest("a config switch reloads the proxy without failing a request"):
        client.fail(f"curl -sf --cacert {ca} {url}/extra | grep -x extra")
        pid = unit("MainPID")
        client.succeed(
            f"(python3 ${./load.py} {url}/ {ca} /tmp/stop; echo $? > /tmp/load.rc)"
            " > /tmp/load.log 2>&1 &"
        )
        time.sleep(2)
        server.succeed("/run/current-system/specialisation/extra/bin/switch-to-configuration test")
        server.wait_until_succeeds("systemctl is-active upstreamer.service")
        assert curl(f"{url}/extra") == "extra"
        time.sleep(2)
        client.succeed("touch /tmp/stop")
        client.wait_for_file("/tmp/load.rc")
        load_log = client.succeed("cat /tmp/load.log")
        print(load_log)
        assert client.succeed("cat /tmp/load.rc").strip() == "0", load_log
        assert unit("MainPID") == pid, "reloaded, not restarted"

    with subtest("hardening: an unprivileged process binds :80 and :443 with one capability"):
        print(server.succeed("systemd-analyze security --no-pager upstreamer.service"))
        overall = server.succeed("systemd-analyze security --no-pager upstreamer.service | tail -n1")
        exposure = re.search(r"([0-9.]+) (\w+)", overall.split(":", 1)[1])
        assert exposure, overall
        score, rating = exposure.groups()
        print(f"systemd-analyze security exposure: {score} {rating}")
        assert rating in ("SAFE", "OK"), overall
        pid = unit("MainPID")
        assert server.succeed(f"stat -c %u /proc/{pid}").strip() != "0", "runs as root"
        cap_eff = server.succeed(f"grep CapEff /proc/{pid}/status").split()[1]
        assert int(cap_eff, 16) == 1 << 10, f"CapEff {cap_eff}: only CAP_NET_BIND_SERVICE"
        for proto, port in [("t", 80), ("t", 443), ("u", 443)]:
            sockets = server.succeed(f"ss -Hl{proto}np 'sport = :{port}'")
            assert f"pid={pid}," in sockets, f"{proto} {port}: {sockets}"

    with subtest("the firewall opens the proxy's ports and nothing else"):
        server.succeed("curl -sf http://127.0.0.1:8000/")
        client.fail("curl -s --connect-timeout 3 http://server:8000/")
        client.fail("curl -s --connect-timeout 3 http://server:9100/metrics")
        assert "127.0.0.1:9100" in server.succeed("ss -Hltn 'sport = :9100'")
  '';
}
