# Two auth servers from nixpkgs behind `forwardAuth`, with the configs docs/config.md gives for
# them: Authelia, whose portal has a host of its own, and oauth2-proxy, whose login lies under
# /oauth2/ of the host it guards. Both check a password from a file, so that curl can log in.
{
  pkgs,
  lib,
  module,
  tls,
  ...
}:
let
  python = pkgs.python3.withPackages (ps: [ ps.aiohttp ]);
  hosts = {
    app = "app.example.test";
    portal = "auth.example.test";
    web = "web.example.test";
  };
  files.tls = {
    certFile = "${tls}/cert.pem";
    keyFile = "${tls}/key.pem";
  };
  backend = "http://127.0.0.1:8000";
  authelia = "http://127.0.0.1:9091";
  oauth2 = "http://127.0.0.1:4180";
  # For both: alice, whose password is "password".
  users = pkgs.writeText "users.yml" ''
    users:
      alice:
        displayname: Alice
        email: alice@example.test
        password: $argon2id$v=19$m=65536,t=3,p=4$2ohUAfh9yetl+utr4tLcCQ$AsXx0VlwjvNnCsa70u4HKZvFkC8Gwajr2pHGKcND/xs
        groups:
          - dev
          - ops
  '';
  htpasswd = pkgs.runCommand "htpasswd" { nativeBuildInputs = [ pkgs.apacheHttpd ]; } ''
    htpasswd -bnB alice password > "$out"
  '';
in
{
  name = "upstreamer-forward-auth";

  nodes.machine = {
    imports = [ module ];
    networking.hosts."127.0.0.1" = lib.attrValues hosts;
    environment.systemPackages = [
      pkgs.curl
      pkgs.jq
    ];

    services.upstreamer = {
      enable = true;
      virtualHosts = {
        ${hosts.portal} = files // {
          proxy = authelia;
        };
        ${hosts.app} = files // {
          routes = [
            {
              when.path = "/open/*";
              proxy = backend;
            }
            {
              forwardAuth = {
                to = "${authelia}/api/authz/forward-auth";
                copyHeaders = [
                  "Remote-User"
                  "Remote-Groups"
                  "Remote-Email"
                  "Remote-Name"
                ];
                user = "Remote-User";
              };
            }
            { proxy = backend; }
          ];
        };
        ${hosts.web} = files // {
          routes = [
            {
              when.path = "/oauth2/*";
              proxy = oauth2;
            }
            {
              forwardAuth = {
                to = "${oauth2}/oauth2/auth";
                copyHeaders = [
                  "X-Auth-Request-User"
                  "X-Auth-Request-Email"
                ];
                user = "X-Auth-Request-User";
                denied = "errors";
              };
            }
            { proxy = backend; }
          ];
          errors = [
            {
              status = [ 401 ];
              routes = [
                {
                  redirect = {
                    to = "/oauth2/sign_in?rd={uri_escaped}";
                    status = 302;
                  };
                }
              ];
            }
          ];
        };
      };
    };

    environment.etc = {
      "authelia/jwt".text = "a secret for a test alone";
      "authelia/storage".text = "another secret for a test alone";
    };
    services.authelia.instances.test = {
      enable = true;
      secrets = {
        jwtSecretFile = "/etc/authelia/jwt";
        storageEncryptionKeyFile = "/etc/authelia/storage";
      };
      settings = {
        server.address = "tcp://127.0.0.1:9091/";
        authentication_backend.file.path = "${users}";
        access_control.default_policy = "one_factor";
        session.cookies = [
          {
            domain = "example.test";
            authelia_url = "https://${hosts.portal}";
          }
        ];
        storage.local.path = "/var/lib/authelia-test/db.sqlite3";
        notifier.filesystem.filename = "/var/lib/authelia-test/notifications";
        ntp.disable_startup_check = true;
      };
    };

    services.oauth2-proxy = {
      enable = true;
      # The provider is never asked: the form of the sign-in page takes the password.
      provider = "github";
      clientID = "unused";
      clientSecretFile = pkgs.writeText "client-secret" "unused";
      cookie.secretFile = pkgs.writeText "cookie-secret" "0123456789abcdef0123456789abcdef";
      email.domains = [ "*" ];
      htpasswd.file = htpasswd;
      reverseProxy = true;
      trustedProxyIP = [ "127.0.0.1/32" ];
      setXauthrequest = true;
      upstream = "static://202";
    };

    systemd.services.backend = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        ExecStart = "${lib.getExe python} ${./backend.py} 127.0.0.1 8000";
        DynamicUser = true;
      };
    };
  };

  testScript = ''
    import json
    from urllib.parse import parse_qs, urlsplit

    app = "https://${hosts.app}"
    portal = "https://${hosts.portal}"
    web = "https://${hosts.web}"

    def curl(args):
        return machine.succeed(f"curl -s --max-time 20 --cacert ${tls}/ca.pem {args}")

    def answer(args):
        """The status of a response, and where it sends the client."""
        out = curl(f"-o /dev/null -w '%{{http_code}} %{{redirect_url}}' {args}")
        status, _, to = out.partition(" ")
        return int(status), to

    def fields(args):
        """The fields of a request as the backend got them, by lowercase name."""
        got = {}
        for name, value in json.loads(curl(args)):
            got.setdefault(name.lower(), []).append(value)
        return got

    # Every spelling that a server may take for the field the auth server writes.
    def faked(name):
        spellings = [name, name.lower(), name.replace("-", "_"), name.replace("-", ".")]
        return " ".join(f"-H '{spelling}: root'" for spelling in spellings)

    machine.wait_for_unit("upstreamer.service")
    for port in [443, 4180, 8000, 9091]:
        machine.wait_for_open_port(port)
    machine.wait_until_succeeds(f"curl -sf --cacert ${tls}/ca.pem {portal}/api/health")

    page = "/fields?a=b&c=d"

    with subtest("Authelia: a page sends the browser to the portal, and a script gets a 401"):
        status, to = answer(f"-H 'Accept: text/html' '{app}{page}'")
        assert status == 302, status
        assert to.startswith(portal), to
        assert parse_qs(urlsplit(to).query)["rd"] == [app + page], to
        status, _ = answer(f"-H 'X-Requested-With: XMLHttpRequest' '{app}{page}'")
        assert status == 401, status

    with subtest("Authelia: a login opens the page, over each protocol"):
        login = {"username": "alice", "password": "wrong", "targetURL": app + page}
        def sign_in():
            return curl(
                f"-c /tmp/authelia -H 'Content-Type: application/json' -d '{json.dumps(login)}'"
                f" {portal}/api/firstfactor"
            )
        assert json.loads(sign_in())["status"] == "KO"
        status, _ = answer(f"-b /tmp/authelia '{app}{page}'")
        assert status in (302, 401), status
        login["password"] = "password"
        assert json.loads(sign_in())["status"] == "OK"
        for flag in ["--http1.1", "--http2", "--http3-only"]:
            got = fields(f"{flag} -b /tmp/authelia {faked('Remote-User')} '{app}{page}'")
            assert got["remote-user"] == ["alice"], got
            assert got["remote-groups"] == ["dev,ops"], got
            assert got["remote-email"] == ["alice@example.test"], got
            assert "root" not in str(got), got

    with subtest("no request says who its user is, on a guarded path or an open one"):
        got = fields(f"{faked('Remote-User')} {app}/open/fields")
        assert "root" not in str(got), got
        got = fields(f"{faked('X-Auth-Request-User')} {app}/open/fields")
        assert "root" not in str(got), got
        for path in ["/fields", "/open/..;/fields", "/open/%2e%2e/fields", "/open/..%2ffields"]:
            status, _ = answer(f"--path-as-is {faked('Remote-User')} '{app}{path}'")
            assert status in (302, 400, 401), f"{path}: {status}"

    with subtest("oauth2-proxy: the sign-in page takes the browser back to the page it asked for"):
        status, to = answer(f"'{web}{page}'")
        assert status == 302, status
        assert to.startswith(f"{web}/oauth2/sign_in?"), to
        back = parse_qs(urlsplit(to).query)["rd"]
        assert back == [page], to
        form = curl(f"'{to}'")
        assert 'name="password"' in form, form
        status, to = answer(
            "-c /tmp/oauth2 --data-urlencode username=alice --data-urlencode password=password"
            f" --data-urlencode 'rd={back[0]}' {web}/oauth2/sign_in"
        )
        assert (status, to) == (302, web + page), f"{status} {to}"
        got = fields(f"-b /tmp/oauth2 {faked('X-Auth-Request-User')} '{web}{page}'")
        assert got["x-auth-request-user"] == ["alice"], got
        assert "root" not in str(got), got

    with subtest("a page is closed while its auth server is down"):
        machine.succeed("systemctl stop authelia-test.service")
        status, _ = answer(f"-b /tmp/authelia '{app}{page}'")
        assert status == 502, status
        status, _ = answer(f"{app}/open/fields")
        assert status == 200, status
  '';
}
