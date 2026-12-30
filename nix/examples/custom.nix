{
  imports = [ ./app-module.nix ];

  services.example-app = {
    enable = true;
    virtualHost = "localhost";
  };

  services.upstreamer = {
    settings = {
      timeouts = {
        shutdown = "30s";
        keepAlive = "120s";
      };
      limits.maxHeadBytes = 65536;
    };

    virtualHosts = {
      localhost = {
        tls.enable = false;
        listen = [ { port = 8080; } ];
      };

      "node.tailnet.ts.net" = {
        tls = {
          certFile = "/var/lib/tailscale/certs/node.tailnet.ts.net.crt";
          keyFile = "/var/lib/tailscale/certs/node.tailnet.ts.net.key";
        };
        http3 = false;
        proxy = "http://127.0.0.1:59553";
      };

      "*.preview.example.com" = {
        tls = {
          acmeCert = "preview.example.com";
          hsts = {
            maxAge = 63072000;
            includeSubDomains = true;
          };
        };
        proxy = "http://127.0.0.1:4000";
      };

      "admin.example.com" = {
        tls.hsts = true;
        listen = [ { port = 8443; } ];
        proxy = "http://127.0.0.1:9000";
      };
    };
  };
}
