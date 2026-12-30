{
  imports = [ ./portfolio-module.nix ];

  services.portfolio = {
    enable = true;
    package = {
      type = "derivation";
      name = "portfolio";
      outPath = "@portfolio@";
    };
    domains = [
      "example.org"
      "www.example.org"
    ];
    blogDomains = [ "blog.example.org" ];
  };
  services.upstreamer.virtualHosts."www.example.org".tls.acmeCert = "example.org";
  services.upstreamer.virtualHosts."blog.example.org".tls.acmeCert = "example.org";

  users.groups.dns-certs = { };
  security.acme.certs."dns.example.net".group = "dns-certs";
  services.upstreamer.virtualHosts."dns.example.net".proxy = {
    to = "https://127.0.0.1:3443";
    tlsSkipVerify = true;
    headers = {
      X-Real-IP = "{remote_host}";
      X-Original-IP = "{remote_host}";
      CF-Connecting-IP = "{remote_host}";
    };
  };

  services.upstreamer.virtualHosts."admin.example.net".proxy = {
    to = "http://127.0.0.1:59553";
    headers = {
      X-Real-IP = "{remote_host}";
      X-Original-IP = "{remote_host}";
      CF-Connecting-IP = "{remote_host}";
    };
  };

  services.upstreamer.virtualHosts."relay.example.net".proxy = {
    to = "http://127.0.0.1:48822";
    timeouts.tunnelIdle = "1h";
  };

  services.upstreamer.virtualHosts."play.example.net".routes = [
    {
      when.path = "/daemon/*";
      routes = [
        { stripPrefix = "/daemon"; }
        { proxy = "http://127.0.0.1:52930"; }
      ];
    }
    { proxy = "http://127.0.0.1:27613"; }
  ];

  services.upstreamer.virtualHosts."files.example.net".proxy = "http://127.0.0.1:46971";

  users.groups.mail-certs = { };
  security.acme.certs."mail.example.net".group = "mail-certs";
  services.upstreamer.virtualHosts."mail.example.net" = {
    headers = {
      X-Content-Type-Options = "nosniff";
      X-Frame-Options = "SAMEORIGIN";
      Referrer-Policy = "same-origin";
    };
    proxy = "http://127.0.0.1:37993";
  };
}
