{
  services.upstreamer = {
    enable = true;

    metrics = {
      enable = true;
      listen = [ "127.0.0.1:9100" ];
    };

    virtualHosts."blog.example.com".routes = [
      {
        name = "api";
        when.path = "/api/*";
        proxy = "http://127.0.0.1:4000";
      }
      {
        name = "static";
        files.root = "/srv/blog";
      }
    ];
  };
}
