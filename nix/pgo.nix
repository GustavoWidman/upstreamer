{
  pkgs,
  craneLib,
  llvm-tools,
  instrumented,
  # What boots the kernel to train on, when it is not the one of this machine
  # (nix/epitaph-machine.nix).
  machine ? null,
  # Every load is this many times smaller, for a machine that is emulated. What counts is how often
  # the parts of the program run beside each other, and not how often in all.
  share ? 1,
}:
let
  inherit (pkgs) lib;
  origin = craneLib.buildPackage {
    pname = "bench-origin";
    version = "0.1.0";
    src = craneLib.cleanCargoSource ../bench/origin;
    strictDeps = true;
    doCheck = false;
  };
  h2load = pkgs.nghttp2.override { enableHttp3 = true; };
  tools = [
    instrumented
    origin
    h2load
    pkgs.curl
    pkgs.python3
  ];
  passthru = { inherit h2load origin; };

  # Leaves the counters in the directory `raw`.
  train = pkgs.writeShellScript "train" ''
    set -euo pipefail
    export LLVM_PROFILE_FILE=$PWD/raw/%m_%p.profraw
    mkdir raw www
    head -c 1024 /dev/zero | tr '\0' a > www/small.html
    head -c 1048576 /dev/zero | tee upload > www/large
    browser='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36'

    tls='"cert": "missing.pem", "key": "missing.key", "redirectHttp": false'
    h2='{ "to": "http://127.0.0.1:18080", "http2": true }'
    cat > upstreamer.json <<EOF
    {
      "version": 1,
      "workers": 2,
      "sites": [
        { "name": "h1", "hosts": ["*"], "listen": ["127.0.0.1:18081"],
          "routes": [{ "proxy": "http://127.0.0.1:18080" }] },
        { "name": "tls", "hosts": ["localhost", "*"], "listen": ["127.0.0.1:18443"],
          "routes": [{ "proxy": "http://127.0.0.1:18080" }], "tls": { $tls, "http3": true } },
        { "name": "static", "hosts": ["localhost", "*"], "listen": ["127.0.0.1:18444"],
          "routes": [{ "files": { "root": "$PWD/www" } }], "tls": { $tls, "http3": false } },
        { "name": "h1-to-h2", "hosts": ["*"], "listen": ["127.0.0.1:18082"],
          "routes": [{ "proxy": $h2 }] },
        { "name": "tls-to-h2", "hosts": ["localhost", "*"], "listen": ["127.0.0.1:18445"],
          "routes": [{ "proxy": $h2 }], "tls": { $tls, "http3": false } },
        { "name": "tls-to-tls", "hosts": ["localhost", "*"], "listen": ["127.0.0.1:18447"],
          "routes": [{ "proxy": { "to": "https://localhost:18443", "tlsSkipVerify": true } }],
          "tls": { $tls, "http3": false } },
        { "name": "logged", "hosts": ["*"], "listen": ["127.0.0.1:18083"],
          "routes": [{ "proxy": "http://127.0.0.1:18080" }], "accessLog": "$PWD/access.log" },
        { "name": "encoded", "hosts": ["localhost", "*"], "listen": ["127.0.0.1:18446"],
          "routes": [{ "encode": ["zstd", "gzip"] }, { "proxy": "http://127.0.0.1:18080" }],
          "tls": { $tls, "http3": false } }
      ],
      "forwards": [
        { "name": "tcp", "listen": ["127.0.0.1:18090"], "to": "127.0.0.1:18080" },
        { "name": "http3", "protocol": "udp", "listen": ["127.0.0.1:18090"], "to": "127.0.0.1:18443" },
        { "name": "udp", "protocol": "udp", "listen": ["127.0.0.1:18091"], "to": "127.0.0.1:18085",
          "timeouts": { "idle": "1s" } }
      ]
    }
    EOF

    bench-origin --listen 127.0.0.1:18080 --udp 127.0.0.1:18085 --threads 2 &
    origin=$!
    upstreamer run --config upstreamer.json &
    proxy=$!
    ready=
    for _ in $(seq 600); do
      if curl -skf -o /dev/null --resolve localhost:18443:127.0.0.1 https://localhost:18443/bytes/2; then
        ready=1
        break
      fi
      sleep 0.1
    done
    [ -n "$ready" ] || { echo "upstreamer did not answer" >&2; exit 1; }

    load() {
      n=$(($1 / ${toString share}))
      shift
      log=$(h2load -t2 -n"$n" "$@")
      echo "$log"
      if ! grep -Eq "^requests: $n total, .* $n succeeded, 0 failed, 0 errored, 0 timeout" <<< "$log" ||
        ! grep -Eq "^status codes: $n 2xx, 0 3xx, 0 4xx, 0 5xx" <<< "$log"; then
        echo "training load failed: h2load -n$n $*" >&2
        exit 1
      fi
    }
    load 200000 -c64 --h1 http://127.0.0.1:18081/bytes/1024
    load 200000 -c64 --h1 --sni=localhost https://127.0.0.1:18443/bytes/1024
    load 12000 -c16 --h1 --sni=localhost -H 'Connection: close' https://127.0.0.1:18443/bytes/1024
    load 5000 -c16 --h1 --sni=localhost https://127.0.0.1:18443/bytes/1048576
    load 4500 -c16 --h1 --sni=localhost -d upload https://127.0.0.1:18443/bytes/2
    load 300000 -c16 -m8 --sni=localhost https://127.0.0.1:18443/bytes/1024
    load 1300000 -c16 -m8 --sni=localhost https://127.0.0.1:18444/small.html
    load 40000 -c16 -m16 --sni=localhost https://127.0.0.1:18443/bytes/{4096,20000,65536}
    load 5000 -c16 --h1 --sni=localhost https://127.0.0.1:18444/large
    load 160000 -c16 -m8 --sni=localhost --alpn-list=h3 https://127.0.0.1:18443/bytes/1024
    load 5000 -c16 --sni=localhost --alpn-list=h3 https://127.0.0.1:18443/bytes/1048576
    load 20000 -c16 -m16 --sni=localhost --alpn-list=h3 https://127.0.0.1:18443/bytes/{4096,20000,65536}

    # The same proxy with HTTP/2 to the origin, as services that speak gRPC are reached.
    load 100000 -c64 --h1 http://127.0.0.1:18082/bytes/1024
    load 200000 -c16 -m8 --sni=localhost https://127.0.0.1:18445/bytes/1024
    load 2500 -c16 --h1 --sni=localhost https://127.0.0.1:18445/bytes/1048576
    load 2500 -c16 --h1 --sni=localhost -d upload https://127.0.0.1:18445/bytes/2

    # And with TLS to the origin.
    load 50000 -c64 --h1 --sni=localhost https://127.0.0.1:18447/bytes/1024
    load 2500 -c16 --h1 --sni=localhost https://127.0.0.1:18447/bytes/1048576

    # A line in the access log for every request.
    load 100000 -c64 --h1 -H "user-agent: $browser" -H 'referer: https://localhost/index.html' \
      http://127.0.0.1:18083/bytes/1024

    # Pages compressed on the way. They are few: a page goes through the loops of the compressor
    # tens of thousands of times, and next to many of them a request would count as rare.
    load 300 -c16 --h1 --sni=localhost -H 'accept-encoding: gzip' https://127.0.0.1:18446/page/0/65536
    load 300 -c4 -m4 --sni=localhost -H 'accept-encoding: gzip' https://127.0.0.1:18446/page/0/16384
    load 100 -c4 --h1 --sni=localhost -H 'accept-encoding: gzip' https://127.0.0.1:18446/page/0/262144
    load 300 -c16 --h1 --sni=localhost -H 'accept-encoding: zstd' https://127.0.0.1:18446/page/0/65536

    # WebSockets: each sends a message and waits until it comes back.
    python3 ${./pgo-websockets.py} ${toString (1000 / share)} 18081 18443

    # Forwards, which carry HTTP like any other bytes. The one for UDP leads to the HTTP/3 site.
    load 60000 -c64 --h1 -H 'Connection: close' http://127.0.0.1:18090/bytes/1024
    load 200000 -c64 --h1 http://127.0.0.1:18090/bytes/1024
    load 5000 -c16 --h1 http://127.0.0.1:18090/bytes/1048576
    load 5000 -c16 --h1 -d upload http://127.0.0.1:18090/bytes/2
    load 100000 -c16 -m8 --sni=localhost --alpn-list=h3 https://127.0.0.1:18090/bytes/1024
    load 2500 -c16 --sni=localhost --alpn-list=h3 https://127.0.0.1:18090/bytes/1048576

    # Datagrams: one at a time from one client and from many, in runs, in long answers to a short
    # question, and from clients that ask only once.
    datagrams() {
      log=$(bench-forward "$@" --to 127.0.0.1:18091 --threads 2)
      echo "$log"
      if ! grep -Eq '"answered":[0-9]{3,},.*"wrong":0,' <<< "$log"; then
        echo "training load failed: bench-forward $*" >&2
        exit 1
      fi
    }
    datagrams rounds --duration 2 --clients 1
    datagrams rounds --duration 3 --clients 64
    datagrams rounds --duration 2 --clients 16 --messages 16
    datagrams rounds --duration 2 --clients 8 --messages 16 --bytes 1400
    datagrams rounds --duration 2 --clients 8 --answers 45 --answer-bytes 1400
    datagrams arrivals --duration 4 --rate 4000

    # Browsers: a connection for a few requests, each with the header fields a browser sends.
    # The connections open over some seconds: h2load would open all of them at once.
    browse() {
      load 36000 -c${toString (12000 / share)} -r${toString (300 / share)} --rate-period=100ms --sni=localhost \
        -H 'sec-ch-ua: "Chromium";v="146", "Not)A;Brand";v="24", "Google Chrome";v="146"' \
        -H 'sec-ch-ua-mobile: ?0' \
        -H 'sec-ch-ua-platform: "Windows"' \
        -H "user-agent: $browser" \
        -H 'accept: image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8' \
        -H 'sec-fetch-site: same-origin' \
        -H 'sec-fetch-mode: no-cors' \
        -H 'sec-fetch-dest: image' \
        -H 'referer: https://localhost/articles/2026/12/index.html' \
        -H 'accept-encoding: gzip, deflate, br, zstd' \
        -H 'accept-language: en-US,en;q=0.9' \
        -H 'cookie: session=8f14e45fceea167a5a36dedd4bea2543; theme=dark; consent=2026-12-01T09:30:00Z' \
        "$@" \
        https://127.0.0.1:18443/bytes/2048 \
        https://127.0.0.1:18443/bytes/12288 \
        https://127.0.0.1:18443/bytes/65536
    }
    browse --h1
    browse
    browse --alpn-list=h3

    kill -TERM $proxy
    wait $proxy
    kill $origin
  '';
  merge = "${llvm-tools}/lib/rustlib/${pkgs.stdenv.hostPlatform.rust.rustcTarget}/bin/llvm-profdata merge -o $out raw/*.profraw";

  init = pkgs.writeScript "init" ''
    #!${pkgs.runtimeShell}
    export PATH=${
      lib.makeBinPath (
        tools
        ++ [
          pkgs.busybox
          pkgs.coreutils
          pkgs.gnugrep
        ]
      )
    }
    mount -t devtmpfs dev /dev
    exec < /dev/console > /dev/console 2>&1
    mount -t proc proc /proc
    mount -t tmpfs tmp /tmp
    ip link set lo up
    ulimit -n 65536
    cd /tmp
    ${train} && tar -cf /dev/vdb raw && sync && echo "trained"
    poweroff -f
  '';
in
if machine == null then
  pkgs.runCommand "upstreamer.profdata"
    {
      inherit passthru;
      nativeBuildInputs = tools;
    }
    ''
      ${train}
      ${merge}
    ''
else
  pkgs.runCommand "upstreamer.profdata"
    {
      inherit passthru;
      requiredSystemFeatures = lib.optional pkgs.stdenv.hostPlatform.isx86_64 "kvm";
      nativeBuildInputs = [ machine ];
      closure = pkgs.closureInfo { rootPaths = [ init ]; };
    }
    ''
      mkdir -p root/{dev,etc,proc,tmp,nix/store}
      xargs cp -a -t root/nix/store < $closure/store-paths
      cp ${init} root/init
      echo "127.0.0.1 localhost" > root/etc/hosts
      truncate -s 256M raw.tar
      timeout 3600 epitaph-machine root -smp 4 -m 6144 \
        -drive if=virtio,format=raw,file=raw.tar | tee console
      grep -q "^trained" console
      grep -q "connections use the kernel's queues" console
      tar -xf raw.tar
      ${merge}
    ''
