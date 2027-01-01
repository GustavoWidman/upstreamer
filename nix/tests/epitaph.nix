{
  pkgs,
  lib,
  package,
  machine,
}:
let
  config = {
    version = 1;
    sites = [
      {
        name = "origin";
        hosts = [ "*" ];
        listen = [ "127.0.0.1:8000" ];
        routes = [ { files.root = "/www"; } ];
      }
      {
        name = "http";
        hosts = [ "*" ];
        listen = [ "0.0.0.0:8080" ];
        routes = [ { proxy = "http://127.0.0.1:8000"; } ];
      }
      {
        name = "https";
        hosts = [ "localhost" ];
        listen = [ "0.0.0.0:8443" ];
        tls = {
          cert = "missing.pem";
          key = "missing.key";
          redirectHttp = false;
          http3 = true;
        };
        routes = [ { proxy = "http://127.0.0.1:8000"; } ];
      }
    ];
    forwards = [
      {
        name = "tcp";
        listen = [ "0.0.0.0:8090" ];
        to = "127.0.0.1:8000";
      }
      {
        name = "udp";
        protocol = "udp";
        listen = [ "0.0.0.0:8091" ];
        to = "127.0.0.1:8443";
      }
    ];
  };
  # The address is the one that QEMU's user network forwards connections to.
  init = pkgs.writeScript "init" ''
    #!/bin/sh
    mount -t devtmpfs dev /dev
    exec < /dev/console > /dev/console 2>&1
    mount -t proc proc /proc
    ip link set lo up
    ip address add 10.0.2.15/24 dev eth0
    ip link set eth0 up
    exec upstreamer run --config /upstreamer.json
  '';
in
pkgs.runCommand "upstreamer-epitaph-smoke"
  {
    requiredSystemFeatures = [ "kvm" ];
    nativeBuildInputs = [
      machine
      # Without the development files, whose h2load speaks no HTTP/3.
      (lib.getBin pkgs.curl)
      (pkgs.nghttp2.override { enableHttp3 = true; })
    ];
  }
  ''
    mkdir -p root/{bin,dev,etc,proc,tmp,www}
    cp ${pkgs.pkgsStatic.busybox}/bin/busybox root/bin/
    for tool in sh mount ip; do ln -s busybox root/bin/$tool; done
    cp ${lib.getExe package} root/bin/upstreamer
    cp ${pkgs.writeText "upstreamer.json" (builtins.toJSON config)} root/upstreamer.json
    cp ${init} root/init
    for size in 1024 65536 8388608; do
      head -c $size /dev/urandom > root/www/$size
    done

    touch console
    epitaph-machine root -smp 2 -m 1024 \
      -netdev user,id=net,hostfwd=tcp:127.0.0.1:8080-:8080,hostfwd=tcp:127.0.0.1:8443-:8443,hostfwd=tcp:127.0.0.1:8090-:8090,hostfwd=udp:127.0.0.1:8091-:8091 \
      -device virtio-net-pci,netdev=net > console &
    qemu=$!
    trap 'kill $qemu || true' EXIT
    fail() {
      cat console
      echo "$*" >&2
      exit 1
    }

    for try in $(seq 60); do
      curl -sf -o /dev/null --max-time 2 http://127.0.0.1:8080/1024 && break
      kill -0 $qemu || fail "the machine is off"
      [ $try != 60 ] || fail "no answer after a minute"
      sleep 1
    done
    grep -q "connections use the kernel's queues" console || fail "the connections are not on queues"

    for size in 1024 65536 8388608; do
      curl -sf --http1.1 -o body http://127.0.0.1:8080/$size && cmp body root/www/$size ||
        fail "a wrong answer of $size bytes over HTTP/1.1"
      curl -skf --http2 -o body https://localhost:8443/$size && cmp body root/www/$size ||
        fail "a wrong answer of $size bytes over HTTP/2"
      curl -sf --http1.1 -o body http://127.0.0.1:8090/$size && cmp body root/www/$size ||
        fail "a wrong answer of $size bytes through a TCP forward"
    done

    # load N ARGS...: N requests, every one answered 2xx. The connections open one by one, as QEMU
    # queues a single one: the host's kernel drops the others and doubles its wait at each new try.
    load() {
      n=$1
      shift
      timeout 60 h2load -r1 --rate-period=10ms -n"$n" "$@" | tee load || fail "h2load -n$n $* did not end"
      grep -Eq "^requests: $n total, .* $n succeeded, 0 failed, 0 errored, 0 timeout" load ||
        fail "h2load -n$n $*: not every request was answered"
    }
    load 20000 -c32 --h1 http://127.0.0.1:8080/1024
    load 2000 -c16 --h1 http://127.0.0.1:8080/65536
    load 50 -c4 --h1 http://127.0.0.1:8080/8388608
    load 10000 -c16 -m8 https://localhost:8443/1024
    load 20000 -c32 --h1 http://127.0.0.1:8090/1024
    load 50 -c4 --h1 http://127.0.0.1:8090/8388608
    # The forward for UDP leads to the HTTP/3 site.
    h3() { load "$@" --sni=localhost -H ':authority: localhost' --alpn-list=h3; }
    h3 10000 -c8 -m4 https://127.0.0.1:8091/1024
    h3 20 -c2 https://127.0.0.1:8091/8388608
    ! grep -i panic console || fail "the kernel or upstreamer panicked"
    cp console $out
  ''
