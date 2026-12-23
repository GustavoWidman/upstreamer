# The Epitaph build on Epitaph's kernel: a released kernel boots in QEMU with an initramfs that
# holds little more than upstreamer, which proxies to files that it serves itself. The load comes
# from outside, over the virtual network card. The machine is no NixOS, so this is no NixOS test:
# it checks that the connections are on the kernel's queues and that every answer is right.
#
# The kernel is that of the release that the epitaph input names, as its release page has it. With
# another release the hash below changes, which its `epitaph-x86_64.tar.gz.sha256` gives.
{
  pkgs,
  lib,
  package,
  epitaph,
}:
let
  inherit ((lib.importTOML "${epitaph}/Cargo.toml").workspace.package) version;
  # Named after the version, so that a new one is not taken for the last, whose hash is still here.
  release = pkgs.fetchurl {
    name = "epitaph-${version}-x86_64.tar.gz";
    url = "https://github.com/GustavoWidman/epitaph-os/releases/download/v${version}/epitaph-x86_64.tar.gz";
    hash = "sha256-z+OaKF99EW2LYbwEK4G84vD5ilyzU2E5pL4ecVeacAM=";
  };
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
        # No such certificate: the site serves one that upstreamer signs itself.
        name = "https";
        hosts = [ "localhost" ];
        listen = [ "0.0.0.0:8443" ];
        tls = {
          cert = "missing.pem";
          key = "missing.key";
          redirectHttp = false;
          http3 = false;
        };
        routes = [ { proxy = "http://127.0.0.1:8000"; } ];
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
      pkgs.cpio
      pkgs.curl
      pkgs.nghttp2
      pkgs.qemu_test
    ];
  }
  ''
    mkdir -p root/{bin,dev,etc,proc,tmp,www} esp/EFI/{BOOT,epitaph}
    cp ${pkgs.pkgsStatic.busybox}/bin/busybox root/bin/
    for tool in sh mount ip; do ln -s busybox root/bin/$tool; done
    cp ${lib.getExe package} root/bin/upstreamer
    cp ${pkgs.writeText "upstreamer.json" (builtins.toJSON config)} root/upstreamer.json
    cp ${init} root/init
    for size in 1024 65536 8388608; do
      head -c $size /dev/urandom > root/www/$size
    done
    mkdir kernel
    tar -xzf ${release} -C kernel
    cp kernel/loader.efi esp/EFI/BOOT/BOOTX64.EFI
    cp kernel/kernel.elf esp/EFI/epitaph/kernel-x86_64.elf
    (cd root && find . | cpio --quiet -o -H newc -R +0:+0) > esp/EFI/epitaph/initramfs-x86_64.cpio
    cp ${pkgs.OVMF.fd}/FV/OVMF_VARS.fd vars.fd
    chmod u+w vars.fd

    touch console
    qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp 2 -m 1024 -display none -vga none \
      -drive if=pflash,format=raw,readonly=on,file=${pkgs.OVMF.fd}/FV/OVMF_CODE.fd \
      -drive if=pflash,format=raw,file=vars.fd \
      -drive if=virtio,format=raw,file=fat:rw:esp \
      -netdev user,id=net,hostfwd=tcp:127.0.0.1:8080-:8080,hostfwd=tcp:127.0.0.1:8443-:8443 \
      -device virtio-net-pci,netdev=net \
      -serial file:console -no-reboot &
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
    grep -q "connections use queues of the kernel" console || fail "the connections are not on queues"

    for size in 1024 65536 8388608; do
      curl -sf --http1.1 -o body http://127.0.0.1:8080/$size && cmp body root/www/$size ||
        fail "a wrong answer of $size bytes over HTTP/1.1"
      curl -skf --http2 -o body https://localhost:8443/$size && cmp body root/www/$size ||
        fail "a wrong answer of $size bytes over HTTP/2"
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
    ! grep -i panic console || fail "the kernel or upstreamer panicked"
    cp console $out
  ''
