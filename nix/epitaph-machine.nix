# A program that boots the release of Epitaph that the flake takes, for what only its kernel has:
#
#   epitaph-machine ROOT QEMU-ARGUMENTS...
#
# The directory ROOT is the initramfs, and the serial console is standard output. It leaves its files
# in the working directory.
{ pkgs, epitaph }:
let
  inherit (pkgs) lib;
  inherit ((lib.importTOML "${epitaph}/Cargo.toml").workspace.package) version;
  arch = pkgs.stdenv.hostPlatform.parsed.cpu.name;
  qemu = pkgs.qemu_test;
  board =
    {
      x86_64 = {
        hash = "sha256-12caZO8ZqQrdD3fr0ZmVqc+/Cr7py/FkDdS9vYLdKCE=";
        loader = "BOOTX64.EFI";
        code = "${pkgs.OVMF.fd}/FV/OVMF_CODE.fd";
        vars = "${pkgs.OVMF.fd}/FV/OVMF_VARS.fd";
        arguments = "-machine q35 -accel kvm -cpu host";
      };
      # Emulated, as GitHub's runners have no KVM on ARM. Under emulation nixpkgs' own build of the
      # firmware never hears its timer, and QEMU's does.
      aarch64 = {
        hash = "sha256-X7GswvXyq24Of1TOBjlvm7hSKI4geLNC/m6SlXKIWuM=";
        loader = "BOOTAA64.EFI";
        code = "${qemu}/share/qemu/edk2-aarch64-code.fd";
        vars = "${qemu}/share/qemu/edk2-arm-vars.fd";
        arguments = "-machine virt,gic-version=3 -accel tcg,thread=multi -cpu neoverse-n1";
      };
    }
    .${arch};
  # The name has the version, so a new release is not taken for the one whose hash is still here.
  release = pkgs.fetchurl {
    name = "epitaph-${version}-${arch}.tar.gz";
    url = "https://github.com/GustavoWidman/epitaph-os/releases/download/v${version}/epitaph-${arch}.tar.gz";
    inherit (board) hash;
  };
in
pkgs.writeShellScriptBin "epitaph-machine" ''
  set -euo pipefail
  export PATH=${
    lib.makeBinPath [
      pkgs.cpio
      qemu
    ]
  }:$PATH
  root=$1
  shift
  mkdir -p kernel esp/EFI/{BOOT,epitaph}
  tar -xzf ${release} -C kernel
  cp kernel/loader.efi esp/EFI/BOOT/${board.loader}
  cp kernel/kernel.elf esp/EFI/epitaph/kernel-${arch}.elf
  (cd "$root" && find . | cpio --quiet -o -H newc -R +0:+0) > esp/EFI/epitaph/initramfs-${arch}.cpio
  cp ${board.vars} vars.fd
  chmod u+w vars.fd
  exec qemu-system-${arch} ${board.arguments} \
    -drive if=pflash,format=raw,readonly=on,file=${board.code} \
    -drive if=pflash,format=raw,file=vars.fd \
    -drive if=virtio,format=raw,file=fat:rw:esp \
    -display none -vga none -serial stdio -no-reboot "$@" < /dev/null
''
