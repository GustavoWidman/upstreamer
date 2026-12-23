#!/bin/sh
# Builds the program with release settings.
#
#   build.sh OUT                              for this machine
#   build.sh OUT x86_64-unknown-linux-musl    a static program for x86-64 Linux
#
# Takes `blood` from PATH or ~/.blood/bin. The Linux build also needs `ld.lld` in PATH and
# BLOOD_MUSL_SYSROOT, a directory with musl's `include` and `lib` for x86-64.
set -eu
if [ $# -lt 1 ] || [ $# -gt 2 ]; then
    sed -n '4,5s/^# *//p' "$0" >&2
    exit 2
fi
out=$1
case $out in /*) ;; *) out=$PWD/$out ;; esac
PATH=$PATH:$HOME/.blood/bin
export BLOOD_MUSL_SYSROOT="${BLOOD_MUSL_SYSROOT:-$HOME/.cache/upstreamer-blood/musl}"
cd "$(dirname "$0")"
python3 upstreamer/embed.py --check
exec blood build upstreamer.main -o "$out" --release --lto full ${2:+--target "$2"}
