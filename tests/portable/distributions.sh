#!/bin/bash
# Runs serve.sh in containers of plain distributions, old and new, all at once: glibc and musl,
# with and without a CA bundle, and one with nothing but a shell. The proxy finds its origin through
# docker's DNS server, so each resolves a name the way its own configuration says.
#
#   distributions.sh <upstreamer> <curl>
set -euo pipefail

images=(
  alpine:3.23
  busybox:1.37
  debian:11
  debian:13
  fedora:43
  rockylinux:9
  ubuntu:20.04
  ubuntu:24.04
)
here=$(cd "$(dirname "$0")" && pwd)
files=(-v "$(realpath "$1"):/upstreamer:ro" -v "$(realpath "$2"):/curl:ro" -v "$here/serve.sh:/serve.sh:ro")
logs=$(mktemp -d)
trap 'rm -rf "$logs"' EXIT

try() {
  local image=$1 network=upstreamer-${1//[:.]/-} status=0
  for _ in 1 2 3; do
    if docker pull --quiet "$image"; then break; fi
    sleep 5
  done
  docker network create "$network"
  timeout 120 docker run --rm --network "$network" --network-alias origin.test "${files[@]}" \
    "$image" sh /serve.sh /upstreamer /curl origin.test || status=$?
  docker network rm "$network"
  return "$status"
}

declare -A running
for image in "${images[@]}"; do
  try "$image" > "$logs/$image" 2>&1 &
  running[$image]=$!
done
failed=0
for image in "${images[@]}"; do
  if wait "${running[$image]}"; then echo "== $image: ok"; else echo "== $image: FAILED"; failed=1; fi
  cat "$logs/$image"
done
exit "$failed"
