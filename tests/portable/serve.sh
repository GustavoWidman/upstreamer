#!/bin/sh
# Runs a release's binary on a system without nix: `check`, then `run` with HTTP/1.1, HTTP/2 and
# HTTP/3 over TLS, a reload by signal and one by command, and on Linux an upgrade to another
# program file, with requests on the way through all of them.
#
#   serve.sh <upstreamer> <curl> [<name of this host>]
#
# It needs a POSIX shell and the curl given, which speaks HTTP/3; the system's own seldom does.
# The proxy reaches its origin, a second upstreamer that serves files, by <name>, so the system's
# way of looking a name up is part of the test: `localhost` unless another is given.
set -eu

program=$1 curl=$2 name=${3:-localhost}
dir=$(mktemp -d)
bin=$dir/bin/upstreamer
mkdir "$dir/bin" "$dir/www"
cp "$program" "$bin"
chmod 755 "$bin"

# A process an upgrade started is no child of this shell, and is known by its reload socket.
stop() {
  status=$?
  trap - EXIT
  [ "$status" = 0 ] || cat "$dir"/*.log >&2 2>/dev/null || true
  touch "$dir/stop"
  # shellcheck disable=SC2086 # those that were started
  kill ${origin:-} ${proxy:-} ${successor:-} 2>/dev/null || true
  wait
  rm -rf "$dir"
  exit "$status"
}
trap stop EXIT
trap 'exit 1' INT TERM
fail() {
  echo "FAILED: $*" >&2
  exit 1
}
# until_ok <seconds> <command...>
until_ok() {
  tries=$(($1 * 10))
  shift
  while ! "$@" 2>/dev/null; do
    tries=$((tries - 1))
    [ "$tries" -gt 0 ] || return 1
    sleep 0.1
  done
}

config() {
  cat > "$dir/upstreamer.toml.next" <<TOML
version = 1
workers = 2
listen.http = ["127.0.0.1:18080"]
listen.https = ["127.0.0.1:18443"]
timeouts.shutdown = "2s"

[[sites]]
name = "app"
hosts = ["app.test"]
# Neither file exists, so the site gets a self-signed certificate.
tls = { cert = "$dir/cert.pem", key = "$dir/key.pem" }
headers = { X-Config = "$1" }
routes = [{ proxy = "http://$name:18081" }]
TOML
  mv "$dir/upstreamer.toml.next" "$dir/upstreamer.toml"
}
cat > "$dir/origin.toml" <<TOML
version = 1
workers = 1
listen.http = ["0.0.0.0:18081"]

[[sites]]
name = "origin"
hosts = ["*"]
routes = [{ files.root = "$dir/www" }]
TOML
echo "served by the origin" > "$dir/www/index.html"

# get <option for the protocol>: the body, the protocol's version and the x-config header.
get() {
  "$curl" -sSk --max-time 10 "$1" --resolve app.test:18443:127.0.0.1 \
    -w '%{http_version} %header{x-config}' https://app.test:18443/
}
answers() {
  [ "$(get "$1")" = "served by the origin
$2 $3" ]
}
# serves <x-config>: all three protocols answer, from the config that sets it.
serves() {
  answers --http1.1 1.1 "$1" || fail "HTTP/1.1: $(get --http1.1 2>&1)"
  answers --http2 2 "$1" || fail "HTTP/2: $(get --http2 2>&1)"
  until_ok 10 answers --http3-only 3 "$1" || fail "HTTP/3: $(get --http3-only 2>&1)"
}

"$bin" example > "$dir/example.toml"
"$bin" check "$dir/example.toml"
config first
"$bin" check "$dir/upstreamer.toml"
sed 's/hosts/hots/' "$dir/upstreamer.toml" > "$dir/broken.toml"
if "$bin" check "$dir/broken.toml" 2> /dev/null; then fail "check took a misspelt key"; fi
echo "ok: check"

"$bin" run "$dir/origin.toml" 2> "$dir/origin.log" &
origin=$!
"$bin" run "$dir/upstreamer.toml" --reload-socket "$dir/reload" 2> "$dir/proxy.log" &
proxy=$!
until_ok 10 answers --http1.1 1.1 first || fail "no answer: $(get --http1.1 2>&1)"
serves first
echo "ok: HTTP/1.1, HTTP/2 and HTTP/3 over TLS, to an origin at $name"

# One new connection after another until the end: none may fail.
(
  n=0
  while [ ! -e "$dir/stop" ]; do
    got=$(get --http1.1 2>&1) || true
    case $got in
      "served by the origin"*) n=$((n + 1)) ;;
      *) echo "$got" >> "$dir/failures" ;;
    esac
    echo "$n" > "$dir/served"
  done
) &
load=$!

config second
kill -HUP "$proxy"
until_ok 10 answers --http1.1 1.1 second || fail "SIGHUP did not reload"
serves second
config third
"$bin" reload --reload-socket "$dir/reload"
serves third
kill -0 "$proxy" || fail "a reload replaced the process"
echo "ok: reload by SIGHUP and by command"

if [ "$(uname -s)" = Linux ]; then
  # The same program with a byte more is another file, as a new release's is.
  cp "$program" "$bin.next"
  printf x >> "$bin.next"
  chmod 755 "$bin.next"
  mv "$bin.next" "$bin"
  config fourth
  kill -HUP "$proxy"
  until_ok 40 answers --http1.1 1.1 fourth || fail "SIGHUP did not start the new program"
  for exe in /proc/[0-9]*/exe; do
    pid=${exe#/proc/} pid=${pid%/exe}
    if [ "$(readlink "$exe" 2>/dev/null)" = "$bin" ] &&
      tr '\0' ' ' < "/proc/$pid/cmdline" | grep -q -- --reload-socket; then
      successor=$pid
    fi
  done
  [ -n "${successor:-}" ] && [ "$successor" != "$proxy" ] || fail "no process runs the new program"
  gone() { ! kill -0 "$proxy"; }
  until_ok 20 gone || fail "the old process $proxy is still there"
  serves fourth
  echo "ok: process $proxy handed over to $successor, which runs the new program"
fi

touch "$dir/stop"
wait "$load"
[ ! -e "$dir/failures" ] || fail "requests failed meanwhile: $(cat "$dir/failures")"
echo "ok: $(cat "$dir/served") requests on the way, none failed"
