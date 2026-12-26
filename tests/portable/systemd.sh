#!/bin/bash
# Installs a release's binary as docs/install.md says to and runs it with that page's unit, on a
# system with systemd: it starts, is enabled for the next boot, reloads, upgrades by a reload and
# restarts, and answers after each. It needs root, installs in the page's places and leaves
# nothing there.
#
#   systemd.sh <upstreamer>
set -euo pipefail

program=$1
page=$(dirname "$0")/../../docs/install.md
unit=/etc/systemd/system/upstreamer.service
installed=/usr/local/bin/upstreamer

for path in "$installed" "$unit" /etc/upstreamer; do
  [[ ! -e $path ]] || { echo "$path exists already" >&2; exit 1; }
done
clean() {
  status=$?
  (( status == 0 )) || { systemctl status upstreamer; journalctl -u upstreamer -n 50; } >&2 || true
  systemctl disable --now upstreamer 2> /dev/null || true
  rm -rf "$installed" "$unit" /etc/upstreamer
  systemctl daemon-reload
  exit "$status"
}
trap clean EXIT

install -m 755 "$program" "$installed"
# The one ini block of the page is the unit.
# shellcheck disable=SC2016 # code fences, not a command
sed -n '/^```ini$/,/^```$/{/^```/!p}' "$page" > "$unit"
systemd-analyze verify "$unit"

config() {
  cat > /etc/upstreamer/config.toml <<TOML
version = 1
[[sites]]
name = "app"
hosts = ["*"]
routes = [{ respond.body = "$1" }]
TOML
}
answers() {
  local got
  got=$(curl -sS --max-time 5 http://127.0.0.1/) && [[ $got == "$1" ]] ||
    { echo "answered '$got', not '$1'" >&2; exit 1; }
}
main() { systemctl show -P MainPID upstreamer; }

mkdir -p /etc/upstreamer
config first
systemctl daemon-reload
systemctl enable --now upstreamer
answers first
wants=$(systemctl show -P WantedBy upstreamer)
[[ $wants == multi-user.target ]] || { echo "no boot starts it: wanted by '$wants'" >&2; exit 1; }
user=$(ps -o user= -p "$(main)")
[[ $user != root ]] || { echo "it runs as root" >&2; exit 1; }
echo "ok: started on port 80 as $user, and at every boot"

before=$(main)
config second
systemctl reload upstreamer
answers second
[[ $(main) == "$before" ]] || { echo "a reload replaced the process" >&2; exit 1; }
echo 'nonsense' > /etc/upstreamer/config.toml
if systemctl reload upstreamer 2> /dev/null; then echo "a broken config reloaded" >&2; exit 1; fi
answers second
echo "ok: reloaded, and kept serving through a reload that failed"

# The same program with a byte more is another file, as a new release's is.
next=$(mktemp)
{ cat "$program"; printf x; } > "$next"
config third
install -m 755 "$next" "$installed"
rm "$next"
systemctl reload upstreamer
answers third
[[ $(main) != "$before" ]] || { echo "the reload did not start the new program" >&2; exit 1; }
[[ $(sha256sum < "/proc/$(main)/exe") == "$(sha256sum < "$installed")" ]]
echo "ok: a reload handed over from $before to $(main), the new program"

systemctl restart upstreamer
answers third
echo "ok: restarted"
