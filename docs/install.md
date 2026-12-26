# installing it without nix

every release carries one program for each system, and it needs nothing else on the machine. on linux it is linked statically, so the distribution and its age don't matter. on a mac it wants apple silicon and macos 14.

```sh
# linux, x86_64 or aarch64. on a mac: file=upstreamer-aarch64-darwin
file=upstreamer-$(uname -m)-linux
curl -fL --remote-name-all "https://github.com/GustavoWidman/upstreamer/releases/latest/download/{$file,SHA256SUMS}"

# check it and install it. on a mac: `shasum -a 256 -c` for `sha256sum -c`
grep "$file" SHA256SUMS | sha256sum -c && sudo install -m 755 "$file" /usr/local/bin/upstreamer
```

## using it

```sh
# print a commented config to start from, or see the others
upstreamer example > upstreamer.toml
upstreamer example --list

# validate it: every mistake with its json pointer, its site and step, and its line
upstreamer check --config upstreamer.toml

# serve it, and `kill -HUP` to reload
upstreamer run --config upstreamer.toml

# or reload it and learn whether that worked
upstreamer run --config upstreamer.toml --reload-socket /run/upstreamer.sock
upstreamer reload --reload-socket /run/upstreamer.sock
```

`.toml` is toml and anything else is json. both are one schema, and `upstreamer convert` turns either into the other. [config.md](config.md) lists every key with its default, and [its last part](config.md#commands) every command and exit code.

## as a systemd service

put the config at `/etc/upstreamer/config.toml` and this at `/etc/systemd/system/upstreamer.service`. it runs as a user of its own that may bind ports 80 and 443 and nothing else.

```ini
[Unit]
Description=upstreamer
After=network.target

[Service]
Type=notify-reload
ExecStart=/usr/local/bin/upstreamer run --config /etc/upstreamer/config.toml --reload-socket %t/upstreamer/reload
ExecReload=/usr/local/bin/upstreamer reload --reload-socket %t/upstreamer/reload
Restart=on-failure
DynamicUser=yes
RuntimeDirectory=upstreamer
RuntimeDirectoryMode=0700
StateDirectory=upstreamer
CacheDirectory=upstreamer
CacheDirectoryMode=0700
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
LimitNOFILE=1048576
FileDescriptorStoreMax=4096

[Install]
WantedBy=multi-user.target
```

```sh
# start it, now and at every boot
sudo systemctl enable --now upstreamer

# reload it. this fails when the reload did, and the old config goes on serving
sudo systemctl reload upstreamer
```

certificates it gets by itself are kept in `/var/lib/upstreamer`, and a cache on disk belongs in `/var/cache/upstreamer`. systemd makes both.

systemd older than 253 warns that it doesn't know `notify-reload`, then does all of this anyway.

## upgrading it

an upgrade is that same reload, after installing the new program over the old one:

```sh
sudo install -m 755 "$file" /usr/local/bin/upstreamer
sudo systemctl reload upstreamer
```

no connection is refused and no request fails. [config.md](config.md#upgrading-without-a-restart-linux) says what an upgrade keeps and what it does not. on a mac a reload only reads the config again, so there you restart it.
