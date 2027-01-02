#!/usr/bin/env bash
# Turns a freshly installed Ubuntu 24.04 server into a bench host. Run it as root, once, on a
# machine that has no other use: it stops every timer and lets any user make namespaces.
#
#     ssh root@HOST 'bash -s' -- NAME < bench/setup-host.sh
#
# NAME becomes the hostname, which picks the CPU layout (bench/harness/topology.py, MACHINES).
# The benchmark then runs as the user `bench`, who gets root's SSH keys.
set -euo pipefail
name=${1:?usage: setup-host.sh NAME}
[ "$(id -u)" = 0 ] || { echo "run it as root" >&2; exit 1; }
export DEBIAN_FRONTEND=noninteractive

hostnamectl set-hostname "$name"
grep -qw "$name" /etc/hosts || echo "127.0.1.1 $name" >> /etc/hosts

# A timer whose file the provider put into /etc cannot be masked.
for timer in $(systemctl list-unit-files --type=timer --no-legend --plain \
  | awk '$2 != "masked" && $1 !~ /@\.timer$/ {print $1}'); do
  systemctl mask --now "$timer" 2> /dev/null || systemctl disable --now "$timer"
done
for unit in unattended-upgrades irqbalance snapd.socket snapd fwupd multipathd.socket multipathd; do
  if systemctl cat "$unit" > /dev/null 2>&1; then systemctl mask --now "$unit"; fi
done

apt-get -qq update
apt-get -qq install -y curl git xz-utils > /dev/null

# The network paths (bench/harness/network.py). Ubuntu ships some of the queueing disciplines
# apart from the kernel.
modules=(veth sch_tbf sch_netem)
modprobe -a "${modules[@]}" 2> /dev/null || apt-get -qq install -y "linux-modules-extra-$(uname -r)" > /dev/null
modprobe -a "${modules[@]}"
printf '%s\n' "${modules[@]}" > /etc/modules-load.d/bench.conf
# The kernel's own 208 KiB would cap the UDP buffers that the load generator and the servers ask
# for, without an error. A virtual link delivers through the receiving CPU's input backlog, and the
# packets an emulated delay releases at once overflow the kernel's own 1,000.
cat > /etc/sysctl.d/90-bench.conf <<'EOF'
kernel.apparmor_restrict_unprivileged_userns = 0
net.core.bpf_jit_enable = 1
net.core.netdev_max_backlog = 65536
net.core.rmem_max = 4194304
net.core.wmem_max = 4194304
EOF
sysctl -q --system

# Every CPU at the performance governor with turbo on, and devices' interrupts on the harness's
# core. An interrupt the kernel manages itself refuses the change and stays with its CPU.
cat > /usr/local/sbin/bench-cpus <<'EOF'
#!/usr/bin/env bash
for f in /sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_governor; do
  if [ -e "$f" ]; then echo performance > "$f"; fi
done
if [ -e /sys/devices/system/cpu/cpufreq/boost ]; then echo 1 > /sys/devices/system/cpu/cpufreq/boost; fi
harness=$(cat /sys/devices/system/cpu/cpu0/topology/thread_siblings_list)
echo 1 > /proc/irq/default_smp_affinity
for f in /proc/irq/[0-9]*/smp_affinity_list; do echo "$harness" > "$f"; done 2> /dev/null
exit 0
EOF
chmod +x /usr/local/sbin/bench-cpus
cat > /etc/systemd/system/bench-cpus.service <<'EOF'
[Unit]
Description=CPU frequency and interrupts of a bench host
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/bench-cpus
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable -q bench-cpus
systemctl restart bench-cpus

# The harness starts every role in a scope of the user's systemd instance, which has to outlive
# the login that started the run.
id bench > /dev/null 2>&1 || useradd -m -s /bin/bash bench
loginctl enable-linger bench
if [ -s /root/.ssh/authorized_keys ]; then
  install -d -m 700 -o bench -g bench /home/bench/.ssh
  install -m 600 -o bench -g bench /root/.ssh/authorized_keys /home/bench/.ssh/authorized_keys
fi

if [ ! -e /nix/var/nix/profiles/default/bin/nix ]; then
  curl -fsSL https://nixos.org/nix/install -o /tmp/install-nix
  sh /tmp/install-nix --daemon --yes < /dev/null
fi
cat > /etc/nix/nix.conf <<'EOF'
build-users-group = nixbld
experimental-features = nix-command flakes
max-jobs = auto
extra-substituters = https://cache.r3dlust.com
extra-trusted-public-keys = cache.r3dlust.com-1:Wdkf9mes2ued0P7C7CL3Jax1b4KPuJwQpM3h4G/Z+yI=
EOF
systemctl restart nix-daemon
# A command given to ssh gets no login shell, so its PATH lacks nix's profile.
ln -sf /nix/var/nix/profiles/default/bin/nix* /usr/local/bin/

echo "$(hostname): $(lscpu | sed -n 's/^Model name: *//p'), $(nproc) CPUs, $(lsb_release -ds), Linux $(uname -r)"
echo "governors: $(cat /sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_governor 2> /dev/null | sort | uniq -c | xargs)"
echo "BPF JIT: $(sysctl -n net.core.bpf_jit_enable); memory cleared on allocation: $(dmesg | grep -o 'heap alloc:[a-z]*' || true)"
lscpu -e=CPU,CORE,CACHE
[ ! -e /var/run/reboot-required ] || echo "a reboot is due"
