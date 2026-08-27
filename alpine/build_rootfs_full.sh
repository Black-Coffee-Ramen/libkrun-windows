#!/bin/bash
set -e

# apk.static needs to chroot() into the target root to run package
# post-install/trigger scripts (step [1b] below); without real root that
# fails with "chroot: Operation not permitted" and the transaction reports
# extra spurious errors on top of the benign busybox-trigger "2 errors"
# quirk (see [1b]'s comment). Run this script itself as root:
#   wsl -d Ubuntu -u root -- bash build_rootfs_full.sh
if [ "$(id -u)" -ne 0 ]; then
  echo "This script must run as root (apk --root chroots for package scripts)." >&2
  echo "Re-run as: wsl -d Ubuntu -u root -- bash $0" >&2
  exit 1
fi

ALPINE_WIN=/mnt/c/Users/athiy/Downloads/libkrun-windows/alpine
WORK=/tmp/rootfs_work
rm -rf "$WORK"
mkdir -p "$WORK/rootfs"

echo "### [1] Copying minirootfs_extracted into WSL-local storage (real Unix perms/symlinks) ###"
cp -a "$ALPINE_WIN/minirootfs_extracted/." "$WORK/rootfs/"

echo "### [1b] Installing bash + curl (needed by the Claude Code installer) ###"
# The Claude Code installer (https://claude.ai/install.sh) has a #!/bin/bash
# shebang and uses bash-only syntax ([[ ]], BASH_REMATCH, ${VAR:+...}), so
# busybox ash can't run it -- bash is a real, separate requirement, not
# just "any POSIX sh". curl isn't strictly required (the installer falls
# back to wget, already present in this rootfs), but it's what the
# documented `curl -fsSL https://claude.ai/install.sh | bash` command
# expects, so it's added for parity with that exact command.
#
# Installed via apk.static (a static apk-tools binary, so it runs on the
# WSL host regardless of the host's own libc) targeting the rootfs
# directory directly with --root, rather than booting the guest -- this
# is the standard way to build an Alpine rootfs from a non-Alpine host.
#
# "N errors" in the output here is a pre-existing, content-independent
# quirk of this minirootfs's busybox trigger script: it reproduces
# identically installing *any* package (even on a stock WSL Ubuntu host
# with nothing guest/VM-related involved), always with exit code 0, and
# apk audit --system afterward shows zero discrepancies -- not a real
# failure, so it isn't treated as one here.
chmod +x "$ALPINE_WIN/apk.static"
"$ALPINE_WIN/apk.static" --root "$WORK/rootfs" --update-cache add bash curl || true
echo "--- bash/curl now present ---"
ls -la "$WORK/rootfs/bin/bash" "$WORK/rootfs/usr/bin/curl"

echo "### [1c] /etc/profile.d/claude-code.sh: put the Claude Code installer's bin dir on PATH ###"
# claude.ai/install.sh (run manually after boot, not part of this build)
# places the `claude` binary under $HOME/.local/bin -- for root, /root/.local/bin.
# /etc/profile is sourced by every login shell (confirmed: root's shell is
# /bin/sh via /etc/passwd, and getty/login exec it as a login shell, "-sh"),
# and itself sources every /etc/profile.d/*.sh, which is the standard place
# to extend PATH rather than hand-editing /etc/profile directly.
cat > "$WORK/rootfs/etc/profile.d/claude-code.sh" <<'EOF'
export PATH="$HOME/.local/bin:$PATH"
EOF

echo "### [2] Downloading + extracting modloop-virt (reuse if already done this session, else fetch) ###"
if [ ! -f "$WORK/modloop-virt" ]; then
  curl -sL -o "$WORK/modloop-virt" "https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/x86_64/netboot/modloop-virt"
fi
mkdir -p "$WORK/modloop_extract"
unsquashfs -q -d "$WORK/modloop_extract" "$WORK/modloop-virt" >/dev/null
MODEXT="$WORK/modloop_extract/modules/6.6.134-0-virt"

echo "### [3] ref: af_packet dependency chain ###"
grep -i "^kernel/net/packet/af_packet.ko" "$MODEXT/modules.dep"

echo "### [3] Injecting virtio_net.ko + af_packet.ko + deps into rootfs /lib/modules ###"
ROOTMOD="$WORK/rootfs/lib/modules/6.6.134-0-virt"
mkdir -p "$ROOTMOD/kernel/drivers/net" "$ROOTMOD/kernel/net/core" "$ROOTMOD/kernel/net/packet"
cp "$MODEXT/kernel/drivers/net/virtio_net.ko" "$ROOTMOD/kernel/drivers/net/"
cp "$MODEXT/kernel/drivers/net/net_failover.ko" "$ROOTMOD/kernel/drivers/net/"
cp "$MODEXT/kernel/net/core/failover.ko" "$ROOTMOD/kernel/net/core/"
cp "$MODEXT/kernel/net/packet/af_packet.ko" "$ROOTMOD/kernel/net/packet/"
depmod -b "$WORK/rootfs" 6.6.134-0-virt
echo "--- resulting modules.dep ---"
cat "$ROOTMOD/modules.dep"

echo "### [4] /etc/modules: add virtio_net ###"
grep -qx virtio_net "$WORK/rootfs/etc/modules" || echo virtio_net >> "$WORK/rootfs/etc/modules"
cat "$WORK/rootfs/etc/modules"

echo "### [5a] /etc/local.d/00-remount-rw.start: remount root read-write ###"
cat > "$WORK/rootfs/etc/local.d/00-remount-rw.start" <<'EOF'
#!/bin/sh
# Root is mounted read-only by the initramfs's own mount call; this minimal
# image has no boot-runlevel "root"/fsck service enabled to remount it rw
# afterward (etc/runlevels/boot is empty), so do it explicitly here. Runs
# before network.start (alphabetical "00-" prefix) and well before the
# getty login prompt, since both are OpenRC "local" service scripts run
# during boot, prior to spawning getty. Logged to the console (not
# suppressed) so failures are visible in the boot log instead of just
# showing up as an opaque "local ... [ !! ]".
echo "[00-remount-rw] before: $(cat /proc/mounts | grep ' / ')" > /dev/console
mount -o remount,rw / > /dev/console 2>&1
echo "[00-remount-rw] mount exit=$? after: $(cat /proc/mounts | grep ' / ')" > /dev/console
EOF
chmod +x "$WORK/rootfs/etc/local.d/00-remount-rw.start"

echo "### [5b] /etc/local.d/network.start: modprobe + udhcpc ###"
cat > "$WORK/rootfs/etc/local.d/network.start" <<'EOF'
#!/bin/sh
# Brings up eth0 (virtio-net) at boot. Added because this minimal image
# has no mdev/udev-trigger service enabled to hotplug-load the driver, and
# no /etc/network/interfaces-based "networking" service configured yet;
# this is the simplest explicit equivalent for a single fixed NIC. Logged
# to the console (not suppressed) so failures are visible in the boot log.
#
# `lo` also needs an explicit bring-up: it exists in the kernel but stays
# administratively DOWN with no 127.0.0.1 address until something runs
# `ip link set lo up` (the same gap eth0 has -- no udev/OpenRC "loopback"
# service is enabled in this minimal image to do it automatically). Any
# program that binds a local TCP listener on 127.0.0.1 -- e.g. Claude
# Code's own OAuth callback server -- fails with EADDRNOTAVAIL until this
# runs; confirmed via `ip addr show lo` showing `state DOWN` with no inet
# line before this fix.
echo "[network] bringing up lo..." > /dev/console
ip link set lo up > /dev/console 2>&1
echo "[network] modprobe virtio_net af_packet..." > /dev/console
modprobe virtio_net > /dev/console 2>&1
modprobe af_packet > /dev/console 2>&1
echo "[network] modprobe exit=$?" > /dev/console
ls /sys/class/net/ > /dev/console 2>&1
for i in 1 2 3 4 5; do
    [ -e /sys/class/net/eth0 ] && break
    sleep 1
done
if [ -e /sys/class/net/eth0 ]; then
    echo "[network] eth0 present, bringing up + running udhcpc..." > /dev/console
    ip link set eth0 up > /dev/console 2>&1
    udhcpc -i eth0 -b -q > /dev/console 2>&1
    echo "[network] udhcpc exit=$?" > /dev/console
else
    echo "[network] eth0 never appeared" > /dev/console
fi
EOF
chmod +x "$WORK/rootfs/etc/local.d/network.start"

echo "### [5c] /etc/network/interfaces: satisfy OpenRC's standard 'networking' ###"
# eth0 is actually brought up by network.start's own udhcpc call above, not by
# this file -- but any package whose init.d script declares `need net`
# (chrony-openrc, for one) pulls in OpenRC's standard ifupdown-based
# "networking" service as a dependency regardless, and that service refuses
# to start at all ("ifquery: could not parse /etc/network/interfaces") if
# this file doesn't exist. Providing a minimal, valid one lets that
# dependency resolve; ifup re-running udhcpc on an already-configured eth0
# is a harmless re-lease, not a conflict.
cat > "$WORK/rootfs/etc/network/interfaces" <<'EOF'
auto lo
iface lo inet loopback

auto eth0
iface eth0 inet dhcp
EOF

echo "### [6] Enable the 'local' OpenRC service in the default runlevel ###"
mkdir -p "$WORK/rootfs/etc/runlevels/default"
ln -sf /etc/init.d/local "$WORK/rootfs/etc/runlevels/default/local"
ls -la "$WORK/rootfs/etc/runlevels/default/"

echo "### [7] Rebuilding alpine-root.squashfs (updated, same filename the user already tests with) ###"
mksquashfs "$WORK/rootfs" "$ALPINE_WIN/alpine-root.squashfs.new" -comp gzip -noappend >/dev/null
ls -la "$ALPINE_WIN/alpine-root.squashfs.new"

echo "### [8] Building writable ext4 image (2GiB) ###"
IMG="$ALPINE_WIN/alpine-root-rw.img"
rm -f "$IMG"
truncate -s 2G "$IMG"
# metadata_csum (on by default in this e2fsprogs' ext4 feature set) is
# disabled here: e2fsprogs 1.47.0's userspace checksum computation for
# directories populated at creation time via `-d` does not agree with the
# Alpine 6.6.134-0-virt guest kernel's ext4 driver -- confirmed via a real
# guest boot failing EFSBADCRC on inode #2 (the root directory) on its very
# first read, immediately after mount, before any guest write had happened,
# even though `e2fsck -fy` run right after creation saw no error at all (it
# doesn't recompute/verify checksums the same way the kernel's read path
# does). Dropping metadata_csum removes the checksum mismatch entirely
# rather than working around a specific miscomputation.
mke2fs -q -t ext4 -O ^metadata_csum,^64bit -d "$WORK/rootfs" "$IMG"
echo "--- e2fsck verification ---"
e2fsck -fy "$IMG" || true
ls -la "$IMG"

echo "### DONE ###"
