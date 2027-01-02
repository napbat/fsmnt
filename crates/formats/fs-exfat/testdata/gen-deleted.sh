#!/usr/bin/env bash
#
# Makes exFAT volumes with deleted files, and a list of these files (deleted-*.tsv).
# `../../fs-fat/testdata/deleted.py` tells what the list has.
#
# The kernel of a container host often has no driver for exFAT. So the script starts the
# kernel of Debian in QEMU. Run it in the directory `formats`:
#
#   docker run --rm --device /dev/kvm -v "$PWD:/formats" debian:trixie bash -c \
#     'apt-get update -qq && apt-get install -qqy --no-install-recommends busybox-static \
#        cpio exfatprogs kmod linux-image-amd64 python3 qemu-system-x86 xz-utils zstd \
#      && /formats/fs-exfat/testdata/gen-deleted.sh'
set -euo pipefail

version="$(ls /lib/modules)"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(mktemp --directory)"
mkdir -p "$root"/{bin,proc,modules,root}
cp /bin/busybox "$root/bin/"
modprobe --set-version "$version" --show-depends --all 9pnet_virtio 9p loop exfat nls_utf8 |
  awk '$1 == "insmod" && !seen[$2]++ { print $2 }' >"$root/modules/list"
while read -r module; do
  cp "$module" "$root/modules/"
done <"$root/modules/list"
xz --decompress "$root"/modules/*.xz 2>/dev/null || true
cat >"$root/init" <<'INIT'
#!/bin/busybox sh
while read -r module; do
  name="${module##*/}"
  /bin/busybox insmod "/modules/${name%.xz}"
done < /modules/list
/bin/busybox mount -t 9p -o trans=virtio,version=9p2000.L,msize=262144 files /root
exec /bin/busybox switch_root /root /bin/bash /guest.sh
INIT
chmod +x "$root/init"
cat >/guest.sh <<'GUEST'
set -euo pipefail
trap 'echo "guest status $?"; sync; echo o >/proc/sysrq-trigger; sleep 10' EXIT
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t tmpfs tmp /tmp
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mkdir /tmp/mnt
make() {
  local name=$1 size=$2 script=$3
  shift 3
  rm -f /tmp/image
  truncate -s "$size" /tmp/image
  mkfs.exfat "$@" /tmp/image >/dev/null
  mount -t exfat -o loop /tmp/image /tmp/mnt
  python3 /formats/fs-fat/testdata/deleted.py /tmp/mnt "$script" >"/out/deleted-$name.tsv"
  umount /tmp/mnt
  zstd -q -19 -f /tmp/image -o "/out/deleted-$name.img.zst"
}
make exfat 16M basic -c 4K
make exfat-512 8M basic -c 512
make exfat-full 4M full -c 512
GUEST
mkdir -p /out
(cd "$root" && find . | cpio --quiet --create --format=newc) >/tmp/initrd
qemu-system-x86_64 -enable-kvm -cpu host -m 1G -nographic -no-reboot \
  -kernel "/boot/vmlinuz-$version" -initrd /tmp/initrd \
  -append "console=ttyS0 quiet loglevel=4" \
  -virtfs local,path=/,mount_tag=files,security_model=none,multidevs=remap | tee /tmp/log
grep --quiet "guest status 0" /tmp/log
cp /out/deleted-* "$here/"
