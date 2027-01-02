#!/usr/bin/env bash
# Starts the kernel of the container in QEMU, with the files of the container as
# its root, and runs guest.py there. `gen-fixtures.sh` calls this script.
set -euo pipefail

version="$(ls /lib/modules)"
root="$(mktemp --directory)"
mkdir -p "${root}"/{bin,proc,modules,root}
cp /bin/busybox "${root}/bin/"
modprobe --set-version "${version}" --show-depends --all 9pnet_virtio 9p \
    | awk '$1 == "insmod" && !seen[$2]++ { print $2 }' > "${root}/modules/list"
while read -r module; do
    cp "${module}" "${root}/modules/"
done < "${root}/modules/list"
xz --decompress "${root}"/modules/*.xz 2>/dev/null || true
zstd --decompress --quiet --rm "${root}"/modules/*.zst 2>/dev/null || true
cat > "${root}/init" <<'INIT'
#!/bin/busybox sh
while read -r module; do
    name="${module##*/}"
    name="${name%.xz}"
    /bin/busybox insmod "/modules/${name%.zst}"
done < /modules/list
/bin/busybox mount -t 9p -o trans=virtio,version=9p2000.L,msize=262144 files /root
exec /bin/busybox switch_root /root /bin/bash /out/run-guest.sh
INIT
cat > /out/run-guest.sh <<'GUEST'
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t tmpfs -o size=3g tmp /tmp
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
python3 /out/guest.py $(sed 's/.*guest_arguments=\([^ ]*\).*/\1/; s/,/ /g' /proc/cmdline)
echo "guest status $?"
sync
echo o > /proc/sysrq-trigger
sleep 10
GUEST
trap 'rm -f /out/run-guest.sh' EXIT
chmod +x "${root}/init"
(cd "${root}" && find . | cpio --quiet --create --format=newc) > /tmp/initrd

arguments="$(IFS=,; echo "${*:---small}")"
qemu-system-x86_64 -enable-kvm -cpu host -m 5G -smp 2 -nographic -no-reboot \
    -kernel "/boot/vmlinuz-${version}" -initrd /tmp/initrd \
    -append "console=ttyS0 quiet loglevel=4 panic=-1 guest_arguments=${arguments}" \
    -virtfs local,path=/,mount_tag=files,security_model=none,multidevs=remap \
    | tee /tmp/log
grep --quiet "guest status 0" /tmp/log
