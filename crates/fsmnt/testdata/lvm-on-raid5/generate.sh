#!/bin/bash
# Makes the three disks of this directory: an ext2 volume of LVM on a RAID 5 of
# partitions. It needs root, loop devices and the kernel modules for RAID, for
# example in `docker run --privileged -v /dev:/dev debian:stable`.
set -euo pipefail

apt-get install -y lvm2 mdadm e2fsprogs fdisk
files=$(mktemp -d)
mkdir "$files/etc"
echo "on a raid" > "$files/etc/hostname"
seq 1 3000 > "$files/numbers"

partitions=()
for disk in 1 2 3; do
    truncate -s 6M "disk$disk.img"
    echo 'start=2048,type=fd' | sfdisk -q "disk$disk.img"
    partitions+=("$(losetup -f --show -o 1048576 "disk$disk.img")")
done
yes | mdadm --create /dev/md77 --level=5 --raid-devices=3 --chunk=16 \
    --metadata=1.2 --bitmap=none --homehost=any --name=stack "${partitions[@]}"
mdadm --wait /dev/md77 || true
export DM_DISABLE_UDEV=1
pvcreate --dataalignment 64k --metadatasize 60k /dev/md77
vgcreate -s 64k vg /dev/md77
lvcreate -y -Zn -Wn -L 4M -n files vg
vgmknodes
mkfs.ext2 -b 1024 -m 0 -O ^resize_inode -d "$files" /dev/mapper/vg-files
sync
vgchange -an vg
mdadm --stop /dev/md77
losetup -d "${partitions[@]}"
gzip -9n disk?.img
