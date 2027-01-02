#!/bin/sh
# Makes the empty ext volumes of the tests with e2fsprogs (1.47.2 made the ones in Git).
# They have no lost+found, so that a test sees only its own files.
set -eu
cd "$(dirname "$0")"
identifier=6e1b2b9c-6a3f-4f55-9d3e-0c5d1f7a2b
rm -f ext2.img* ext4.img*
truncate -s 4M ext2.img ext4.img
mke2fs -q -t ext2 -b 1024 -N 256 -m 0 -U "${identifier}13" ext2.img
mke2fs -q -t ext4 -b 1024 -N 256 -J size=1 -m 0 -U "${identifier}11" \
    -E "hash_seed=${identifier}12" ext4.img
for image in ext2.img ext4.img; do
    debugfs -w -R 'rmdir lost+found' "$image"
    e2fsck -fn "$image"
    gzip -9n "$image"
done
