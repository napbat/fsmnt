#!/usr/bin/env bash
#
# Makes ext volumes with deleted files with the drivers of Linux, and a list of these
# files (deleted-*.tsv): what the script did, the path, the length and the SHA-256 of
# the content before the file went.
#
# It needs loop devices, so run it in a container with more rights:
#
#   docker run --rm --privileged -v "$PWD:/work" -w /work debian:bookworm bash -c \
#     'apt-get update -qq && apt-get install -qqy e2fsprogs python3 zstd && ./gen-deleted.sh'
#
# The kernel must have its own driver for ext2 (CONFIG_EXT2_FS). The one of ext4 clears
# the block map of a deleted file on ext2 too.

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
work=$(mktemp -d)
trap 'umount "$work/mnt" 2>/dev/null || true; rm -rf "$work"' EXIT
mkdir "$work/mnt"

# Arguments: the name, the type for `mount`, the blocks, the arguments of mke2fs.
make() {
  local name=$1 type=$2 size=$3 script=$4
  shift 4
  rm -f "$work/image"
  truncate -s "$size" "$work/image"
  mke2fs -q -F -U 5b2ac5f8-0c2d-4f5b-9a8e-3f6f0f7c1d20 \
    -E hash_seed=5b2ac5f8-0c2d-4f5b-9a8e-3f6f0f7c1d21,lazy_itable_init=0 "$@" "$work/image"
  mount -t "$type" -o loop "$work/image" "$work/mnt"
  python3 deleted.py "$work/mnt" "$script" > "deleted-$name.tsv"
  umount "$work/mnt"
  zstd -q -19 -f "$work/image" -o "deleted-$name.img.zst"
}

make ext2 ext2 16M basic -t ext2 -b 1024
make ext3 ext3 16M basic -t ext3 -b 1024
make ext4 ext4 32M basic -t ext4 -b 4096
make ext4-1k ext4 16M basic -t ext4 -b 1024 -O ^metadata_csum,^64bit
make ext4-wrapped ext4 16M wrapped -t ext4 -b 1024 -J size=1
make ext2-full ext2 3M full -t ext2 -b 1024 -m 0
make ext4-full ext4 4M full -t ext4 -b 1024 -m 0 -J size=1
