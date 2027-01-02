#!/usr/bin/env bash
#
# Makes FAT volumes with deleted files with the driver of Linux, and a list of these files
# (deleted-*.tsv). `deleted.py` tells what the list has.
#
# It needs loop devices, so run it in a container with more rights:
#
#   docker run --rm --privileged -v "$PWD:/work" -w /work debian:bookworm bash -c \
#     'apt-get update -qq && apt-get install -qqy dosfstools python3 zstd && ./gen-deleted.sh'

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
work=$(mktemp -d)
trap 'umount "$work/mnt" 2>/dev/null || true; rm -rf "$work"' EXIT
mkdir "$work/mnt"

# Arguments: the name, the size, the part of deleted.py, the arguments of mkfs.fat.
make() {
  local name=$1 size=$2 script=$3
  shift 3
  rm -f "$work/image"
  truncate -s "$size" "$work/image"
  mkfs.fat -i 5b2ac5f8 "$@" "$work/image" >/dev/null
  mount -t vfat -o loop,utf8 "$work/image" "$work/mnt"
  python3 deleted.py "$work/mnt" "$script" >"deleted-$name.tsv"
  umount "$work/mnt"
  zstd -q -19 -f "$work/image" -o "deleted-$name.img.zst"
}

make fat12 4M basic -F 12 -s 4
make fat16 16M basic -F 16 -s 4
make fat32 40M basic -F 32 -s 1
make fat16-full 4M full -F 16 -s 1
