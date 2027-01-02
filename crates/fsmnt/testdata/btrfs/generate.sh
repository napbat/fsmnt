#!/usr/bin/env bash
# Makes `zstd.img.gz`, a Btrfs volume with a file in two zstd extents. It needs no
# root. Run it on Linux, for example in a container of Debian with the package
# `btrfs-progs` (6.14 made the volume in Git).
set -euo pipefail

cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/files/docs"
echo "hello btrfs" > "$work/files/hello.txt"
seq 1 30000 > "$work/files/docs/numbers.txt"

truncate -s 128M "$work/image"
mkfs.btrfs -q -m single -d single --shrink --compress zstd:3 \
    --uuid 7e3b0c6a-3ad8-4c9e-9b77-0f5d5f1f0a01 \
    --rootdir "$work/files" "$work/image"
gzip -9n < "$work/image" > zstd.img.gz
