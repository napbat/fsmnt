#!/usr/bin/env bash
# Makes `deleted.img.gz`, an NTFS volume with deleted files, with ntfs-3g.
#
# Run it as root on Linux, for example in a privileged container of Debian with
# the package `ntfs-3g`. The tests know the content that it writes.
set -euo pipefail
cd "$(dirname "$0")"
image=$(mktemp)
volume=$(mktemp -d)
trap 'umount "$volume" 2>/dev/null || true; rm -rf "$image" "$volume"' EXIT

# Writes $2 lines with the text $1.
lines() { yes "$1" | head -n "$2" || true; }

truncate -s 4M "$image"
mkntfs -q -F -c 4096 "$image" 2>/dev/null
ntfs-3g -o loop,special_files=wsl "$image" "$volume"
cd "$volume"
mkdir -p docs/old gone
ln -s ../docs/kept.txt link
echo kept > docs/kept.txt
lines reused 20000 > docs/old/reused.txt
rm docs/old/reused.txt
sync
lines new 60000 > docs/new.txt
lines free 3000 > docs/old/free.txt
echo small > docs/old/small.txt
echo orphan > gone/orphan.txt
sync
rm docs/old/free.txt docs/old/small.txt gone/orphan.txt
rmdir gone
echo taken > takes-the-record-of-gone
cd - >/dev/null
umount "$volume"
gzip -9n < "$image" > deleted.img.gz
