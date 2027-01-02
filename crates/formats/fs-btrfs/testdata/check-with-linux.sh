#!/usr/bin/env bash
# Lets Linux and the writer of this crate change the same volumes, one after the other,
# and checks each step with `btrfs check`, a scrub and a comparison of all files. It needs
# Docker and /dev/kvm. A kernel with Btrfs runs in QEMU, because the kernel of Docker
# usually has none.
#
# The argument is the number of random operations on each volume.
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
here="$(pwd -W 2>/dev/null || pwd)"
image=fsmnt-btrfs-check
out="${here}/linux-check"
rm -rf "${out}"
mkdir "${out}"
cp guest.py "${out}/"
trap 'rm -rf "${out}"' EXIT
export FSMNT_BTRFS_IMAGES="${out}"
export FSMNT_BTRFS_STEPS="${1:-400}"
export MSYS_NO_PATHCONV=1

docker build --quiet --tag "${image}" - <<'DOCKERFILE'
FROM debian:stable
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install --yes \
    --no-install-recommends btrfs-progs qemu-system-x86 linux-image-amd64 busybox-static \
    kmod cpio python3 xz-utils zstd attr e2fsprogs util-linux
DOCKERFILE

guest() {
    docker run --rm --privileged --volume "${out}:/out" \
        --volume "${here}/../../fs-f2fs/testdata/boot-guest.sh:/boot-guest.sh:ro" \
        "${image}" bash /boot-guest.sh "$@"
}

host() {
    cargo test --quiet --release --package fs-btrfs --all-features --lib \
        -- --ignored --exact "write::tests::linux::$1" --nocapture
}

guest make
host changes_the_volumes_of_linux
guest check
host reads_the_changes_of_linux

# A crash at each point leaves a volume without an error.
host makes_volumes_after_a_crash
docker run --rm --volume "${out}:/out" "${image}" bash -c '
    count=0
    for volume in /out/crash-*; do
        zstd --decompress --quiet --force "${volume}/0.img.zst" -o /tmp/0.img
        if ! btrfs check --readonly --check-data-csum /tmp/0.img > /tmp/log 2>&1; then
            cat /tmp/log
            echo "${volume} has an error"
            exit 1
        fi
        count=$((count + 1))
    done
    echo "${count} volumes after a crash have no error"'
