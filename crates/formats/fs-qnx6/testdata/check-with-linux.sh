#!/usr/bin/env bash
# Mounts the volumes that the writer made with the Linux driver, and compares all
# files. It needs Docker and /dev/kvm. A kernel with QNX6 runs in QEMU, because the
# kernel of Docker has no QNX6.
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
here="$(pwd -W 2>/dev/null || pwd)"
image=fsmnt-qnx6-check
out="${here}/linux-check"
rm -rf "${out}"
mkdir "${out}"
cp guest.py "${out}/"
trap 'rm -rf "${out}"' EXIT

FSMNT_QNX6_IMAGES="${out}" cargo test --quiet --package fs-qnx6 --test write \
    -- --ignored --exact linux::makes_volumes_for_linux

docker build --quiet --tag "${image}" - <<'DOCKERFILE'
FROM debian:stable
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install --yes \
    --no-install-recommends qemu-system-x86 linux-image-amd64 busybox-static kmod \
    cpio python3 xz-utils
DOCKERFILE

export MSYS_NO_PATHCONV=1
docker run --rm --privileged --volume "${out}:/out" \
    --volume "${here}/../../fs-f2fs/testdata/boot-guest.sh:/boot-guest.sh:ro" \
    "${image}" bash /boot-guest.sh
