#!/usr/bin/env bash
# Makes the F2FS images of the tests, with a manifest of the files for each one.
#
# It needs Docker and /dev/kvm. A kernel with F2FS runs in QEMU and fills the
# images, because the kernel of Docker usually has no F2FS. `guest.py` runs
# there and lists what each image contains.
#
# Git tracks the small images (`*.zst`). `--large` also makes the images that Git
# ignores (`*.img`).
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
here="$(pwd -W 2>/dev/null || pwd)"
image=fsmnt-f2fs-fixtures

# Debian has no f2fs-tools that make blocks of 16 KiB, so /opt/f2fs has newer ones.
docker build --tag "${image}" - <<'DOCKERFILE'
FROM debian:stable
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install --yes \
    --no-install-recommends f2fs-tools qemu-system-x86 linux-image-amd64 \
    busybox-static fsverity kmod cpio zstd python3 xz-utils git ca-certificates \
    autoconf automake libtool pkg-config uuid-dev libblkid-dev libselinux1-dev \
    liblz4-dev liblzo2-dev gcc make
RUN git clone --quiet \
    https://git.kernel.org/pub/scm/linux/kernel/git/jaegeuk/f2fs-tools.git /src \
    && cd /src && git checkout --quiet d458300e8ec354403b3746dd36f673c731ad6b06 \
    && ./autogen.sh && ./configure --prefix=/opt/f2fs && make && make install
DOCKERFILE

docker run --rm --privileged --volume "${here}:/out" "${image}" \
    bash /out/boot-guest.sh "$@"

# The kernel of Debian has no HCTR2.
docker build --tag "${image}-hctr2" - <<'DOCKERFILE'
FROM ubuntu:24.04
RUN apt-get update \
    && version="$(apt-cache depends linux-image-generic | grep --only-matching '[0-9][^ ]*-generic' | head -1)" \
    && DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends \
    "linux-image-${version}" "linux-modules-extra-${version}" f2fs-tools qemu-system-x86 \
    busybox-static kmod cpio zstd python3 xz-utils
DOCKERFILE

docker run --rm --privileged --volume "${here}:/out" "${image}-hctr2" \
    bash /out/boot-guest.sh --hctr2
