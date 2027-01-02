#!/usr/bin/env bash
# Makes the APFS images of the tests that Linux can make.
#
# It needs Docker and /dev/kvm. A kernel with the module of linux-apfs-rw runs in QEMU and
# fills the images. `guest.py` runs there and lists what Linux shows of each image.
#
# Git tracks `linux-*.zst`, and ignores `apfs.img` and `apfs-case-insensitive.img`. Only macOS
# can make `apfs-multi-volume.img`: see README.md.
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
here="$(pwd -W 2>/dev/null || pwd)"
image=fsmnt-apfs-fixtures

docker build --tag "${image}" - <<'DOCKERFILE'
FROM debian:stable
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install --yes \
    --no-install-recommends apfsprogs qemu-system-x86 linux-image-amd64 \
    linux-headers-amd64 busybox-static kmod cpio zstd python3 xz-utils git \
    ca-certificates gcc make
RUN git clone --quiet https://github.com/linux-apfs/linux-apfs-rw.git /src \
    && cd /src && git checkout --quiet 84d02be3d0d9cbbd38cbd1b71866dd275c1427a4 \
    && version="$(ls /lib/modules)" && ./genver.sh \
    && make -C "/lib/modules/${version}/build" M=/src modules \
    && install -D apfs.ko "/lib/modules/${version}/extra/apfs.ko" \
    && depmod "${version}"
DOCKERFILE

# The script that starts the kernel is the one of F2FS.
docker run --rm --privileged --volume "${here}:/out" \
    --volume "${here}/../../fs-f2fs/testdata:/boot-guest:ro" "${image}" \
    bash /boot-guest/boot-guest.sh
