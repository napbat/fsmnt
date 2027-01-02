#!/usr/bin/env bash
# Lets the programs of linux-apfs check the containers that the writer made: `apfsck`,
# and the kernel module, which compares all files and then changes some. It needs Docker
# and /dev/kvm. The kernel runs in QEMU, because the one of Docker has no such module.
#
# With `--make-images`, it makes the containers that the tests start with instead.
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
here="$(pwd -W 2>/dev/null || pwd)"
image=fsmnt-apfs-check
out="${here}/linux-check"
mode="${1:---check}"
rm -rf "${out}"
mkdir "${out}"
cp check-guest.py "${out}/guest.py"
trap 'rm -rf "${out}"' EXIT

if [[ "${mode}" == --check ]]; then
    FSMNT_APFS_IMAGES="${out}" cargo test --quiet --release --package fs-apfs --test write \
        -- --ignored --exact linux::makes_containers_for_linux
fi

docker build --quiet --tag "${image}" - <<'DOCKERFILE'
FROM debian:stable
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install --yes \
    --no-install-recommends qemu-system-x86 linux-image-amd64 linux-headers-amd64 \
    busybox-static kmod cpio python3 xz-utils zstd git ca-certificates gcc make bzip2 \
    zlib1g-dev
RUN git clone --quiet https://github.com/linux-apfs/apfsprogs.git /apfsprogs \
    && git -C /apfsprogs checkout --quiet f6a37ff3122528eb99d4c923d4974fd3ea5490c2 \
    && for name in lib mkapfs apfsck apfs-snap; do make -C "/apfsprogs/${name}"; done \
    && cp /apfsprogs/*/mkapfs /apfsprogs/*/apfsck /apfsprogs/*/apfs-snap /usr/bin/
RUN git clone --quiet https://github.com/linux-apfs/linux-apfs-rw.git /apfsrw \
    && git -C /apfsrw checkout --quiet 84d02be3d0d9cbbd38cbd1b71866dd275c1427a4 \
    && version="$(ls /lib/modules)" \
    && make -C /apfsrw KERNELRELEASE="${version}" KERNEL_DIR="/lib/modules/${version}/build"
DOCKERFILE

export MSYS_NO_PATHCONV=1
docker run --rm --privileged --volume "${out}:/out" \
    --volume "${here}/../../fs-f2fs/testdata/boot-guest.sh:/boot-guest.sh:ro" \
    "${image}" bash /boot-guest.sh "${mode}"
if [[ "${mode}" == --make-images ]]; then
    cp "${out}"/*.zst .
fi
