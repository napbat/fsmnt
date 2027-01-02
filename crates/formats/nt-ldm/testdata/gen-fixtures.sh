#!/usr/bin/env bash
#
# Gets the disk images of Windows Server 2003 R2 and 2008 R2 that the tests of
# nt-ldm use (crates/formats/nt-ldm/tests/ldm/real.rs).
#
# The images are the test data of libldm (https://github.com/mdbooth/libldm).
# They are under its license (GPL 3), so this repository does not contain them.
# The tests skip themselves if the images are absent.
#
# Requirements: curl, sha256sum, tar with xz, and 1 GB of space.
#
# Usage:  crates/formats/nt-ldm/testdata/gen-fixtures.sh

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

commit=1eafb653ac6347a9d4281848c8295f9daffb1613
sha256=981e7e2c39baf7351faf44b88f0b17941cad3e0255f734ce255295e722d2d7d9
archive=ldm-data.tar.xz
trap 'rm -f "$archive"' EXIT

curl -fsSL -o "$archive" \
  "https://raw.githubusercontent.com/mdbooth/libldm/$commit/test/data/ldm-data.tar.xz"
echo "$sha256  $archive" | sha256sum -c -
tar -xJf "$archive"
