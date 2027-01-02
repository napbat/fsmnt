#!/bin/sh
# Gets the volumes of Windows that the tests of cryptsetup use, 2 GiB in all. Each one
# has a recovery password and the checksum of its plaintext in images.conf.
set -eu
cd "$(dirname "$0")"
url=https://gitlab.com/cryptsetup/cryptsetup/-/raw/main/tests/bitlk-images.tar.xz
curl -fsSL "$url" | tar -xJ --strip-components=1 --no-same-owner
