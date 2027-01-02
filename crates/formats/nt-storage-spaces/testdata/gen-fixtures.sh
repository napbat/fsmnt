#!/usr/bin/env bash
#
# Gets the metadata of storage pools of Windows 11 that the tests of
# nt-storage-spaces use (crates/formats/nt-storage-spaces/tests/spaces/real.rs).
#
# The files are test data of ms-storage-spaces-linux-project
# (https://github.com/woffko/ms-storage-spaces-linux-project). They are under its
# license (GPL 2), so this repository does not contain them. The tests skip
# themselves if the files are absent.
#
# Requirements: git, and 150 MB of space.
#
# Usage:  crates/formats/nt-storage-spaces/testdata/gen-fixtures.sh

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

# The name of a commit is a checksum of its files.
commit=5113cd7aa8c4c8a586ef212d910f43d4d39ace2d
source=crates/storage-spaces/tests
target=testfs-pools
clone=testfs-clone
trap 'rm -rf "$clone"' EXIT

rm -rf "$clone" "$target"
git init -q "$clone"
git -C "$clone" -c core.autocrlf=false fetch -q --depth 1 --filter=blob:none \
  https://github.com/woffko/ms-storage-spaces-linux-project "$commit"
git -C "$clone" sparse-checkout set --no-cone "/$source/fixtures/" "/$source/data/" \
  "/$source/scenarios/"
git -C "$clone" -c core.autocrlf=false -c advice.detachedHead=false checkout -q "$commit"
mkdir "$target"
mv "$clone/$source/"{fixtures,data,scenarios} "$target/"
