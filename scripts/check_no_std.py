#!/usr/bin/env python3
"""Verify that the library layers and every format stay no_std by default.

The script also runs Clippy over the no_std feature sets of each package, and
checks these sets for a target that has no std. A build for the host accepts a
dependency that links std.

At the end it links `fsmnt-kernel-check`, a kernel that opens volumes through
`fsmnt-drivers`. If QEMU is there, the kernel also runs. `--kernel` does only this
step.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
FORMATS = ROOT / "crates" / "formats"
# Targets without std. rust-toolchain.toml and the `ci` task install them.
# The first one stands for small systems: it has no 64-bit atomics, so `AtomicU64`
# does not exist, and a `usize` has 32 bits.
# The second one stands for a kernel on a PC: it has soft floats, so its x86_64 code
# cannot enable SSE or AVX.
BARE_TARGETS = ("thumbv7em-none-eabi", "x86_64-unknown-none")
# The packages outside of crates/formats that build without std.
NO_STD_PACKAGES = {
    "fsmnt-device",
    "fsmnt-driver-api",
    "fsmnt-drivers",
    "fsmnt-image",
    "fsmnt-parser-core",
    "fsmnt-vfs",
}
# A feature for fuzz targets, which run on a host. Its crate links std.
HOST_ONLY_FEATURES = {"arbitrary"}
KERNEL = "fsmnt-kernel-check"
KERNEL_TARGET = "x86_64-unknown-none"
# The code that starts the kernel needs fixed addresses. The cipher crates have SSE
# and AVX code, which the compiler cannot make for a target with soft floats.
KERNEL_FLAGS = (
    "-Crelocation-model=static",
    "--cfg=aes_force_soft",
    "--cfg=chacha20_force_soft",
    "--cfg=poly1305_force_soft",
    "--cfg=polyval_force_soft",
)
QEMU = "qemu-system-x86_64"
QEMU_WINDOWS = r"C:\Program Files\qemu"
# The kernel writes 0x10 to the exit device, and QEMU ends with 2 * 0x10 + 1.
KERNEL_SUCCESS = 33


def run_cargo(*arguments: str, environment: dict[str, str] | None = None) -> str:
    """Run Cargo from the workspace root and return its standard output."""
    subcommand, *rest = arguments
    command = ("cargo", subcommand, "--locked", *rest)
    completed = subprocess.run(
        command,
        cwd=ROOT,
        check=False,
        text=True,
        encoding="utf-8",
        capture_output=True,
        env=os.environ | (environment or {}),
    )
    if completed.returncode != 0:
        sys.stderr.write(completed.stdout)
        sys.stderr.write(completed.stderr)
        raise SystemExit(completed.returncode)
    return completed.stdout


def reaches_std(
    feature: str,
    feature_table: dict[str, list[str]],
    visiting: frozenset[str] = frozenset(),
) -> bool:
    """Return whether a local feature enables std directly or transitively."""
    if feature == "std":
        return True
    if feature in visiting:
        return False
    for enabled in feature_table.get(feature, []):
        if enabled == "std" or enabled.endswith("/std"):
            return True
        if enabled in feature_table and reaches_std(
            enabled,
            feature_table,
            visiting | {feature},
        ):
            return True
    return False


def lint_crate(package: str, *features: str) -> None:
    """Run Clippy over each target of one package with one feature set.

    A Clippy run over the workspace turns on `std` in each parser, because
    Cargo unifies the features. Only a run for one package lints this code.
    """
    run_cargo(
        "clippy", "-p", package, "--all-targets", *features, "--", "-D", "warnings"
    )


def check_bare_targets(package: str, *features: str) -> None:
    """Check one package with one feature set for each target without std."""
    targets = [f"--target={target}" for target in BARE_TARGETS]
    run_cargo("check", "-p", package, *targets, *features)


def check_crate(
    package: str,
    manifest_path: str,
    feature_table: dict[str, list[str]],
) -> None:
    """Check one package's manifest, default build, and maximal no-std build."""
    for feature in feature_table:
        if feature != "std" and reaches_std(feature, feature_table):
            raise SystemExit(
                f"{manifest_path}: feature {feature!r} enables std; "
                "only the explicit 'std' compatibility feature may do that"
            )

    run_cargo("check", "-p", package)
    check_bare_targets(package)
    lint_crate(package)
    default_tree = run_cargo("tree", "-p", package, "-e", "normal,features")
    if 'feature "std"' in default_tree:
        raise SystemExit(f"{package}: its default dependency graph enables std")

    non_std_features = sorted(
        feature for feature in feature_table if feature not in {"default", "std"}
    )
    check_arguments = ["check", "-p", package, "--no-default-features"]
    tree_arguments = [
        "tree",
        "-p",
        package,
        "--no-default-features",
        "-e",
        "normal,features",
    ]
    if non_std_features:
        feature_list = ",".join(non_std_features)
        check_arguments.extend(("--features", feature_list))
        tree_arguments.extend(("--features", feature_list))

    run_cargo(*check_arguments)
    bare_features = [
        feature for feature in non_std_features if feature not in HOST_ONLY_FEATURES
    ]
    check_bare_targets(
        package, "--no-default-features", "--features", ",".join(bare_features)
    )
    lint_crate(package, *check_arguments[3:])
    feature_tree = run_cargo(*tree_arguments)
    if 'feature "std"' in feature_tree:
        raise SystemExit(
            f"{package}: enabling all non-std features activates std"
        )

    print(f"{package}: default and maximal feature sets are no_std")


def is_format_package(package: dict[str, object]) -> bool:
    """Return whether a Cargo package's manifest lives below formats/."""
    manifest = Path(str(package["manifest_path"])).resolve()
    try:
        manifest.relative_to(FORMATS)
    except ValueError:
        return False
    return True


def check_kernel(target_directory: str) -> None:
    """Link the kernel, and run it if QEMU is there.

    `cargo check` makes no machine code and does not link, so it misses a symbol of
    the host and an instruction that the target does not have.
    """
    arguments = ("--release", "-p", KERNEL, "--target", KERNEL_TARGET)
    flags = {"RUSTFLAGS": " ".join(KERNEL_FLAGS)}
    run_cargo(
        "clippy", *arguments, "--no-deps", "--", "-D", "warnings", environment=flags
    )
    run_cargo("build", *arguments, environment=flags)
    # The installer for Windows does not add its directory to PATH.
    qemu = shutil.which(QEMU) or shutil.which(QEMU, path=QEMU_WINDOWS)
    if qemu is None and os.environ.get("CI"):
        raise SystemExit(f"{KERNEL}: {QEMU} is not there, and CI must run the kernel")
    if qemu is None:
        print(f"{KERNEL}: linked; {QEMU} is not there, so the kernel did not run")
        return
    image = Path(target_directory) / KERNEL_TARGET / "release" / KERNEL
    try:
        completed = subprocess.run(
            (
                *(qemu, "-display", "none", "-serial", "stdio", "-no-reboot"),
                # A network card needs the ROM of another package.
                *("-nic", "none"),
                *("-m", "256", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"),
                *("-kernel", str(image)),
            ),
            check=False,
            text=True,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=300,
        )
    except subprocess.TimeoutExpired as error:
        sys.stdout.write((error.stdout or b"").decode(errors="replace"))
        raise SystemExit(
            f"{KERNEL}: the kernel hangs; a request can wait for a lock of another one"
        ) from None
    sys.stdout.write(completed.stdout)
    if completed.returncode != KERNEL_SUCCESS:
        sys.stderr.write(completed.stderr)
        raise SystemExit(f"{KERNEL}: the kernel failed")
    print(f"{KERNEL}: linked, and ran in QEMU")


def main() -> None:
    """Discover and check all no_std packages from Cargo metadata."""
    metadata = json.loads(run_cargo("metadata", "--no-deps", "--format-version", "1"))
    if sys.argv[1:] == ["--kernel"]:
        check_kernel(metadata["target_directory"])
        return
    packages = {package["name"]: package for package in metadata["packages"]}
    format_packages = {
        package["name"]
        for package in metadata["packages"]
        if is_format_package(package)
    }
    for package in sorted(format_packages | NO_STD_PACKAGES):
        package_metadata = packages.get(package)
        if package_metadata is None:
            raise SystemExit(f"required no_std package is missing: {package}")
        check_crate(
            package,
            package_metadata["manifest_path"],
            package_metadata["features"],
        )
    check_kernel(metadata["target_directory"])


if __name__ == "__main__":
    main()
