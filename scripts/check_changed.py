"""Check the packages that the changes of this checkout reach.

`mise run check-changed` is the check of the inner loop. `mise run ci` stays
the check before a merge.

The changes are the files that differ from the merge base of `HEAD` and the
base (`origin/main` by default, `--base`): the commits of the branch, the
staged and unstaged changes, and the new files that git does not ignore.
Each file belongs to the workspace package of the nearest directory with a
manifest. A change of a file that every package reads, such as the root
`Cargo.toml`, reaches the whole workspace. A file outside every package, such
as a script or a guide, reaches no package. `--package` adds a package by hand.

The check runs the same commands as `mise run lint`, and then nextest over the
packages that the changes reach and their dependents. It stops at the first
failure. The arguments after `--` go to nextest. It leaves out what only
`mise run ci` runs: the `no_std` check, the default features, the doc tests
and `cargo doc`.

Usage: `python scripts/check_changed.py [--base REF] [-p PACKAGE]... [--all]
[--list] [-- NEXTEST ARGUMENTS]`. `--all` selects every package. `--list`
prints the packages and runs nothing.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# The default base of the changes: the branch that a merge goes to.
DEFAULT_BASE = "origin/main"
# The files that every package reads: a change of one reaches the whole
# workspace.
WORKSPACE_FILES = frozenset({
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    "clippy.toml",
    "rustfmt.toml",
})
# The directories of the root package below the workspace root. The other
# files at the root (scripts, guides, configuration) are no source of a
# package.
ROOT_PACKAGE_DIRECTORIES = ("src/", "tests/", "benches/", "examples/", "build.rs")
# The fuzz regressions stand outside the packages that read them.
FIXTURE_PACKAGES = {"crashes/": ("fs-fat", "fs-ntfs")}
# The commands of `mise run lint`.
LINT = (
    [sys.executable, "scripts/check_layer_policy.py"],
    ["cargo", "fmt", "--all", "--", "--check"],
    [sys.executable, "scripts/lint_cargo.py", "clippy", "--workspace", "--all-targets",
     "--all-features", "--", "-D", "warnings"],
)


def run(command: list[str]) -> int:
    """Runs `command` in the workspace root and returns its exit code."""
    print("check-changed:", " ".join(command), flush=True)
    start = time.monotonic()
    code = subprocess.call(command, cwd=ROOT)
    print(f"check-changed: {time.monotonic() - start:.1f} s, exit code {code}", flush=True)
    return code


def git(*arguments: str) -> list[str]:
    """Returns the lines of the standard output of git."""
    process = subprocess.run(["git", *arguments], cwd=ROOT, check=True, text=True,
                             stdout=subprocess.PIPE)
    return [line for line in process.stdout.splitlines() if line]


def changed_files(base: str) -> list[str]:
    """Returns the files that differ from the merge base of `HEAD` and `base`."""
    merge_base = git("merge-base", "HEAD", base)[0]
    files = git("diff", "--name-only", "--no-renames", merge_base)
    files += git("ls-files", "--others", "--exclude-standard")
    return sorted(set(files))


def metadata() -> dict:
    """Returns the metadata of the workspace, with its dependency graph."""
    process = subprocess.run(["cargo", "metadata", "--locked", "--format-version", "1"], cwd=ROOT,
                             check=True, stdout=subprocess.PIPE)
    return json.loads(process.stdout)


def package_directories(data: dict) -> list[tuple[str, str]]:
    """Returns each workspace package with its directory, relative to the root.

    The deepest directory comes first, so the first match of a file is its
    package. The root package has the directory `""`.
    """
    members = set(data["workspace_members"])
    root = Path(data["workspace_root"])
    directories = []
    for package in data["packages"]:
        if package["id"] in members:
            directory = Path(package["manifest_path"]).parent.relative_to(root).as_posix()
            directories.append((package["name"], "" if directory == "." else directory + "/"))
    return sorted(directories, key=lambda entry: -len(entry[1]))


def changed_packages(files: list[str], directories: list[tuple[str, str]]) -> set[str] | None:
    """Returns the packages of the changed files, or `None` for every package."""
    packages = set()
    for file in files:
        if file in WORKSPACE_FILES:
            return None
        for directory, names in FIXTURE_PACKAGES.items():
            if file.startswith(directory):
                packages.update(names)
        for name, directory in directories:
            if directory:
                if file.startswith(directory):
                    packages.add(name)
                    break
            elif file.startswith(ROOT_PACKAGE_DIRECTORIES):
                packages.add(name)
    return packages


def reached(data: dict, packages: set[str]) -> set[str]:
    """Returns the workspace packages that depend on one of `packages`.

    Each dependency counts: normal, build and development. The result holds
    the workspace packages of `packages` too.
    """
    names = {package["id"]: package["name"] for package in data["packages"]}
    dependents: dict[str, set[str]] = {}
    for node in data["resolve"]["nodes"]:
        for dependency in node["deps"]:
            dependents.setdefault(dependency["pkg"], set()).add(node["id"])
    pending = [identity for identity, name in names.items() if name in packages]
    seen = set(pending)
    while pending:
        for dependent in dependents.get(pending.pop(), ()):
            if dependent not in seen:
                seen.add(dependent)
                pending.append(dependent)
    members = set(data["workspace_members"])
    return {names[identity] for identity in seen if identity in members}


def parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="check_changed.py",
                                     description=__doc__.splitlines()[0])
    parser.add_argument("--base", default=DEFAULT_BASE,
                        help=f"the base of the changes ({DEFAULT_BASE} by default)")
    parser.add_argument("-p", "--package", action="append", default=[],
                        help="a package to check as changed, also one that no change reaches")
    parser.add_argument("--all", action="store_true",
                        help="check every package, also those that no change reaches")
    parser.add_argument("--list", action="store_true",
                        help="print the changed and the reached packages, and run nothing")
    return parser


def main(arguments: list[str]) -> int:
    split = arguments.index("--") if "--" in arguments else len(arguments)
    options = parser().parse_args(arguments[:split])
    nextest = arguments[split + 1:]
    data = metadata()
    directories = package_directories(data)
    files = changed_files(options.base)
    packages = None if options.all else changed_packages(files, directories)
    if packages is None:
        print("check-changed: every package" if options.all else
              f"check-changed: {len(files)} changed files reach the whole workspace")
        selected = {name for name, _ in directories}
    else:
        packages |= set(options.package)
        selected = reached(data, packages)
        print(f"check-changed: {len(files)} changed files; changed packages: "
              f"{', '.join(sorted(packages)) or 'none'}")
    print(f"check-changed: {len(selected)} of {len(directories)} packages reached: "
          f"{', '.join(sorted(selected)) or 'none'}", flush=True)
    if options.list:
        return 0
    for command in LINT:
        if code := run(command):
            return code
    if not selected:
        return 0
    selection = [] if len(selected) == len(directories) else [
        "-E", " | ".join(f"package(={name})" for name in sorted(selected))]
    return run(["cargo", "nextest", "run", "--workspace", "--all-features", *selection, *nextest])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
