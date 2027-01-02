#!/usr/bin/env python3
"""Enforce the layers and the manifest rules of the workspace (AGENTS.md).

The script checks these rules:

1. A foundation crate depends only on the crates of `FOUNDATION_DEPENDENCIES`.
2. A format crate (`crates/formats/`) depends only on `fsmnt-parser-core` and
   on other format crates.
3. Only the crates of `FORMAT_CONSUMERS` depend on a format crate.
4. `fsmnt-testkit` is only in `[dev-dependencies]`, in the `[build-dependencies]`
   of `fsmnt-kernel-check`, and in the `[dependencies]` of `fsmnt-fuzz`.
5. Each package inherits `version`, `edition`, `rust-version` and the lints of
   the workspace, and takes each dependency from `[workspace.dependencies]`.
6. The root `Cargo.toml` keeps each lint of `REQUIRED_LINTS` at `deny`.
7. Each Rust file has at most 1,000 lines (`MAX_LINES`).
8. No Rust file re-exports with a glob (`pub use foo::*;`).
9. The name of each program, test, benchmark and example is in kebab case, as
   the Cargo package layout asks.
10. No Rust file takes a module or code from a path (`#[path = "..."]`,
   `include!`). `mod foo;` finds `foo.rs`.

Rules 1 to 3 do not apply to `[dev-dependencies]`.

Run `python scripts/check_layer_policy.py`. The exit status is 0 when every
check passes, and 1 when a check finds a violation or cannot start.
`--self-test` runs the checks over planted violations instead.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tomllib
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FORMAT_DIRECTORY = "crates/formats/"
FORMAT_CONSUMERS = frozenset({"fsmnt-drivers", "fsmnt-fuzz"})
PARSER_CORE = "fsmnt-parser-core"
TESTKIT = "fsmnt-testkit"
# The build script of the first one makes the images of the test volumes. The second one is
# not published, and its programs need the images.
KERNEL_CHECK = "fsmnt-kernel-check"
TESTKIT_CONSUMERS = frozenset(
    {(KERNEL_CHECK, "build-dependencies"), ("fsmnt-fuzz", "dependencies")}
)
FOUNDATION_DEPENDENCIES: dict[str, frozenset[str]] = {
    "fsmnt-vfs": frozenset({"fsmnt-hostfile", PARSER_CORE}),
    PARSER_CORE: frozenset(),
    "fsmnt-device": frozenset({PARSER_CORE}),
    "fsmnt-hostfile": frozenset({PARSER_CORE}),
    "fsmnt-image": frozenset({"fsmnt-device", "fsmnt-hostfile", PARSER_CORE}),
    "fsmnt-driver-api": frozenset({"fsmnt-device", "fsmnt-vfs", PARSER_CORE}),
    "fsmnt-proxy": frozenset(),
    "fsmnt-host": frozenset({"fsmnt-device", "fsmnt-hostfile", "fsmnt-proxy"}),
    "fsmnt-mount": frozenset({"fsmnt-vfs"}),
    "fsmnt-cli": frozenset({"fsmnt"}),
}
INHERITED_KEYS = ("version", "edition", "rust-version")
DEPENDENCY_TABLES = ("dependencies", "dev-dependencies", "build-dependencies")
MAX_LINES = 1000
KEBAB_CASE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
CODE_FROM_PATH = re.compile(r"^\s*(?:#\[path\b|(?:\w+::)*include!)", re.MULTILINE)
NAMED_TARGETS = frozenset({"bin", "test", "bench", "example"})
REQUIRED_LINTS: dict[str, tuple[str, ...]] = {
    "rust": (
        "warnings",
        "unused",
        "nonstandard_style",
        "rust_2018_idioms",
        "future_incompatible",
        "missing_docs",
        "missing_debug_implementations",
        "unsafe_code",
    ),
    "clippy": (
        "allow_attributes",
        "allow_attributes_without_reason",
        "correctness",
        "suspicious",
        "style",
        "complexity",
        "perf",
        "pedantic",
        "undocumented_unsafe_blocks",
        "mod_module_files",
    ),
}
GLOB_REEXPORT = re.compile(r"^[ \t]*pub use [^;]*\*[^;]*;", re.MULTILINE)


@dataclass(frozen=True)
class Package:
    """One workspace package, with its parsed manifest.

    `directory` is relative to the repository root and ends with `/`. The root
    package has the directory `""`.
    """

    name: str
    directory: str
    manifest: dict = field(default_factory=dict)

    @property
    def path(self) -> str:
        """Return the path of the manifest."""
        return f"{self.directory}Cargo.toml"

    @property
    def is_format(self) -> bool:
        """Return whether the package is a format crate."""
        return self.directory.startswith(FORMAT_DIRECTORY)

    def dependencies(self) -> Iterator[tuple[str, str, object]]:
        """Yield the table, the name and the value of each dependency."""
        for scope in (self.manifest, *self.manifest.get("target", {}).values()):
            for table in DEPENDENCY_TABLES:
                for name, value in scope.get(table, {}).items():
                    yield table, name, value


def run(*command: str) -> str:
    """Run `command` in the repository root and return its standard output."""
    completed = subprocess.run(
        command, cwd=ROOT, check=False, capture_output=True, encoding="utf-8"
    )
    if completed.returncode != 0:
        sys.stderr.write(completed.stderr)
        raise SystemExit(1)
    return completed.stdout


def cargo_metadata() -> dict:
    """Return the Cargo metadata of the workspace."""
    return json.loads(run("cargo", "metadata", "--no-deps", "--format-version", "1", "--locked"))


def named_targets(metadata: dict) -> list[str]:
    """Return the names of the programs, tests, benchmarks and examples."""
    return [
        target["name"]
        for package in metadata["packages"]
        for target in package["targets"]
        if NAMED_TARGETS.intersection(target["kind"])
    ]


def workspace_packages(metadata: dict) -> list[Package]:
    """Return the packages of the workspace."""
    packages = []
    for package in metadata["packages"]:
        manifest = Path(package["manifest_path"]).resolve()
        directory = manifest.parent.relative_to(ROOT).as_posix()
        packages.append(
            Package(
                package["name"],
                "" if directory == "." else f"{directory}/",
                tomllib.loads(manifest.read_text(encoding="utf-8")),
            )
        )
    return packages


def rust_sources() -> dict[str, str]:
    """Return the text of each Rust file that git tracks or does not ignore."""
    listed = run("git", "ls-files", "-z", "-co", "--exclude-standard", "*.rs")
    paths = sorted({path for path in listed.split("\0") if path})
    return {
        path: (ROOT / path).read_text(encoding="utf-8")
        for path in paths
        if (ROOT / path).is_file()
    }


def check_layers(packages: list[Package]) -> Iterator[str]:
    """Yield the violations of rules 1 to 4."""
    names = {package.name for package in packages}
    formats = {package.name for package in packages if package.is_format}
    for package in packages:
        for table, name, _ in package.dependencies():
            if name not in names or table == "dev-dependencies":
                continue
            edge = f"{package.path}: `{package.name}` depends on `{name}`"
            allowed = FOUNDATION_DEPENDENCIES.get(package.name)
            if name == TESTKIT:
                if (package.name, table) not in TESTKIT_CONSUMERS:
                    yield f"{edge} outside [dev-dependencies]"
            elif allowed is not None and name not in allowed:
                yield f"{edge}, which is not below this foundation crate"
            elif package.is_format:
                if name not in formats and name != PARSER_CORE:
                    yield f"{edge}; a format crate depends only on `{PARSER_CORE}` and formats"
            elif name in formats and package.name not in FORMAT_CONSUMERS:
                yield f"{edge}; use the format through `fsmnt-drivers`"


def check_manifests(packages: list[Package]) -> Iterator[str]:
    """Yield the violations of rule 5."""
    for package in packages:
        for key in INHERITED_KEYS:
            if package.manifest.get("package", {}).get(key) != {"workspace": True}:
                yield f"{package.path}: `{key}` is not `{key}.workspace = true`"
        if package.manifest.get("lints") != {"workspace": True}:
            yield f"{package.path}: `[lints]` is not `workspace = true`"
        for table, name, value in package.dependencies():
            if not (isinstance(value, dict) and value.get("workspace") is True):
                yield f"{package.path}: `{name}` of [{table}] does not come from the workspace"


def check_lints(root_manifest: dict) -> Iterator[str]:
    """Yield the violations of rule 6."""
    tables = root_manifest.get("workspace", {}).get("lints", {})
    for table, lints in REQUIRED_LINTS.items():
        for lint in lints:
            value = tables.get(table, {}).get(lint)
            level = value.get("level") if isinstance(value, dict) else value
            if level != "deny":
                yield f"Cargo.toml: [workspace.lints.{table}] sets `{lint}` to {level!r}, not `deny`"


def check_sources(sources: dict[str, str]) -> Iterator[str]:
    """Yield the violations of rules 7, 8 and 10."""
    for path, text in sources.items():
        lines = len(text.splitlines())
        if lines > MAX_LINES:
            yield f"{path}: {lines} lines, more than {MAX_LINES}; split it by responsibility"
        for match in GLOB_REEXPORT.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            yield f"{path}:{line}: a glob re-export; name each item"
        for match in CODE_FROM_PATH.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            yield f"{path}:{line}: code from a path; use a plain `mod`"


def check_targets(targets: Iterable[str]) -> Iterator[str]:
    """Yield the violations of rule 9."""
    for name in targets:
        if not KEBAB_CASE.fullmatch(name):
            yield f"target `{name}`: the name is not in kebab case"


def self_test() -> int:
    """Run each check over planted violations and return the exit status."""
    clean = {
        "package": {key: {"workspace": True} for key in INHERITED_KEYS},
        "lints": {"workspace": True},
    }
    inherited = {"workspace": True}

    def planted(name: str, directory: str, **tables: dict) -> Package:
        return Package(name, directory, {**clean, **tables})

    packages = [
        planted("fsmnt-vfs", "crates/fsmnt-vfs/", dependencies={"fsmnt-device": inherited}),
        planted("fsmnt-device", "crates/fsmnt-device/"),
        planted("fsmnt-drivers", "crates/fsmnt-drivers/", dependencies={"fs-a": inherited}),
        planted(TESTKIT, "crates/fsmnt-testkit/"),
        planted(
            "fs-a",
            f"{FORMAT_DIRECTORY}fs-a/",
            target={"cfg(unix)": {"dependencies": {"fsmnt-vfs": inherited}}},
            **{"dev-dependencies": {TESTKIT: inherited}},
        ),
        planted("fsmnt", "", dependencies={"fs-a": inherited, TESTKIT: inherited}),
        planted(
            KERNEL_CHECK,
            "crates/fsmnt-kernel-check/",
            **{"build-dependencies": {TESTKIT: inherited}},
        ),
        Package("bare", "crates/bare/", {"dependencies": {"libc": "0.2"}}),
    ]
    lints = {table: dict.fromkeys(names, "deny") for table, names in REQUIRED_LINTS.items()}
    lints["rust"]["warnings"] = {"level": "deny", "priority": -2}
    lints["rust"]["missing_docs"] = "warn"
    del lints["clippy"]["pedantic"]
    sources = {
        "long.rs": "\n" * (MAX_LINES + 1),
        "full.rs": "\n" * MAX_LINES,
        "glob.rs": "use a::*;\npub(crate) use b::*;\npub use c::*;\npub use d::{\n    e::*,\n};\n",
        "path.rs": '#[path = "b/c.rs"]\nmod c;\ninclude!("d.rs");\nlet e = include_bytes!("e");\n',
    }
    found = {
        "layers": (list(check_layers(packages)), 4),
        "manifests": (list(check_manifests(packages)), len(INHERITED_KEYS) + 2),
        "lints": (list(check_lints({"workspace": {"lints": lints}})), 2),
        "sources": (list(check_sources(sources)), 5),
        "targets": (list(check_targets(["api", "real-image", "real_image", "Shell"])), 2),
    }
    failed = [name for name, (violations, count) in found.items() if len(violations) != count]
    for name in failed:
        violations, count = found[name]
        sys.stderr.write(f"self-test: {name}: expected {count} violations, found {violations}\n")
    if not failed:
        print("self-test: every planted violation was found")
    return 1 if failed else 0


def main(arguments: list[str]) -> int:
    """Run the checks and return the exit status."""
    if arguments == ["--self-test"]:
        return self_test()
    if arguments:
        sys.stderr.write("usage: check_layer_policy.py [--self-test]\n")
        return 1
    metadata = cargo_metadata()
    packages = workspace_packages(metadata)
    sources = rust_sources()
    root_manifest = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    violations = [
        *check_layers(packages),
        *check_manifests(packages),
        *check_lints(root_manifest),
        *check_sources(sources),
        *check_targets(named_targets(metadata)),
    ]
    for violation in violations:
        sys.stderr.write(f"{violation}\n")
    if violations:
        return 1
    print(f"layer policy: {len(packages)} packages and {len(sources)} Rust files pass")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
