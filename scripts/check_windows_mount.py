#!/usr/bin/env python3
"""Mount a directory with `fsmnt` on Windows, and use the volume.

The check needs the Dokany driver. It runs Git on a writable volume, because
Git creates, locks, renames and replaces files, and then makes sure that a
read-only volume refuses a change.

Run `python scripts/check_windows_mount.py PATH_OF_FSMNT`. The exit status is 0
when each step works.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

DRIVE = "Q:"
VOLUME = Path(f"{DRIVE}/")
GIT = ("git", "-c", "user.name=check", "-c", "user.email=check@localhost", "-c", "safe.directory=*")


def run(*command: str, cwd: Path | None = None) -> str:
    """Run `command`, print it, and return its standard output."""
    print("+", " ".join(command), flush=True)
    return subprocess.run(
        command, cwd=cwd, check=True, stdout=subprocess.PIPE, encoding="utf-8", timeout=60
    ).stdout


def wait_for(exists: bool) -> None:
    """Wait until the drive is there, or until it is gone."""
    deadline = time.monotonic() + 15
    while VOLUME.exists() != exists:
        if time.monotonic() > deadline:
            raise SystemExit(f"{DRIVE} is {'not there' if exists else 'still there'}")
        time.sleep(0.1)


@contextmanager
def mounted(program: str, source: Path, *options: str) -> Iterator[None]:
    """Mount `source` during the `with` block."""
    # The volume outlives this command, so it must not hold a pipe of the check.
    command = [program, "mount", str(source), DRIVE, "--detach", *options]
    print("+", " ".join(command), flush=True)
    subprocess.run(command, check=True, timeout=60)
    try:
        wait_for(exists=True)
        yield
    finally:
        run(program, "unmount", DRIVE)
        wait_for(exists=False)


def check_writable(program: str, source: Path) -> None:
    """Use Git on a writable volume, and compare the source."""
    with mounted(program, source, "--read-write"):
        repository = VOLUME / "repository"
        repository.mkdir()
        file = repository / "file.txt"
        run(*GIT, "init", "--quiet", cwd=repository)
        for text in ("first", "second"):
            file.write_text(text, encoding="utf-8")
            run(*GIT, "add", ".", cwd=repository)
            run(*GIT, "commit", "--quiet", "--message", text, cwd=repository)
        run(*GIT, "gc", "--quiet", cwd=repository)
        run(*GIT, "fsck", "--strict", cwd=repository)
        if (count := run(*GIT, "rev-list", "--count", "HEAD", cwd=repository).strip()) != "2":
            raise SystemExit(f"the repository has {count} commits, not 2")
    text = (source / "repository" / "file.txt").read_text(encoding="utf-8")
    if text != "second":
        raise SystemExit(f"the source holds {text!r}")


def check_read_only(program: str, source: Path) -> None:
    """Read a file of a read-only volume, and try to change the volume."""
    with mounted(program, source):
        text = (VOLUME / "repository" / "file.txt").read_text(encoding="utf-8")
        if text != "second":
            raise SystemExit(f"the volume holds {text!r}")
        try:
            (VOLUME / "new.txt").write_text("new", encoding="utf-8")
        except OSError as error:
            print(f"refused: {error}")
        else:
            raise SystemExit("the read-only volume took a new file")


def main(arguments: list[str]) -> int:
    """Run the checks and return the exit status."""
    if len(arguments) != 1:
        sys.stderr.write("usage: check_windows_mount.py PATH_OF_FSMNT\n")
        return 1
    program = str(Path(arguments[0]).resolve())
    # Git marks its objects as read-only, which stops a plain removal.
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as directory:
        source = Path(directory)
        check_writable(program, source)
        check_read_only(program, source)
    print("the volume works")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
