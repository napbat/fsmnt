"""Runs in the guest: compares each volume with its list of files."""

import hashlib
import pathlib
import stat
import subprocess
import sys

IMAGES = pathlib.Path("/out")
MOUNT = pathlib.Path("/tmp/volume")


def describe(path: pathlib.Path) -> str:
    """Return one line of the list for a path."""
    status = path.lstat()
    content = b""
    if stat.S_ISLNK(status.st_mode):
        content = str(path.readlink()).encode()
    elif stat.S_ISREG(status.st_mode):
        content = path.read_bytes()
    digest = hashlib.sha256(content).hexdigest()
    name = path.relative_to(MOUNT)
    times = f"{int(status.st_mtime)} {int(status.st_ctime)}"
    return f"{status.st_mode:o} {status.st_uid} {status.st_gid} {times} {digest} /{name}"


def main() -> None:
    """Mount and compare all volumes."""
    subprocess.run(["dmesg", "--console-level", "1"], check=True)
    subprocess.run(["modprobe", "--all", "loop", "qnx6"], check=True)
    MOUNT.mkdir()
    images = sorted(IMAGES.glob("*.img"))
    wrong = not images
    for image in images:
        command = ["mount", "-t", "qnx6", "-o", "ro,loop", str(image), str(MOUNT)]
        subprocess.run(command, check=True)
        found = sorted(describe(path) for path in MOUNT.rglob("*"))
        subprocess.run(["umount", str(MOUNT)], check=True)
        expected = sorted(image.with_suffix(".txt").read_text().splitlines())
        print(image.name, len(found), "objects", "same" if found == expected else "DIFFERENT")
        for line in set(found) ^ set(expected):
            print("  ", line)
        wrong |= found != expected
    log = subprocess.run(["dmesg"], capture_output=True, text=True, check=True).stdout
    # The driver reports each short name that it passes on its way to a long one.
    harmless = "undefined filename size"
    lines = [line for line in log.splitlines() if "qnx6" in line and harmless not in line]
    print("\n".join(lines))
    if wrong or "error" in "".join(lines):
        sys.exit(1)


main()
