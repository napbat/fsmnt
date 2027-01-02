"""Writes and deletes files for gen-deleted.sh.

Each line of the output has what happened to a file, its path, its length and the SHA-256
of its last content. The words are:

  free        nobody used the space or the inode again
  inode       another file has the inode now, and maybe the space
  reused      another file has the space now
  was-reused  another file had the space, and it is deleted too
  late        the last change and the deletion are one transaction
  live        the file is still there
"""

import hashlib
import os
import sys

root, script = sys.argv[1:]
known = {}


def text(name, length):
    """Bytes that no other file has, which compress well."""
    line = f"{name} ".encode()
    return b"".join(line + b"%d\n" % number for number in range(length // len(line) + 1))[:length]


def at(path):
    return os.path.join(root, path)


def note(path, data):
    known[path] = (len(data), hashlib.sha256(data).hexdigest())


def write(path, length, name=None):
    data = text(name or path, length)
    with open(at(path), "wb") as file:
        file.write(data)
    note(path, data)


def delete(path, what):
    os.remove(at(path))
    print(what, path, *known.pop(path), sep="\t")


def fragmented(path, other, pieces, length):
    """Two files that grow in turn."""
    first, second = text(path, pieces * length), text(other, pieces * length)
    for data, target in ((first, path), (second, other)):
        open(at(target), "wb").close()
        note(target, data)
    for index in range(pieces):
        for data, target in ((first, path), (second, other)):
            with open(at(target), "ab") as file:
                file.write(data[index * length : (index + 1) * length])
                file.flush()
                os.fsync(file.fileno())


def live():
    for path, values in sorted(known.items()):
        print("live", path, *values, sep="\t")


def basic():
    block = os.statvfs(root).f_bsize
    for name in ("docs/old", "gone/below", "many"):
        os.makedirs(at(name))
    write("docs/kept.txt", 5000)
    write("docs/old/small.txt", 6)
    write("docs/old/empty.txt", 0)
    write("docs/old/one-block.txt", block)
    write("docs/old/large.bin", 1_500_000)
    write("docs/a name with a length that needs more than one record ä €.txt", 3000)
    fragmented("docs/fragmented.bin", "docs/kept-fragmented.bin", 30, 2 * block)
    for number in range(150):
        write(f"many/file-{number:03}", 10 + 37 * number)
    write("gone/orphan.txt", 7000)
    write("gone/below/deep.txt", 800)
    write("docs/reused-inode.txt", 2 * block)
    write("docs/moved-old-name.txt", 900)
    write("docs/was-reused.txt", 3 * block)
    write("docs/late.txt", block)
    # A hole at the start, in the middle and at the end.
    data = bytearray(40 * block)
    data[5 * block : 7 * block] = text("sparse", 2 * block)
    with open(at("docs/sparse.bin"), "wb") as file:
        file.seek(5 * block)
        file.write(data[5 * block : 7 * block])
        file.truncate(len(data))
    note("docs/sparse.bin", bytes(data))
    os.symlink("kept.txt", at("docs/link"))
    os.sync()

    os.rename(at("docs/moved-old-name.txt"), at("docs/moved.txt"))
    known["docs/moved.txt"] = known.pop("docs/moved-old-name.txt")
    os.remove(at("docs/link"))
    os.sync()

    delete("docs/was-reused.txt", "was-reused")
    os.sync()
    # It gets the first free blocks, as the files after it.
    write("docs/second-owner.txt", 3 * block)
    os.sync()
    delete("docs/second-owner.txt", "free")
    os.sync()

    delete("docs/reused-inode.txt", "inode")
    os.sync()
    write("docs/new-owner.txt", 300)
    os.sync()

    for name in ("small.txt", "empty.txt", "one-block.txt", "large.bin"):
        delete(f"docs/old/{name}", "free")
    delete("docs/a name with a length that needs more than one record ä €.txt", "free")
    delete("docs/fragmented.bin", "free")
    delete("docs/sparse.bin", "free")
    os.sync()
    for number in range(0, 150, 2):
        delete(f"many/file-{number:03}", "free")
    os.sync()
    delete("gone/orphan.txt", "free")
    delete("gone/below/deep.txt", "free")
    os.rmdir(at("gone/below"))
    os.rmdir(at("gone"))
    os.sync()

    data = text("docs/late.txt", 5 * block)
    with open(at("docs/late.txt"), "r+b") as file:
        file.write(data)
    note("docs/late.txt", data)
    delete("docs/late.txt", "late")
    os.sync()


def wrapped():
    """The journal has 1024 blocks of 1 KiB. The changes fill it several times."""
    os.makedirs(at("first"))
    for number in range(60):
        write(f"first/old-{number:02}", 3000 + number)
    os.sync()
    for number in range(60):
        delete(f"first/old-{number:02}", "free")
    os.sync()
    for turn in range(400):
        write(f"kept-{turn % 7}", 100 + turn)
        os.sync()
    os.makedirs(at("last"))
    for number in range(20):
        write(f"last/new-{number:02}", 3000 + number)
    os.sync()
    for number in range(20):
        delete(f"last/new-{number:02}", "free")
    os.sync()


def full():
    """A file that fills the volume gets the space of all deleted files."""
    for number in range(10):
        write(f"old-{number}", 20_000 + number)
    os.sync()
    for number in range(10):
        # The large file gets the inode of the first one.
        delete(f"old-{number}", "was-reused")
    os.sync()
    space = os.statvfs(root)
    write("large", (space.f_bavail - 30) * space.f_bsize)
    os.sync()
    delete("large", "reused")
    os.sync()
    write("second", 300_000)
    os.sync()


{"basic": basic, "wrapped": wrapped, "full": full}[script]()
live()
