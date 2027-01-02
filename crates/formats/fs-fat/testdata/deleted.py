"""Writes and deletes files for gen-deleted.sh, here and in fs-exfat.

Each line of the output has what happened to a file, its path, its length and the SHA-256
of its last content. The words are:

  free        nobody used the space again
  parts       the same, but the file is not in one piece
  twice       the same, but the file had another name before
  reused      another file has the space now
  was-reused  another file had the space, and it is deleted too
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


def write(path, length):
    data = text(path, length)
    with open(at(path), "wb") as file:
        file.write(data)
    note(path, data)


def delete(path, what="free"):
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
    for name in ("docs/old", "gone/below", "many", "moved-directory"):
        os.makedirs(at(name))
    write("docs/kept.txt", 5000)
    write("docs/old/small.txt", 6)
    write("docs/old/empty.txt", 0)
    write("docs/old/one-cluster.txt", block)
    write("docs/old/large.bin", 300_000)
    write("docs/old/SHORT.TXT", 2 * block)
    write("docs/a name with a length that needs more than one slot ä €.txt", 3000)
    write("docs/thirteen.txt", 100)
    fragmented("docs/fragmented.bin", "docs/kept-fragmented.bin", 10, 2 * block)
    for number in range(100):
        write(f"many/file-{number:03}", 10 + 37 * number)
    for number in range(40):
        write(f"gone/file-{number:02}", 500 + number)
    write("gone/below/deep.txt", 800)
    write("docs/old-name.txt", 900)
    write("docs/temporary.txt", 3 * block)
    write("moved-directory/inside.txt", 700)
    os.sync()

    # The entries of the old names stay, with the clusters of the files in use.
    os.rename(at("docs/old-name.txt"), at("docs/new-name.txt"))
    known["docs/new-name.txt"] = known.pop("docs/old-name.txt")
    os.rename(at("moved-directory"), at("docs/directory"))
    known["docs/directory/inside.txt"] = known.pop("moved-directory/inside.txt")
    os.rename(at("docs/temporary.txt"), at("docs/renamed.txt"))
    known["docs/renamed.txt"] = known.pop("docs/temporary.txt")
    os.sync()
    delete("docs/renamed.txt", "twice")

    for name in ("small.txt", "empty.txt", "one-cluster.txt", "large.bin", "SHORT.TXT"):
        delete(f"docs/old/{name}")
    delete("docs/a name with a length that needs more than one slot ä €.txt")
    delete("docs/thirteen.txt")
    delete("docs/fragmented.bin", "parts")
    delete("docs/directory/inside.txt")
    for number in range(0, 100, 2):
        delete(f"many/file-{number:03}")
    for number in range(40):
        delete(f"gone/file-{number:02}")
    delete("gone/below/deep.txt")
    os.rmdir(at("gone/below"))
    os.rmdir(at("gone"))
    os.sync()


def full():
    """A file that fills the volume gets the space of all deleted files."""
    os.makedirs(at("old"))
    os.makedirs(at("new"))
    for number in range(10):
        write(f"old/file-{number}", 20_000 + number)
    os.sync()
    for number in range(10):
        delete(f"old/file-{number}", "was-reused")
    os.sync()
    space = os.statvfs(root)
    write("large", space.f_bavail * space.f_bsize)
    os.sync()
    delete("large", "reused")
    os.sync()
    # The entry of the large file stays, because this one is in another directory.
    write("new/second", 300_000)
    os.sync()


{"basic": basic, "full": full}[script]()
live()
