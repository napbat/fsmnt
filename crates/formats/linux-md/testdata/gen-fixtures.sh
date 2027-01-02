#!/usr/bin/env bash
# Makes arrays.txt: the metadata of real md arrays, and where the kernel put
# their data. Git tracks the result. It needs Docker, and a kernel with the md
# modules (the one of WSL 2 has them).
#
# For each array, the script writes blocks that hold their own number through
# the kernel, stops the array, and looks for the blocks on the members.
#
#   array NAME
#   member LENGTH             then the bytes of this member that are kept:
#   like                      start with the bytes of the member before
#   @OFFSET HEX HEX*COUNT ..  a run of one repeated 16-bit unit has a count
#   data BLOCK=M:B,M:B ..     block BLOCK of the volume is block B of member M
#   size BYTES                the size that the kernel gives to the volume
#   parity M M ..             the member with P in stripe 0, 1, ..
#   end
#
# A block has 4096 bytes. Offsets and lengths are decimal.
set -euo pipefail
cd "$(dirname "$0")"
MSYS_NO_PATHCONV=1 docker run --rm -i --privileged -v /lib/modules:/lib/modules:ro debian:stable sh -c '
  (apt-get update && apt-get install -y kmod mdadm python3) >/dev/null 2>&1
  for m in linear raid0 raid1 raid10 raid456; do modprobe $m; done
  for i in $(seq 0 127); do [ -e /dev/loop$i ] || mknod /dev/loop$i b 7 $i; done
  cat >/gen.py; python3 /gen.py' >arrays.txt <<'PYTHON'
import atexit, functools, os, struct, subprocess, sys, time

os.environ.update(MDADM_NO_UDEV="1", IMSM_NO_PLATFORM="1", IMSM_DEVNAME_AS_SERIAL="1")
BLOCK, CHUNK, MIB = 4096, 65536, 1 << 20
MD = "/dev/md121"


def sh(command, check=True):
    done = subprocess.run(command, shell=True, capture_output=True, text=True, input="y\n")
    if check and done.returncode:
        sys.exit(f"{command}\n{done.stdout}{done.stderr}")
    return done.stdout


atexit.register(lambda: sh(f"mdadm --stop {MD}", check=False))


def encode(data):
    units = [data[i:i + 2].hex() for i in range(0, len(data), 2)]
    out, text, i = [], "", 0
    while i < len(units):
        j = i
        while j < len(units) and units[j] == units[i]:
            j += 1
        if j - i >= 6:
            if text:
                out.append(text)
            out.append(f"{units[i]}*{j - i}")
            text, i = "", j
        else:
            text, i = text + units[i], i + 1
    return " ".join(out + ([text] if text else []))


def pattern(n):
    # The product tells a block from the XOR of others.
    return struct.pack("<QQ", n, (n + 1) * 0x9E3779B97F4A7C15 % (1 << 64))


def differences(start, old, new):
    step = 8
    for i in range(0, len(new), step):
        if old[i:i + step] != new[i:i + step]:
            print(f"@{start + i}", encode(new[i:i + step]))


class Array:
    def __init__(self, name, sizes):
        self.name = name
        self.files = [f"/tmp/{name}.{i}" for i in range(len(sizes))]
        for path, size in zip(self.files, sizes):
            with open(path, "wb") as file:
                file.truncate(int(size * MIB))
        self.loops = [sh(f"losetup -f --show {path}").strip() for path in self.files]
        atexit.register(self.release)

    def create(self, options, count=None, devices=None):
        devices = devices or self.loops
        sh(f"mdadm -C {MD} --run --homehost=fixture --name={self.name} "
           f"-n {count or len(devices)} {options} {' '.join(devices)}")
        return self

    def fill(self):
        fd = os.open(MD, os.O_RDWR)
        self.size = os.lseek(fd, 0, os.SEEK_END)
        os.lseek(fd, 0, os.SEEK_SET)
        for n in range(self.size // BLOCK):
            os.write(fd, pattern(n) * (BLOCK // 16))
        os.fsync(fd)
        os.close(fd)
        return self

    def stop(self):
        sh(f"mdadm --stop {MD}")
        return self

    def release(self):
        for loop in self.loops:
            sh(f"losetup -d {loop}", check=False)

    def places(self, images):
        found = {}
        for member, image in enumerate(images):
            for offset in range(0, len(image), BLOCK):
                n, = struct.unpack_from("<Q", image, offset)
                if n < self.size // BLOCK and image[offset:offset + BLOCK] == pattern(n) * (BLOCK // 16):
                    found.setdefault(n, []).append((member, offset // BLOCK))
        return found

    def emit(self, keep, parity=0):
        self.release()
        images = [open(path, "rb").read() for path in self.files]
        print("array", self.name)
        last = None
        for image in images:
            print("member", len(image))
            kept = [(s, image[s:s + n]) for s, n in keep(image) if any(image[s:s + n])]
            like = last and [s for s, _ in last] == [s for s, _ in kept]
            if like:
                print("like")
            for index, (start, data) in enumerate(kept):
                if like:
                    differences(start, last[index][1], data)
                else:
                    print(f"@{start}", encode(data))
            last = kept
        if hasattr(self, "size"):
            print("size", self.size)
            found = self.places(images)
            step = CHUNK // BLOCK
            chunks = range(0, self.size // BLOCK, step)
            if len(chunks) > (60 if parity else 120):
                chunks = list(chunks[:40]) + list(chunks[-2:])
            if parity or len(images) > 2:
                places = (f"{n}=" + ",".join(f"{m}:{b}" for m, b in found[n]) for n in chunks)
                print("data", " ".join(places))
            if parity:
                self.check_parity(images, found, parity)
        print("end")
        for path in self.files:
            os.remove(path)

    def check_parity(self, images, found, count):
        """Finds P, and checks the order of the data columns in Q."""
        width = len(images)
        base = min(b for m, b in found[0])
        rows = {}
        for n in found:
            (m, b), = found[n]
            rows.setdefault(b, set()).add(m)
        line = []
        for stripe in range(min(2 * width, (self.size // CHUNK) // (width - count))):
            b = base + stripe * CHUNK // BLOCK + 1
            block = lambda m: images[m][b * BLOCK:][:16]
            data = sorted(rows[b])
            xor = bytes(functools.reduce(lambda x, y: [i ^ j for i, j in zip(x, y)], map(block, data)))
            rest = [m for m in range(width) if m not in data]
            p = next(m for m in rest if block(m) == xor)
            line.append(p)
            if count == 2:
                q, = (m for m in rest if m != p)
                after = [(q + 1 + i) % width for i in range(width)]
                after = [m for m in after if m in data]
                ddf = self.name.startswith("raid6-ddf")
                total = bytes(16)
                for power, m in (enumerate(after) if not ddf else ((m, m) for m in data)):
                    value = block(m)
                    for _ in range(power):
                        value = bytes(((v << 1) ^ (0x1D if v & 0x80 else 0)) & 0xFF for v in value)
                    total = bytes(x ^ y for x, y in zip(total, value))
                assert total == block(q), f"{self.name}: Q of stripe {stripe}"
        print("parity", *line)


def start(image):
    return [(0, 8192)]


def end(image):
    return [(len(image) - 8192, 4096)]


def old(image):
    return [(len(image) - 65536, 4096)]


def tail(image):
    return [(len(image) - 257 * 512, 512), (len(image) - 1024, 1024)]


EVEN = "--assume-clean --bitmap=none --chunk=64"
V12, V11, V10, V09 = (f"-e {v} {'--data-offset=1M' if v > '1.0' else ''}" for v in ("1.2", "1.1", "1.0", "0.90"))

Array("linear", [2, 3, 2.5]).create(f"{V12} -l linear").fill().stop().emit(start)
Array("raid0", [2, 2, 2]).create(f"{V12} -l 0 --chunk=64").fill().stop().emit(start)
ZONES = [2, 3.0625, 2.5, 3.0625]
Array("raid0-original", ZONES).create(f"{V12} -l 0 --chunk=64 --layout=original").fill().stop().emit(start)
Array("raid0-alternate", ZONES).create(f"{V11} -l 0 --chunk=64 --layout=alternate").fill().stop().emit(start)
Array("raid1", [1, 1, 1]).create(f"{V10} -l 1 {EVEN.replace('--chunk=64', '')}").fill().stop().emit(end)
Array("raid4", [2.5] * 4).create(f"{V12} -l 4 {EVEN}").fill().stop().emit(start, 1)
for n, layout in enumerate(["left-asymmetric", "right-asymmetric", "left-symmetric", "right-symmetric",
                            "parity-first", "parity-last"]):
    version = V11 if n % 2 else V12
    Array(f"raid5-{layout}", [2.5] * 4).create(f"{version} -l 5 {EVEN} --layout={layout}").fill().stop().emit(start, 1)
for layout in ["left-asymmetric", "right-asymmetric", "left-symmetric", "right-symmetric", "parity-first",
               "parity-last", "ddf-zero-restart", "ddf-N-restart", "ddf-N-continue", "left-asymmetric-6",
               "right-asymmetric-6", "left-symmetric-6", "right-symmetric-6", "parity-first-6"]:
    Array(f"raid6-{layout}", [2.5] * 5).create(f"{V12} -l 6 {EVEN} --layout={layout}").fill().stop().emit(start, 2)
for layout, count in [("n2", 4), ("n2", 5), ("n3", 4)]:
    Array(f"raid10-{layout}-{count}", [2] * count).create(f"{V12} -l 10 {EVEN} --layout={layout}").fill().stop().emit(start)
for layout in ["f2", "o2"]:
    Array(f"raid10-{layout}", [2] * 3).create(f"{V12} -l 10 {EVEN} --layout={layout}").stop().emit(start)

# The old format. `swapped` has the byte order of big-endian computers: each word is swapped, and the
# halves of the event counter change places. mdadm reads it as the format 0.swap.
Array("old-linear", [1, 1.5, 1]).create(f"{V09} -l linear").fill().stop().emit(old)
Array("old-raid5", [1] * 3).create(f"{V09} -l 5 {EVEN}").fill().stop().emit(old, 1)
array = Array("old-swapped", [1] * 3).create(f"{V09} -l 5 {EVEN}").stop()
for path in array.files:
    with open(path, "r+b") as file:
        file.seek(MIB - 65536)
        words = list(struct.unpack("<1024I", file.read(4096)))
        words[39], words[40], words[41], words[42] = words[40], words[39], words[42], words[41]
        file.seek(MIB - 65536)
        file.write(struct.pack(">1024I", *words))
sh("sync; echo 3 >/proc/sys/vm/drop_caches")
report = sh(f"mdadm -E -e 0.swap {array.loops[1]}")
assert "- correct" in report and "left-symmetric" in report, report
array.emit(old)

# States. `frozen` stops each recovery before it starts.
def freeze():
    with open("/sys/block/md121/md/sync_action", "w") as file:
        file.write("frozen")


array = Array("failed", [2] * 4).create(f"{V12} -l 1 {EVEN.replace('--chunk=64', '')} -x 1", 3)
freeze()
sh(f"mdadm {MD} --fail {array.loops[1]}")
time.sleep(1)
array.stop().emit(start)

array = Array("recovering", [34] * 3)
sh("echo 100 >/proc/sys/dev/raid/speed_limit_max; echo 100 >/proc/sys/dev/raid/speed_limit_min")
array.create(f"{V12} -l 5 --bitmap=none --chunk=64")
time.sleep(1)
array.stop().emit(start)

array = Array("reshaping", [34] * 4)
array.create(f"{V12} -l 5 {EVEN}", 3, array.loops[:3])
sh(f"mdadm {MD} --add {array.loops[3]}")
sh(f"mdadm --grow {MD} -n 4 --backup-file=/tmp/backup")
time.sleep(1)
array.stop().emit(start)
sh("echo 200000 >/proc/sys/dev/raid/speed_limit_max")

array = Array("journal", [6] * 4)
array.create(f"{V12} -l 5 {EVEN.replace('--bitmap=none', '')} --write-journal {array.loops[3]}", 3, array.loops[:3])
array.stop().emit(start)

# Containers, which are not md arrays.
for name, metadata in [("ddf", "ddf"), ("imsm", "imsm")]:
    array = Array(name, [40] * 2)
    sh(f"mdadm -C /dev/md/{name} --run -e {metadata} -n 2 {' '.join(array.loops)}")
    sh(f"mdadm --stop /dev/md/{name}", check=False)
    array.emit(tail)
PYTHON
