#!/bin/bash
# Makes real.gz from volume groups that lvm2 and the kernel make on loop devices.
#
# It needs root, lvm2, perl, gzip and the kernel modules dm-raid, dm-mirror,
# dm-zero, dm-snapshot and dm-thin-pool. On a PC with Docker:
#
#   docker run --rm --privileged -v /lib/modules:/lib/modules -v "$PWD:/out" \
#     debian:stable bash -c 'apt-get update && apt-get install -y lvm2 kmod \
#     thin-provisioning-tools perl && bash /out/gen-fixtures.sh /out/real.gz'
#
# Each sector of each volume gets a tag: the name, the number of the sector, and
# an MD5 that makes the tag different from a parity. Then the script finds the
# tags on the disks. So the recorded places come from the kernel, not from the
# parser under test. real.gz holds text lines:
#
#   disk <group> <index> <bytes of the disk>
#   data <group> <index> <offset> <bytes in hex>   (label, header, text, superblocks)
#   run <group> <volume> <sector in the volume> <index> <sector on the disk> <sectors>
#   image <group> <volume> <image> <chunk> <first bytes of the chunk in hex>   (parity)
set -euo pipefail
out=${1:?the output file}
work=$(mktemp -d)
loops=()
groups=()
cleanup() {
    for group in "${groups[@]}"; do vgchange -qq -an "$group" || true; done
    for loop in "${loops[@]}"; do losetup -d "$loop" || true; done
    rm -rf "$work"
}
trap cleanup EXIT

export LVM_SUPPRESS_FD_WARNINGS=1
for module in dm-raid raid1 raid10 raid456 dm-mirror dm-zero dm-snapshot dm-thin-pool; do
    modprobe "$module"
done
mkdir -p "$work/etc"
export LVM_SYSTEM_DIR=$work/etc
cat > "$work/etc/lvm.conf" <<CONF
activation { udev_sync = 0 udev_rules = 0 monitoring = 0 raid_region_size = 64 }
devices { use_devicesfile = 0 obtain_device_list_from_udev = 0 scan_lvs = 0 global_filter = [ "a|^/dev/loop|", "r|.*|" ] }
backup { backup = 0 archive = 0 }
CONF

# disk <group> <index> <MiB>: sets `dev`.
disk() {
    truncate -s "$3M" "$work/$1.$2"
    dev=$(losetup -f | cut -d" " -f1)
    [ -b "$dev" ] || mknod "$dev" b 7 "${dev#/dev/loop}"
    losetup "$dev" "$work/$1.$2"
    loops+=("$dev")
}
# tag <group> <volume> [name in the tag]
tag() {
    perl -MDigest::MD5=md5 -e '
        my ($path, $name) = @ARGV;
        open(my $f, "+<", $path) or die "$path: $!";
        seek($f, 0, 2); my $sectors = tell($f) / 512; seek($f, 0, 0);
        for my $n (0 .. $sectors - 1) {
            my $tag = pack("a8 a24 Q<", "FSMNTTAG", $name, $n);
            print $f pack("a512", $tag . md5($tag)) or die;
        }
        close($f) or die;' "/dev/$1/$2" "${3:-$2}"
    sync "/dev/$1/$2"
}
# images <group> <volume>: the first chunks of 16 KiB of each image of a RAID.
images() {
    local image device
    for image in 0 1 2 3 4; do
        device=/dev/mapper/$1-${2}_rimage_$image
        [ -e "$device" ] || break
        dd if="$device" iflag=direct bs=16k count=5 status=none |
            perl -e "
                my \$chunk = 0;
                while (read(STDIN, my \$s, 16384) == 16384) {
                    print \"image $1 $2 $image \$chunk \", unpack(\"H112\", \$s), \"\\n\";
                    \$chunk++;
                }" >> "$work/real"
    done
}
wait_sync() {
    for _ in $(seq 200); do
        lvs --noheadings -o sync_percent "$1" | grep -Eqv '^ *(100.00)? *$' || return 0
        sleep 0.1
    done
    echo "$1 does not get in sync" >&2
    return 1
}
record() {
    vgchange -qq -an "$1"
    sync
    perl -MDigest::MD5=md5 -e '
        my ($work, $group) = @ARGV;
        my @runs;
        for (my $disk = 0; open(my $f, "<", "$work/$group.$disk"); $disk++) {
            binmode($f); my $s; my $n = 0; my ($label, %want);
            while (read($f, $s, 512) == 512) {
                if (substr($s, 0, 8) eq "LABELONE" && $n < 4) { $want{$n} = 1; }
                elsif (substr($s, 4, 16) eq " LVM2 x[5A%r0N*>") {
                    $want{$n} = 1;
                    my ($start, $size, $at, $length) = unpack("x24 Q< Q< Q< Q<", $s);
                    for (my $i = 0; $i < $length + $at % 512; $i += 512) {
                        my $o = $at - $at % 512 + $i;
                        $o = $o - $size + 512 if $o >= $size;
                        $want{($start + $o) / 512} = 1;
                    }
                }
                elsif (substr($s, 0, 4) eq "DmRd") { $want{$n} = 1; }
                elsif (substr($s, 0, 8) eq "FSMNTTAG" && md5(substr($s, 0, 40)) eq substr($s, 40, 16)) {
                    my ($name, $sector) = unpack("x8 Z24 Q<", $s);
                    my $last = $runs[-1];
                    if ($last && $last->[0] eq $name && $last->[2] == $disk
                        && $last->[1] + $last->[4] == $sector && $last->[3] + $last->[4] == $n) {
                        $last->[4]++;
                    } else { push @runs, [$name, $sector, $disk, $n, 1]; }
                }
                $n++;
            }
            print "disk $group $disk ", $n * 512, "\n";
            for my $sector (sort { $a <=> $b } keys %want) {
                seek($f, $sector * 512, 0); read($f, $s, 512);
                $s =~ s/\0+$//;
                print "data $group $disk ", $sector * 512, " ", unpack("H*", $s), "\n";
            }
        }
        print "run $group @$_\n" for sort { $a->[0] cmp $b->[0] || $a->[1] <=> $b->[1] } @runs;
    ' "$work" "$1" >> "$work/real"
}

# One of each type, on fragmented disks. Only two disks have a metadata area.
groups+=(types)
devs=()
for index in 0 1 2 3 4 5; do
    disk types $index 24
    devs+=("$dev")
    if [ $index -ge 2 ]; then pvcreate -qq --metadatacopies 0 "$dev"; else pvcreate -qq "$dev"; fi
done
vgcreate -qq -s 64k types "${devs[@]}"
make() { lvcreate -qq -y -Wn -Zn "$@" types; }
lvcreate -qq -y -Wn -Zn -n linear -l 7 types "${devs[0]}"
make -n striped -i 3 -I 8k -l 9
make -n mirror --type mirror -m 1 --mirrorlog core -l 6
make -n raid0 --type raid0 -i 3 -I 16k -l 9
make -n raid0_meta --type raid0_meta -i 2 -I 16k -l 8
make -n raid1 --type raid1 -m 2 -l 6
make -n raid10 --type raid10 -m 1 -i 2 -I 16k -l 8
make -n raid4 --type raid4 -i 2 -I 16k -l 8
for type in raid5_ls raid5_la raid5_rs raid5_ra raid5_n; do
    make -n $type --type $type -i 3 -I 16k -l 9
done
for type in raid6_zr raid6_nr raid6_nc raid6_n_6 raid6_ls_6 raid6_la_6 raid6_rs_6 raid6_ra_6; do
    make -n $type --type $type -i 3 -I 16k -l 9
done
# Each of these goes on in a second piece, in the middle of the rotation.
for name in linear striped raid1 raid10 raid4; do
    lvextend -qq -l +12 "types/$name"
done
for name in raid5_ls raid5_la raid5_rs raid5_ra raid6_zr raid6_nr raid6_nc raid6_ra_6; do
    lvextend -qq -l +6 "types/$name"
done
make -n zero --type zero -l 2
make -n error --type error -l 2
wait_sync types
for name in linear striped mirror raid0 raid0_meta raid1 raid10 raid4 raid5_{ls,la,rs,ra,n} \
    raid6_{zr,nr,nc,n_6,ls_6,la_6,rs_6,ra_6}; do
    tag types $name
done
for name in raid4 raid5_{ls,la,rs,ra,n} raid6_{zr,nr,nc,n_6,ls_6,la_6,rs_6,ra_6}; do
    images types $name
done
lvcreate -qq -s -n snap -l 2 types/linear
lvcreate -qq --type thin-pool -n pool -l 32 types
lvcreate -qq --type thin -V 1m --thinpool pool -n thin types
record types

# A disk goes away, the volumes change, and the disk comes back.
groups+=(stale)
devs=()
for index in 0 1 2; do
    disk stale $index 8
    devs+=("$dev")
done
pvcreate -qq "${devs[@]}"
vgcreate -qq -s 64k stale "${devs[@]}"
lvcreate -qq -y -Wn -Zn --type raid1 -m 1 -n raid1 -l 4 stale "${devs[0]}" "${devs[2]}"
lvcreate -qq -y -Wn -Zn --type raid5 -i 2 -I 16k -n raid5 -l 4 stale
wait_sync stale
tag stale raid1 raid1-old
tag stale raid5 raid5-old
vgchange -qq -an stale
losetup -d "${devs[0]}"
vgchange -qq -ay --activationmode degraded stale
tag stale raid1
tag stale raid5
vgchange -qq -an stale
losetup "${devs[0]}" "$work/stale.0"
record stale

gzip -9 -n < "$work/real" > "$out"
ls -l "$out"
