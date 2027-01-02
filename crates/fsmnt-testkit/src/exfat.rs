//! Synthetic exFAT volumes.

use std::ops::Range;

/// The layout of an empty exFAT volume.
#[derive(Clone, Copy, Debug)]
pub struct EmptyExFat {
    /// The bytes of a sector: a power of two from 512 to 4096.
    pub sector_size: u32,
    /// The sectors of a cluster: a power of two.
    pub sectors_per_cluster: u32,
    /// The number of data clusters.
    pub clusters: u32,
}

impl EmptyExFat {
    /// The sectors of the main and the backup boot region.
    const BOOT_SECTORS: u32 = 24;

    /// The offset of the FAT.
    #[must_use]
    pub const fn fat_offset(&self) -> u32 {
        Self::BOOT_SECTORS * self.sector_size
    }

    const fn fat_sectors(&self) -> u32 {
        ((self.clusters + 2) * 4).div_ceil(self.sector_size)
    }

    /// The bytes of a cluster.
    #[must_use]
    pub const fn cluster_size(&self) -> u32 {
        self.sector_size * self.sectors_per_cluster
    }

    /// The offset of the first cluster, which has the number 2.
    #[must_use]
    pub const fn heap_offset(&self) -> u32 {
        (Self::BOOT_SECTORS + self.fat_sectors()) * self.sector_size
    }

    /// Build a clean volume. The bitmap, the up-case table and the root
    /// directory are its first clusters.
    ///
    /// # Panics
    ///
    /// Panics if the volume is too small for its own files.
    #[must_use]
    pub fn build(&self) -> Vec<u8> {
        let cluster_size = self.cluster_size();
        let table = upcase_table();
        let bitmap_length = self.clusters.div_ceil(8);
        let table_length = u32::try_from(table.len()).expect("the table has at most 128 KiB");
        let upcase_cluster = 2 + bitmap_length.div_ceil(cluster_size);
        let root_cluster = upcase_cluster + table_length.div_ceil(cluster_size);
        let used = root_cluster + 1 - 2;
        assert!(used <= self.clusters, "the volume holds its own files");

        let place = |cluster: u32| index(self.heap_offset() + (cluster - 2) * cluster_size);
        let mut image = vec![0_u8; place(self.clusters + 2)];
        self.write_boot_region(&mut image, root_cluster, used);

        let fat = index(self.fat_offset());
        put(&mut image, fat, &0xFFFF_FFF8_u32.to_le_bytes());
        put(&mut image, fat + 4, &0xFFFF_FFFF_u32.to_le_bytes());
        for chain in [
            2..upcase_cluster,
            upcase_cluster..root_cluster,
            root_cluster..root_cluster + 1,
        ] {
            put_chain(&mut image, fat, chain);
        }

        for bit in 0..used {
            image[place(2) + index(bit / 8)] |= 1 << (bit % 8);
        }
        put(&mut image, place(upcase_cluster), &table);
        let root = place(root_cluster);
        put(&mut image, root, &[0x81]);
        put(&mut image, root + 20, &2_u32.to_le_bytes());
        put(
            &mut image,
            root + 24,
            &u64::from(bitmap_length).to_le_bytes(),
        );
        put(&mut image, root + 32, &[0x82]);
        put(&mut image, root + 36, &checksum(&table, &[]).to_le_bytes());
        put(&mut image, root + 52, &upcase_cluster.to_le_bytes());
        put(
            &mut image,
            root + 56,
            &u64::from(table_length).to_le_bytes(),
        );
        image
    }

    fn write_boot_region(&self, image: &mut [u8], root_cluster: u32, used: u32) {
        let sector = index(self.sector_size);
        let volume = u64::try_from(image.len() / sector).expect("a small test volume");
        let shift = |size: u32| [u8::try_from(size.trailing_zeros()).expect("at most 31")];
        let percent = [u8::try_from(used * 100 / self.clusters).expect("at most 100")];
        let fields: [(usize, &[u8]); 16] = [
            (0x00, &[0xEB, 0x76, 0x90]),
            (0x03, b"EXFAT   "),
            (0x48, &volume.to_le_bytes()),
            (0x50, &Self::BOOT_SECTORS.to_le_bytes()),
            (0x54, &self.fat_sectors().to_le_bytes()),
            (0x58, &(self.heap_offset() / self.sector_size).to_le_bytes()),
            (0x5C, &self.clusters.to_le_bytes()),
            (0x60, &root_cluster.to_le_bytes()),
            (0x64, &0x1234_5678_u32.to_le_bytes()),
            (0x68, &0x0100_u16.to_le_bytes()),
            (0x6C, &shift(self.sector_size)),
            (0x6D, &shift(self.sectors_per_cluster)),
            (0x6E, &[1]),
            (0x6F, &[0x80]),
            (0x70, &percent),
            (0x1FE, &[0x55, 0xAA]),
        ];
        for (offset, bytes) in fields {
            put(image, offset, bytes);
        }
        for extended in 1..9 {
            let end = (extended + 1) * sector;
            put(image, end - 4, &0xAA55_0000_u32.to_le_bytes());
        }
        // The flags and the share in use can change without the checksum.
        let sum = checksum(&image[..11 * sector], &[106, 107, 112]);
        for bytes in image[11 * sector..12 * sector].as_chunks_mut::<4>().0 {
            *bytes = sum.to_le_bytes();
        }
        image.copy_within(..12 * sector, 12 * sector);
    }
}

fn index(offset: u32) -> usize {
    usize::try_from(offset).expect("a small test volume")
}

fn put(image: &mut [u8], offset: usize, bytes: &[u8]) {
    image[offset..offset + bytes.len()].copy_from_slice(bytes);
}

fn put_chain(image: &mut [u8], fat: usize, chain: Range<u32>) {
    for cluster in chain.clone() {
        let next = match cluster + 1 {
            next if next < chain.end => next,
            _ => 0xFFFF_FFFF,
        };
        put(image, fat + index(cluster) * 4, &next.to_le_bytes());
    }
}

/// The checksum of the boot region and of the up-case table.
fn checksum(bytes: &[u8], skip: &[usize]) -> u32 {
    bytes
        .iter()
        .enumerate()
        .filter(|(index, _)| !skip.contains(index))
        .fold(0_u32, |sum, (_, &byte)| {
            sum.rotate_right(1).wrapping_add(u32::from(byte))
        })
}

/// The upper case of each code unit, with the short form of the specification
/// for the units that stay the same.
fn upcase_table() -> Vec<u8> {
    let mut units = Vec::new();
    let mut same = 0_u16;
    for unit in 0..=u16::MAX {
        let upper = upper_case(unit);
        if upper == unit {
            same += 1;
            continue;
        }
        push_same(&mut units, same);
        same = 0;
        units.push(upper);
    }
    push_same(&mut units, same);
    units.into_iter().flat_map(u16::to_le_bytes).collect()
}

fn push_same(units: &mut Vec<u16>, count: u16) {
    if count > 0 {
        units.extend([0xFFFF, count]);
    }
}

fn upper_case(unit: u16) -> u16 {
    let Some(letter) = char::from_u32(u32::from(unit)) else {
        return unit;
    };
    let mut upper = letter.to_uppercase();
    match (upper.next(), upper.next()) {
        (Some(upper), None) if upper.is_ascii() == letter.is_ascii() => {
            u16::try_from(u32::from(upper)).unwrap_or(unit)
        }
        _ => unit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_clusters_are_in_use() {
        let layout = EmptyExFat {
            sector_size: 512,
            sectors_per_cluster: 8,
            clusters: 100,
        };
        let image = layout.build();
        // The bitmap, the table with at most 8 KiB, and the root directory.
        assert!(matches!(
            image[index(layout.heap_offset())],
            0b0111 | 0b1111
        ));
        assert_eq!(image[..12 * 512], image[12 * 512..24 * 512]);
    }
}
