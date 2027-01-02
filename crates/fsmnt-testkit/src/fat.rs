//! Synthetic FAT volume builders for cross-crate integration tests.

/// Path of the regular file in [`three_cluster_fat16_image`].
pub const THREE_CLUSTER_FILE_PATH: &str = "/FILE.BIN";

/// Build a FAT16 image containing one 1,200-byte file across three clusters.
///
/// The returned tuple contains the volume bytes followed by the exact file
/// payload. Clusters 2, 3, and 4 form one chain, while their adjacent FAT
/// entries share a 512-byte table sector so cache behavior is deterministic.
#[must_use]
pub fn three_cluster_fat16_image() -> (Vec<u8>, Vec<u8>) {
    const SECTOR_SIZE: usize = 512;
    const TOTAL_SECTORS: usize = 4_104;
    const SECTORS_PER_FAT: usize = 17;
    const ROOT_DIRECTORY_SECTOR: usize = 1 + SECTORS_PER_FAT;
    const FIRST_DATA_SECTOR: usize = ROOT_DIRECTORY_SECTOR + 1;
    const FILE_SIZE: usize = 1_200;

    let mut image = vec![0_u8; TOTAL_SECTORS * SECTOR_SIZE];
    image[0..3].copy_from_slice(&[0xeb, 0x3c, 0x90]);
    image[3..11].copy_from_slice(b"MSDOS5.0");
    image[0x0b..0x0d].copy_from_slice(&512_u16.to_le_bytes());
    image[0x0d] = 1;
    image[0x0e..0x10].copy_from_slice(&1_u16.to_le_bytes());
    image[0x10] = 1;
    image[0x11..0x13].copy_from_slice(&16_u16.to_le_bytes());
    image[0x13..0x15].copy_from_slice(&4_104_u16.to_le_bytes());
    image[0x15] = 0xf8;
    image[0x16..0x18].copy_from_slice(&17_u16.to_le_bytes());
    image[0x24] = 0x80;
    image[0x26] = 0x29;
    image[0x36..0x3e].copy_from_slice(b"FAT16   ");
    image[0x1fe] = 0x55;
    image[0x1ff] = 0xaa;

    let table = SECTOR_SIZE;
    image[table..table + 2].copy_from_slice(&0xfff8_u16.to_le_bytes());
    image[table + 2..table + 4].copy_from_slice(&0xffff_u16.to_le_bytes());
    image[table + 4..table + 6].copy_from_slice(&3_u16.to_le_bytes());
    image[table + 6..table + 8].copy_from_slice(&4_u16.to_le_bytes());
    image[table + 8..table + 10].copy_from_slice(&0xffff_u16.to_le_bytes());

    let root = ROOT_DIRECTORY_SECTOR * SECTOR_SIZE;
    image[root..root + 11].copy_from_slice(b"FILE    BIN");
    image[root + 0x0b] = 0x20;
    image[root + 0x1a..root + 0x1c].copy_from_slice(&2_u16.to_le_bytes());
    image[root + 0x1c..root + 0x20].copy_from_slice(&1_200_u32.to_le_bytes());

    let mut payload = Vec::with_capacity(FILE_SIZE);
    payload.extend((0_u8..=250).cycle().take(FILE_SIZE));

    let data = FIRST_DATA_SECTOR * SECTOR_SIZE;
    image[data..data + SECTOR_SIZE].copy_from_slice(&payload[..SECTOR_SIZE]);
    image[data + SECTOR_SIZE..data + 2 * SECTOR_SIZE]
        .copy_from_slice(&payload[SECTOR_SIZE..2 * SECTOR_SIZE]);
    image[data + 2 * SECTOR_SIZE..data + 2 * SECTOR_SIZE + 176]
        .copy_from_slice(&payload[2 * SECTOR_SIZE..]);

    (image, payload)
}

/// The layout of an empty FAT volume.
#[derive(Clone, Copy, Debug)]
pub struct EmptyFat {
    /// The width of a table entry: 12, 16 or 32.
    pub bits: u32,
    /// The bytes of a sector.
    pub sector_size: u16,
    /// The sectors of a cluster.
    pub sectors_per_cluster: u8,
    /// The number of data clusters, which must fit `bits`.
    pub clusters: u32,
    /// The entries of the root directory. FAT32 ignores it.
    pub root_entries: u16,
}

impl EmptyFat {
    /// Build a clean volume with two copies of the table.
    ///
    /// # Panics
    ///
    /// Panics if the layout does not fit the fields of the boot sector.
    #[must_use]
    pub fn build(&self) -> Vec<u8> {
        let fat32 = self.bits == 32;
        let sector = u32::from(self.sector_size);
        let reserved: u16 = if fat32 { 32 } else { 1 };
        let table_sectors = ((self.clusters + 2) * self.bits)
            .div_ceil(8)
            .div_ceil(sector);
        let root_entries = if fat32 { 0 } else { self.root_entries };
        let root_sectors = (u32::from(root_entries) * 32).div_ceil(sector);
        let total = u32::from(reserved)
            + 2 * table_sectors
            + root_sectors
            + self.clusters * u32::from(self.sectors_per_cluster);
        let index = |sectors: u32| usize::try_from(sectors * sector).expect("a small test volume");

        let mut image = vec![0_u8; index(total)];
        let mut put = |offset: usize, bytes: &[u8]| {
            image[offset..offset + bytes.len()].copy_from_slice(bytes);
        };
        put(0x00, &[0xEB, 0x58, 0x90]);
        put(0x03, b"MSWIN4.1");
        put(0x0B, &self.sector_size.to_le_bytes());
        put(0x0D, &[self.sectors_per_cluster]);
        put(0x0E, &reserved.to_le_bytes());
        put(0x10, &[2]);
        put(0x11, &root_entries.to_le_bytes());
        put(0x15, &[0xF8]);
        put(0x20, &total.to_le_bytes());
        put(0x1FE, &[0x55, 0xAA]);
        if fat32 {
            put(0x24, &table_sectors.to_le_bytes());
            put(0x2C, &2_u32.to_le_bytes());
            put(0x30, &1_u16.to_le_bytes());
            put(0x42, &[0x29]);
            put(0x47, b"NO NAME    ");
            put(0x52, b"FAT32   ");
            let info = index(1);
            put(info, &0x4161_5252_u32.to_le_bytes());
            put(info + 484, &0x6141_7272_u32.to_le_bytes());
            put(info + 488, &(self.clusters - 1).to_le_bytes());
            put(info + 492, &3_u32.to_le_bytes());
            put(info + 508, &0xAA55_0000_u32.to_le_bytes());
        } else {
            let table_sectors = u16::try_from(table_sectors).expect("a small table");
            put(0x16, &table_sectors.to_le_bytes());
            put(0x26, &[0x29]);
            put(0x2B, b"NO NAME    ");
            put(
                0x36,
                if self.bits == 12 {
                    b"FAT12   "
                } else {
                    b"FAT16   "
                },
            );
        }
        for copy in 0..2 {
            let table = index(u32::from(reserved) + copy * table_sectors);
            match self.bits {
                12 => put(table, &[0xF8, 0xFF, 0xFF]),
                16 => put(table, &[0xF8, 0xFF, 0xFF, 0xFF]),
                // The root directory has the cluster 2.
                _ => put(
                    table,
                    &[
                        0xF8, 0xFF, 0xFF, 0x0F, 0xFF, 0xFF, 0xFF, 0x0F, 0xFF, 0xFF, 0xFF, 0x0F,
                    ],
                ),
            }
        }
        image
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_contains_the_declared_payload() {
        let (image, payload) = three_cluster_fat16_image();
        assert_eq!(payload.len(), 1_200);
        assert_eq!(&image[0x1fe..0x200], [0x55, 0xaa]);
        assert_eq!(&image[19 * 512..19 * 512 + 512], &payload[..512]);
    }
}
