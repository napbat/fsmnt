//! Reads at the same time.

use fsmnt_testkit::BlockingSource;

#[cfg(feature = "compression")]
use super::image::compressed_content;
use super::image::{NAMES, image, lookup, open, open_data, plain_content};
use crate::io::{ReadAt, ReadCursor};
use crate::{Ntfs, NtfsAttributeValueOwned};

fn read(
    data: &NtfsAttributeValueOwned,
    source: &impl ReadAt,
    offset: usize,
    length: usize,
) -> Vec<u8> {
    let mut output = vec![0xEE; length];
    let count = data
        .read_at(
            &mut ReadCursor::new(source),
            u64::try_from(offset).expect("the offset fits"),
            &mut output,
        )
        .expect("read");
    output.truncate(count);
    output
}

#[test]
fn threads_read_the_same_files() {
    fn is_shared<T: Send + Sync>(_: &T) {}

    let image = image();
    let ntfs: Ntfs = open(&image).expect("open the volume");
    is_shared(&ntfs);
    let files: Vec<_> = [
        ("plain", plain_content()),
        #[cfg(feature = "compression")]
        ("compressed", compressed_content()),
    ]
    .into_iter()
    .map(|(name, content)| {
        let data = open_data(&ntfs, &mut ReadCursor::new(&image), name).expect("open");
        is_shared(&data);
        (data, content)
    })
    .collect();

    std::thread::scope(|scope| {
        // More threads than the number of buffers that a stream keeps.
        for thread in 0..8 {
            let (files, image, ntfs) = (&files, &image, &ntfs);
            scope.spawn(move || {
                for step in 0..200 {
                    for (data, content) in files {
                        let offset = (step * 1237 + thread * 7919) % content.len();
                        let length = [1, 100, 5000, 40_000][(step + thread) % 4];
                        let end = content.len().min(offset + length);
                        let found = read(data, image, offset, length);
                        assert!(found == content[offset..end], "{offset} {length}");
                    }
                    let name = NAMES[step % NAMES.len()];
                    lookup(ntfs, &mut ReadCursor::new(image), name).expect("lookup");
                }
            });
        }
    });
}

#[test]
fn a_slow_read_does_not_stop_another_one() {
    let image = image();
    let ntfs = open(&image).expect("open the volume");
    let (source, gate) = BlockingSource::new(image.clone());
    let content = plain_content();
    let plain = open_data(&ntfs, &mut ReadCursor::new(&image), "plain").expect("open");
    // The first run of `plain` is at cluster 600, and the second one at 540.
    let (slow, fast) = gate.finishes_during(
        600 * 512..650 * 512,
        || read(&plain, &source, 0, 100),
        || read(&plain, &source, 50 * 512, 100),
    );
    assert_eq!(slow, content[..100]);
    assert_eq!(fast, content[50 * 512..][..100]);

    #[cfg(feature = "compression")]
    {
        let content = compressed_content();
        let data = open_data(&ntfs, &mut ReadCursor::new(&image), "compressed").expect("open");
        let unit = super::image::UNIT_SIZE;
        // The first unit begins at cluster 1000.
        let (slow, fast) = gate.finishes_during(
            1000 * 512..1001 * 512,
            || read(&data, &source, 10, 100),
            || read(&data, &source, unit + 10, 100),
        );
        assert_eq!(slow, content[10..110]);
        assert_eq!(fast, content[unit + 10..][..100]);
    }
}
