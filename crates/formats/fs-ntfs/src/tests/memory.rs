//! Failed allocations, and the stack.

use fsmnt_testkit::{count_allocations, fail_each_allocation, stack_depth};

#[cfg(feature = "compression")]
use super::image::compressed_content;
use super::image::{
    NAMES, UNIT_SIZE, image, is_out_of_memory, list, lookup, open, open_data, plain_content,
};
use crate::io::{NoProgress, ReadCursor};
use crate::{NtfsAttributeValueOwned, NtfsDeletedFileScanner, NtfsParentMap};

#[test]
fn open_lookup_and_listing_survive_each_failed_allocation() {
    let image = image();
    let ntfs = open(&image).expect("open the volume");
    assert_eq!(list(&ntfs, &image).expect("list"), NAMES);

    fail_each_allocation(|| (), |()| open(&image), is_out_of_memory);
    fail_each_allocation(|| (), |()| list(&ntfs, &image), is_out_of_memory);
    fail_each_allocation(
        || ReadCursor::new(&image),
        |mut reader| lookup(&ntfs, &mut reader, "plain").map(|file| file.file_record_number()),
        is_out_of_memory,
    );
}

#[test]
fn reads_survive_each_failed_allocation() {
    let image = image();
    let ntfs = open(&image).expect("open the volume");
    for (name, content) in [
        ("plain", plain_content()),
        #[cfg(feature = "compression")]
        ("compressed", compressed_content()),
        ("small", b"small content".to_vec()),
    ] {
        let mut output = vec![0; content.len() + 10];
        // The first read has a part of a unit, and the second one has all units.
        fail_each_allocation(
            || ReadCursor::new(&image),
            |mut reader| {
                let data = open_data(&ntfs, &mut reader, name)?;
                data.read_at(&mut reader, 5, &mut output[..6])?;
                data.read_at(&mut reader, 0, &mut output)
            },
            is_out_of_memory,
        );
        assert_eq!(output[..content.len()], content, "{name}");
    }
}

#[test]
fn scans_survive_each_failed_allocation() {
    let image = image();
    let ntfs = open(&image).expect("open the volume");
    let mut links = 0;
    fail_each_allocation(
        || ReadCursor::new(&image),
        |mut reader| {
            links = 0;
            ntfs.for_each_link(&mut reader, &mut NoProgress, |_| links += 1)
        },
        is_out_of_memory,
    );
    assert_eq!(links, NAMES.len());
    fail_each_allocation(
        || ReadCursor::new(&image),
        |mut reader| NtfsParentMap::build(&ntfs, &mut reader),
        is_out_of_memory,
    );
}

#[test]
fn recovery_and_the_log_survive_each_failed_allocation() {
    let Some(image) = crate::helpers::tests::testfs1() else {
        return;
    };
    let image = image.into_inner();
    let ntfs = open(&image).expect("open the volume");
    fail_each_allocation(
        || ReadCursor::new(&image),
        |mut reader| {
            ntfs.root_directory(&mut reader)?
                .recover_directory_slack(&mut reader, crate::SlackRecoveryConfig::default())
        },
        is_out_of_memory,
    );
    fail_each_allocation(
        || {
            let mut reader = ReadCursor::new(&image);
            let scanner = NtfsDeletedFileScanner::new(&ntfs, &mut reader).expect("scanner");
            (scanner, reader)
        },
        |(mut scanner, mut reader)| {
            // One record is enough: each one takes the same way.
            scanner
                .next(&ntfs, &mut reader)
                .filter(|result| result.as_ref().is_err_and(is_out_of_memory))
                .map_or(Ok(()), |result| result.map(drop))
        },
        is_out_of_memory,
    );
}

#[test]
fn a_read_of_an_open_file_needs_no_allocation() {
    let image = image();
    let ntfs = open(&image).expect("open the volume");
    let mut reader = ReadCursor::new(&image);
    let read_twice = |data: &NtfsAttributeValueOwned| {
        let mut reader = ReadCursor::new(&image);
        let mut output = [0; 100];
        let mut read = |offset| {
            count_allocations(|| {
                data.read_at(&mut reader, offset, &mut output)
                    .expect("read")
            })
            .1
        };
        (read(70), read(3000))
    };

    let plain = open_data(&ntfs, &mut reader, "plain").expect("open");
    assert_eq!(read_twice(&plain), (0, 0));
    #[cfg(feature = "compression")]
    {
        let compressed = open_data(&ntfs, &mut reader, "compressed").expect("open");
        assert_eq!(
            read_twice(&compressed),
            (3, 0),
            "the second read uses the buffers again"
        );
        // The read of another unit does, too.
        assert_eq!(read_twice(&compressed), (0, 0));
        let mut output = vec![0; UNIT_SIZE];
        let (_, count) =
            count_allocations(|| compressed.read_at(&mut reader, int_offset(1), &mut output));
        assert_eq!(count, 0);
    }
}

#[cfg(feature = "compression")]
fn int_offset(unit: usize) -> u64 {
    u64::try_from(unit * UNIT_SIZE).expect("the offset fits")
}

#[test]
fn a_driver_needs_a_small_stack() {
    // A build without optimization keeps each temporary value.
    let limit = if cfg!(debug_assertions) {
        32 * 1024
    } else {
        8 * 1024
    };
    let image = image();
    let ntfs = open(&image).expect("open the volume");
    for name in NAMES {
        if name == "compressed" && !cfg!(feature = "compression") {
            continue;
        }
        let (data, open_depth) =
            stack_depth(|| open_data(&ntfs, &mut ReadCursor::new(&image), name).expect("open"));
        let mut output = vec![0; 2 * UNIT_SIZE + 10];
        let (_, read_depth) =
            stack_depth(|| data.read_at(&mut ReadCursor::new(&image), 3, &mut output));
        println!("{name}: open {open_depth}, read {read_depth}");
        assert!(open_depth <= limit, "open {name}: {open_depth}");
        assert!(read_depth <= limit, "read {name}: {read_depth}");
    }
    let (_, list_depth) = stack_depth(|| list(&ntfs, &image));
    println!("list {list_depth}");
    assert!(list_depth <= limit, "list: {list_depth}");
}
