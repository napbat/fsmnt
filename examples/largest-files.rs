//! Prints the files that use the most space on a volume.
//!
//! ```sh
//! cargo run --release --example largest-files --no-default-features -- C:\\
//! ```

use std::cmp::Reverse;

use fsmnt::{FsEntryFlags, SystemVolume};

const COUNT: usize = 20;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args().nth(1).ok_or("give a path on the volume")?;
    let tree = SystemVolume::containing(path)?.open()?.tree()?;

    let mut files: Vec<_> = tree
        .entries()
        // Another name of a file does not use more space.
        .filter(|entry| !entry.metadata().flags.contains(FsEntryFlags::HARD_LINK))
        .map(|entry| {
            let metadata = entry.metadata();
            (metadata.allocated.unwrap_or(metadata.size), entry)
        })
        .collect();
    if files.len() > COUNT {
        files.select_nth_unstable_by_key(COUNT, |(bytes, _)| Reverse(*bytes));
        files.truncate(COUNT);
    }
    files.sort_unstable_by_key(|(bytes, _)| Reverse(*bytes));
    for (bytes, file) in files {
        println!("{:>10} MiB  {}", bytes >> 20, file.path());
    }
    Ok(())
}
