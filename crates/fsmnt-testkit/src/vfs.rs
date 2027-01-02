//! Checks that each implementation of `TargetFilesystem` must pass.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;

use fsmnt_vfs::{
    ListDetail, ListOutcome, ListPosition, OpenedDirectory, OpenedTarget, TargetFilesystem,
};

fn open(filesystem: &dyn TargetFilesystem, path: &str) -> OpenedDirectory {
    filesystem
        .open(path)
        .and_then(OpenedTarget::into_directory)
        .expect("open the directory")
}

/// Lists a directory in calls that take `batch` entries, and runs `between` after each one.
/// Returns how often each name came.
fn pass(
    filesystem: &dyn TargetFilesystem,
    directory: &OpenedDirectory,
    from: ListPosition,
    detail: ListDetail,
    batch: usize,
    between: &mut dyn FnMut(&[String]),
) -> BTreeMap<String, u32> {
    let mut seen = BTreeMap::new();
    let mut position = from;
    loop {
        let mut taken = Vec::new();
        let outcome = filesystem
            .list_open_directory(directory, position, detail, &mut |entry| {
                assert!(!matches!(entry.name, "." | ".."), "{}", entry.name);
                assert!(entry.next <= ListPosition::MAX_COMBINED, "{}", entry.name);
                assert!(
                    detail == ListDetail::Names || entry.metadata.is_some(),
                    "{} has no metadata",
                    entry.name
                );
                if taken.len() == batch {
                    return ControlFlow::Break(());
                }
                position = entry.next;
                taken.push(entry.name.to_owned());
                ControlFlow::Continue(())
            })
            .expect("list the directory");
        for name in &taken {
            *seen.entry(name.clone()).or_default() += 1;
        }
        if outcome == ListOutcome::End {
            return seen;
        }
        assert_eq!(taken.len(), batch, "a stop needs a visitor that breaks");
        between(&taken);
    }
}

/// Lists a directory that does not change, in parts of several sizes, and from a position in
/// the middle. Compares the names with those of `read_dir`.
///
/// # Panics
///
/// Panics if the listings are different, or if one fails.
pub fn check_listing(filesystem: &dyn TargetFilesystem, path: &str) {
    let expected: Vec<String> = filesystem
        .read_dir(path)
        .expect("read the whole directory")
        .into_iter()
        .map(|entry| entry.name)
        .collect();
    let all: BTreeMap<String, u32> = expected.iter().map(|name| (name.clone(), 1)).collect();
    for (batch, detail) in [
        (1, ListDetail::Names),
        (7, ListDetail::Metadata),
        (usize::MAX, ListDetail::Names),
    ] {
        let directory = open(filesystem, path);
        let names = pass(
            filesystem,
            &directory,
            ListPosition::START,
            detail,
            batch,
            &mut |_| {},
        );
        assert_eq!(names, all, "{batch} entries in each call");
    }

    let directory = open(filesystem, path);
    let mut order = Vec::new();
    let outcome = filesystem
        .list_open_directory(
            &directory,
            ListPosition::START,
            ListDetail::Names,
            &mut |entry| {
                order.push((entry.name.to_owned(), entry.next));
                ControlFlow::Continue(())
            },
        )
        .expect("list the directory");
    assert_eq!(outcome, ListOutcome::End);
    for index in [0, order.len() / 2, order.len().saturating_sub(1)] {
        let Some((_, position)) = order.get(index) else {
            continue;
        };
        let rest = pass(
            filesystem,
            &directory,
            *position,
            ListDetail::Names,
            5,
            &mut |_| {},
        );
        let expected: BTreeMap<String, u32> = order[index + 1..]
            .iter()
            .map(|(name, _)| (name.clone(), 1))
            .collect();
        assert_eq!(rest, expected, "from entry {index}");
    }
}

/// Lists a directory in calls of `batch` entries while `change` adds and removes some. It
/// gets the names that the last call took. It must not make a name again that it removed.
///
/// # Panics
///
/// Panics if an entry that was there all the time does not appear exactly one time, or if an
/// entry appears two times.
pub fn check_changing_listing(
    filesystem: &dyn TargetFilesystem,
    path: &str,
    batch: usize,
    change: &mut dyn FnMut(&[String]),
) {
    let names = || -> BTreeSet<String> {
        let entries = filesystem.read_dir(path).expect("read the whole directory");
        entries.into_iter().map(|entry| entry.name).collect()
    };
    let before = names();
    let directory = open(filesystem, path);
    let seen = pass(
        filesystem,
        &directory,
        ListPosition::START,
        ListDetail::Metadata,
        batch,
        change,
    );
    let after = names();
    for name in before.intersection(&after) {
        assert_eq!(seen.get(name), Some(&1), "{name} was there all the time");
    }
    for (name, count) in &seen {
        assert_eq!(*count, 1, "{name}");
        assert!(before.contains(name) || after.contains(name), "{name}");
    }
}
