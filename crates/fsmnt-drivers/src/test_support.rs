//! Shared assertions for adapter contract tests.

use alloc::vec;

use fsmnt_vfs::TargetFilesystem;

/// Opens `path` two times and reads `(offset, content)` of `later` through the
/// second handle, then `earlier` through the first.
pub(crate) fn assert_open_handles_are_independent(
    filesystem: &dyn TargetFilesystem,
    path: &str,
    later: (u64, &[u8]),
    earlier: (u64, &[u8]),
) {
    let [mut first, mut second] = ["first open", "second open"].map(|open| {
        filesystem
            .open(path)
            .expect(open)
            .into_file()
            .expect("regular file")
    });
    for (handle, (offset, expected)) in [(&mut second, later), (&mut first, earlier)] {
        let mut content = vec![0_u8; expected.len()];
        filesystem
            .read_open_file(handle, offset, &mut content)
            .expect("read through the handle");
        assert_eq!(content, expected);
    }
}
