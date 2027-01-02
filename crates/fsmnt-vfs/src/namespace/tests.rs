//! Tests of the namespace routing.

use std::fs;

use tempfile::TempDir;

use super::*;
use crate::DirFilesystem;

fn create_directory_fs(files: &[(&str, &str)]) -> (TempDir, Box<dyn TargetFilesystem>) {
    let directory = tempfile::tempdir().expect("temporary filesystem");
    for (path, contents) in files {
        let path = directory.path().join(path);
        fs::create_dir_all(path.parent().expect("fixture file parent"))
            .expect("fixture directories");
        fs::write(path, contents).expect("fixture file");
    }
    let filesystem = Box::new(DirFilesystem::new(directory.path()));
    (directory, filesystem)
}

#[test]
fn routes_to_the_longest_attached_mount_point() {
    let (_root_dir, root) = create_directory_fs(&[
        ("etc/root.txt", "root"),
        ("home/covered.txt", "covered"),
        ("boot/covered.txt", "covered"),
        ("boot/efi/covered.txt", "covered"),
    ]);
    let (_home_dir, home) = create_directory_fs(&[("alice.txt", "home")]);
    let (_boot_dir, boot) =
        create_directory_fs(&[("kernel.txt", "boot"), ("efi/covered.txt", "covered")]);
    let (_efi_dir, efi) = create_directory_fs(&[("bootx64.efi", "efi")]);

    let mut namespace = MountNamespace::new(root);
    namespace.attach("/home", home).expect("attach home");
    namespace.attach("/boot", boot).expect("attach boot");
    namespace.attach("/boot/efi", efi).expect("attach EFI");

    assert_eq!(namespace.read("/etc/root.txt").expect("root file"), b"root");
    assert_eq!(
        namespace.read("/home/alice.txt").expect("home file"),
        b"home"
    );
    assert_eq!(
        namespace.read("/boot/kernel.txt").expect("boot file"),
        b"boot"
    );
    assert_eq!(
        namespace
            .read("/boot/efi/bootx64.efi")
            .expect("nested EFI file"),
        b"efi"
    );
    let mut range = [0_u8; 2];
    assert_eq!(
        namespace
            .read_at("/boot/efi/bootx64.efi", 1, &mut range)
            .expect("nested EFI range"),
        2
    );
    assert_eq!(&range, b"fi");
    assert!(!namespace.exists("/home/covered.txt"));
    assert!(!namespace.exists("/boot/efi/covered.txt"));
}

#[test]
fn directory_listings_overlay_mount_points_and_rebase_paths() {
    let (_root_dir, root) = create_directory_fs(&[
        ("home/covered.txt", "covered"),
        ("boot/root.txt", "root"),
        ("boot/efi/covered.txt", "covered"),
    ]);
    let (_home_dir, home) = create_directory_fs(&[("alice.txt", "home")]);
    let (_efi_dir, efi) = create_directory_fs(&[("bootx64.efi", "efi")]);

    let mut namespace = MountNamespace::new(root);
    namespace.attach("/home", home).expect("attach home");
    namespace
        .attach("/boot/efi", efi)
        .expect("attach nested EFI");

    let root_entries = namespace.read_dir("/").expect("root listing");
    let home_entry = root_entries
        .iter()
        .find(|entry| entry.name == "home")
        .expect("home mount entry");
    assert!(home_entry.metadata.is_dir);

    let boot_entries = namespace.read_dir("/boot").expect("boot listing");
    let efi_entry = boot_entries
        .iter()
        .find(|entry| entry.name == "efi")
        .expect("EFI mount entry");
    assert!(efi_entry.metadata.is_dir);

    let home_entries = namespace.read_dir("/home").expect("home listing");
    assert_eq!(home_entries.len(), 1);

    let opened_root = namespace
        .open("/")
        .expect("open namespace root")
        .into_directory()
        .expect("root directory");
    let opened_entries = namespace
        .opened_directory_entries(&opened_root)
        .expect("opened root listing");
    assert!(
        opened_entries.iter().any(|entry| entry.name == "boot"),
        "backing root entries remain visible"
    );
    assert!(
        opened_entries.iter().any(|entry| entry.name == "home"),
        "mounted root entries are overlaid"
    );
}

#[test]
fn rejects_invalid_duplicate_and_non_directory_mount_points() {
    let (_root_dir, root) =
        create_directory_fs(&[("directory/placeholder", ""), ("file", "contents")]);
    let (_child_dir, child) = create_directory_fs(&[("child", "contents")]);
    let (_duplicate_dir, duplicate) = create_directory_fs(&[("child", "contents")]);
    let (_file_root_dir, file_root) = create_directory_fs(&[("child", "contents")]);
    let mut namespace = MountNamespace::new(root);

    assert!(namespace.attach("/", child).is_err());
    assert!(namespace.attach("/file", file_root).is_err());

    let (_mounted_dir, mounted) = create_directory_fs(&[("child", "contents")]);
    namespace
        .attach("/directory", mounted)
        .expect("valid mount point");
    assert!(namespace.attach("/directory", duplicate).is_err());
    assert!(namespace.try_exists("../../escape").is_err());
}

#[test]
fn changes_go_to_the_filesystem_that_holds_the_path() {
    let root_dir = tempfile::tempdir().expect("root");
    let home_dir = tempfile::tempdir().expect("home");
    fs::create_dir(root_dir.path().join("home")).expect("mount point");
    let (_boot_dir, boot) = create_directory_fs(&[("kernel", "boot")]);
    fs::create_dir(root_dir.path().join("boot")).expect("mount point");

    let mut namespace = MountNamespace::new(Box::new(DirFilesystem::new_writable(root_dir.path())));
    let home = DirFilesystem::new_writable(home_dir.path());
    namespace
        .attach("home", Box::new(home))
        .expect("attach home");
    namespace.attach("boot", boot).expect("attach boot");
    let writer = namespace.writer().expect("two filesystems are writable");

    let file = writer.create_file("/home/a.txt").expect("create");
    writer.write_open_file(&file, 0, b"data").expect("write");
    writer.sync_open_file(&file).expect("sync");
    assert_eq!(
        fs::read(home_dir.path().join("a.txt")).expect("read"),
        b"data"
    );
    drop(file);

    assert!(matches!(
        writer.create_file("boot/new"),
        Err(FsError::ReadOnly(_))
    ));
    assert!(matches!(
        writer.rename("home/a.txt", "a.txt", false),
        Err(FsError::CrossesDevices)
    ));
    assert!(matches!(
        writer.remove_directory("home"),
        Err(FsError::Busy)
    ));
    writer.remove_file("home/a.txt").expect("remove");
    assert!(!home_dir.path().join("a.txt").exists());
}

/// Returns an error for each flush.
struct Unstored(DirFilesystem);

impl TargetFilesystem for Unstored {
    fn writer(&self) -> Option<&dyn WritableFilesystem> {
        Some(self)
    }

    fn read(&self, path: &str) -> FsResult<Vec<u8>> {
        self.0.read(path)
    }

    fn try_exists(&self, path: &str) -> FsResult<bool> {
        self.0.try_exists(path)
    }

    fn try_is_dir(&self, path: &str) -> FsResult<bool> {
        self.0.try_is_dir(path)
    }

    fn try_is_file(&self, path: &str) -> FsResult<bool> {
        self.0.try_is_file(path)
    }

    fn metadata(&self, path: &str) -> FsResult<FsMetadata> {
        self.0.metadata(path)
    }

    fn read_dir(&self, path: &str) -> FsResult<Vec<FsEntry>> {
        self.0.read_dir(path)
    }
}

impl WritableFilesystem for Unstored {
    fn sync(&self) -> FsResult<()> {
        Err(FsError::NoSpace)
    }
}

#[test]
fn a_flush_goes_to_each_writable_filesystem() {
    let root_dir = tempfile::tempdir().expect("root");
    for directory in ["home", "boot"] {
        fs::create_dir(root_dir.path().join(directory)).expect("mount point");
    }
    let mut namespace = MountNamespace::new(Box::new(DirFilesystem::new_writable(root_dir.path())));
    let (_boot_dir, boot) = create_directory_fs(&[]);
    namespace.attach("boot", boot).expect("attach boot");
    let sync = |namespace: &MountNamespace| namespace.writer().expect("a writable root").sync();
    sync(&namespace).expect("nothing to store");

    let (home_dir, _) = create_directory_fs(&[]);
    let home = Unstored(DirFilesystem::new(home_dir.path()));
    namespace
        .attach("home", Box::new(home))
        .expect("attach home");
    assert!(matches!(sync(&namespace), Err(FsError::NoSpace)));
}

#[test]
fn a_namespace_of_read_only_filesystems_has_no_writer() {
    let (_dir, root) = create_directory_fs(&[("a", "a")]);
    assert!(MountNamespace::new(root).writer().is_none());
}
