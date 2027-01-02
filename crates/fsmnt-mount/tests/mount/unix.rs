//! What Linux and macOS know about a file beside its content.

use std::fs::{self, Permissions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _, symlink};
use std::path::Path;
use std::process::Command;
use std::thread;

use fsmnt_vfs::{DirFilesystem, MountAccess};
use rustix::fs::{XattrFlags, chown, lgetxattr, llistxattr, lremovexattr, lsetxattr};
use rustix::io::Errno;

use crate::support::{on_writable_volumes, with_mount};

/// Mounts a host directory for writes. `check` gets the mount point and the directory.
fn on_host_directory(check: impl FnOnce(&Path, &Path)) {
    let directory = tempfile::tempdir().expect("temporary directory");
    let fs = DirFilesystem::new_writable(directory.path());
    with_mount(Box::new(fs), MountAccess::ReadWrite, |root| {
        check(root, directory.path());
    });
}

#[test]
fn a_file_has_the_same_attributes_as_in_the_source() {
    on_host_directory(|root, source| {
        let file = root.join("file");
        fs::write(&file, b"data").expect("write a file");
        for mode in [0o4755, 0o1640, 0o444, 0o600] {
            fs::set_permissions(&file, Permissions::from_mode(mode)).expect("chmod");
            let host = fs::metadata(source.join("file")).expect("stat");
            assert_eq!(host.mode() & 0o7777, mode);
            let shown = fs::metadata(&file).expect("stat");
            for (shown, host) in [
                (u64::from(shown.mode()), u64::from(host.mode())),
                (shown.uid().into(), host.uid().into()),
                (shown.gid().into(), host.gid().into()),
                (shown.nlink(), host.nlink()),
                (shown.ino(), host.ino()),
            ] {
                assert_eq!(shown, host);
            }
        }
        fs::create_dir(root.join("directory")).expect("create a directory");
        let shown = fs::metadata(root.join("directory")).expect("stat");
        let host = fs::metadata(source.join("directory")).expect("stat");
        assert_eq!(shown.mode(), host.mode());
    });
}

#[test]
fn links_lead_to_one_file() {
    on_host_directory(|root, source| {
        fs::write(root.join("first"), b"data").expect("write a file");
        fs::hard_link(root.join("first"), root.join("second")).expect("link");
        let inode = |name: &str| {
            let metadata = fs::metadata(root.join(name)).expect("stat");
            (metadata.ino(), metadata.nlink())
        };
        assert_eq!(inode("first"), inode("second"));
        assert_eq!(inode("first").1, 2);
        // The cache of the kernel has the file one time.
        fs::write(root.join("second"), b"new data").expect("write a file");
        assert_eq!(fs::read(root.join("first")).expect("read"), b"new data");
        fs::remove_file(root.join("first")).expect("remove a name");
        assert_eq!(fs::read(root.join("second")).expect("read"), b"new data");

        for (name, target) in [("link", "second"), ("broken", "not there")] {
            symlink(target, root.join(name)).expect("link");
            assert_eq!(
                fs::read_link(source.join(name)).expect("target"),
                Path::new(target)
            );
            let link = fs::symlink_metadata(root.join(name)).expect("stat");
            assert!(link.is_symlink());
            assert_eq!(link.len(), target.len() as u64);
        }
        assert_eq!(fs::read(root.join("link")).expect("read"), b"new data");
        fs::read(root.join("broken")).expect_err("no target");
        fs::remove_file(root.join("link")).expect("remove the link");
        assert!(source.join("second").exists());
    });
}

#[test]
fn a_pipe_connects_two_programs() {
    if cfg!(target_os = "macos") {
        // `DirFilesystem` has no function for this there.
        return;
    }
    on_host_directory(|root, source| {
        let pipe = root.join("pipe");
        let made = Command::new("mkfifo").arg(&pipe).status();
        assert!(made.expect("run mkfifo").success());
        let host = fs::symlink_metadata(source.join("pipe")).expect("stat");
        assert!(host.file_type().is_fifo());
        thread::scope(|scope| {
            scope.spawn(|| {
                let mut file = fs::File::options().write(true).open(&pipe).expect("open");
                file.write_all(b"through the pipe").expect("write");
            });
            let mut text = String::new();
            let mut file = fs::File::open(&pipe).expect("open");
            file.read_to_string(&mut text).expect("read");
            assert_eq!(text, "through the pipe");
        });
        // A rename that replaces a pipe must not open it.
        fs::write(root.join("file"), b"").expect("write a file");
        fs::rename(root.join("file"), &pipe).expect("replace the pipe");
    });
}

#[test]
fn extended_attributes_and_access_lists_reach_the_source() {
    on_host_directory(|root, source| {
        fs::write(root.join("file"), b"").expect("write a file");
        // The user of the file can write and read, and user 1 can read.
        let mut list = 2_u32.to_le_bytes().to_vec();
        for (tag, rights, id) in [
            (1_u16, 6_u16, u32::MAX),
            (2, 4, 1),
            (4, 4, u32::MAX),
            (16, 4, u32::MAX),
            (32, 0, u32::MAX),
        ] {
            list.extend(tag.to_le_bytes());
            list.extend(rights.to_le_bytes());
            list.extend(id.to_le_bytes());
        }
        let long = vec![7; 2_000];
        for (name, value) in [
            ("user.comment", b"a comment".as_slice()),
            ("user.long", &long),
            ("user.empty", b""),
            ("system.posix_acl_access", &list),
        ] {
            let (file, host) = (root.join("file"), source.join("file"));
            let create = || lsetxattr(&file, name, value, XattrFlags::CREATE);
            match create() {
                // Not each host has each class.
                Err(Errno::NOTSUP) => {
                    println!("skipped: {name}");
                    continue;
                }
                result => result.expect("set an attribute"),
            }
            // Linux replaces an access list in each case.
            if name.starts_with("user.") {
                assert_eq!(create(), Err(Errno::EXIST), "{name}");
            }
            for path in [&file, &host] {
                let mut buffer = vec![0; 4_096];
                let length = lgetxattr(path, name, &mut buffer[..]).expect("read");
                assert_eq!(buffer[..length], *value, "{name}");
                let length = llistxattr(path, &mut buffer[..]).expect("list");
                let mut names = buffer[..length].split(|byte| *byte == 0);
                assert!(names.any(|found| found == name.as_bytes()), "{name}");
            }
            if value.len() > 1 {
                let short = lgetxattr(&file, name, &mut [0; 1][..]);
                assert_eq!(short, Err(Errno::RANGE), "{name}");
            }
            lremovexattr(&file, name).expect("remove");
            let gone = lgetxattr(&file, name, &mut [0; 1][..]);
            assert_eq!(gone, lgetxattr(&host, name, &mut [0; 1][..]), "{name}");
        }
    });
}

/// The programs expect these numbers from a filesystem that has no place for something.
#[test]
fn a_volume_says_what_it_cannot_store() {
    on_writable_volumes(
        |root| {
            let file = root.join("file");
            fs::write(&file, b"data").expect("write a file");
            let owner = fs::metadata(&file).expect("stat").uid();
            let is_fat = symlink("file", root.join("link")).is_err();
            if !is_fat {
                return;
            }
            let error = |result: std::io::Result<()>| result.expect_err("no place").raw_os_error();
            let refused = Some(Errno::PERM.raw_os_error());
            assert_eq!(error(symlink("file", root.join("link"))), refused);
            assert_eq!(error(fs::hard_link(&file, root.join("link"))), refused);
            let other = rustix::fs::Uid::from_raw(owner + 1);
            assert_eq!(chown(&file, Some(other), None), Err(Errno::PERM));
            let set = lsetxattr(&file, "user.comment", b"", XattrFlags::empty());
            assert_eq!(set, Err(Errno::NOTSUP));

            fs::set_permissions(&file, Permissions::from_mode(0o444)).expect("chmod");
            assert_eq!(fs::metadata(&file).expect("stat").mode() & 0o777, 0o444);
            if owner != 0 {
                let denied = fs::write(&file, b"x").expect_err("the file is read-only");
                assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
            }
        },
        |(), source| assert_eq!(source.read("file").expect("read"), b"data"),
    );
}
