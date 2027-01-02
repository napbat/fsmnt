//! The data of a file beside its content, on the host and through a namespace.
#![cfg(feature = "std")]

use std::fs;

use fsmnt_vfs::{
    Detail, DetailChange, DetailMask, DirFilesystem, FileKind, FsError, MetadataChange,
    MountNamespace, NewEntry, NewKind, OpenedTarget, TargetFilesystem as _, VolumeFeatures,
    WritableFilesystem,
};
use tempfile::TempDir;

/// Makes a namespace whose mount `home` is a directory with one file.
fn namespace() -> (TempDir, MountNamespace) {
    let directory = tempfile::tempdir().expect("temporary directory");
    for name in ["root", "home"] {
        fs::create_dir(directory.path().join(name)).expect("directory");
        fs::write(directory.path().join(name).join("file"), b"data").expect("file");
    }
    fs::create_dir(directory.path().join("root/home")).expect("mount point");
    let filesystem = |name| Box::new(DirFilesystem::new_writable(directory.path().join(name)));
    let mut namespace = MountNamespace::new(filesystem("root"));
    namespace
        .attach("/home", filesystem("home"))
        .expect("attach");
    (directory, namespace)
}

fn writer(namespace: &MountNamespace) -> &dyn WritableFilesystem {
    namespace.writer().expect("the namespace takes changes")
}

#[test]
fn a_link_is_another_name_of_one_file() {
    let (directory, namespace) = namespace();
    let writer = writer(&namespace);
    let details = |path: &str| namespace.details(path.into(), DetailMask::all());
    assert_eq!(details("home/file").expect("file").links, Detail::Known(1));

    writer
        .create_link("home/file".into(), "home/second")
        .expect("link by path");
    let opened = namespace
        .open("home/file")
        .and_then(OpenedTarget::into_file)
        .expect("open");
    writer
        .create_link((&opened).into(), "home/third")
        .expect("link by handle");

    let (first, third) = (
        details("home/file").expect("file"),
        details("home/third").expect("link"),
    );
    assert_eq!(first.links, Detail::Known(3));
    assert!(first.file_id.known().is_some());
    assert_eq!(first.file_id, third.file_id);
    assert_eq!(first.kind, Detail::Known(FileKind::File));
    assert!(matches!(first.changed, Detail::Known(_)));
    let by_handle = namespace
        .details((&opened).into(), DetailMask::all())
        .expect("handle");
    assert_eq!(by_handle, first);
    assert_eq!(
        fs::read(directory.path().join("home/third")).expect("read"),
        b"data"
    );

    let link = |existing: &str, path| writer.create_link(existing.into(), path);
    assert!(matches!(
        link("home/file", "home/third"),
        Err(FsError::AlreadyExists(_))
    ));
    assert!(matches!(
        link("home/file", "other"),
        Err(FsError::CrossesDevices)
    ));
    assert!(matches!(
        link("home", "home/directory"),
        Err(FsError::NotAFile(_))
    ));
    assert!(matches!(details("home/none"), Err(FsError::NotFound(_))));
}

#[test]
fn a_new_file_has_its_attributes_or_is_not_there() {
    let (directory, namespace) = namespace();
    let writer = writer(&namespace);
    let time = chrono_time();
    let mut new = NewEntry::new(NewKind::File);
    new.metadata = MetadataChange {
        modified: Some(time),
        ..MetadataChange::default()
    };
    let file = writer
        .create_entry("home/new", &new)
        .expect("create")
        .expect("a handle");
    writer.write_open_file(&file, 0, b"x").expect("write");
    drop(file);
    writer
        .set_metadata("home/new", &new.metadata)
        .expect("time");
    assert_eq!(
        namespace.metadata("home/new").expect("metadata").modified,
        Some(time)
    );
    assert!(matches!(
        writer.create_entry("home/new", &new),
        Err(FsError::AlreadyExists(_))
    ));

    for kind in [NewKind::File, NewKind::Directory] {
        let mut new = NewEntry::new(kind);
        new.details.mode = Some(0o1_0000);
        assert!(matches!(
            writer.create_entry("home/wrong", &new),
            Err(FsError::InvalidArgument)
        ));
        new.details.mode = None;
        // No system takes this descriptor.
        new.security = Some(b"no descriptor");
        writer
            .create_entry("home/wrong", &new)
            .expect_err("a wrong descriptor");
        assert!(!directory.path().join("home/wrong").exists());
    }

    let made = writer
        .create_entry("home/sub", &NewEntry::new(NewKind::Directory))
        .expect("directory");
    assert!(made.is_none());
    assert!(directory.path().join("home/sub").is_dir());
}

fn chrono_time() -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(1_000_000_000, 0).expect("a time")
}

#[test]
fn the_volume_tells_its_limits() {
    let (_directory, namespace) = namespace();
    let info = namespace.volume_info().expect("information");
    assert!(
        info.name_limit
            .known()
            .is_some_and(|limit| limit.length >= 255)
    );
    assert_eq!(info.has(VolumeFeatures::NAMED_STREAMS), Some(cfg!(windows)));
    assert_eq!(info.has(VolumeFeatures::STABLE_POSITIONS), None);
    // The two directories could be on two disks.
    assert_eq!(info.has(VolumeFeatures::UNIQUE_FILE_IDS), None);
    writer(&namespace).sync().expect("sync");
}

#[cfg(windows)]
mod windows {
    use std::ops::ControlFlow;

    use super::*;

    #[test]
    fn a_stream_is_a_file_beside_the_content() {
        let (directory, namespace) = namespace();
        let writer = writer(&namespace);
        let streams = |path: &str| {
            let mut found = Vec::new();
            namespace
                .list_streams(path.into(), &mut |stream| {
                    found.push((stream.name.to_owned(), stream.size));
                    ControlFlow::Continue(())
                })
                .expect("list");
            found
        };
        for path in ["home/file", "home"] {
            assert_eq!(streams(path), []);
            let stream = writer
                .open_stream_writable(path.into(), "notes", true)
                .expect("create");
            writer
                .write_open_file(&stream, 0, b"in a stream")
                .expect("write");
            drop(stream);
            assert_eq!(streams(path), [("notes".to_owned(), 11)]);
            assert!(matches!(
                writer.open_stream_writable(path.into(), "notes", true),
                Err(FsError::AlreadyExists(_))
            ));

            let stream = namespace.open_stream(path.into(), "notes").expect("open");
            assert_eq!(stream.metadata().size, 11);
            let mut buffer = [0; 6];
            assert_eq!(
                namespace
                    .read_open_file(&stream, 5, &mut buffer)
                    .expect("read"),
                6
            );
            assert_eq!(&buffer, b"stream");
            drop(stream);

            writer.remove_stream(path.into(), "notes").expect("remove");
            assert!(matches!(
                namespace.open_stream(path.into(), "notes"),
                Err(FsError::NotFound(_))
            ));
        }
        for name in ["", "a:b", "..\\file"] {
            assert!(matches!(
                namespace.open_stream("home/file".into(), name),
                Err(FsError::InvalidPath(_))
            ));
        }
        assert_eq!(
            fs::read(directory.path().join("home/file")).expect("read"),
            b"data"
        );
    }

    #[test]
    fn a_security_descriptor_comes_back() {
        let (_directory, namespace) = namespace();
        let writer = writer(&namespace);
        let read = |path: &str| {
            let descriptor = namespace.security_descriptor(path.into()).expect("read");
            descriptor.expect("NTFS has one")
        };
        // Everybody can read, and nobody has more rights. There is no owner and no group.
        let mut everybody = vec![
            1, 0, 4, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0,
        ];
        everybody.extend([2, 0, 28, 0, 1, 0, 0, 0]);
        everybody.extend([
            0, 0, 20, 0, 0x89, 0, 0x12, 0, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0,
        ]);
        let before = read("home/file");
        writer
            .set_security_descriptor("home/file".into(), &everybody)
            .expect("change");
        let after = read("home/file");
        assert_ne!(after, before);
        let list = &everybody[28..];
        assert!(after.windows(list.len()).any(|bytes| bytes == list));
        for length in 0..everybody.len() {
            assert!(matches!(
                writer.set_security_descriptor("home/file".into(), &everybody[..length]),
                Err(FsError::InvalidArgument)
            ));
        }

        let mut new = NewEntry::new(NewKind::File);
        new.security = Some(&everybody);
        writer.create_entry("home/new", &new).expect("create");
        assert!(
            read("home/new")
                .windows(list.len())
                .any(|bytes| bytes == list)
        );
        assert!(matches!(
            writer.set_details(
                "home/file".into(),
                &DetailChange {
                    uid: Some(1),
                    ..DetailChange::default()
                }
            ),
            Err(FsError::Unsupported(_))
        ));
    }
}

#[cfg(unix)]
mod unix {
    use std::ops::ControlFlow;
    use std::os::unix::fs::MetadataExt as _;

    use fsmnt_vfs::AttributeWrite;

    use super::*;

    #[test]
    fn a_new_entry_has_its_rights() {
        let (directory, namespace) = namespace();
        let writer = writer(&namespace);
        for (kind, name, mode) in [
            (NewKind::File, "file", 0o4751),
            (NewKind::Directory, "directory", 0o1777),
        ] {
            let path = format!("home/new {name}");
            let mut new = NewEntry::new(kind);
            new.details.mode = Some(mode);
            writer.create_entry(&path, &new).expect("create");
            let details = namespace
                .details(path.as_str().into(), DetailMask::MODE)
                .expect("details");
            assert_eq!(details.mode, Detail::Known(mode), "{name}");
            let host = fs::metadata(directory.path().join(&path)).expect("stat");
            assert_eq!(details.uid, Detail::Known(host.uid()));
        }
        writer
            .set_details(
                "home/file".into(),
                &DetailChange {
                    mode: Some(0o640),
                    ..DetailChange::default()
                },
            )
            .expect("change");
        let host = fs::metadata(directory.path().join("home/file")).expect("stat");
        assert_eq!(host.mode() & 0o7777, 0o640);
    }

    #[test]
    fn a_link_keeps_its_target() {
        let (directory, namespace) = namespace();
        let writer = writer(&namespace);
        let kind = NewKind::Symlink {
            target: b"../not there",
            is_dir: false,
        };
        writer
            .create_entry("home/link", &NewEntry::new(kind))
            .expect("create");
        assert_eq!(
            namespace.read_link("home/link").expect("target"),
            b"../not there"
        );
        let details = namespace
            .details("home/link".into(), DetailMask::KIND)
            .expect("details");
        assert_eq!(details.kind, Detail::Known(FileKind::Symlink));

        // The target does not exist, so the time can only go to the link.
        let mut new = NewEntry::new(kind);
        new.metadata.modified = Some(chrono_time());
        writer.create_entry("home/other", &new).expect("create");
        let link = fs::symlink_metadata(directory.path().join("home/other")).expect("stat");
        assert_eq!(link.mtime(), chrono_time().timestamp());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_pipe_says_what_it_is() {
        use std::os::unix::fs::FileTypeExt as _;

        let (directory, namespace) = namespace();
        let writer = writer(&namespace);
        writer
            .create_entry("home/pipe", &NewEntry::new(NewKind::Pipe))
            .expect("create");
        let host = fs::symlink_metadata(directory.path().join("home/pipe")).expect("stat");
        assert!(host.file_type().is_fifo());
        let details = namespace
            .details("home/pipe".into(), DetailMask::KIND)
            .expect("details");
        assert_eq!(details.kind, Detail::Known(FileKind::Pipe));
        assert_eq!(details.device, Detail::Absent);
        assert!(matches!(
            namespace.open("home/pipe"),
            Err(FsError::NotAFile(_))
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_device_has_its_number() {
        let filesystem = DirFilesystem::new("/dev");
        let details = filesystem
            .details("null".into(), DetailMask::all())
            .expect("details");
        assert_eq!(details.kind, Detail::Known(FileKind::CharDevice));
        let device = details.device.known().expect("a number");
        assert_eq!((device.major, device.minor), (1, 3));
    }

    #[test]
    fn an_attribute_is_made_replaced_and_removed() {
        let (_directory, namespace) = namespace();
        let writer = writer(&namespace);
        let opened = namespace
            .open("home/file")
            .and_then(OpenedTarget::into_file)
            .expect("open");
        // The name has the form of Linux, and macOS takes each name.
        let name = b"user.comment";
        for file in ["home/file".into(), (&opened).into()] {
            let set =
                |value: &[u8], write| writer.set_attribute(file, name, value, write).expect("set");
            assert!(!set(b"first", AttributeWrite::Replace));
            assert!(set(b"first", AttributeWrite::Create));
            assert!(!set(b"second", AttributeWrite::Create));
            assert!(set(&[7; 300], AttributeWrite::Replace));
            assert_eq!(
                namespace.attribute_size(file, name).expect("size"),
                Some(300)
            );
            assert!(set(b"a longer value", AttributeWrite::CreateOrReplace));

            let mut buffer = [0; 32];
            let length = namespace
                .read_attribute(file, name, 9, &mut buffer)
                .expect("read");
            assert_eq!(length, Some(5));
            assert_eq!(&buffer[..5], b"value");
            let mut found = Vec::new();
            namespace
                .list_attributes(file, &mut |entry| {
                    found.push((entry.name.to_vec(), entry.size));
                    ControlFlow::Continue(())
                })
                .expect("list");
            assert!(found.contains(&(name.to_vec(), 14)), "{found:?}");

            assert!(writer.remove_attribute(file, name).expect("remove"));
            assert!(
                !writer
                    .remove_attribute(file, name)
                    .expect("nothing to remove")
            );
            assert_eq!(namespace.attribute_size(file, name).expect("size"), None);
            assert_eq!(
                namespace
                    .read_attribute(file, name, 0, &mut buffer)
                    .expect("read"),
                None
            );
        }
        assert!(matches!(
            namespace.security_descriptor("home/file".into()),
            Ok(None)
        ));
    }
}
