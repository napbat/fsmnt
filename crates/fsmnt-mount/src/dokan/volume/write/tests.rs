//! Unit tests for changes to a volume over a host directory, without a mount.

mod overlap;

use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dokan::{
    AccessRights, CreateDisposition, CreateOptions, FileAttributes, NtStatus, OperationResult,
    SecurityInformation,
};
use fsmnt_vfs::{DirFilesystem, MetadataChange, MountAccess, MountConfig, from_system_time};
use tempfile::TempDir;

use super::{CreateRequest, DokanFs, FileHandle};

const READ: CreateRequest = CreateRequest {
    access: AccessRights::READ_DATA,
    attributes: FileAttributes::empty(),
    disposition: CreateDisposition::Open,
    options: CreateOptions::empty(),
    security: None,
};
const WRITE: CreateRequest = CreateRequest {
    access: AccessRights::WRITE_DATA,
    ..READ
};
const CREATE: CreateRequest = CreateRequest {
    disposition: CreateDisposition::Create,
    ..WRITE
};
const CREATE_DIRECTORY: CreateRequest = CreateRequest {
    options: CreateOptions::DIRECTORY_FILE,
    ..CREATE
};

fn volume(access: MountAccess) -> (TempDir, DokanFs) {
    let directory = tempfile::tempdir().expect("create temporary directory");
    let fs = DirFilesystem::new_writable(directory.path());
    let config = MountConfig::new("dir", "test").with_access(access);
    (directory, DokanFs::new(Box::new(fs), &config))
}

fn writable() -> (TempDir, DokanFs) {
    volume(MountAccess::ReadWrite)
}

fn open(volume: &DokanFs, path: &str, request: &CreateRequest) -> OperationResult<FileHandle> {
    volume.create(path.into(), request).map(|info| info.context)
}

/// Close a handle the way that Windows does.
fn close(volume: &DokanFs, handle: FileHandle) {
    handle.closed_by_program();
    volume.release(&handle);
    drop(handle);
}

/// Create a file with `content` and close it.
fn create(volume: &DokanFs, path: &str, content: &[u8]) {
    let handle = open(volume, path, &CREATE).expect("create a file");
    let written = volume.write(&handle, Some(0), content, false);
    assert_eq!(written, Ok(content.len()));
    close(volume, handle);
}

fn read(volume: &DokanFs, handle: &FileHandle) -> Vec<u8> {
    let mut buffer = vec![0; 64];
    let count = volume.read(handle, 0, &mut buffer).expect("read a file");
    buffer.truncate(count);
    buffer
}

fn host(directory: &TempDir, path: impl AsRef<Path>) -> Vec<u8> {
    fs::read(directory.path().join(path)).expect("read the host file")
}

#[test]
fn a_file_is_created_written_and_truncated() {
    let (directory, volume) = writable();
    let created = volume.create("file".into(), &CREATE).expect("create");
    assert!(created.is_new && !created.kind.is_dir());
    let handle = created.context;

    assert_eq!(volume.write(&handle, Some(0), b"hello", false), Ok(5));
    assert_eq!(volume.write(&handle, None, b"!", false), Ok(1));
    assert_eq!(volume.file_info(&handle).size, 6);
    assert_eq!(volume.flush(&handle), Ok(()));
    assert_eq!(host(&directory, "file"), b"hello!");

    assert_eq!(volume.set_size(&handle, 8), Ok(()));
    assert_eq!(read(&volume, &handle), b"hello!\0\0");
    assert_eq!(volume.set_allocation_size(&handle, 4096), Ok(()));
    assert_eq!(volume.file_info(&handle).size, 8);
    assert_eq!(volume.set_allocation_size(&handle, 2), Ok(()));
    assert_eq!(volume.file_info(&handle).size, 2);
    close(&volume, handle);
    assert_eq!(host(&directory, "file"), b"he");
    assert!(volume.nodes().get("file").is_none());
}

/// Windows writes whole pages, also the part behind the end of the file.
#[test]
fn a_paging_write_does_not_extend_a_file() {
    let (directory, volume) = writable();
    create(&volume, "file", b"abcdef");
    let handle = open(&volume, "file", &WRITE).expect("open");
    assert_eq!(volume.write(&handle, Some(4), b"XYZ\0\0", true), Ok(2));
    assert_eq!(volume.write(&handle, Some(4096), b"page", true), Ok(0));
    assert_eq!(host(&directory, "file"), b"abcdXY");
}

#[test]
fn each_disposition_treats_existing_and_missing_files_correctly() {
    use CreateDisposition::{Create, Open, OpenIf, Overwrite, OverwriteIf, Supersede};

    for (disposition, existing, missing) in [
        (Open, Ok((false, 3)), Err(NtStatus::OBJECT_NAME_NOT_FOUND)),
        (OpenIf, Ok((false, 3)), Ok((true, 0))),
        (Create, Err(NtStatus::OBJECT_NAME_COLLISION), Ok((true, 0))),
        (
            Overwrite,
            Ok((false, 0)),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND),
        ),
        (OverwriteIf, Ok((false, 0)), Ok((true, 0))),
        (Supersede, Ok((false, 0)), Ok((true, 0))),
    ] {
        let (_directory, volume) = writable();
        create(&volume, "existing", b"old");
        let request = CreateRequest {
            disposition,
            ..WRITE
        };
        for (path, expected) in [("existing", existing), ("missing", missing)] {
            let result = volume.create(path.into(), &request).map(|info| {
                let size = volume.file_info(&info.context).size;
                (info.is_new, size)
            });
            assert_eq!(result, expected, "{disposition:?} {path}");
        }
    }
}

#[test]
fn the_type_of_an_object_must_match_the_request() {
    let (directory, volume) = writable();
    create(&volume, "file", b"");
    let folder = volume
        .create("folder".into(), &CREATE_DIRECTORY)
        .expect("create a directory");
    assert!(folder.kind.is_dir() && folder.is_new);
    assert!(directory.path().join("folder").is_dir());

    let no_directory = CreateRequest {
        options: CreateOptions::NON_DIRECTORY_FILE,
        ..WRITE
    };
    let directory_only = CreateRequest {
        options: CreateOptions::DIRECTORY_FILE,
        ..READ
    };
    for (path, request, expected) in [
        ("folder", &no_directory, NtStatus::FILE_IS_A_DIRECTORY),
        ("file", &directory_only, NtStatus::NOT_A_DIRECTORY),
        ("none/file", &CREATE, NtStatus::OBJECT_PATH_NOT_FOUND),
    ] {
        assert_eq!(open(&volume, path, request).err(), Some(expected), "{path}");
    }
}

#[test]
fn a_read_only_file_is_protected() {
    let (_directory, volume) = writable();
    let readonly = CreateRequest {
        attributes: FileAttributes::READ_ONLY,
        ..CREATE
    };
    let handle = open(&volume, "file", &readonly).expect("create a read-only file");
    assert_eq!(
        volume.write(&handle, Some(0), b"content", false),
        Ok(7),
        "the creator can write"
    );
    assert_eq!(volume.check_remove(&handle), Err(NtStatus::CANNOT_DELETE));
    close(&volume, handle);

    assert_eq!(
        open(&volume, "file", &WRITE).err(),
        Some(NtStatus::ACCESS_DENIED)
    );

    let handle = open(&volume, "file", &READ).expect("open for reads");
    assert_eq!(
        volume.set_attributes(&handle, FileAttributes::empty()),
        Ok(())
    );
    assert!(
        open(&volume, "file", &WRITE).is_err(),
        "zero keeps the value"
    );
    assert_eq!(
        volume.set_attributes(&handle, FileAttributes::NORMAL),
        Ok(())
    );
    open(&volume, "file", &WRITE).expect("the file is not read-only any more");
}

#[test]
fn handles_of_one_file_share_its_state() {
    let (_directory, volume) = writable();
    create(&volume, "file", b"old");
    let reader = open(&volume, "file", &READ).expect("open for reads");
    assert_eq!(read(&volume, &reader), b"old");

    let writer = open(&volume, "file", &WRITE).expect("open for writes");
    assert_eq!(volume.write(&writer, Some(0), b"newer", false), Ok(5));
    close(&volume, writer);
    assert_eq!(read(&volume, &reader), b"newer");
    assert_eq!(volume.file_info(&reader).size, 5);
}

#[test]
fn a_rename_replaces_only_a_closed_file() {
    let (directory, volume) = writable();
    create(&volume, "new", b"new");
    create(&volume, "file", b"old");
    let handle = open(&volume, "new", &WRITE).expect("open");

    assert_eq!(
        volume.rename(&handle, "file", false),
        Err(NtStatus::OBJECT_NAME_COLLISION)
    );
    let other = open(&volume, "file", &READ).expect("open the target");
    assert_eq!(
        volume.rename(&handle, "file", true),
        Err(NtStatus::ACCESS_DENIED)
    );
    close(&volume, other);

    assert_eq!(volume.rename(&handle, "file", true), Ok(()));
    assert_eq!(volume.write(&handle, None, b"er", false), Ok(2));
    close(&volume, handle);
    assert_eq!(host(&directory, "file"), b"newer");
    assert_eq!(
        open(&volume, "new", &READ).err(),
        Some(NtStatus::OBJECT_NAME_NOT_FOUND)
    );
}

#[test]
fn a_rename_can_change_only_the_case() {
    let (directory, volume) = writable();
    create(&volume, "file", b"data");
    let handle = open(&volume, "file", &READ).expect("open");
    assert_eq!(volume.rename(&handle, "File", false), Ok(()));
    assert_eq!(read(&volume, &handle), b"data");
    let entry = fs::read_dir(directory.path())
        .expect("list the directory")
        .next()
        .expect("one entry")
        .expect("read the entry");
    assert_eq!(entry.file_name(), "File");
}

#[test]
fn a_renamed_directory_moves_the_open_files_in_it() {
    let (directory, volume) = writable();
    let folder = open(&volume, "folder", &CREATE_DIRECTORY).expect("create a directory");
    create(&volume, "folder/file", b"one");
    let file = open(&volume, "folder/file", &WRITE).expect("open the file");
    // Windows ignores case, so a program can use another spelling.
    let other = open(&volume, "FOLDER/FILE", &WRITE).expect("open the file again");
    assert_eq!(volume.write(&file, Some(0), b"ONE", false), Ok(3));

    assert_eq!(volume.rename(&folder, "moved", false), Ok(()));
    assert_eq!(volume.write(&file, None, b" two", false), Ok(4));
    assert_eq!(volume.write(&other, None, b" three", false), Ok(6));
    assert_eq!(volume.file_info(&file).size, 13);
    assert_eq!(host(&directory, "moved/file"), b"ONE two three");
    assert!(volume.nodes().get("folder/file").is_none());
    assert!(volume.nodes().get("moved/file").is_some());
}

#[test]
fn a_file_is_removed_with_its_last_handle() {
    let (directory, volume) = writable();
    create(&volume, "file", b"data");
    let handle = open(&volume, "file", &READ).expect("open");
    assert_eq!(read(&volume, &handle), b"data");
    assert_eq!(volume.check_remove(&handle), Ok(()));
    assert!(directory.path().join("file").exists(), "the check keeps it");

    assert_eq!(volume.remove(&handle), Ok(()));
    assert!(!directory.path().join("file").exists());
    create(&volume, "file", b"another");
    assert_eq!(volume.file_info(&handle).size, 4, "still the old file");
    close(&volume, handle);
    assert_eq!(host(&directory, "file"), b"another");
}

#[test]
fn only_an_empty_directory_is_removed() {
    let (directory, volume) = writable();
    let folder = open(&volume, "folder", &CREATE_DIRECTORY).expect("create a directory");
    create(&volume, "folder/file", b"");
    assert_eq!(
        volume.check_remove(&folder),
        Err(NtStatus::DIRECTORY_NOT_EMPTY)
    );

    let file = open(&volume, "folder/file", &READ).expect("open");
    assert_eq!(volume.remove(&file), Ok(()));
    assert_eq!(volume.check_remove(&folder), Ok(()));
    assert_eq!(volume.remove(&folder), Ok(()));
    assert!(!directory.path().join("folder").exists());

    let root = open(&volume, "", &READ).expect("open the root");
    assert_eq!(volume.check_remove(&root), Err(NtStatus::ACCESS_DENIED));
}

/// `CopyFile` sets the time of the source and then closes the handle.
#[test]
fn a_time_survives_the_close_of_a_written_file() {
    let (directory, volume) = writable();
    let time: SystemTime = UNIX_EPOCH + Duration::from_secs(1_000_000_000);
    let handle = open(&volume, "file", &CREATE).expect("create");
    assert_eq!(volume.write(&handle, Some(0), b"data", false), Ok(4));
    let change = MetadataChange {
        modified: from_system_time(time),
        ..MetadataChange::default()
    };
    assert_eq!(volume.set_times(&handle, &change), Ok(()));
    assert_eq!(volume.file_info(&handle).times.last_write, time);
    close(&volume, handle);
    let metadata = fs::metadata(directory.path().join("file")).expect("read metadata");
    assert_eq!(metadata.modified().expect("a time"), time);
}

#[test]
fn a_listing_shows_each_change() {
    let (_directory, volume) = writable();
    let root = open(&volume, "", &READ).expect("open the root");
    let names = || {
        let mut names = Vec::new();
        volume
            .list(&root, |name, _| {
                names.push(name.to_string());
                true
            })
            .expect("list the root");
        names
    };
    assert_eq!(names(), [""; 0]);
    create(&volume, "file", b"");
    assert_eq!(names(), ["file"]);
}

#[test]
fn a_read_only_volume_refuses_each_change() {
    // The source can change, so only the configuration refuses.
    let (directory, volume) = volume(MountAccess::ReadOnly);
    fs::write(directory.path().join("file"), b"data").expect("write a file");
    fs::create_dir(directory.path().join("folder")).expect("create a directory");

    let handle = open(&volume, "file", &READ).expect("open for reads");
    assert_eq!(read(&volume, &handle), b"data");
    let delete = CreateRequest {
        options: CreateOptions::DELETE_ON_CLOSE,
        ..READ
    };
    let overwrite = CreateRequest {
        disposition: CreateDisposition::OverwriteIf,
        ..WRITE
    };
    for (name, result) in [
        ("create", open(&volume, "new", &CREATE).map(drop)),
        ("mkdir", open(&volume, "new", &CREATE_DIRECTORY).map(drop)),
        ("overwrite", open(&volume, "file", &overwrite).map(drop)),
        ("delete on close", open(&volume, "file", &delete).map(drop)),
        (
            "write",
            volume.write(&handle, Some(0), b"x", false).map(drop),
        ),
        ("truncate", volume.set_size(&handle, 0)),
        ("allocate", volume.set_allocation_size(&handle, 0)),
        ("flush", volume.flush(&handle)),
        (
            "attributes",
            volume.set_attributes(&handle, FileAttributes::HIDDEN),
        ),
        (
            "times",
            volume.set_times(&handle, &MetadataChange::default()),
        ),
        ("check remove", volume.check_remove(&handle)),
        ("remove", volume.remove(&handle)),
        ("rename", volume.rename(&handle, "new", true)),
    ] {
        assert_eq!(result, Err(NtStatus::ACCESS_DENIED), "{name}");
    }
    assert_eq!(host(&directory, "file"), b"data");
    assert!(directory.path().join("folder").exists());
}

fn streams(volume: &DokanFs, handle: &FileHandle) -> Vec<(String, u64)> {
    let mut streams = Vec::new();
    volume
        .list_streams(handle, |name, size| {
            streams.push((name.to_string(), size));
            true
        })
        .expect("list the streams");
    streams
}

#[test]
fn a_stream_lives_and_dies_with_its_file() {
    let (directory, volume) = writable();
    // The stream makes the file too, as on NTFS.
    create(&volume, "file:notes", b"in a stream");
    assert_eq!(host(&directory, "file"), b"");
    create(&volume, "file:other", b"");
    let file = open(&volume, "file", &WRITE).expect("open the file");
    assert_eq!(volume.write(&file, Some(0), b"data", false), Ok(4));
    let name = |name: &str| format!(":{name}:$DATA");
    let all = [(name(""), 4), (name("notes"), 11), (name("other"), 0)];
    assert_eq!(streams(&volume, &file), all);
    close(&volume, file);

    // Windows ignores the case.
    let stream = open(&volume, "file:NOTES", &WRITE).expect("open the stream");
    assert_eq!(volume.file_info(&stream).size, 11);
    assert_eq!(volume.write(&stream, None, b"!", false), Ok(1));
    assert_eq!(volume.set_size(&stream, 12), Ok(()));
    let missing = open(&volume, "file:none", &READ);
    assert_eq!(missing.err(), Some(NtStatus::OBJECT_NAME_NOT_FOUND));
    assert_eq!(
        open(&volume, "file:notes", &CREATE).err(),
        Some(NtStatus::OBJECT_NAME_COLLISION)
    );

    // A rename of the file moves its open stream.
    let file = open(&volume, "file", &READ).expect("open the file");
    assert_eq!(volume.rename(&file, "moved", false), Ok(()));
    assert_eq!(read(&volume, &stream), b"in a stream!");
    assert_eq!(
        volume.rename(&stream, "other", false),
        Err(NtStatus::OBJECT_NAME_INVALID)
    );
    let other = open(&volume, "moved:other", &READ).expect("open the stream");
    assert_eq!(volume.remove(&other), Ok(()));
    assert_eq!(streams(&volume, &file).len(), 2);

    // New content takes the streams away, also an open one.
    let overwrite = CreateRequest {
        disposition: CreateDisposition::Overwrite,
        ..WRITE
    };
    let new = open(&volume, "moved", &overwrite).expect("replace the content");
    assert_eq!(streams(&volume, &new), [(name(""), 0)]);
    assert_eq!(
        volume.read(&stream, 0, &mut [0; 4]),
        Err(NtStatus::OBJECT_NAME_NOT_FOUND)
    );
    close(&volume, stream);

    create(&volume, "moved:last", b"x");
    let last = open(&volume, "moved:last", &WRITE).expect("open the stream");
    assert_eq!(read(&volume, &last), b"x");
    assert_eq!(volume.remove(&new), Ok(()));
    assert!(!directory.path().join("moved").exists());
    assert!(volume.write(&last, Some(0), b"y", false).is_err());
    close(&volume, last);
    assert!(volume.nodes().get("moved:last").is_none());
}

#[test]
fn a_security_descriptor_reaches_the_source() {
    let (_directory, volume) = writable();
    create(&volume, "file", b"");
    let handle = open(&volume, "file", &READ).expect("open");
    let owner = volume.security(&handle, SecurityInformation::OWNER);
    let owner = owner.expect("read the owner");
    let list = SecurityInformation::DACL;
    let before = volume.security(&handle, list).expect("read the list");
    assert!(owner.len() > 20 && before.len() > owner.len());

    // Everybody can do everything, and the list takes nothing from the directory.
    let mut everybody = vec![1, 0, 0x04, 0x80];
    everybody.extend([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0]);
    everybody.extend([2, 0, 28, 0, 1, 0, 0, 0, 0, 0, 20, 0, 0xff, 1, 0x1f, 0]);
    everybody.extend([1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
    let parts = list | SecurityInformation::PROTECTED_DACL;
    assert_eq!(volume.set_security(&handle, parts, &everybody), Ok(()));
    let after = volume.security(&handle, list).expect("read the list");
    assert_eq!(after[20..], everybody[20..]);
    assert_eq!(after[3] & 0x10, 0x10, "the list is protected");
    assert_eq!(
        volume.security(&handle, SecurityInformation::OWNER),
        Ok(owner)
    );
    assert_eq!(
        volume.set_security(&handle, list, b"no descriptor"),
        Err(NtStatus::INVALID_PARAMETER)
    );

    let request = CreateRequest {
        security: Some(everybody.clone()),
        ..CREATE_DIRECTORY
    };
    let folder = open(&volume, "folder", &request).expect("create");
    let list = volume.security(&folder, list).expect("read the list");
    assert_eq!(list[20..], everybody[20..]);
}

#[test]
fn hard_links_have_one_number() {
    let (directory, volume) = writable();
    create(&volume, "first", b"data");
    fs::hard_link(
        directory.path().join("first"),
        directory.path().join("second"),
    )
    .expect("link");
    let numbers = ["first", "second"].map(|name| {
        let handle = open(&volume, name, &READ).expect("open");
        let info = volume.file_info(&handle);
        (info.number_of_links, info.file_index)
    });
    assert_eq!(numbers[0], numbers[1]);
    assert_eq!(numbers[0].0, 2);
    assert_ne!(numbers[0].1, 0);
}
