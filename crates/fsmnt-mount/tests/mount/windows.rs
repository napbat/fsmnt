//! What Windows knows about a file beside its content.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use fsmnt_vfs::{DirFilesystem, MountAccess};

use crate::support::{on_writable_volumes, with_mount};

fn on_host_directory(check: impl FnOnce(&Path, &Path)) {
    let directory = tempfile::tempdir().expect("temporary directory");
    let fs = DirFilesystem::new_writable(directory.path());
    with_mount(Box::new(fs), MountAccess::ReadWrite, |root| {
        check(root, directory.path());
    });
}

fn stream(file: &Path, name: &str) -> PathBuf {
    let mut path = file.as_os_str().to_owned();
    path.push(":");
    path.push(name);
    path.into()
}

fn powershell(script: &str) -> String {
    let output = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .expect("start PowerShell");
    assert!(
        output.status.success(),
        "{script}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

/// Returns the owner, the group and the access list as a text.
fn descriptor(path: &Path) -> String {
    let parts = "'Access, Owner, Group'";
    powershell(&format!(
        "[IO.File]::GetAccessControl('{}', {parts}).GetSecurityDescriptorSddlForm({parts})",
        path.display()
    ))
}

#[test]
fn named_streams_reach_the_source() {
    on_host_directory(|root, source| {
        let (file, host) = (root.join("file"), source.join("file"));
        fs::write(&file, b"data").expect("write a file");
        fs::create_dir(root.join("directory")).expect("create a directory");
        for path in ["file", "directory"] {
            let (path, host) = (root.join(path), source.join(path));
            fs::write(stream(&path, "notes"), b"in a stream").expect("write a stream");
            for (name, root) in [("notes", &path), ("NOTES:$DATA", &host)] {
                let text = fs::read(stream(root, name)).expect("read a stream");
                assert_eq!(text, b"in a stream");
            }
        }
        assert_eq!(fs::read(&file).expect("read"), b"data");
        let script = format!(
            "(Get-Item -LiteralPath '{}' -Stream * | % {{ $_.Stream + ' ' + $_.Length }}) -join ','",
            file.display()
        );
        assert_eq!(powershell(&script), ":$DATA 4,notes 11");

        // `CopyFile` copies the streams too.
        let copy = root.join("copy");
        fs::copy(&file, &copy).expect("copy");
        assert_eq!(
            fs::read(stream(&copy, "notes")).expect("read"),
            b"in a stream"
        );
        fs::remove_file(stream(&file, "notes")).expect("remove a stream");
        assert!(!stream(&host, "notes").exists());
        fs::rename(&copy, &file).expect("replace the file");
        assert_eq!(
            fs::read(stream(&host, "notes")).expect("read"),
            b"in a stream"
        );
        // `File::create` only cuts the file. A redirection replaces it, and its streams too.
        let replaced = Command::new("cmd")
            .args(["/C", "echo new>"])
            .arg(&file)
            .status()
            .expect("start the command processor");
        assert!(replaced.success());
        assert!(!stream(&host, "notes").exists());
    });
}

#[test]
fn a_security_descriptor_reaches_the_source() {
    on_host_directory(|root, source| {
        let (file, host) = (root.join("file"), source.join("file"));
        fs::write(&file, b"data").expect("write a file");
        assert_eq!(descriptor(&file), descriptor(&host));
        let before = descriptor(&host);
        // `S-1-1-0` is everybody.
        let changed = Command::new("icacls")
            .arg(&file)
            .args(["/inheritance:d", "/grant", "*S-1-1-0:(R)"])
            .output()
            .expect("start icacls");
        assert!(changed.status.success(), "{changed:?}");
        let after = descriptor(&host);
        assert_ne!(after, before);
        assert!(after.contains(";;;WD)"), "{after}");
        assert_eq!(descriptor(&file), after);
    });
}

/// A program must not offer what the volume cannot do.
#[test]
fn a_volume_says_what_it_cannot_store() {
    on_writable_volumes(
        |root| {
            let file = root.join("file");
            fs::write(&file, b"data").expect("write a file");
            if fs::write(stream(&file, "notes"), b"x").is_err() {
                fs::hard_link(&file, root.join("link")).expect_err("no links");
                assert_eq!(fs::read(&file).expect("read"), b"data");
                assert!(descriptor(&file).contains(";FA;;;AU)"));
            }
        },
        |(), source| assert_eq!(source.read("file").expect("read"), b"data"),
    );
}
