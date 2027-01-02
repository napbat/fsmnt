//! `list --details` and `extract --metadata`, on a volume that Linux made.

use std::path::Path;
use std::process::{Command, Output};

use fsmnt_testkit::read_zstd_fixture;
use serde_json::{Value, json};

fn volume(directory: &Path) -> String {
    let fixture = "../formats/fs-apfs/testdata/linux-case-sensitive.img.zst";
    let image = read_zstd_fixture(env!("CARGO_MANIFEST_DIR"), fixture).expect("tracked by Git");
    let path = directory.join("volume.img");
    std::fs::write(&path, image).expect("write the image");
    path.to_str().expect("UTF-8 path").to_owned()
}

fn fsmnt(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fsmnt"))
        .args(args)
        .output()
        .expect("run the fsmnt binary")
}

#[test]
fn a_copy_has_its_metadata_in_a_file() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let source = volume(directory.path());
    let path = |name: &str| {
        let path = directory.path().join(name);
        path.to_str().expect("UTF-8 path").to_owned()
    };
    let (copy, file) = (path("copy"), path("metadata.jsonl"));
    let paths = ["attributes", "link", "character", "large"];
    let common = ["extract", &source, "--to", &copy, "--metadata", &file];
    let args = [&common[..], &paths].concat();
    let output = fsmnt(&args);
    assert!(output.status.success(), "{output:?}");

    let text = std::fs::read_to_string(&file).expect("the file");
    let lines: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).expect("a line of JSON"))
        .collect();
    assert_eq!(lines.len(), 6);
    let of = |path: &str| {
        let found = lines.iter().find(|line| line["path"] == path);
        found.unwrap_or_else(|| panic!("no line for {path}"))
    };
    let large = of("large");
    assert_eq!(large["mode"], "0751");
    assert_eq!([&large["uid"], &large["gid"]], [70000, 80000]);
    assert_eq!(large["links"], 2);
    assert_eq!(large["modified"], "1970-01-01T00:00:02.000000456+00:00");
    assert!(large["copy"].is_string());
    assert_eq!(of("link")["link_target"]["text"], "hello.txt");
    assert_eq!(of("link")["copy"], Value::Null);
    assert_eq!(of("character")["type"], "char_device");
    assert_eq!(of("attributes")["links"], Value::Null);

    // A short value is in its line, and a long one in a file.
    let small = &of("attributes/small")["attributes"];
    assert!(
        small
            .as_array()
            .expect("a list")
            .contains(&json!({"name": "empty", "size_bytes": 0, "text": ""}))
    );
    let fork = &of("attributes/fork")["attributes"][0];
    assert_eq!(fork["name"], "com.apple.ResourceFork");
    let name = fork["file"].as_str().expect("the name of a file");
    let value = std::fs::read(Path::new(&path("metadata.jsonl.data")).join(name));
    assert_eq!(value.expect("the value").len(), 60_000);

    // A second run replaces nothing, and it makes no copy.
    let other = path("other");
    let output = fsmnt(&["extract", &source, "--to", &other, "--metadata", &file]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("already exists"));
    assert!(!Path::new(&other).exists());
}

#[test]
fn a_list_has_the_details() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let source = volume(directory.path());
    let output = fsmnt(&["list", &source, "--details"]);
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout).expect("UTF-8");
    let line = "-rwxr-x--x 70000 80000 2 300000 1970-01-01T00:00:02.000000456+00:00 large";
    assert!(text.lines().any(|found| found == line), "{text}");

    let output = fsmnt(&["--json", "list", &source, "--details"]);
    let text = String::from_utf8(output.stdout).expect("UTF-8");
    let pipe = text
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("a line of JSON"))
        .find(|line| line["path"] == "pipe");
    assert_eq!(pipe.expect("the pipe")["details"]["type"], "pipe");
}
