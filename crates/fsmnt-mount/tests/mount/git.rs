//! Git in several directories of one volume at the same time.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::thread;

use crate::support::on_writable_volumes;

const REPOSITORIES: usize = 4;
const COMMITS: usize = 3;
const FILES: usize = 12;

/// Runs Git, and returns its output.
fn git(directory: &Path, arguments: &[&str]) -> String {
    let output = Command::new("git")
        .args(["-c", "user.name=test", "-c", "user.email=test@localhost"])
        .args(["-c", "safe.directory=*", "-c", "gc.auto=0"])
        .args(arguments)
        .current_dir(directory)
        .output()
        .expect("start Git");
    assert!(
        output.status.success(),
        "{}: git {arguments:?}: {}",
        directory.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8 output")
}

fn content(repository: usize, commit: usize, file: usize) -> String {
    format!("{repository} {commit} {file}\n").repeat(1 + 40 * file)
}

fn use_repository(directory: &Path, repository: usize) {
    fs::create_dir(directory).expect("create a directory");
    git(directory, &["init", "--quiet"]);
    for commit in 0..COMMITS {
        for file in 0..FILES {
            let parent = directory.join(format!("directory{}", file % 3));
            fs::create_dir_all(&parent).expect("create a directory");
            fs::write(
                parent.join(format!("file{file}")),
                content(repository, commit, file),
            )
            .expect("write a file");
        }
        git(directory, &["add", "."]);
        git(directory, &["commit", "--quiet", "--message", "change"]);
    }
    git(directory, &["gc", "--quiet"]);
    git(directory, &["fsck", "--strict"]);
    assert_eq!(git(directory, &["status", "--porcelain"]), "");
    let count = git(directory, &["rev-list", "--count", "HEAD"]);
    assert_eq!(count.trim(), COMMITS.to_string());
}

#[test]
fn git_works_in_several_directories_at_the_same_time() {
    if Command::new("git").arg("--version").output().is_err() {
        eprintln!("skipped: no Git");
        return;
    }
    on_writable_volumes(
        |root| {
            thread::scope(|scope| {
                for repository in 0..REPOSITORIES {
                    let directory = root.join(format!("repository{repository}"));
                    scope.spawn(move || use_repository(&directory, repository));
                }
            });
        },
        |(), source| {
            for repository in 0..REPOSITORIES {
                for file in 0..FILES {
                    let path = format!("repository{repository}/directory{}/file{file}", file % 3);
                    let text = source.read_to_string(&path).expect("read a file");
                    assert_eq!(text, content(repository, COMMITS - 1, file), "{path}");
                }
            }
        },
    );
}
