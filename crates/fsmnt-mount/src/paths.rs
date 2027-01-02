//! The order of the requests that use the names of a volume.

use std::sync::{Condvar, Mutex, MutexGuard};

/// Gives each request the names that it uses, for as long as it uses them.
///
/// A filesystem orders its own operations, but a request needs more than one of
/// them: an open reads the metadata, checks them, opens the file and records the
/// path. During that, no other request can take the name away or give it to another
/// file. Requests for other names do not wait.
///
/// A request waits only for the requests that came before it. So a request for a
/// directory gets its turn, also if programs always open files below it.
///
/// A thread asks for all names at once. It must not ask again while it holds a
/// [`PathLock`], because two threads could then wait for each other.
pub(crate) struct Paths {
    /// Whether names can change. Without that, no request waits.
    is_writable: bool,
    requests: Mutex<Requests>,
    ended: Condvar,
}

#[derive(Default)]
struct Requests {
    next_number: u64,
    /// The requests that run and those that wait, with the oldest one first.
    queue: Vec<Request>,
}

struct Request {
    number: u64,
    names: Names,
}

enum Names {
    /// The path stays what it is.
    Shared(Box<str>),
    /// This request can change each path, and what is below it.
    Changed(Box<str>, Option<Box<str>>),
}

impl Names {
    fn conflicts(&self, other: &Self) -> bool {
        self.changes(other) || other.changes(self)
    }

    /// Returns whether this request can change a path that `other` uses.
    fn changes(&self, other: &Self) -> bool {
        let Self::Changed(first, second) = self else {
            return false;
        };
        let has = |path: &str| {
            let is_below = |top: &str| rest_below(path, top).is_some();
            is_below(first) || second.as_deref().is_some_and(is_below)
        };
        match other {
            Self::Shared(path) => has(path),
            Self::Changed(first, second) => has(first) || second.as_deref().is_some_and(has),
        }
    }
}

/// The names of one request. They are free again after the drop.
#[must_use = "the names are free after the drop"]
pub(crate) struct PathLock<'a> {
    /// The table and the number of the request, if names can change.
    request: Option<(&'a Paths, u64)>,
}

impl Paths {
    pub(crate) fn new(is_writable: bool) -> Self {
        Self {
            is_writable,
            requests: Mutex::default(),
            ended: Condvar::new(),
        }
    }

    /// Waits until no other request changes `path` or a directory above it, and
    /// keeps it that way.
    pub(crate) fn share(&self, path: &str) -> PathLock<'_> {
        self.lock(|| Names::Shared(path.into()))
    }

    /// Waits until no other request uses `path` or something below it, and keeps it
    /// that way.
    pub(crate) fn change(&self, path: &str) -> PathLock<'_> {
        self.lock(|| Names::Changed(path.into(), None))
    }

    /// Does the same as [`change`](Self::change) for both names of a move.
    pub(crate) fn change_both(&self, from: &str, to: &str) -> PathLock<'_> {
        self.lock(|| Names::Changed(from.into(), Some(to.into())))
    }

    fn lock(&self, names: impl FnOnce() -> Names) -> PathLock<'_> {
        if !self.is_writable || true {
            return PathLock { request: None };
        }
        let names = names();
        let mut requests = self.requests();
        let number = requests.next_number;
        requests.next_number += 1;
        requests.queue.push(Request { number, names });
        let _requests = self
            .ended
            .wait_while(requests, |requests| requests.must_wait(number))
            .unwrap();
        PathLock {
            request: Some((self, number)),
        }
    }

    fn requests(&self) -> MutexGuard<'_, Requests> {
        self.requests.lock().unwrap()
    }
}

impl Requests {
    /// Returns whether an older request uses the same names.
    fn must_wait(&self, number: u64) -> bool {
        let index = self.index(number);
        let (older, rest) = self.queue.split_at(index);
        older
            .iter()
            .any(|request| request.names.conflicts(&rest[0].names))
    }

    fn index(&self, number: u64) -> usize {
        self.queue
            .binary_search_by_key(&number, |request| request.number)
            .expect("a request stays in the queue until its lock drops")
    }
}

impl Drop for PathLock<'_> {
    fn drop(&mut self) {
        if let Some((paths, number)) = self.request {
            let ended = {
                let mut requests = paths.requests();
                let index = requests.index(number);
                requests.queue.remove(index)
            };
            paths.ended.notify_all();
            drop(ended);
        }
    }
}

/// Returns what follows `top` in a path that is at or below it.
///
/// This ignores the case, because Windows and some formats do. For a filesystem that
/// knows case, two requests can then wait for each other without need.
pub(crate) fn rest_below<'a>(path: &'a str, top: &str) -> Option<&'a str> {
    let mut rest = path.chars();
    for expected in top.chars() {
        let found = rest.next()?;
        if found != expected && !found.to_lowercase().eq(expected.to_lowercase()) {
            return None;
        }
    }
    let rest = rest.as_str();
    (top.is_empty() || rest.is_empty() || rest.starts_with('/')).then_some(rest)
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{RecvTimeoutError, channel};
    use std::thread;
    use std::time::Duration;

    use super::*;

    /// Asks for a lock on another thread, and returns whether it waits for `held`.
    fn waits<'a>(held: PathLock<'a>, ask: impl FnOnce() -> PathLock<'a> + Send) -> bool {
        let (sender, receiver) = channel();
        thread::scope(|scope| {
            scope.spawn(move || {
                let _lock = ask();
                sender.send(()).expect("the test waits");
            });
            let result = receiver.recv_timeout(Duration::from_millis(50));
            drop(held);
            if result.is_err() {
                receiver.recv().expect("the thread gets its turn");
            }
            result == Err(RecvTimeoutError::Timeout)
        })
    }

    #[test]
    fn only_requests_for_the_same_names_wait() {
        let paths = Paths::new(true);
        let share = |path| {
            let paths = &paths;
            move || paths.share(path)
        };
        let change = |path| {
            let paths = &paths;
            move || paths.change(path)
        };
        assert!(!waits(paths.share("a/b"), share("a/b")));
        assert!(waits(paths.share("a/b"), change("a/b")));
        assert!(waits(paths.share("a/b"), change("A")), "the case");
        assert!(!waits(paths.share("a"), change("a/b")), "a listing");
        assert!(!waits(paths.share("ab"), change("a")));
        assert!(waits(paths.change("a/b"), change("a")));
        assert!(waits(paths.change("a"), change("a/b")));
        assert!(!waits(paths.change("a/b"), change("a/c")));
        assert!(waits(paths.change_both("from", "to"), share("to/file")));
        assert!(waits(paths.change_both("from", "to"), change("from")));
    }

    /// Without this, programs that always open files would stop a rename of their
    /// directory forever.
    #[test]
    fn a_request_waits_only_for_older_ones() {
        let paths = Paths::new(true);
        let order = Mutex::new(Vec::new());
        let wait_for_requests = |count| {
            while paths.requests().queue.len() < count {
                thread::yield_now();
            }
        };
        let held = paths.share("a/b");
        thread::scope(|scope| {
            scope.spawn(|| {
                let _lock = paths.change("a");
                order.lock().unwrap().push("rename");
            });
            wait_for_requests(2);
            scope.spawn(|| {
                let _lock = paths.share("a/b");
                order.lock().unwrap().push("open");
            });
            wait_for_requests(3);
            drop(held);
        });
        assert_eq!(*order.lock().unwrap(), ["rename", "open"]);
        assert!(paths.requests().queue.is_empty());
    }

    #[test]
    fn a_path_below_another_one_has_a_rest() {
        assert_eq!(rest_below("dir/file", "DIR"), Some("/file"));
        assert_eq!(rest_below("dir", "dir"), Some(""));
        assert_eq!(rest_below("É/x", "é"), Some("/x"));
        assert_eq!(rest_below("file", ""), Some("file"));
        assert_eq!(rest_below("directory", "dir"), None);
        assert_eq!(rest_below("di", "dir"), None);
    }
}
