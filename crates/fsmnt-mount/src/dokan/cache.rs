//! Bounded metadata caching for the read-only Dokan namespace.

use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher as _, RandomState};
use std::sync::RwLock;

use fsmnt_vfs::FsMetadata;

/// Number of recently observed paths retained across Dokan handles.
const PATH_CACHE_CAPACITY: usize = 16 * 1024;

/// The number of parts with a lock of their own. Two requests wait for each other
/// only if one of them adds a path to the part of the other one.
const PARTS: usize = 16;

/// Result of resolving a path in the immutable mounted namespace.
#[derive(Clone)]
pub(super) enum CachedMetadata {
    /// The path exists with this directory-entry metadata.
    Found(FsMetadata),
    /// The path did not exist when the backend resolved it.
    Missing,
}

/// Bounded cache shared by the short-lived handles Windows opens while browsing a
/// directory.
pub(super) struct MetadataCache {
    parts: [RwLock<Part>; PARTS],
    hasher: RandomState,
}

impl MetadataCache {
    /// Creates a cache with the production capacity.
    pub(super) fn new() -> Self {
        Self {
            parts: std::array::from_fn(|_| {
                RwLock::new(Part::with_capacity(PATH_CACHE_CAPACITY / PARTS))
            }),
            hasher: RandomState::new(),
        }
    }

    /// Returns a detached copy so callers do not retain the cache lock.
    pub(super) fn get(&self, path: &str) -> Option<CachedMetadata> {
        self.part(path).read().unwrap().get(path)
    }

    /// Remembers metadata obtained from an open or parent-directory listing.
    pub(super) fn insert_found(&self, path: &str, metadata: FsMetadata) {
        self.insert(path, CachedMetadata::Found(metadata));
    }

    /// Remembers a normal namespace miss, including Windows shell probes.
    pub(super) fn insert_missing(&self, path: &str) {
        self.insert(path, CachedMetadata::Missing);
    }

    fn insert(&self, path: &str, value: CachedMetadata) {
        self.part(path).write().unwrap().insert(path, value);
    }

    fn part(&self, path: &str) -> &RwLock<Part> {
        let parts = u64::try_from(PARTS).expect("the number of parts is small");
        let index = usize::try_from(self.hasher.hash_one(path) % parts);
        &self.parts[index.expect("the index is less than the number of parts")]
    }
}

/// A cache that drops its oldest path first.
struct Part {
    entries: HashMap<Box<str>, CachedMetadata>,
    insertion_order: VecDeque<Box<str>>,
    capacity: usize,
}

impl Part {
    fn get(&self, path: &str) -> Option<CachedMetadata> {
        self.entries.get(path).cloned()
    }

    fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: HashMap::with_capacity(capacity),
            insertion_order: VecDeque::with_capacity(capacity),
            capacity,
        }
    }

    fn insert(&mut self, path: &str, value: CachedMetadata) {
        if let Some(cached) = self.entries.get_mut(path) {
            *cached = value;
            return;
        }

        while self.entries.len() >= self.capacity {
            let Some(oldest) = self.insertion_order.pop_front() else {
                break;
            };
            self.entries.remove(oldest.as_ref());
        }

        let path: Box<str> = path.into();
        self.insertion_order.push_back(path.clone());
        self.entries.insert(path, value);
    }
}

#[cfg(test)]
mod tests {
    use super::{CachedMetadata, Part};
    use fsmnt_vfs::FsMetadata;

    fn found() -> CachedMetadata {
        CachedMetadata::Found(FsMetadata::default())
    }

    #[test]
    fn evicts_the_oldest_path_at_capacity() {
        let mut cache = Part::with_capacity(2);
        cache.insert("one", found());
        cache.insert("two", CachedMetadata::Missing);
        cache.insert("three", found());

        assert!(cache.get("one").is_none());
        assert!(matches!(cache.get("two"), Some(CachedMetadata::Missing)));
        assert!(matches!(cache.get("three"), Some(CachedMetadata::Found(_))));
    }

    #[test]
    fn replaces_an_existing_path_without_evicting_another() {
        let mut cache = Part::with_capacity(2);
        cache.insert("one", CachedMetadata::Missing);
        cache.insert("two", CachedMetadata::Missing);
        cache.insert("one", found());

        assert!(matches!(cache.get("one"), Some(CachedMetadata::Found(_))));
        assert!(matches!(cache.get("two"), Some(CachedMetadata::Missing)));
    }
}
