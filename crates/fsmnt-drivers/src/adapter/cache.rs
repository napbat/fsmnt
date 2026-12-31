//! The state that an adapter keeps for its active path and its open handles.

use fsmnt_core::{FsError, FsMetadata, FsResult, OpenedDirectory, OpenedFile, OpenedTarget};

/// Bounded cache for the most recently resolved path.
///
/// Mount backends issue adjacent reads against one path, so a single entry
/// captures the common case without retaining metadata for every file ever
/// touched. The path allocation is reused when the active file changes.
///
/// An open handle holds a `T` too: [`Self::open`] moves the active entry into
/// the handle, and the `*_context` methods recover it.
pub(crate) struct PathCache<T> {
    /// Name of the format, for the errors.
    format: &'static str,
    path: String,
    value: Option<T>,
}

impl<T> PathCache<T> {
    /// Creates an empty cache for the adapter of `format`.
    pub(crate) const fn new(format: &'static str) -> Self {
        Self {
            format,
            path: String::new(),
            value: None,
        }
    }

    /// Returns the cached value when `path` is the most recent successful
    /// resolution.
    pub(crate) fn get(&self, path: &str) -> Option<&T> {
        self.value.as_ref().filter(|_| self.path == path)
    }

    /// Returns the value of `path`, which the caller resolved before.
    pub(crate) fn active(&mut self, path: &str) -> FsResult<&mut T> {
        self.value
            .as_mut()
            .filter(|_| self.path == path)
            .ok_or_else(|| not_populated(self.format, "path"))
    }

    /// Replaces the cached entry while retaining reusable path capacity.
    pub(crate) fn insert(&mut self, path: &str, value: T) {
        self.path.clear();
        self.path.push_str(path);
        self.value = Some(value);
    }
}

impl<T: Send + 'static> PathCache<T> {
    /// Moves the value of `path` from the cache into a new open handle.
    ///
    /// For a file, the caller caches the data stream first.
    pub(crate) fn open(&mut self, path: &str, metadata: FsMetadata) -> FsResult<OpenedTarget> {
        let value = self
            .value
            .take_if(|_| self.path == path)
            .ok_or_else(|| not_populated(self.format, "path"))?;
        Ok(if metadata.is_dir {
            OpenedTarget::directory(path, metadata, value)
        } else {
            OpenedTarget::file(path, metadata, value)
        })
    }

    /// Recovers the value that an open file holds.
    pub(crate) fn file_context<'h>(&self, file: &'h mut OpenedFile) -> FsResult<&'h mut T> {
        file.context_mut()
            .ok_or_else(|| foreign_handle(self.format, "file"))
    }

    /// Recovers the value that an open directory holds.
    pub(crate) fn directory_context<'h>(
        &self,
        directory: &'h mut OpenedDirectory,
    ) -> FsResult<&'h mut T> {
        directory
            .context_mut()
            .ok_or_else(|| foreign_handle(self.format, "directory"))
    }
}

/// A resolved path and the state that later operations add to it.
pub(crate) struct CachedTarget<N, F> {
    /// What the format resolves the path to.
    pub(crate) node: N,
    pub(crate) metadata: Option<FsMetadata>,
    /// The detached data stream of a regular file.
    pub(crate) file: Option<F>,
}

impl<N, F> CachedTarget<N, F> {
    /// Starts a cache entry before any derived state has been read.
    pub(crate) const fn new(node: N) -> Self {
        Self {
            node,
            metadata: None,
            file: None,
        }
    }
}

/// The [`PathCache`] of an adapter whose files are detached data streams.
pub(crate) type TargetCache<N, F> = PathCache<CachedTarget<N, F>>;

impl<N, F> TargetCache<N, F> {
    /// Returns the cached metadata of `path`.
    pub(crate) fn metadata(&self, path: &str) -> Option<FsMetadata> {
        self.get(path)?.metadata.clone()
    }

    /// Whether the data stream of `path` is cached.
    pub(crate) fn has_file(&self, path: &str) -> bool {
        self.get(path).is_some_and(|target| target.file.is_some())
    }

    /// Returns the data stream of `path`, which the caller cached before.
    pub(crate) fn file(&mut self, path: &str) -> FsResult<&mut F> {
        let format = self.format;
        self.active(path)?
            .file
            .as_mut()
            .ok_or_else(|| not_populated(format, "file"))
    }
}

impl<N: Send + 'static, F: Send + 'static> TargetCache<N, F> {
    /// Returns the data stream that an open file holds.
    pub(crate) fn opened_file<'h>(&self, file: &'h mut OpenedFile) -> FsResult<&'h mut F> {
        self.file_context(file)?.file.as_mut().ok_or_else(|| {
            FsError::Filesystem(format!("{} open file has no data stream", self.format))
        })
    }
}

fn not_populated(format: &str, cache: &str) -> FsError {
    FsError::Filesystem(format!("{format} {cache} cache was not populated"))
}

fn foreign_handle(format: &str, kind: &str) -> FsError {
    FsError::Filesystem(format!("{format} received a foreign {kind} handle"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_cache_is_bounded_and_reuses_path_storage() {
        let mut cache = PathCache::new("test");
        cache.insert("/a/longer/path", 7_u32);
        let allocation = cache.path.as_ptr();
        assert_eq!(cache.get("/a/longer/path"), Some(&7));
        assert_eq!(cache.get("/other"), None);

        cache.insert("/short", 9);
        assert_eq!(cache.get("/a/longer/path"), None);
        assert_eq!(cache.get("/short"), Some(&9));
        *cache.active("/short").expect("cached value") = 11;
        assert_eq!(cache.get("/short"), Some(&11));
        assert_eq!(cache.path.as_ptr(), allocation);
        assert!(cache.open("/other", FsMetadata::default()).is_err());

        let mut handle = cache
            .open("/short", FsMetadata::default())
            .expect("active entry")
            .into_file()
            .expect("file handle");
        assert_eq!(cache.file_context(&mut handle).expect("own handle"), &11);
        assert_eq!(cache.get("/short"), None);
    }
}
