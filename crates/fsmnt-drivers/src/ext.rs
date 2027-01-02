//! ext2/ext3/ext4 adapter over the vendored `fs-ext` parser.
//!
//! [`ExtFilesystem`] exposes a raw ext volume through
//! [`TargetFilesystem`]; [`ExtDriver`] registers it for
//! [`DetectedBootSector::Ext`].
//!
//! Dirty-image recovery (journal replay, then orphan-inode processing) is
//! handled inside the adapter, so callers always receive a handle onto the
//! post-recovery filesystem state.
//!
//! Two damaged-media modes sit alongside that: [`backup`] opens a volume
//! through the metadata copy kept in a later block group when the primary
//! copy is unreadable, and [`salvage`] recovers file content by sweeping
//! the inode tables when the directory tree is not usable.

mod backup;
mod deleted;
mod details;
mod dir;
mod error;
mod fscrypt;
mod salvage;
mod target;
#[cfg(all(test, feature = "all"))]
mod tests;
mod tree;
mod write;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::ops::ControlFlow;

use chrono::{DateTime, Utc};
use fs_ext::{
    Ext, ExtDeletedFiles, ExtError, ExtFileKind, ExtInode, ExtPositionedFile, ExtTimestamp,
    JournalReplay, OrphanReplay, OverlayReader,
};
use fsmnt_device::DetectedBootSector;
use fsmnt_driver_api::{
    FilesystemDriver, FilesystemOpenOptions, FscryptKeyRef, FscryptKeySpec, MissingFscryptKey,
    reject_unsupported_root,
};
use fsmnt_parser_core::io::{self, Read, ReadAt, ReadCursor, Seek, SeekFrom, WriteAt};
use fsmnt_parser_core::memory::{try_box, try_format, try_push};
use fsmnt_parser_core::traverse::EntryKind;
use fsmnt_vfs::{
    AttributeEntry, DeletedFile, DetailMask, FsDetails, FsEntry, FsError, FsMetadata, FsResult,
    FsTree, ListDetail, ListOutcome, ListPosition, Progress, TargetFilesystem, VolumeInfo,
};
use once_cell::race::OnceBox;
use tracing::debug;

use crate::adapter::{
    AtPath, Format, FormatError, FormatFilesystem, ListVisitor, NodeKind, posix_components,
};
use crate::identity;
use crate::posix::copy_from;
pub use error::ExtOpenError;
use target::Target;
pub use write::WritableExtFilesystem;

/// Root inode number for ext2/ext3/ext4.
const EXT4_ROOT_INO: u32 = 2;

/// A raw ext2/ext3/ext4 volume exposed as a [`TargetFilesystem`].
///
/// Construction strict-opens the filesystem; if that reports
/// `NeedsRecovery` or `OrphanRecoveryRequired`, the canonical recovery
/// flow runs and the handle is re-opened through the resulting overlay.
pub type ExtFilesystem<R> = FormatFilesystem<ExtFormat<R>>;

/// The ext part of an [`ExtFilesystem`].
pub struct ExtFormat<R> {
    reader: R,
    ext: Ext,
    overlay: Overlay,
    /// Whether the damaged-tree recovery view is active.
    salvage: bool,
    /// Sweep results, filled the first time the salvage directory is
    /// listed. Walking every inode table costs one pass over the metadata,
    /// so a mount that never opens the directory never pays for it. Two
    /// requests at the same time can both sweep, and nobody waits.
    salvaged: OnceBox<Vec<salvage::SalvagedInode>>,
    /// The deleted files, filled the first time that a caller looks for them.
    deleted: OnceBox<ExtDeletedFiles>,
}

impl<R> fmt::Debug for ExtFormat<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtFormat")
            .field("size", &self.ext.size())
            .field("salvage", &self.salvage)
            .finish_non_exhaustive()
    }
}

/// Which replay artifact, if any, serves overlay reads.
///
/// The [`Ext`] handle in [`ExtFormat`] is always strict-opened through
/// the matching overlay, so feature-flag validation reflects the
/// post-recovery state.
enum Overlay {
    /// The strict open succeeded directly; no recovery was needed.
    Clean,
    /// The caller declined replay: reads present the on-disk bytes even if
    /// the journal is dirty or orphans are pending. Serves reads exactly
    /// like [`Overlay::Clean`]; kept distinct so the choice is reportable.
    Unreplayed,
    /// Journal replay ran; no pending orphan state.
    Journal(JournalReplay),
    /// Journal *and* orphan replay ran. Transitively owns the journal.
    Orphan(OrphanReplay),
}

impl Overlay {
    /// The view of `source` through this overlay.
    fn reader<'fs, R: Read + Seek>(&'fs self, source: &'fs mut R) -> Reader<'fs, R> {
        match self {
            Self::Clean | Self::Unreplayed => Reader::Direct(source),
            Self::Journal(journal) => Reader::Journal(OverlayReader::new(source, journal)),
            Self::Orphan(orphan) => Reader::Orphan(OverlayReader::new(source, orphan)),
        }
    }
}

/// Per-call reader view.
///
/// `dyn Read + Seek` is not valid Rust, and the fs-ext APIs bound
/// `T: Read + Seek + Sized`, so a trait object would not satisfy them.
/// This concrete enum yields one monomorphization per overlay variant
/// with no dispatch cost beyond the match.
enum Reader<'fs, R: Read + Seek> {
    Direct(&'fs mut R),
    Journal(OverlayReader<'fs, 'fs, R, JournalReplay>),
    Orphan(OverlayReader<'fs, 'fs, R, OrphanReplay>),
}

impl<R: Read + Seek> Read for Reader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Reader::Direct(r) => r.read(buf),
            Reader::Journal(r) => r.read(buf),
            Reader::Orphan(r) => r.read(buf),
        }
    }
}

impl<R: Read + Seek> Seek for Reader<'_, R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        match self {
            Reader::Direct(r) => r.seek(pos),
            Reader::Journal(r) => r.seek(pos),
            Reader::Orphan(r) => r.seek(pos),
        }
    }
}

/// Convert an [`ExtTimestamp`] to `DateTime<Utc>`, returning `None` only
/// when the value is out of range.
///
/// `(seconds = 0, nanoseconds = 0)` is a legitimate 1970-01-01T00:00:00Z
/// value on ext, not an "unset" sentinel the way it is on FAT and NTFS.
fn ts_to_utc(ts: ExtTimestamp) -> Option<DateTime<Utc>> {
    DateTime::try_from(ts).ok()
}

/// Build [`FsMetadata`] from an ext inode.
fn metadata_of(inode: &ExtInode<'_>) -> FsMetadata {
    let is_dir = inode.is_directory();
    FsMetadata {
        size: if is_dir { 0 } else { inode.size() },
        allocated: inode.allocated_bytes(),
        is_dir,
        is_symlink: inode.is_symlink(),
        created: inode.crtime().and_then(ts_to_utc),
        modified: ts_to_utc(inode.mtime()),
        accessed: ts_to_utc(inode.atime()),
        readonly: !is_dir && !inode.is_symlink() && inode.mode() & 0o222 == 0,
        hidden: false,
        system: false,
    }
}

impl FormatError for ExtError {
    fn at(self, path: &str) -> FsError {
        match self {
            Self::NotFound => FsError::with_path(FsError::NotFound, path),
            Self::NotADirectory { .. } => FsError::with_path(FsError::NotADirectory, path),
            Self::IsADirectory { .. } | Self::NotAFile { .. } => {
                FsError::with_path(FsError::NotAFile, path)
            }
            Self::AlreadyExists => FsError::with_path(FsError::AlreadyExists, path),
            Self::DirectoryNotEmpty => FsError::with_path(FsError::DirectoryNotEmpty, path),
            Self::InvalidName | Self::MoveIntoItself => {
                FsError::with_path(FsError::InvalidPath, path)
            }
            Self::ReadOnlyInode { .. } => FsError::with_path(FsError::PermissionDenied, path),
            Self::DiskFull | Self::NoFreeInodes | Self::AttributeTooLarge => FsError::NoSpace,
            Self::FileTooLarge => FsError::FileTooLarge,
            Self::InvalidAttribute { .. } | Self::InvalidDevice => FsError::InvalidArgument,
            Self::UnknownHandle => FsError::ForeignHandle,
            Self::Io(error) => FsError::Io(error),
            Self::Cancelled => FsError::Cancelled,
            Self::OutOfMemory => FsError::OutOfMemory,
            Self::EncryptedInode { .. } => FsError::key_required(self),
            Self::MissingFscryptKey {
                inode, ref key_ref, ..
            } => match FscryptKeyRef::from_hex(key_ref) {
                Some(key) => FsError::key_required(MissingFscryptKey { inode, key }),
                None => FsError::key_required(self),
            },
            error => FsError::format(error),
        }
    }
}

/// Map a failure from the recovery path, naming the stage.
fn failed_replay(stage: &'static str) -> impl FnOnce(ExtError) -> FsError {
    move |source| ExtOpenError::Replay { stage, source }.into()
}

impl<R: ReadAt> FormatFilesystem<ExtFormat<R>> {
    /// Open an ext2/ext3/ext4 volume from `reader`.
    ///
    /// A dirty image is recovered automatically:
    /// 1. Strict-open first. Success → no overlay.
    /// 2. On `NeedsRecovery` / `OrphanRecoveryRequired`, build a
    ///    [`JournalReplay`] and strict-reopen through the overlay.
    /// 3. If that still reports `OrphanRecoveryRequired`, build an
    ///    [`OrphanReplay`] on top of the journal and strict-reopen through
    ///    the combined overlay.
    ///
    /// # Errors
    ///
    /// Returns an error if the superblock cannot be parsed, if recovery is
    /// required but no journal is present, or if the post-recovery strict
    /// open still fails (e.g. an unsupported incompatible feature flag).
    pub fn new(reader: R) -> FsResult<Self> {
        Self::opened(reader, true, false, &[])
    }

    /// Open an ext volume as [`Self::new`] does, registering `keys` as
    /// fscrypt master keys before any read happens.
    ///
    /// Without them an fscrypt volume still opens: the names inside
    /// encrypted directories then present in the kernel's no-key form and
    /// encrypted file contents cannot be read. Which keys the volume is
    /// asking for is reported through [`TargetFilesystem::notices`] either
    /// way.
    ///
    /// # Errors
    ///
    /// Returns the same failures as [`Self::new`], plus a failure naming
    /// the key (by its position in `keys`) when one is not a length fscrypt
    /// accepts.
    pub fn new_with_fscrypt_keys(reader: R, keys: &[FscryptKeySpec]) -> FsResult<Self> {
        Self::opened(reader, true, false, keys)
    }

    /// The one open path: choose the view, register the keys, and describe
    /// what was done.
    ///
    /// Each public constructor is one point in this space; keeping them a
    /// single function is what guarantees that every way of opening a
    /// volume registers the operator's fscrypt keys and reports the same
    /// encryption census.
    fn opened(
        reader: R,
        journal_replay: bool,
        salvage: bool,
        keys: &[FscryptKeySpec],
    ) -> FsResult<Self> {
        let mut fs = if journal_replay {
            match Ext::new(&mut ReadCursor::new(&reader)) {
                Ok(ext) => Self::from_parts(reader, ext, Overlay::Clean, keys)?,
                Err(ExtError::NeedsRecovery | ExtError::OrphanRecoveryRequired) => {
                    Self::recover(reader, keys)?
                }
                Err(e) => return Err(e.at("/")),
            }
        } else {
            let ext = Ext::open_lenient(&mut ReadCursor::new(&reader)).at("/")?;
            Self::from_parts(reader, ext, Overlay::Unreplayed, keys)?
        };
        if salvage {
            fs.format.salvage = true;
            debug!(
                journal_replay,
                "salvage mode engaged; the root directory need not be listable"
            );
            fs.add_notice(
                "salvage mode: every in-use inode found by sweeping the inode tables is listed \
                 under /.fsmnt-salvage as inode-N; the root directory is presented as empty if it \
                 cannot be listed",
            )?;
        } else {
            fs.format.check_root_directory()?;
        }
        fs.report_fscrypt()?;
        Ok(fs)
    }

    /// Say what this volume's encryption asks for, if it has any.
    ///
    /// Runs after the view is settled so the census reads through whatever
    /// overlay is serving the mount. It fails only without memory: an
    /// encrypted volume is still mountable when the census cannot read part
    /// of the tree.
    fn report_fscrypt(&mut self) -> FsResult<()> {
        let found = self
            .format
            .with_reader(|ext, reader| fscrypt::notices(ext, reader))?;
        for notice in found {
            try_push(&mut self.notices, notice)?;
        }
        Ok(())
    }

    /// Assemble a handle in the default (non-salvage) view, noting how the
    /// volume's dirty state (if any) is being presented, and registering
    /// the operator's fscrypt master keys.
    fn from_parts(
        reader: R,
        mut ext: Ext,
        overlay: Overlay,
        keys: &[FscryptKeySpec],
    ) -> FsResult<Self> {
        fscrypt::register_keys(&mut ext, keys)?;
        let notice = match &overlay {
            Overlay::Clean => None,
            Overlay::Journal(_) => Some(
                "the volume was not cleanly unmounted; its journal was replayed into an in-memory \
                 overlay (nothing is written to the source) — pass --no-journal-replay for the \
                 on-disk state",
            ),
            Overlay::Orphan(_) => Some(
                "the volume was not cleanly unmounted; its journal and orphan list were replayed \
                 into an in-memory overlay (nothing is written to the source) — pass \
                 --no-journal-replay for the on-disk state",
            ),
            Overlay::Unreplayed => (ext.needs_journal_recovery() || ext.has_orphan_present())
                .then_some(
                    "the volume was not cleanly unmounted and replay was declined: this is the \
                     on-disk state, and files touched by the pending journal or orphan list may \
                     read stale",
                ),
        };
        debug!(
            replay = match &overlay {
                Overlay::Clean => "not needed",
                Overlay::Unreplayed => "declined by the caller",
                Overlay::Journal(_) => "journal",
                Overlay::Orphan(_) => "journal and orphan list",
            },
            dirty = ext.needs_journal_recovery() || ext.has_orphan_present(),
            block_size = ext.block_size(),
            inode_count = ext.inode_count(),
            size_bytes = ext.size(),
            "opened an ext volume"
        );
        let mut filesystem = Self::from_format(ExtFormat {
            reader,
            ext,
            overlay,
            salvage: false,
            salvaged: OnceBox::new(),
            deleted: OnceBox::new(),
        })?;
        if let Some(notice) = notice {
            filesystem.add_notice(notice)?;
        }
        Ok(filesystem)
    }

    /// Open an ext2/ext3/ext4 volume in **salvage** mode: recover what the
    /// metadata still reaches instead of refusing a volume whose directory
    /// tree is unusable.
    ///
    /// A superblock and group-descriptor table are still required — without
    /// them nothing can be located at all — but the root directory is not.
    /// Three things change relative to [`Self::new`]:
    ///
    /// 1. The open no longer fails when the root cannot be listed, and the
    ///    root then presents as an empty directory rather than an error.
    /// 2. A synthetic top-level directory
    ///    (`.fsmnt-salvage`) appears, listing every
    ///    in-use inode found by sweeping the readable block groups as
    ///    `inode-<N>`.
    /// 3. Directories among those are enterable, which recovers the real
    ///    names of everything below any surviving directory.
    ///
    /// `journal_replay` selects the same view as it does for the ordinary
    /// constructors: replayed (`true`) or exactly as it sits on disk.
    ///
    /// # Errors
    ///
    /// Returns an error if the superblock or group descriptors cannot be
    /// parsed, or if requested replay fails.
    pub fn new_salvaging(reader: R, journal_replay: bool) -> FsResult<Self> {
        Self::opened(reader, journal_replay, true, &[])
    }

    /// Open an ext2/ext3/ext4 volume from `reader` **without** journal or
    /// orphan replay: reads present the bytes exactly as they sit on disk,
    /// even if the journal is dirty (`INCOMPAT_RECOVER`) or orphans are
    /// pending (`RO_COMPAT_ORPHAN_PRESENT`).
    ///
    /// [`Self::new`] never writes to the source either — replay only builds
    /// an in-memory overlay — so this is not a safety switch but a *view*
    /// switch: it lets evidence workflows compare what fsmnt presents with
    /// what a carving tool sees in the raw image, and it makes a dirty
    /// volume browsable when its journal is missing or unparsable.
    ///
    /// # Errors
    ///
    /// Returns an error if the superblock, feature flags, or group
    /// descriptors are invalid, or if the root directory is unusable.
    pub fn new_without_replay(reader: R) -> FsResult<Self> {
        Self::opened(reader, false, false, &[])
    }

    /// Run journal (and, if still needed, orphan) replay, then strict-open
    /// through the resulting overlay.
    ///
    /// This needs much more stack than the usual way to open a volume, so it
    /// does not become a part of it.
    #[inline(never)]
    fn recover(reader: R, keys: &[FscryptKeySpec]) -> FsResult<Self> {
        let mut cursor = ReadCursor::new(&reader);
        let lenient = Ext::open_lenient(&mut cursor).map_err(failed_replay("open"))?;
        let journal =
            JournalReplay::build(&lenient, &mut cursor).map_err(failed_replay("journal replay"))?;

        let strict_attempt = {
            let mut or = OverlayReader::new(&mut cursor, &journal);
            Ext::new(&mut or)
        };

        match strict_attempt {
            Ok(ext) => Self::from_parts(reader, ext, Overlay::Journal(journal), keys),
            Err(ExtError::OrphanRecoveryRequired) => {
                // Parse a lenient Ext through the journal overlay so the
                // orphan stage consumes the post-journal metadata snapshot.
                let post_journal_lenient = {
                    let mut or = OverlayReader::new(&mut cursor, &journal);
                    Ext::open_lenient(&mut or)
                        .map_err(failed_replay("reopening after journal replay"))?
                };
                let orphan = OrphanReplay::build(journal, &post_journal_lenient, &mut cursor)
                    .map_err(failed_replay("orphan replay"))?;
                let ext = {
                    let mut or = OverlayReader::new(&mut cursor, &orphan);
                    Ext::new(&mut or).map_err(failed_replay("reopening after orphan replay"))?
                };
                Self::from_parts(reader, ext, Overlay::Orphan(orphan), keys)
            }
            Err(e) => Err(failed_replay("reopening after journal replay")(e)),
        }
    }

    /// Which recovery overlay is serving reads: `"clean"`, `"journal"` or
    /// `"orphan"`.
    ///
    /// Reported by the CLI and useful in tests to confirm a dirty image
    /// took the expected recovery path.
    #[must_use]
    pub fn overlay_kind(&self) -> &'static str {
        match &self.format.overlay {
            Overlay::Clean => "clean",
            Overlay::Unreplayed => "unreplayed",
            Overlay::Journal(_) => "journal",
            Overlay::Orphan(_) => "orphan",
        }
    }
}

impl<R: ReadAt> ExtFormat<R> {
    /// Fail the open unless the root directory (inode 2) is a directory
    /// whose entries can actually be listed.
    ///
    /// A superblock alone does not prove the volume is usable: the group
    /// descriptors and inode tables are located relative to the superblock,
    /// so a plausible-looking superblock that is not the primary — an ext
    /// backup copy partway into a partition, or a stale one on reused media
    /// — parses fine and then yields a mount with no readable files. A
    /// truncated image has the same shape: the inode table near the start
    /// survives while the root's data blocks are past the end. In a forensic
    /// context "mounted, empty" is easily misread as "no data"; refusing to
    /// open with a pointed message is the safer outcome, and after this
    /// check a successful mount guarantees that at least the root lists.
    ///
    /// [`ExtFilesystem::new_salvaging`] skips this check: recovering the files a
    /// damaged volume still holds is precisely the case this refusal
    /// otherwise blocks.
    fn check_root_directory(&self) -> FsResult<()> {
        let is_directory = self
            .with_reader(|ext, reader| {
                ext.inode(reader, EXT4_ROOT_INO)
                    .map(|inode| inode.is_directory())
            })
            .map_err(ExtOpenError::RootUnreadable)?;
        if !is_directory {
            return Err(ExtOpenError::RootNotADirectory.into());
        }
        self.with_reader(|ext, reader| dir::list(ext, reader, EXT4_ROOT_INO, "/"))
            .map(drop)
            .map_err(|error| ExtOpenError::RootNotListable(error).into())
    }

    /// Walk `components` down from the directory inode `start`.
    fn walk(&self, start: u32, components: &[&str], path: &str) -> FsResult<u32> {
        if components.is_empty() {
            return Ok(start);
        }
        self.with_reader(|ext, reader| -> FsResult<u32> {
            let mut current_inum = start;
            for (idx, component) in components.iter().enumerate() {
                let mut dir = ext.directory_at(current_inum);
                let entry = match dir.lookup(reader, component.as_bytes()) {
                    Ok(entry) => entry,
                    Err(missing_key_error @ ExtError::MissingFscryptKey { .. }) => {
                        debug!(
                            inode = current_inum,
                            error = %missing_key_error,
                            "resolving an fscrypt no-key path component"
                        );
                        match dir.lookup_nokey(reader, component.as_bytes()) {
                            Ok(entry) => entry,
                            Err(ExtError::NotFound) => {
                                return Err(missing_key_error.at(path));
                            }
                            Err(error) => return Err(error.at(path)),
                        }
                    }
                    Err(error) => return Err(error.at(path)),
                };
                let is_last = idx == components.len() - 1;
                if !is_last && !matches!(entry.kind, EntryKind::Directory) {
                    return Err(FsError::with_path(FsError::NotADirectory, path));
                }
                current_inum = entry.inode_number;
            }
            Ok(current_inum)
        })
    }

    /// The sweep results, running the sweep on first use.
    fn salvaged(&self) -> FsResult<&[salvage::SalvagedInode]> {
        if let Some(found) = self.salvaged.get() {
            return Ok(found);
        }
        let found = self.with_reader(salvage::sweep)?;
        debug!(
            inodes = found.len(),
            "swept the inode tables for salvageable inodes"
        );
        // Another request can have stored the same list in between.
        let _ = self.salvaged.set(try_box(found)?);
        Ok(self.salvaged.get().map_or_default(Vec::as_slice))
    }

    /// Run `f` with a reader view that routes through the active overlay.
    fn with_reader<T>(&self, f: impl FnOnce(&Ext, &mut Reader<'_, ReadCursor<'_, R>>) -> T) -> T {
        let mut source = ReadCursor::new(&self.reader);
        f(&self.ext, &mut self.overlay.reader(&mut source))
    }
}

impl<R: ReadAt> Format for ExtFormat<R> {
    type Node = Target;
    type Stream = ExtPositionedFile;
    type Error = ExtError;

    /// In salvage mode a path under [`salvage::SALVAGE_DIR`] is resolved by
    /// inode number instead of by directory lookup, and anything below that
    /// entry is then walked normally — which is what makes a surviving
    /// directory browsable under its real names.
    fn resolve(&self, path: &str) -> FsResult<Target> {
        let components = posix_components(path)?;
        Ok(match components.as_slice() {
            [] => Target::Root,
            [salvage::SALVAGE_DIR] if self.salvage => Target::SalvageRoot,
            [salvage::SALVAGE_DIR, entry, below @ ..] if self.salvage => {
                let inum = salvage::name_inode(entry)
                    .ok_or_else(|| FsError::with_path(FsError::NotFound, path))?;
                Target::Inode(self.walk(inum, below, path)?)
            }
            all => Target::Inode(self.walk(EXT4_ROOT_INO, all, path)?),
        })
    }

    fn kind(&self, node: &Target, path: &str) -> FsResult<NodeKind> {
        let kind = match node.inode() {
            // The salvage directory is synthetic but is a directory.
            None => ExtFileKind::Directory,
            Some(inum) => self
                .with_reader(|ext, reader| ext.inode(reader, inum).map(|inode| inode.kind()))
                .at(path)?,
        };
        Ok(match kind {
            ExtFileKind::Directory => NodeKind::Directory,
            ExtFileKind::RegularFile => NodeKind::File,
            _ => NodeKind::Other,
        })
    }

    fn metadata(&self, node: &Target, path: &str) -> FsResult<FsMetadata> {
        let Some(inum) = node.inode() else {
            return Ok(salvage::directory_metadata());
        };
        self.with_reader(|ext, reader| ext.inode(reader, inum).map(|inode| metadata_of(&inode)))
            .at(path)
    }

    fn list(&self, node: &Target, path: &str) -> FsResult<Vec<FsEntry>> {
        let inum = match *node {
            Target::SalvageRoot => return salvage::listing(self.salvaged()?),
            Target::Root if self.salvage => {
                // Salvage mode is entered precisely because the tree may be
                // unusable, so an unlistable root is expected rather than
                // an error — and the salvage directory is what the caller
                // came for. A real entry of the same name would be shadowed
                // by path resolution anyway, so it is dropped rather than
                // listed twice.
                let mut entries = match self
                    .with_reader(|ext, reader| dir::list(ext, reader, EXT4_ROOT_INO, path))
                {
                    Err(FsError::OutOfMemory) => return Err(FsError::OutOfMemory),
                    entries => entries.unwrap_or_default(),
                };
                entries.retain(|entry| entry.name != salvage::SALVAGE_DIR);
                try_push(&mut entries, salvage::directory_entry()?)?;
                return Ok(entries);
            }
            Target::Root => EXT4_ROOT_INO,
            Target::Inode(inum) => inum,
        };
        self.with_reader(|ext, reader| dir::list(ext, reader, inum, path))
    }

    /// The salvage view has names that no directory has, so it keeps the whole list.
    fn list_from(
        &self,
        node: &Target,
        path: &str,
        from: ListPosition,
        detail: ListDetail,
        visit: &mut ListVisitor<'_>,
    ) -> Option<FsResult<ListOutcome>> {
        let inum = match node {
            Target::SalvageRoot => return None,
            Target::Root if self.salvage => return None,
            Target::Root => EXT4_ROOT_INO,
            Target::Inode(inum) => *inum,
        };
        Some(self.with_reader(|ext, reader| {
            dir::list_from(ext, reader, (inum, path), from, detail, visit)
        }))
    }

    fn details(&self, node: &Target, path: &str, _want: DetailMask) -> FsResult<FsDetails> {
        let Some(inum) = node.inode() else {
            return Ok(details::salvage_directory());
        };
        self.with_reader(|ext, reader| ext.inode(reader, inum).map(|inode| details::of(&inode)))
            .at(path)
    }

    fn list_attributes(
        &self,
        node: &Target,
        path: &str,
        visit: &mut dyn FnMut(&AttributeEntry<'_>) -> ControlFlow<()>,
    ) -> FsResult<()> {
        let Some(inum) = node.inode() else {
            return Ok(());
        };
        self.with_reader(|ext, reader| details::list_xattrs(ext, reader, inum, path, visit))
    }

    fn read_attribute(
        &self,
        node: &Target,
        path: &str,
        name: &[u8],
        offset: u64,
        buffer: &mut [u8],
    ) -> FsResult<Option<usize>> {
        let Some(inum) = node.inode() else {
            return Ok(None);
        };
        let value = self.with_reader(|ext, reader| details::xattr(ext, reader, inum, name));
        Ok(value
            .at(path)?
            .map(|value| copy_from(&value, offset, buffer)))
    }

    fn volume_info(&self) -> FsResult<VolumeInfo> {
        Ok(details::volume(&self.ext)?)
    }

    fn open_stream(&self, node: &Target, path: &str) -> FsResult<ExtPositionedFile> {
        // The synthetic salvage directory has no inode.
        let inum = node
            .inode()
            .ok_or_else(|| FsError::with_path(FsError::NotAFile, path))?;
        self.with_reader(|ext, reader| {
            let inode = ext.inode(reader, inum).at(path)?;
            if !inode.is_regular_file() {
                return Err(FsError::with_path(FsError::NotAFile, path));
            }
            inode
                .open_file()
                .map(fs_ext::ExtFile::into_positioned)
                .at(path)
        })
    }

    fn length(_node: &Target, stream: &ExtPositionedFile) -> u64 {
        stream.len()
    }

    fn read_at(
        &self,
        _node: &Target,
        stream: &ExtPositionedFile,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize, ExtError> {
        self.with_reader(|ext, reader| stream.read_at(ext, reader, offset, buffer))
    }

    fn read_link(&self, node: &Target, path: &str) -> FsResult<Vec<u8>> {
        let no_link = || FsError::with_path(FsError::InvalidPath, path);
        let inum = node.inode().ok_or_else(no_link)?;
        self.with_reader(|ext, reader| {
            let inode = ext.inode(reader, inum).at(path)?;
            if !inode.is_symlink() {
                return Err(no_link());
            }
            inode.read_symlink(reader).at(path)
        })
    }

    /// Reads the inode tables and then the blocks of all directories, each in
    /// the order of the disk. The progress is an estimate in bytes.
    ///
    /// The reserved inodes, such as the journal, are system files in the root
    /// with a name in angle brackets. A file without a name is an orphan, or an
    /// entry of the salvage directory if the volume has one.
    fn tree(&self, progress: &mut dyn Progress) -> Option<FsResult<FsTree>> {
        Some(tree::read(
            &self.ext,
            &self.overlay,
            &self.reader,
            self.salvage,
            progress,
        ))
    }

    fn deleted_files(&self, progress: &mut dyn Progress) -> FsResult<Vec<DeletedFile>> {
        deleted::find(self, progress)
    }

    fn open_deleted(&self, file: &DeletedFile) -> FsResult<(Target, ExtPositionedFile)> {
        deleted::open(self, file)
    }

    fn total_size(&self) -> Option<u64> {
        Some(self.ext.size())
    }

    /// The salvage directory has each directory one more time, with all directories below it.
    fn directory_places(&self) -> Option<usize> {
        Some(if self.salvage { 64 } else { 1 })
    }

    fn free_space(&self) -> Option<u64> {
        Some(self.ext.free_bytes())
    }

    fn volume_uuid(&self) -> Option<String> {
        identity::uuid(self.ext.uuid()).ok()
    }
}

/// [`FilesystemDriver`] for ext2/ext3/ext4 volumes.
#[derive(Debug)]
pub struct ExtDriver;

impl FilesystemDriver for ExtDriver {
    fn name(&self) -> &'static str {
        "ext"
    }

    fn supports(&self, detected: DetectedBootSector) -> bool {
        detected == DetectedBootSector::Ext
    }

    fn open(
        &self,
        reader: Box<dyn ReadAt>,
        _detected: DetectedBootSector,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        ExtFilesystem::new(reader)?.boxed()
    }

    /// ext has a single root, so only
    /// [`FilesystemRoot::Default`](fsmnt_driver_api::FilesystemRoot::Default) is
    /// accepted. The remaining options all pick a *view* of the same
    /// bytes: [`FilesystemOpenOptions::journal_replay`] chooses between the
    /// recovered view ([`ExtFilesystem::new`]) and the raw on-disk view
    /// ([`ExtFilesystem::new_without_replay`]);
    /// [`FilesystemOpenOptions::ext_backup_superblock`] reads the metadata
    /// from a later block group's backup copy instead of the primary; and
    /// [`FilesystemOpenOptions::salvage`] opens a volume whose directory
    /// tree is unusable ([`ExtFilesystem::new_salvaging`]).
    fn open_with_options(
        &self,
        reader: Box<dyn ReadAt>,
        _detected: DetectedBootSector,
        options: &FilesystemOpenOptions,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        reject_unsupported_root(self.name(), options)?;
        let replay = options.journal_replay();
        let salvage = options.salvage();
        let keys = options.fscrypt_keys();
        match options.ext_backup_superblock() {
            Some(group) => {
                let patched = backup::patch_from_backup(reader, group)?;
                let mut fs = ExtFilesystem::opened(patched, replay, salvage, keys)?;
                fs.add_notice(&try_format(format_args!(
                    "opened through the backup superblock (and group descriptors) of block group \
                     {group}; the primary copies at the start of the volume were not used"
                ))?)?;
                fs.boxed()
            }
            None => ExtFilesystem::opened(reader, replay, salvage, keys)?.boxed(),
        }
    }

    /// Without the option for a repair, a volume that needs a recovery only opens for
    /// reads. See [`WritableExtFilesystem::with_options`].
    fn open_writable(
        &self,
        device: Box<dyn WriteAt>,
        _detected: DetectedBootSector,
        options: &FilesystemOpenOptions,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        write::open_writable(self.name(), device, options)
    }
}
