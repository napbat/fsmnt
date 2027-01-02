//! What to open inside a filesystem, and how.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

use fsmnt_parser_core::io::DEFAULT_STAGE_BYTES;
use fsmnt_parser_core::sync::Locks;

use crate::{Clock, FscryptKeySpec};

/// Filesystem-owned tree or volume to expose as the mounted root.
///
/// Drivers interpret the selectors they support and reject incompatible
/// selectors explicitly. This layer is distinct from [`SourceSelection`]:
/// source selection chooses an operating-system or physical block view,
/// while this type chooses a root inside the opened filesystem/container.
///
/// [`SourceSelection`]: fsmnt_device::SourceSelection
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum FilesystemRoot {
    /// Use the filesystem driver's normal default root.
    #[default]
    Default,
    /// Use the filesystem's top-level tree rather than a configured child.
    TopLevel,
    /// Select a filesystem-owned root by a hierarchy path.
    Path(String),
    /// Select a filesystem-owned root by numeric identifier.
    Id(u64),
    /// Select a container volume by its zero-based index.
    Index(usize),
    /// Select a container volume by its exact name.
    Name(String),
    /// Select a container volume by its semantic role.
    Role(String),
}

impl fmt::Display for FilesystemRoot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Default => formatter.write_str("default"),
            Self::TopLevel => formatter.write_str("top-level"),
            Self::Path(path) => write!(formatter, "path:{path}"),
            Self::Id(id) => write!(formatter, "id:{id}"),
            Self::Index(index) => write!(formatter, "index:{index}"),
            Self::Name(name) => write!(formatter, "name:{name}"),
            Self::Role(role) => write!(formatter, "role:{role}"),
        }
    }
}

/// Failure to parse a textual [`FilesystemRoot`] selector.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error(
    "invalid filesystem root selector {value:?}: expected default, top-level, \
     path:PATH, id:NUMBER, index:NUMBER, name:NAME, or role:ROLE"
)]
pub struct FilesystemRootParseError {
    value: String,
}

impl FromStr for FilesystemRoot {
    type Err = FilesystemRootParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "default" => return Ok(Self::Default),
            "top-level" => return Ok(Self::TopLevel),
            _ => {}
        }
        let (kind, payload) = value
            .split_once(':')
            .filter(|(_, payload)| !payload.is_empty())
            .ok_or_else(|| invalid_root_selector(value))?;
        match kind {
            "path" => Ok(Self::Path(payload.to_string())),
            "id" => payload
                .parse()
                .map(Self::Id)
                .map_err(|_| invalid_root_selector(value)),
            "index" => payload
                .parse()
                .map(Self::Index)
                .map_err(|_| invalid_root_selector(value)),
            "name" => Ok(Self::Name(payload.to_string())),
            "role" => Ok(Self::Role(payload.to_string())),
            _ => Err(invalid_root_selector(value)),
        }
    }
}

fn invalid_root_selector(value: &str) -> FilesystemRootParseError {
    FilesystemRootParseError {
        value: value.to_string(),
    }
}

/// Options applied while a filesystem driver opens its source.
///
/// `Debug` is safe to log: the only secret here is the fscrypt key
/// material, and [`FscryptKeySpec`] redacts its own.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each one is an option of its own"
)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FilesystemOpenOptions {
    root: FilesystemRoot,
    journal_replay: bool,
    ext_backup_superblock: Option<u32>,
    salvage: bool,
    repair: bool,
    unproven_writes: bool,
    fscrypt_keys: Vec<FscryptKeySpec>,
    clock: Clock,
    locks: Locks,
    stage_bytes: usize,
}

impl FilesystemOpenOptions {
    /// Create options using the driver's default filesystem root, with
    /// journal replay enabled, from the primary metadata, without salvage,
    /// and with no fscrypt master keys.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            root: FilesystemRoot::Default,
            journal_replay: true,
            ext_backup_superblock: None,
            salvage: false,
            repair: false,
            unproven_writes: false,
            fscrypt_keys: Vec::new(),
            clock: Clock::DEFAULT,
            locks: Locks::DEFAULT,
            stage_bytes: DEFAULT_STAGE_BYTES,
        }
    }

    /// Select the filesystem-owned root to expose.
    #[must_use]
    pub fn with_root(mut self, root: FilesystemRoot) -> Self {
        self.root = root;
        self
    }

    /// Whether a driver may replay a dirty journal (and orphan lists) into
    /// an in-memory overlay before serving reads.
    ///
    /// Replay never writes to the source: fsmnt reads are read-only
    /// regardless of this setting. It only decides which *view* a dirty
    /// volume presents — the recovered state (default), or the bytes exactly
    /// as they sit on disk (`false`), which is what evidence-handling
    /// workflows compare against carving results. Drivers without journal
    /// replay satisfy `false` trivially.
    #[must_use]
    pub const fn with_journal_replay(mut self, replay: bool) -> Self {
        self.journal_replay = replay;
        self
    }

    /// Requested filesystem-owned root.
    #[must_use]
    pub const fn root(&self) -> &FilesystemRoot {
        &self.root
    }

    /// Open the volume from the backup copy of its metadata kept in block
    /// group `group`, instead of the primary copy at the start.
    ///
    /// This is ext-specific — ext2/3/4 are the formats in this stack that
    /// replicate their superblock and group-descriptor table into later
    /// block groups (`sparse_super` puts copies in groups 1, 3, 5, 7, 9,
    /// 25, …), and it is the same escape hatch `e2fsck -b` offers when the
    /// primary is unreadable. Drivers for other formats reject a request
    /// they cannot honour rather than silently opening the primary.
    /// `None` (the default) means "use the primary".
    #[must_use]
    pub const fn with_ext_backup_superblock(mut self, group: Option<u32>) -> Self {
        self.ext_backup_superblock = group;
        self
    }

    /// Whether the driver should recover what it can from a filesystem
    /// whose directory tree is damaged, missing, or beyond the end of a
    /// truncated image.
    ///
    /// Without it a driver may refuse to open a volume it cannot present
    /// coherently — an empty-looking mount reads as "no data", which in a
    /// forensic context is worse than an error. With it the driver opens
    /// anyway and exposes whatever it can still reach, which for ext means
    /// an extra top-level directory of files found by walking the inode
    /// tables. Drivers with no salvage mode reject the request.
    #[must_use]
    pub const fn with_salvage(mut self, salvage: bool) -> Self {
        self.salvage = salvage;
        self
    }

    /// Whether journal replay into an overlay is permitted.
    #[must_use]
    pub const fn journal_replay(&self) -> bool {
        self.journal_replay
    }

    /// Block group whose backup metadata copy should be used in place of
    /// the primary, if one was requested.
    #[must_use]
    pub const fn ext_backup_superblock(&self) -> Option<u32> {
        self.ext_backup_superblock
    }

    /// Whether damaged-tree salvage was requested.
    #[must_use]
    pub const fn salvage(&self) -> bool {
        self.salvage
    }

    /// Set whether an open for changes can repair the volume first: replay a journal, or
    /// replace a damaged superblock with its copy.
    ///
    /// The repair writes to the source. Without this option, an open for changes fails if
    /// the volume needs a repair. An open for reads ignores the option, because it writes
    /// nothing. A driver without a repair refuses the option in
    /// [`open_writable`](crate::FilesystemDriver::open_writable).
    #[must_use]
    pub const fn with_repair(mut self, repair: bool) -> Self {
        self.repair = repair;
        self
    }

    /// Whether an open for changes can repair the volume first.
    #[must_use]
    pub const fn repair(&self) -> bool {
        self.repair
    }

    /// Set whether a driver can change a volume if no system of the vendor has checked what
    /// it writes. The caller accepts then that the vendor's system could refuse or damage
    /// the volume.
    ///
    /// A driver that needs this fails without it in
    /// [`open_writable`](crate::FilesystemDriver::open_writable), and other drivers ignore it.
    #[must_use]
    pub const fn with_unproven_writes(mut self, accepted: bool) -> Self {
        self.unproven_writes = accepted;
        self
    }

    /// Whether the caller accepts changes that no system of the vendor has checked.
    #[must_use]
    pub const fn unproven_writes(&self) -> bool {
        self.unproven_writes
    }

    /// Supply the fscrypt master keys a driver should register before it
    /// serves reads.
    ///
    /// fscrypt (Linux file-based encryption, used by ext4, f2fs, UBIFS and
    /// Ceph, and what Android calls FBE) leaves a volume openable without
    /// its keys. What the keys change is whether the names inside encrypted
    /// directories read as plaintext instead of the kernel's no-key form,
    /// and whether encrypted file contents can be read at all. Drivers for
    /// formats that have no fscrypt ignore the keys rather than refusing
    /// the open: an operator mounting a whole device hands the same key set
    /// to every partition.
    #[must_use]
    pub fn with_fscrypt_keys(mut self, keys: Vec<FscryptKeySpec>) -> Self {
        self.fscrypt_keys = keys;
        self
    }

    /// The fscrypt master keys to register, in the order they were given —
    /// which is the order a driver's error messages number them by.
    #[must_use]
    pub fn fscrypt_keys(&self) -> &[FscryptKeySpec] {
        &self.fscrypt_keys
    }

    /// Set the locks of a volume that changes.
    ///
    /// The default is a lock of the standard library. Without the feature `std`
    /// there is no default, and an open for changes fails without this option.
    #[must_use]
    pub const fn with_locks(mut self, locks: Locks) -> Self {
        self.locks = locks;
        self
    }

    /// The locks of a volume that changes.
    #[must_use]
    pub const fn locks(&self) -> Locks {
        self.locks
    }

    /// Set the memory in bytes for the changes that a writer holds back. An open for
    /// changes allocates all of it.
    ///
    /// The default is 256 KiB, and 64 KiB without the feature `std`. With less, large
    /// copies are slower, because the writer flushes the device more often. Each driver
    /// has a smallest value of its own. FAT and exFAT use this option.
    #[must_use]
    pub const fn with_stage_bytes(mut self, bytes: usize) -> Self {
        self.stage_bytes = bytes;
        self
    }

    /// The memory in bytes for the changes that a writer holds back.
    #[must_use]
    pub const fn stage_bytes(&self) -> usize {
        self.stage_bytes
    }

    /// Set the clock for the timestamps that a driver writes.
    #[must_use]
    pub const fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// The clock for the timestamps that a driver writes.
    #[must_use]
    pub const fn clock(&self) -> Clock {
        self.clock
    }
}

impl Default for FilesystemOpenOptions {
    fn default() -> Self {
        Self::new()
    }
}
