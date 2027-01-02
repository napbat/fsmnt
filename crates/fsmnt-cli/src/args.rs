//! The command line, as clap definitions.

use std::path::PathBuf;
use std::str::FromStr;

use clap::{ArgGroup, Args, Parser, Subcommand};

use crate::logging::LogOptions;
use crate::size::{SignedSizeExpr, parse_sector_size, parse_signed_size_expr};

/// Mount filesystem sources as virtual volumes (FUSE on Unix, Dokan on
/// Windows).
///
/// A mount is read-only unless `mount --read-write` says otherwise.
#[derive(Parser)]
#[command(version, about)]
pub(crate) struct Cli {
    #[command(flatten)]
    pub(crate) log: LogOptions,

    #[command(subcommand)]
    pub(crate) command: Commands,
}

/// Filesystem-level choices shared by the subcommands that open one.
#[derive(Args, Clone, Debug, Default)]
pub(crate) struct FilesystemMountOptions {
    /// Filesystem-owned root to mount (Btrfs and APFS only — the
    /// single-root formats NTFS, FAT, exFAT, ext, F2FS, QNX6 and
    /// `BitLocker` accept just `default`): default, top-level, path:PATH,
    /// id:NUMBER, index:NUMBER, name:NAME, or role:ROLE.
    #[arg(long, value_name = "SELECTOR")]
    pub(crate) fs_root: Option<fsmnt::driver::FilesystemRoot>,

    /// Present the volume exactly as it sits on disk: skip ext journal and
    /// orphan replay, and show the last checkpoint of F2FS. Replay only ever
    /// builds an in-memory overlay — the source is never written either way —
    /// so this selects the raw view over the recovered one, e.g. to compare
    /// against carving results.
    #[arg(long)]
    pub(crate) no_journal_replay: bool,

    /// Open an ext volume through the metadata backed up in this block
    /// group instead of the primary copy at the start (ext keeps copies in
    /// groups 1, 3, 5, 7, 9, 25, … — the same escape hatch as
    /// `e2fsck -b`). Use when the primary superblock or group-descriptor
    /// table is damaged.
    #[arg(long, value_name = "GROUP")]
    pub(crate) backup_superblock: Option<u32>,

    /// Recover ext files whose directory tree is damaged or missing: mount
    /// anyway and add a `.fsmnt-salvage` directory listing every in-use
    /// inode found by sweeping the readable block groups as `inode-N`.
    #[arg(long)]
    pub(crate) salvage: bool,

    /// fscrypt master key to unlock encrypted files and filenames with.
    /// Repeatable; applies to every fscrypt-capable filesystem the drivers
    /// support (ext4 and F2FS, which Android uses with its file-based
    /// encryption).
    ///
    /// Spelled `<HEX>` or `v2:<HEX>` for a v2 key (16–64 bytes as 32–128
    /// hex digits), `v1:<DESCRIPTOR>:<HEX>` for a v1 key (the descriptor is
    /// the 16 hex digits the policy stores; the key must be 64 bytes), or
    /// `@<PATH>` in place of `<HEX>` in either form to read the raw key
    /// bytes from a file. A v2 key needs no identifier: the kernel derives
    /// it from the key, and so does fsmnt.
    ///
    /// These are the raw fscrypt master keys, not a PIN, password or
    /// keystore blob. On Android they are the `key` bytes vold keeps
    /// unwrapped in the kernel keyring — read from a live rooted device
    /// with `keyctl` / `fscryptctl`, or reconstructed from
    /// `/data/unencrypted/key` plus `/data/misc/vold/user_keys` where the
    /// wrapping keymaster is software. Keys bound to a TEE or `StrongBox`
    /// cannot be recovered from an image at all.
    ///
    /// Mounting without them still works: the volume opens, encrypted
    /// names appear in the kernel's no-key form, and the mount reports
    /// which key identifiers it is asking for.
    #[arg(long, value_name = "SPEC", value_parser = fsmnt::driver::FscryptKeySpec::from_str)]
    pub(crate) fscrypt_key: Vec<fsmnt::driver::FscryptKeySpec>,

    /// Keep reading when the source cannot deliver a sector: bytes past the
    /// end of a truncated image (up to the partition's declared extent) and
    /// sectors that fail with an I/O error are served as zeros instead of
    /// failing the read, so what exists can still be copied out. Every
    /// substituted byte is counted and reported when the mount ends. Off by
    /// default: zeros are not data.
    #[arg(long)]
    pub(crate) best_effort_reads: bool,
}

impl FilesystemMountOptions {
    /// The requested root, or the driver's own default.
    pub(crate) fn root(&self) -> fsmnt::driver::FilesystemRoot {
        self.fs_root.clone().unwrap_or_default()
    }

    /// The driver-facing open options these flags describe.
    pub(crate) fn open_options(&self) -> fsmnt::driver::FilesystemOpenOptions {
        fsmnt::driver::FilesystemOpenOptions::new()
            .with_root(self.root())
            .with_journal_replay(!self.no_journal_replay)
            .with_ext_backup_superblock(self.backup_superblock)
            .with_salvage(self.salvage)
            .with_fscrypt_keys(self.fscrypt_key.clone())
    }
}

/// Shared option for the commands that mount something.
#[derive(Args, Clone, Debug, Default)]
pub(crate) struct DetachOption {
    /// Mount in a background process and return as soon as the volume is
    /// ready, instead of blocking until it is unmounted. Stop it later with
    /// `fsmnt unmount MOUNTPOINT`. `--log-file` is kept, so a background
    /// mount that fails can still say why.
    #[arg(long)]
    pub(crate) detach: bool,
}

impl DetachOption {
    /// Whether this command should hand its mount to a background
    /// process. The background process runs the same command with the
    /// flag removed, so it always mounts in the foreground itself.
    pub(crate) fn requested(&self) -> bool {
        self.detach && !crate::commands::mount::detach::is_background_mount()
    }
}

/// The `fsmnt` subcommands.
#[derive(Subcommand)]
pub(crate) enum Commands {
    /// List physical drives on this machine.
    Drives,

    /// List the partitions of a drive or a disk image.
    Partitions(PartitionsArgs),

    /// List the volumes of LVM, of Linux software RAID, of Windows dynamic disks
    /// and of Storage Spaces, also the ones over several disks.
    Volumes(VolumesArgs),

    /// Search a drive or a disk image for filesystems, wherever they sit.
    ///
    /// For media with no partition table, a corrupt one, or one that
    /// disagrees with the bytes: reads the source once and reports every
    /// offset that starts a filesystem, ready to pass to
    /// `fsmnt mount SOURCE --offset`. ext backup superblocks are reported
    /// as evidence for their filesystem, including the start they imply
    /// when the primary is gone.
    Scan(ScanArgs),

    /// List the path of each file and directory in a drive or a disk image.
    ///
    /// One path for each line, and a directory ends with `/`. Nothing is
    /// mounted. On NTFS this reads the table of all files in one pass, which
    /// takes seconds also for millions of files. With `--json`, each line also
    /// has the size, the disk usage, the time and the file number.
    #[command(visible_alias = "ls")]
    List(Box<ListArgs>),

    /// List the deleted files that the filesystem still describes, and copy them
    /// with `--to`. NTFS, ext2, ext3, ext4, FAT and exFAT.
    ///
    /// The list tells whether other files use the space now. The content can be
    /// gone even if none does, for example on an SSD. It also tells whether the
    /// size and the place of the content are the last ones, come from an older
    /// copy in the journal, or are only a guess.
    Deleted(Box<DeletedArgs>),

    /// Copy files and directories out of a drive or an image, without a mount.
    ///
    /// The names of an image cannot lead out of the target directory, and no
    /// file is replaced. A name that this system cannot have is changed, and the
    /// report lists it. The copy has no symbolic links, and the report lists them.
    Extract(Box<ExtractArgs>),

    /// Copy a drive, a partition or an image to a new image.
    ///
    /// Bad sectors become zeros, and the report lists them. It also has the
    /// SHA-256 of the copy. An empty part of the disk needs no space.
    Image(ImageArgs),

    /// Mount a directory, a disk image, or a drive as a volume.
    ///
    /// Images are raw, EWF (`.E01`/`.Ex01`), VHD or VHDX; drives are read
    /// through the operating system's logical volume unless `--raw` says
    /// otherwise. With neither `--partition` nor `--offset` the source must
    /// itself start with a filesystem: an unpartitioned image or drive is
    /// mounted whole, a partitioned one is refused with the command that
    /// lists its partitions.
    // Boxed because this variant carries every mount option there is and
    // the others carry almost none; without it every `Commands` value would
    // be as large as the largest one.
    Mount(Box<MountArgs>),

    /// Unmount a volume, from anywhere.
    ///
    /// Works from another shell while a mount command is blocking, which
    /// then returns. On Windows it also restores a mountpoint directory
    /// left behind by a mount process that was killed.
    #[command(alias = "umount")]
    Unmount {
        /// Mountpoint to release: the directory on Unix; the drive letter
        /// (e.g. `Z:`) or directory on Windows.
        mountpoint: String,
    },
}

/// Where the filesystem is in an image or a drive, and how to open it.
#[derive(Args, Clone, Debug)]
pub(crate) struct MediaOptions {
    /// Partition to open, as numbered by `fsmnt partitions SOURCE`
    /// (0-based index over non-empty entries). Images and drives.
    #[arg(long, conflicts_with = "offset")]
    pub(crate) partition: Option<usize>,

    /// Offset of the filesystem within the source, for media no partition
    /// table describes: bytes (`270532608`), a binary or decimal multiple
    /// (`258MiB`, `1M`, `270MB`), or sectors of `--sector-size`
    /// (`528384s`). On a drive this is a physical offset, past any logical
    /// volume the operating system lays over it. A NEGATIVE offset
    /// (`-469762048`, `-448MiB`) reverses the relationship: the medium
    /// begins that many bytes into the filesystem, which is what `fsmnt
    /// scan SOURCE` prints for a slice cut out of a larger volume. `fsmnt
    /// scan SOURCE` finds them. Images and drives.
    #[arg(
        long,
        value_name = "SIZE",
        value_parser = parse_signed_size_expr,
        conflicts_with = "partition",
        allow_hyphen_values = true
    )]
    pub(crate) offset: Option<SignedSizeExpr>,

    /// Resolve `--partition` against a SYNTHETIC table reconstructed by
    /// scanning the media for filesystem starts (`fsmnt partitions SOURCE
    /// --scan` shows it), ignoring any partition table the source carries.
    /// The ordinal is then "the N-th filesystem the scan finds" — valid
    /// only for this source at this stride. Images and drives.
    #[arg(long, requires = "partition", conflicts_with = "offset")]
    pub(crate) scan: bool,

    /// Distance in bytes between the positions `--scan` tests (a
    /// filesystem that starts off a 4 KiB boundary needs 512).
    #[arg(long, value_name = "BYTES", requires = "scan", default_value_t = fsmnt::DEFAULT_STRIDE)]
    pub(crate) stride: u64,

    /// Logical sector size of the media, in bytes (a power of two of at
    /// least 512). Sets the unit for an `s`-suffixed `--offset` and the
    /// unit the GPT/MBR is read in — a dump of a 4Kn drive, or a 4Kn drive
    /// the operating system reports as 512e, needs 4096. Detected, or taken
    /// from the drive, when omitted. Images and drives.
    #[arg(long, value_name = "BYTES", value_parser = parse_sector_size)]
    pub(crate) sector_size: Option<u32>,

    /// Bypass operating-system logical volumes and read physical partition
    /// members directly. Drives only.
    #[arg(long)]
    pub(crate) raw: bool,

    /// Select an operating-system logical volume by the identifier the
    /// VOLUME column of `fsmnt partitions DRIVE` prints, for when automatic
    /// selection is ambiguous. Drives only.
    #[arg(long, value_name = "ID", conflicts_with_all = ["raw", "offset", "scan"])]
    pub(crate) volume: Option<String>,

    /// Add a raw member as `DRIVE:PARTITION` when automatic discovery
    /// cannot enumerate it. May be repeated and requires `--raw`. Drives
    /// only.
    #[arg(long, value_name = "DRIVE:PARTITION", requires = "raw")]
    pub(crate) member: Vec<String>,

    /// Open this volume of LVM, of a RAID, of dynamic disks or of Storage Spaces
    /// instead of a partition: the name or the identifier that `fsmnt volumes`
    /// prints. `NAME/0` is the first partition of a volume with a partition
    /// table. Name the other disks of the volume with `--with`.
    #[arg(
        long,
        value_name = "NAME",
        conflicts_with_all = ["partition", "offset", "scan", "sector_size", "raw", "volume", "best_effort_reads"]
    )]
    pub(crate) managed: Option<String>,

    /// Another disk of the volume, as an image or a drive. Repeatable.
    #[arg(long, value_name = "SOURCE", requires = "managed")]
    pub(crate) with: Vec<String>,

    /// `BitLocker` recovery password (48 digits, hyphen-separated groups of
    /// six). Images and drives.
    #[arg(long)]
    pub(crate) recovery_password: Option<String>,

    /// Path to a `BitLocker` .BEK startup key file. Images and drives.
    #[arg(long)]
    pub(crate) bek_file: Option<PathBuf>,

    #[command(flatten)]
    pub(crate) filesystem: FilesystemMountOptions,
}

/// Options of `image`.
#[derive(Args, Clone, Debug)]
pub(crate) struct ImageArgs {
    /// The drive, as `fsmnt drives` prints it, or an image to convert.
    pub(crate) source: String,

    /// The new image. The command never replaces a file. A name that ends with
    /// `.vhdx` or `.vhd` makes a virtual disk that grows with its content, and another
    /// name a raw image.
    pub(crate) output: PathBuf,

    /// Give a VHD its whole size at once.
    #[arg(long)]
    pub(crate) fixed: bool,

    /// Copy only this partition, as `fsmnt partitions SOURCE` counts them. An
    /// encrypted partition stays encrypted.
    #[arg(long)]
    pub(crate) partition: Option<usize>,

    /// Read the new image again, and compare its SHA-256.
    #[arg(long)]
    pub(crate) verify: bool,
}

/// Options of `volumes`.
#[derive(Args, Clone, Debug)]
pub(crate) struct VolumesArgs {
    /// The disks: images, or drives as `fsmnt drives` prints them. Without one,
    /// all drives that this process can read.
    #[arg(value_name = "SOURCE")]
    pub(crate) sources: Vec<String>,
}

/// Everything `fsmnt list` accepts.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each one is an independent flag of the command line"
)]
#[derive(Args, Clone, Debug)]
#[command(group = ArgGroup::new("source_kind").multiple(false))]
pub(crate) struct ListArgs {
    /// Drive ID as shown by `fsmnt drives` or its device path, or the path
    /// to a raw, EWF, VHD, or VHDX image.
    pub(crate) source: String,

    /// Read SOURCE as a disk image path without consulting the filesystem.
    #[arg(long, group = "source_kind")]
    pub(crate) image: bool,

    /// Read SOURCE as a physical drive; a device path is normalised to the
    /// ID `fsmnt drives` prints.
    #[arg(long, group = "source_kind")]
    pub(crate) drive: bool,

    /// Write the list to this file, in UTF-8, instead of the terminal.
    #[arg(long, short, value_name = "PATH")]
    pub(crate) output: Option<PathBuf>,

    /// Include the system files of the filesystem (such as `$MFT`), and the
    /// files whose directory is gone. The path of such a file starts with
    /// `<orphan>/`.
    #[arg(long)]
    pub(crate) all: bool,

    /// Also show the type, the rights, the owner, the group, the number of names, the size
    /// and the time of the last change of each entry. `-` stands for a value that the
    /// filesystem does not have, and `?` for one that fsmnt does not read. This reads each
    /// file by itself, so it is slower.
    #[arg(long)]
    pub(crate) details: bool,

    #[command(flatten)]
    pub(crate) media: MediaOptions,
}

/// Everything `fsmnt deleted` accepts.
#[derive(Args, Clone, Debug)]
#[command(group = ArgGroup::new("source_kind").multiple(false))]
pub(crate) struct DeletedArgs {
    /// Drive ID as shown by `fsmnt drives` or its device path, or the path
    /// to a raw, EWF, VHD, or VHDX image.
    pub(crate) source: String,

    /// Show only the files whose path contains this text, in any case.
    #[arg(long, value_name = "TEXT")]
    pub(crate) find: Option<String>,

    /// Copy the files to this directory instead of listing them. It must be
    /// empty, or must not exist.
    #[arg(long, value_name = "DIRECTORY")]
    pub(crate) to: Option<PathBuf>,

    /// Also the files whose space other files use now, in whole or in part. Their
    /// copies have the bytes of those files.
    #[arg(long)]
    pub(crate) all: bool,

    /// Read SOURCE as a disk image path without consulting the filesystem.
    #[arg(long, group = "source_kind")]
    pub(crate) image: bool,

    /// Read SOURCE as a physical drive; a device path is normalised to the
    /// ID `fsmnt drives` prints.
    #[arg(long, group = "source_kind")]
    pub(crate) drive: bool,

    #[command(flatten)]
    pub(crate) media: MediaOptions,
}

/// Everything `fsmnt extract` accepts.
#[derive(Args, Clone, Debug)]
#[command(group = ArgGroup::new("source_kind").multiple(false))]
pub(crate) struct ExtractArgs {
    /// Drive ID as shown by `fsmnt drives` or its device path, or the path
    /// to a raw, EWF, VHD, or VHDX image.
    pub(crate) source: String,

    /// Files and directories in the filesystem. Without one, the command copies
    /// the whole volume.
    pub(crate) paths: Vec<String>,

    /// The directory for the copy. It must be empty, or must not exist.
    #[arg(long, value_name = "DIRECTORY")]
    pub(crate) to: PathBuf,

    /// Also write what the copy cannot have to this new file: owners, rights, all times,
    /// link targets, device numbers, extended attributes, named streams and security
    /// descriptors. The file has one line of JSON for each entry. A value with more than
    /// 1,024 bytes goes to a file of its own in the directory `FILE.data`.
    #[arg(long, value_name = "FILE")]
    pub(crate) metadata: Option<PathBuf>,

    /// Read SOURCE as a disk image path without consulting the filesystem.
    #[arg(long, group = "source_kind")]
    pub(crate) image: bool,

    /// Read SOURCE as a physical drive; a device path is normalised to the
    /// ID `fsmnt drives` prints.
    #[arg(long, group = "source_kind")]
    pub(crate) drive: bool,

    #[command(flatten)]
    pub(crate) media: MediaOptions,
}

/// Everything `fsmnt mount` accepts.
///
/// One option set for all three source kinds; which of them a given source
/// can use is checked once the source is resolved (see
/// [`crate::commands::mount::handle_mount`]), so the error names the option and what the
/// source turned out to be instead of hiding the option in another command.
#[derive(Args, Clone, Debug)]
#[command(group = ArgGroup::new("source_kind").multiple(false))]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool is one command-line flag, which clap represents as a bool; \
              the alternative the lint suggests cannot be expressed in an Args derive"
)]
pub(crate) struct MountArgs {
    /// What to mount: a directory, the path to a raw/EWF/VHD/VHDX image, or
    /// a drive — the ID `fsmnt drives` prints (`0`, `sda`, `disk2`) or its
    /// device path (`\\.\PhysicalDrive0`, `/dev/sda`, `/dev/disk2`). Taken
    /// in that order: an existing directory, an existing file, a device
    /// path, then anything with a path separator or a file extension is an
    /// image and a bare token is a drive ID.
    pub(crate) source: String,

    /// Mountpoint: a directory on Unix; a drive letter (e.g. `Z:`) or
    /// empty NTFS directory on Windows.
    pub(crate) mountpoint: String,

    /// Read SOURCE as a host directory whatever it looks like.
    #[arg(long, group = "source_kind")]
    pub(crate) dir: bool,

    /// Read SOURCE as a disk image path without consulting the filesystem,
    /// so a path that is wrong fails as an image and names the file.
    #[arg(long, group = "source_kind")]
    pub(crate) image: bool,

    /// Read SOURCE as a physical drive; a device path is normalised to the
    /// ID `fsmnt drives` prints.
    #[arg(long, group = "source_kind")]
    pub(crate) drive: bool,

    /// Compose child mounts from the selected root's fstab. With no path,
    /// reads /etc/fstab. Children come from the other partitions of the
    /// same image, or from the partitions of every host drive. Images and
    /// drives.
    #[arg(
        long,
        value_name = "PATH",
        num_args = 0..=1,
        default_missing_value = "/etc/fstab"
    )]
    pub(crate) fstab: Option<String>,

    /// Let programs change the files of SOURCE through the volume. SOURCE is
    /// a directory, or a raw image or a fixed VHD with a filesystem that fsmnt
    /// can write. No other program must use the image at the same time.
    #[arg(
        long,
        conflicts_with_all = [
            "offset", "scan", "sector_size", "managed", "fstab", "fs_root", "no_journal_replay",
            "backup_superblock", "salvage", "fscrypt_key", "best_effort_reads",
        ]
    )]
    pub(crate) read_write: bool,

    /// Repair the filesystem before the first change, if it needs that: replay its
    /// journal, or replace a damaged superblock with its copy. This changes the
    /// image. Without the option, such a volume does not mount with --read-write.
    #[arg(long, requires = "read_write")]
    pub(crate) repair: bool,

    /// Accept changes to a format that no system of its vendor has checked: no
    /// macOS has checked the APFS volumes that fsmnt changes. Keep a copy of the
    /// image.
    #[arg(long, requires = "read_write")]
    pub(crate) unproven_writes: bool,

    /// Volume label shown in the OS file manager. Defaults to the directory
    /// name, the image file stem, or the drive model.
    #[arg(long)]
    pub(crate) volname: Option<String>,

    /// Filesystem type label reported to the OS. Defaults to `fsmnt-dir`
    /// for a directory, and to the detected filesystem (`ntfs`, `fat32`,
    /// `extfs`, …) for an image or a drive.
    #[arg(long)]
    pub(crate) fsname: Option<String>,

    #[command(flatten)]
    pub(crate) media: MediaOptions,

    #[command(flatten)]
    pub(crate) detach: DetachOption,
}

/// Everything `fsmnt partitions` accepts.
#[derive(Args, Clone, Debug)]
#[command(group = ArgGroup::new("source_kind").multiple(false))]
pub(crate) struct PartitionsArgs {
    /// Drive ID as shown by `fsmnt drives` (e.g. `0`, `sda`, `disk2`) or
    /// its device path, or the path to a raw, EWF, VHD, or VHDX image.
    /// Anything that names an existing file, contains a path separator, or
    /// has a file extension is read as an image.
    pub(crate) source: String,

    /// Read SOURCE as a disk image path without consulting the filesystem.
    #[arg(long, group = "source_kind")]
    pub(crate) image: bool,

    /// Read SOURCE as a physical drive; a device path is normalised to the
    /// ID `fsmnt drives` prints.
    #[arg(long, group = "source_kind")]
    pub(crate) drive: bool,

    /// Logical sector size the partition table is written in, in bytes (a
    /// power of two of at least 512). A dump of a 4Kn drive needs 4096;
    /// without this, an image tries 512 first and 4096 second, and a drive
    /// uses the size the operating system reports.
    #[arg(long, value_name = "BYTES", value_parser = parse_sector_size)]
    pub(crate) sector_size: Option<u32>,

    /// Ignore the source's partition table and print a SYNTHETIC one
    /// reconstructed by scanning the media for filesystem starts. Its
    /// numbering is what `fsmnt mount --scan --partition N` uses.
    #[arg(long)]
    pub(crate) scan: bool,

    /// Distance in bytes between the positions `--scan` tests (a
    /// filesystem that starts off a 4 KiB boundary needs 512).
    #[arg(long, value_name = "BYTES", requires = "scan", default_value_t = fsmnt::DEFAULT_STRIDE)]
    pub(crate) stride: u64,
}

/// Everything `fsmnt scan` accepts.
#[derive(Args, Clone, Debug)]
#[command(group = ArgGroup::new("source_kind").multiple(false))]
pub(crate) struct ScanArgs {
    /// Drive ID as shown by `fsmnt drives` or its device path, or the path
    /// to a raw, EWF, VHD, or VHDX image.
    pub(crate) source: String,

    /// Read SOURCE as a disk image path without consulting the filesystem.
    #[arg(long, group = "source_kind")]
    pub(crate) image: bool,

    /// Read SOURCE as a physical drive; a device path is normalised to the
    /// ID `fsmnt drives` prints.
    #[arg(long, group = "source_kind")]
    pub(crate) drive: bool,

    /// Distance between candidate offsets, in bytes. Filesystems start on a
    /// block boundary, so the 4 KiB default finds them; use 512 to search
    /// harder at eight times the cost.
    #[arg(long, value_name = "BYTES", default_value_t = fsmnt::DEFAULT_STRIDE)]
    pub(crate) stride: u64,

    /// Logical sector size the offsets are also reported in.
    #[arg(long, value_name = "BYTES", value_parser = parse_sector_size)]
    pub(crate) sector_size: Option<u32>,
}

impl MountArgs {
    /// Which kind of source the command line stated, if it stated one.
    pub(crate) fn source_kind(&self) -> crate::source::SourceKind {
        crate::source::SourceKind::from_flags(self.dir, self.image, self.drive)
    }
}

impl ListArgs {
    /// Which kind of source the command line stated, if it stated one.
    pub(crate) fn source_kind(&self) -> crate::source::SourceKind {
        crate::source::SourceKind::from_flags(false, self.image, self.drive)
    }
}

impl DeletedArgs {
    /// Which kind of source the command line stated, if it stated one.
    pub(crate) fn source_kind(&self) -> crate::source::SourceKind {
        crate::source::SourceKind::from_flags(false, self.image, self.drive)
    }
}

impl ExtractArgs {
    /// Which kind of source the command line stated, if it stated one.
    pub(crate) fn source_kind(&self) -> crate::source::SourceKind {
        crate::source::SourceKind::from_flags(false, self.image, self.drive)
    }
}

impl PartitionsArgs {
    /// Which kind of source the command line stated, if it stated one.
    pub(crate) fn source_kind(&self) -> crate::source::SourceKind {
        crate::source::SourceKind::from_flags(false, self.image, self.drive)
    }
}

impl ScanArgs {
    /// Which kind of source the command line stated, if it stated one.
    pub(crate) fn source_kind(&self) -> crate::source::SourceKind {
        crate::source::SourceKind::from_flags(false, self.image, self.drive)
    }
}

impl Commands {
    /// The mountpoint to wait for when this command hands its mount to a
    /// background process, or `None` when it runs in the foreground.
    pub(crate) fn detached_mountpoint(&self) -> Option<&str> {
        match self {
            Self::Mount(args) => args.detach.requested().then_some(args.mountpoint.as_str()),
            Self::Drives
            | Self::Partitions(_)
            | Self::Scan(_)
            | Self::Volumes(_)
            | Self::Image(_)
            | Self::List(_)
            | Self::Extract(_)
            | Self::Deleted(_)
            | Self::Unmount { .. } => None,
        }
    }
}
