//! The FUSE protocol side of a mounted volume.

use std::ffi::OsStr;
#[cfg(target_os = "linux")]
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use fsmnt_vfs::{FsError, MountConfig, TargetFilesystem};
use fuser::{
    BsdFileFlags, Errno, FileHandle, Filesystem, FopenFlags, Generation, INodeNo, IoctlFlags,
    LockOwner, OpenAccMode, OpenFlags, RenameFlags, ReplyAttr, ReplyCreate, ReplyData,
    ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyIoctl, ReplyOpen, ReplyStatfs, ReplyWrite,
    ReplyXattr, Request, TimeOrNow, WriteFlags,
};
#[cfg(target_os = "linux")]
use fuser::{InitFlags, KernelConfig, Version};
use tracing::trace;

use super::errno::errno;
use super::volume::{AttributeChange, Volume, current_gid, current_uid};
use super::workers::Pool;
use crate::changes::Changes;
use crate::volume::log_failure;

/// How long the kernel can keep the attributes of a read-only volume.  Nothing
/// changes there, so this is long.
const READ_ONLY_TTL: Duration = Duration::from_hours(1);

/// How long the kernel can keep the attributes of a writable volume.  The
/// kernel knows each change through the mount.  This limits the age of what it
/// cannot see, such as the size of the same file under another name.
const WRITABLE_TTL: Duration = Duration::from_secs(1);

/// The block size of the reported volume size.
const BLOCK_SIZE: u32 = 512;

/// The bits of a mode that hold the file type. `libc::S_IFMT` does not have the
/// same type on each platform.
const FILE_TYPE_MASK: u32 = 0o170_000;

/// The file type of a regular file.
const REGULAR_FILE: u32 = 0o100_000;

/// The version of the FUSE protocol in Linux 6.9.
#[cfg(target_os = "linux")]
const PARALLEL_WRITES: Version = Version(7, 40);

/// Return whether a program asks to bypass the cache of the kernel.
///
/// The Linux kernel runs the writes to one file one after the other, except those that
/// bypass its cache and do not make the file longer. This needs Linux 6.9. Older kernels
/// either run these writes one after the other too, or do not let a program share a
/// mapping of the file.
///
/// `FUSE_WRITEBACK_CACHE` is no other way to this. With it, a program gets the error of a
/// write late or never, and the kernel does not see a change that another program makes
/// in the source.
#[cfg(target_os = "linux")]
const fn direct_io(flags: i32) -> bool {
    flags & libc::O_DIRECT != 0
}

/// Only the Linux kernel has this flag.
#[cfg(not(target_os = "linux"))]
const fn direct_io(_flags: i32) -> bool {
    false
}

/// Return how the kernel treats the data of an open file.
fn open_flags(direct: bool) -> FopenFlags {
    if direct {
        FopenFlags::FOPEN_DIRECT_IO | FopenFlags::FOPEN_PARALLEL_DIRECT_WRITES
    } else {
        FopenFlags::empty()
    }
}

/// FUSE filesystem backed by a [`TargetFilesystem`].
pub(super) struct FuseFs {
    volume: Arc<Volume>,
    ttl: Duration,
    /// Whether a program can bypass the cache of the kernel.
    allows_direct_io: bool,
    /// The threads that answer the requests, if `fuser` has only one thread.
    pool: Option<Pool>,
}

impl FuseFs {
    pub(super) fn new(
        fs: Box<dyn TargetFilesystem>,
        config: &MountConfig,
        pool: Option<Pool>,
    ) -> Self {
        Self {
            volume: Arc::new(Volume::new(fs, config)),
            ttl: if config.is_writable() {
                WRITABLE_TTL
            } else {
                READ_ONLY_TTL
            },
            allows_direct_io: false,
            pool,
        }
    }

    /// Returns what the volume must store at some time.
    pub(super) fn changes(&self) -> Arc<Changes> {
        self.volume.changes()
    }

    /// Answers a request at the same time as others.
    fn serve(&self, answer: impl FnOnce(&Volume) + Send + 'static) {
        if let Some(pool) = &self.pool {
            let volume = Arc::clone(&self.volume);
            pool.run(move || answer(&volume));
        } else {
            answer(&self.volume);
        }
    }
}

/// Return the name of a file to create. The filesystem interface needs UTF-8.
fn new_name(name: &OsStr) -> Result<&str, Errno> {
    name.to_str().ok_or(Errno::EILSEQ)
}

/// Return the name of an existing file. No file has a name that is not UTF-8.
fn known_name(name: &OsStr) -> Result<&str, Errno> {
    name.to_str().ok_or(Errno::ENOENT)
}

/// Makes a function for `map_err` that returns the number of an error, and logs the
/// error if it tells about the source.
fn failed(operation: &'static str, inode: INodeNo) -> impl Fn(FsError) -> Errno {
    move |error| {
        log_failure(operation, format_args!("inode {}", inode.0), &error);
        errno(&error)
    }
}

fn reply_empty(reply: ReplyEmpty, result: Result<(), Errno>) {
    match result {
        Ok(()) => reply.ok(),
        Err(error) => reply.error(error),
    }
}

/// Return whether a rename can replace a file.
///
/// The other flags, such as an exchange of two files, have no counterpart.
fn replaces(flags: RenameFlags) -> Result<bool, Errno> {
    #[cfg(target_os = "linux")]
    if flags == RenameFlags::RENAME_NOREPLACE {
        return Ok(false);
    }
    if flags.is_empty() {
        Ok(true)
    } else {
        Err(Errno::EINVAL)
    }
}

fn write(volume: &Volume, inode: INodeNo, offset: u64, data: &[u8], reply: ReplyWrite) {
    match volume.write(inode.0, offset, data).map(u32::try_from) {
        Ok(Ok(count)) => reply.written(count),
        Ok(Err(_)) => reply.error(Errno::EOVERFLOW),
        Err(error) => reply.error(failed("write", inode)(error)),
    }
}

fn time(value: TimeOrNow) -> SystemTime {
    match value {
        TimeOrNow::SpecificTime(time) => time,
        TimeOrNow::Now => SystemTime::now(),
    }
}

impl Filesystem for FuseFs {
    #[cfg(target_os = "linux")]
    fn init(&mut self, _req: &Request, config: &mut KernelConfig) -> io::Result<()> {
        // Without this, the lookups in a directory run one after the other.
        let _ = config.add_capabilities(InitFlags::FUSE_PARALLEL_DIROPS);
        // A read-only volume has no writes that could run at the same time.
        self.allows_direct_io = self.volume.is_writable()
            && config.kernel_abi() >= PARALLEL_WRITES
            && config
                .add_capabilities(InitFlags::FUSE_DIRECT_IO_ALLOW_MMAP)
                .is_ok();
        Ok(())
    }

    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        trace!(parent = parent.0, name = %name.to_string_lossy(), "look up entry");
        let name = match known_name(name) {
            Ok(name) => name.to_string(),
            Err(error) => return reply.error(error),
        };
        let ttl = self.ttl;
        self.serve(move |volume| {
            let found = volume.lookup(parent.0, &name);
            match found.map_err(failed("look up an entry of", parent)) {
                Ok(attr) => reply.entry(&ttl, &attr, Generation(0)),
                Err(error) => reply.error(error),
            }
        });
    }

    fn forget(&self, _req: &Request, i: INodeNo, nlookup: u64) {
        self.volume.forget(i.0, nlookup);
    }

    fn getattr(&self, _req: &Request, i: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        trace!(ino = i.0, "file attributes");
        let ttl = self.ttl;
        self.serve(move |volume| {
            let attributes = volume.attributes(i.0);
            match attributes.map_err(failed("read the attributes of", i)) {
                Ok(attr) => reply.attr(&ttl, &attr),
                Err(error) => reply.error(error),
            }
        });
    }

    fn readlink(&self, _req: &Request, i: INodeNo, reply: ReplyData) {
        trace!(ino = i.0, "read symbolic link");
        self.serve(
            move |volume| match volume.read_link(i.0).map_err(failed("read the link", i)) {
                Ok(target) => reply.data(&target),
                Err(error) => reply.error(error),
            },
        );
    }

    fn setattr(
        &self,
        _req: &Request,
        i: INodeNo,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<FileHandle>,
        crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        flags: Option<BsdFileFlags>,
        reply: ReplyAttr,
    ) {
        trace!(ino = i.0, ?mode, ?size, "change attributes");
        // Each file belongs to the user of the mount.
        if uid.is_some_and(|uid| uid != current_uid())
            || gid.is_some_and(|gid| gid != current_gid())
        {
            reply.error(Errno::EPERM);
            return;
        }
        if flags.is_some_and(|flags| !flags.is_empty()) {
            reply.error(Errno::EOPNOTSUPP);
            return;
        }
        let change = AttributeChange {
            size,
            mode,
            created: crtime,
            modified: mtime.map(time),
            accessed: atime.map(time),
        };
        let ttl = self.ttl;
        self.serve(move |volume| {
            let changed = volume.set_attributes(i.0, &change);
            match changed.map_err(failed("change the attributes of", i)) {
                Ok(attr) => reply.attr(&ttl, &attr),
                Err(error) => reply.error(error),
            }
        });
    }

    fn mknod(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        _rdev: u32,
        reply: ReplyEntry,
    ) {
        trace!(parent = parent.0, name = %name.to_string_lossy(), mode, "create node");
        if mode & FILE_TYPE_MASK != REGULAR_FILE {
            reply.error(Errno::EPERM);
            return;
        }
        let name = match new_name(name) {
            Ok(name) => name.to_string(),
            Err(error) => return reply.error(error),
        };
        let ttl = self.ttl;
        self.serve(move |volume| {
            let created = volume.create(parent.0, &name, mode, true, false);
            match created.map_err(failed("create a file in", parent)) {
                Ok((attr, _)) => {
                    volume.release(attr.ino.0);
                    reply.entry(&ttl, &attr, Generation(0));
                }
                Err(error) => reply.error(error),
            }
        });
    }

    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: u32,
        _umask: u32,
        reply: ReplyEntry,
    ) {
        trace!(parent = parent.0, name = %name.to_string_lossy(), "create directory");
        let name = match new_name(name) {
            Ok(name) => name.to_string(),
            Err(error) => return reply.error(error),
        };
        let ttl = self.ttl;
        self.serve(move |volume| {
            let created = volume.create_directory(parent.0, &name);
            match created.map_err(failed("create a directory in", parent)) {
                Ok(attr) => reply.entry(&ttl, &attr, Generation(0)),
                Err(error) => reply.error(error),
            }
        });
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        trace!(parent = parent.0, name = %name.to_string_lossy(), "remove file");
        let name = match known_name(name) {
            Ok(name) => name.to_string(),
            Err(error) => return reply.error(error),
        };
        self.serve(move |volume| {
            let result = volume.remove_file(parent.0, &name);
            reply_empty(reply, result.map_err(failed("remove a file of", parent)));
        });
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        trace!(parent = parent.0, name = %name.to_string_lossy(), "remove directory");
        let name = match known_name(name) {
            Ok(name) => name.to_string(),
            Err(error) => return reply.error(error),
        };
        self.serve(move |volume| {
            let result = volume.remove_directory(parent.0, &name);
            reply_empty(
                reply,
                result.map_err(failed("remove a directory of", parent)),
            );
        });
    }

    fn symlink(
        &self,
        _req: &Request,
        _parent: INodeNo,
        _link_name: &OsStr,
        _target: &Path,
        reply: ReplyEntry,
    ) {
        // POSIX names EPERM for a filesystem without this type of link.
        reply.error(Errno::EPERM);
    }

    fn link(
        &self,
        _req: &Request,
        _i: INodeNo,
        _newparent: INodeNo,
        _newname: &OsStr,
        reply: ReplyEntry,
    ) {
        reply.error(Errno::EPERM);
    }

    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        flags: RenameFlags,
        reply: ReplyEmpty,
    ) {
        trace!(
            parent = parent.0,
            name = %name.to_string_lossy(),
            new_parent = newparent.0,
            new_name = %newname.to_string_lossy(),
            "rename"
        );
        let names = replaces(flags).and_then(|replace| {
            let name = known_name(name)?.to_string();
            Ok((replace, name, new_name(newname)?.to_string()))
        });
        let (replace, name, newname) = match names {
            Ok(names) => names,
            Err(error) => return reply.error(error),
        };
        self.serve(move |volume| {
            let (from, to) = ((parent.0, &*name), (newparent.0, &*newname));
            let result = volume.rename(from, to, replace);
            reply_empty(reply, result.map_err(failed("rename an entry of", parent)));
        });
    }

    fn open(&self, _req: &Request, i: INodeNo, flags: OpenFlags, reply: ReplyOpen) {
        let write = flags.acc_mode() != OpenAccMode::O_RDONLY;
        let direct = self.allows_direct_io && direct_io(flags.0);
        self.serve(move |volume| {
            let opened = volume.open(i.0, write, direct);
            match opened.map_err(failed("open", i)) {
                Ok(direct) => reply.opened(FileHandle(0), open_flags(direct)),
                Err(error) => reply.error(error),
            }
        });
    }

    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        flags: i32,
        reply: ReplyCreate,
    ) {
        trace!(parent = parent.0, name = %name.to_string_lossy(), "create file");
        let name = match new_name(name) {
            Ok(name) => name.to_string(),
            Err(error) => return reply.error(error),
        };
        let exclusive = flags & libc::O_EXCL != 0;
        let direct = self.allows_direct_io && direct_io(flags);
        let ttl = self.ttl;
        self.serve(move |volume| {
            let created = volume.create(parent.0, &name, mode, exclusive, direct);
            match created.map_err(failed("create a file in", parent)) {
                Ok((attr, direct)) => {
                    let (generation, handle) = (Generation(0), FileHandle(0));
                    reply.created(&ttl, &attr, generation, handle, open_flags(direct));
                }
                Err(error) => reply.error(error),
            }
        });
    }

    fn release(
        &self,
        _req: &Request,
        i: INodeNo,
        _fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        self.serve(move |volume| {
            volume.release(i.0);
            reply.ok();
        });
    }

    fn read(
        &self,
        _req: &Request,
        i: INodeNo,
        _fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock: Option<LockOwner>,
        reply: ReplyData,
    ) {
        trace!(ino = i.0, offset, len = size, "read");
        self.serve(move |volume| {
            let Ok(requested) = usize::try_from(size) else {
                return reply.error(Errno::EOVERFLOW);
            };
            let mut data = Vec::new();
            if data.try_reserve_exact(requested).is_err() {
                return reply.error(Errno::ENOMEM);
            }
            data.resize(requested, 0);
            let read = volume.read(i.0, offset, &mut data);
            match read.map_err(failed("read", i)) {
                Ok(count) => reply.data(&data[..count]),
                Err(error) => reply.error(error),
            }
        });
    }

    fn write(
        &self,
        _req: &Request,
        i: INodeNo,
        _fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        trace!(ino = i.0, offset, len = data.len(), "write");
        let Some(pool) = &self.pool else {
            return write(&self.volume, i, offset, data, reply);
        };
        // The next request overwrites the buffer of `data`.
        let mut copy = Vec::new();
        if copy.try_reserve_exact(data.len()).is_err() {
            return reply.error(Errno::ENOMEM);
        }
        copy.extend_from_slice(data);
        let volume = Arc::clone(&self.volume);
        pool.run(move || write(&volume, i, offset, &copy, reply));
    }

    fn flush(
        &self,
        _req: &Request,
        _i: INodeNo,
        _fh: FileHandle,
        _lock_owner: LockOwner,
        reply: ReplyEmpty,
    ) {
        // Each write already reached the filesystem and reported its error.
        reply.ok();
    }

    fn fsync(
        &self,
        _req: &Request,
        i: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        self.serve(move |volume| {
            reply_empty(reply, volume.sync(i.0).map_err(failed("flush", i)));
        });
    }

    fn fsyncdir(
        &self,
        _req: &Request,
        i: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        self.serve(move |volume| {
            reply_empty(reply, volume.sync_all().map_err(failed("flush", i)));
        });
    }

    fn opendir(&self, _req: &Request, _i: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        let handle = self.volume.open_directory();
        reply.opened(FileHandle(handle), FopenFlags::empty());
    }

    fn releasedir(
        &self,
        _req: &Request,
        _i: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        reply: ReplyEmpty,
    ) {
        self.volume.release_directory(fh.0);
        reply.ok();
    }

    fn readdir(
        &self,
        _req: &Request,
        i: INodeNo,
        fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        trace!(ino = i.0, offset, "list directory");
        self.serve(move |volume| {
            let skip = usize::try_from(offset).unwrap_or(usize::MAX);
            let listing = volume.list(i.0, fh.0, skip);
            match listing.map_err(failed("list", i)) {
                Ok(listing) => {
                    for (entry, position) in listing.iter().skip(skip).zip(offset..) {
                        let next = position.saturating_add(1);
                        if reply.add(INodeNo(entry.ino), next, entry.kind, &entry.name) {
                            break;
                        }
                    }
                    reply.ok();
                }
                Err(error) => reply.error(error),
            }
        });
    }

    fn statfs(&self, _req: &Request, _i: INodeNo, reply: ReplyStatfs) {
        let block = u64::from(BLOCK_SIZE);
        self.serve(move |volume| {
            let (total, free) = volume.space().unwrap_or_default();
            let (total, free) = (total / block, free / block);
            reply.statfs(total, free, free, 0, 0, BLOCK_SIZE, 255, 0);
        });
    }

    fn getxattr(&self, _req: &Request, _i: INodeNo, _name: &OsStr, _size: u32, reply: ReplyXattr) {
        // The kernel then stops asking and reports ENOTSUP to programs.
        reply.error(Errno::ENOSYS);
    }

    fn ioctl(
        &self,
        _req: &Request,
        _i: INodeNo,
        _fh: FileHandle,
        _flags: IoctlFlags,
        _cmd: u32,
        _in_data: &[u8],
        _out_size: u32,
        reply: ReplyIoctl,
    ) {
        // Programs send terminal requests to find out whether a file is one.
        reply.error(Errno::ENOTTY);
    }

    fn access(&self, _req: &Request, _i: INodeNo, _mask: fuser::AccessFlags, reply: ReplyEmpty) {
        reply.ok();
    }
}

#[cfg(test)]
mod tests;
