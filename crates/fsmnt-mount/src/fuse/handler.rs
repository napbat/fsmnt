//! The FUSE protocol side of a mounted volume.

use std::ffi::OsStr;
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
use tracing::trace;

use super::errno::errno;
use super::volume::{AttributeChange, Volume, current_gid, current_uid};
use super::workers::Pool;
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

/// FUSE filesystem backed by a [`TargetFilesystem`].
pub(super) struct FuseFs {
    volume: Arc<Volume>,
    ttl: Duration,
    /// The threads that answer the slow requests, if `fuser` has only one thread.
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
            pool,
        }
    }

    /// Answers a request that only reads, at the same time as others.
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

fn time(value: TimeOrNow) -> SystemTime {
    match value {
        TimeOrNow::SpecificTime(time) => time,
        TimeOrNow::Now => SystemTime::now(),
    }
}

impl Filesystem for FuseFs {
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
        match self
            .volume
            .set_attributes(i.0, &change)
            .map_err(failed("change the attributes of", i))
        {
            Ok(attr) => reply.attr(&self.ttl, &attr),
            Err(error) => reply.error(error),
        }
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
        let created = new_name(name).and_then(|name| {
            let attr = self
                .volume
                .create(parent.0, name, mode, true)
                .map_err(failed("create a file in", parent))?;
            self.volume.release(attr.ino.0);
            Ok(attr)
        });
        match created {
            Ok(attr) => reply.entry(&self.ttl, &attr, Generation(0)),
            Err(error) => reply.error(error),
        }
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
        let created = new_name(name).and_then(|name| {
            self.volume
                .create_directory(parent.0, name)
                .map_err(failed("create a directory in", parent))
        });
        match created {
            Ok(attr) => reply.entry(&self.ttl, &attr, Generation(0)),
            Err(error) => reply.error(error),
        }
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        trace!(parent = parent.0, name = %name.to_string_lossy(), "remove file");
        let result = known_name(name).and_then(|name| {
            self.volume
                .remove_file(parent.0, name)
                .map_err(failed("remove a file of", parent))
        });
        reply_empty(reply, result);
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        trace!(parent = parent.0, name = %name.to_string_lossy(), "remove directory");
        let result = known_name(name).and_then(|name| {
            self.volume
                .remove_directory(parent.0, name)
                .map_err(failed("remove a directory of", parent))
        });
        reply_empty(reply, result);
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
        let result = replaces(flags).and_then(|replace| {
            let from = (parent.0, known_name(name)?);
            let to = (newparent.0, new_name(newname)?);
            self.volume
                .rename(from, to, replace)
                .map_err(failed("rename an entry of", parent))
        });
        reply_empty(reply, result);
    }

    fn open(&self, _req: &Request, i: INodeNo, flags: OpenFlags, reply: ReplyOpen) {
        let write = flags.acc_mode() != OpenAccMode::O_RDONLY;
        self.serve(
            move |volume| match volume.open(i.0, write).map_err(failed("open", i)) {
                Ok(()) => reply.opened(FileHandle(0), FopenFlags::empty()),
                Err(error) => reply.error(error),
            },
        );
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
        let created = new_name(name).and_then(|name| {
            self.volume
                .create(parent.0, name, mode, flags & libc::O_EXCL != 0)
                .map_err(failed("create a file in", parent))
        });
        match created {
            Ok(attr) => reply.created(
                &self.ttl,
                &attr,
                Generation(0),
                FileHandle(0),
                FopenFlags::empty(),
            ),
            Err(error) => reply.error(error),
        }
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
        self.volume.release(i.0);
        reply.ok();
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
        let written = self.volume.write(i.0, offset, data);
        match written.map(u32::try_from) {
            Ok(Ok(count)) => reply.written(count),
            Ok(Err(_)) => reply.error(Errno::EOVERFLOW),
            Err(error) => reply.error(failed("write", i)(error)),
        }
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
        let result = self.volume.sync(i.0).map_err(failed("flush", i));
        reply_empty(reply, result);
    }

    fn fsyncdir(
        &self,
        _req: &Request,
        _i: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        // The filesystem interface cannot make a directory durable.
        reply.error(Errno::EINVAL);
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
        let (total, free) = self.volume.space().unwrap_or_default();
        let (total, free) = (total / block, free / block);
        reply.statfs(total, free, free, 0, 0, BLOCK_SIZE, 255, 0);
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
