//! The FUSE protocol side of a mounted volume.

use std::ffi::OsStr;
#[cfg(target_os = "linux")]
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use fsmnt_vfs::{
    AttributeWrite, FsError, FsErrorKind, FsResult, MountConfig, NewKind, TargetFilesystem,
};
use fuser::{
    AccessFlags, BsdFileFlags, Errno, FileAttr, FileHandle, Filesystem, FopenFlags, Generation,
    INodeNo, IoctlFlags, LockOwner, OpenAccMode, OpenFlags, RenameFlags, ReplyAttr, ReplyCreate,
    ReplyData, ReplyDirectory, ReplyDirectoryPlus, ReplyEmpty, ReplyEntry, ReplyIoctl, ReplyOpen,
    ReplyStatfs, ReplyWrite, ReplyXattr, Request, TimeOrNow, WriteFlags,
};
#[cfg(target_os = "linux")]
use fuser::{InitFlags, KernelConfig, Version};
use tracing::trace;

use super::errno::errno;
use super::volume::{AttributeChange, New, Value, Volume, kind_of_node};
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

    /// Answers a request for a new entry. `run` gets a function that makes it.
    fn create_node(
        &self,
        parent: INodeNo,
        name: &OsStr,
        new: New,
        reply: ReplyEntry,
        run: impl FnOnce(&dyn Fn(NewKind<'_>) -> FsResult<FileAttr>) -> FsResult<FileAttr>
        + Send
        + 'static,
    ) {
        let name = match new_name(name) {
            Ok(name) => name.to_string(),
            Err(error) => return reply.error(error),
        };
        let ttl = self.ttl;
        self.serve(move |volume| {
            let created = run(&|kind| volume.create_node(parent.0, &name, kind, new));
            let created = created.map_err(|error| match error.kind() {
                // The volume has no such type.
                FsErrorKind::Unsupported => Errno::EPERM,
                _ => failed("create an entry in", parent)(error),
            });
            reply_entry(reply, &ttl, created);
        });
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

/// Makes the same function for a request about owners, or about a type of file that a
/// filesystem can lack. The systems expect `EPERM` in both cases, and not that the volume
/// does not know the request.
fn not_permitted(operation: &'static str, inode: INodeNo) -> impl Fn(FsError) -> Errno {
    let failed = failed(operation, inode);
    move |error| match error.kind() {
        FsErrorKind::Unsupported | FsErrorKind::PermissionDenied => Errno::EPERM,
        _ => failed(error),
    }
}

/// Makes the same function for a request about an extended attribute.
fn no_attribute(operation: &'static str, inode: INodeNo) -> impl Fn(FsError) -> Errno {
    let failed = failed(operation, inode);
    move |error| match error.kind() {
        // On macOS, this is not the number of `EOPNOTSUPP`.
        FsErrorKind::Unsupported => Errno::ENOTSUP,
        _ => failed(error),
    }
}

fn reply_entry(reply: ReplyEntry, ttl: &Duration, result: Result<FileAttr, Errno>) {
    match result {
        Ok(attr) => reply.entry(ttl, &attr, Generation(0)),
        Err(error) => reply.error(error),
    }
}

/// Sends the bytes, or only their number if the program has no buffer yet.
fn reply_bytes(reply: ReplyXattr, size: u32, bytes: &[u8]) {
    match u32::try_from(bytes.len()) {
        Ok(length) if size == 0 => reply.size(length),
        Ok(length) if length <= size => reply.data(bytes),
        _ => reply.error(Errno::ERANGE),
    }
}

/// Copies bytes that the next request overwrites.
fn copied(data: &[u8]) -> Result<Vec<u8>, Errno> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(data.len())
        .map_err(|_| Errno::ENOMEM)?;
    copy.extend_from_slice(data);
    Ok(copy)
}

fn new_node(request: &Request, mode: u32) -> New {
    New {
        mode,
        uid: request.uid(),
        gid: request.gid(),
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

fn write(
    volume: &Volume,
    inode: INodeNo,
    offset: u64,
    data: &[u8],
    flags: WriteFlags,
    reply: ReplyWrite,
) {
    let cleared = if flags.contains(WriteFlags::FUSE_WRITE_KILL_SUIDGID) {
        volume.clear_ids(inode.0)
    } else {
        Ok(())
    };
    let written = cleared.and_then(|()| volume.write(inode.0, offset, data));
    match written.map(u32::try_from) {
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
        // Without the first one, the lookups in a directory run one after the other. With the
        // others, the kernel gets the attributes of the entries with the first part of a
        // listing, and later if the program uses them. With the last one, it does not look
        // for an attribute before each write, and `Volume::clear_ids` does the rest.
        for capability in [
            InitFlags::FUSE_PARALLEL_DIROPS,
            InitFlags::FUSE_DO_READDIRPLUS | InitFlags::FUSE_READDIRPLUS_AUTO,
            InitFlags::FUSE_HANDLE_KILLPRIV_V2,
        ] {
            let _ = config.add_capabilities(capability);
        }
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
            reply_entry(
                reply,
                &ttl,
                found.map_err(failed("look up an entry of", parent)),
            );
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
        req: &Request,
        i: INodeNo,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        fh: Option<FileHandle>,
        crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        flags: Option<BsdFileFlags>,
        reply: ReplyAttr,
    ) {
        trace!(ino = i.0, ?mode, ?uid, ?gid, ?size, "change attributes");
        if flags.is_some_and(|flags| !flags.is_empty()) {
            reply.error(Errno::EOPNOTSUPP);
            return;
        }
        let change = AttributeChange {
            size,
            mode,
            uid,
            gid,
            created: crtime,
            modified: mtime.map(time),
            accessed: atime.map(time),
        };
        let ttl = self.ttl;
        let user = req.uid();
        self.serve(move |volume| {
            // A program that opened the file for writes can also change its size.
            let mut checked = match size {
                Some(_) if fh.is_none() => volume.check_write(i.0, user),
                _ => Ok(()),
            };
            if size.is_some() && user != 0 {
                checked = checked.and_then(|()| volume.clear_ids(i.0));
            }
            let changed = checked
                .map_err(failed("change the size of", i))
                .and_then(|()| {
                    let changed = volume.set_attributes(i.0, &change);
                    if mode.is_some() || uid.is_some() || gid.is_some() {
                        changed.map_err(not_permitted("change the owner or the rights of", i))
                    } else {
                        changed.map_err(failed("change the attributes of", i))
                    }
                });
            match changed {
                Ok(attr) => reply.attr(&ttl, &attr),
                Err(error) => reply.error(error),
            }
        });
    }

    fn mknod(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        rdev: u32,
        reply: ReplyEntry,
    ) {
        trace!(parent = parent.0, name = %name.to_string_lossy(), mode, "create node");
        let Some(kind) = kind_of_node(mode, rdev) else {
            return reply.error(Errno::EINVAL);
        };
        self.create_node(parent, name, new_node(req, mode), reply, move |create| {
            create(kind)
        });
    }

    fn mkdir(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        reply: ReplyEntry,
    ) {
        trace!(parent = parent.0, name = %name.to_string_lossy(), "create directory");
        self.create_node(parent, name, new_node(req, mode), reply, |create| {
            create(NewKind::Directory)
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
        req: &Request,
        parent: INodeNo,
        link_name: &OsStr,
        target: &Path,
        reply: ReplyEntry,
    ) {
        trace!(parent = parent.0, name = %link_name.to_string_lossy(), "create link");
        let target = match copied(target.as_os_str().as_bytes()) {
            Ok(target) => target,
            Err(error) => return reply.error(error),
        };
        self.create_node(
            parent,
            link_name,
            new_node(req, 0o777),
            reply,
            move |create| {
                create(NewKind::Symlink {
                    target: &target,
                    is_dir: false,
                })
            },
        );
    }

    fn link(
        &self,
        _req: &Request,
        i: INodeNo,
        newparent: INodeNo,
        newname: &OsStr,
        reply: ReplyEntry,
    ) {
        trace!(ino = i.0, parent = newparent.0, name = %newname.to_string_lossy(), "link");
        let name = match new_name(newname) {
            Ok(name) => name.to_string(),
            Err(error) => return reply.error(error),
        };
        let ttl = self.ttl;
        self.serve(move |volume| {
            let linked = volume.link(i.0, newparent.0, &name);
            reply_entry(reply, &ttl, linked.map_err(not_permitted("link", i)));
        });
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

    fn open(&self, req: &Request, i: INodeNo, flags: OpenFlags, reply: ReplyOpen) {
        let write = flags.acc_mode() != OpenAccMode::O_RDONLY;
        let user = req.uid();
        let direct = self.allows_direct_io && direct_io(flags.0);
        self.serve(move |volume| {
            let checked = if write {
                volume.check_write(i.0, user)
            } else {
                Ok(())
            };
            let opened = checked.and_then(|()| volume.open(i.0, write, direct));
            match opened.map_err(failed("open", i)) {
                Ok(direct) => reply.opened(FileHandle(0), open_flags(direct)),
                Err(error) => reply.error(error),
            }
        });
    }

    fn create(
        &self,
        req: &Request,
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
        let new = new_node(req, mode);
        self.serve(move |volume| {
            let created = volume.create(parent.0, &name, new, exclusive, direct);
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
        write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        trace!(ino = i.0, offset, len = data.len(), "write");
        let Some(pool) = &self.pool else {
            return write(&self.volume, i, offset, data, write_flags, reply);
        };
        let copy = match copied(data) {
            Ok(copy) => copy,
            Err(error) => return reply.error(error),
        };
        let volume = Arc::clone(&self.volume);
        pool.run(move || write(&volume, i, offset, &copy, write_flags, reply));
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

    fn opendir(&self, _req: &Request, i: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        self.serve(move |volume| {
            let opened = volume.open_directory(i.0);
            match opened.map_err(failed("open the directory", i)) {
                Ok(handle) => reply.opened(FileHandle(handle), FopenFlags::empty()),
                Err(error) => reply.error(error),
            }
        });
    }

    fn releasedir(
        &self,
        _req: &Request,
        _i: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        reply: ReplyEmpty,
    ) {
        self.serve(move |volume| {
            volume.release_directory(fh.0);
            reply.ok();
        });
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
            let listed = volume.list(i.0, fh.0, offset, |entry| {
                !reply.add(INodeNo(entry.ino), entry.next, entry.kind, entry.name)
            });
            match listed.map_err(failed("list", i)) {
                Ok(()) => reply.ok(),
                Err(error) => reply.error(error),
            }
        });
    }

    fn readdirplus(
        &self,
        _req: &Request,
        i: INodeNo,
        fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectoryPlus,
    ) {
        trace!(ino = i.0, offset, "list directory with attributes");
        let ttl = self.ttl;
        self.serve(move |volume| {
            let listed = volume.list_described(i.0, fh.0, offset, |entry| {
                let ttl = if entry.is_valid { ttl } else { Duration::ZERO };
                let ino = entry.attr.ino;
                !reply.add(
                    ino,
                    entry.next,
                    entry.name,
                    &ttl,
                    &entry.attr,
                    Generation(0),
                )
            });
            match listed.map_err(failed("list", i)) {
                Ok(()) => reply.ok(),
                Err(error) => reply.error(error),
            }
        });
    }

    fn statfs(&self, _req: &Request, _i: INodeNo, reply: ReplyStatfs) {
        let block = u64::from(BLOCK_SIZE);
        self.serve(move |volume| {
            let (total, free) = volume.space().unwrap_or_default();
            let (total, free) = (total / block, free / block);
            let names = volume.name_length();
            reply.statfs(total, free, free, 0, 0, BLOCK_SIZE, names, 0);
        });
    }

    fn setxattr(
        &self,
        _req: &Request,
        i: INodeNo,
        name: &OsStr,
        value: &[u8],
        flags: i32,
        position: u32,
        reply: ReplyEmpty,
    ) {
        trace!(ino = i.0, name = %name.to_string_lossy(), len = value.len(), "set attribute");
        if !self.volume.has_extended_attributes() {
            // The kernel then stops asking and reports `ENOTSUP` to programs.
            return reply.error(Errno::ENOSYS);
        }
        let write = match flags {
            0 => AttributeWrite::CreateOrReplace,
            libc::XATTR_CREATE => AttributeWrite::Create,
            libc::XATTR_REPLACE => AttributeWrite::Replace,
            _ => return reply.error(Errno::EINVAL),
        };
        if position != 0 {
            // Only the resource fork of macOS has parts.
            return reply.error(Errno::EINVAL);
        }
        let (name, value) = match (copied(name.as_bytes()), copied(value)) {
            (Ok(name), Ok(value)) => (name, value),
            (Err(error), _) | (_, Err(error)) => return reply.error(error),
        };
        self.serve(move |volume| {
            let result = volume.set_attribute(i.0, &name, &value, write);
            match result.map_err(no_attribute("set an attribute of", i)) {
                Ok(true) => reply.ok(),
                Ok(false) if write == AttributeWrite::Create => reply.error(Errno::EEXIST),
                Ok(false) => reply.error(Errno::NO_XATTR),
                Err(error) => reply.error(error),
            }
        });
    }

    fn getxattr(&self, _req: &Request, i: INodeNo, name: &OsStr, size: u32, reply: ReplyXattr) {
        if !self.volume.has_extended_attributes() {
            return reply.error(Errno::ENOSYS);
        }
        let name = match copied(name.as_bytes()) {
            Ok(name) => name,
            Err(error) => return reply.error(error),
        };
        self.serve(move |volume| {
            let limit = usize::try_from(size).unwrap_or(usize::MAX);
            let value = volume.attribute(i.0, &name, limit);
            match value.map_err(no_attribute("read an attribute of", i)) {
                Ok(Some(Value::Size(size))) => match u32::try_from(size) {
                    Ok(size) => reply.size(size),
                    Err(_) => reply.error(Errno::E2BIG),
                },
                Ok(Some(Value::Data(value))) => reply.data(&value),
                Ok(Some(Value::TooLong)) => reply.error(Errno::ERANGE),
                Ok(None) => reply.error(Errno::NO_XATTR),
                Err(error) => reply.error(error),
            }
        });
    }

    fn listxattr(&self, _req: &Request, i: INodeNo, size: u32, reply: ReplyXattr) {
        if !self.volume.has_extended_attributes() {
            return reply.error(Errno::ENOSYS);
        }
        self.serve(move |volume| {
            let names = volume.attribute_list(i.0);
            match names.map_err(no_attribute("list the attributes of", i)) {
                Ok(names) => reply_bytes(reply, size, &names),
                Err(error) => reply.error(error),
            }
        });
    }

    fn removexattr(&self, _req: &Request, i: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        if !self.volume.has_extended_attributes() {
            return reply.error(Errno::ENOSYS);
        }
        let name = match copied(name.as_bytes()) {
            Ok(name) => name,
            Err(error) => return reply.error(error),
        };
        self.serve(move |volume| {
            let result = volume.remove_attribute(i.0, &name);
            match result.map_err(no_attribute("remove an attribute of", i)) {
                Ok(true) => reply.ok(),
                Ok(false) => reply.error(Errno::NO_XATTR),
                Err(error) => reply.error(error),
            }
        });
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

    fn access(&self, req: &Request, i: INodeNo, mask: AccessFlags, reply: ReplyEmpty) {
        let user = req.uid();
        self.serve(move |volume| {
            let mut checked = Ok(());
            if mask.contains(AccessFlags::W_OK) {
                checked = volume.check_write(i.0, user);
            }
            if mask.contains(AccessFlags::X_OK) {
                checked = checked.and_then(|()| volume.check_run(i.0));
            }
            reply_empty(reply, checked.map_err(failed("check the rights of", i)));
        });
    }
}

#[cfg(test)]
mod tests;
