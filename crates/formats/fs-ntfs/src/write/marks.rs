//! The marks that tell whether the volume is in order.
//!
//! The writer does not write log records. Instead, the first change marks the
//! volume as dirty and empties `$LogFile`, as ntfs-3g does for the log. So
//! Windows cannot apply old log records to new structures, and it checks the
//! volume if the writer stops in the middle.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::try_zeroed;

use super::attribute::{Body, kind};
use super::bytes::{narrow, offset16, put, u16_at, u32_at, u64_at, wide};
use super::directory::encode_name;
use super::index::{FILE_NAMES, entry_data};
use super::inode::Inode;
use super::stage::unprotect;
use super::volume::{Disk, ROOT_RECORD, Volume};
use crate::error::{NtfsError, Result};
use crate::io::{Read, Seek};

const LOG_RECORD: u64 = 2;
const VOLUME_RECORD: u64 = 3;
const DIRTY: u16 = 0x0001;
/// Windows has not finished a change of the whole volume: a new size of the log,
/// an upgrade, the end of the journal, new object identifiers, or a check.
const UNFINISHED: u16 = 0x0002 | 0x0004 | 0x0010 | 0x0020 | 0x4000;

#[derive(Debug, Default)]
pub(super) struct Marks {
    is_set: bool,
    must_stay: bool,
    has_empty_log: bool,
}

fn flags(volume: &Inode) -> Result<u16> {
    let information = volume.value(kind::VOLUME_INFORMATION);
    information
        .and_then(|value| u16_at(value, 10))
        .ok_or_else(|| volume.damaged("it has no volume information"))
}

impl Marks {
    /// Checks that Windows closed the volume, so that nobody has changes for it.
    pub(super) fn check<T: Read + Seek>(fs: &mut T, volume: &Volume) -> Result<Self> {
        let inode = volume.load_inode(fs, VOLUME_RECORD)?;
        let flags = flags(&inode)?;
        let version = inode.value(kind::VOLUME_INFORMATION).unwrap_or(&[]);
        match version.get(8..10) {
            Some([3, 0 | 1]) => {}
            Some(&[major, minor]) => {
                return Err(NtfsError::UnsupportedVersion { major, minor });
            }
            _ => return Err(inode.damaged("it has no version")),
        }
        if flags & DIRTY != 0 {
            return Err(NtfsError::VolumeDirty);
        }
        if flags & UNFINISHED != 0 {
            return Err(NtfsError::NotWritable {
                reason: "Windows has not finished a change of the whole volume",
            });
        }
        let has_empty_log = check_log(fs, volume)?;
        check_hibernation(fs, volume)?;
        Ok(Self {
            has_empty_log,
            ..Self::default()
        })
    }

    /// Marks the volume as dirty before its first change.
    pub(super) fn set<T: Disk>(&mut self, fs: &mut T, volume: &mut Volume) -> Result<()> {
        if volume.is_broken {
            return Err(NtfsError::NotWritable {
                reason: "a write to it failed",
            });
        }
        if self.is_set {
            return Ok(());
        }
        set_dirty(fs, volume, true)?;
        fs.flush()?;
        if !self.has_empty_log {
            let inode = volume.load_inode(fs, LOG_RECORD)?;
            if let Some(Body::Mapped(log)) =
                inode.find(kind::DATA, &[]).map(|attribute| &attribute.body)
            {
                volume.fill_stream(fs, &log.runs, log.size, 0xFF)?;
            }
            fs.flush()?;
            self.has_empty_log = true;
        }
        match volume.expire_quotas(fs) {
            Ok(()) => volume.commit(fs)?,
            Err(error) => {
                volume.roll_back();
                return Err(error);
            }
        }
        self.is_set = true;
        Ok(())
    }

    /// Lets the volume stay dirty after the end.
    pub(super) fn keep_dirty(&mut self) {
        self.must_stay = true;
    }

    /// Marks the volume as clean at the end.
    pub(super) fn clear<T: Disk>(&mut self, fs: &mut T, volume: &mut Volume) -> Result<()> {
        if !self.is_set || self.must_stay {
            return Ok(());
        }
        set_dirty(fs, volume, false)?;
        self.is_set = false;
        Ok(())
    }
}

fn set_dirty<T: Disk>(fs: &mut T, volume: &mut Volume, is_dirty: bool) -> Result<()> {
    let change = |volume: &mut Volume, fs: &mut T| {
        let mut inode = volume.load_inode(fs, VOLUME_RECORD)?;
        let flags = if is_dirty {
            flags(&inode)? | DIRTY
        } else {
            flags(&inode)? & !DIRTY
        };
        if let Some(value) = inode.value_mut(kind::VOLUME_INFORMATION, &[]) {
            put(value, 10, &flags.to_le_bytes());
        }
        volume.store_inode(fs, &mut inode)
    };
    match change(volume, fs) {
        Ok(()) => volume.commit(fs),
        Err(error) => {
            volume.roll_back();
            Err(error)
        }
    }
}

/// Checks that the log has no change that is not on the volume. Returns whether
/// it is empty.
fn check_log<T: Read + Seek>(fs: &mut T, volume: &Volume) -> Result<bool> {
    const PAGE: u64 = 4096;
    const NO_CLIENT: u16 = u16::MAX;
    const CLEAN: u16 = 0x0002;

    let inode = volume.load_inode(fs, LOG_RECORD)?;
    let log = inode.find(kind::DATA, &[]);
    let log = log.ok_or_else(|| inode.damaged("it has no log"))?;
    // The newer one of two pages counts.
    let mut newest = None::<(u64, bool)>;
    let mut is_empty = true;
    for start in [0, PAGE] {
        let mut page = try_zeroed(narrow(PAGE.min(log.size()))?)?;
        volume.read_value(fs, log, start.min(log.size() - wide(page.len())), &mut page)?;
        if page.starts_with(&[0xFF; 4]) {
            continue;
        }
        is_empty = false;
        let state = match unprotect(page, start, b"RSTR") {
            Ok(page) => restart_state(&page),
            Err(NtfsError::OutOfMemory) => return Err(NtfsError::OutOfMemory),
            Err(_) => None,
        };
        if let Some((number, client, flags)) = state
            && newest.is_none_or(|(newest, _)| number > newest)
        {
            newest = Some((number, client == NO_CLIENT || flags & CLEAN != 0));
        }
    }
    match newest {
        _ if is_empty => Ok(true),
        Some((_, true)) => Ok(false),
        _ => Err(NtfsError::LogNotClean),
    }
}

/// Returns the sequence number, the first client and the flags of a restart
/// page.
fn restart_state(page: &[u8]) -> Option<(u64, u16, u16)> {
    let area = page.get(offset16(page, 24)?..)?;
    Some((u64_at(area, 0)?, u16_at(area, 12)?, u16_at(area, 14)?))
}

/// Refuses a volume of a Windows that only sleeps. It keeps the structures in
/// its memory, and it writes them when it wakes up.
fn check_hibernation<T: Read + Seek>(fs: &mut T, volume: &Volume) -> Result<()> {
    let root = volume.open_index(volume.load_inode(fs, ROOT_RECORD)?, FILE_NAMES)?;
    let name = encode_name("hiberfil.sys")?;
    let Some(found) = volume.find_name(fs, &root, &name)? else {
        return Ok(());
    };
    let file = volume.load_reference(fs, found.reference)?;
    let Some(data) = file.find(kind::DATA, &[]).filter(|data| data.size() >= 4) else {
        return Ok(());
    };
    let mut signature = [0; 4];
    volume.read_value(fs, data, 0, &mut signature)?;
    if signature.eq_ignore_ascii_case(b"hibr") {
        return Err(NtfsError::Hibernated);
    }
    Ok(())
}

impl Volume {
    /// Lets Windows count the space of each user again, if it does that on this
    /// volume.
    fn expire_quotas<T: Disk>(&mut self, fs: &mut T) -> Result<()> {
        const BY_OWNER: &[u8] = b"$\0Q\0";
        const DEFAULTS: [u8; 4] = [1, 0, 0, 0];
        /// The volume counts the space, or will do so.
        const IN_USE: u32 = 0x0010 | 0x0020 | 0x0040 | 0x0800;
        const OUT_OF_DATE: u32 = 0x0200;

        let Some(number) = self.services.quota else {
            return Ok(());
        };
        let inode = self.load_inode(fs, number)?;
        if inode.find(kind::INDEX_ROOT, BY_OWNER).is_none() {
            return Ok(());
        }
        let mut index = self.open_index(inode, BY_OWNER)?;
        let entry: Option<Vec<u8>> = index.get(self, fs, &DEFAULTS)?;
        let Some(entry) = entry else {
            return Ok(());
        };
        let flags = entry_data(&entry).and_then(|data| u32_at(data, 4));
        let flags = flags.filter(|flags| flags & IN_USE != 0 && flags & OUT_OF_DATE == 0);
        let (Some(flags), Some(start)) = (flags, offset16(&entry, 0)) else {
            return Ok(());
        };
        index.update(self, fs, &DEFAULTS, |entry| {
            put(entry, start + 4, &(flags | OUT_OF_DATE).to_le_bytes());
        })?;
        self.store_inode(fs, &mut index.inode)
    }
}
