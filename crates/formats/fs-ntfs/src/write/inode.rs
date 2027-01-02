//! A file with all its attributes, from one file record or from many.
//!
//! The writer reads the attributes of all records of a file into one list. It
//! finds a place for each of them when it stores the file:
//!
//! - In one record, if all attributes fit there. A large value that can be
//!   outside the record gets clusters first.
//! - Otherwise, the base record has an attribute list, and the other records
//!   have the attributes that do not fit. A changed record that is not the base
//!   record goes to a new place, so the write of the base record changes the
//!   whole file at one time.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{try_push, try_resize, try_to_vec};

use super::attribute::{
    Attribute, Body, Mapped, Part, RawAttribute, RawBody, SPARSE, can_leave_record, kind,
    raw_attributes,
};
use super::bytes::{append, long, offset16, offset32, put, short, u16_at, u32_at, u64_at, wide};
use super::runs::Runs;
use super::stage::Rank;
use super::volume::{Disk, FIRST_USER_RECORD, Volume};
use crate::error::{NtfsError, Result};
use crate::io::{Read, Seek};
use crate::structured_values::NtfsFileAttributeFlags;

pub(super) const FLAG_IN_USE: u16 = 1;
pub(super) const FLAG_DIRECTORY: u16 = 2;
const FLAG_VIEW_INDEX: u16 = 8;

/// The largest attribute list that Windows accepts.
const MAX_LIST: u64 = 256 * 1024;
const LIST_ENTRY: usize = 26;
/// The space in the base record for an attribute list that is outside it.
const LIST_RESERVE: usize = 128;
/// The end marker of a record.
const END_MARKER: usize = 8;

/// The place of an entry in an attribute list: the number of its record, the
/// reference to it, and the instance of the attribute.
type ListPlace = (u64, u16);

#[derive(Debug)]
struct Extension {
    number: u64,
    data: Vec<u8>,
}

#[derive(Debug)]
pub(super) struct Inode {
    pub(super) number: u64,
    /// The bytes of the base record before its attributes.
    header: Vec<u8>,
    /// Sorted by type and name.
    pub(super) attributes: Vec<Attribute>,
    extensions: Vec<Extension>,
    /// The clusters of the attribute list.
    list: Runs,
}

/// A reference has the number of a record and its sequence number.
pub(super) const fn record_number(reference: u64) -> u64 {
    reference & 0xFFFF_FFFF_FFFF
}

impl Inode {
    pub(super) fn new(number: u64, header: Vec<u8>) -> Self {
        Self {
            number,
            header,
            attributes: Vec::new(),
            extensions: Vec::new(),
            list: Runs::default(),
        }
    }

    pub(super) fn try_clone(&self) -> Result<Self> {
        let mut attributes = Vec::new();
        attributes.try_reserve_exact(self.attributes.len())?;
        for attribute in &self.attributes {
            let body = match &attribute.body {
                Body::Resident(value) => Body::Resident(try_to_vec(value)?),
                Body::Mapped(mapped) => Body::Mapped(Mapped {
                    runs: mapped.runs.try_clone()?,
                    ..*mapped
                }),
            };
            attributes.push(Attribute {
                name: try_to_vec(&attribute.name)?,
                body,
                ..*attribute
            });
        }
        Ok(Self {
            header: try_to_vec(&self.header)?,
            attributes,
            ..Self::new(self.number, Vec::new())
        })
    }

    fn header_u16(&self, at: usize) -> u16 {
        u16_at(&self.header, at).unwrap_or(0)
    }

    /// The number of the record and its sequence number.
    pub(super) fn reference(&self) -> u64 {
        self.number | u64::from(self.header_u16(16)) << 48
    }

    pub(super) fn is_directory(&self) -> bool {
        self.header_u16(22) & FLAG_DIRECTORY != 0
    }

    pub(super) fn has_view_index(&self) -> bool {
        self.header_u16(22) & FLAG_VIEW_INDEX != 0
    }

    pub(super) fn set_directory(&mut self) {
        let flags = self.header_u16(22) | FLAG_DIRECTORY;
        put(&mut self.header, 22, &flags.to_le_bytes());
    }

    pub(super) fn has_extensions(&self) -> bool {
        !self.extensions.is_empty()
    }

    pub(super) fn find(&self, kind: u32, name: &[u8]) -> Option<&Attribute> {
        self.attributes
            .iter()
            .find(|attribute| attribute.is(kind, name))
    }

    pub(super) fn find_mut(&mut self, kind: u32, name: &[u8]) -> Option<&mut Attribute> {
        let mut attributes = self.attributes.iter_mut();
        attributes.find(|attribute| attribute.is(kind, name))
    }

    pub(super) fn of_kind(&self, kind: u32) -> impl Iterator<Item = &Attribute> {
        let attributes = self.attributes.iter();
        attributes.filter(move |attribute| attribute.kind == kind)
    }

    /// The value of a resident attribute without a name.
    pub(super) fn value(&self, kind: u32) -> Option<&[u8]> {
        self.find(kind, &[])?.value()
    }

    pub(super) fn value_mut(&mut self, kind: u32, name: &[u8]) -> Option<&mut Vec<u8>> {
        match &mut self.find_mut(kind, name)?.body {
            Body::Resident(value) => Some(value),
            Body::Mapped(_) => None,
        }
    }

    pub(super) fn remove(&mut self, kind: u32, name: &[u8]) -> Option<Attribute> {
        let mut attributes = self.attributes.iter();
        let index = attributes.position(|attribute| attribute.is(kind, name))?;
        Some(self.attributes.remove(index))
    }

    /// The clusters of all attributes.
    pub(super) fn allocated_clusters(&self) -> u64 {
        let bodies = self.attributes.iter().map(|attribute| &attribute.body);
        let clusters = bodies.map(|body| match body {
            Body::Resident(_) => 0,
            Body::Mapped(mapped) => mapped.runs.allocated(),
        });
        clusters.sum()
    }

    pub(super) fn damaged(&self, reason: &'static str) -> NtfsError {
        NtfsError::Damaged {
            record: self.number,
            reason,
        }
    }
}

/// Makes an attribute from its first part.
fn attribute_from(raw: &RawAttribute<'_>, clusters: u64) -> Option<Result<Attribute>> {
    let mut runs = Runs::default();
    if let RawBody::Mapped { lowest, pairs, .. } = raw.body {
        if lowest != 0 {
            return None;
        }
        if let Err(error) = runs.decode(pairs, clusters)? {
            return Some(Err(error));
        }
    }
    let make = || {
        let body = match raw.body {
            RawBody::Resident(value) => Body::Resident(try_to_vec(value)?),
            RawBody::Mapped {
                unit,
                size,
                initialized,
                ..
            } => Body::Mapped(Mapped {
                runs,
                size,
                initialized,
                unit,
            }),
        };
        Ok(Attribute {
            kind: raw.kind,
            name: try_to_vec(raw.name)?,
            flags: raw.flags,
            indexed: raw.indexed,
            body,
        })
    };
    Some(make())
}

impl Volume {
    /// Reads a file with all its attributes.
    pub(super) fn load_inode<T: Read + Seek>(&self, fs: &mut T, number: u64) -> Result<Inode> {
        let clusters = self.cluster_count;
        let data = self.read_record(fs, number)?;
        let damaged = |reason| NtfsError::Damaged {
            record: number,
            reason,
        };
        let header = offset16(&data, 20)
            .and_then(|length| data.get(..length))
            .filter(|header| header.len() >= 48)
            .ok_or_else(|| damaged("its header is invalid"))?;
        let mut inode = Inode::new(number, try_to_vec(header)?);
        if inode.header_u16(22) & FLAG_IN_USE == 0 || u64_at(header, 32) != Some(0) {
            return Err(damaged("it is not the first record of a file"));
        }
        let mut list = None;
        for raw in raw_attributes(&data) {
            let raw = raw.ok_or_else(|| damaged("it has an invalid attribute"))?;
            let attribute = attribute_from(&raw, clusters);
            let attribute = attribute.ok_or_else(|| damaged("its data runs are invalid"))??;
            if raw.kind == kind::ATTRIBUTE_LIST {
                list = Some(attribute);
            } else {
                try_push(&mut inode.attributes, attribute)?;
            }
        }
        if let Some(list) = list {
            self.load_list(fs, &mut inode, &data, list, clusters)?;
        }
        Ok(inode)
    }

    /// The same for a file of which a directory has a reference.
    pub(super) fn load_reference<T: Read + Seek>(
        &self,
        fs: &mut T,
        reference: u64,
    ) -> Result<Inode> {
        let inode = self.load_inode(fs, record_number(reference))?;
        // A sequence number of zero fits all.
        if reference >> 48 != 0 && inode.reference() != reference {
            return Err(inode.damaged("a reference to it is old"));
        }
        Ok(inode)
    }

    /// Reads the attributes that an attribute list names.
    fn load_list<T: Read + Seek>(
        &self,
        fs: &mut T,
        inode: &mut Inode,
        base: &[u8],
        list: Attribute,
        clusters: u64,
    ) -> Result<()> {
        let bytes = self.load_value(fs, &list, MAX_LIST)?;
        if let Body::Mapped(mapped) = list.body {
            inode.list = mapped.runs;
        }
        inode.attributes.clear();
        let mut rest = &bytes[..];
        while !rest.is_empty() {
            let (kind, lowest, (number, instance), length) =
                list_entry(rest).ok_or_else(|| inode.damaged("its attribute list is invalid"))?;
            rest = &rest[length..];
            if kind == kind::ATTRIBUTE_LIST {
                continue;
            }
            if number != inode.number {
                self.load_extension(fs, inode, number)?;
            }
            let mut extensions = inode.extensions.iter();
            let record = extensions.find(|extension| extension.number == number);
            let record = record.map_or(base, |extension| &extension.data);
            let mut attributes = raw_attributes(record).flatten();
            let raw = attributes
                .find(|raw| raw.kind == kind && raw.instance == instance)
                .ok_or_else(|| inode.damaged("its attribute list names an absent attribute"))?;
            let invalid = || NtfsError::Damaged {
                record: number,
                reason: "its data runs are invalid",
            };
            if lowest == 0 {
                let attribute = attribute_from(&raw, clusters).ok_or_else(invalid)??;
                try_push(&mut inode.attributes, attribute)?;
                continue;
            }
            let previous = inode.attributes.last_mut();
            let previous = previous.filter(|previous| previous.is(kind, raw.name));
            let (Some(Body::Mapped(stream)), RawBody::Mapped { lowest, pairs, .. }) =
                (previous.map(|previous| &mut previous.body), raw.body)
            else {
                return Err(invalid());
            };
            if stream.runs.length() != lowest {
                return Err(invalid());
            }
            stream.runs.decode(pairs, clusters).ok_or_else(invalid)??;
        }
        Ok(())
    }

    fn load_extension<T: Read + Seek>(
        &self,
        fs: &mut T,
        inode: &mut Inode,
        number: u64,
    ) -> Result<()> {
        let mut extensions = inode.extensions.iter();
        if extensions.any(|extension| extension.number == number) {
            return Ok(());
        }
        let data = self.read_record(fs, number)?;
        let in_use = u16_at(&data, 22).unwrap_or(0) & FLAG_IN_USE != 0;
        if !in_use || u64_at(&data, 32) != Some(inode.reference()) {
            return Err(inode.damaged("its attribute list names a record of another file"));
        }
        Ok(try_push(&mut inode.extensions, Extension { number, data })?)
    }

    /// Adds an attribute at its place in the order of Windows.
    pub(super) fn add_attribute(&self, inode: &mut Inode, attribute: Attribute) -> Result<()> {
        let new_kind = attribute.kind;
        let mut attributes = inode.attributes.iter();
        let index = attributes
            .position(|old| {
                old.kind > new_kind
                    || old.kind == new_kind
                        && self.compare_names(&old.name, &attribute.name).is_gt()
            })
            .unwrap_or(inode.attributes.len());
        inode.attributes.try_reserve(1)?;
        inode.attributes.insert(index, attribute);
        Ok(())
    }

    /// The bytes that the file needs in one record.
    fn single_size(inode: &Inode) -> usize {
        let attributes = inode.attributes.iter().map(Attribute::record_size);
        inode.header.len() + attributes.sum::<usize>() + END_MARKER
    }

    /// Whether all attributes fit into one record.
    pub(super) fn fits(&self, inode: &Inode) -> bool {
        Self::single_size(inode) <= self.record_size
    }

    /// Stores a file at the end of the operation.
    pub(super) fn store_inode<T: Disk>(&mut self, fs: &mut T, inode: &mut Inode) -> Result<()> {
        self.store_inode_as(fs, inode, Rank::Record)
    }

    pub(super) fn store_inode_as<T: Disk>(
        &mut self,
        fs: &mut T,
        inode: &mut Inode,
        rank: Rank,
    ) -> Result<()> {
        let names = u16::try_from(inode.of_kind(kind::FILE_NAME).count());
        let names = names.map_err(|_| NtfsError::TooManyLinks)?;
        put(&mut inode.header, 18, &names.to_le_bytes());
        let has_sparse_data = inode
            .value(kind::STANDARD_INFORMATION)
            .and_then(|value| u32_at(value, 32))
            .is_some_and(|flags| flags & NtfsFileAttributeFlags::SPARSE_FILE.bits() != 0);
        while !self.fits(inode) {
            // The largest value goes first.
            let movable = inode.attributes.iter_mut().filter(|attribute| {
                attribute.flags == 0
                    && can_leave_record(attribute.kind)
                    && attribute.value().is_some_and(|value| value.len() > 64)
            });
            let Some(attribute) = movable.max_by_key(|attribute| attribute.size()) else {
                return self.store_in_many(fs, inode, rank);
            };
            let is_sparse = has_sparse_data && attribute.is(kind::DATA, &[]);
            self.make_mapped(fs, attribute, is_sparse)?;
        }
        let mut body = Vec::new();
        for (index, attribute) in inode.attributes.iter().enumerate() {
            let part = attribute.whole();
            attribute.encode(&part, short(index), self.cluster_size, &mut body)?;
        }
        let record = self.build_record(&inode.header, &body, inode.attributes.len())?;
        self.stage.put_record(inode.number, record, rank)?;
        self.release_old(inode, Vec::new())?;
        self.release(&core::mem::take(&mut inode.list))
    }

    /// Gives a resident value clusters, and writes it there.
    pub(super) fn make_mapped<T: Disk>(
        &mut self,
        fs: &mut T,
        attribute: &mut Attribute,
        is_sparse: bool,
    ) -> Result<()> {
        let Body::Resident(value) = &attribute.body else {
            return Ok(());
        };
        let size = wide(value.len());
        let mut mapped = Mapped {
            runs: Runs::default(),
            size,
            initialized: size,
            unit: if is_sparse { self.sparse_unit() } else { 0 },
        };
        let count = size.div_ceil(self.cluster_size);
        let count = count.next_multiple_of(mapped.unit_clusters());
        self.allocate(fs, &mut mapped.runs, count)?;
        // Nothing uses these clusters before the end of the operation.
        mapped.runs.write(fs, self.cluster_size, 0, value)?;
        let rest = (mapped.runs.length() * self.cluster_size) - size;
        mapped.runs.clear(fs, self.cluster_size, size, rest)?;
        attribute.flags = if is_sparse { SPARSE } else { 0 };
        attribute.indexed = 0;
        attribute.body = Body::Mapped(mapped);
        Ok(())
    }

    /// Windows allocates a sparse stream in parts of 16 clusters, or of 64 KiB
    /// if the clusters are larger than 4 KiB.
    pub(super) fn sparse_unit(&self) -> u8 {
        let clusters = (64 * 1024 / self.cluster_size).clamp(1, 16);
        u8::try_from(clusters.trailing_zeros()).expect("the logarithm is at most 4")
    }

    fn build_record(&self, header: &[u8], body: &[u8], count: usize) -> Result<Vec<u8>> {
        let mut record = Vec::new();
        record.try_reserve_exact(self.record_size)?;
        record.extend_from_slice(header);
        append(&mut record, body)?;
        append(&mut record, &u32::MAX.to_le_bytes())?;
        append(&mut record, &[0; 4])?;
        let used = record.len();
        if used > self.record_size {
            return Err(NtfsError::DiskFull);
        }
        try_resize(&mut record, self.record_size)?;
        put(&mut record, 20, &short(header.len()).to_le_bytes());
        put(&mut record, 24, &long(used).to_le_bytes());
        put(&mut record, 40, &short(count).to_le_bytes());
        Ok(record)
    }

    /// Stores a file in its base record and in others.
    fn store_in_many<T: Disk>(&mut self, fs: &mut T, inode: &mut Inode, rank: Rank) -> Result<()> {
        if inode.number < FIRST_USER_RECORD && rank == Rank::Table {
            // The reader finds all records through the first one.
            return Err(NtfsError::DiskFull);
        }
        let plan = Plan::new(self, inode)?;

        // An extension that stays the same keeps its record.
        let old = core::mem::take(&mut inode.extensions);
        let mut unused = old;
        let mut extensions = Vec::new();
        extensions.try_reserve_exact(plan.bodies.len())?;
        for (body, count) in &plan.bodies {
            let same = unused
                .iter()
                .position(|extension| extension.body() == Some(body));
            let extension = if let Some(index) = same {
                unused.swap_remove(index)
            } else {
                self.write_extension(fs, inode.reference(), body, *count)?
            };
            extensions.push(extension);
        }

        let list = plan.list(inode, &extensions)?;
        if wide(list.len()) > MAX_LIST {
            return Err(NtfsError::DiskFull);
        }
        let mut list = Attribute::resident(kind::ATTRIBUTE_LIST, Vec::new(), list);
        let space = self.record_size - inode.header.len() - END_MARKER - plan.base_size;
        if list.record_size() > space && !self.has_same_list(fs, inode, &mut list)? {
            self.make_mapped(fs, &mut list, false)?;
        }

        let mut body = Vec::new();
        let mut is_listed = false;
        for (index, attribute) in inode.attributes.iter().enumerate() {
            if !is_listed && attribute.kind > kind::ATTRIBUTE_LIST {
                list.encode(&list.whole(), 0, self.cluster_size, &mut body)?;
                is_listed = true;
            }
            let Some(piece) = plan
                .pieces
                .iter()
                .find(|piece| piece.attribute == index && piece.extension.is_none())
            else {
                continue;
            };
            attribute.encode(&piece.part, piece.instance, self.cluster_size, &mut body)?;
        }
        if !is_listed {
            list.encode(&list.whole(), 0, self.cluster_size, &mut body)?;
        }
        let record = self.build_record(&inode.header, &body, inode.attributes.len() + 1)?;
        self.stage.put_record(inode.number, record, rank)?;
        self.release_old(inode, unused)?;
        inode.extensions = extensions;
        let new_list = match list.body {
            Body::Mapped(mapped) => mapped.runs,
            Body::Resident(_) => Runs::default(),
        };
        self.release(&core::mem::replace(&mut inode.list, new_list))
    }

    /// Uses the clusters of the old attribute list again, if they have the same
    /// content. So a new time of a file needs no space.
    fn has_same_list<T: Read + Seek>(
        &self,
        fs: &mut T,
        inode: &mut Inode,
        list: &mut Attribute,
    ) -> Result<bool> {
        let Body::Resident(value) = &list.body else {
            return Ok(false);
        };
        let size = wide(value.len());
        if size.div_ceil(self.cluster_size) != inode.list.length() {
            return Ok(false);
        }
        let mut old = fsmnt_parser_core::memory::try_zeroed(value.len())?;
        inode.list.read(fs, self.cluster_size, 0, &mut old)?;
        if old != *value {
            return Ok(false);
        }
        list.body = Body::Mapped(Mapped {
            runs: core::mem::take(&mut inode.list),
            size,
            initialized: size,
            unit: 0,
        });
        Ok(true)
    }

    fn write_extension<T: Disk>(
        &mut self,
        fs: &mut T,
        base: u64,
        body: &[u8],
        count: u16,
    ) -> Result<Extension> {
        let (number, mut header) = self.allocate_record(fs)?;
        put(&mut header, 32, &base.to_le_bytes());
        let data = self.build_record(&header, body, usize::from(count))?;
        self.stage
            .put_record(number, try_to_vec(&data)?, Rank::New)?;
        Ok(Extension { number, data })
    }

    /// Frees the records of `inode` that it does not use now.
    fn release_old(&mut self, inode: &mut Inode, unused: Vec<Extension>) -> Result<()> {
        for extension in unused
            .into_iter()
            .chain(core::mem::take(&mut inode.extensions))
        {
            self.free_record(extension.number, extension.data)?;
        }
        Ok(())
    }

    /// Frees the records of a file. The clusters of its attributes stay.
    pub(super) fn free_inode<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        inode: &mut Inode,
    ) -> Result<()> {
        let data = self.read_record(fs, inode.number)?;
        self.free_record(inode.number, data)?;
        self.release_old(inode, Vec::new())?;
        self.release(&core::mem::take(&mut inode.list))
    }

    /// Removes an attribute of a file, if it is there, and frees its clusters. The caller
    /// stores the file.
    pub(super) fn remove_attribute(
        &mut self,
        inode: &mut Inode,
        kind: u32,
        name: &[u8],
    ) -> Result<()> {
        if let Some(attribute) = inode.remove(kind, name) {
            let mut removed = Inode::new(inode.number, Vec::new());
            try_push(&mut removed.attributes, attribute)?;
            self.free_attributes(&removed)?;
        }
        Ok(())
    }

    /// Frees the clusters of all attributes.
    pub(super) fn free_attributes(&mut self, inode: &Inode) -> Result<()> {
        for attribute in &inode.attributes {
            if let Body::Mapped(mapped) = &attribute.body {
                self.release(&mapped.runs)?;
            }
        }
        Ok(())
    }
}

/// Returns the type, the first cluster, the place, and the length of an entry.
fn list_entry(bytes: &[u8]) -> Option<(u32, u64, ListPlace, usize)> {
    let length = offset16(bytes, 4).filter(|length| (LIST_ENTRY..=bytes.len()).contains(length))?;
    let place = (record_number(u64_at(bytes, 16)?), u16_at(bytes, 24)?);
    Some((u32_at(bytes, 0)?, u64_at(bytes, 8)?, place, length))
}

impl Extension {
    fn body(&self) -> Option<&[u8]> {
        // The end marker is not a part of the attributes.
        let end = offset32(&self.data, 24)?.checked_sub(END_MARKER)?;
        self.data.get(offset16(&self.data, 20)?..end)
    }

    fn reference(&self) -> u64 {
        self.number | u64::from(u16_at(&self.data, 16).unwrap_or(0)) << 48
    }
}

/// A part of an attribute and its record.
struct Piece {
    attribute: usize,
    part: Part,
    /// `None` is the base record.
    extension: Option<usize>,
    instance: u16,
}

/// The places of all attributes of a file with many records.
struct Plan {
    /// Sorted as the attributes, and then by the first cluster.
    pieces: Vec<Piece>,
    /// The attributes of each extension, and their number.
    bodies: Vec<(Vec<u8>, u16)>,
    /// The bytes of the attributes in the base record.
    base_size: usize,
}

impl Plan {
    fn new(volume: &Volume, inode: &Inode) -> Result<Self> {
        let header = if volume.has_record_numbers { 48 } else { 42 };
        let header = (header + 2 * (1 + volume.record_size / 512)).next_multiple_of(8);
        let capacity = volume.record_size - header - END_MARKER;
        let base_capacity = volume.record_size - inode.header.len() - END_MARKER;

        let mut plan = Self {
            pieces: Vec::new(),
            bodies: Vec::new(),
            base_size: 0,
        };
        // The base record needs the first kind. The other two are useful there.
        for kind in [
            kind::STANDARD_INFORMATION,
            kind::INDEX_ROOT,
            kind::FILE_NAME,
        ] {
            for (index, attribute) in inode.attributes.iter().enumerate() {
                let size = attribute.record_size();
                let end = plan.base_size + size + LIST_RESERVE;
                if attribute.kind == kind
                    && (kind == kind::STANDARD_INFORMATION || end <= base_capacity)
                {
                    plan.base_size += size;
                    let piece = Piece {
                        attribute: index,
                        part: attribute.whole(),
                        extension: None,
                        instance: short(index + 1),
                    };
                    try_push(&mut plan.pieces, piece)?;
                }
            }
        }
        for (index, attribute) in inode.attributes.iter().enumerate() {
            let in_base = |piece: &Piece| piece.attribute == index && piece.extension.is_none();
            if !plan.pieces.iter().any(in_base) {
                plan.add(volume, index, attribute, capacity)?;
            }
        }
        plan.pieces
            .sort_unstable_by_key(|piece| (piece.attribute, piece.part.lowest));
        Ok(plan)
    }

    /// Puts an attribute into the extensions.
    fn add(
        &mut self,
        volume: &Volume,
        index: usize,
        attribute: &Attribute,
        capacity: usize,
    ) -> Result<()> {
        let whole = attribute.whole();
        let size = attribute.record_size();
        let mut next = Part {
            runs: 0..0,
            lowest: 0,
        };
        loop {
            let space = self
                .bodies
                .last()
                .map_or(0, |(body, _)| capacity - body.len());
            let is_rest = next.runs.start == 0;
            let part = if is_rest && size <= space {
                Some(whole.clone())
            } else if is_rest && size <= capacity {
                None
            } else {
                // A short part would only make the list longer.
                attribute
                    .part_that_fits(next.runs.start, next.lowest, space)
                    .filter(|part| space > capacity / 2 || part.runs.end == whole.runs.end)
            };
            let Some(part) = part else {
                if space == capacity {
                    return Err(NtfsError::NotWritable {
                        reason: "an attribute is too large for a file record",
                    });
                }
                try_push(&mut self.bodies, (Vec::new(), 0))?;
                continue;
            };
            let extension = self.bodies.len() - 1;
            let (body, count) = &mut self.bodies[extension];
            attribute.encode(&part, *count, volume.cluster_size, body)?;
            let piece = Piece {
                attribute: index,
                part: part.clone(),
                extension: Some(extension),
                instance: *count,
            };
            *count += 1;
            try_push(&mut self.pieces, piece)?;
            if part.runs.end == whole.runs.end {
                return Ok(());
            }
            next = Part {
                runs: part.runs.end..part.runs.end,
                lowest: part.lowest + attribute.part_length(&part),
            };
        }
    }

    /// The content of the attribute list.
    fn list(&self, inode: &Inode, extensions: &[Extension]) -> Result<Vec<u8>> {
        let mut list = Vec::new();
        for piece in &self.pieces {
            let attribute = &inode.attributes[piece.attribute];
            let start = list.len();
            let length = (LIST_ENTRY + attribute.name.len()).next_multiple_of(8);
            try_resize(&mut list, start + length)?;
            let entry = &mut list[start..];
            let reference = piece
                .extension
                .map_or(inode.reference(), |index| extensions[index].reference());
            put(entry, 0, &attribute.kind.to_le_bytes());
            put(entry, 4, &short(length).to_le_bytes());
            entry[6] =
                u8::try_from(attribute.name.len() / 2).map_err(|_| NtfsError::InvalidName)?;
            entry[7] = 26;
            put(entry, 8, &piece.part.lowest.to_le_bytes());
            put(entry, 16, &reference.to_le_bytes());
            put(entry, 24, &piece.instance.to_le_bytes());
            put(entry, LIST_ENTRY, &attribute.name);
        }
        Ok(list)
    }
}
