//! A checker for NTFS volumes, which reads their structures without the library.
//!
//! It compares all that the volume stores two times: the bitmaps and the data
//! runs, the directories and the names in the file records, `$MFT` and
//! `$MFTMirr`, and the indexes of `$Secure` and `$Extend`.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

type Runs = Vec<(Option<u64>, u64)>;

fn u16_at(bytes: &[u8], at: usize) -> usize {
    usize::from(u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()))
}

fn u32_at(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

fn index(value: u64) -> usize {
    usize::try_from(value).unwrap()
}

#[derive(Clone, Debug)]
struct Attribute {
    kind: usize,
    name: Vec<u8>,
    flags: usize,
    instance: usize,
    /// `None` is a value outside the record.
    value: Option<Vec<u8>>,
    lowest: u64,
    runs: Runs,
    allocated: u64,
    size: u64,
    valid: u64,
    stored: u64,
}

/// A file with the attributes of all its records.
#[derive(Debug)]
struct File {
    reference: u64,
    flags: usize,
    links: usize,
    attributes: Vec<Attribute>,
}

impl File {
    fn find(&self, kind: usize, name: &str) -> Option<&Attribute> {
        let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut attributes = self.attributes.iter();
        attributes.find(|attribute| attribute.kind == kind && attribute.name == name)
    }
}

/// Checks an NTFS volume in memory, and keeps what it found.
pub struct Checker<'i> {
    image: &'i [u8],
    cluster: u64,
    record: usize,
    clusters: u64,
    upcase: Vec<u16>,
    files: BTreeMap<u64, File>,
    /// The user of each cluster.
    owners: BTreeMap<u64, (u64, u64)>,
    /// What is wrong, one text for each problem.
    pub problems: Vec<String>,
    /// Clusters and records in use that no file leads to.
    pub lost: Vec<String>,
}

impl std::fmt::Debug for Checker<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Checker")
            .field("problems", &self.problems)
            .field("lost", &self.lost)
            .finish_non_exhaustive()
    }
}

/// Takes the update sequence out of a record.
fn unprotect(record: &mut [u8], signature: &[u8]) -> Result<(), String> {
    if !record.starts_with(signature) {
        return Err("has no signature".into());
    }
    let (start, count) = (u16_at(record, 4), u16_at(record, 6));
    if count != record.len() / 512 + 1 {
        return Err("has a wrong update sequence".into());
    }
    for sector in 1..count {
        let end = sector * 512 - 2;
        if record[end..end + 2] != record[start..start + 2] {
            return Err("is torn".into());
        }
        let at = start + 2 * sector;
        record.copy_within(at..at + 2, end);
    }
    Ok(())
}

fn decode(mut pairs: &[u8]) -> Runs {
    let signed = |bytes: &[u8]| {
        let fill = if bytes.last().is_some_and(|last| last & 0x80 != 0) {
            0xFF
        } else {
            0
        };
        let mut value = [fill; 8];
        value[..bytes.len()].copy_from_slice(bytes);
        i64::from_le_bytes(value)
    };
    let (mut runs, mut lcn) = (Vec::new(), 0);
    while pairs[0] != 0 {
        let (length, distance) = (usize::from(pairs[0] & 15), usize::from(pairs[0] >> 4));
        let count = signed(&pairs[1..=length]).cast_unsigned();
        let place = (distance > 0).then(|| {
            lcn += signed(&pairs[1 + length..1 + length + distance]);
            lcn.cast_unsigned()
        });
        runs.push((place, count));
        pairs = &pairs[1 + length + distance..];
    }
    runs
}

fn attributes(record: &[u8]) -> Result<Vec<Attribute>, String> {
    let (mut at, used) = (u16_at(record, 20), u32_at(record, 24));
    let mut result = Vec::<Attribute>::new();
    if used > record.len() || !used.is_multiple_of(8) || u32_at(record, 28) != record.len() {
        return Err("has a wrong size".into());
    }
    while u32_at(record, at) != 0xFFFF_FFFF {
        let bytes = &record[at..at + u32_at(record, at + 4)];
        at += bytes.len();
        if at >= used || bytes.len() % 8 != 0 {
            return Err("has an attribute after its end".into());
        }
        let name = u16_at(bytes, 10);
        let name = bytes[name..name + 2 * usize::from(bytes[9])].to_vec();
        let mut attribute = Attribute {
            kind: u32_at(bytes, 0),
            name,
            flags: u16_at(bytes, 12),
            instance: u16_at(bytes, 14),
            value: None,
            lowest: 0,
            runs: Vec::new(),
            allocated: 0,
            size: 0,
            valid: 0,
            stored: 0,
        };
        if bytes[8] == 0 {
            let start = u16_at(bytes, 20);
            attribute.value = Some(bytes[start..start + u32_at(bytes, 16)].to_vec());
        } else {
            attribute.lowest = u64_at(bytes, 16);
            attribute.runs = decode(&bytes[u16_at(bytes, 32)..]);
            let count: u64 = attribute.runs.iter().map(|run| run.1).sum();
            if (attribute.lowest + count).wrapping_sub(1) != u64_at(bytes, 24) {
                return Err("has a wrong last cluster".into());
            }
            if attribute.lowest == 0 {
                attribute.allocated = u64_at(bytes, 40);
                attribute.size = u64_at(bytes, 48);
                attribute.valid = u64_at(bytes, 56);
                if attribute.flags & 0x8001 != 0 {
                    attribute.stored = u64_at(bytes, 64);
                }
            }
        }
        result.push(attribute);
    }
    if at + 8 != used {
        return Err("has a wrong end".into());
    }
    let instances: BTreeSet<_> = result.iter().map(|attribute| attribute.instance).collect();
    let next = u16_at(record, 40);
    if instances.len() != result.len() || instances.last().is_some_and(|last| *last >= next) {
        return Err("has a wrong instance".into());
    }
    Ok(result)
}

impl<'i> Checker<'i> {
    /// Checks the whole volume.
    ///
    /// # Panics
    ///
    /// Panics if the volume is too damaged to read, such as without a `$MFT`.
    #[must_use]
    pub fn run(image: &'i [u8]) -> Self {
        let per_cluster = match image[13] {
            count @ 0..=128 => u64::from(count),
            exponent => 1 << exponent.wrapping_neg(),
        };
        let sector = u16_at(image, 11) as u64;
        let record = match image[64].cast_signed() {
            count @ 1.. => u64::from(count.unsigned_abs()) * per_cluster * sector,
            exponent => 1 << exponent.unsigned_abs(),
        };
        let mut checker = Self {
            image,
            cluster: per_cluster * sector,
            record: index(record),
            clusters: u64_at(image, 40) / per_cluster,
            upcase: Vec::new(),
            files: BTreeMap::new(),
            owners: BTreeMap::new(),
            problems: Vec::new(),
            lost: Vec::new(),
        };
        checker.check();
        checker
    }

    fn problem(&mut self, text: String) {
        self.problems.push(text);
    }

    fn read(&self, runs: &Runs, offset: u64, length: usize) -> Vec<u8> {
        let mut result = Vec::with_capacity(length);
        let mut start = 0;
        for (lcn, count) in runs {
            let end = start + count * self.cluster;
            let at = offset + result.len() as u64;
            if at >= start && at < end && result.len() < length {
                let part = (length - result.len()).min(index(end - at));
                match lcn {
                    Some(lcn) => {
                        let place = index(lcn * self.cluster + (at - start));
                        result.extend_from_slice(&self.image[place..place + part]);
                    }
                    None => result.resize(result.len() + part, 0),
                }
            }
            start = end;
        }
        result
    }

    fn value(&self, attribute: &Attribute) -> Vec<u8> {
        attribute.value.clone().unwrap_or_else(|| {
            let mut value = self.read(&attribute.runs, 0, index(attribute.valid));
            value.resize(index(attribute.size), 0);
            value
        })
    }

    fn check(&mut self) {
        let start = index(u64_at(self.image, 48) * self.cluster);
        let mut first = self.image[start..start + self.record].to_vec();
        unprotect(&mut first, b"FILE").expect("the first record");
        let table = attributes(&first).expect("the attributes of $MFT");
        let data = table
            .iter()
            .find(|attribute| attribute.kind == 0x80)
            .unwrap();
        let bitmap = table
            .iter()
            .find(|attribute| attribute.kind == 0xB0)
            .unwrap();
        let bitmap = self.value(bitmap);
        let count = data.size / self.record as u64;
        let mut records = BTreeMap::new();
        for number in 0..count {
            let mut record = self.read(&data.runs, number * self.record as u64, self.record);
            let is_used = bitmap[index(number / 8)] >> (number % 8) & 1 == 1;
            if !record.starts_with(b"FILE") && !is_used {
                continue;
            }
            if let Err(error) = unprotect(&mut record, b"FILE") {
                self.problem(format!("record {number} {error}"));
                continue;
            }
            let in_use = u16_at(&record, 22) & 1 == 1;
            if in_use && !is_used {
                self.problem(format!("record {number} is in use, but its bit is free"));
            }
            // mkntfs marks the reserved records, which have no name.
            if is_used && !in_use && number >= 24 {
                self.lost.push(format!("record {number}"));
            }
            if in_use {
                records.insert(number, record);
            }
        }
        self.load_files(&records);
        let upcase = self.value(self.files[&10].find(0x80, "").unwrap());
        self.upcase = upcase
            .as_chunks::<2>()
            .0
            .iter()
            .map(|unit| u16::from_le_bytes(*unit))
            .collect();
        self.check_mirror();
        self.check_attributes();
        self.check_bitmap();
        self.check_names();
        self.check_services();
    }

    fn load_files(&mut self, records: &BTreeMap<u64, Vec<u8>>) {
        let mut listed = BTreeSet::new();
        for (number, record) in records {
            if u64_at(record, 32) != 0 {
                continue;
            }
            let reference = number | (u16_at(record, 16) as u64) << 48;
            let own = match attributes(record) {
                Ok(own) => own,
                Err(error) => {
                    self.problem(format!("record {number} {error}"));
                    continue;
                }
            };
            let mut file = File {
                reference,
                flags: u16_at(record, 22),
                links: u16_at(record, 18),
                attributes: Vec::new(),
            };
            let Some(list) = own.iter().find(|attribute| attribute.kind == 0x20) else {
                file.attributes = own;
                self.files.insert(*number, file);
                continue;
            };
            let own_list = list.clone();
            let list = { self.value(list) };
            let mut at = 0;
            let mut named = BTreeSet::new();
            while at < list.len() {
                let entry = &list[at..at + u16_at(&list, at + 4)];
                at += entry.len();
                let place = u64_at(entry, 16);
                let source = place & 0xFFFF_FFFF_FFFF;
                let Some(other) = records.get(&source) else {
                    self.problem(format!("file {number} lists the free record {source}"));
                    continue;
                };
                let base = u64_at(other, 32);
                let expected = if source == *number { 0 } else { reference };
                if base != expected || u16_at(other, 16) as u64 != place >> 48 {
                    self.problem(format!(
                        "file {number} lists the record {source} of another"
                    ));
                    continue;
                }
                listed.insert(source);
                let instance = u16_at(entry, 24);
                named.insert((source, instance));
                let found = attributes(other)
                    .unwrap_or_default()
                    .into_iter()
                    .find(|attribute| {
                        attribute.instance == instance
                            && attribute.kind == u32_at(entry, 0)
                            && attribute.lowest == u64_at(entry, 8)
                    });
                let Some(found) = found else {
                    self.problem(format!("file {number} lists an absent attribute"));
                    continue;
                };
                if found.lowest == 0 {
                    file.attributes.push(found);
                } else if let Some(last) = file.attributes.last_mut() {
                    let end: u64 = last.runs.iter().map(|run| run.1).sum();
                    if end != found.lowest || (last.kind, &last.name) != (found.kind, &found.name) {
                        self.problem(format!("file {number} has a gap in its data runs"));
                    }
                    last.runs.extend(found.runs);
                }
            }
            for (source, other) in records {
                if *source == *number || u64_at(other, 32) == reference {
                    for attribute in attributes(other).unwrap_or_default() {
                        if attribute.kind != 0x20
                            && listed.contains(source)
                            && !named.contains(&(*source, attribute.instance))
                        {
                            self.problem(format!("file {number} does not list an attribute"));
                        }
                    }
                }
            }
            let place = file
                .attributes
                .iter()
                .position(|attribute| attribute.kind > 0x20);
            file.attributes.insert(place.unwrap_or(0), own_list);
            self.files.insert(*number, file);
        }
        for (number, record) in records {
            if u64_at(record, 32) != 0 && !listed.contains(number) {
                self.lost.push(format!("extension {number}"));
            }
        }
    }

    fn check_mirror(&mut self) {
        let data = self.files[&0].find(0x80, "").unwrap().clone();
        let mirror = self.files[&1].find(0x80, "").unwrap().clone();
        let length = index(mirror.size);
        if self.read(&data.runs, 0, length) != self.read(&mirror.runs, 0, length) {
            self.problem("$MFTMirr is different".into());
        }
    }

    fn compare(&self, left: &[u8], right: &[u8]) -> Ordering {
        let units = |name: &[u8]| -> Vec<u16> {
            let units = name.as_chunks::<2>().0.iter();
            units.map(|unit| u16::from_le_bytes(*unit)).collect()
        };
        let (left, right) = (units(left), units(right));
        let upper = |units: &[u16]| -> Vec<u16> {
            units
                .iter()
                .map(|unit| self.upcase[usize::from(*unit)])
                .collect()
        };
        upper(&left).cmp(&upper(&right)).then(left.cmp(&right))
    }

    fn check_attributes(&mut self) {
        let mut problems = Vec::new();
        for (number, file) in &self.files {
            for pair in file.attributes.windows(2) {
                let order = pair[0].kind.cmp(&pair[1].kind);
                let order = order.then_with(|| self.compare(&pair[0].name, &pair[1].name));
                if order.is_gt() || order.is_eq() && pair[0].kind != 0x30 {
                    problems.push(format!("file {number} has attributes in a wrong order"));
                }
            }
            let names = file
                .attributes
                .iter()
                .filter(|attribute| attribute.kind == 0x30)
                .count();
            if names != file.links {
                problems.push(format!(
                    "file {number} has {names} names and {} links",
                    file.links
                ));
            }
            for attribute in &file.attributes {
                if attribute.value.is_some() {
                    continue;
                }
                let what = format!("file {number}, attribute {:#x}", attribute.kind);
                let count: u64 = attribute.runs.iter().map(|run| run.1).sum();
                let stored: u64 = attribute
                    .runs
                    .iter()
                    .filter(|run| run.0.is_some())
                    .map(|run| run.1)
                    .sum();
                if attribute.allocated != count * self.cluster
                    || attribute.size > attribute.allocated
                    || attribute.valid > attribute.size
                {
                    problems.push(format!("{what} has wrong sizes"));
                }
                if attribute.flags & 0x8001 != 0 {
                    if attribute.stored != stored * self.cluster {
                        problems.push(format!("{what} has a wrong stored size"));
                    }
                } else if stored != count && *number != 8 {
                    problems.push(format!("{what} has a hole, but is not sparse"));
                }
                let mut vcn = 0;
                for (lcn, length) in &attribute.runs {
                    for offset in 0..*length {
                        let Some(lcn) = lcn.map(|lcn| lcn + offset) else {
                            continue;
                        };
                        if lcn >= self.clusters {
                            problems.push(format!("{what} is outside the volume"));
                        } else if let Some(old) = self.owners.insert(lcn, (*number, vcn + offset)) {
                            problems.push(format!("{what} shares the cluster {lcn} with {old:?}"));
                        }
                    }
                    vcn += length;
                }
            }
        }
        self.problems.append(&mut problems);
    }

    fn check_bitmap(&mut self) {
        let bitmap = self.value(self.files[&6].find(0x80, "").unwrap());
        for lcn in 0..self.clusters {
            let is_used = bitmap[index(lcn / 8)] >> (lcn % 8) & 1 == 1;
            match (is_used, self.owners.contains_key(&lcn)) {
                (true, false) => self.lost.push(format!("cluster {lcn}")),
                (false, true) => {
                    self.problem(format!("the cluster {lcn} has a user, but is free"));
                }
                _ => {}
            }
        }
    }

    /// Returns the entries of an index in their order.
    fn entries(&mut self, number: u64, name: &str) -> Vec<Vec<u8>> {
        let file = &self.files[&number];
        let root = file.find(0x90, name).and_then(|root| root.value.clone());
        let allocation = file.find(0xA0, name).cloned();
        let bitmap = file
            .find(0xB0, name)
            .cloned()
            .map(|bitmap| self.value(&bitmap));
        let Some(root) = root else {
            self.problem(format!("file {number} has no index {name}"));
            return Vec::new();
        };
        let size = u32_at(&root, 8);
        let unit = if self.cluster > size as u64 {
            512
        } else {
            self.cluster
        };
        let mut walk = Walk {
            result: Vec::new(),
            blocks: BTreeSet::new(),
            depths: BTreeSet::new(),
            problems: Vec::new(),
        };
        self.walk(&mut walk, &root[16..], (allocation.as_ref(), size, unit), 0);
        let what = format!("the index {name} of {number}");
        for problem in &walk.problems {
            self.problem(format!("{what} {problem}"));
        }
        if walk.depths.len() > 1 {
            self.problem(format!("{what} has leaves at different depths"));
        }
        let used = bitmap.iter().flatten().enumerate();
        let used: BTreeSet<u64> = used
            .flat_map(|(byte, bits)| {
                (0..8)
                    .filter(move |bit| bits >> bit & 1 == 1)
                    .map(move |bit| 8 * byte as u64 + bit)
            })
            .collect();
        if used != walk.blocks {
            self.problem(format!("{what} uses {:?}, but marks {used:?}", walk.blocks));
        }
        walk.result
    }

    fn walk(
        &self,
        walk: &mut Walk,
        node: &[u8],
        source: (Option<&Attribute>, usize, u64),
        depth: usize,
    ) {
        let (start, end) = (u32_at(node, 0), u32_at(node, 4));
        if end > u32_at(node, 8) || u32_at(node, 8) > node.len() {
            walk.problems.push("has a node with a wrong size".into());
            return;
        }
        let has_children = node[12] & 1 == 1;
        let mut at = start;
        let mut count = 0;
        loop {
            let entry = &node[at..at + u16_at(node, at + 8)];
            at += entry.len();
            let flags = u16_at(entry, 12);
            if (flags & 1 == 1) != has_children {
                walk.problems
                    .push("has a node with and without children".into());
                return;
            }
            if has_children {
                let block = u64_at(entry, entry.len() - 8);
                let (Some(allocation), size, unit) = source else {
                    walk.problems.push("has no blocks".into());
                    return;
                };
                let mut bytes = self.read(&allocation.runs, block * unit, size);
                if bytes.len() != size || (block + 1) * unit > allocation.valid {
                    walk.problems.push(format!("has no block {block}"));
                } else if let Err(error) = unprotect(&mut bytes, b"INDX") {
                    walk.problems
                        .push(format!("has a block {block} that {error}"));
                } else if !walk.blocks.insert(block * unit / size as u64) || depth > 20 {
                    walk.problems.push("has a loop".into());
                } else {
                    self.walk(walk, &bytes[24..], source, depth + 1);
                }
            } else if count == 0 {
                walk.depths.insert(depth);
            }
            if flags & 2 == 2 {
                break;
            }
            count += 1;
            walk.result.push(entry.to_vec());
        }
        if count == 0 && depth > 0 {
            walk.problems.push("has an empty node".into());
        }
        if at != end {
            walk.problems.push("has a node with a wrong end".into());
        }
    }

    fn check_names(&mut self) {
        let directories: Vec<u64> = self
            .files
            .iter()
            .filter(|(_, file)| file.flags & 2 != 0)
            .map(|(number, _)| *number)
            .collect();
        let mut found = BTreeSet::new();
        for number in directories {
            let entries = self.entries(number, "$I30");
            let parent = self.files[&number].reference;
            let name = |entry: &[u8]| entry[82..82 + 2 * usize::from(entry[80])].to_vec();
            for pair in entries.windows(2) {
                if self.compare(&name(&pair[0]), &name(&pair[1])).is_ge() {
                    self.problem(format!("the directory {number} has a wrong order"));
                }
            }
            for entry in entries {
                let key = &entry[16..16 + u16_at(&entry, 10)];
                let reference = u64_at(&entry, 0);
                let text = name(&entry);
                if u64_at(key, 0) != parent {
                    self.problem(format!("the directory {number} has an entry of another"));
                }
                let file = self.files.get(&(reference & 0xFFFF_FFFF_FFFF));
                let Some(file) = file.filter(|file| file.reference == reference) else {
                    self.problem(format!(
                        "the directory {number} has an entry without a file"
                    ));
                    continue;
                };
                found.insert((reference, parent, text, key[65]));
                let information = self.information(file);
                // mkntfs does not store the sizes of all system files.
                if reference & 0xFFFF_FFFF_FFFF >= 24 && key[8..64] != information {
                    self.problem(format!(
                        "the entry of {} is old:\n{:02x?}\n{information:02x?}",
                        reference & 0xFFFF_FFFF_FFFF,
                        &key[8..64]
                    ));
                }
            }
        }
        let mut names = BTreeSet::new();
        for file in self.files.values() {
            for attribute in file
                .attributes
                .iter()
                .filter(|attribute| attribute.kind == 0x30)
            {
                let key = attribute.value.clone().unwrap();
                let name = key[66..66 + 2 * usize::from(key[64])].to_vec();
                names.insert((file.reference, u64_at(&key, 0), name, key[65]));
            }
        }
        let text = |name: &[u8]| {
            let units = name.as_chunks::<2>().0.iter();
            let units: Vec<u16> = units.map(|unit| u16::from_le_bytes(*unit)).collect();
            String::from_utf16_lossy(&units)
        };
        for (reference, _, name, _) in names.difference(&found) {
            let number = reference & 0xFFFF_FFFF_FFFF;
            self.problem(format!(
                "no directory has the name {} of {number}",
                text(name)
            ));
        }
        for (reference, _, name, _) in found.difference(&names) {
            let number = reference & 0xFFFF_FFFF_FFFF;
            self.problem(format!(
                "the file {number} does not have the name {}",
                text(name)
            ));
        }
    }

    /// What the entries in the directories repeat about a file.
    fn information(&self, file: &File) -> Vec<u8> {
        let mut result = vec![0; 56];
        let standard = file.find(0x10, "").unwrap().value.clone().unwrap();
        result[..32].copy_from_slice(&standard[..32]);
        if file.flags & 2 == 0
            && let Some(data) = file.find(0x80, "")
        {
            let (allocated, size) = match &data.value {
                Some(value) => (value.len().next_multiple_of(8) as u64, value.len() as u64),
                None if data.flags & 0x8001 != 0 => (data.stored, data.size),
                None => (data.allocated, data.size),
            };
            result[32..40].copy_from_slice(&allocated.to_le_bytes());
            result[40..48].copy_from_slice(&size.to_le_bytes());
        }
        result[48..52].copy_from_slice(&standard[32..36]);
        if file.flags & 2 != 0 {
            result[51] |= 0x10;
        }
        if file.flags & 8 != 0 {
            result[51] |= 0x20;
        }
        if let Some(point) = file.find(0xC0, "") {
            result[52..56].copy_from_slice(&self.value(point)[..4]);
        } else if let Some(size) = file.find(0xD0, "") {
            result[52..54].copy_from_slice(&size.value.as_ref().unwrap()[..2]);
        }
        result
    }

    fn check_services(&mut self) {
        let by_id = self.entries(9, "$SII");
        let by_hash = self.entries(9, "$SDH");
        let stream = self.value(self.files[&9].find(0x80, "$SDS").unwrap());
        let key = |entry: &Vec<u8>, count: usize| -> Vec<usize> {
            (0..count).map(|at| u32_at(entry, 16 + 4 * at)).collect()
        };
        if !by_id.is_sorted_by(|a, b| key(a, 1) < key(b, 1))
            || !by_hash.is_sorted_by(|a, b| key(a, 2) < key(b, 2))
        {
            self.problem("$Secure has a wrong order".into());
        }
        let mut ids = BTreeSet::new();
        for entry in &by_id {
            let data = &entry[u16_at(entry, 0)..][..20];
            let (offset, length) = (index(u64_at(data, 8)), u32_at(data, 16));
            let stored = &stream[offset..offset + length];
            let hash = stored[20..]
                .as_chunks::<4>()
                .0
                .iter()
                .fold(0_u32, |hash, word| {
                    hash.rotate_left(3).wrapping_add(u32::from_le_bytes(*word))
                });
            if stored[..20] != *data
                || stream[offset + 0x40000..][..length] != *stored
                || hash as usize != u32_at(data, 0)
                || u32_at(data, 4) != u32_at(entry, 16)
            {
                self.problem("$Secure has a damaged descriptor".into());
            }
            ids.insert((u32_at(data, 0), u32_at(data, 4)));
        }
        let hashes: BTreeSet<_> = by_hash
            .iter()
            .map(|entry| (u32_at(entry, 16), u32_at(entry, 20)))
            .collect();
        if hashes != ids {
            self.problem("the indexes of $Secure are different".into());
        }
        let used: Vec<(u64, usize)> = self
            .files
            .iter()
            .filter_map(|(number, file)| {
                let value = file.find(0x10, "")?.value.as_ref()?;
                (value.len() >= 72).then(|| (*number, u32_at(value, 52)))
            })
            .collect();
        for (number, id) in used {
            if id != 0 && !ids.iter().any(|(_, known)| *known == id) {
                self.problem(format!("file {number} has an unknown descriptor"));
            }
        }

        let extend = self.entries(11, "$I30");
        self.check_object_ids(&extend);
        let named = |name: &str| -> Option<u64> {
            let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            let found = extend.iter().find(|entry| entry[82..].starts_with(&name))?;
            Some(u64_at(found, 0) & 0xFFFF_FFFF_FFFF)
        };
        if let Some(number) = named("$Reparse") {
            let entries = self.entries(number, "$R");
            let listed: BTreeSet<_> = entries
                .iter()
                .map(|entry| (u32_at(entry, 16), u64_at(entry, 20)))
                .collect();
            let real: BTreeSet<_> = self
                .files
                .values()
                .filter_map(|file| {
                    let point = file.find(0xC0, "")?;
                    Some((u32_at(&self.value(point), 0), file.reference))
                })
                .collect();
            if listed != real {
                self.problem(format!(
                    "$Reparse lists {listed:x?}, but there are {real:x?}"
                ));
            }
        }
    }
}

impl Checker<'_> {
    /// Compares `$Extend/$ObjId` with the files.
    fn check_object_ids(&mut self, extend: &[Vec<u8>]) {
        let name: Vec<u8> = "$ObjId".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let Some(index) = extend.iter().find(|entry| entry[82..].starts_with(&name)) else {
            return;
        };
        let entries = self.entries(u64_at(index, 0) & 0xFFFF_FFFF_FFFF, "$O");
        let listed: BTreeSet<(Vec<u8>, u64)> = entries
            .iter()
            .map(|entry| (entry[16..32].to_vec(), u64_at(entry, u16_at(entry, 0))))
            .collect();
        let files = self.files.values();
        let real: BTreeSet<_> = files
            // mkntfs gives the volume an identifier without an entry.
            .filter(|file| file.reference & 0xFFFF_FFFF_FFFF >= 24)
            .filter_map(|file| {
                let id = file.find(0x40, "")?.value.as_ref()?;
                Some((id[..16].to_vec(), file.reference))
            })
            .collect();
        if listed != real {
            self.problem(format!("$ObjId lists {listed:x?}, but there are {real:x?}"));
        }
    }

    /// The content of each stream of a user, by the reference to its file and by the
    /// UTF-16LE bytes of its name.
    ///
    /// # Panics
    ///
    /// Panics if a data run leaves the volume.
    #[must_use]
    pub fn streams(&self) -> BTreeMap<(u64, String), Vec<u8>> {
        let mut result = BTreeMap::new();
        for file in self
            .files
            .values()
            .filter(|file| file.reference & 0xFFFF_FFFF >= 24)
        {
            for data in file
                .attributes
                .iter()
                .filter(|attribute| attribute.kind == 0x80)
            {
                let name = String::from_utf8_lossy(&data.name).into_owned();
                if data.size < 1 << 30 {
                    result.insert((file.reference, name), self.value(data));
                }
            }
        }
        result
    }

    /// The places of the clusters of the file with the name `path`, in bytes.
    ///
    /// # Panics
    ///
    /// Panics if no file has the name.
    #[must_use]
    pub fn places(&self, path: &str) -> Vec<std::ops::Range<u64>> {
        let name: Vec<u8> = path.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let has_name = |file: &&File| {
            file.attributes.iter().any(|attribute| {
                attribute.kind == 0x30 && attribute.value.as_ref().unwrap()[66..] == name
            })
        };
        let file = self.files.values().find(has_name).expect("the file");
        let runs = file.find(0x80, "").expect("data").runs.iter();
        runs.filter_map(|(lcn, count)| {
            lcn.map(|lcn| lcn * self.cluster..(lcn + count) * self.cluster)
        })
        .collect()
    }
}

struct Walk {
    result: Vec<Vec<u8>>,
    blocks: BTreeSet<u64>,
    depths: BTreeSet<usize>,
    problems: Vec<String>,
}

/// Checks that the volume has no problem and lost no space.
///
/// # Panics
///
/// Panics if it has one.
pub fn check(image: &[u8]) {
    let checker = Checker::run(image);
    assert!(checker.problems.is_empty(), "{:#?}", checker.problems);
    assert!(
        checker.lost.is_empty(),
        "the volume lost {:?}",
        checker.lost
    );
}
