use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::io::Cursor;

const SECTOR: usize = 16;
const NONE: Mirrors = Mirrors {
    start: 0,
    length: 0,
    copies: 1,
};

/// A device that records its writes and flushes.
struct Device {
    inner: Cursor<Vec<u8>>,
    /// The writes between two flushes.
    groups: Vec<Vec<(u64, Vec<u8>)>>,
    is_broken: bool,
}

impl Device {
    fn new(length: usize) -> Self {
        Self {
            inner: Cursor::new(vec![0; length]),
            groups: vec![Vec::new()],
            is_broken: false,
        }
    }

    fn places(&self) -> Vec<Vec<(u64, usize)>> {
        let place = |(place, data): &(u64, Vec<u8>)| (*place, data.len());
        let groups = self.groups.iter();
        groups
            .map(|group| group.iter().map(place).collect())
            .collect()
    }
}

impl Read for Device {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize> {
        self.inner.read(buffer)
    }
}

impl Seek for Device {
    fn seek(&mut self, position: SeekFrom) -> Result<u64> {
        self.inner.seek(position)
    }
}

impl Write for Device {
    fn write(&mut self, data: &[u8]) -> Result<usize> {
        if self.is_broken {
            return Err(ErrorKind::InvalidData.into());
        }
        let place = self.inner.position();
        let group = self.groups.last_mut().expect("a group");
        group.push((place, data.to_vec()));
        self.inner.write(data)
    }

    fn flush(&mut self) -> Result<()> {
        self.groups.push(Vec::new());
        Ok(())
    }
}

fn newest(stage: &StagedSectors, device: &mut Device) -> Vec<u8> {
    let mut content = vec![0; device.inner.get_ref().len()];
    let mut staged = stage.on(device);
    staged.read_exact(&mut content).expect("read");
    content
}

#[test]
fn neighbours_are_one_write_in_each_copy() {
    let mirrors = Mirrors {
        start: 16,
        length: 64,
        copies: 2,
    };
    let stage = StagedSectors::new(SECTOR, 8, mirrors).expect("memory");
    let mut device = Device::new(256);
    let mut staged = stage.on(&mut device);
    for place in [40, 17, 130] {
        staged.put(Rank::New, place, &[1]).expect("put");
    }
    staged
        .put(Rank::New, 31, &[2, 3])
        .expect("put in two sectors");
    staged.commit().expect("commit");
    assert_eq!(device.places(), [[(16, 32), (80, 32), (128, 16)]]);
    let content = device.inner.get_ref();
    assert_eq!(content[16..48], content[80..112]);
    assert_eq!(content[31..33], [2, 3]);
    assert_eq!(stage.waiting(), 0);
}

#[test]
fn a_lower_rank_has_nothing_of_a_higher_one() {
    let stage = StagedSectors::new(SECTOR, 8, NONE).expect("memory");
    let mut device = Device::new(64);
    let mut staged = stage.on(&mut device);
    staged.put(Rank::Free, 0, &[9]).expect("put");
    staged.put(Rank::New, 1, &[1]).expect("put");
    staged.put(Rank::Head, 20, &[4]).expect("put");
    let mut byte = [0];
    staged.read_at_rank(Rank::End, 0, &mut byte).expect("read");
    assert_eq!(byte, [0], "the space is not free yet");
    let ranks = [Rank::Erase, Rank::Head];
    let found = staged.first_rank(&ranks, 20, |byte| byte == 4);
    assert_eq!(found.expect("read"), Some(Rank::Head));
    let content = newest(&stage, &mut device);
    assert_eq!((content[0], content[1], content[20]), (9, 1, 4));
    assert_eq!(device.inner.get_ref()[..], [0; 64]);

    stage.on(&mut device).commit().expect("commit");
    let [new, head, free] = &device.groups[..] else {
        panic!("one flush before each later rank: {:?}", device.places());
    };
    assert_eq!(new[0].1[..2], [0, 1]);
    assert_eq!(head[0].0, 16);
    assert_eq!(free[0].1[..2], [9, 1]);
}

#[test]
fn a_lower_rank_after_a_higher_one_writes_first() {
    let stage = StagedSectors::new(SECTOR, 8, NONE).expect("memory");
    let mut device = Device::new(64);
    let mut staged = stage.on(&mut device);
    staged.put(Rank::Free, 3, &[7]).expect("put");
    staged.put(Rank::New, 3, &[8]).expect("put");
    assert_eq!(device.inner.get_ref()[3], 7);
    assert_eq!(newest(&stage, &mut device)[3], 8);
}

#[test]
fn a_failed_commit_keeps_all_changes() {
    let stage = StagedSectors::new(SECTOR, 2, NONE).expect("memory");
    let mut device = Device::new(64);
    let mut staged = stage.on(&mut device);
    staged.put(Rank::New, 0, &[1]).expect("put");
    staged.put(Rank::Head, 16, &[2]).expect("put");
    device.is_broken = true;
    let mut staged = stage.on(&mut device);
    staged.make_room(1).expect_err("the device fails");
    staged.put(Rank::Head, 32, &[3]).expect_err("no space");
    device.is_broken = false;
    stage.on(&mut device).commit().expect("commit");
    let content = device.inner.get_ref();
    assert_eq!((content[0], content[16], content[32]), (1, 2, 0));
}

/// Changes at random places give the same bytes as writes without a stage.
#[test]
fn random_changes_are_never_lost() {
    let mut number = 1_u32;
    let mut random = |limit: u32| {
        number ^= number << 13;
        number ^= number >> 17;
        number ^= number << 5;
        (number % limit) as usize
    };
    for count in [1, 3, 9] {
        let stage = StagedSectors::new(SECTOR, count, NONE).expect("memory");
        let stage = Shared::try_new(stage).expect("memory");
        let mut device = Device::new(160);
        let mut expected = vec![0; 160];
        for step in 0..3000 {
            let length = 1 + random(20);
            let place = random(140);
            let data: Vec<u8> = (0..length)
                .map(|_| u8::try_from(random(256)).expect("a byte"))
                .collect();
            let rank = Rank::ALL[random(7)];
            let mut staged = stage.on(&mut device);
            staged.put(rank, place as u64, &data).expect("put");
            expected[place..place + length].copy_from_slice(&data);
            if step % 97 == 0 {
                staged.commit().expect("commit");
                assert_eq!(*device.inner.get_ref(), expected);
            }
            assert_eq!(newest(&stage, &mut device), expected);
            let content = device.inner.get_ref().clone();
            let source = StagedSource::new(content, stage.clone());
            let mut content = [0; 160];
            source.read_exact_at(0, &mut content).expect("read");
            assert_eq!(content[..], expected);
        }
    }
}
