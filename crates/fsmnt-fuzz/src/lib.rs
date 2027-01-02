//! The harness of the libFuzzer targets that read or change an image.
//!
//! An input has no image. It tells which fixture to take and what to change in it, and then
//! what to do with a volume that takes changes. So an input is small, and the fuzzer does not
//! have to find out how a valid image looks.
//!
//! [`Target::new`] opens each fixture one time without damage and notes which sectors are
//! read. The damage goes only there.

pub mod container;
pub mod disk;
pub mod fixtures;
mod input;
pub mod managed;
pub mod volume;

use std::hint::black_box;

pub use input::Script;

use disk::Disk;
use fixtures::Fixture;
use input::Damage;

/// The stack that an operation can use. `AddressSanitizer` makes the frames several times
/// larger than in a driver, so this finds only a depth that the image decides.
const STACK_LIMIT: usize = 512 * 1024;

/// What a target does with the disks of a fixture.
///
/// It gets other instructions from the script. An error of the library is a normal result.
pub type Operation = fn(&[Disk], Script<'_>);

/// The fixtures of a target, and what it does with them.
#[derive(Debug)]
pub struct Target {
    operation: Operation,
    fixtures: Vec<(Fixture, Vec<Sector>)>,
}

/// A sector that the operation reads: the disk, and the offset there.
pub(crate) type Sector = (usize, u64);

impl Target {
    /// Runs the operation one time on each fixture.
    ///
    /// # Panics
    ///
    /// Panics if the operation reads nothing of a fixture.
    #[must_use]
    pub fn new(operation: Operation, fixtures: Vec<Fixture>) -> Self {
        let fixtures = fixtures.into_iter().map(|fixture| {
            let disks = fixture.disks(true);
            operation(&disks, Script::default());
            let sectors: Vec<_> = (0..)
                .zip(&disks)
                .flat_map(|(index, disk)| {
                    disk.sectors_read().into_iter().map(move |at| (index, at))
                })
                .collect();
            assert!(!sectors.is_empty(), "nothing reads the fixture");
            (fixture, sectors)
        });
        Self {
            operation,
            fixtures: fixtures.collect(),
        }
    }

    /// Runs the operation on a fixture with the damage of `data`.
    ///
    /// # Panics
    ///
    /// Panics if the operation does, or if it needs a deep stack.
    pub fn run(&self, data: &[u8]) {
        let mut script = Script::new(data);
        let (fixture, sectors) = &self.fixtures[usize::from(script.byte()) % self.fixtures.len()];
        let disks = fixture.disks(false);
        for _ in 0..script.byte() % 32 {
            Damage::take(&mut script).apply(&disks, sectors);
        }
        let here = 0_u8;
        let top = black_box(&raw const here).addr();
        (self.operation)(&disks, script);
        for disk in &disks {
            let depth = disk.lowest_stack().map_or(0, |low| top.saturating_sub(low));
            assert!(depth < STACK_LIMIT, "{depth} bytes of stack");
        }
    }
}
