//! Device identities discoverable from the chunk tree.

use alloc::vec::Vec;

use super::{Btrfs, BtrfsMembers, bootstrap_candidates};
use crate::{BtrfsError, Result};
use fsmnt_parser_core::io::ReadAt;
use fsmnt_parser_core::memory::{sort_by, try_push};

/// Identity of one physical member referenced by a Btrfs chunk mapping.
///
/// Btrfs addresses a device by both its numeric device ID and persistent
/// device UUID. The pair remains usable across ordinary multi-device
/// filesystems and seed-device chains whose members have different FSIDs.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct BtrfsDeviceIdentity {
    device_id: u64,
    device_uuid: [u8; 16],
}

impl BtrfsDeviceIdentity {
    pub(super) const fn new(device_id: u64, device_uuid: [u8; 16]) -> Self {
        Self {
            device_id,
            device_uuid,
        }
    }

    /// Numeric device identifier stored in chunk stripes.
    #[must_use]
    pub const fn device_id(self) -> u64 {
        self.device_id
    }

    /// Persistent device UUID stored in chunk stripes.
    #[must_use]
    pub const fn device_uuid(self) -> [u8; 16] {
        self.device_uuid
    }
}

impl<R: ReadAt> BtrfsMembers<R> {
    /// Discover every physical member referenced by the filesystem's chunk tree.
    ///
    /// This loads only the system and chunk mappings. It does not require every
    /// member to be present, so callers can use the returned identities to find
    /// ordinary multi-device members and older filesystems in a seed chain.
    ///
    /// # Errors
    ///
    /// Returns [`BtrfsError`] when no live or backup bootstrap root can provide
    /// a structurally valid chunk tree.
    pub fn discover_device_identities(&mut self) -> Result<Vec<BtrfsDeviceIdentity>> {
        let candidates = bootstrap_candidates(self.superblock())?;
        let mut first_error = None;

        for candidate in candidates {
            self.0.prepare_bootstrap(candidate);
            match self.0.load_chunk_mappings(candidate) {
                Ok(()) => return self.0.loaded_device_identities(),
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }

        Err(first_error.unwrap_or(BtrfsError::IntegerOverflow))
    }
}

impl<R> Btrfs<R> {
    fn loaded_device_identities(&self) -> Result<Vec<BtrfsDeviceIdentity>> {
        let mut identities = Vec::new();
        let primary = &self.state.primary.superblock;
        try_push(
            &mut identities,
            BtrfsDeviceIdentity::new(primary.device_id(), *primary.device_uuid()),
        )?;
        for chunk in &self.state.chunks {
            for stripe in &chunk.stripes {
                let identity = BtrfsDeviceIdentity::new(stripe.device_id, stripe.device_uuid);
                if !identities.contains(&identity) {
                    try_push(&mut identities, identity)?;
                }
            }
        }
        sort_by(&mut identities, Ord::cmp);
        Ok(identities)
    }
}
