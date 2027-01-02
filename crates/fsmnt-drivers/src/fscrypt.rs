//! fscrypt reporting shared by every adapter whose format supports it.
//!
//! fscrypt is a VFS-level facility, not an ext4 one: ext4, f2fs (Android's
//! newer `/data`), UBIFS and Ceph all store the same policy structures,
//! derive keys the same way and use the same ciphers. So the parts that
//! only read a policy — naming its ciphers and flags, deciding what a
//! missing key should tell the operator, and turning a survey of the tree
//! into the notices a mount prints — live here rather than under any one
//! adapter. What stays with an adapter is the walk itself, because only it
//! knows how to enumerate that filesystem's directories.
//!
//! Policies arrive as [`FscryptPolicy`], read through whichever parser
//! opened the volume; nothing here touches anything deeper than that type's
//! public fields.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use fsmnt_driver_api::FscryptKeyRef;
use fsmnt_parser_core::memory::{OutOfMemory, TryMap, try_format, try_push, try_to_string};
use linux_fscrypt::{FscryptPolicy, FscryptPolicyKind};

/// How far below the mounted root a key census should look.
///
/// Android's `/data` puts its policies within three levels — `data/<pkg>`,
/// `user_de/0/<pkg>`, `system_ce/0`, `media/0`, `misc_ce/0`, `vendor_ce/0`
/// — and a policy covers everything under the directory carrying it, so
/// descending further finds no key that is not already named.
pub(crate) const CENSUS_MAX_DEPTH: usize = 3;

/// Ceiling on directories a census reads, so a volume with a very wide
/// upper tree cannot turn "say which keys are needed" into a full walk.
pub(crate) const CENSUS_MAX_DIRECTORIES: usize = 2000;

/// How many example paths each key's notice carries before it just counts
/// the rest.
const CENSUS_EXAMPLES: usize = 3;

/// Human-readable summary of a policy: version, ciphers, flags.
///
/// Mode numbers are the on-disk `FSCRYPT_MODE_*` values from
/// `include/uapi/linux/fscrypt.h`; flag bits from the same header are
/// `PAD_*` (`0x03`), `DIRECT_KEY` (`0x04`), `IV_INO_LBLK_64` (`0x08`) and
/// `IV_INO_LBLK_32` (`0x10`). An unrecognised cipher is reported by its
/// number rather than guessed at.
struct Description<'p>(&'p FscryptPolicy);

impl fmt::Display for Description<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let policy = self.0;
        let version = match policy.kind {
            FscryptPolicyKind::V1 => "v1",
            FscryptPolicyKind::V2 => "v2",
        };
        write!(
            f,
            "{version}, {}/{}, PAD_{}",
            Mode(policy.contents_mode),
            Mode(policy.filenames_mode),
            4u32 << (policy.flags & 0x03)
        )?;
        for (bit, name) in [
            (0x04, "DIRECT_KEY"),
            (0x08, "IV_INO_LBLK_64"),
            (0x10, "IV_INO_LBLK_32"),
        ] {
            if policy.flags & bit != 0 {
                write!(f, " | {name}")?;
            }
        }
        if policy.log2_data_unit_size != 0 {
            let size = 1u32 << policy.log2_data_unit_size;
            write!(f, " | {size}-byte data units")?;
        }
        Ok(())
    }
}

/// An on-disk `FSCRYPT_MODE_*` number, shown as the name of its cipher.
struct Mode(u8);

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            1 => "AES-256-XTS",
            4 => "AES-256-CTS",
            5 => "AES-128-CBC",
            6 => "AES-128-CTS",
            7 => "SM4-XTS",
            8 => "SM4-CTS",
            9 => "Adiantum",
            10 => "AES-256-HCTR2",
            other => return write!(f, "mode {other}"),
        })
    }
}

/// How a policy names the master key it needs, or `None` if it does not.
pub(crate) fn key_reference(policy: &FscryptPolicy) -> Option<FscryptKeyRef> {
    let descriptor = policy.key_descriptor.as_ref();
    let identifier = policy.key_identifier.as_ref();
    descriptor
        .map(|descriptor| FscryptKeyRef::Descriptor(descriptor.0))
        .or_else(|| identifier.map(|identifier| FscryptKeyRef::Identifier(identifier.0)))
}

/// The key of a policy, shown as its kind and its hex.
struct KeyText(Option<FscryptKeyRef>);

impl fmt::Display for KeyText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(key @ FscryptKeyRef::Descriptor(_)) => write!(f, "descriptor {key}"),
            Some(key @ FscryptKeyRef::Identifier(_)) => write!(f, "identifier {key}"),
            None => f.write_str("reference <none>"),
        }
    }
}

/// Join a directory path and a child name for display in a census.
pub(crate) fn child_path(parent: &str, name: &str) -> Result<String, OutOfMemory> {
    let separator = if parent.ends_with('/') { "" } else { "/" };
    try_format(format_args!("{parent}{separator}{name}"))
}

/// One distinct policy a census found, and where.
struct Sighting {
    /// Whether a registered key covers this policy.
    registered: bool,
    /// The first few directory paths carrying it.
    examples: Vec<String>,
    /// How many directories carried it in total.
    directories: usize,
}

impl fmt::Display for Sighting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.registered {
            "registered"
        } else {
            "NOT registered"
        })?;
        for (index, path) in self.examples.iter().enumerate() {
            let separator = if index == 0 { "; e.g." } else { "," };
            write!(f, "{separator} {path}")?;
        }
        match self.directories - self.examples.len() {
            0 => Ok(()),
            remaining => write!(f, " (+{remaining} more)"),
        }
    }
}

/// The distinct fscrypt policies a walk of the tree ran into.
///
/// An adapter walks its own directories and calls [`Self::record`] for each
/// one carrying a policy; [`Self::into_notices`] then turns the result into
/// the lines a mount prints. Policies are keyed by (key reference,
/// description), so a volume that uses one key under two different cipher
/// or flag combinations says so instead of averaging them.
#[derive(Default)]
pub(crate) struct KeyCensus {
    found: TryMap<(Option<FscryptKeyRef>, String), Sighting>,
}

impl KeyCensus {
    /// Note that `path` is covered by `policy`.
    ///
    /// `casefolded` is the directory inode's own casefolding, which is not
    /// part of the policy but changes how names are hashed under it, so it
    /// is worth distinguishing. `registered` is the adapter's answer to
    /// "does one of the keys I hold unlock this?", which only the parser
    /// that owns the keystore can give.
    pub(crate) fn record(
        &mut self,
        policy: &FscryptPolicy,
        casefolded: bool,
        registered: bool,
        path: String,
    ) -> Result<(), OutOfMemory> {
        let casefold = if casefolded { " | casefold" } else { "" };
        let description = try_format(format_args!("{}{casefold}", Description(policy)))?;
        let key = (key_reference(policy), description);
        if let Some(sighting) = self.found.get_mut(&key) {
            sighting.directories += 1;
            if sighting.examples.len() < CENSUS_EXAMPLES {
                try_push(&mut sighting.examples, path)?;
            }
            return Ok(());
        }
        let mut examples = Vec::new();
        try_push(&mut examples, path)?;
        let sighting = Sighting {
            registered,
            examples,
            directories: 1,
        };
        self.found.insert(key, sighting)?;
        Ok(())
    }

    /// Whether the walk found no policy at all.
    pub(crate) fn is_empty(&self) -> bool {
        self.found.is_empty()
    }

    /// The notices this census produces, one per distinct policy, after a
    /// leading line saying how many master keys are registered.
    ///
    /// Sorted by key reference, so the same volume reports the same thing
    /// in the same order every time it is mounted.
    pub(crate) fn into_notices(self, registered_keys: usize) -> Result<Vec<String>, OutOfMemory> {
        let mut notices = Vec::new();
        let first = if registered_keys == 0 {
            try_to_string(
                "filesystem uses fscrypt (file-based encryption); no keys registered — encrypted \
                 names appear in the kernel's no-key form and encrypted files cannot be read",
            )
        } else {
            try_format(format_args!(
                "filesystem uses fscrypt (file-based encryption); {registered_keys} master \
                 key(s) registered"
            ))
        };
        try_push(&mut notices, first?)?;
        for ((key, description), sighting) in self.found.into_sorted() {
            let key = KeyText(key);
            let line = try_format(format_args!(
                "fscrypt key {key}: {description} — {sighting}"
            ))?;
            try_push(&mut notices, line)?;
        }
        Ok(notices)
    }
}

#[cfg(all(test, feature = "all"))]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::string::ToString;
    use linux_fscrypt::{FscryptKeyDescriptor, FscryptKeyIdentifier};

    fn v2_policy(contents: u8, filenames: u8, flags: u8) -> FscryptPolicy {
        FscryptPolicy {
            kind: FscryptPolicyKind::V2,
            contents_mode: contents,
            filenames_mode: filenames,
            flags,
            log2_data_unit_size: 0,
            key_descriptor: None,
            key_identifier: Some(FscryptKeyIdentifier([0x4f; 16])),
            nonce: [0; 16],
        }
    }

    fn v1_policy() -> FscryptPolicy {
        FscryptPolicy {
            kind: FscryptPolicyKind::V1,
            contents_mode: 5,
            filenames_mode: 6,
            flags: 0x00,
            log2_data_unit_size: 0,
            key_descriptor: Some(FscryptKeyDescriptor([0xaa; 8])),
            key_identifier: None,
            nonce: [0; 16],
        }
    }

    #[test]
    fn a_policy_reads_as_version_ciphers_and_flags() {
        assert_eq!(
            Description(&v2_policy(1, 4, 0x02)).to_string(),
            "v2, AES-256-XTS/AES-256-CTS, PAD_16"
        );
        assert_eq!(
            Description(&v2_policy(1, 4, 0x02 | 0x08)).to_string(),
            "v2, AES-256-XTS/AES-256-CTS, PAD_16 | IV_INO_LBLK_64"
        );
        assert_eq!(
            Description(&v2_policy(9, 9, 0x02 | 0x04)).to_string(),
            "v2, Adiantum/Adiantum, PAD_16 | DIRECT_KEY"
        );
        assert_eq!(
            Description(&v1_policy()).to_string(),
            "v1, AES-128-CBC/AES-128-CTS, PAD_4"
        );
    }

    #[test]
    fn an_unknown_cipher_is_reported_by_its_number_rather_than_guessed_at() {
        assert_eq!(
            Description(&v2_policy(3, 4, 0x03)).to_string(),
            "v2, mode 3/AES-256-CTS, PAD_32"
        );
    }

    #[test]
    fn sub_block_data_units_are_stated_because_they_change_how_content_decrypts() {
        let mut sub_block = v2_policy(1, 4, 0x02);
        sub_block.log2_data_unit_size = 9;
        assert_eq!(
            Description(&sub_block).to_string(),
            "v2, AES-256-XTS/AES-256-CTS, PAD_16 | 512-byte data units"
        );
    }

    #[test]
    fn a_policy_names_its_key_the_way_its_version_does() {
        assert_eq!(
            KeyText(key_reference(&v2_policy(1, 4, 0x02))).to_string(),
            format!("identifier {}", "4f".repeat(16))
        );
        assert_eq!(
            KeyText(key_reference(&v1_policy())).to_string(),
            format!("descriptor {}", "aa".repeat(8))
        );
    }

    #[test]
    fn paths_join_without_doubling_the_root_separator() {
        assert_eq!(child_path("/", "data").as_deref(), Ok("/data"));
        assert_eq!(
            child_path("/data", "user_de").as_deref(),
            Ok("/data/user_de")
        );
    }

    #[test]
    fn a_census_with_no_keys_says_what_that_costs() {
        let mut census = KeyCensus::default();
        census
            .record(&v2_policy(1, 4, 0x02), false, false, "/data".to_string())
            .expect("memory");
        let notices = census.into_notices(0).expect("memory");
        assert_eq!(notices.len(), 2);
        assert!(
            notices[0].contains("no keys registered"),
            "{:?}",
            notices[0]
        );
        assert_eq!(
            notices[1],
            format!(
                "fscrypt key identifier {}: v2, AES-256-XTS/AES-256-CTS, PAD_16 — NOT registered; \
                 e.g. /data",
                "4f".repeat(16)
            )
        );
    }

    #[test]
    fn a_census_lists_three_examples_and_counts_the_rest() {
        let mut census = KeyCensus::default();
        for index in 0..44 {
            census
                .record(
                    &v2_policy(1, 4, 0x02),
                    false,
                    true,
                    format!("/data/app-{index}"),
                )
                .expect("memory");
        }
        let notices = census.into_notices(1).expect("memory");
        assert!(
            notices[0].contains("1 master key(s) registered"),
            "{notices:?}"
        );
        assert!(
            notices[1]
                .ends_with("— registered; e.g. /data/app-0, /data/app-1, /data/app-2 (+41 more)"),
            "{}",
            notices[1]
        );
    }

    #[test]
    fn one_key_used_under_two_policies_is_reported_twice() {
        let mut census = KeyCensus::default();
        census
            .record(&v2_policy(1, 4, 0x02), false, true, "/plain".to_string())
            .expect("memory");
        census
            .record(
                &v2_policy(1, 4, 0x02),
                true,
                true,
                "/casefolded".to_string(),
            )
            .expect("memory");
        let notices = census.into_notices(1).expect("memory");
        assert_eq!(notices.len(), 3, "{notices:?}");
        assert!(notices.iter().any(|line| line.contains("| casefold")));
    }
}
