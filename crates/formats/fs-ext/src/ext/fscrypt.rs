//! The keys of encrypted files.

use super::{Ext, IncompatFeatures};

impl Ext {
    /// Whether the filesystem was formatted for fscrypt
    /// (`INCOMPAT_ENCRYPT`).
    ///
    /// The bit says the *filesystem* may carry encrypted objects, not that
    /// any given inode is one — `ExtInode::is_encrypted` answers that. It
    /// is what a consumer checks to decide whether missing master keys are
    /// worth reporting at all.
    #[must_use]
    pub fn has_fscrypt(&self) -> bool {
        self.incompat.contains(IncompatFeatures::ENCRYPT)
    }

    /// Superblock `s_encrypt_pw_salt` (16 bytes; zero when fscrypt unused).
    #[must_use]
    pub fn s_encrypt_pw_salt(&self) -> [u8; 16] {
        self.s_encrypt_pw_salt
    }

    /// Superblock `s_encrypt_algos` (4 bytes; zero when fscrypt unused).
    #[must_use]
    pub fn s_encrypt_algos(&self) -> [u8; 4] {
        self.s_encrypt_algos
    }

    /// Register a v1 master key under the operator-supplied descriptor.
    ///
    /// We only support AES-256-XTS content + AES-256-CTS filenames on
    /// v1 policies, both of which require derived keys at least 32 and
    /// 64 bytes respectively. The kernel `derive_key_aes` slices the
    /// master key down to `derived_keysize` bytes, so a master key
    /// shorter than 64 bytes would surface a latent runtime error at
    /// the first content read. Reject undersized keys here so the
    /// caller gets a clear error at registration time instead.
    ///
    /// # Errors
    ///
    /// Returns [`ExtError::InvalidFscryptPolicy`](crate::ExtError::InvalidFscryptPolicy) when the key is too short
    /// for every v1 algorithm supported by this crate, and
    /// [`ExtError::OutOfMemory`](crate::ExtError::OutOfMemory) when there is no memory for it.
    #[cfg(feature = "fscrypt")]
    pub fn add_fscrypt_v1_key(
        &mut self,
        descriptor: crate::fscrypt::FscryptKeyDescriptor,
        key: crate::fscrypt::FscryptMasterKey,
    ) -> crate::error::Result<()> {
        if key.as_bytes().len() < 64 {
            return Err(crate::error::ExtError::InvalidFscryptPolicy {
                inode: 0,
                reason: "v1 master keys must be at least 64 bytes for AES-256-XTS",
            });
        }
        self.fscrypt_keys.add_v1(descriptor, key)?;
        Ok(())
    }

    /// Register a v2 master key. Returns its identifier (HKDF-derived).
    ///
    /// # Errors
    ///
    /// Returns [`ExtError::OutOfMemory`](crate::ExtError::OutOfMemory) when there is no memory for the key.
    #[cfg(feature = "fscrypt")]
    pub fn add_fscrypt_v2_key(
        &mut self,
        key: crate::fscrypt::FscryptMasterKey,
    ) -> crate::error::Result<crate::fscrypt::FscryptKeyIdentifier> {
        Ok(self.fscrypt_keys.add_v2(key)?)
    }

    /// Register a hardware-wrapped v2 master-key blob plus an explicit
    /// unwrap callback.
    ///
    /// Use this when the operator's TEE / Keymaster / Keymint adapter
    /// holds the master key in wrapped form (Android 12+ hardware-bound
    /// fscrypt keys) and the unwrapped bytes can only be reconstructed
    /// via that adapter.
    ///
    /// `identifier` must match the v2 identifier the kernel derives
    /// from the unwrapped key (HKDF-SHA512 context `KEY_IDENTIFIER`) —
    /// the keystore verifies this on the first lookup and returns
    /// [`crate::error::ExtError::FscryptKeyUnwrapFailed`] on mismatch.
    /// Operators typically know `identifier` from the device's keystore
    /// export.
    ///
    /// The keystore caches the unwrapped bytes after the first lookup.
    /// Lookups that run at the same time before that can each call
    /// `unwrap_key`. The wrapped blob and any cached unwrapped bytes
    /// zeroize when the keystore drops.
    ///
    /// # Errors
    ///
    /// Returns [`ExtError::OutOfMemory`](crate::ExtError::OutOfMemory) when there is no memory for the key.
    #[cfg(feature = "fscrypt")]
    pub fn add_fscrypt_v2_wrapped_key(
        &mut self,
        identifier: crate::fscrypt::FscryptKeyIdentifier,
        wrapped_blob: alloc::vec::Vec<u8>,
        unwrapper: alloc::boxed::Box<dyn crate::fscrypt::FscryptKeyUnwrapper>,
    ) -> crate::error::Result<()> {
        Ok(self
            .fscrypt_keys
            .add_v2_wrapped(identifier, wrapped_blob, unwrapper)?)
    }

    /// Iterate registered v1 descriptors.
    #[cfg(feature = "fscrypt")]
    pub fn fscrypt_v1_descriptors(
        &self,
    ) -> impl Iterator<Item = crate::fscrypt::FscryptKeyDescriptor> + '_ {
        self.fscrypt_keys.iter_v1()
    }

    /// Iterate registered v2 identifiers.
    #[cfg(feature = "fscrypt")]
    pub fn fscrypt_v2_identifiers(
        &self,
    ) -> impl Iterator<Item = crate::fscrypt::FscryptKeyIdentifier> + '_ {
        self.fscrypt_keys.iter_v2()
    }
}
