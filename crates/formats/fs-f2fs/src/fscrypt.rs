//! File-based encryption: what F2FS adds to [`linux_fscrypt`].
//!
//! The policy of a file is an extended attribute, and an F2FS inode never gets
//! another number, so each policy that depends on the number is possible.

use alloc::boxed::Box;
use alloc::vec::Vec;

use linux_fscrypt::{ContentCipher, FsParams, FscryptError, parse_context};
pub use linux_fscrypt::{
    FSCRYPT_MAX_KEY_SIZE, FscryptKeyDescriptor, FscryptKeyIdentifier, FscryptKeyUnwrapError,
    FscryptKeyUnwrapper, FscryptMasterKey, FscryptPolicy, FscryptPolicyKind,
};

use crate::directory::NameView;
use crate::inode::F2fsFileType;
use crate::io::ReadAt;
use crate::volume::{F2fs, Scratch};
use crate::xattr::INDEX_ENCRYPTION;
use crate::{F2fsError, F2fsInode, Result};

const CONTEXT_NAME: &[u8] = b"c";
/// The size of a policy of version 2, which is the largest one.
const MAX_CONTEXT: usize = 40;

impl<R> F2fs<R> {
    /// Registers a master key for the policies of version 1 with `descriptor`.
    ///
    /// # Errors
    ///
    /// Returns an error if the key has fewer than 64 bytes, or if an allocation
    /// fails.
    pub fn add_fscrypt_v1_key(
        &mut self,
        descriptor: FscryptKeyDescriptor,
        key: FscryptMasterKey,
    ) -> Result<()> {
        if key.as_bytes().len() < FSCRYPT_MAX_KEY_SIZE {
            return Err(F2fsError::Encrypted {
                inode: 0,
                reason: "a master key for version 1 needs 64 bytes",
            });
        }
        Ok(self.keys.add_v1(descriptor, key)?)
    }

    /// Registers a master key for the policies of version 2. Returns the identifier
    /// of the key, which a policy has on the disk.
    ///
    /// # Errors
    ///
    /// Returns an error if an allocation fails.
    pub fn add_fscrypt_v2_key(&mut self, key: FscryptMasterKey) -> Result<FscryptKeyIdentifier> {
        Ok(self.keys.add_v2(key)?)
    }

    /// Registers a master key for the policies of version 2 that only `unwrapper` can
    /// make usable. Android has such keys in secure hardware.
    ///
    /// # Errors
    ///
    /// Returns an error if an allocation fails.
    pub fn add_fscrypt_v2_wrapped_key(
        &mut self,
        identifier: FscryptKeyIdentifier,
        wrapped_key: Vec<u8>,
        unwrapper: Box<dyn FscryptKeyUnwrapper>,
    ) -> Result<()> {
        Ok(self
            .keys
            .add_v2_wrapped(identifier, wrapped_key, unwrapper)?)
    }

    /// Returns whether the key that `policy` names is registered.
    #[must_use]
    pub fn has_fscrypt_key(&self, policy: &FscryptPolicy) -> bool {
        let has_v1 = |descriptor| self.keys.iter_v1().any(|known| known == descriptor);
        let has_v2 = |identifier| self.keys.iter_v2().any(|known| known == identifier);
        policy.key_descriptor.is_some_and(has_v1) || policy.key_identifier.is_some_and(has_v2)
    }

    /// Returns the number of registered keys.
    #[must_use]
    pub fn fscrypt_key_count(&self) -> usize {
        self.keys.iter_v1().count() + self.keys.iter_v2().count()
    }
}

impl<R: ReadAt> F2fs<R> {
    fn fscrypt_parameters(&self) -> FsParams {
        FsParams {
            block_size: self.superblock().block_size(),
            uuid: *self.superblock().uuid(),
            has_stable_inodes: true,
        }
    }

    /// Returns the encryption policy of a file, or `None` if it is not encrypted.
    ///
    /// # Errors
    ///
    /// Returns an error if the inode or the policy is damaged, if the source fails,
    /// or if an allocation fails.
    pub fn fscrypt_policy(&self, inode: u32) -> Result<Option<FscryptPolicy>> {
        self.with_inode(inode, |inode, scratch| {
            if inode.is_encrypted() {
                self.policy(&inode, scratch).map(Some)
            } else {
                Ok(None)
            }
        })
    }

    /// Returns the policy of an encrypted inode. The memory must have its block.
    #[inline(never)]
    pub(crate) fn policy(&self, inode: &F2fsInode, scratch: &mut Scratch) -> Result<FscryptPolicy> {
        let mut context = [0; MAX_CONTEXT];
        let name = (INDEX_ENCRYPTION, CONTEXT_NAME);
        let length = self.copy_xattr(inode, scratch, name, &mut context)?;
        let context =
            length
                .and_then(|length| context.get(..length))
                .ok_or(F2fsError::Encrypted {
                    inode: inode.number(),
                    reason: "it has no valid policy",
                })?;
        Ok(parse_context(context, inode.number())?)
    }

    /// Returns how to show the names of an encrypted directory.
    pub(crate) fn encrypted_name_view(
        &self,
        inode: &F2fsInode,
        scratch: &mut Scratch,
    ) -> Result<NameView> {
        let policy = self.policy(inode, scratch)?;
        self.view_for_policy(&policy, inode.number())
    }

    /// Returns how to show the names of the directory `number`, which has `policy`.
    #[inline(never)]
    pub(crate) fn view_for_policy(&self, policy: &FscryptPolicy, number: u32) -> Result<NameView> {
        let parameters = self.fscrypt_parameters();
        let cipher = linux_fscrypt::build_filename_cipher(&self.keys, policy, number, &parameters);
        match cipher {
            Ok(cipher) => Ok(NameView::Decrypted {
                cipher,
                buffer: Vec::new(),
            }),
            Err(FscryptError::MissingKey { .. }) => Ok(NameView::Encoded { buffer: Vec::new() }),
            Err(error) => Err(error.into()),
        }
    }

    /// Returns the hash of a name in a directory that is encrypted and casefolded.
    /// `name` is the folded plaintext.
    pub(crate) fn secret_name_hash(
        &self,
        inode: &F2fsInode,
        scratch: &mut Scratch,
        name: &[u8],
    ) -> Result<Option<u32>> {
        let policy = self.policy(inode, scratch)?;
        let parameters = self.fscrypt_parameters();
        let key = linux_fscrypt::dirhash_key(&self.keys, &policy, inode.number(), &parameters)?;
        Ok(key.map(|key| linux_fscrypt::siphash24(&key, name).1))
    }

    /// Returns the cipher for the content of an encrypted file.
    #[inline(never)]
    pub(crate) fn content_cipher(
        &self,
        inode: &F2fsInode,
        scratch: &mut Scratch,
    ) -> Result<Option<ContentCipher>> {
        if !inode.is_encrypted() || inode.file_type() != F2fsFileType::Regular {
            return Ok(None);
        }
        let policy = self.policy(inode, scratch)?;
        let parameters = self.fscrypt_parameters();
        let cipher =
            linux_fscrypt::build_content_cipher(&self.keys, &policy, inode.number(), &parameters)?;
        Ok(Some(cipher))
    }

    /// Returns the target of an encrypted link from its stored data, or the form that
    /// Linux shows without the key.
    pub(crate) fn encrypted_link(
        &self,
        inode: &F2fsInode,
        scratch: &mut Scratch,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        if let NameView::Decrypted { cipher, .. } = self.encrypted_name_view(inode, scratch)? {
            return Ok(linux_fscrypt::decode_symlink(data, &cipher)?);
        }
        let name = linux_fscrypt::parse_symlink_ciphertext(inode.number(), data)?;
        Ok(linux_fscrypt::encode_nokey_name([0; 2], name)?)
    }
}
