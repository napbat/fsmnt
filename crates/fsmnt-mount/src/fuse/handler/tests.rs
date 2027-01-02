//! Unit tests for the parts of the protocol that need no kernel.

use fuser::RenameFlags;

use super::replaces;

#[test]
fn a_rename_replaces_unless_a_flag_forbids_it() {
    assert_eq!(replaces(RenameFlags::empty()).ok(), Some(true));
    #[cfg(target_os = "linux")]
    {
        assert_eq!(replaces(RenameFlags::RENAME_NOREPLACE).ok(), Some(false));
        let exchange = replaces(RenameFlags::RENAME_EXCHANGE);
        assert_eq!(exchange.map_err(fuser::Errno::code), Err(libc::EINVAL));
    }
}
