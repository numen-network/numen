//! Single-block runtime upgrades.

use crate::{Runtime, Validator};
use frame_support::{
	migrations::VersionedMigration,
	storage::{storage_prefix, unhashed},
	traits::{PalletInfoAccess, UncheckedOnRuntimeUpgrade},
	weights::Weight,
};

type DbWeight = <Runtime as frame_system::Config>::DbWeight;

/// Upgrade validator storage to the block-based proof window.
pub type RemoveValidatorTimestamps = VersionedMigration<1, 2, DeleteTimestampCache, Validator, DbWeight>;

/// Remove the single timestamp cache entry written by validator storage v1.
pub struct DeleteTimestampCache;

impl DeleteTimestampCache {
	fn key() -> [u8; 32] {
		storage_prefix(Validator::name().as_bytes(), b"RecentBlockTimestamps")
	}
}

impl UncheckedOnRuntimeUpgrade for DeleteTimestampCache {
	fn on_runtime_upgrade() -> Weight {
		unhashed::kill(&Self::key());
		DbWeight::get().writes(1)
	}

	#[cfg(feature = "try-runtime")]
	fn post_upgrade(_: alloc::vec::Vec<u8>) -> Result<(), sp_runtime::TryRuntimeError> {
		frame_support::ensure!(!unhashed::exists(&Self::key()), "Validator timestamp cache still exists");
		Ok(())
	}
}
