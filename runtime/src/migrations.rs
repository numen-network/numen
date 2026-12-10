//! Runtime upgrade migration burning unallocated mainnet genesis treasury
//! supply and scheduling the quarter-reward burn window on `pallet-reward`.

use frame_support::{
	__private::log,
	migrations::VersionedMigration,
	traits::{
		fungible::{Inspect, Mutate},
		tokens::{Fortitude, Precision, Preservation},
		Currency, Defensive, UncheckedOnRuntimeUpgrade,
	},
	weights::Weight,
};
use sp_runtime::traits::Zero;

use crate::{
	configs::{
		evm::pallet_evm_chain_id, HalvingInterval, InitialReward, TreasuryAccount,
	},
	genesis_config_presets::MAIN_EVM_CHAIN_ID,
	AccountId, Balance, Balances, BlockNumber, BlockReward, Runtime, System, Treasury, UNIT,
};

const LOG_TARGET: &str = "runtime::migration";

/// Unallocated genesis treasury endowment burned on mainnet upgrade.
pub const TREASURY_GENESIS_BURN: Balance = 538_000_000 * UNIT;

/// Non-burned genesis supply retained across airdrop and disbursed treasury spends.
pub const RETAINED_GENESIS_SUPPLY: Balance = 62_000_000 * UNIT;

/// Gross block reward paid before the tokenomics upgrade.
pub const LEGACY_BLOCK_REWARD: Balance = 16 * UNIT;

/// Lifetime supply ceiling across retained genesis coins and mined rewards.
pub const MAX_SUPPLY: Balance = 1_000_000_000 * UNIT;

const NEW_BLOCK_REWARD: Balance = 40 * UNIT;
const BURN_PER_BLOCK: Balance = 10 * UNIT;

const fn unburned_emission_from_one() -> Balance {
	let interval = HalvingInterval::get() as u128;
	let initial = InitialReward::get();
	let mut total = (interval - 1) * initial;
	let mut reward = initial / 2;
	while reward > 0 {
		total += interval * reward;
		reward /= 2;
	}
	total
}

const TOTAL_FROM_BLOCK_1: Balance = unburned_emission_from_one();

const _: () = assert!(NEW_BLOCK_REWARD == InitialReward::get());
const _: () = assert!(TOTAL_FROM_BLOCK_1 == 999_999_959_999_999_999_762_500_000);

/// Cutoff block height `BurnUntil` when upgrading after `parent_height` blocks
/// mined under `LEGACY_BLOCK_REWARD`.
pub fn burn_until_for_parent(parent_height: BlockNumber) -> BlockNumber {
	let h = u128::from(parent_height);
	let remaining_schedule = TOTAL_FROM_BLOCK_1.saturating_sub(h.saturating_mul(NEW_BLOCK_REWARD));
	let unburned_lifetime = RETAINED_GENESIS_SUPPLY
		.saturating_add(h.saturating_mul(LEGACY_BLOCK_REWARD))
		.saturating_add(remaining_schedule);
	let excess = unburned_lifetime.saturating_sub(MAX_SUPPLY);
	let burn_blocks = u32::try_from(excess.div_ceil(BURN_PER_BLOCK)).unwrap_or(u32::MAX);
	parent_height.saturating_add(1).saturating_add(burn_blocks)
}

/// Inner v0 to v1 migration logic wrapped by [`BurnGenesisTreasuryAndSetBurnUntil`].
pub struct InnerBurnGenesisTreasury;

impl UncheckedOnRuntimeUpgrade for InnerBurnGenesisTreasury {
	fn on_runtime_upgrade() -> Weight {
		let db = <Runtime as frame_system::Config>::DbWeight::get();
		let chain_id = pallet_evm_chain_id::ChainId::<Runtime>::get();
		if chain_id != MAIN_EVM_CHAIN_ID {
			log::info!(
				target: LOG_TARGET,
				"skipping mainnet genesis treasury burn on chain {}",
				chain_id,
			);
			return db.reads(1);
		}

		if !pallet_reward::BurnUntil::<Runtime>::get().is_zero() {
			log::info!(target: LOG_TARGET, "BurnUntil already set, skipping treasury burn");
			return db.reads(2);
		}

		let parent_height = System::block_number();
		if parent_height >= HalvingInterval::get() {
			frame_support::defensive!("mainnet upgrade height reached first halving interval");
			log::error!(
				target: LOG_TARGET,
				"skipping genesis treasury burn at height {} past first halving",
				parent_height,
			);
			return db.reads(3);
		}

		let treasury = TreasuryAccount::get();
		let reducible = <Balances as Inspect<AccountId>>::reducible_balance(
			&treasury,
			Preservation::Preserve,
			Fortitude::Polite,
		);
		if reducible < TREASURY_GENESIS_BURN {
			log::error!(
				target: LOG_TARGET,
				"mainnet treasury reducible balance {} below 538M burn floor",
				reducible,
			);
			return db.reads(4);
		}

		if <Balances as Mutate<AccountId>>::burn_from(
			&treasury,
			TREASURY_GENESIS_BURN,
			Preservation::Preserve,
			Precision::Exact,
			Fortitude::Polite,
		)
		.defensive()
		.is_err()
		{
			log::error!(target: LOG_TARGET, "failed to burn 538M NUMN from mainnet treasury");
			return db.reads(4);
		}

		// Executive runs custom migrations before Treasury::on_initialize, so
		// resync Deactivated immediately to keep active_issuance accurate.
		let deactivated = pallet_treasury::Deactivated::<Runtime>::get();
		let pot = Treasury::pot();
		if pot != deactivated {
			<Balances as Currency<AccountId>>::reactivate(deactivated);
			<Balances as Currency<AccountId>>::deactivate(pot);
			pallet_treasury::Deactivated::<Runtime>::put(pot);
		}

		let burn_until = burn_until_for_parent(parent_height);
		pallet_reward::BurnUntil::<Runtime>::put(burn_until);
		log::info!(
			target: LOG_TARGET,
			"burned 538M genesis treasury at parent {} and set BurnUntil to {}",
			parent_height,
			burn_until,
		);
		db.reads_writes(7, 5)
	}

	#[cfg(feature = "try-runtime")]
	fn pre_upgrade() -> Result<alloc::vec::Vec<u8>, sp_runtime::TryRuntimeError> {
		let chain_id = pallet_evm_chain_id::ChainId::<Runtime>::get();
		let prior_burn_until = pallet_reward::BurnUntil::<Runtime>::get();
		let treasury = TreasuryAccount::get();
		let reducible = <Balances as Inspect<AccountId>>::reducible_balance(
			&treasury,
			Preservation::Preserve,
			Fortitude::Polite,
		);
		let parent = System::block_number();

		if chain_id == MAIN_EVM_CHAIN_ID {
			frame_support::ensure!(
				prior_burn_until.is_zero(),
				"mainnet BurnUntil must be zero before v0 to v1 migration"
			);
			frame_support::ensure!(
				parent < HalvingInterval::get(),
				"mainnet upgrade height must precede first halving interval"
			);
			frame_support::ensure!(
				reducible >= TREASURY_GENESIS_BURN,
				"mainnet treasury reducible balance fell below 538M NUMN"
			);
		}

		let state = PreUpgradeState {
			chain_id,
			prior_burn_until,
			free: Balances::free_balance(&treasury),
			issuance: Balances::total_issuance(),
			parent,
		};
		Ok(codec::Encode::encode(&state))
	}

	#[cfg(feature = "try-runtime")]
	fn post_upgrade(state: alloc::vec::Vec<u8>) -> Result<(), sp_runtime::TryRuntimeError> {
		let pre = <PreUpgradeState as codec::Decode>::decode(&mut &state[..])
			.map_err(|_| "pre_upgrade state failed to decode")?;

		let treasury = TreasuryAccount::get();
		if pre.chain_id == MAIN_EVM_CHAIN_ID {
			frame_support::ensure!(
				Some(Balances::free_balance(&treasury))
					== pre.free.checked_sub(TREASURY_GENESIS_BURN),
				"treasury free balance did not drop by 538M NUMN"
			);
			frame_support::ensure!(
				Some(Balances::total_issuance())
					== pre.issuance.checked_sub(TREASURY_GENESIS_BURN),
				"total issuance did not drop by 538M NUMN"
			);
			frame_support::ensure!(
				pallet_treasury::Deactivated::<Runtime>::get() == Treasury::pot(),
				"treasury Deactivated out of sync with pot"
			);
			frame_support::ensure!(
				pallet_reward::BurnUntil::<Runtime>::get() == burn_until_for_parent(pre.parent),
				"BurnUntil does not match parent block height"
			);
		} else {
			frame_support::ensure!(
				Balances::free_balance(&treasury) == pre.free,
				"non-mainnet migration altered treasury balance"
			);
			frame_support::ensure!(
				Balances::total_issuance() == pre.issuance,
				"non-mainnet migration altered total issuance"
			);
			frame_support::ensure!(
				pallet_reward::BurnUntil::<Runtime>::get() == pre.prior_burn_until,
				"non-mainnet migration altered BurnUntil"
			);
		}
		Ok(())
	}
}

/// Versioned v0 to v1 migration on `BlockReward`.
pub type BurnGenesisTreasuryAndSetBurnUntil = VersionedMigration<
	0,
	1,
	InnerBurnGenesisTreasury,
	BlockReward,
	<Runtime as frame_system::Config>::DbWeight,
>;

#[cfg(feature = "try-runtime")]
#[derive(codec::Encode, codec::Decode)]
struct PreUpgradeState {
	chain_id: u64,
	prior_burn_until: BlockNumber,
	free: Balance,
	issuance: Balance,
	parent: BlockNumber,
}
