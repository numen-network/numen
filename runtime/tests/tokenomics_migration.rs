//! Upgrade migration from the genesis treasury schedule to pure-mined supply.
//! Burning 538,000,000 NUMN on a v0 chain preserves non-genesis inflows, keeps
//! `pallet_treasury::Deactivated` and `Balances::active_issuance` in sync
//! before `Treasury::on_initialize`, and sets `BlockReward::BurnUntil` so
//! lifetime supply never exceeds 1,000,000,000 NUMN.

mod common;

use codec::Encode;
use common::{new_test_ext, preset_ext};
use frame_support::{
	assert_ok, assert_storage_noop,
	traits::{
		fungible::{Inspect, Mutate},
		tokens::Preservation,
		Currency, GetStorageVersion, Hooks, OnRuntimeUpgrade, StorageVersion,
	},
};
use numen_runtime::{
	configs::{HalvingInterval, InitialReward, TreasuryAccount, ValidatorPotAccount},
	genesis_config_presets as presets,
	migrations::{
		burn_until_for_parent, BurnGenesisTreasuryAndSetBurnUntil, LEGACY_BLOCK_REWARD, MAX_SUPPLY,
		RETAINED_GENESIS_SUPPLY, TREASURY_GENESIS_BURN,
	},
	AccountId, Balance, Balances, BlockNumber, BlockReward, Executive, Header, Runtime,
	RuntimeEvent, System, Treasury, EXISTENTIAL_DEPOSIT, UNIT,
};
use sp_consensus_pow::POW_ENGINE_ID;
use sp_genesis_builder::DEV_RUNTIME_PRESET;
use sp_keyring::Sr25519Keyring;
use sp_runtime::{traits::Header as _, DigestItem};

fn stamp_pow_author(author: &AccountId) {
	System::deposit_log(DigestItem::PreRuntime(POW_ENGINE_ID, author.encode()));
}

/// Set up a simulated v0 mainnet state right after block `parent_height` under
/// the legacy 16 NUMN schedule, with `12,000,000 * UNIT` disbursed from the
/// genesis treasury and `surplus` returned from circulating fees or slashes.
fn prepare_v0_mainnet_at(parent_height: BlockNumber, surplus: Balance) -> sp_core::H256 {
	StorageVersion::new(0).put::<BlockReward>();
	let treasury = TreasuryAccount::get();
	let recipient = Sr25519Keyring::Alice.to_account_id();
	let miner = Sr25519Keyring::Bob.to_account_id();

	assert_ok!(<Balances as Mutate<AccountId>>::transfer(
		&treasury,
		&recipient,
		12_000_000 * UNIT,
		Preservation::Preserve,
	));
	if surplus > 0 {
		assert_ok!(<Balances as Mutate<AccountId>>::transfer(
			&recipient,
			&treasury,
			surplus,
			Preservation::Preserve,
		));
	}

	let mined = Balance::from(parent_height) * LEGACY_BLOCK_REWARD;
	if mined > 0 {
		let _ = <Balances as Mutate<AccountId>>::mint_into(&miner, mined);
	}

	System::set_block_number(parent_height - 1);
	System::initialize(&parent_height, &System::parent_hash(), &Default::default());
	let _ = Treasury::on_initialize(parent_height);
	let parent_header = System::finalize();
	frame_system::LastRuntimeUpgrade::<Runtime>::kill();
	System::reset_events();
	parent_header.hash()
}

#[test]
fn upgrade_burns_genesis_treasury_keeps_surplus_and_resyncs_inactive_issuance() {
	preset_ext(presets::MAINNET_RUNTIME_PRESET).execute_with(|| {
		let parent_height: BlockNumber = 520_000;
		let surplus: Balance = 1_230 * UNIT + 777;
		let parent_hash = prepare_v0_mainnet_at(parent_height, surplus);

		let treasury = TreasuryAccount::get();
		let issuance_before = Balances::total_issuance();
		let active_before = <Balances as Inspect<AccountId>>::active_issuance();
		assert_eq!(Balances::free_balance(&treasury), TREASURY_GENESIS_BURN + surplus);

		#[cfg(feature = "try-runtime")]
		let pre = BurnGenesisTreasuryAndSetBurnUntil::pre_upgrade().expect("pre_upgrade succeeds");

		let upgrade_header = Header::new(
			parent_height + 1,
			Default::default(),
			Default::default(),
			parent_hash,
			Default::default(),
		);
		let _ = Executive::initialize_block(&upgrade_header);

		#[cfg(feature = "try-runtime")]
		BurnGenesisTreasuryAndSetBurnUntil::post_upgrade(pre).expect("post_upgrade succeeds");

		assert_eq!(BlockReward::on_chain_storage_version(), StorageVersion::new(1));
		assert_eq!(System::block_number(), parent_height + 1);
		assert_eq!(Balances::free_balance(&treasury), surplus);
		assert_eq!(Balances::total_issuance(), issuance_before - TREASURY_GENESIS_BURN);
		assert_eq!(pallet_treasury::Deactivated::<Runtime>::get(), Treasury::pot());
		assert_eq!(<Balances as Inspect<AccountId>>::active_issuance(), active_before);
		assert_eq!(pallet_reward::BurnUntil::<Runtime>::get(), 5_471_997);

		let updated_inactive = System::events().into_iter().any(|record| {
			matches!(
				record.event,
				RuntimeEvent::Treasury(pallet_treasury::Event::UpdatedInactive { .. })
			)
		});
		assert!(!updated_inactive);
	});
}

#[test]
fn upgrade_skips_when_storage_version_already_current() {
	preset_ext(presets::MAINNET_RUNTIME_PRESET).execute_with(|| {
		let _ = prepare_v0_mainnet_at(516_751, 5_000 * UNIT);
		let _ = BurnGenesisTreasuryAndSetBurnUntil::on_runtime_upgrade();
		assert_eq!(BlockReward::on_chain_storage_version(), StorageVersion::new(1));

		let _ = <Balances as Mutate<AccountId>>::mint_into(
			&TreasuryAccount::get(),
			TREASURY_GENESIS_BURN + 100 * UNIT,
		);

		#[cfg(feature = "try-runtime")]
		let pre = BurnGenesisTreasuryAndSetBurnUntil::pre_upgrade().expect("pre_upgrade succeeds");

		assert_storage_noop!({
			let _ = BurnGenesisTreasuryAndSetBurnUntil::on_runtime_upgrade();
		});

		#[cfg(feature = "try-runtime")]
		BurnGenesisTreasuryAndSetBurnUntil::post_upgrade(pre).expect("post_upgrade succeeds");
	});
}

#[test]
fn dev_preset_v0_burns_genesis_treasury_and_sets_burn_until() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		StorageVersion::new(0).put::<BlockReward>();
		let parent_height: BlockNumber = 1;
		System::initialize(&parent_height, &System::parent_hash(), &Default::default());
		let _ = Treasury::on_initialize(parent_height);
		System::reset_events();

		let treasury = TreasuryAccount::get();
		let free_before = Balances::free_balance(&treasury);
		let issuance_before = Balances::total_issuance();
		let active_before = <Balances as Inspect<AccountId>>::active_issuance();
		assert!(free_before >= EXISTENTIAL_DEPOSIT + TREASURY_GENESIS_BURN);

		#[cfg(feature = "try-runtime")]
		let pre = BurnGenesisTreasuryAndSetBurnUntil::pre_upgrade().expect("pre_upgrade succeeds");

		let _ = BurnGenesisTreasuryAndSetBurnUntil::on_runtime_upgrade();

		#[cfg(feature = "try-runtime")]
		BurnGenesisTreasuryAndSetBurnUntil::post_upgrade(pre).expect("post_upgrade succeeds");

		assert_eq!(BlockReward::on_chain_storage_version(), StorageVersion::new(1));
		assert_eq!(Balances::free_balance(&treasury), free_before - TREASURY_GENESIS_BURN);
		assert_eq!(Balances::total_issuance(), issuance_before - TREASURY_GENESIS_BURN);
		assert_eq!(pallet_treasury::Deactivated::<Runtime>::get(), Treasury::pot());
		assert_eq!(<Balances as Inspect<AccountId>>::active_issuance(), active_before);
		assert_eq!(
			pallet_reward::BurnUntil::<Runtime>::get(),
			burn_until_for_parent(parent_height),
		);
		System::assert_has_event(RuntimeEvent::Balances(pallet_balances::Event::Burned {
			who: treasury,
			amount: TREASURY_GENESIS_BURN,
		}));
	});
}

#[test]
fn post_upgrade_schedule_keeps_lifetime_supply_within_one_billion_cap() {
	for parent_height in [1u32, 516_751, 1_234_567] {
		preset_ext(presets::MAINNET_RUNTIME_PRESET).execute_with(|| {
			let _ = prepare_v0_mainnet_at(parent_height, 1_000 * UNIT);
			let system_ed = 2 * EXISTENTIAL_DEPOSIT;

			let _ = BurnGenesisTreasuryAndSetBurnUntil::on_runtime_upgrade();
			let burn_until = pallet_reward::BurnUntil::<Runtime>::get();
			assert_eq!(burn_until, burn_until_for_parent(parent_height));
			assert!(burn_until > parent_height + 1);

			let miner = Sr25519Keyring::Eve.to_account_id();
			System::initialize(&(parent_height + 1), &System::parent_hash(), &Default::default());
			stamp_pow_author(&miner);
			BlockReward::on_finalize(parent_height + 1);
			let _ = System::finalize();
			assert_eq!(Balances::free_balance(&miner), 20 * UNIT);
			assert_eq!(Balances::free_balance(ValidatorPotAccount::get()), 10 * UNIT);

			System::set_block_number(burn_until - 2);
			System::initialize(&(burn_until - 1), &System::parent_hash(), &Default::default());
			stamp_pow_author(&miner);
			BlockReward::on_finalize(burn_until - 1);
			let _ = System::finalize();
			assert_eq!(Balances::free_balance(&miner), 40 * UNIT);
			assert_eq!(Balances::free_balance(ValidatorPotAccount::get()), 20 * UNIT);

			System::initialize(&burn_until, &System::parent_hash(), &Default::default());
			stamp_pow_author(&miner);
			BlockReward::on_finalize(burn_until);
			let _ = System::finalize();
			assert_eq!(Balances::free_balance(&miner), 60 * UNIT);
			assert_eq!(Balances::free_balance(ValidatorPotAccount::get()), 40 * UNIT);

			let interval = u128::from(HalvingInterval::get());
			let initial = InitialReward::get();
			let retained_and_legacy =
				RETAINED_GENESIS_SUPPLY + u128::from(parent_height) * LEGACY_BLOCK_REWARD;
			let burn_window_blocks = u128::from(burn_until - (parent_height + 1));
			let period_zero_full_blocks = (interval - 1) - u128::from(burn_until - 1);
			let mut later_periods = 0u128;
			let mut r = initial / 2;
			while r > 0 {
				later_periods += interval * r;
				r /= 2;
			}
			let lifetime_token_supply = retained_and_legacy
				+ burn_window_blocks * (30 * UNIT)
				+ period_zero_full_blocks * initial
				+ later_periods;

			assert!(lifetime_token_supply <= MAX_SUPPLY);
			assert!(lifetime_token_supply + system_ed <= MAX_SUPPLY);
			assert!(lifetime_token_supply > MAX_SUPPLY - 10 * UNIT);
		});
	}
}

#[test]
fn fresh_chain_skips_upgrade_and_pays_full_block_reward() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		assert_eq!(BlockReward::on_chain_storage_version(), StorageVersion::new(1));

		#[cfg(feature = "try-runtime")]
		let pre = BurnGenesisTreasuryAndSetBurnUntil::pre_upgrade().expect("pre_upgrade succeeds");

		assert_storage_noop!({
			let _ = BurnGenesisTreasuryAndSetBurnUntil::on_runtime_upgrade();
		});

		#[cfg(feature = "try-runtime")]
		BurnGenesisTreasuryAndSetBurnUntil::post_upgrade(pre).expect("post_upgrade succeeds");

		assert_eq!(pallet_reward::BurnUntil::<Runtime>::get(), 0);

		let miner = Sr25519Keyring::Eve.to_account_id();
		let miner_before = Balances::free_balance(&miner);
		System::initialize(&1, &System::parent_hash(), &Default::default());
		stamp_pow_author(&miner);
		BlockReward::on_finalize(1);
		assert_eq!(Balances::free_balance(&miner), miner_before + 20 * UNIT);
		assert_eq!(Balances::free_balance(ValidatorPotAccount::get()), 20 * UNIT);
	});
}

#[test]
fn treasury_one_plank_below_burn_threshold_skips_burn_and_fails_pre_upgrade() {
	new_test_ext().execute_with(|| {
		StorageVersion::new(0).put::<BlockReward>();
		let treasury = TreasuryAccount::get();
		let short = EXISTENTIAL_DEPOSIT + TREASURY_GENESIS_BURN - 1;
		<Balances as Currency<AccountId>>::make_free_balance_be(&treasury, short);

		#[cfg(feature = "try-runtime")]
		assert!(BurnGenesisTreasuryAndSetBurnUntil::pre_upgrade().is_err());

		let _ = BurnGenesisTreasuryAndSetBurnUntil::on_runtime_upgrade();
		assert_eq!(Balances::free_balance(&treasury), short);
		assert_eq!(pallet_reward::BurnUntil::<Runtime>::get(), 0);
	});
}

#[test]
fn treasury_at_exact_burn_threshold_triggers_migration() {
	new_test_ext().execute_with(|| {
		StorageVersion::new(0).put::<BlockReward>();
		System::set_block_number(0);
		let treasury = TreasuryAccount::get();
		let exact = EXISTENTIAL_DEPOSIT + TREASURY_GENESIS_BURN;
		<Balances as Currency<AccountId>>::make_free_balance_be(&treasury, exact);
		<Balances as Currency<AccountId>>::deactivate(TREASURY_GENESIS_BURN);
		pallet_treasury::Deactivated::<Runtime>::put(TREASURY_GENESIS_BURN);

		#[cfg(feature = "try-runtime")]
		let pre = BurnGenesisTreasuryAndSetBurnUntil::pre_upgrade().expect("pre_upgrade succeeds");

		let _ = BurnGenesisTreasuryAndSetBurnUntil::on_runtime_upgrade();

		#[cfg(feature = "try-runtime")]
		BurnGenesisTreasuryAndSetBurnUntil::post_upgrade(pre).expect("post_upgrade succeeds");

		assert_eq!(BlockReward::on_chain_storage_version(), StorageVersion::new(1));
		assert_eq!(Balances::free_balance(&treasury), EXISTENTIAL_DEPOSIT);
		assert_eq!(Balances::total_issuance(), EXISTENTIAL_DEPOSIT);
		assert_eq!(pallet_treasury::Deactivated::<Runtime>::get(), 0);
		assert_eq!(pallet_reward::BurnUntil::<Runtime>::get(), burn_until_for_parent(0));
	});
}
