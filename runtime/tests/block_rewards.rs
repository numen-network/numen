//! Block reward distribution and the mainnet supply cap.

mod common;

use codec::Encode;
use common::{new_test_ext, preset_ext};
use frame_support::traits::Hooks;
use numen_runtime::{
	configs::{HalvingInterval, ValidatorPotAccount},
	Balance, Balances, BlockNumber, BlockReward, Runtime, System, UNIT,
};
use sp_consensus_pow::POW_ENGINE_ID;
use sp_genesis_builder::DEV_RUNTIME_PRESET;
use sp_keyring::Sr25519Keyring;
use sp_runtime::{Digest, DigestItem};

// Mainnet state after the first block with the new reward schedule.
const SNAPSHOT_HEIGHT: BlockNumber = 932_490;
const BURN_UNTIL: BlockNumber = 4_894_513;
const SNAPSHOT_ISSUANCE: Balance = 76_919_854 * UNIT + 103;

fn pay_block_reward(height: BlockNumber) -> (Balance, Balance) {
	let miner = Sr25519Keyring::Eve.to_account_id();
	let pot = ValidatorPotAccount::get();
	let digest = Digest { logs: vec![DigestItem::PreRuntime(POW_ENGINE_ID, miner.encode())] };
	System::set_block_number(height - 1);
	System::initialize(&height, &System::parent_hash(), &digest);
	let miner_before = Balances::free_balance(&miner);
	let pot_before = Balances::free_balance(&pot);
	let issuance_before = Balances::total_issuance();
	BlockReward::on_finalize(height);
	let miner_reward = Balances::free_balance(&miner) - miner_before;
	let pot_reward = Balances::free_balance(&pot) - pot_before;
	assert_eq!(Balances::total_issuance() - issuance_before, miner_reward + pot_reward);
	(miner_reward, pot_reward)
}

fn mainnet_reward_at(height: BlockNumber) -> (Balance, Balance) {
	new_test_ext().execute_with(|| {
		pallet_reward::BurnUntil::<Runtime>::put(BURN_UNTIL);
		pay_block_reward(height)
	})
}

#[test]
fn validator_pot_share_doubles_at_burn_until() {
	assert_eq!(mainnet_reward_at(BURN_UNTIL - 1), (20 * UNIT, 10 * UNIT));
	assert_eq!(mainnet_reward_at(BURN_UNTIL), (20 * UNIT, 20 * UNIT));
	assert_eq!(mainnet_reward_at(BURN_UNTIL + 1), (20 * UNIT, 20 * UNIT));
}

#[test]
fn mainnet_lifetime_issuance_stays_within_one_billion_numn() {
	let cap = 1_000_000_000 * UNIT;
	let interval = HalvingInterval::get();
	let mut issuance = SNAPSHOT_ISSUANCE;
	let mut start = SNAPSHOT_HEIGHT + 1;

	// Sample the first block of each period with a constant payout.
	for end in std::iter::once(BURN_UNTIL).chain((1..).map(|i| i * interval)) {
		let (miner, pot) = mainnet_reward_at(start);
		if miner + pot == 0 {
			break;
		}
		issuance += Balance::from(end - start) * (miner + pot);
		start = end;
	}
	assert!(issuance <= cap);
	assert!(issuance > cap - 10 * UNIT);
}

#[test]
fn fresh_chain_pays_the_full_reward_from_block_one() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		assert_eq!(pallet_reward::BurnUntil::<Runtime>::get(), 0);
		assert_eq!(pay_block_reward(1), (20 * UNIT, 20 * UNIT));
	});
}
