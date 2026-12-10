//! Genesis preset balance invariants.

mod common;

use common::preset_ext;
use numen_runtime::{
	genesis_config_presets as presets, Balances, Runtime, Treasury, EXISTENTIAL_DEPOSIT,
};

#[test]
fn testnet_preset_endows_only_system_existential_deposits() {
	preset_ext(presets::TESTNET_RUNTIME_PRESET).execute_with(|| {
		assert_eq!(Treasury::pot(), 0);
		assert_eq!(
			Balances::total_issuance(),
			3 * EXISTENTIAL_DEPOSIT,
			"only treasury, revive pallet, and native ERC-20 proxy existential deposits exist",
		);
		for (_who, account) in frame_system::Account::<Runtime>::iter() {
			assert!(account.data.free <= EXISTENTIAL_DEPOSIT);
			assert_eq!(account.data.reserved, 0);
		}
	});
}
