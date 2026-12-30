//! Referendum cancellation and termination use separate tracks. Root handles treasury and bounty rejections.

mod common;

use common::{grant_qualified_identity, new_test_ext};
use frame_support::{
	assert_noop, assert_ok,
	traits::{schedule::DispatchTime, tokens::fungible::Mutate, OriginTrait, StorePreimage},
};
use numen_runtime::{
	configs::{self, governance::pallet_custom_origins},
	AccountId, Balance, Balances, Bounties, Preimage, Referenda, Runtime, RuntimeCall,
	RuntimeOrigin, System, Treasury, UNIT,
};
use pallet_referenda::{ReferendumInfo, ReferendumInfoFor};
use sp_keyring::Sr25519Keyring;
use sp_runtime::DispatchError;

const FUNDS: Balance = 10_000 * UNIT;

fn install_prime() -> AccountId {
	let key = Sr25519Keyring::Ferdie.to_account_id();
	pallet_prime::Key::<Runtime>::put(&key);
	key
}

fn assert_ongoing(index: u32) {
	assert!(
		matches!(ReferendumInfoFor::<Runtime>::get(index), Some(ReferendumInfo::Ongoing(_))),
		"referendum {index} must stay ongoing",
	);
}

fn ongoing_referendum(submitter: &AccountId) -> u32 {
	Balances::set_balance(submitter, FUNDS);
	grant_qualified_identity(submitter);
	let index = pallet_referenda::ReferendumCount::<Runtime>::get();
	let proposal = <Preimage as StorePreimage>::bound(RuntimeCall::System(
		frame_system::Call::remark { remark: b"spend".to_vec() },
	))
	.expect("a remark call bounds inline");
	let track = RuntimeOrigin::from(pallet_custom_origins::Origin::SmallSpender);
	assert_ok!(Referenda::submit(
		RuntimeOrigin::signed(submitter.clone()),
		Box::new(track.caller().clone()),
		proposal,
		DispatchTime::After(1),
	));
	assert_ok!(Referenda::place_decision_deposit(
		RuntimeOrigin::signed(submitter.clone()),
		index,
	));
	index
}

/// Place a bounty proposal, returning its id and the bond reserved for it.
fn proposed_bounty(proposer: &AccountId) -> (u32, Balance) {
	Balances::set_balance(proposer, FUNDS);
	let id = pallet_bounties::BountyCount::<Runtime>::get();
	assert_ok!(Bounties::propose_bounty(
		RuntimeOrigin::signed(proposer.clone()),
		1_000 * UNIT,
		b"work".to_vec(),
	));
	(id, Balances::reserved_balance(proposer))
}

#[test]
fn canceller_track_cancels_referendum() {
	new_test_ext().execute_with(|| {
		let submitter = Sr25519Keyring::Alice.to_account_id();
		let index = ongoing_referendum(&submitter);

		let origin = RuntimeOrigin::from(pallet_custom_origins::Origin::ReferendumCanceller);
		assert_ok!(Referenda::cancel(origin, index));

		assert!(matches!(
			ReferendumInfoFor::<Runtime>::get(index),
			Some(ReferendumInfo::Cancelled(..)),
		));
		assert_ok!(Referenda::refund_decision_deposit(
			RuntimeOrigin::signed(submitter.clone()),
			index,
		));
		assert_ok!(Referenda::refund_submission_deposit(
			RuntimeOrigin::signed(submitter.clone()),
			index,
		));
		assert_eq!(Balances::reserved_balance(&submitter), 0);
		assert_eq!(
			Balances::free_balance(&submitter),
			FUNDS,
			"a cancelled referendum returns both deposits in full",
		);
	});
}

#[test]
fn killer_track_kills_referendum_and_slashes_both_deposits() {
	new_test_ext().execute_with(|| {
		let submitter = Sr25519Keyring::Alice.to_account_id();
		let treasury = configs::TreasuryAccount::get();
		let index = ongoing_referendum(&submitter);
		let deposits = Balances::reserved_balance(&submitter);
		assert!(deposits > 0);

		let origin = RuntimeOrigin::from(pallet_custom_origins::Origin::ReferendumKiller);
		assert_ok!(Referenda::kill(origin, index));

		assert!(matches!(
			ReferendumInfoFor::<Runtime>::get(index),
			Some(ReferendumInfo::Killed(_)),
		));
		assert_eq!(Balances::reserved_balance(&submitter), 0);
		assert_eq!(
			Balances::free_balance(&submitter),
			FUNDS - deposits,
			"a killed referendum forfeits both deposits",
		);
		assert_eq!(
			Balances::free_balance(&treasury),
			deposits,
			"slashed deposits land in the treasury pot",
		);
	});
}

#[test]
fn cancel_referendum_rejects_signatures_and_root() {
	new_test_ext().execute_with(|| {
		let key = install_prime();
		let submitter = Sr25519Keyring::Alice.to_account_id();
		let index = ongoing_referendum(&submitter);
		let outsider = Sr25519Keyring::Bob.to_account_id();

		assert_noop!(
			Referenda::cancel(RuntimeOrigin::signed(outsider), index),
			DispatchError::BadOrigin,
		);
		assert_noop!(Referenda::cancel(RuntimeOrigin::signed(key), index), DispatchError::BadOrigin);
		assert_noop!(Referenda::cancel(RuntimeOrigin::root(), index), DispatchError::BadOrigin);

		assert_ongoing(index);
	});
}

#[test]
fn kill_referendum_rejects_signatures_and_root() {
	new_test_ext().execute_with(|| {
		let key = install_prime();
		let submitter = Sr25519Keyring::Alice.to_account_id();
		let index = ongoing_referendum(&submitter);
		let outsider = Sr25519Keyring::Bob.to_account_id();

		assert_noop!(
			Referenda::kill(RuntimeOrigin::signed(outsider), index),
			DispatchError::BadOrigin,
		);
		assert_noop!(Referenda::kill(RuntimeOrigin::signed(key), index), DispatchError::BadOrigin);
		assert_noop!(Referenda::kill(RuntimeOrigin::root(), index), DispatchError::BadOrigin);

		assert_ongoing(index);
	});
}

#[test]
fn root_closes_proposed_bounty_and_slashes_bond() {
	new_test_ext().execute_with(|| {
		let proposer = Sr25519Keyring::Alice.to_account_id();
		let treasury = configs::TreasuryAccount::get();
		let (id, bond) = proposed_bounty(&proposer);
		assert!(bond > 0);

		assert_ok!(Bounties::close_bounty(RuntimeOrigin::root(), id));

		assert!(
			pallet_bounties::Bounties::<Runtime>::get(id).is_none(),
			"a rejected proposal is removed",
		);
		assert_eq!(Balances::reserved_balance(&proposer), 0);
		assert_eq!(
			Balances::free_balance(&proposer),
			FUNDS - bond,
			"the slashed bond is not returned",
		);
		assert_eq!(
			Balances::free_balance(&treasury),
			bond,
			"the slashed bond lands in the treasury pot",
		);
		System::assert_has_event(pallet_bounties::Event::BountyRejected { index: id, bond }.into());
	});
}

#[test]
fn close_bounty_rejects_signatures() {
	new_test_ext().execute_with(|| {
		let key = install_prime();
		let proposer = Sr25519Keyring::Alice.to_account_id();
		let (id, _) = proposed_bounty(&proposer);
		let outsider = Sr25519Keyring::Bob.to_account_id();

		assert_noop!(
			Bounties::close_bounty(RuntimeOrigin::signed(outsider), id),
			DispatchError::BadOrigin,
		);
		assert_noop!(Bounties::close_bounty(RuntimeOrigin::signed(key), id), DispatchError::BadOrigin);

		assert!(
			pallet_bounties::Bounties::<Runtime>::get(id).is_some(),
			"the proposal survives rejected close attempts",
		);
	});
}

/// Cancel returns the deposits and kill takes them, so neither origin stands
/// in for the other.
#[test]
fn neither_brake_track_stands_in_for_the_other() {
	new_test_ext().execute_with(|| {
		let submitter = Sr25519Keyring::Alice.to_account_id();
		let index = ongoing_referendum(&submitter);

		assert_noop!(
			Referenda::cancel(
				RuntimeOrigin::from(pallet_custom_origins::Origin::ReferendumKiller),
				index,
			),
			DispatchError::BadOrigin,
		);
		assert_noop!(
			Referenda::kill(
				RuntimeOrigin::from(pallet_custom_origins::Origin::ReferendumCanceller),
				index,
			),
			DispatchError::BadOrigin,
		);

		assert_ongoing(index);
	});
}

#[test]
#[allow(deprecated)]
fn only_root_can_remove_a_local_spend_approval() {
	new_test_ext().execute_with(|| {
		let key = install_prime();
		let spender = RuntimeOrigin::from(pallet_custom_origins::Origin::SmallSpender);
		let beneficiary = Sr25519Keyring::Alice.to_account_id();
		let id = Treasury::proposal_count();
		assert_ok!(Treasury::spend_local(spender.clone(), UNIT, beneficiary.into()));
		assert!(Treasury::approvals().contains(&id));

		assert_noop!(Treasury::remove_approval(RuntimeOrigin::signed(key), id), DispatchError::BadOrigin);
		assert_noop!(Treasury::remove_approval(spender, id), DispatchError::BadOrigin);
		assert_ok!(Treasury::remove_approval(RuntimeOrigin::root(), id));
		assert!(!Treasury::approvals().contains(&id));
	});
}

#[test]
fn only_root_can_void_a_pending_spend() {
	new_test_ext().execute_with(|| {
		let key = install_prime();
		let spender = RuntimeOrigin::from(pallet_custom_origins::Origin::SmallSpender);
		let beneficiary = Sr25519Keyring::Alice.to_account_id();
		let id = pallet_treasury::SpendCount::<Runtime>::get();
		assert_ok!(Treasury::spend(spender.clone(), Box::new(()), UNIT, Box::new(beneficiary), None));

		assert_noop!(Treasury::void_spend(RuntimeOrigin::signed(key), id), DispatchError::BadOrigin);
		assert_noop!(Treasury::void_spend(spender, id), DispatchError::BadOrigin);
		assert_ok!(Treasury::void_spend(RuntimeOrigin::root(), id));
		assert!(!pallet_treasury::Spends::<Runtime>::contains_key(id));
	});
}
