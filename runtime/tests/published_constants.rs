//! Constants the runtime publishes for off chain callers.
//!
//! Each one restates a value that the static metadata cannot otherwise reach.
//! A published copy is only worth having while it still agrees with the thing
//! it speaks for, so each gets pinned to its source here.

mod common;

use codec::{Decode, Encode};
use common::{grant_qualified_identity, new_test_ext, preset_ext, signed_immortal};
use frame_support::{
	__private::metadata::{RuntimeMetadata, RuntimeMetadataPrefixed},
	assert_noop, assert_ok,
	traits::{
		schedule::DispatchTime,
		tokens::fungible::{InspectHold, Mutate},
		EnsureOrigin, Hooks, OriginTrait,
	},
	weights::Weight,
};
use numen_runtime::{
	balances_erc20::IBalancesErc20,
	configs::{
		governance::{pallet_custom_origins, Submitter, TracksInfo, TreasurySpender},
		ValidatorBondEscrowAccount, ValidatorPotAccount, MINER_FEE_SHARE,
	},
	dispatch_precompile::IDispatch,
	AccountId, Authorship, Balance, Balances, BlockReward, Executive, OriginCaller, Preimage,
	Referenda, Revive, Runtime, RuntimeCall, RuntimeHoldReason, RuntimeOrigin, System, Vesting,
	UNIT,
};
use pallet_referenda::TracksInfo as _;
use pallet_revive::{precompiles::alloy::sol_types::SolCall, ExecConfig, TransactionLimits};
use sp_consensus_pow::POW_ENGINE_ID;
use sp_core::{H160, U256};
use sp_keyring::Sr25519Keyring;
use sp_runtime::{Digest, DigestItem, DispatchError};

const FUNDS: Balance = 10_000 * UNIT;

const PREIMAGE_HOLD: RuntimeHoldReason =
	RuntimeHoldReason::Preimage(pallet_preimage::HoldReason::Preimage);

/// SCALE payload the metadata carries for one published constant.
fn published(pallet: &str, constant: &str) -> Vec<u8> {
	let RuntimeMetadataPrefixed(_, metadata) = new_test_ext().execute_with(Runtime::metadata);
	let RuntimeMetadata::V14(v14) = metadata else {
		panic!("construct_runtime hands back V14");
	};
	v14.pallets
		.iter()
		.find(|p| p.name == pallet)
		.unwrap_or_else(|| panic!("{pallet} is in the runtime"))
		.constants
		.iter()
		.find(|c| c.name == constant)
		.unwrap_or_else(|| panic!("{pallet} publishes {constant}"))
		.value
		.clone()
}

fn spend_caps() -> Vec<(u16, pallet_custom_origins::Origin, Balance)> {
	Decode::decode(&mut &published("Origins", "SpendCaps")[..])
		.expect("SpendCaps is published as a track keyed list of origins and ceilings")
}

fn track_origins() -> Vec<(u16, OriginCaller, Submitter)> {
	Decode::decode(&mut &published("Origins", "TrackOrigins")[..])
		.expect("TrackOrigins is published as a track keyed list of origins and submitters")
}

#[test]
fn published_track_origins_cover_every_track_and_route_back() {
	let published = track_origins();
	assert!(!published.is_empty(), "TrackOrigins must not be empty");
	let published_ids: Vec<u16> = published.iter().map(|(id, _, _)| *id).collect();
	let track_ids: Vec<u16> = TracksInfo::tracks().map(|track| track.id).collect();
	assert_eq!(published_ids, track_ids);

	for (id, origin, _) in &published {
		assert_eq!(TracksInfo::track_for(origin), Ok(*id), "track {id}");
	}
}

#[test]
fn published_track_submitters_match_referendum_submission_gate() {
	let origins = track_origins();
	assert!(!origins.is_empty(), "TrackOrigins must not be empty");

	new_test_ext().execute_with(|| {
		let plain = Sr25519Keyring::Alice.to_account_id();
		let qualified = Sr25519Keyring::Bob.to_account_id();
		let prime = Sr25519Keyring::Charlie.to_account_id();

		for who in [&plain, &qualified, &prime] {
			Balances::set_balance(who, FUNDS);
		}
		grant_qualified_identity(&qualified);
		pallet_prime::Key::<Runtime>::put(&prime);

		let call = RuntimeCall::System(frame_system::Call::remark { remark: vec![] });
		let proposal =
			frame_support::traits::Bounded::Inline(call.encode().try_into().expect("fits inline"));
		let mut expected_count = pallet_referenda::ReferendumCount::<Runtime>::get();

		for (_, origin, submitter) in origins {
			let (allowed, rejected) = match submitter {
				Submitter::QualifiedIdentity => (&qualified, &prime),
				Submitter::Prime => (&prime, &qualified),
			};
			for unauthorized in [&plain, rejected] {
				assert_noop!(
					Referenda::submit(
						RuntimeOrigin::signed(unauthorized.clone()),
						Box::new(origin.clone()),
						proposal.clone(),
						DispatchTime::After(0),
					),
					DispatchError::BadOrigin,
				);
				assert_eq!(pallet_referenda::ReferendumCount::<Runtime>::get(), expected_count);
			}
			assert_ok!(Referenda::submit(
				RuntimeOrigin::signed(allowed.clone()),
				Box::new(origin),
				proposal.clone(),
				DispatchTime::After(0),
			));
			let index = expected_count;
			expected_count += 1;
			assert_eq!(pallet_referenda::ReferendumCount::<Runtime>::get(), expected_count);
			assert!(pallet_referenda::ReferendumInfoFor::<Runtime>::contains_key(index));
		}
	});
}

/// The caps exist so a caller can size a proposal without submitting it. That
/// only holds while the published figure is the figure the origin hands out.
#[test]
fn every_published_cap_is_what_its_spender_origin_releases() {
	let caps = spend_caps();
	assert!(!caps.is_empty(), "the runtime publishes at least one spender track");

	for (id, origin, cap) in caps {
		let Ok(released) = TreasurySpender::try_origin(RuntimeOrigin::from(origin)) else {
			panic!("the origin published for track {id} clears TreasurySpender");
		};

		assert_eq!(cap, released, "track {id}");
	}
}

/// A cap is published under a track id so a caller can size a proposal against
/// the track it would run on. Renumbering a track without moving its cap
/// points the figure at somebody else's referendum.
#[test]
fn every_published_cap_sits_on_the_track_its_origin_dispatches_under() {
	for (id, origin, _) in spend_caps() {
		let caller = RuntimeOrigin::from(origin).caller().clone();

		assert_eq!(TracksInfo::track_for(&caller), Ok(id));
		assert!(TracksInfo::info(id).is_some(), "track {id}");
	}
}

/// A wallet quotes the hold on a referendum text before anyone signs for it.
/// Noting at two lengths tells the flat part apart from the per byte part, so a
/// published figure that drifts from what the pallet charges cannot hide inside
/// the sum.
#[test]
fn published_preimage_terms_are_what_noting_bytes_holds() {
	let base: Balance = Decode::decode(&mut &published("Origins", "PreimageBaseDeposit")[..])
		.expect("PreimageBaseDeposit is published as a balance");
	let per_byte: Balance = Decode::decode(&mut &published("Origins", "PreimageByteDeposit")[..])
		.expect("PreimageByteDeposit is published as a balance");

	new_test_ext().execute_with(|| {
		for (keyring, len) in [(Sr25519Keyring::Alice, 1usize), (Sr25519Keyring::Bob, 4_096)] {
			let who = keyring.to_account_id();
			Balances::set_balance(&who, FUNDS);

			assert_ok!(Preimage::note_preimage(
				RuntimeOrigin::signed(who.clone()),
				vec![0u8; len]
			));

			assert_eq!(
				Balances::balance_on_hold(&PREIMAGE_HOLD, &who),
				base + per_byte * len as Balance,
				"{len} bytes",
			);
		}
	});
}

/// An external miner reads this to decide whether it speaks the protocol this
/// chain verifies. A stale copy sends it off hashing work no block will take.
#[test]
fn published_protocol_is_the_one_the_runtime_verifies_against() {
	let protocol: Vec<u8> = Decode::decode(&mut &published("Poscan", "Protocol")[..])
		.expect("Protocol is published as bytes");

	assert_eq!(protocol, poscan::POSCAN_PROTOCOL);
}

/// An indexer picks the PoW seal out of a block's digest logs by this tag, so a
/// wrong copy makes every block look like it carries no seal at all.
#[test]
fn published_engine_is_the_one_the_digest_carries() {
	let engine: [u8; 4] = Decode::decode(&mut &published("Poscan", "Engine")[..])
		.expect("Engine is published as four bytes");

	assert_eq!(engine, sp_consensus_pow::POW_ENGINE_ID);
}

/// A wallet builds its withdraw call against this address and an indexer
/// filters it out of token listings, so the published copy has to be the
/// address the token answers at.
#[test]
fn published_balances_erc20_is_where_the_token_answers() {
	let address: H160 = Decode::decode(&mut &published("Precompiles", "BalancesErc20")[..])
		.expect("BalancesErc20 is published as a twenty byte address");

	preset_ext(sp_genesis_builder::DEV_RUNTIME_PRESET).execute_with(|| {
		let output = Revive::bare_call(
			RuntimeOrigin::signed(Sr25519Keyring::Alice.to_account_id()),
			address,
			U256::zero(),
			TransactionLimits::WeightAndDeposit {
				weight_limit: Weight::from_parts(500_000_000_000, 5 * 1024 * 1024),
				deposit_limit: UNIT,
			},
			IBalancesErc20::nameCall {}.abi_encode(),
			&ExecConfig::new_substrate_tx(),
		)
		.result
		.expect("the call executes");

		assert_eq!(IBalancesErc20::nameCall::abi_decode_returns(&output.data).unwrap(), "Numen");
	});
}

/// Wallets route EVM governance and vesting calls to this address, so the
/// published constant has to match where the precompile listens.
#[test]
fn published_dispatch_is_where_the_dispatcher_answers() {
	let address: H160 = Decode::decode(&mut &published("Precompiles", "Dispatch")[..])
		.expect("Dispatch is published as a twenty byte address");

	preset_ext(sp_genesis_builder::DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let grant = RuntimeCall::Vesting(pallet_vesting::Call::vested_transfer {
			target: sp_runtime::MultiAddress::Id(bob.clone()),
			schedule: pallet_vesting::VestingInfo::new(100 * UNIT, UNIT, 1),
		});
		let output = Revive::bare_call(
			RuntimeOrigin::signed(alice),
			address,
			U256::zero(),
			TransactionLimits::WeightAndDeposit {
				weight_limit: Weight::from_parts(500_000_000_000, 5 * 1024 * 1024),
				deposit_limit: UNIT,
			},
			IDispatch::dispatchCall { call: grant.encode().into() }.abi_encode(),
			&ExecConfig::new_substrate_tx(),
		)
		.result
		.expect("the call executes");

		assert!(!output.did_revert());
		assert_eq!(Vesting::vesting(bob).map(|s| s.len()), Some(1));
	});
}

#[test]
fn published_validator_reward_pot_receives_block_rewards_and_fees() {
	let pot: AccountId = Decode::decode(&mut &published("Validator", "RewardPot")[..])
		.expect("Validator.RewardPot is published as an AccountId");
	assert_eq!(pot, ValidatorPotAccount::get());

	preset_ext(sp_genesis_builder::DEV_RUNTIME_PRESET).execute_with(|| {
		let miner = Sr25519Keyring::Bob.to_account_id();
		let payer = Sr25519Keyring::Alice.to_account_id();
		let digest = Digest { logs: vec![DigestItem::PreRuntime(POW_ENGINE_ID, miner.encode())] };

		System::initialize(&1, &System::parent_hash(), &digest);
		frame_system::BlockHash::<Runtime>::insert(0, System::parent_hash());
		let _ = Authorship::on_initialize(1);

		let payer_before = Balances::free_balance(&payer);
		let xt = signed_immortal(
			Sr25519Keyring::Alice,
			0,
			RuntimeCall::System(frame_system::Call::remark { remark: vec![] }),
		);
		assert_ok!(Executive::apply_extrinsic(xt).expect("remark executes"));
		let fee_paid = payer_before - Balances::free_balance(&payer);
		assert!(fee_paid > 0);

		BlockReward::on_finalize(1);

		let expected_pot_fee = fee_paid - MINER_FEE_SHARE * fee_paid;
		assert_eq!(Balances::free_balance(&pot), 20 * UNIT + expected_pot_fee);
	});
}

#[test]
fn published_validator_bond_escrow_receives_bonded_stake() {
	use frame_support::traits::fungible::Mutate;

	let escrow: AccountId = Decode::decode(&mut &published("Validator", "BondEscrow")[..])
		.expect("Validator.BondEscrow is published as an AccountId");
	assert_eq!(escrow, ValidatorBondEscrowAccount::get());

	preset_ext(sp_genesis_builder::DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bond: Balance = <numen_runtime::Runtime as pallet_validator::Config>::MinBond::get();
		Balances::set_balance(&alice, bond * 2);
		assert_ok!(numen_runtime::Validator::lock(RuntimeOrigin::signed(alice), bond));
		assert_eq!(Balances::free_balance(&escrow), bond);
	});
}
