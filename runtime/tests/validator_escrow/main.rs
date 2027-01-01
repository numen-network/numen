//! Runtime tests for validator escrow, weighted GRANDPA authority changes,
//! active issuance in OpenGov, and vesting restrictions.

#[path = "../common/mod.rs"]
mod common;

pub(crate) use codec::{Decode, Encode, MaxEncodedLen};
pub(crate) use common::{grant_qualified_identity, new_test_ext, preset_ext};
pub(crate) use frame_support::{
	assert_noop, assert_ok, assert_storage_noop,
	dispatch::Pays,
	traits::{
		fungible::{Inspect, Mutate},
		Get, Hooks, OneSessionHandler,
	},
	BoundedVec,
};
pub(crate) use numen_runtime::{
	configs::{
		GrandpaSetEquivocationSystem, GrandpaWeightInfo, TreasuryAccount,
		ValidatorBondEscrowAccount, ValidatorMaxCount, ValidatorPotAccount,
		WeightedGrandpaSessionHandler,
	},
	AccountId, Balance, Balances, BlockNumber, Executive, Grandpa, Header,
	Runtime, RuntimeCall, RuntimeEvent, RuntimeOrigin, Session, SessionKeys, System, Treasury,
	UncheckedExtrinsic, Validator, Vesting, EXISTENTIAL_DEPOSIT, UNIT,
};
pub(crate) use pallet_validator::{BondInfo, SignedPrecommit, ValidatorBonds, ValidatorStatus};
pub(crate) use pallet_vesting::VestingInfo;
pub(crate) use sp_consensus_grandpa::{
	localized_payload, AuthorityId as GrandpaId, AuthoritySignature as GrandpaSig, Commit,
	EquivocationProof, Message, Precommit, Prevote, KEY_TYPE as GRANDPA_KEY_TYPE,
};
pub(crate) use sp_core::{proof_of_possession::ProofOfPossessionGenerator, Pair, H256};
pub(crate) use sp_genesis_builder::DEV_RUNTIME_PRESET;
pub(crate) use sp_keyring::{Ed25519Keyring, Sr25519Keyring};
pub(crate) use sp_runtime::{
	traits::{Header as HeaderT, StaticLookup},
	transaction_validity::{InvalidTransaction, TransactionSource},
};

pub(crate) fn min_bond() -> Balance {
	<Runtime as pallet_validator::Config>::MinBond::get()
}

pub(crate) fn min_weight() -> u64 {
	let unit: Balance = <Runtime as pallet_validator::Config>::WeightUnit::get();
	u64::try_from(min_bond() / unit).expect("min_weight fits u64")
}

pub(crate) fn session_period() -> BlockNumber {
	<Runtime as pallet_validator::Config>::SessionPeriod::get()
}

pub(crate) fn unbonding_duration() -> BlockNumber {
	<Runtime as pallet_validator::Config>::UnbondingDuration::get()
}

pub(crate) fn rejoin_cooldown_period() -> BlockNumber {
	<Runtime as pallet_validator::Config>::RejoinCooldownPeriod::get()
}

pub(crate) fn expected_unlock_block(now: BlockNumber) -> BlockNumber {
	let period = session_period();
	let offset = <Runtime as pallet_validator::Config>::SessionOffset::get();
	assert_eq!(offset, 0);
	now.saturating_add(unbonding_duration()).div_ceil(period) * period
}

pub(crate) fn assert_escrow_accounting_exact(expected_total: Balance) {
	assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), expected_total);
	assert_eq!(Balances::free_balance(ValidatorBondEscrowAccount::get()), expected_total);
	assert_eq!(
		Balances::inactive_issuance(),
		pallet_treasury::Deactivated::<Runtime>::get() + expected_total,
	);
}

pub(crate) fn assert_unbonding_scheduled(
	who: &AccountId,
	expected_amount: Balance,
	expected_status: ValidatorStatus,
	expected_unlock: BlockNumber,
	expected_total_count: u32,
	expected_cursor: BlockNumber,
	check_event: bool,
) {
	assert_eq!(
		ValidatorBonds::<Runtime>::get(who),
		Some(BondInfo {
			amount: expected_amount,
			unlock_block: Some(expected_unlock),
			status: expected_status,
		}),
	);
	assert!(pallet_validator::UnbondingAt::<Runtime>::contains_key(expected_unlock, who));
	assert_eq!(pallet_validator::TotalUnbondingCount::<Runtime>::get(), expected_total_count);
	assert_eq!(pallet_validator::UnbondingCursor::<Runtime>::get(), expected_cursor);
	if check_event {
		assert!(System::events().iter().any(|r| {
			r.event
				== RuntimeEvent::Validator(pallet_validator::Event::UnbondingScheduled {
					who: who.clone(),
					amount: expected_amount,
					unlock_block: expected_unlock,
				})
		}));
	}
}

pub(crate) fn set_grandpa_keys(who: &AccountId, keyring: Ed25519Keyring) {
	let mut pair = keyring.pair();
	let proof = pair.generate_proof_of_possession(&who.encode()).encode();
	assert_ok!(Session::set_keys(
		RuntimeOrigin::signed(who.clone()),
		SessionKeys {
			grandpa: GrandpaId::from(keyring.public()),
		},
		proof,
	));
}

pub(crate) fn rotate_to_next_session() {
	let period = session_period();
	let now = System::block_number();
	let next = ((now / period) + 1) * period;
	System::set_block_number(next);
	let _ = Session::on_initialize(next);
}

pub(crate) fn rotate_to_next_session_with_finality() {
	pallet_validator::CurrentSessionSnapshot::<Runtime>::mutate(|maybe_snap| {
		if let Some(snap) = maybe_snap {
			snap.finality_advanced = true;
		}
	});
	rotate_to_next_session();
	Grandpa::on_finalize(System::block_number());
}

pub(crate) fn build_prevote_equivocation_proof(
	set_id: sp_consensus_grandpa::SetId,
	round_number: u64,
	keyring: Ed25519Keyring,
	target_number: BlockNumber,
) -> EquivocationProof<H256, BlockNumber> {
	let pair = keyring.pair();
	let identity = GrandpaId::from(keyring.public());
	let first_vote = Prevote::<Header> {
		target_hash: H256::repeat_byte(0x11),
		target_number,
	};
	let second_vote = Prevote::<Header> {
		target_hash: H256::repeat_byte(0x22),
		target_number,
	};
	let first_sig = GrandpaSig::from(pair.sign(&localized_payload(
		round_number,
		set_id,
		&Message::<Header>::Prevote(first_vote.clone()),
	)));
	let second_sig = GrandpaSig::from(pair.sign(&localized_payload(
		round_number,
		set_id,
		&Message::<Header>::Prevote(second_vote.clone()),
	)));
	let encoded = (
		set_id,
		0u8,
		round_number,
		identity,
		(first_vote, first_sig),
		(second_vote, second_sig),
	)
		.encode();
	EquivocationProof::decode(&mut &encoded[..]).expect("SCALE-encoded prevote equivocation proof")
}

pub(crate) fn build_v0_historical_session_proof(
	session: u32,
	entries: &[(AccountId, GrandpaId)],
	target_key: &GrandpaId,
) -> (H256, sp_session::MembershipProof) {
	use sp_runtime::traits::BlakeTwo256;
	use sp_trie::{
		LayoutV0, MemoryDB, Recorder, StorageProof, Trie, TrieDBBuilder, TrieDBMutBuilder, TrieMut,
	};

	let im_online_key_type = sp_core::crypto::KeyTypeId(*b"imon");
	let mut db = MemoryDB::<BlakeTwo256>::default();
	let mut root = H256::zero();
	{
		let mut trie = TrieDBMutBuilder::<LayoutV0<BlakeTwo256>>::new(&mut db, &mut root).build();
		for (idx, (validator, gran_key)) in entries.iter().enumerate() {
			let idx_u32 = idx as u32;
			let imon_raw = [idx as u8 + 0x11; 32];
			(GRANDPA_KEY_TYPE, AsRef::<[u8]>::as_ref(gran_key))
				.using_encoded(|k| idx_u32.using_encoded(|v| trie.insert(k, v)))
				.unwrap();
			(im_online_key_type, &imon_raw[..])
				.using_encoded(|k| idx_u32.using_encoded(|v| trie.insert(k, v)))
				.unwrap();
			idx_u32
				.using_encoded(|k| (validator, ()).using_encoded(|v| trie.insert(k, v)))
				.unwrap();
		}
	}
	let mut recorder = Recorder::<LayoutV0<BlakeTwo256>>::new();
	{
		let trie = TrieDBBuilder::<LayoutV0<BlakeTwo256>>::new(&db, &root)
			.with_recorder(&mut recorder)
			.build();
		let raw_idx = (GRANDPA_KEY_TYPE, AsRef::<[u8]>::as_ref(target_key))
			.using_encoded(|k| trie.get(k))
			.unwrap()
			.unwrap();
		let idx_u32 = u32::decode(&mut &raw_idx[..]).unwrap();
		let _ = idx_u32.using_encoded(|k| trie.get(k)).unwrap().unwrap();
	}
	let trie_nodes: Vec<Vec<u8>> =
		StorageProof::new(recorder.drain().into_iter().map(|n| n.data))
			.into_nodes()
			.into_iter()
			.collect();
	(
		root,
		sp_session::MembershipProof {
			session,
			trie_nodes,
			validator_count: entries.len() as u32,
		},
	)
}

pub(crate) fn sign_test_commit(
	set_id: u64,
	round: u64,
	target_number: BlockNumber,
	target_hash: H256,
	signers: &[Ed25519Keyring],
) -> Commit<Header> {
	let precommits = signers
		.iter()
		.map(|kr| SignedPrecommit {
			precommit: Precommit::<Header> {
				target_hash,
				target_number,
			},
			signature: GrandpaSig::from(kr.pair().sign(&localized_payload(
				round,
				set_id,
				&Message::<Header>::Precommit(Precommit::<Header> {
					target_hash,
					target_number,
				}),
			))),
			id: GrandpaId::from(kr.public()),
		})
		.collect();
	Commit::<Header> {
		target_hash,
		target_number,
		precommits,
	}
}

pub(crate) fn produce_block_with_inherents(
	parent: H256,
	author: Option<&AccountId>,
	validator_payload: Option<pallet_validator::ValidatorInherentPayload<AccountId, Header>>,
	extra_xts: Vec<UncheckedExtrinsic>,
) -> Header {
	use sp_block_builder::runtime_decl_for_block_builder::BlockBuilderV6;
	use sp_runtime::{generic::DigestItem, traits::Block as BlockT};

	let next = System::block_number() + 1;
	let mut digest = sp_runtime::Digest::default();
	if let Some(who) = author {
		digest.logs.push(DigestItem::PreRuntime(
			sp_consensus_pow::POW_ENGINE_ID,
			who.encode(),
		));
	}
	let header = Header::new(next, Default::default(), Default::default(), parent, digest);
	let mut inh = sp_inherents::InherentData::new();
	let ts_ms = pallet_timestamp::Now::<Runtime>::get()
		.saturating_add(10_000)
		.max(u64::from(next) * 10_000);
	inh.put_data(sp_timestamp::INHERENT_IDENTIFIER, &ts_ms).unwrap();
	if let Some(payload) = validator_payload {
		inh.put_data(pallet_validator::INHERENT_IDENTIFIER, &payload)
			.unwrap();
	}
	let inherents =
		<Runtime as BlockBuilderV6<numen_runtime::Block>>::inherent_extrinsics(inh.clone());
	let check = <Runtime as BlockBuilderV6<numen_runtime::Block>>::check_inherents(
		numen_runtime::Block::new(header.clone(), inherents.clone()).into(),
		inh,
	);
	assert!(check.ok(), "check_inherents failed");

	let _ = Executive::initialize_block(&header);
	for xt in inherents {
		assert!(Executive::apply_extrinsic(xt).unwrap().is_ok());
	}
	for xt in extra_xts {
		assert!(Executive::apply_extrinsic(xt).unwrap().is_ok());
	}
	Executive::finalize_block()
}

pub(crate) fn anchor_online_session(round: u64, signers: &[Ed25519Keyring]) -> H256 {
	let set_id = Grandpa::current_set_id();
	let header = produce_block_with_inherents(
		System::block_hash(System::block_number()),
		None,
		None,
		Vec::new(),
	);
	let commit = sign_test_commit(set_id, round, *header.number(), header.hash(), signers);
	let payload = pallet_validator::ValidatorInherentPayload::AnchorCommit {
		set_id,
		round,
		commit: commit.into(),
		votes_ancestries: Vec::new(),
	};
	let anchored = produce_block_with_inherents(header.hash(), None, Some(payload), Vec::new());
	assert!(
		pallet_validator::CurrentSessionSnapshot::<Runtime>::get()
			.unwrap()
			.finality_advanced
	);
	anchored.hash()
}

pub(crate) fn assert_equivocation_events(who: &AccountId, amount: Balance) {
	use pallet_validator::{Event, KickReason};
	let reason = KickReason::Equivocation;
	System::assert_has_event(RuntimeEvent::Validator(Event::EquivocationReported {
		who: who.clone(),
	}));
	System::assert_has_event(RuntimeEvent::Validator(Event::ValidatorSlashed {
		who: who.clone(),
		amount,
		reason,
	}));
	System::assert_has_event(RuntimeEvent::Validator(Event::ValidatorKicked {
		who: who.clone(),
		reason,
	}));
}

mod staking_and_inherents;
mod grandpa_and_forced;
mod quality_api;
mod equivocation;
