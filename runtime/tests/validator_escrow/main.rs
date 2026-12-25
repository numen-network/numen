//! End-to-end runtime tests for validator escrow staking, weighted GRANDPA
//! authority changes, OpenGov active-issuance exclusion, vesting isolation,
//! and the v0 -> v1 migration removing `pallet-im-online`.

#[path = "../common/mod.rs"]
mod common;

pub(crate) use codec::{Decode, Encode, MaxEncodedLen};
pub(crate) use common::{grant_qualified_identity, new_test_ext, preset_ext};
pub(crate) use frame_support::{
	assert_noop, assert_ok, assert_storage_noop,
	dispatch::Pays,
	traits::{
		fungible::{Inspect, Mutate},
		Get, GetStorageVersion, Hooks, LockableCurrency, OnRuntimeUpgrade,
		OneSessionHandler, StorageVersion, WithdrawReasons,
	},
	BoundedVec, StorageHasher, Twox64Concat,
};
pub(crate) use numen_runtime::{
	configs::{
		GrandpaSetEquivocationSystem, GrandpaWeightInfo, TreasuryAccount,
		ValidatorBondEscrowAccount, ValidatorMaxCount, ValidatorPotAccount,
		WeightedGrandpaSessionHandler,
	},
	genesis_config_presets as presets,
	migrations::{
		burn_until_for_parent, LegacySessionKeys, MigrateValidatorEscrowAndRemoveImOnline,
		TREASURY_GENESIS_BURN,
	},
	AccountId, Balance, Balances, BlockNumber, BlockReward, Executive, Grandpa, Header,
	Runtime, RuntimeCall, RuntimeEvent, RuntimeOrigin, Session, SessionKeys, System, Treasury,
	UncheckedExtrinsic, Validator, Vesting, DAYS, EXISTENTIAL_DEPOSIT, UNIT,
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

pub(crate) const LEGACY_LOCK_DURATION: BlockNumber = 180 * DAYS;

pub(crate) fn unbonding_duration() -> BlockNumber {
	<Runtime as pallet_validator::Config>::UnbondingDuration::get()
}

pub(crate) fn rejoin_cooldown_period() -> BlockNumber {
	<Runtime as pallet_validator::Config>::RejoinCooldownPeriod::get()
}

pub(crate) fn expected_aligned_session_start(parent_height: BlockNumber) -> BlockNumber {
	let period = session_period();
	let offset = <Runtime as pallet_validator::Config>::SessionOffset::get();
	assert_eq!(offset, 0);
	parent_height - (parent_height % period)
}

pub(crate) fn expected_unlock_block(now: BlockNumber) -> BlockNumber {
	let period = session_period();
	let offset = <Runtime as pallet_validator::Config>::SessionOffset::get();
	assert_eq!(offset, 0);
	now.saturating_add(unbonding_duration()).div_ceil(period) * period
}

pub(crate) fn assert_migration_weight(weight: frame_support::weights::Weight) {
	let db = <Runtime as frame_system::Config>::DbWeight::get();
	let max_block = numen_runtime::configs::RuntimeBlockWeights::get().max_block;
	assert!(
		weight.ref_time() > db.reads_writes(1, 1).ref_time(),
		"migration weight ref_time {} did not record migration work",
		weight.ref_time(),
	);
	assert!(
		weight.ref_time() <= max_block.ref_time(),
		"migration weight ref_time {} exceeds max_block {}",
		weight.ref_time(),
		max_block.ref_time(),
	);
	assert!(
		weight.proof_size() <= max_block.proof_size(),
		"migration weight proof_size {} exceeds max_block {}",
		weight.proof_size(),
		max_block.proof_size(),
	);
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

pub(crate) fn run_v0_migration() -> frame_support::weights::Weight {
	#[cfg(feature = "try-runtime")]
	let pre = MigrateValidatorEscrowAndRemoveImOnline::pre_upgrade()
		.expect("pre_upgrade succeeds");
	let weight = MigrateValidatorEscrowAndRemoveImOnline::on_runtime_upgrade();
	#[cfg(feature = "try-runtime")]
	MigrateValidatorEscrowAndRemoveImOnline::post_upgrade(pre)
		.expect("post_upgrade succeeds");
	assert_migration_weight(weight);
	weight
}

/// Strip every v1-only `pallet-validator` storage item, drain and reactivate
/// `ValidatorBondEscrowAccount`, and rewind storage version to v0 so migration
/// tests start from an unpolluted v0 baseline.
pub(crate) fn reset_v1_validator_state_to_v0() {
	let escrow = ValidatorBondEscrowAccount::get();
	let tracked_escrow = pallet_validator::TotalBondedEscrow::<Runtime>::get();
	let escrow_balance = Balances::free_balance(&escrow);
	assert_eq!(
		escrow_balance, tracked_escrow,
		"prior v1 escrow balance must match tracked TotalBondedEscrow before v0 reset",
	);
	if tracked_escrow > 0 {
		<Balances as frame_support::traits::Currency<AccountId>>::reactivate(tracked_escrow);
	}
	if escrow_balance > 0 {
		Balances::set_balance(&escrow, 0);
	}

	let _ = ValidatorBonds::<Runtime>::clear(u32::MAX, None);
	pallet_validator::TotalBondedEscrow::<Runtime>::kill();
	let _ = pallet_validator::UnbondingAt::<Runtime>::clear(u32::MAX, None);
	pallet_validator::UnbondingCursor::<Runtime>::kill();
	pallet_validator::TotalUnbondingCount::<Runtime>::kill();
	pallet_validator::AnchoredFinality::<Runtime>::kill();
	pallet_validator::StalledSessions::<Runtime>::kill();
	let _ = pallet_validator::GrandpaAuthoritySets::<Runtime>::clear(u32::MAX, None);
	pallet_validator::OldestRetainedSetId::<Runtime>::kill();
	pallet_validator::HighestSeenGrandpaSetId::<Runtime>::kill();
	pallet_validator::CurrentSessionSnapshot::<Runtime>::kill();
	let _ = pallet_validator::SessionValidators::<Runtime>::clear(u32::MAX, None);
	let _ = pallet_validator::SessionGrandpaOwner::<Runtime>::clear(u32::MAX, None);
	pallet_validator::PreviousSittingValidators::<Runtime>::kill();
	let _ = pallet_validator::VotedThisSession::<Runtime>::clear(u32::MAX, None);
	let _ = pallet_validator::StateProofs::<Runtime>::clear(u32::MAX, None);
	let _ = pallet_validator::StallPrevotes::<Runtime>::clear(u32::MAX, None);
	pallet_validator::StallPrevoteRange::<Runtime>::kill();
	pallet_validator::StallCacheEpoch::<Runtime>::kill();
	pallet_validator::StallCachePruneRange::<Runtime>::kill();
	let _ = pallet_validator::StallVerifiedBlockHashes::<Runtime>::clear(u32::MAX, None);
	let _ = pallet_validator::StallValidatorTargets::<Runtime>::clear(u32::MAX, None);
	let _ = pallet_validator::EquivocatedSetIds::<Runtime>::clear(u32::MAX, None);
	let _ = pallet_validator::EquivocatedAuthorities::<Runtime>::clear(u32::MAX, None);
	let _ = pallet_validator::EquivocatedAccountKeys::<Runtime>::clear(u32::MAX, None);
	let _ = pallet_validator::EquivocationRetireQueue::<Runtime>::clear(u32::MAX, None);
	let _ = pallet_validator::DiscardedGrandpaSets::<Runtime>::clear(u32::MAX, None);
	pallet_validator::UnsettledForcedSet::<Runtime>::kill();
	let _ = pallet_validator::SupersededGrandpaSets::<Runtime>::clear(u32::MAX, None);
	pallet_validator::ActiveSetEnactedBlock::<Runtime>::kill();
	pallet_validator::RecentOfflineKickWeights::<Runtime>::kill();
	pallet_validator::RecentBlockTimestamps::<Runtime>::kill();
	pallet_validator::InherentIncluded::<Runtime>::kill();
	pallet_validator::VerifiedAnchorCommitCache::<Runtime>::kill();
	pallet_validator::VerifiedFraudChallengeCache::<Runtime>::kill();
	pallet_validator::VerifiedEquivocationCache::<Runtime>::kill();
	pallet_validator::VerifiedStallPrevoteCache::<Runtime>::kill();
	StorageVersion::new(0).put::<Validator>();

	assert_escrow_accounting_exact(0);
}

#[derive(codec::Encode)]
struct LegacyLockInfo<B, N> {
	amount: B,
	lock_block: N,
	expiry_block: N,
	status: ValidatorStatus,
}

fn legacy_locks_prefix() -> Vec<u8> {
	[
		&sp_io::hashing::twox_128(b"Validator")[..],
		&sp_io::hashing::twox_128(b"ValidatorLocks")[..],
	]
	.concat()
}

pub(crate) fn legacy_item_key(item: &[u8], raw_key_tail: &[u8]) -> Vec<u8> {
	[
		&sp_io::hashing::twox_128(b"Validator")[..],
		&sp_io::hashing::twox_128(item)[..],
		raw_key_tail,
	]
	.concat()
}

/// Reset v1 validator state to a clean v0 baseline, overwrite `Session::NextKeys`,
/// `Session::QueuedKeys`, and `Session::KeyOwner` with legacy 64-byte `(GrandpaId, ImOnlineId)`
/// records, and seed zero-bond active `ValidatorLocks` for `sitting`.
pub(crate) fn seed_legacy_session_and_locks(sitting: &[AccountId]) -> Vec<(AccountId, GrandpaId)> {
	let im_online_key_type = sp_core::crypto::KeyTypeId(*b"imon");
	let mut legacy_queued: Vec<(AccountId, LegacySessionKeys)> = Vec::new();
	let mut originals: Vec<(AccountId, GrandpaId)> = Vec::new();

	reset_v1_validator_state_to_v0();
	let legacy_live: Vec<_> = Grandpa::grandpa_authorities()
		.into_iter()
		.map(|(id, _)| (id, 1u64))
		.collect();
	pallet_grandpa::Authorities::<Runtime>::put(
		frame_support::WeakBoundedVec::try_from(legacy_live).expect("authorities within bound"),
	);
	for (idx, who) in sitting.iter().enumerate() {
		let cur = pallet_session::NextKeys::<Runtime>::get(who).expect("preset key");
		let legacy_imon = [idx as u8 + 1; 32];
		let legacy_keys = LegacySessionKeys {
			grandpa: cur.grandpa.clone(),
			im_online: legacy_imon,
		};
		let raw_next_key = [
			&sp_io::hashing::twox_128(b"Session")[..],
			&sp_io::hashing::twox_128(b"NextKeys")[..],
			&Twox64Concat::hash(&who.encode())[..],
		]
		.concat();
		sp_io::storage::set(&raw_next_key, &legacy_keys.encode());

		pallet_session::KeyOwner::<Runtime>::insert(
			(im_online_key_type, legacy_imon.to_vec()),
			who,
		);
		legacy_queued.push((who.clone(), legacy_keys));
		originals.push((who.clone(), cur.grandpa));
		write_raw_legacy_lock(who, 0, ValidatorStatus::Active);
	}

	let raw_queued_key = [
		&sp_io::hashing::twox_128(b"Session")[..],
		&sp_io::hashing::twox_128(b"QueuedKeys")[..],
	]
	.concat();
	sp_io::storage::set(&raw_queued_key, &legacy_queued.encode());
	originals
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

pub(crate) fn reset_legacy_session_key_storage() {
	reset_v1_validator_state_to_v0();
	let next_prefix = [
		&sp_io::hashing::twox_128(b"Session")[..],
		&sp_io::hashing::twox_128(b"NextKeys")[..],
	]
	.concat();
	let _ = frame_support::storage::unhashed::clear_prefix(&next_prefix, None, None);
	let _ = pallet_session::KeyOwner::<Runtime>::clear(u32::MAX, None);
	let _ = pallet_session::historical::HistoricalSessions::<Runtime>::clear(u32::MAX, None);
	pallet_session::historical::StoredRange::<Runtime>::kill();
}

/// Populate a pure v0 `Session`, `Grandpa`, and `Validator` fixture at `session_index`
/// without executing any v1 `Validator::lock` or session rotation hooks.
pub(crate) fn seed_pure_v0_session_and_grandpa(
	session_index: u32,
	block_number: BlockNumber,
	sitting: &[(AccountId, GrandpaId)],
	grandpa_set_id: sp_consensus_grandpa::SetId,
	set_id_sessions: &[(sp_consensus_grandpa::SetId, u32)],
) {
	reset_legacy_session_key_storage();
	System::set_block_number(block_number);
	pallet_session::CurrentIndex::<Runtime>::put(session_index);

	let sitting_accounts: Vec<AccountId> = sitting.iter().map(|(who, _)| who.clone()).collect();
	pallet_session::Validators::<Runtime>::put(sitting_accounts.clone());
	pallet_validator::DesiredValidators::<Runtime>::put(
		BoundedVec::try_from(sitting_accounts).expect("sitting fits MaxValidators"),
	);
	pallet_validator::PendingValidators::<Runtime>::kill();

	let mut queued_entries = Vec::with_capacity(sitting.len());
	let mut grandpa_authorities = Vec::with_capacity(sitting.len());
	for (idx, (who, gran)) in sitting.iter().enumerate() {
		let imon_byte = (idx as u8).saturating_add(1);
		write_raw_legacy_next_keys(who, gran, imon_byte);
		queued_entries.push((who.clone(), gran.clone(), imon_byte));
		grandpa_authorities.push((gran.clone(), 1u64));
		write_raw_legacy_lock(who, 0, ValidatorStatus::Active);
	}
	write_raw_legacy_queued_keys(&queued_entries);

	pallet_grandpa::Authorities::<Runtime>::put(
		frame_support::WeakBoundedVec::try_from(grandpa_authorities)
			.expect("authorities fit MaxAuthorities"),
	);
	pallet_grandpa::CurrentSetId::<Runtime>::set(grandpa_set_id);
	let _ = pallet_grandpa::SetIdSession::<Runtime>::clear(u32::MAX, None);
	for &(set_id, last_session) in set_id_sessions {
		assert!(
			last_session <= session_index,
			"SetIdSession({set_id})={last_session} exceeds Session::CurrentIndex({session_index})",
		);
		pallet_grandpa::SetIdSession::<Runtime>::insert(set_id, last_session);
	}
}

pub(crate) fn write_raw_legacy_next_keys(who: &AccountId, gran: &GrandpaId, imon_byte: u8) {
	let im_online_key_type = sp_core::crypto::KeyTypeId(*b"imon");
	let raw_next = [
		&sp_io::hashing::twox_128(b"Session")[..],
		&sp_io::hashing::twox_128(b"NextKeys")[..],
		&Twox64Concat::hash(&who.encode())[..],
	]
	.concat();
	let imon = [imon_byte; 32];
	let legacy = LegacySessionKeys {
		grandpa: gran.clone(),
		im_online: imon,
	};
	sp_io::storage::set(&raw_next, &legacy.encode());
	pallet_session::KeyOwner::<Runtime>::insert((GRANDPA_KEY_TYPE, gran.encode()), who);
	pallet_session::KeyOwner::<Runtime>::insert((im_online_key_type, imon.to_vec()), who);
}

pub(crate) fn write_raw_legacy_queued_keys(entries: &[(AccountId, GrandpaId, u8)]) {
	let legacy_queued: Vec<(AccountId, LegacySessionKeys)> = entries
		.iter()
		.map(|(who, gran, imon_byte)| {
			(
				who.clone(),
				LegacySessionKeys {
					grandpa: gran.clone(),
					im_online: [*imon_byte; 32],
				},
			)
		})
		.collect();
	let raw_queued_key = [
		&sp_io::hashing::twox_128(b"Session")[..],
		&sp_io::hashing::twox_128(b"QueuedKeys")[..],
	]
	.concat();
	sp_io::storage::set(&raw_queued_key, &legacy_queued.encode());
}

pub(crate) fn write_raw_legacy_lock(who: &AccountId, amount: Balance, status: ValidatorStatus) {
	if amount > 0 {
		<Balances as LockableCurrency<AccountId>>::set_lock(
			*b"validatr",
			who,
			amount,
			WithdrawReasons::all(),
		);
	} else {
		<Balances as LockableCurrency<AccountId>>::remove_lock(*b"validatr", who);
	}
	let raw_lock_key = [
		&legacy_locks_prefix()[..],
		&frame_support::Blake2_128Concat::hash(&who.encode())[..],
	]
	.concat();
	sp_io::storage::set(
		&raw_lock_key,
		&LegacyLockInfo::<Balance, BlockNumber> {
			amount,
			lock_block: 0,
			expiry_block: LEGACY_LOCK_DURATION,
			status,
		}
		.encode(),
	);
}

mod staking_and_inherents;
mod grandpa_and_forced;
mod quality_api;
mod equivocation;
mod migration_core;
mod migration_lineage;
