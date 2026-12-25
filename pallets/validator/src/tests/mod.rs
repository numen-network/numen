mod escrow;
mod rewards_offline;
mod state_challenge;
mod grandpa_commits;
mod grandpa_votes_stall;
mod grandpa_forced_window;
mod grandpa_equivocation;
mod eligibility;

pub(super) use crate::{
	mock::*, state_challenge_payload, AnchoredFinality, AnchoredFinalityState, BondInfo,
	CommitInherentStatus, CurrentSessionSnapshot, DesiredValidators, EquivocatedSetIds, Error,
	Event, GenesisConfig, GrandpaAuthoritySets, GrandpaSetInput, GrandpaVoteInput, KickReason,
	OfflineSessionCount, PendingValidators, PreviousSittingValidators, RecentOfflineKickWeights,
	RejoinCooldown, SessionGrandpaOwner, SessionValidators, StallCacheEpoch, StallCachePruneRange,
	StallPrevoteInput, StallPrevoteRange, StallPrevotes, StallValidatorTargets,
	StallVerifiedBlockHashes, StalledSessions, StateChallengeError, StateProofInput, StateProofs,
	TotalBondedEscrow, TotalUnbondingCount, UnbondingAt, UnbondingCursor, ValidatorBonds,
	ValidatorStatus, VotedThisSession, MAX_ANCHORS_PER_SESSION, MAX_FORK_HASH_LAG_BLOCKS,
	MAX_STALL_PREVOTES_PRUNED_PER_END, MAX_STALL_ROUND_LINEAR_DELTA, MAX_SUPERSEDED_STANDARD_SETS,
	STALL_PREVOTE_RETENTION_SESSIONS, STALL_PREVOTE_UPDATE_COOLDOWN,
};
pub(super) use codec::{DecodeAll, Encode};
pub(super) use finality_grandpa::SignedPrecommit;
pub(super) use frame_support::{
	assert_noop, assert_ok,
	traits::{BuildGenesisConfig, Currency, Get, LockableCurrency, WithdrawReasons},
	BoundedVec,
};
pub(super) use sp_consensus_grandpa::{
	localized_payload, Commit, Message, Precommit, Prevote, PrimaryPropose, SetId,
};
pub(super) use sp_core::H256;
pub(super) use sp_crypto_hashing::blake2_256;
#[allow(deprecated)]
pub(super) use sp_runtime::traits::ValidateUnsigned;
pub(super) use sp_runtime::{
	traits::{BlakeTwo256, Header as HeaderT},
	transaction_validity::{
		InvalidTransaction, TransactionSource, TransactionValidityError, UnknownTransaction,
	},
	DispatchError,
};

pub(super) fn min_bond() -> Balance {
	<Test as crate::Config>::MinBond::get()
}

pub(super) fn weight_unit() -> Balance {
	<Test as crate::Config>::WeightUnit::get()
}

pub(super) fn session_period() -> u64 {
	<Test as crate::Config>::SessionPeriod::get()
}

pub(super) fn unbonding_duration() -> u64 {
	<Test as crate::Config>::UnbondingDuration::get()
}

pub(super) fn cooldown_period() -> u64 {
	<Test as crate::Config>::RejoinCooldownPeriod::get()
}

pub(super) fn anchor_interval() -> u64 {
	<Test as crate::Config>::CommitAnchorInterval::get()
}

pub(super) fn existential_deposit() -> Balance {
	<Test as pallet_balances::Config>::ExistentialDeposit::get()
}

pub(super) fn max_validators() -> u32 {
	<Test as crate::Config>::MaxValidators::get()
}

pub(super) fn max_unbonding_payouts() -> u32 {
	<Test as crate::Config>::MaxUnbondingPayoutsPerSession::get()
}

pub(super) fn offline_threshold() -> u32 {
	<Test as crate::Config>::OfflineThreshold::get()
}

pub(super) fn offline_kick_window() -> u64 {
	<Test as crate::Config>::OfflineKickWindow::get()
}

pub(super) fn min_active_for_offline_kick() -> u32 {
	<Test as crate::Config>::MinActiveValidatorsForOfflineKick::get()
}

pub(super) fn state_challenge_deadline_ms() -> u64 {
	<Test as crate::Config>::StateChallengeDeadlineMs::get()
}

pub(super) fn state_challenge_max_block_delay() -> u64 {
	<Test as crate::Config>::StateChallengeMaxBlockDelay::get()
}

pub(super) fn state_dispute_window() -> u64 {
	<Test as crate::Config>::StateDisputeWindow::get()
}

pub(super) fn unsigned_priority() -> u64 {
	<Test as crate::Config>::UnsignedPriority::get()
}

pub(super) fn block_hash_count() -> u64 {
	<Test as frame_system::Config>::BlockHashCount::get()
}

pub(super) fn expected_weight(bond: Balance) -> u64 {
	(bond / weight_unit()) as u64
}

pub(super) fn expected_session_boundary(block: u64) -> u64 {
	let period = session_period();
	block.div_ceil(period) * period
}

pub(super) fn expected_unlock_block(now: u64) -> u64 {
	expected_session_boundary(now + unbonding_duration())
}

pub(super) fn last_anchored_block() -> u64 {
	AnchoredFinality::<Test>::get().block_number
}

pub(super) fn finality_advanced_this_session() -> bool {
	CurrentSessionSnapshot::<Test>::get().is_some_and(|s| s.finality_advanced)
}

pub(super) fn session_anchor_count() -> u32 {
	CurrentSessionSnapshot::<Test>::get().map_or(0, |s| s.anchor_count)
}

pub(super) fn make_single_commit(
	who: AccountId,
	commit_target_hash: H256,
	commit_target_number: u64,
	vote_target_hash: H256,
	vote_target_number: u64,
	signature: sp_consensus_grandpa::AuthoritySignature,
) -> crate::GrandpaCommit<MockHeader> {
	crate::GrandpaCommit(Commit::<MockHeader> {
		target_hash: commit_target_hash,
		target_number: commit_target_number,
		precommits: vec![SignedPrecommit {
			precommit: Precommit::<MockHeader> {
				target_hash: vote_target_hash,
				target_number: vote_target_number,
			},
			signature,
			id: grandpa_id(who),
		}],
	})
}

pub(super) fn build_state_proof_call(
	who: AccountId,
	session_index: u32,
	slot: u8,
	challenge_block: u64,
	block_hash: H256,
	digest: H256,
) -> crate::Call<Test> {
	crate::Call::submit_state_proof {
		proof: StateProofInput {
			session_index,
			slot,
			challenge_block,
			block_hash,
			digest,
		},
		signature: sign_state_proof(who, session_index, slot, challenge_block as u32, block_hash, digest),
		id: grandpa_id(who),
	}
}

pub(super) fn count_breaker_events(session_index: u32) -> usize {
	System::events()
		.into_iter()
		.filter(|r| {
			matches!(
				r.event,
				RuntimeEvent::Validator(Event::OfflineKickCircuitBreakerTriggered {
					session_index: s,
					..
				}) if s == session_index
			)
		})
		.count()
}

pub(super) fn contains_bytes(nodes: &crate::ProofNodesOf<Test>, needle: &[u8]) -> bool {
	nodes.iter().any(|node| node.windows(needle.len()).any(|w| w == needle))
}

/// Seat a set of already-bonded validators into session `0` via `start_session(0)`.
pub(super) fn seat_initial_validators(validators: &[AccountId]) {
	let bounded = frame_support::BoundedVec::try_from(validators.to_vec()).unwrap();
	PendingValidators::<Test>::mutate(|queue| queue.retain(|a| !validators.contains(a)));
	DesiredValidators::<Test>::put(bounded);
	SittingValidators::set(validators.to_vec());
	QueuedValidators::set(validators.to_vec());
	QueuedGrandpaKeys::set(
		validators
			.iter()
			.filter_map(|&who| effective_next_grandpa_id(who).map(|id| (who, id)))
			.collect(),
	);
	CurrentSession::set(0);
	CurrentSetId::set(0);
	MockSetIdSession::set(alloc::collections::BTreeMap::from([(0, 0)]));
	set_has_pending_grandpa_change(false);
	let members: Vec<(AccountId, sp_consensus_grandpa::AuthorityId, u64)> = validators
		.iter()
		.map(|&who| (who, grandpa_id(who), Validator::grandpa_weight(&who)))
		.collect();
	Validator::record_grandpa_set(GrandpaSetInput::standard(0, 0, 0, members));
	<crate::Pallet<Test> as pallet_session::SessionManager<AccountId>>::start_session(0);
}

pub(super) fn build_header_and_state_proof(
	block_number: u64,
	session_index: u32,
	slot: u8,
	who: AccountId,
) -> (<Block as sp_runtime::traits::Block>::Header, H256, crate::ProofNodesOf<Test>) {
	use sp_trie::{LayoutV1, MemoryDB, TrieDBMutBuilder, TrieMut};
	let mut db = MemoryDB::<BlakeTwo256>::default();
	let mut root = H256::zero();
	{
		let mut trie = TrieDBMutBuilder::<LayoutV1<BlakeTwo256>>::new(&mut db, &mut root).build();
		for i in 0..8u32 {
			trie.insert(&blake2_256(&("hk", i).encode()), &blake2_256(&("hv", i).encode()))
				.unwrap();
		}
	}
	let header = <Block as sp_runtime::traits::Block>::Header::new(
		block_number,
		H256::zero(),
		root,
		block_hash_for(block_number.saturating_sub(1)),
		Default::default(),
	);
	let (expected, raw_nodes) = crate::compute_state_challenge_digest_with_proof(
		&db,
		root,
		header.hash(),
		session_index,
		slot,
		&who.encode(),
	)
	.unwrap();
	let nodes: crate::ProofNodesOf<Test> = raw_nodes
		.into_iter()
		.map(|n| crate::ProofNodeOf::<Test>::try_from(n).unwrap())
		.collect::<Vec<_>>()
		.try_into()
		.unwrap();
	(header, expected, nodes)
}

pub(super) fn anchor_commit(voters: &[AccountId], target_number: u64, round: u64) {
	let active = Validator::active_grandpa_set_id();
	let anchored = AnchoredFinality::<Test>::get().set_id;
	let set_id = (anchored..=active)
		.find(|&sid| {
			GrandpaAuthoritySets::<Test>::get(sid).is_some_and(|rec| {
				target_number > rec.effective_block
					&& rec.end_block.is_none_or(|end| target_number <= end)
			})
		})
		.unwrap_or(active);
	let (commit, ancestries) = build_commit(voters, set_id, target_number, round);
	assert_ok!(Validator::anchor_grandpa_commit(
		RuntimeOrigin::none(),
		set_id,
		round,
		commit,
		ancestries,
	));
}

/// Submit valid state proofs for both slots of `who` in the active session,
/// advancing the chain as needed to cover each scheduled block.
pub(super) fn satisfy_state_challenges(validators: &[AccountId]) {
	let mut schedule: Vec<(u64, u32, u8, AccountId)> = Vec::new();
	for &who in validators {
		let (session_index, b0, b1) = Validator::challenge_blocks_for(&who).unwrap();
		schedule.push((b0, session_index, 0, who));
		schedule.push((b1, session_index, 1, who));
	}
	schedule.sort_by_key(|(b, _, _, _)| *b);

	for (challenge_block, session_index, slot, who) in schedule {
		if System::block_number() <= challenge_block {
			run_to_block(challenge_block + 1);
		}
		let bh = block_hash_for(challenge_block);
		let digest = H256::repeat_byte((who as u8) ^ slot ^ 0x55);
		let sig = sign_state_proof(who, session_index, slot, challenge_block as u32, bh, digest);
		assert_ok!(Validator::submit_state_proof(
			RuntimeOrigin::none(),
			StateProofInput {
				session_index,
				slot,
				challenge_block,
				block_hash: bh,
				digest,
			},
			sig,
			grandpa_id(who),
		));
	}
}
