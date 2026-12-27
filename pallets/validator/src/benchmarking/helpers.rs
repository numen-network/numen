//! Fixture, signature, GRANDPA authority-set, and state-trie builders for benchmarks.

use super::*;
use hash_db::{HashDB, EMPTY_PREFIX};
use sp_core::ed25519;
use sp_runtime::traits::BlakeTwo256;
use sp_trie::{LayoutV1, MemoryDB, TrieLayout};
use trie_db::{node::Value, ChildReference, NodeCodec as NodeCodecT};

pub(super) fn seed_zero_active_bond<T: Config>(who: &T::AccountId) {
	ValidatorBonds::<T>::insert(
		who,
		BondInfo {
			amount: BalanceOf::<T>::zero(),
			unlock_block: None,
			status: ValidatorStatus::Active,
		},
	);
}

pub(super) fn seed_balance<T: Config>(who: &T::AccountId) {
	let amount = T::MinBond::get().saturating_mul(10u32.into());
	T::Currency::make_free_balance_be(who, amount);
}

pub(super) fn synthetic_grandpa_id(index: u32) -> AuthorityId {
	let raw = sp_crypto_hashing::blake2_256(&("bench-gran-key", index).encode());
	AuthorityId::from(ed25519::Public::from_raw(raw))
}

pub(super) fn fill_pending_and_active_sets<T: Config>(n: u32) -> Result<Vec<T::AccountId>, BenchmarkError> {
	let mut queue = Vec::with_capacity(n as usize);
	let mut members = Vec::with_capacity(n as usize);
	for i in 0..n {
		let who: T::AccountId = account("filler", i, SEED);
		let id = synthetic_grandpa_id(i);
		queue.push(who.clone());
		members.push((who, id, 200_000));
	}
	T::BenchmarkHelper::set_session_validators(&queue);
	let set_id = Validator::<T>::active_grandpa_set_id();
	Validator::<T>::record_grandpa_set(GrandpaSetInput::standard(
		set_id,
		0,
		BlockNumberFor::<T>::zero(),
		members,
	));
	let bounded = BoundedVec::try_from(queue.clone())
		.map_err(|_| BenchmarkError::Stop("filler count exceeds MaxValidators"))?;
	PendingValidators::<T>::put(bounded);
	Ok(queue)
}

pub(super) fn populate_max_grandpa_set_with_last_voter_at_session<T: Config>(
	session_index: u32,
) -> (SetId, T::AccountId, AuthorityId) {
	let max_v = T::MaxValidators::get();
	let filler_count = max_v.saturating_sub(1);
	let mut sitting = Vec::with_capacity(max_v as usize);
	let mut members = Vec::with_capacity(max_v as usize);
	for i in 0..filler_count {
		let filler: T::AccountId = account("set-filler", i, SEED);
		let filler_id = synthetic_grandpa_id(i);
		seed_zero_active_bond::<T>(&filler);
		sitting.push((filler.clone(), filler_id.clone()));
		members.push((filler, filler_id, 200_000));
	}
	let who: T::AccountId = account("voter", filler_count, SEED);
	let id = generate_grandpa_key();
	seed_zero_active_bond::<T>(&who);
	sitting.push((who.clone(), id.clone()));
	members.push((who.clone(), id.clone(), 200_000));

	let set_id = Validator::<T>::active_grandpa_set_id();
	Validator::<T>::record_grandpa_set(GrandpaSetInput::standard(
		set_id,
		session_index,
		BlockNumberFor::<T>::zero(),
		members,
	));
	Validator::<T>::record_session_snapshot_with(
		session_index,
		BlockNumberFor::<T>::zero(),
		true,
		sitting,
	);
	(set_id, who, id)
}

pub(super) fn populate_max_grandpa_set_with_last_voter<T: Config>(
) -> (SetId, T::AccountId, AuthorityId) {
	populate_max_grandpa_set_with_last_voter_at_session::<T>(0)
}

pub(super) fn seed_unbonding_offender<T: Config>(
	who: &T::AccountId,
	unlock_block: BlockNumberFor<T>,
) -> Result<(), BenchmarkError> {
	let amount = T::MinBond::get();
	seed_balance::<T>(who);
	Validator::<T>::deposit_to_escrow(who, amount)
		.map_err(|_| BenchmarkError::Stop("escrow deposit failed"))?;
	ValidatorBonds::<T>::insert(
		who,
		BondInfo {
			amount,
			unlock_block: Some(unlock_block),
			status: ValidatorStatus::ExitRequested,
		},
	);
	Validator::<T>::insert_unbonding(unlock_block, who);
	OfflineSessionCount::<T>::insert(who, 2);
	RejoinCooldown::<T>::insert(who, BlockNumberFor::<T>::zero());
	Ok(())
}

pub(super) struct CommitVoteTargets<BlockNumber> {
	pub(super) target_hash: H256,
	pub(super) target_number: BlockNumber,
	pub(super) tip_a_hash: H256,
	pub(super) tip_a_number: BlockNumber,
	pub(super) tip_b_hash: H256,
	pub(super) tip_b_number: BlockNumber,
	pub(super) has_fork_b: bool,
}

pub(super) type BenchSignedPrecommit<T> =
	SignedPrecommit<H256, BlockNumberFor<T>, AuthoritySignature, AuthorityId>;

pub(super) fn build_bench_precommits<T: Config>(
	sitting: &[(T::AccountId, AuthorityId)],
	round: u64,
	set_id: SetId,
	targets: &CommitVoteTargets<BlockNumberFor<T>>,
) -> Result<Vec<BenchSignedPrecommit<T>>, BenchmarkError> {
	let auth_count = sitting.len() as u32;
	let mut precommits = Vec::with_capacity(sitting.len());

	for (idx, (_, id)) in sitting.iter().enumerate() {
		let idx_u32 = idx as u32;
		let (vote_hash, vote_num) = if idx_u32 + 1 == auth_count {
			(targets.target_hash, targets.target_number)
		} else if targets.has_fork_b && idx_u32 + 2 == auth_count {
			(targets.tip_b_hash, targets.tip_b_number)
		} else {
			(targets.tip_a_hash, targets.tip_a_number)
		};
		let signature = sign_grandpa_precommit::<T>(id, round, set_id, vote_hash, vote_num)?;
		precommits.push(SignedPrecommit {
			precommit: Precommit::<HeaderFor<T>> {
				target_hash: vote_hash,
				target_number: vote_num,
			},
			signature,
			id: id.clone(),
		});
	}

	Ok(precommits)
}

pub(super) fn bond_active<T: Config>(who: &T::AccountId) -> Result<(), BenchmarkError> {
	let amount = T::MinBond::get();
	seed_balance::<T>(who);
	Validator::<T>::deposit_to_escrow(who, amount)
		.map_err(|_| BenchmarkError::Stop("escrow deposit failed"))?;
	ValidatorBonds::<T>::insert(
		who,
		BondInfo {
			amount,
			unlock_block: None,
			status: ValidatorStatus::Active,
		},
	);
	Ok(())
}

pub(super) fn generate_grandpa_key() -> AuthorityId {
	AuthorityId::generate_pair(None)
}

pub(super) fn sign_grandpa_precommit<T: Config>(
	id: &AuthorityId,
	round: u64,
	set_id: SetId,
	target_hash: H256,
	target_number: BlockNumberFor<T>,
) -> Result<AuthoritySignature, BenchmarkError> {
	let msg = Message::<HeaderFor<T>>::Precommit(Precommit::<HeaderFor<T>> {
		target_hash,
		target_number,
	});
	let payload = localized_payload(round, set_id, &msg);
	id.sign(&payload)
		.ok_or(BenchmarkError::Stop("ed25519 precommit signing failed"))
}

pub(super) fn sign_grandpa_prevote<T: Config>(
	id: &AuthorityId,
	round: u64,
	set_id: SetId,
	target_hash: H256,
	target_number: BlockNumberFor<T>,
) -> Result<AuthoritySignature, BenchmarkError> {
	let msg = Message::<HeaderFor<T>>::Prevote(Prevote::<HeaderFor<T>> {
		target_hash,
		target_number,
	});
	let payload = localized_payload(round, set_id, &msg);
	id.sign(&payload)
		.ok_or(BenchmarkError::Stop("ed25519 prevote signing failed"))
}

type BenchAuthorityOwners<T> = Vec<(<T as frame_system::Config>::AccountId, AuthorityId)>;

pub(super) fn seed_max_superseded_window<T: Config>(
	first_forced_set_id: SetId,
	enact_block: BlockNumberFor<T>,
	template_record: &GrandpaSetRecordOf<T>,
) {
	let mut superseded_rec = template_record.clone();
	superseded_rec.is_forced = false;
	for idx in 0..MAX_SUPERSEDED_STANDARD_SETS {
		SupersededGrandpaSets::<T>::insert(
			idx,
			SupersededStandardSet {
				record: superseded_rec.clone(),
				last_session: idx,
			},
		);
	}
	UnsettledForcedSet::<T>::put(ForcedSetWindow {
		first_forced_set_id,
		enact_block,
		superseded_count: MAX_SUPERSEDED_STANDARD_SETS,
		max_offset: MAX_SUPERSEDED_STANDARD_SETS,
	});
}

pub(super) fn advance_bench_grandpa_set_id<T: Config>(
	base_set_id: SetId,
	first_forced_set_id: SetId,
	forced_count: u32,
) {
	let forced_sessions: Vec<(SetId, u32)> = (0..forced_count)
		.map(|idx| (first_forced_set_id.saturating_add(SetId::from(idx)), idx))
		.collect();
	T::SessionInterface::restore_and_shift_grandpa_sets(
		SetIdShift {
			from: first_forced_set_id,
			through: base_set_id,
			delta: SetId::from(forced_count),
		},
		&forced_sessions,
	);
}

pub(super) fn seed_anchor_authority_set_and_forced_window<T: Config>(
	auth_count: u32,
	target_number: BlockNumberFor<T>,
) -> Result<(SetId, SetId, BenchAuthorityOwners<T>), BenchmarkError> {
	let max_validators = T::MaxValidators::get();
	let non_voting_count = max_validators.saturating_sub(auth_count);
	let anchor_weight = 200_000u64
		.saturating_mul(u64::from(auth_count).saturating_mul(3))
		.max(u64::from(max_validators).saturating_mul(3));

	let mut authorities: AuthorityList = Vec::with_capacity(max_validators as usize);
	let mut all_sitting: Vec<(T::AccountId, AuthorityId)> =
		Vec::with_capacity(max_validators as usize);
	let mut voters_sitting: Vec<(T::AccountId, AuthorityId)> =
		Vec::with_capacity(auth_count as usize);
	let mut members: Vec<(Option<T::AccountId>, AuthorityId, u64)> =
		Vec::with_capacity(max_validators as usize);

	for i in 0..non_voting_count {
		let filler: T::AccountId = account("non-voter", i, SEED);
		let filler_id = synthetic_grandpa_id(i);
		seed_zero_active_bond::<T>(&filler);
		authorities.push((filler_id.clone(), 1));
		all_sitting.push((filler.clone(), filler_id.clone()));
		members.push((Some(filler), filler_id, 1));
	}
	for i in 0..auth_count {
		let who: T::AccountId = account("voter", i, SEED);
		let id = generate_grandpa_key();
		let weight = if i + 1 == auth_count { anchor_weight } else { 200_000 };
		seed_zero_active_bond::<T>(&who);
		authorities.push((id.clone(), weight));
		all_sitting.push((who.clone(), id.clone()));
		voters_sitting.push((who.clone(), id.clone()));
		members.push((Some(who), id, weight));
	}

	T::BenchmarkHelper::set_grandpa_authorities(authorities);
	let base_set_id = Validator::<T>::active_grandpa_set_id();
	Validator::<T>::record_grandpa_set(GrandpaSetInput {
		set_id: base_set_id,
		session_index: 0,
		effective_block: BlockNumberFor::<T>::zero(),
		enact_block: BlockNumberFor::<T>::zero(),
		end_block: Some(target_number),
		is_forced: false,
		members: members.clone(),
	});
	let first_forced_set_id = base_set_id.saturating_add(1);
	let forced_count = MAX_UNSETTLED_FORCED_SETS;
	let last = forced_count.saturating_sub(1);
	for idx in 0..last {
		Validator::<T>::record_grandpa_set(GrandpaSetInput {
			set_id: first_forced_set_id.saturating_add(SetId::from(idx)),
			session_index: idx,
			effective_block: BlockNumberFor::<T>::zero(),
			enact_block: target_number,
			end_block: Some(target_number),
			is_forced: true,
			members: members.clone(),
		});
	}
	let active_id = first_forced_set_id.saturating_add(SetId::from(last));
	Validator::<T>::record_grandpa_set(GrandpaSetInput {
		set_id: active_id,
		session_index: last,
		effective_block: BlockNumberFor::<T>::zero(),
		enact_block: target_number,
		end_block: None,
		is_forced: true,
		members,
	});
	advance_bench_grandpa_set_id::<T>(base_set_id, first_forced_set_id, forced_count);
	Validator::<T>::record_session_snapshot_with(
		0,
		BlockNumberFor::<T>::zero(),
		true,
		all_sitting,
	);

	let live_rec = GrandpaAuthoritySets::<T>::get(active_id)
		.ok_or(BenchmarkError::Stop("missing live grandpa set"))?;
	seed_max_superseded_window::<T>(first_forced_set_id, target_number, &live_rec);
	AnchoredFinality::<T>::put(AnchoredFinalityState {
		block_number: BlockNumberFor::<T>::zero(),
		block_hash: H256::zero(),
		set_id: base_set_id,
		round: 0,
	});
	StalledSessions::<T>::put(1);
	let epoch = StallCacheEpoch::<T>::get();
	if let Some((first_who, _)) = voters_sitting.first() {
		StallValidatorTargets::<T>::insert(epoch, first_who, target_number);
		StallVerifiedBlockHashes::<T>::insert(epoch, target_number, (H256::repeat_byte(0xAA), 1u32));
		StallCachePruneRange::<T>::put((epoch, epoch));
	}

	let commit_set_id = active_id.saturating_add(SetId::from(MAX_SUPERSEDED_STANDARD_SETS));
	Ok((first_forced_set_id, commit_set_id, voters_sitting))
}

type TrieCodec = <LayoutV1<BlakeTwo256> as TrieLayout>::Codec;

pub(super) fn full_depth_trie(db: &mut MemoryDB<BlakeTwo256>) -> H256 {
	// Each branch consumes one partial nibble and one child nibble. All
	// sixteen choices share a suffix, so every draw reaches the last level.
	let branches = state_challenge::MAX_TRIE_WALK_DEPTH - 1;
	let tail = vec![0xAB; MAX_TRIE_WALK_KEY_BYTES - branches];
	let leaf = TrieCodec::leaf_node(tail.iter().copied(), tail.len() * 2, Value::Inline(&[1; 32]));
	let mut hash = db.insert(EMPTY_PREFIX, &leaf);
	for _ in 0..branches {
		let children = [Some(ChildReference::Hash(hash)); 16];
		let branch = TrieCodec::branch_node_nibbled([0x0A].into_iter(), 1, children.iter(), None);
		hash = db.insert(EMPTY_PREFIX, &branch);
	}
	hash
}

pub(super) fn max_size_proof<T: Config>(n: u32) -> (H256, ProofNodesOf<T>) {
	use sp_runtime::traits::Hash;
	// All branch plans decode. The root exceeds the key bound only when
	// traversal starts, after every node and child hash has been indexed.
	let size = T::MaxStateProofNodeSize::get() as usize;
	let partial = [0xAB; MAX_TRIE_WALK_KEY_BYTES + 1];
	let branch = |child, value: &[u8]| {
		let children = [Some(ChildReference::Hash(child)); 16];
		TrieCodec::branch_node_nibbled(
			partial.iter().copied(),
			partial.len() * 2,
			children.iter(),
			Some(Value::Inline(value)),
		)
	};
	// Both lengths use a two-byte SCALE compact prefix.
	let overhead = branch(H256::zero(), &[0; 64]).len() - 64;
	let value = vec![0xCD; size - overhead];
	let mut nodes = ProofNodesOf::<T>::default();
	let mut root = H256::zero();
	for _ in 0..n {
		let bytes = branch(root, &value);
		assert_eq!(bytes.len(), size);
		root = BlakeTwo256::hash(&bytes);
		nodes.try_push(bytes.try_into().unwrap()).unwrap();
	}
	(root, nodes)
}
