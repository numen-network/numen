//! Benchmarks for `pallet-validator`.

#![cfg(feature = "runtime-benchmarks")]

use super::*;
use alloc::{vec, vec::Vec};
use codec::Encode;
use finality_grandpa::SignedPrecommit;
use frame_benchmarking::v2::*;
use frame_support::traits::{Hooks, UnfilteredDispatchable};
use frame_system::{pallet_prelude::BlockNumberFor, RawOrigin};
use sp_consensus_grandpa::{localized_payload, AuthorityId, Commit, Message, Precommit, Prevote};
use sp_core::H256;
use sp_runtime::{
	traits::{BlakeTwo256, Header as HeaderT, One, Saturating, Zero},
	RuntimeAppPublic, SaturatedConversion,
};
use sp_trie::StorageProof;

use crate::Pallet as Validator;

const SEED: u32 = 0;

mod helpers;
use helpers::*;

#[benchmarks]
mod benchmarks {
	use super::*;

	#[benchmark]
	fn lock() -> Result<(), BenchmarkError> {
		let count = T::MaxValidators::get().saturating_sub(1);
		fill_pending_and_active_sets::<T>(count)?;
		// Keep one desired validator so lock checks all outstanding duties.
		let desired = PendingValidators::<T>::mutate(|queue| queue.pop())
			.ok_or(BenchmarkError::Stop("need at least two validators"))?;
		let active = BoundedVec::try_from(vec![desired])
			.map_err(|_| BenchmarkError::Stop("desired validator exceeds MaxValidators"))?;
		DesiredValidators::<T>::put(active);

		let now: BlockNumberFor<T> = 10u32.into();
		frame_system::Pallet::<T>::set_block_number(now);

		let caller: T::AccountId = whitelisted_caller();
		whitelist_account!(caller);
		seed_balance::<T>(&caller);
		T::BenchmarkHelper::make_eligible(&caller);
		RejoinCooldown::<T>::insert(&caller, BlockNumberFor::<T>::zero());
		OfflineSessionCount::<T>::insert(&caller, 2);

		let unlock_block = Validator::<T>::align_unlock_block(now);
		let prior_unbonder: T::AccountId = account("unbonder", 0, SEED);
		Validator::<T>::insert_unbonding(unlock_block, &prior_unbonder);
		let prior_bond = T::MinBond::get();
		Validator::<T>::deposit_to_escrow(&caller, prior_bond)
			.map_err(|_| BenchmarkError::Stop("prior escrow deposit failed"))?;
		ValidatorBonds::<T>::insert(
			&caller,
			BondInfo {
				amount: prior_bond,
				unlock_block: Some(unlock_block),
				status: ValidatorStatus::ExitRequested,
			},
		);
		Validator::<T>::insert_unbonding(unlock_block, &caller);
		let amount = T::MinBond::get();

		#[extrinsic_call]
		_(RawOrigin::Signed(caller.clone()), amount);

		assert_eq!(DesiredValidators::<T>::get().len(), 1);
		assert_eq!(PendingValidators::<T>::get().len(), count as usize);
		assert!(ValidatorBonds::<T>::contains_key(&caller));
		assert!(!RejoinCooldown::<T>::contains_key(&caller));
		assert!(!OfflineSessionCount::<T>::contains_key(&caller));
		assert!(!UnbondingAt::<T>::contains_key(unlock_block, &caller));
		Ok(())
	}

	#[benchmark]
	fn request_exit() -> Result<(), BenchmarkError> {
		let now: BlockNumberFor<T> = One::one();
		frame_system::Pallet::<T>::set_block_number(now);
		let caller: T::AccountId = whitelisted_caller();
		whitelist_account!(caller);

		let filler_count = T::MaxValidators::get().saturating_sub(1);
		let mut queue = fill_pending_and_active_sets::<T>(filler_count)?;
		queue.push(caller.clone());
		let bounded = BoundedVec::try_from(queue)
			.map_err(|_| BenchmarkError::Stop("filler count exceeds MaxValidators"))?;
		PendingValidators::<T>::put(bounded);
		bond_active::<T>(&caller)?;
		RejoinCooldown::<T>::insert(&caller, BlockNumberFor::<T>::zero());

		let later_unlock = Validator::<T>::align_unlock_block(now)
			.saturating_add(T::SessionPeriod::get().max(One::one()));
		let prior_unbonder: T::AccountId = account("prior-unbonder", 0, SEED);
		Validator::<T>::insert_unbonding(later_unlock, &prior_unbonder);
		assert!(TotalUnbondingCount::<T>::get() > 0);

		#[extrinsic_call]
		_(RawOrigin::Signed(caller.clone()));

		assert_eq!(
			ValidatorBonds::<T>::get(&caller).map(|info| info.status),
			Some(ValidatorStatus::ExitRequested),
		);
		assert!(ValidatorBonds::<T>::get(&caller)
			.and_then(|info| info.unlock_block)
			.is_some());
		assert!(RejoinCooldown::<T>::contains_key(&caller));
		Ok(())
	}

	#[benchmark]
	fn anchor_grandpa_commit(
		v: Linear<2, { T::MaxValidators::get() }>,
	) -> Result<(), BenchmarkError> {
		let target_number: BlockNumberFor<T> = T::CommitAnchorInterval::get().max(One::one());
		let max_anc = T::MaxVotesAncestries::get();
		let target_hash = H256::repeat_byte(0xAA);
		frame_system::BlockHash::<T>::insert(target_number, target_hash);

		let has_fork_b = max_anc >= 2 && v >= 3;
		let fork_a_len = if has_fork_b { max_anc.saturating_sub(1) } else { max_anc };

		let mut chain_headers: Vec<HeaderFor<T>> = Vec::with_capacity(max_anc as usize);
		let mut parent_hash = target_hash;
		let mut tip_a_number = target_number;
		for step in 1..=fork_a_len {
			let num = target_number.saturating_add(step.into());
			let hdr = HeaderFor::<T>::new(
				num,
				H256::zero(),
				H256::repeat_byte((step & 0x7F) as u8),
				parent_hash,
				Default::default(),
			);
			parent_hash = hdr.hash();
			tip_a_number = num;
			chain_headers.push(hdr);
		}
		let tip_a_hash = parent_hash;

		let (tip_b_hash, tip_b_number) = if has_fork_b {
			let b_num = target_number.saturating_add(One::one());
			let hdr_b = HeaderFor::<T>::new(
				b_num,
				H256::zero(),
				H256::repeat_byte(0xFE),
				target_hash,
				Default::default(),
			);
			let b_hash = hdr_b.hash();
			chain_headers.push(hdr_b);
			(b_hash, b_num)
		} else {
			(target_hash, target_number)
		};
		let now = tip_a_number.max(tip_b_number).saturating_add(One::one());
		frame_system::Pallet::<T>::set_block_number(now);

		let (first_forced_set_id, commit_set_id, voters_sitting) =
			seed_anchor_authority_set_and_forced_window::<T>(v, target_number)?;

		let round = 1u64;
		let targets = CommitVoteTargets {
			target_hash,
			target_number,
			tip_a_hash,
			tip_a_number,
			tip_b_hash,
			tip_b_number,
			has_fork_b,
		};
		let precommits =
			build_bench_precommits::<T>(&voters_sitting, round, commit_set_id, &targets)?;
		assert_eq!(precommits.len() as u32, v);

		let ancestries: BoundedVec<HeaderFor<T>, T::MaxVotesAncestries> =
			BoundedVec::try_from(chain_headers)
				.map_err(|_| BenchmarkError::Stop("ancestry chain exceeds MaxVotesAncestries"))?;
		let commit = GrandpaCommit(Commit::<HeaderFor<T>> {
			target_hash,
			target_number,
			precommits,
		});
		InherentIncluded::<T>::kill();
		let call = Call::<T>::anchor_grandpa_commit {
			set_id: commit_set_id,
			round,
			commit,
			votes_ancestries: ancestries,
		};

		#[block]
		{
			#[allow(deprecated)]
			Validator::<T>::pre_dispatch(&call)
				.map_err(|_| BenchmarkError::Stop("anchor pre_dispatch failed"))?;
			call.dispatch_bypass_filter(RawOrigin::None.into())
				.map_err(|_| BenchmarkError::Stop("anchor dispatch failed"))?;
		}

		assert_eq!(AnchoredFinality::<T>::get().block_number, target_number);
		assert_eq!(AnchoredFinality::<T>::get().set_id, commit_set_id);
		assert!(!UnsettledForcedSet::<T>::exists());
		assert!(SupersededGrandpaSets::<T>::iter_keys().next().is_none());
		assert!(GrandpaAuthoritySets::<T>::get(first_forced_set_id)
			.is_some_and(|rec| !rec.is_forced));
		assert!(GrandpaAuthoritySets::<T>::get(commit_set_id).is_some_and(|rec| rec.is_forced));
		assert_eq!(VotedThisSession::<T>::iter().count() as u32, v);
		Ok(())
	}

	#[benchmark]
	fn submit_grandpa_vote() -> Result<(), BenchmarkError> {
		let target_number: BlockNumberFor<T> = One::one();
		let now = target_number.saturating_add(One::one());
		frame_system::Pallet::<T>::set_block_number(now);
		let target_hash = H256::repeat_byte(0xBB);
		frame_system::BlockHash::<T>::insert(target_number, target_hash);

		let (live_set_id, who, id) = populate_max_grandpa_set_with_last_voter::<T>();
		let mut forced_rec = GrandpaAuthoritySets::<T>::get(live_set_id)
			.ok_or(BenchmarkError::Stop("missing live grandpa set"))?;
		forced_rec.is_forced = true;
		GrandpaAuthoritySets::<T>::insert(live_set_id, &forced_rec);
		seed_max_superseded_window::<T>(live_set_id, target_number, &forced_rec);
		let set_id = live_set_id.saturating_add(SetId::from(MAX_SUPERSEDED_STANDARD_SETS));

		let round = 2u64;
		let signature = sign_grandpa_precommit::<T>(&id, round, set_id, target_hash, target_number)?;
		let vote = GrandpaVoteInput {
			set_id,
			round,
			target_hash,
			target_number,
		};

		#[extrinsic_call]
		_(RawOrigin::None, vote, signature, id);

		assert!(VotedThisSession::<T>::contains_key(&who));
		Ok(())
	}

	#[benchmark]
	fn submit_stall_prevote() -> Result<(), BenchmarkError> {
		let target_number: BlockNumberFor<T> = One::one();
		let cooldown: BlockNumberFor<T> = STALL_PREVOTE_UPDATE_COOLDOWN.into();
		let now = target_number.saturating_add(cooldown).saturating_add(One::one());
		frame_system::Pallet::<T>::set_block_number(now);
		let target_hash = H256::repeat_byte(0xCC);
		frame_system::BlockHash::<T>::remove(target_number);

		let (base_set_id, who, id) = populate_max_grandpa_set_with_last_voter_at_session::<T>(1);
		let superseded_template = GrandpaAuthoritySets::<T>::get(base_set_id)
			.ok_or(BenchmarkError::Stop("missing live grandpa set"))?;
		let first_forced_set_id = base_set_id.saturating_add(1);
		let forced_count = MAX_UNSETTLED_FORCED_SETS;
		for idx in 0..forced_count {
			let forced_id = first_forced_set_id.saturating_add(SetId::from(idx));
			let mut forced_rec = superseded_template.clone();
			forced_rec.is_forced = true;
			forced_rec.session_index = idx;
			forced_rec.effective_block = idx.into();
			forced_rec.enact_block = idx.saturating_add(1).into();
			if let Some(last) = forced_rec.members.last_mut() {
				let replacement_filler: T::AccountId = account("forced-filler", idx, SEED);
				last.owner = Some(replacement_filler);
				last.authority_id =
					synthetic_grandpa_id(T::MaxValidators::get().saturating_add(idx));
			}
			GrandpaAuthoritySets::<T>::insert(forced_id, forced_rec);
			HighestSeenGrandpaSetId::<T>::mutate(|h| *h = (*h).max(forced_id));
		}
		advance_bench_grandpa_set_id::<T>(base_set_id, first_forced_set_id, forced_count);
		seed_max_superseded_window::<T>(first_forced_set_id, now, &superseded_template);
		AnchoredFinality::<T>::put(AnchoredFinalityState {
			block_number: BlockNumberFor::<T>::zero(),
			block_hash: H256::zero(),
			set_id: base_set_id,
			round: 0,
		});
		let set_id = first_forced_set_id
			.saturating_add(SetId::from(MAX_SUPERSEDED_STANDARD_SETS.saturating_sub(1)));
		let epoch = StallCacheEpoch::<T>::get();
		let prior_target: BlockNumberFor<T> = 2u32.into();
		StallValidatorTargets::<T>::insert(epoch, &who, prior_target);
		StallVerifiedBlockHashes::<T>::insert(epoch, prior_target, (H256::repeat_byte(0xAA), 1u32));
		StallCachePruneRange::<T>::put((epoch, epoch));
		StalledSessions::<T>::put(1);
		StallPrevoteRange::<T>::put((0, 1));
		StallPrevotes::<T>::insert(
			0,
			&who,
			StallPrevoteRecord {
				set_id,
				round: 1,
				target_number,
				target_hash,
				is_canonical: true,
				recorded_at: BlockNumberFor::<T>::zero(),
			},
		);
		StallPrevotes::<T>::insert(
			1,
			&who,
			StallPrevoteRecord {
				set_id,
				round: 2,
				target_number,
				target_hash: H256::repeat_byte(0xAB),
				is_canonical: false,
				recorded_at: BlockNumberFor::<T>::zero(),
			},
		);

		let round = 3u64;
		let signature = sign_grandpa_prevote::<T>(&id, round, set_id, target_hash, target_number)?;
		VerifiedStallPrevoteCache::<T>::kill();
		let call = Call::<T>::submit_stall_prevote {
			prevote: StallPrevoteInput {
				session_index: 1,
				set_id,
				round,
				target_hash,
				target_number,
			},
			signature,
			id,
		};

		#[block]
		{
			#[allow(deprecated)]
			Validator::<T>::pre_dispatch(&call)
				.map_err(|_| BenchmarkError::Stop("stall prevote pre_dispatch failed"))?;
			call.dispatch_bypass_filter(RawOrigin::None.into())
				.map_err(|_| BenchmarkError::Stop("stall prevote dispatch failed"))?;
		}

		assert!(!VerifiedStallPrevoteCache::<T>::exists());
		assert_eq!(
			StallPrevotes::<T>::get(1, &who).map(|r| (r.round, r.is_canonical)),
			Some((round, true)),
		);
		assert_eq!(StallValidatorTargets::<T>::get(epoch, &who), Some(target_number));
		assert_eq!(
			StallVerifiedBlockHashes::<T>::get(epoch, target_number),
			Some((target_hash, 1u32)),
		);
		assert_eq!(StallVerifiedBlockHashes::<T>::get(epoch, prior_target), None);
		assert_eq!(StallCachePruneRange::<T>::get(), Some((epoch, epoch)));
		Ok(())
	}

	#[benchmark]
	fn submit_state_proof() -> Result<(), BenchmarkError> {
		let who: T::AccountId = account("challenger", 0, SEED);
		let id = generate_grandpa_key();
		seed_zero_active_bond::<T>(&who);
		// Leave room for a full timestamp window even for the earliest challenge.
		let start = T::SessionPeriod::get().max(RECENT_TIMESTAMP_WINDOW.into());
		frame_system::Pallet::<T>::set_block_number(start);
		Validator::<T>::record_session_snapshot_with(
			1,
			start,
			true,
			vec![(who.clone(), id.clone())],
		);

		let (session_index, b0, _) = Validator::<T>::challenge_blocks_for(&who)
			.ok_or(BenchmarkError::Stop("challenge schedule unavailable"))?;
		let block_hash = H256::repeat_byte(0xDD);
		let now = b0.saturating_add(2u32.into());
		frame_system::Pallet::<T>::set_block_number(now);
		frame_system::BlockHash::<T>::insert(b0, block_hash);
		for offset in (1..=RECENT_TIMESTAMP_WINDOW).rev() {
			Validator::<T>::on_finalize(now.saturating_sub(offset.into()));
		}
		assert_eq!(RecentBlockTimestamps::<T>::get().len(), RECENT_TIMESTAMP_WINDOW as usize);

		let digest = H256::repeat_byte(0x42);
		let b0_u32: u32 = b0.saturated_into();
		let payload = state_challenge_payload(session_index, 0, b0_u32, block_hash, digest);
		let signature = id
			.sign(&payload)
			.ok_or(BenchmarkError::Stop("state proof signing failed"))?;

		let proof = StateProofInput {
			session_index,
			slot: 0,
			challenge_block: b0,
			block_hash,
			digest,
		};

		#[extrinsic_call]
		_(RawOrigin::None, proof, signature, id);

		assert!(StateProofs::<T>::contains_key(session_index, (0, &who)));
		Ok(())
	}

	#[benchmark]
	fn challenge_state_proof() -> Result<(), BenchmarkError> {
		let offender: T::AccountId = account("offender", 0, SEED);
		seed_balance::<T>(&T::TreasuryAccount::get());
		bond_active::<T>(&offender)?;

		let challenge_block: BlockNumberFor<T> = One::one();
		let now = challenge_block.saturating_add(One::one());
		frame_system::Pallet::<T>::set_block_number(now);

		let filler_count = T::MaxValidators::get().saturating_sub(1);
		let mut pending = fill_pending_and_active_sets::<T>(filler_count)?;
		pending.push(offender.clone());
		let bounded_pending = BoundedVec::try_from(pending)
			.map_err(|_| BenchmarkError::Stop("pending exceeds MaxValidators"))?;
		PendingValidators::<T>::put(bounded_pending);

		let unlock_block = Validator::<T>::align_unlock_block(now);
		ValidatorBonds::<T>::mutate(&offender, |b_info| {
			if let Some(info) = b_info {
				info.status = ValidatorStatus::ExitRequested;
				info.unlock_block = Some(unlock_block);
			}
		});
		Validator::<T>::insert_unbonding(unlock_block, &offender);

		let slot = 0u8;
		let mut db = StorageProof::empty().into_memory_db::<BlakeTwo256>();
		let state_root = full_depth_trie(&mut db);
		let header = HeaderFor::<T>::new(
			challenge_block,
			H256::zero(),
			state_root,
			H256::zero(),
			Default::default(),
		);
		let block_hash = header.hash();

		let session_index = 0;
		let (expected, raw_nodes) = compute_state_challenge_digest_with_proof(
			&db, state_root, block_hash, session_index, slot, &offender.encode(),
		)
		.map_err(|_| BenchmarkError::Stop("state challenge digest failed"))?;
		assert_eq!(raw_nodes.len(), state_challenge::MAX_TRIE_WALK_DEPTH);

		Validator::<T>::record_session_snapshot_with(
			session_index,
			BlockNumberFor::<T>::zero(),
			true,
			vec![(offender.clone(), generate_grandpa_key())],
		);

		let proof_nodes: ProofNodesOf<T> = raw_nodes
			.into_iter()
			.map(|node| {
				ProofNodeOf::<T>::try_from(node)
					.map_err(|_| BenchmarkError::Stop("proof node exceeds bound"))
			})
			.collect::<Result<Vec<_>, _>>()?
			.try_into()
			.map_err(|_| BenchmarkError::Stop("proof nodes exceed bound"))?;

		let mut bogus_digest = expected;
		bogus_digest.as_bytes_mut()[0] ^= 0xFF;

		StateProofs::<T>::insert(
			session_index,
			(slot, &offender),
			StateChallengeRecord {
				challenge_block,
				block_hash,
				digest: bogus_digest,
				submitted_at: now,
				challenged: false,
			},
		);
		InherentIncluded::<T>::kill();
		let call = Call::<T>::challenge_state_proof_unsigned {
			session_index,
			slot,
			offender: offender.clone(),
			header,
			proof_nodes,
		};

		#[block]
		{
			#[allow(deprecated)]
			Validator::<T>::pre_dispatch(&call)
				.map_err(|_| BenchmarkError::Stop("fraud pre_dispatch failed"))?;
			call.dispatch_bypass_filter(RawOrigin::None.into())
				.map_err(|_| BenchmarkError::Stop("fraud dispatch failed"))?;
		}

		assert!(StateProofs::<T>::get(session_index, (slot, &offender))
			.is_some_and(|r| r.challenged));
		assert!(!VerifiedFraudChallengeCache::<T>::exists());
		assert!(ValidatorBonds::<T>::get(&offender).is_none_or(|bond| bond.amount.is_zero()));
		Ok(())
	}

	#[benchmark]
	fn challenge_state_proof_input(n: Linear<0, { T::MaxStateProofNodes::get() }>) {
		let offender: T::AccountId = account("offender", 0, SEED);
		let (root, proof_nodes) = max_size_proof::<T>(n);
		let challenge_block = BlockNumberFor::<T>::one();
		let now = challenge_block.saturating_add(One::one());
		frame_system::Pallet::<T>::set_block_number(now);
		let header = HeaderFor::<T>::new(
			challenge_block, H256::zero(), root, H256::zero(), Default::default(),
		);
		StateProofs::<T>::insert(0, (0, &offender), StateChallengeRecord {
			challenge_block,
			block_hash: header.hash(),
			digest: H256::zero(),
			submitted_at: now,
			challenged: false,
		});
		let challenge = state_challenge::FraudChallengeRef::<T> {
			session_index: 0,
			slot: 0,
			offender: &offender,
			header: &header,
			proof_nodes: &proof_nodes,
		};

		#[block]
		{
			// Charge both cache keys even when verification rejects the input.
			core::hint::black_box(Validator::<T>::fraud_challenge_cache_key(&challenge));
			let result = Validator::<T>::verify_state_proof_fraud(&challenge);
			core::hint::black_box(Validator::<T>::fraud_challenge_cache_key(&challenge));
			assert!(matches!(result, Err(Error::<T>::InvalidStateProof)));
		}
	}

	#[benchmark]
	fn force_slash_and_kick(
		v: Linear<1, { T::MaxValidators::get() }>,
	) -> Result<(), BenchmarkError> {
		let max_v = T::MaxValidators::get();
		let now: BlockNumberFor<T> = One::one();
		frame_system::Pallet::<T>::set_block_number(now);
		StalledSessions::<T>::put(1);
		seed_balance::<T>(&T::TreasuryAccount::get());
		let unlock_block = Validator::<T>::align_unlock_block(now);
		let mut offenders: Vec<T::AccountId> = Vec::with_capacity(v as usize);
		let mut sitting: Vec<T::AccountId> = Vec::with_capacity(max_v as usize);
		let mut sitting_keys: Vec<(T::AccountId, AuthorityId)> = Vec::with_capacity(max_v as usize);
		let mut grandpa_members: Vec<(T::AccountId, AuthorityId, u64)> =
			Vec::with_capacity(max_v as usize);

		for i in 0..v {
			let who: T::AccountId = account("staller", i, SEED);
			let id = synthetic_grandpa_id(i);
			seed_unbonding_offender::<T>(&who, unlock_block)?;
			offenders.push(who.clone());
			sitting.push(who.clone());
			sitting_keys.push((who.clone(), id.clone()));
			grandpa_members.push((who, id, 200_000));
		}
		for i in v..max_v {
			let filler: T::AccountId = account("sitting-filler", i, SEED);
			let id = synthetic_grandpa_id(i);
			seed_zero_active_bond::<T>(&filler);
			sitting.push(filler.clone());
			sitting_keys.push((filler.clone(), id.clone()));
			grandpa_members.push((filler, id, 200_000));
		}
		T::BenchmarkHelper::set_session_validators(&sitting);
		Validator::<T>::record_grandpa_set(GrandpaSetInput::standard(
			T::SessionInterface::current_grandpa_set_id(),
			0,
			BlockNumberFor::<T>::zero(),
			grandpa_members,
		));
		Validator::<T>::record_session_snapshot_with(
			0,
			BlockNumberFor::<T>::zero(),
			true,
			sitting_keys,
		);

		let pending = BoundedVec::try_from(sitting)
			.map_err(|_| BenchmarkError::Stop("sitting count exceeds MaxValidators"))?;
		PendingValidators::<T>::put(pending);
		let bounded = BoundedVec::try_from(offenders.clone())
			.map_err(|_| BenchmarkError::Stop("offenders exceed MaxValidators"))?;

		#[extrinsic_call]
		_(RawOrigin::Root, bounded);

		for who in offenders {
			assert_eq!(
				ValidatorBonds::<T>::get(&who).map(|b| b.status),
				Some(ValidatorStatus::Kicked),
			);
			assert!(!SessionValidators::<T>::contains_key(&who));
			assert!(!OfflineSessionCount::<T>::contains_key(&who));
		}
		Ok(())
	}

	#[benchmark]
	fn on_finalize_timestamp() -> Result<(), BenchmarkError> {
		let mut entries = BoundedVec::default();
		for i in 0..RECENT_TIMESTAMP_WINDOW {
			let _ = entries.try_push((BlockNumberFor::<T>::from(i), u64::from(i) * 10_000));
		}
		RecentBlockTimestamps::<T>::put(entries);
		InherentIncluded::<T>::put(true);
		let now = BlockNumberFor::<T>::from(RECENT_TIMESTAMP_WINDOW);

		#[block]
		{
			let _ = Validator::<T>::on_initialize(now);
			Validator::<T>::on_finalize(now);
		}

		assert!(!InherentIncluded::<T>::get());
		assert_eq!(RecentBlockTimestamps::<T>::get().len(), RECENT_TIMESTAMP_WINDOW as usize);
		Ok(())
	}

	impl_benchmark_test_suite!(Validator, crate::mock::new_test_ext(vec![]), crate::mock::Test);
}
