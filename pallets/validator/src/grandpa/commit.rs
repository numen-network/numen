//! GRANDPA commit inherent classification, GHOST/signature verification, and anchoring.

use alloc::{collections::BTreeMap, vec::Vec};
use codec::Encode;
use frame_support::{pallet_prelude::*, BoundedVec};
use frame_system::pallet_prelude::{BlockNumberFor, HeaderFor};
use sp_consensus_grandpa::{AuthorityId, Commit, Message, SetId};
use sp_core::H256;
use sp_crypto_hashing::blake2_256;
use sp_runtime::{
	traits::{Saturating, Zero},
	RuntimeAppPublic,
};

use super::{supermajority_threshold, CommitAncestryChain, ResolvedCommitSet};
use crate::{
	AnchoredFinality, AnchoredFinalityState, CommitInherentStatus, Config, CurrentSessionSnapshot,
	Error, Event, GrandpaSetRecord, InherentIncluded, Pallet, SessionSnapshot, SessionValidators,
	StalledSessions, UnsettledForcedSet, ValidationMode, VerifiedAnchorCommitCache, VerifiedCommit,
	VerifiedCommitOf, VotedThisSession, MAX_ANCHORS_PER_SESSION, MAX_FORK_HASH_LAG_BLOCKS,
};

type CommitVotersOf<T> =
	BoundedVec<<T as frame_system::Config>::AccountId, <T as Config>::MaxValidators>;

type SeenPrecommitsMap<'a, T> =
	BTreeMap<&'a AuthorityId, SeenPrecommitVote<BlockNumberFor<T>, <T as frame_system::Config>::AccountId>>;

struct SeenPrecommitVote<BlockNumber, AccountId> {
	first_hash: H256,
	first_number: BlockNumber,
	weight: u64,
	count: u8,
	owner: Option<AccountId>,
}

struct CommitCandidatePolicy {
	confirmed_delta: SetId,
	is_active_set: bool,
	advances_current_session: bool,
	is_urgent: bool,
	rate_limit_ok: bool,
}

enum CommitCheckOutcome<T: Config> {
	Verified {
		commit: VerifiedCommitOf<T>,
		is_urgent: bool,
	},
	RateLimited,
}

struct CommitVerificationCtx<'a, T: Config> {
	set_id: SetId,
	round: u64,
	commit: &'a Commit<HeaderFor<T>>,
	votes_ancestries: &'a [HeaderFor<T>],
	anchored: AnchoredFinalityState<BlockNumberFor<T>>,
	snap: Option<SessionSnapshot<BlockNumberFor<T>>>,
}

impl<T: Config> Pallet<T> {
	pub(crate) fn anchor_commit_cache_key(
		set_id: SetId,
		round: u64,
		commit: &Commit<HeaderFor<T>>,
		votes_ancestries: &[HeaderFor<T>],
	) -> H256 {
		H256::from(blake2_256(&(set_id, round, commit, votes_ancestries).encode()))
	}

	pub(crate) fn check_recent_block_hash(
		block_number: BlockNumberFor<T>,
		block_hash: H256,
		now: BlockNumberFor<T>,
		mode: ValidationMode,
	) -> Result<bool, Error<T>> {
		ensure!(block_hash != H256::zero(), Error::<T>::UnknownBlockHash);
		if block_number >= now {
			ensure!(
				mode.is_pool()
					&& block_number <= now.saturating_add(MAX_FORK_HASH_LAG_BLOCKS.into()),
				Error::<T>::InvalidVoteTarget,
			);
			return Ok(false);
		}
		let canonical = frame_system::Pallet::<T>::block_hash(block_number);
		if canonical != H256::zero() && canonical == block_hash {
			return Ok(true);
		}
		if mode.is_pool()
			&& now.saturating_sub(block_number) <= MAX_FORK_HASH_LAG_BLOCKS.into()
		{
			return Ok(false);
		}
		Err(Error::<T>::UnknownBlockHash)
	}

	/// Whether any target or the signing set still awaits enactment.
	pub(crate) fn is_future_commit(set_id: SetId, commit: &Commit<HeaderFor<T>>) -> bool {
		let now = frame_system::Pallet::<T>::block_number();
		commit.target_number >= now
			|| commit
				.precommits
				.iter()
				.any(|pc| pc.precommit.target_number >= now)
			|| Self::is_future_grandpa_set(set_id)
	}

	/// Classify a candidate GRANDPA commit inherent against the initialized block state.
	pub fn classify_anchor_inherent(
		set_id: SetId,
		round: u64,
		commit: &Commit<HeaderFor<T>>,
		votes_ancestries: &[HeaderFor<T>],
	) -> CommitInherentStatus {
		if InherentIncluded::<T>::get()
			|| votes_ancestries.len() > T::MaxVotesAncestries::get() as usize
		{
			return CommitInherentStatus::Invalid;
		}
		if Self::is_future_commit(set_id, commit) {
			return CommitInherentStatus::NotYet;
		}
		match Self::verify_grandpa_commit_inner(set_id, round, commit, votes_ancestries) {
			Ok(CommitCheckOutcome::RateLimited) => CommitInherentStatus::NotYet,
			Ok(CommitCheckOutcome::Verified { is_urgent: true, .. }) => {
				CommitInherentStatus::Urgent
			},
			Ok(CommitCheckOutcome::Verified { is_urgent: false, .. }) => {
				CommitInherentStatus::Periodic
			},
			Err(_) => CommitInherentStatus::Invalid,
		}
	}

	pub(crate) fn verify_grandpa_commit(
		set_id: SetId,
		round: u64,
		commit: &Commit<HeaderFor<T>>,
		votes_ancestries: &[HeaderFor<T>],
	) -> Result<VerifiedCommitOf<T>, Error<T>> {
		match Self::verify_grandpa_commit_inner(set_id, round, commit, votes_ancestries)? {
			CommitCheckOutcome::Verified { commit, .. } => Ok(commit),
			CommitCheckOutcome::RateLimited => Err(Error::<T>::CommitNotAdvancing),
		}
	}

	fn evaluate_rate_limit_ok(
		target_number: BlockNumberFor<T>,
		anchored: &AnchoredFinalityState<BlockNumberFor<T>>,
		snap: Option<&SessionSnapshot<BlockNumberFor<T>>>,
		is_urgent: bool,
	) -> bool {
		let anchor_count = snap.map_or(0, |s| s.anchor_count);
		let gap_ok = target_number.saturating_sub(anchored.block_number)
			>= T::CommitAnchorInterval::get();
		is_urgent || (anchor_count < MAX_ANCHORS_PER_SESSION && gap_ok)
	}

	fn evaluate_settling_policy(
		resolved: &ResolvedCommitSet<T>,
		ctx: &CommitVerificationCtx<'_, T>,
	) -> CommitCandidatePolicy {
		let target_number = ctx.commit.target_number;
		let snap = ctx.snap.as_ref();
		let is_active_set = resolved.is_active_live_set();
		let advances_current_session =
			snap.is_some_and(|s| resolved.advances_session(target_number, s));
		let closes_forced_window = resolved.closes_window_at(target_number);
		let enacted_set_id = resolved.enacted_set_id(target_number, ctx.anchored.set_id);
		let enacts_set_transition = enacted_set_id > ctx.anchored.set_id;
		let first_in_session_ok =
			advances_current_session && snap.is_some_and(|s| !s.finality_advanced);
		let is_urgent = enacts_set_transition || first_in_session_ok || closes_forced_window;
		let rate_limit_ok =
			Self::evaluate_rate_limit_ok(target_number, &ctx.anchored, snap, is_urgent);
		CommitCandidatePolicy {
			confirmed_delta: resolved.confirmed_delta,
			is_active_set,
			advances_current_session,
			is_urgent,
			rate_limit_ok,
		}
	}

	fn verify_settling_commit_candidate(
		ctx: &CommitVerificationCtx<'_, T>,
		resolved: ResolvedCommitSet<T>,
	) -> Result<CommitCheckOutcome<T>, Error<T>> {
		let policy = Self::evaluate_settling_policy(&resolved, ctx);
		if !policy.rate_limit_ok {
			return Ok(CommitCheckOutcome::RateLimited);
		}
		Self::ensure_precommit_targets_in_range(ctx.commit)?;
		let (seen_ids, threshold) =
			Self::collect_commit_voters_and_weight(ctx.commit, &resolved.record)?;
		let (chain, base_hash, base_number) =
			CommitAncestryChain::build_strict_for_commit(ctx.commit, ctx.votes_ancestries)
				.ok_or(Error::<T>::InvalidVoteTarget)?;
		ensure!(
			Self::validate_seen_precommits_ghost(
				ctx.commit,
				&chain,
				base_hash,
				base_number,
				threshold,
				&seen_ids,
			),
			Error::<T>::InvalidVoteTarget,
		);
		let (voters, voter_count) = Self::extract_commit_voters(seen_ids);
		Self::verify_commit_precommit_signatures(ctx.set_id, ctx.round, ctx.commit)?;
		Ok(CommitCheckOutcome::Verified {
			commit: VerifiedCommit {
				confirmed_delta: policy.confirmed_delta,
				defer_window_settlement: false,
				is_active_set: policy.is_active_set,
				advances_current_session: policy.advances_current_session,
				voter_count,
				voters,
			},
			is_urgent: policy.is_urgent,
		})
	}

	fn verify_deferred_window_commit(
		ctx: &CommitVerificationCtx<'_, T>,
		candidates: Vec<ResolvedCommitSet<T>>,
	) -> Result<CommitCheckOutcome<T>, Error<T>> {
		Self::ensure_precommit_targets_in_range(ctx.commit)?;
		let (chain, base_hash, base_number) =
			CommitAncestryChain::build_strict_for_commit(ctx.commit, ctx.votes_ancestries)
				.ok_or(Error::<T>::InvalidVoteTarget)?;
		let mut matched: Vec<(ResolvedCommitSet<T>, u32)> = Vec::new();
		let mut last_err: Option<Error<T>> = None;
		for resolved in candidates {
			match Self::verify_candidate_members_and_ghost(
				ctx.commit,
				&chain,
				base_hash,
				base_number,
				&resolved.record,
			) {
				Ok(voter_count) => matched.push((resolved, voter_count)),
				Err(err) => last_err = Some(err),
			}
		}
		if matched.is_empty() {
			return Err(last_err.unwrap_or(Error::<T>::InvalidAuthoritySet));
		}
		let target_number = ctx.commit.target_number;
		let snap = ctx.snap.as_ref();
		let advances_current_session = snap.is_some_and(|s| {
			matched
				.iter()
				.all(|(res, _)| res.advances_session(target_number, s))
		});
		let is_urgent = advances_current_session && snap.is_some_and(|s| !s.finality_advanced);
		let rate_limit_ok =
			Self::evaluate_rate_limit_ok(target_number, &ctx.anchored, snap, is_urgent);
		if !rate_limit_ok {
			return Ok(CommitCheckOutcome::RateLimited);
		}
		Self::verify_commit_precommit_signatures(ctx.set_id, ctx.round, ctx.commit)?;
		let voter_count = matched.first().map_or(0, |(_, count)| *count);
		Ok(CommitCheckOutcome::Verified {
			commit: VerifiedCommit {
				confirmed_delta: 0,
				defer_window_settlement: true,
				is_active_set: false,
				advances_current_session,
				voter_count,
				voters: BoundedVec::default(),
			},
			is_urgent,
		})
	}

	fn verify_grandpa_commit_inner(
		set_id: SetId,
		round: u64,
		commit: &Commit<HeaderFor<T>>,
		votes_ancestries: &[HeaderFor<T>],
	) -> Result<CommitCheckOutcome<T>, Error<T>> {
		let max_validators = T::MaxValidators::get() as usize;
		let max_precommits = max_validators.saturating_mul(2);
		ensure!(
			!commit.precommits.is_empty() && commit.precommits.len() <= max_precommits,
			Error::<T>::InvalidVoteTarget,
		);

		let now = frame_system::Pallet::<T>::block_number();
		let target_number = commit.target_number;
		let target_hash = commit.target_hash;
		ensure!(!target_number.is_zero() && target_number < now, Error::<T>::CommitNotAdvancing);

		let anchored = AnchoredFinality::<T>::get();
		ensure!(set_id >= anchored.set_id, Error::<T>::CommitNotAdvancing);
		ensure!(target_number > anchored.block_number, Error::<T>::CommitNotAdvancing);
		let _ = Self::check_recent_block_hash(
			target_number,
			target_hash,
			now,
			ValidationMode::InBlock,
		)?;

		let mut candidates = Self::resolve_commit_set_candidates(set_id, target_number)?;
		let snap = CurrentSessionSnapshot::<T>::get();
		let direct_or_closing = matches!(candidates.as_slice(), [only]
			if !only.has_open_window() || only.closes_window_at(target_number));

		let ctx = CommitVerificationCtx {
			set_id,
			round,
			commit,
			votes_ancestries,
			anchored,
			snap,
		};
		if direct_or_closing {
			let resolved = candidates.pop().ok_or(Error::<T>::InvalidAuthoritySet)?;
			return Self::verify_settling_commit_candidate(&ctx, resolved);
		}
		Self::verify_deferred_window_commit(&ctx, candidates)
	}

	fn ensure_precommit_targets_in_range(commit: &Commit<HeaderFor<T>>) -> Result<(), Error<T>> {
		let now = frame_system::Pallet::<T>::block_number();
		for signed in &commit.precommits {
			let pc_num = signed.precommit.target_number;
			ensure!(!pc_num.is_zero() && pc_num < now, Error::<T>::InvalidVoteTarget);
		}
		Ok(())
	}

	fn collect_commit_voters_and_weight<'a>(
		commit: &'a Commit<HeaderFor<T>>,
		record: &GrandpaSetRecord<BlockNumberFor<T>, T::AccountId, T::MaxValidators>,
	) -> Result<(SeenPrecommitsMap<'a, T>, u128), Error<T>> {
		let mut seen_ids: SeenPrecommitsMap<'a, T> = BTreeMap::new();
		let mut voted_weight = 0u64;
		for signed in &commit.precommits {
			Self::observe_precommit_voter(
				&mut seen_ids,
				&mut voted_weight,
				record,
				&signed.id,
				signed.precommit.target_hash,
				signed.precommit.target_number,
			)?;
		}
		let threshold =
			supermajority_threshold(record.total_weight).ok_or(Error::<T>::InvalidAuthoritySet)?;
		ensure!(u128::from(voted_weight) >= threshold, Error::<T>::InsufficientVotingWeight);
		Ok((seen_ids, threshold))
	}

	fn extract_commit_voters(seen_ids: SeenPrecommitsMap<'_, T>) -> (CommitVotersOf<T>, u32) {
		let voter_count = u32::try_from(seen_ids.len()).unwrap_or(u32::MAX);
		let voter_vec: Vec<T::AccountId> = seen_ids
			.into_values()
			.filter_map(|seen| (seen.count == 1).then_some(seen.owner).flatten())
			.collect();
		(BoundedVec::truncate_from(voter_vec), voter_count)
	}

	fn validate_seen_precommits_ghost(
		commit: &Commit<HeaderFor<T>>,
		chain: &CommitAncestryChain<'_, HeaderFor<T>>,
		base_hash: H256,
		base_number: BlockNumberFor<T>,
		threshold: u128,
		seen_ids: &SeenPrecommitsMap<'_, T>,
	) -> bool {
		chain.validate_prechecked_ghost(
			commit,
			base_hash,
			base_number,
			threshold,
			seen_ids
				.values()
				.map(|s| (s.first_hash, s.first_number, s.weight, s.count == 1)),
		)
	}

	fn verify_candidate_members_and_ghost(
		commit: &Commit<HeaderFor<T>>,
		chain: &CommitAncestryChain<'_, HeaderFor<T>>,
		base_hash: H256,
		base_number: BlockNumberFor<T>,
		record: &GrandpaSetRecord<BlockNumberFor<T>, T::AccountId, T::MaxValidators>,
	) -> Result<u32, Error<T>> {
		let (seen_ids, threshold) = Self::collect_commit_voters_and_weight(commit, record)?;
		ensure!(
			Self::validate_seen_precommits_ghost(
				commit,
				chain,
				base_hash,
				base_number,
				threshold,
				&seen_ids,
			),
			Error::<T>::InvalidVoteTarget,
		);
		Ok(u32::try_from(seen_ids.len()).unwrap_or(u32::MAX))
	}

	fn observe_precommit_voter<'a>(
		seen_ids: &mut SeenPrecommitsMap<'a, T>,
		voted_weight: &mut u64,
		record: &GrandpaSetRecord<BlockNumberFor<T>, T::AccountId, T::MaxValidators>,
		id: &'a AuthorityId,
		pc_hash: H256,
		pc_num: BlockNumberFor<T>,
	) -> Result<(), Error<T>> {
		if let Some(seen) = seen_ids.get_mut(id) {
			ensure!(
				seen.count == 1 && (seen.first_hash != pc_hash || seen.first_number != pc_num),
				Error::<T>::DuplicateVoter,
			);
			seen.count = 2;
			return Ok(());
		}
		let member = record
			.members
			.iter()
			.find(|m| &m.authority_id == id)
			.ok_or(Error::<T>::UnknownAuthority)?;
		*voted_weight = voted_weight.saturating_add(member.weight);
		seen_ids.insert(
			id,
			SeenPrecommitVote {
				first_hash: pc_hash,
				first_number: pc_num,
				weight: member.weight,
				count: 1,
				owner: member.owner.clone(),
			},
		);
		Ok(())
	}

	fn verify_commit_precommit_signatures(
		set_id: SetId,
		round: u64,
		commit: &Commit<HeaderFor<T>>,
	) -> Result<(), Error<T>> {
		let mut payload_buf = Vec::new();
		for signed in &commit.precommits {
			let msg = Message::<HeaderFor<T>>::Precommit(signed.precommit.clone());
			sp_consensus_grandpa::localized_payload_with_buffer(
				round,
				set_id,
				&msg,
				&mut payload_buf,
			);
			ensure!(
				signed.id.verify(&payload_buf, &signed.signature),
				Error::<T>::InvalidSignature,
			);
		}
		Ok(())
	}

	fn mark_voter_if_sitting(owner: &T::AccountId) {
		if SessionValidators::<T>::contains_key(owner) {
			VotedThisSession::<T>::insert(owner, ());
		}
	}

	fn next_anchored_set_and_round(
		set_id: SetId,
		round: u64,
		target_number: BlockNumberFor<T>,
	) -> (SetId, u64) {
		let prev = AnchoredFinality::<T>::get();
		if UnsettledForcedSet::<T>::exists() {
			return (prev.set_id, prev.round);
		}
		let enacted = Self::highest_enacted_set_at(set_id, target_number, prev.set_id);
		let next_round = if enacted > set_id {
			0
		} else if set_id > prev.set_id {
			round
		} else {
			prev.round.max(round)
		};
		(enacted, next_round)
	}

	fn record_session_progress(verified: &VerifiedCommitOf<T>) {
		CurrentSessionSnapshot::<T>::mutate(|maybe_snap| {
			let Some(snap) = maybe_snap else {
				return;
			};
			snap.anchor_count = snap.anchor_count.saturating_add(1);
			snap.finality_advanced |= verified.advances_current_session;
		});
		if verified.advances_current_session {
			StalledSessions::<T>::kill();
			Self::retire_stall_hash_cache();
		}
		if verified.is_active_set && verified.advances_current_session {
			for owner in &verified.voters {
				Self::mark_voter_if_sitting(owner);
			}
		}
	}

	pub(crate) fn do_anchor_grandpa_commit(
		set_id: SetId,
		round: u64,
		commit: Commit<HeaderFor<T>>,
		votes_ancestries: BoundedVec<HeaderFor<T>, T::MaxVotesAncestries>,
	) -> DispatchResult {
		let call_hash =
			Self::anchor_commit_cache_key(set_id, round, &commit, votes_ancestries.as_slice());
		let verified = match VerifiedAnchorCommitCache::<T>::take() {
			Some((cached_hash, cached)) if cached_hash == call_hash => cached,
			_ => Self::verify_grandpa_commit(set_id, round, &commit, &votes_ancestries)?,
		};

		let target_number = commit.target_number;
		let target_hash = commit.target_hash;
		if !verified.defer_window_settlement {
			Self::settle_forced_set_offset(verified.confirmed_delta);
		}
		let (next_set_id, next_round) =
			Self::next_anchored_set_and_round(set_id, round, target_number);
		AnchoredFinality::<T>::put(AnchoredFinalityState {
			block_number: target_number,
			block_hash: target_hash,
			set_id: next_set_id,
			round: next_round,
		});

		Self::record_session_progress(&verified);

		Self::deposit_event(Event::FinalityAnchored {
			set_id,
			round,
			target_number,
			target_hash,
			voter_count: verified.voter_count,
		});
		Ok(())
	}
}
