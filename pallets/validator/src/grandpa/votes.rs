//! Individual GRANDPA precommit vote and stall-mode prevote verification.

use codec::Encode;
use frame_support::pallet_prelude::*;
use frame_system::pallet_prelude::{BlockNumberFor, HeaderFor};
use sp_consensus_grandpa::{
	localized_payload, AuthorityId, AuthoritySignature, Message, Precommit, Prevote, SetId,
};
use sp_core::H256;
use sp_crypto_hashing::blake2_256;
use sp_runtime::{
	traits::{One, Saturating},
	RuntimeAppPublic, SaturatedConversion,
};

use super::{LookupPolicy, RetainedGrandpaSet};
use crate::{
	AnchoredFinality, AnchoredFinalityState, Config, CurrentSessionSnapshot, Error, Event,
	GrandpaAuthoritySets, GrandpaInterface, GrandpaVoteEligibility, GrandpaVoteInput, Pallet,
	ProtocolLimits, SessionGrandpaOwner, SessionInterface, SessionSnapshot, SessionValidators,
	StallCacheEpoch, StallCachePruneRange, StallPrevoteEligibility, StallPrevoteInput,
	StallPrevoteRange, StallPrevoteRecord, StallPrevotes, StallValidatorTargets,
	StallVerifiedBlockHashes, StalledSessions, UnsettledForcedSet, ValidationMode,
	VerifiedStallPrevoteCache, VotedThisSession, MAX_FORK_HASH_LAG_BLOCKS,
	MAX_STALL_PREVOTES_PRUNED_PER_END, STALL_PREVOTE_RETENTION_SESSIONS,
	STALL_PREVOTE_UPDATE_COOLDOWN,
};

/// Verified owner, target quality and delay before a prevote can be included.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct StallPrevoteAssessment<AccountId> {
	/// Validator credited for the prevote.
	pub who: AccountId,
	/// Whether the target matches a known canonical block.
	pub is_canonical: bool,
	/// Blocks remaining before an upgrade may replace the existing prevote.
	pub cooldown_remaining: u64,
}

impl<AccountId> StallPrevoteAssessment<AccountId> {
	/// Whether the update cooldown has elapsed.
	pub(crate) fn is_ready(&self) -> bool {
		self.cooldown_remaining == 0
	}
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StallCheck {
	Pool,
	InBlock,
	NextBlock,
}

struct StallPrevoteContext<BlockNumber> {
	anchored: AnchoredFinalityState<BlockNumber>,
	now: BlockNumber,
	max_current: SetId,
}


impl<T: Config> Pallet<T> {
	/// Return the limits for building validator reports on this chain.
	pub fn protocol_limits() -> ProtocolLimits<BlockNumberFor<T>> {
		ProtocolLimits {
			block_hash_count: T::BlockHashCount::get(),
			max_votes_ancestries: T::MaxVotesAncestries::get(),
			max_state_proof_nodes: T::MaxStateProofNodes::get(),
			max_state_proof_node_size: T::MaxStateProofNodeSize::get(),
		}
	}

	pub(crate) fn stall_prevote_cache_key(
		prevote: &StallPrevoteInput<BlockNumberFor<T>>,
		signature: &AuthoritySignature,
		id: &AuthorityId,
	) -> H256 {
		H256::from(blake2_256(
			&(
				prevote.session_index,
				prevote.set_id,
				prevote.round,
				prevote.target_hash,
				prevote.target_number,
				signature.encode(),
				id.encode(),
			)
				.encode(),
		))
	}

	/// Look up the validator account owning `id` under an enacted `set_id` for stall-mode reporting.
	pub(crate) fn resolve_stall_authority_owner(
		set_id: SetId,
		id: &AuthorityId,
	) -> Option<T::AccountId> {
		if Self::is_equivocated_authority(id) || Self::enacted_grandpa_set_id().is_none() {
			return None;
		}
		let anchored_id = AnchoredFinality::<T>::get().set_id;
		let unset_win = UnsettledForcedSet::<T>::get();
		Self::find_retained_grandpa_set(
			set_id,
			anchored_id,
			unset_win.as_ref(),
			LookupPolicy::StallVote,
			|candidate| match candidate {
				RetainedGrandpaSet::Live { record, .. } => Self::owner_in_record(&record, id),
				RetainedGrandpaSet::Superseded(sup) | RetainedGrandpaSet::Discarded(sup) => {
					Self::owner_in_record(&sup.record, id)
				},
			},
		)
	}

	pub(crate) fn resolve_pending_stall_authority_owner(
		set_id: SetId,
		id: &AuthorityId,
	) -> Option<T::AccountId> {
		if Self::is_equivocated_authority(id) || !T::SessionInterface::has_pending_grandpa_change()
		{
			return None;
		}
		let pending_id = T::SessionInterface::current_grandpa_set_id();
		let matches_pending = match UnsettledForcedSet::<T>::get() {
			Some(win) => Self::client_set_matches_live(set_id, pending_id, &win),
			None => set_id == pending_id,
		};
		if !matches_pending {
			return None;
		}
		GrandpaAuthoritySets::<T>::get(pending_id).and_then(|rec| Self::owner_in_record(&rec, id))
	}

	fn resolve_pool_future_stall_owner(
		set_id: SetId,
		max_current: SetId,
		id: &AuthorityId,
	) -> Option<T::AccountId> {
		Self::resolve_pending_stall_authority_owner(set_id, id).or_else(|| {
			(!Self::is_equivocated_authority(id)
				&& set_id > max_current
				&& set_id <= max_current.saturating_add(1))
			.then(|| {
				SessionGrandpaOwner::<T>::get(id)
					.or_else(|| T::SessionInterface::queued_grandpa_owner(id))
			})
			.flatten()
		})
	}

	fn resolve_sitting_set_vote_owner(lookup_set: SetId, id: &AuthorityId) -> Option<T::AccountId> {
		if Self::is_equivocated_authority(id) {
			return None;
		}
		let record = GrandpaAuthoritySets::<T>::get(lookup_set)?;
		let owner = Self::owner_in_record(&record, id)?;
		SessionValidators::<T>::contains_key(&owner).then_some(owner)
	}

	/// Classify a precommit at the queried block without verifying its signature.
	pub fn classify_grandpa_vote(
		vote: &GrandpaVoteInput<BlockNumberFor<T>>,
		id: &AuthorityId,
	) -> GrandpaVoteEligibility {
		use GrandpaVoteEligibility::*;
		let Some(snap) = CurrentSessionSnapshot::<T>::get() else {
			return Ineligible;
		};
		if T::SessionInterface::has_pending_grandpa_change() {
			return NotYet;
		}
		if vote.target_number < snap.start_block {
			return Ineligible;
		}
		let active_id = Self::active_grandpa_set_id();
		if !(active_id..=Self::max_active_grandpa_set_id()).contains(&vote.set_id) {
			return Ineligible;
		}
		let Some(owner) = Self::resolve_sitting_set_vote_owner(active_id, id) else {
			return Ineligible;
		};
		// A finalized state can confirm credit even when the new target is ahead of it.
		if Self::has_voted_this_session(&owner) {
			return AlreadyVoted {
				session_index: snap.session_index,
			};
		}
		if vote.target_number > frame_system::Pallet::<T>::block_number() {
			return NotYet;
		}
		Eligible
	}

	pub(crate) fn verify_grandpa_vote(
		vote: &GrandpaVoteInput<BlockNumberFor<T>>,
		signature: &AuthoritySignature,
		id: &AuthorityId,
		mode: ValidationMode,
	) -> Result<(T::AccountId, u32, bool), Error<T>> {
		let snap = CurrentSessionSnapshot::<T>::get().ok_or(Error::<T>::InvalidAuthoritySet)?;
		let active_id = Self::active_grandpa_set_id();
		let (who, session_index) = if mode.is_pool() {
			Self::resolve_pool_vote_owner(vote.set_id, active_id, &snap, vote.target_number, id)?
		} else {
			let max_active = active_id.saturating_add(Self::max_set_id_offset_at(active_id));
			ensure!(
				!T::SessionInterface::has_pending_grandpa_change()
					&& vote.set_id >= active_id
					&& vote.set_id <= max_active,
				Error::<T>::InvalidAuthoritySet,
			);
			let owner = Self::resolve_sitting_set_vote_owner(active_id, id)
				.ok_or(Error::<T>::UnknownAuthority)?;
			(owner, snap.session_index)
		};

		if session_index == snap.session_index {
			ensure!(!VotedThisSession::<T>::contains_key(&who), Error::<T>::AlreadyVoted);
			ensure!(vote.target_number >= snap.start_block, Error::<T>::InvalidVoteTarget);
		} else {
			let next_start = Self::next_session_start_block(snap.start_block);
			ensure!(vote.target_number >= next_start, Error::<T>::InvalidVoteTarget);
		}

		let now = frame_system::Pallet::<T>::block_number();
		let is_canonical =
			Self::check_recent_block_hash(vote.target_number, vote.target_hash, now, mode)?;
		let msg = Message::<HeaderFor<T>>::Precommit(Precommit::<HeaderFor<T>> {
			target_hash: vote.target_hash,
			target_number: vote.target_number,
		});
		let payload = localized_payload(vote.round, vote.set_id, &msg);
		ensure!(id.verify(&payload, signature), Error::<T>::InvalidSignature);

		Ok((who, session_index, is_canonical))
	}

	fn resolve_pool_vote_owner(
		set_id: SetId,
		active_id: SetId,
		snap: &SessionSnapshot<BlockNumberFor<T>>,
		target_number: BlockNumberFor<T>,
		id: &AuthorityId,
	) -> Result<(T::AccountId, u32), Error<T>> {
		let current_id = T::SessionInterface::current_grandpa_set_id();
		let max_active = active_id.saturating_add(Self::max_set_id_offset_at(active_id));
		let max_current = current_id.saturating_add(Self::max_set_id_offset_at(current_id));
		let next_start = Self::next_session_start_block(snap.start_block);
		if target_number >= next_start {
			ensure!(
				set_id >= active_id && set_id <= max_current.saturating_add(1),
				Error::<T>::InvalidAuthoritySet,
			);
			ensure!(!Self::is_equivocated_authority(id), Error::<T>::UnknownAuthority);
			let owner = T::SessionInterface::queued_grandpa_owner(id)
				.ok_or(Error::<T>::UnknownAuthority)?;
			ensure!(Self::is_eligibly_seated(&owner), Error::<T>::InvalidStatus);
			return Ok((owner, snap.session_index.saturating_add(1)));
		}
		let has_pending = T::SessionInterface::has_pending_grandpa_change();
		let tentative_current = if !has_pending && set_id >= active_id && set_id <= max_active {
			Some(active_id)
		} else if has_pending && set_id >= current_id && set_id <= max_current {
			Some(current_id)
		} else {
			None
		};
		if let Some(lookup_set) = tentative_current {
			let owner = Self::resolve_sitting_set_vote_owner(lookup_set, id)
				.ok_or(Error::<T>::UnknownAuthority)?;
			return Ok((owner, snap.session_index));
		}
		Err(Error::<T>::InvalidAuthoritySet)
	}

	pub(crate) fn do_submit_grandpa_vote(
		vote: &GrandpaVoteInput<BlockNumberFor<T>>,
		signature: &AuthoritySignature,
		id: &AuthorityId,
	) -> DispatchResult {
		let (who, session_index, _) =
			Self::verify_grandpa_vote(vote, signature, id, ValidationMode::InBlock)?;
		VotedThisSession::<T>::insert(&who, ());
		Self::deposit_event(Event::GrandpaVoteRecorded {
			who,
			session_index,
			round: vote.round,
			target_number: vote.target_number,
		});
		Ok(())
	}

	fn check_stall_prevote_invariants(
		prevote: &StallPrevoteInput<BlockNumberFor<T>>,
		check: StallCheck,
	) -> Result<StallPrevoteContext<BlockNumberFor<T>>, Error<T>> {
		let snap = CurrentSessionSnapshot::<T>::get().ok_or(Error::<T>::InvalidAuthoritySet)?;
		let stalled = StalledSessions::<T>::get();
		if prevote.session_index == snap.session_index {
			ensure!(stalled >= 1, Error::<T>::NotStalled);
		} else if check == StallCheck::Pool
			&& prevote.session_index == snap.session_index.saturating_add(1)
		{
			ensure!(
				stalled >= 1 || !snap.finality_advanced,
				Error::<T>::NotStalled
			);
		} else {
			return Err(Error::<T>::InvalidVoteTarget);
		}

		let anchored = AnchoredFinality::<T>::get();
		let current_id = T::SessionInterface::current_grandpa_set_id();
		let max_current = current_id.saturating_add(Self::max_set_id_offset_at(current_id));
		let max_set_id = match check {
			StallCheck::Pool => max_current.saturating_add(1),
			StallCheck::InBlock => Self::max_active_grandpa_set_id(),
			StallCheck::NextBlock => max_current,
		};
		ensure!(
			prevote.set_id >= anchored.set_id && prevote.set_id <= max_set_id,
			Error::<T>::InvalidAuthoritySet,
		);
		ensure!(
			(prevote.set_id, prevote.round) > (anchored.set_id, anchored.round),
			Error::<T>::InvalidVoteTarget,
		);

		let block = frame_system::Pallet::<T>::block_number();
		let now = match check {
			StallCheck::Pool => {
				ensure!(
					prevote.target_number <= block.saturating_add(MAX_FORK_HASH_LAG_BLOCKS.into()),
					Error::<T>::InvalidVoteTarget
				);
				block
			},
			StallCheck::InBlock => {
				ensure!(prevote.target_number < block, Error::<T>::InvalidVoteTarget);
				block
			},
			// The query distinguishes future targets from permanently invalid ones.
			StallCheck::NextBlock => block.saturating_add(One::one()),
		};
		ensure!(
			prevote.target_number >= anchored.block_number,
			Error::<T>::InvalidVoteTarget
		);
		ensure!(
			prevote.target_hash != H256::zero(),
			Error::<T>::UnknownBlockHash
		);
		Ok(StallPrevoteContext {
			anchored,
			now,
			max_current,
		})
	}

	/// Classify a prevote for the next block using the supplied parent as a known target.
	pub fn classify_stall_prevote(
		parent_hash: H256,
		prevote: &StallPrevoteInput<BlockNumberFor<T>>,
		id: &AuthorityId,
	) -> StallPrevoteEligibility<BlockNumberFor<T>> {
		use StallPrevoteEligibility::*;
		let ctx = match Self::check_stall_prevote_invariants(prevote, StallCheck::NextBlock) {
			Ok(ctx) => ctx,
			Err(Error::<T>::NotStalled) => return NotYet,
			Err(_) => return Ineligible,
		};
		let parent_number = frame_system::Pallet::<T>::block_number();
		if prevote.target_number > parent_number || Self::is_future_grandpa_set(prevote.set_id) {
			return NotYet;
		}
		let Some(who) = Self::resolve_stall_authority_owner(prevote.set_id, id) else {
			return if Self::resolve_pending_stall_authority_owner(prevote.set_id, id).is_some() {
				NotYet
			} else {
				Ineligible
			};
		};
		match Self::assess_stall_prevote(prevote, who, &ctx, Some((parent_number, parent_hash))) {
			Ok(assessment) if assessment.is_ready() => Eligible,
			Ok(assessment) => InCooldown {
				remaining: assessment.cooldown_remaining.saturated_into(),
			},
			Err(Error::<T>::StallPrevoteAlreadyRecorded) => NotNewer,
			Err(_) => Ineligible,
		}
	}

	fn assess_stall_prevote(
		prevote: &StallPrevoteInput<BlockNumberFor<T>>,
		who: T::AccountId,
		ctx: &StallPrevoteContext<BlockNumberFor<T>>,
		parent: Option<(BlockNumberFor<T>, H256)>,
	) -> Result<StallPrevoteAssessment<T::AccountId>, Error<T>> {
		let is_canonical =
			Self::is_stall_target_canonical(prevote, &who, ctx.now, &ctx.anchored, parent);
		let cooldown_remaining =
			Self::check_stall_prevote_cooldown(prevote, &who, is_canonical, ctx.now)?;

		Ok(StallPrevoteAssessment {
			who,
			is_canonical,
			cooldown_remaining,
		})
	}

	pub(crate) fn verify_stall_prevote(
		prevote: &StallPrevoteInput<BlockNumberFor<T>>,
		signature: &AuthoritySignature,
		id: &AuthorityId,
		mode: ValidationMode,
	) -> Result<StallPrevoteAssessment<T::AccountId>, Error<T>> {
		let check = if mode.is_pool() {
			StallCheck::Pool
		} else {
			StallCheck::InBlock
		};
		let ctx = Self::check_stall_prevote_invariants(prevote, check)?;
		let who = Self::resolve_stall_authority_owner(prevote.set_id, id)
			.or_else(|| {
				mode.is_pool()
					.then(|| {
						Self::resolve_pool_future_stall_owner(prevote.set_id, ctx.max_current, id)
					})
					.flatten()
			})
			.ok_or(Error::<T>::UnknownAuthority)?;

		let assessment = Self::assess_stall_prevote(prevote, who, &ctx, None)?;
		let msg = Message::<HeaderFor<T>>::Prevote(Prevote::<HeaderFor<T>> {
			target_hash: prevote.target_hash,
			target_number: prevote.target_number,
		});
		let payload = localized_payload(prevote.round, prevote.set_id, &msg);
		ensure!(id.verify(&payload, signature), Error::<T>::InvalidSignature);

		Ok(assessment)
	}

	fn check_stall_prevote_cooldown(
		prevote: &StallPrevoteInput<BlockNumberFor<T>>,
		who: &T::AccountId,
		is_canonical: bool,
		now: BlockNumberFor<T>,
	) -> Result<u64, Error<T>> {
		let Some(existing) = StallPrevotes::<T>::get(prevote.session_index, who) else {
			return Ok(0);
		};
		let strictly_newer = (
			prevote.set_id,
			prevote.round,
			prevote.target_number,
			is_canonical,
		) > (
			existing.set_id,
			existing.round,
			existing.target_number,
			existing.is_canonical,
		);
		ensure!(strictly_newer, Error::<T>::StallPrevoteAlreadyRecorded);
		let cooldown_blocks: BlockNumberFor<T> = STALL_PREVOTE_UPDATE_COOLDOWN.into();
		let elapsed = now.saturating_sub(existing.recorded_at);
		if elapsed >= cooldown_blocks {
			return Ok(0);
		}
		Ok(cooldown_blocks
			.saturating_sub(elapsed)
			.saturated_into::<u64>()
			.max(1))
	}

	fn verify_cached_stall_prevote(
		prevote: &StallPrevoteInput<BlockNumberFor<T>>,
		id: &AuthorityId,
		who: T::AccountId,
		is_canonical: bool,
	) -> Result<(T::AccountId, bool), Error<T>> {
		let ctx = Self::check_stall_prevote_invariants(prevote, StallCheck::InBlock)?;
		ensure!(
			Self::enacted_grandpa_set_id().is_some(),
			Error::<T>::InvalidAuthoritySet
		);
		ensure!(
			!Self::is_equivocated_authority(id),
			Error::<T>::UnknownAuthority
		);
		let cooldown_remaining =
			Self::check_stall_prevote_cooldown(prevote, &who, is_canonical, ctx.now)?;
		ensure!(cooldown_remaining == 0, Error::<T>::StallPrevoteAlreadyRecorded);
		Ok((who, is_canonical))
	}

	/// Match the supplied parent before consulting retained or previously verified hashes.
	pub(crate) fn is_stall_target_canonical(
		prevote: &StallPrevoteInput<BlockNumberFor<T>>,
		who: &T::AccountId,
		now: BlockNumberFor<T>,
		anchored: &AnchoredFinalityState<BlockNumberFor<T>>,
		parent: Option<(BlockNumberFor<T>, H256)>,
	) -> bool {
		let StallPrevoteInput {
			session_index,
			target_number,
			target_hash,
			..
		} = *prevote;
		if target_number >= now {
			return false;
		}
		if parent == Some((target_number, target_hash)) {
			return true;
		}
		let canonical = frame_system::Pallet::<T>::block_hash(target_number);
		if canonical != H256::zero() {
			return canonical == target_hash;
		}
		if target_number == anchored.block_number
			&& anchored.block_hash != H256::zero()
			&& anchored.block_hash == target_hash
		{
			return true;
		}
		let epoch = StallCacheEpoch::<T>::get();
		if StallVerifiedBlockHashes::<T>::get(epoch, target_number)
			.is_some_and(|(hash, _)| hash == target_hash)
		{
			return true;
		}
		Self::validator_verified_stall_target(session_index, who, target_number, target_hash)
			|| session_index.checked_sub(1).is_some_and(|prev| {
				Self::validator_verified_stall_target(prev, who, target_number, target_hash)
			})
	}

	fn validator_verified_stall_target(
		session_index: u32,
		who: &T::AccountId,
		target_number: BlockNumberFor<T>,
		target_hash: H256,
	) -> bool {
		StallPrevotes::<T>::get(session_index, who).is_some_and(|rec| {
			rec.is_canonical && rec.target_number == target_number && rec.target_hash == target_hash
		})
	}

	pub(crate) fn retire_stall_hash_cache() {
		let epoch = StallCacheEpoch::<T>::get();
		if StallCachePruneRange::<T>::get().is_some_and(|(_, max_e)| max_e >= epoch) {
			StallCacheEpoch::<T>::put(epoch.saturating_add(1));
		}
	}

	fn release_stall_verified_hash(epoch: u32, block_number: BlockNumberFor<T>) {
		let Some((hash, count)) = StallVerifiedBlockHashes::<T>::get(epoch, block_number) else {
			return;
		};
		if count <= 1 {
			StallVerifiedBlockHashes::<T>::remove(epoch, block_number);
		} else {
			StallVerifiedBlockHashes::<T>::insert(
				epoch,
				block_number,
				(hash, count.saturating_sub(1)),
			);
		}
	}

	fn record_stall_verified_hash(
		who: &T::AccountId,
		target_number: BlockNumberFor<T>,
		target_hash: H256,
	) {
		let epoch = StallCacheEpoch::<T>::get();
		if let Some(prev_number) = StallValidatorTargets::<T>::get(epoch, who) {
			if prev_number == target_number {
				return;
			}
			Self::release_stall_verified_hash(epoch, prev_number);
		}
		StallValidatorTargets::<T>::insert(epoch, who, target_number);
		StallVerifiedBlockHashes::<T>::mutate(epoch, target_number, |entry| match entry {
			Some((_, count)) => *count = count.saturating_add(1),
			None => *entry = Some((target_hash, 1u32)),
		});
		StallCachePruneRange::<T>::mutate(|range| {
			*range = Some(range.map_or((epoch, epoch), |(min_e, max_e)| {
				(min_e.min(epoch), max_e.max(epoch))
			}));
		});
	}

	pub(crate) fn do_submit_stall_prevote(
		prevote: &StallPrevoteInput<BlockNumberFor<T>>,
		signature: &AuthoritySignature,
		id: &AuthorityId,
	) -> DispatchResult {
		let cache_key = Self::stall_prevote_cache_key(prevote, signature, id);
		let (who, is_canonical) = match VerifiedStallPrevoteCache::<T>::take() {
			Some((cached_key, cached_who, cached_canonical)) if cached_key == cache_key => {
				Self::verify_cached_stall_prevote(prevote, id, cached_who, cached_canonical)?
			},
			_ => {
				let assessment =
					Self::verify_stall_prevote(prevote, signature, id, ValidationMode::InBlock)?;
				ensure!(
					assessment.is_ready(),
					Error::<T>::StallPrevoteAlreadyRecorded
				);
				(assessment.who, assessment.is_canonical)
			},
		};

		let now = frame_system::Pallet::<T>::block_number();
		if is_canonical && prevote.target_number < now && prevote.target_hash != H256::zero() {
			Self::record_stall_verified_hash(&who, prevote.target_number, prevote.target_hash);
		}
		StallPrevoteRange::<T>::mutate(|range| {
			*range = Some(range.map_or(
				(prevote.session_index, prevote.session_index),
				|(min_s, max_s)| (min_s.min(prevote.session_index), max_s.max(prevote.session_index)),
			));
		});
		StallPrevotes::<T>::insert(
			prevote.session_index,
			&who,
			StallPrevoteRecord {
				set_id: prevote.set_id,
				round: prevote.round,
				target_number: prevote.target_number,
				target_hash: prevote.target_hash,
				is_canonical,
				recorded_at: now,
			},
		);
		Self::deposit_event(Event::StallPrevoteRecorded {
			who,
			session_index: prevote.session_index,
			round: prevote.round,
			target_number: prevote.target_number,
			target_hash: prevote.target_hash,
			is_canonical,
		});
		Ok(())
	}

	pub(crate) fn prune_stall_evidence(end_index: u32) {
		Self::prune_retired_stall_caches();
		if StalledSessions::<T>::get() > 0 {
			return;
		}
		let Some(cutoff) = end_index.checked_sub(STALL_PREVOTE_RETENTION_SESSIONS) else {
			return;
		};
		let Some((mut cursor, max_session)) = StallPrevoteRange::<T>::get() else {
			return;
		};
		Self::prune_stall_prevotes_up_to(&mut cursor, cutoff.min(max_session));
		if cursor > max_session {
			StallPrevoteRange::<T>::kill();
		} else {
			StallPrevoteRange::<T>::put((cursor, max_session));
		}
	}

	fn prune_retired_stall_caches() {
		let active_epoch = StallCacheEpoch::<T>::get();
		if active_epoch == 0 {
			return;
		}
		let Some((mut cursor, max_epoch)) = StallCachePruneRange::<T>::get() else {
			return;
		};
		let limit = max_epoch.min(active_epoch.saturating_sub(1));
		if cursor > limit {
			return;
		}
		Self::prune_stall_cache_epochs_up_to(&mut cursor, limit);
		if cursor > max_epoch {
			StallCachePruneRange::<T>::kill();
		} else {
			StallCachePruneRange::<T>::put((cursor, max_epoch));
		}
	}

	fn prune_stall_cache_epochs_up_to(cursor: &mut u32, limit: u32) {
		let mut remaining = MAX_STALL_PREVOTES_PRUNED_PER_END;
		while *cursor <= limit && remaining > 0 {
			let target_res = StallValidatorTargets::<T>::clear_prefix(*cursor, remaining, None);
			let target_removed = target_res.backend.max(target_res.unique);
			remaining = remaining.saturating_sub(target_removed);
			if target_res.maybe_cursor.is_some() || remaining == 0 {
				break;
			}
			let hash_res = StallVerifiedBlockHashes::<T>::clear_prefix(*cursor, remaining, None);
			let hash_removed = hash_res.backend.max(hash_res.unique);
			remaining = remaining.saturating_sub(hash_removed.max(1));
			if hash_res.maybe_cursor.is_none() {
				*cursor = cursor.saturating_add(1);
			} else {
				break;
			}
		}
	}

	fn prune_stall_prevotes_up_to(cursor: &mut u32, limit: u32) {
		let mut remaining = MAX_STALL_PREVOTES_PRUNED_PER_END;
		while *cursor <= limit && remaining > 0 {
			let res = StallPrevotes::<T>::clear_prefix(*cursor, remaining, None);
			let removed = res.backend.max(res.unique);
			remaining = remaining.saturating_sub(removed.max(1));
			if res.maybe_cursor.is_none() {
				*cursor = cursor.saturating_add(1);
			} else {
				break;
			}
		}
	}
}
