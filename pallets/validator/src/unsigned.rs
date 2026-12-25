//! Unsigned transaction pool validation, priority ranking, and inherent pre-dispatch checks.

use frame_support::traits::Get;
use frame_system::pallet_prelude::{BlockNumberFor, HeaderFor};
use sp_consensus_grandpa::{AuthorityId, AuthoritySignature, Commit, SetId};
use sp_runtime::transaction_validity::{
	InvalidTransaction, TransactionPriority, TransactionSource, TransactionValidity,
	TransactionValidityError, UnknownTransaction, ValidTransaction,
};

use crate::{
	grandpa::StallPrevoteAssessment, stall_prevote_priority_floor,
	state_challenge::FraudChallengeRef, AnchoredFinality, Call, Config, CurrentSessionSnapshot,
	Error, GrandpaInterface, GrandpaVoteInput, InherentIncluded, Pallet, StallPrevoteInput,
	StallPrevotes, StateProofInput, StateProofs, ValidationMode, VerifiedAnchorCommitCache,
	VerifiedFraudChallengeCache, VerifiedStallPrevoteCache, MAX_STALL_ROUND_LINEAR_DELTA,
	STALL_PREVOTE_UPDATE_COOLDOWN,
};

impl<T: Config> Pallet<T> {
	pub(crate) fn validate_unsigned_call(
		source: TransactionSource,
		call: &Call<T>,
	) -> TransactionValidity {
		let mode = match source {
			TransactionSource::InBlock => ValidationMode::InBlock,
			TransactionSource::Local | TransactionSource::External => ValidationMode::Pool,
		};
		match call {
			Call::submit_grandpa_vote {
				vote,
				signature,
				id,
			} => Self::validate_vote_unsigned(mode, vote, signature, id),
			Call::submit_stall_prevote {
				prevote,
				signature,
				id,
			} => Self::validate_stall_prevote_unsigned(mode, prevote, signature, id),
			Call::submit_state_proof {
				proof,
				signature,
				id,
			} => Self::validate_state_proof_unsigned(mode, proof, signature, id),
			_ => UnknownTransaction::NoUnsignedValidator.into(),
		}
	}

	pub(crate) fn pre_dispatch_call(call: &Call<T>) -> Result<(), TransactionValidityError> {
		match call {
			Call::anchor_grandpa_commit {
				set_id,
				round,
				commit,
				votes_ancestries,
			} => Self::pre_dispatch_anchor_inherent(*set_id, *round, commit, votes_ancestries),
			Call::challenge_state_proof_unsigned {
				session_index,
				slot,
				offender,
				header,
				proof_nodes,
			} => Self::pre_dispatch_fraud_inherent(FraudChallengeRef {
				session_index: *session_index,
				slot: *slot,
				offender,
				header,
				proof_nodes,
			}),
			Call::submit_stall_prevote {
				prevote,
				signature,
				id,
			} => Self::pre_dispatch_stall_prevote(prevote, signature, id),
			Call::submit_grandpa_vote {
				vote,
				signature,
				id,
			} => Self::validate_vote_inner(ValidationMode::InBlock, vote, signature, id)
				.map(|_| ()),
			Call::submit_state_proof {
				proof,
				signature,
				id,
			} => Self::validate_state_proof_inner(ValidationMode::InBlock, proof, signature, id)
				.map(|_| ()),
			_ => Err(UnknownTransaction::NoUnsignedValidator.into()),
		}
	}

	fn pre_dispatch_anchor_inherent(
		set_id: SetId,
		round: u64,
		commit: &Commit<HeaderFor<T>>,
		votes_ancestries: &[HeaderFor<T>],
	) -> Result<(), TransactionValidityError> {
		if InherentIncluded::<T>::get() {
			return Err(InvalidTransaction::Stale.into());
		}
		if Self::is_future_commit(set_id, commit) {
			return Err(InvalidTransaction::Future.into());
		}
		let verified = Self::verify_grandpa_commit(set_id, round, commit, votes_ancestries)
			.map_err(|err| Self::map_unsigned_err(err, ValidationMode::InBlock))?;
		let call_hash = Self::anchor_commit_cache_key(set_id, round, commit, votes_ancestries);
		VerifiedAnchorCommitCache::<T>::put((call_hash, verified));
		InherentIncluded::<T>::put(true);
		Ok(())
	}

	fn pre_dispatch_fraud_inherent(
		challenge: FraudChallengeRef<'_, T>,
	) -> Result<(), TransactionValidityError> {
		if InherentIncluded::<T>::get() {
			return Err(InvalidTransaction::Stale.into());
		}
		if !StateProofs::<T>::contains_key(
			challenge.session_index,
			(challenge.slot, challenge.offender),
		) {
			return Err(InvalidTransaction::Future.into());
		}
		let (record, expected) = Self::verify_state_proof_fraud(&challenge)
			.map_err(|err| Self::map_unsigned_err(err, ValidationMode::InBlock))?;
		let call_hash = Self::fraud_challenge_cache_key(&challenge);
		VerifiedFraudChallengeCache::<T>::put((call_hash, record, expected));
		InherentIncluded::<T>::put(true);
		Ok(())
	}

	fn validate_vote_inner(
		mode: ValidationMode,
		vote: &GrandpaVoteInput<BlockNumberFor<T>>,
		signature: &AuthoritySignature,
		id: &AuthorityId,
	) -> Result<(T::AccountId, u32, bool), TransactionValidityError> {
		let now = frame_system::Pallet::<T>::block_number();
		if !mode.is_pool()
			&& (vote.target_number >= now
				|| Self::is_future_grandpa_set(vote.set_id)
				|| T::SessionInterface::has_pending_grandpa_change())
		{
			return Err(InvalidTransaction::Future.into());
		}

		Self::verify_grandpa_vote(vote, signature, id, mode)
			.map_err(|err| Self::map_unsigned_err(err, mode))
	}

	fn validate_vote_unsigned(
		mode: ValidationMode,
		vote: &GrandpaVoteInput<BlockNumberFor<T>>,
		signature: &AuthoritySignature,
		id: &AuthorityId,
	) -> TransactionValidity {
		let (who, session_index, is_canonical) =
			Self::validate_vote_inner(mode, vote, signature, id)?;

		let priority = T::UnsignedPriority::get();
		let session_period: u64 = T::SessionPeriod::get().try_into().unwrap_or(60);
		let vote_priority = if is_canonical { priority } else { priority.saturating_sub(1) };
		let longevity = if is_canonical { session_period.max(5) } else { 5 };

		ValidTransaction::with_tag_prefix("ValidatorVote")
			.priority(vote_priority)
			.and_provides((session_index, who))
			.longevity(longevity)
			.propagate(true)
			.build()
	}

	fn pre_dispatch_stall_prevote(
		prevote: &StallPrevoteInput<BlockNumberFor<T>>,
		signature: &AuthoritySignature,
		id: &AuthorityId,
	) -> Result<(), TransactionValidityError> {
		let assessment =
			Self::validate_stall_prevote_inner(ValidationMode::InBlock, prevote, signature, id)?;
		let cache_key = Self::stall_prevote_cache_key(prevote, signature, id);
		VerifiedStallPrevoteCache::<T>::put((cache_key, assessment.who, assessment.is_canonical));
		Ok(())
	}

	fn validate_stall_prevote_inner(
		mode: ValidationMode,
		prevote: &StallPrevoteInput<BlockNumberFor<T>>,
		signature: &AuthoritySignature,
		id: &AuthorityId,
	) -> Result<StallPrevoteAssessment<T::AccountId>, TransactionValidityError> {
		let now = frame_system::Pallet::<T>::block_number();
		if !mode.is_pool() {
			let future_session = CurrentSessionSnapshot::<T>::get()
				.is_some_and(|snap| prevote.session_index > snap.session_index);
			if future_session
				|| prevote.target_number >= now
				|| Self::is_future_grandpa_set(prevote.set_id)
			{
				return Err(InvalidTransaction::Future.into());
			}
		}

		let assessment = match Self::verify_stall_prevote(prevote, signature, id, mode) {
			Ok(ok) => ok,
			Err(Error::<T>::UnknownAuthority)
				if !mode.is_pool()
					&& Self::resolve_pending_stall_authority_owner(prevote.set_id, id)
						.is_some() =>
			{
				return Err(InvalidTransaction::Future.into());
			},
			Err(err) => return Err(Self::map_unsigned_err(err, mode)),
		};

		if !assessment.is_ready() && !mode.is_pool() {
			return Err(InvalidTransaction::Future.into());
		}

		Ok(assessment)
	}

	fn validate_stall_prevote_unsigned(
		mode: ValidationMode,
		prevote: &StallPrevoteInput<BlockNumberFor<T>>,
		signature: &AuthoritySignature,
		id: &AuthorityId,
	) -> TransactionValidity {
		let StallPrevoteAssessment {
			who,
			is_canonical,
			cooldown_remaining,
		} = Self::validate_stall_prevote_inner(mode, prevote, signature, id)?;

		let stall_priority = Self::compute_stall_prevote_priority(
			prevote.session_index,
			&who,
			prevote.set_id,
			prevote.round,
			is_canonical,
		);
		let session_period: u64 = T::SessionPeriod::get().try_into().unwrap_or(60);
		let min_longevity = u64::from(STALL_PREVOTE_UPDATE_COOLDOWN).saturating_add(5);
		let longevity = if cooldown_remaining > 0 {
			cooldown_remaining.saturating_add(5)
		} else if is_canonical {
			session_period.max(min_longevity)
		} else {
			min_longevity
		};

		ValidTransaction::with_tag_prefix("ValidatorStallPrevote")
			.priority(stall_priority)
			.and_provides((prevote.session_index, who))
			.longevity(longevity)
			.propagate(true)
			.build()
	}

	fn compute_stall_prevote_priority(
		session_index: u32,
		who: &T::AccountId,
		set_id: SetId,
		round: u64,
		is_canonical: bool,
	) -> TransactionPriority {
		let priority = T::UnsignedPriority::get();
		let base = stall_prevote_priority_floor(priority);
		let headroom = priority.saturating_sub(base);
		let anchored = AnchoredFinality::<T>::get();
		let existing = StallPrevotes::<T>::get(session_index, who);
		let base_round = existing
			.as_ref()
			.filter(|rec| rec.set_id == set_id)
			.map_or_else(
				|| if set_id == anchored.set_id { anchored.round } else { 0 },
				|rec| rec.round,
			);
		let delta = round.saturating_sub(base_round);
		let round_bucket = if delta <= MAX_STALL_ROUND_LINEAR_DELTA {
			delta
		} else {
			let linear_shift = u64::from(MAX_STALL_ROUND_LINEAR_DELTA.ilog2()).saturating_sub(1);
			MAX_STALL_ROUND_LINEAR_DELTA
				.saturating_add(u64::from(delta.ilog2()).saturating_sub(linear_shift))
		};
		let freshness = (set_id.min(0x3FFF_FFFF) << 16)
			| (round_bucket.min(0x7FFF) << 1)
			| u64::from(is_canonical);
		base.saturating_add(freshness.min(headroom.saturating_sub(1)))
	}

	fn validate_state_proof_inner(
		mode: ValidationMode,
		proof: &StateProofInput<BlockNumberFor<T>>,
		signature: &AuthoritySignature,
		id: &AuthorityId,
	) -> Result<(T::AccountId, bool), TransactionValidityError> {
		let now = frame_system::Pallet::<T>::block_number();
		if !mode.is_pool() {
			let future_session = CurrentSessionSnapshot::<T>::get()
				.is_some_and(|snap| proof.session_index > snap.session_index);
			if proof.challenge_block >= now || future_session {
				return Err(InvalidTransaction::Future.into());
			}
		}

		Self::verify_state_proof_submission(proof, signature, id, mode)
			.map_err(|err| Self::map_unsigned_err(err, mode))
	}

	fn validate_state_proof_unsigned(
		mode: ValidationMode,
		proof: &StateProofInput<BlockNumberFor<T>>,
		signature: &AuthoritySignature,
		id: &AuthorityId,
	) -> TransactionValidity {
		let (who, is_canonical) =
			Self::validate_state_proof_inner(mode, proof, signature, id)?;

		let priority = T::UnsignedPriority::get();
		let delay: u64 = T::StateChallengeMaxBlockDelay::get().try_into().unwrap_or(3);
		let canonical_bonus: u64 = if is_canonical { 6 } else { 5 };
		let fork_slot = proof.block_hash.as_bytes()[0] & 0b111;

		ValidTransaction::with_tag_prefix("ValidatorStateProof")
			.priority(priority.saturating_add(canonical_bonus))
			.and_provides((proof.session_index, proof.slot, who, fork_slot))
			.longevity(delay.saturating_add(2).max(3))
			.propagate(true)
			.build()
	}

	fn map_unsigned_err(err: Error<T>, mode: ValidationMode) -> TransactionValidityError {
		if !mode.is_pool()
			&& matches!(
				err,
				Error::<T>::UnknownBlockHash
					| Error::<T>::InvalidHeader
					| Error::<T>::ProofNotFound
					| Error::<T>::InvalidStateProof
					| Error::<T>::StateProofValid
					| Error::<T>::InvalidStateChallenge
					| Error::<T>::InvalidAuthoritySet
					| Error::<T>::UnknownAuthority
					| Error::<T>::NotStalled
					| Error::<T>::InvalidVoteTarget
					| Error::<T>::InvalidStatus
			)
		{
			return InvalidTransaction::Stale.into();
		}
		match err {
			Error::<T>::AlreadyVoted
			| Error::<T>::StallPrevoteAlreadyRecorded
			| Error::<T>::StateProofAlreadySubmitted
			| Error::<T>::AlreadyChallenged
			| Error::<T>::CommitNotAdvancing
			| Error::<T>::StateChallengeExpired
			| Error::<T>::DisputeWindowExpired => InvalidTransaction::Stale.into(),
			Error::<T>::InvalidSignature => InvalidTransaction::BadProof.into(),
			_ => InvalidTransaction::Custom(1).into(),
		}
	}
}
