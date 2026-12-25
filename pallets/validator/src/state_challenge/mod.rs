//! State-tree challenge schedule queries, submission verification, fraud
//! slashing, and dispute-window storage pruning.

mod algorithm;

pub use algorithm::{
	challenge_block_for_validator, compute_state_challenge_digest,
	compute_state_challenge_digest_with_proof, state_challenge_payload,
	verify_state_challenge_proof, StateChallengeError, CHALLENGES_PER_SESSION, MAX_TRIE_WALK_KEY_BYTES,
	STATE_CHALLENGE_DOMAIN, STATE_CHALLENGE_STEPS, STATE_SLOT_DOMAIN,
};

use alloc::vec::Vec;
use codec::Encode;
use frame_support::{
	ensure,
	pallet_prelude::DispatchResult,
	traits::{Get, Time as _},
};
use frame_system::pallet_prelude::{BlockNumberFor, HeaderFor};
use sp_consensus_grandpa::{AuthorityId, AuthoritySignature};
use sp_core::H256;
use sp_runtime::{
	traits::{BlakeTwo256, Hash, Header as HeaderT, One, Saturating},
	RuntimeAppPublic, SaturatedConversion,
};
#[cfg(feature = "runtime-benchmarks")]
pub(crate) use algorithm::MAX_TRIE_WALK_DEPTH;

use crate::{
	AnchoredFinality, Config, CurrentSessionSnapshot, Error, Event, KickReason, Pallet,
	ProofNodesOf, RecentBlockTimestamps, SessionGrandpaOwner, SessionInterface, SessionSnapshot,
	SessionValidatorInfo, SessionValidators, StateChallengeRecord, StateChallengeSlot,
	StateProofInput, StateProofs, UnchallengedStateProof, ValidationMode, ValidatorBonds,
	ValidatorStatus, VerifiedFraudChallengeCache, MAX_FORK_HASH_LAG_BLOCKS,
};

/// A borrowed challenge shared by pre-dispatch, proof verification and dispatch.
#[derive(Encode)]
pub(crate) struct FraudChallengeRef<'a, T: Config> {
	/// Session that scheduled the proof.
	pub session_index: u32,
	/// Challenge slot in the session.
	pub slot: u8,
	/// Validator whose submission is disputed.
	pub offender: &'a T::AccountId,
	/// Header committing to the challenged state.
	pub header: &'a HeaderFor<T>,
	/// Trie nodes supplied by the challenger.
	pub proof_nodes: &'a ProofNodesOf<T>,
}

impl<T: Config> Pallet<T> {
	/// Return `(session_index, slot_0_block, slot_1_block)` for sitting validator `who`.
	pub fn challenge_blocks_for(
		who: &T::AccountId,
	) -> Option<(u32, BlockNumberFor<T>, BlockNumberFor<T>)> {
		let snap = CurrentSessionSnapshot::<T>::get()?;
		if !SessionValidators::<T>::contains_key(who) {
			return None;
		}
		if ValidatorBonds::<T>::get(who)
			.is_some_and(|bond| bond.status == ValidatorStatus::Kicked)
		{
			return None;
		}
		let start_u32: u32 = snap.start_block.saturated_into();
		let period_u32: u32 = T::SessionPeriod::get().saturated_into();
		let encoded = who.encode();
		let b0 = challenge_block_for_validator(start_u32, period_u32, snap.seed, &encoded, 0)?;
		let b1 = challenge_block_for_validator(start_u32, period_u32, snap.seed, &encoded, 1)?;
		Some((snap.session_index, b0.into(), b1.into()))
	}

	/// Return every sitting validator challenge assignment due at `block_number`.
	pub fn challenges_at_block(
		block_number: BlockNumberFor<T>,
	) -> Vec<StateChallengeSlot<T::AccountId>> {
		let Some(snap) = CurrentSessionSnapshot::<T>::get() else {
			return Vec::new();
		};
		let period_u32: u32 = T::SessionPeriod::get().saturated_into();
		let target_u32: u32 = block_number.saturated_into();

		let mut out = Vec::new();
		for (who, info) in SessionValidators::<T>::iter() {
			if ValidatorBonds::<T>::get(&who)
				.is_some_and(|bond| bond.status == ValidatorStatus::Kicked)
			{
				continue;
			}
			Self::collect_validator_challenges_at(
				&snap, period_u32, target_u32, &who, &info, &mut out,
			);
		}
		out
	}

	/// Return `Some(challenged)` when a state proof exists for `(session_index, slot, who)`.
	pub fn state_proof_status(session_index: u32, slot: u8, who: &T::AccountId) -> Option<bool> {
		StateProofs::<T>::get(session_index, (slot, who)).map(|record| record.challenged)
	}

	/// Return every unchallenged state proof still inside [`Config::StateDisputeWindow`]
	/// at the next block height.
	pub fn unchallenged_state_proofs(
	) -> Vec<UnchallengedStateProof<T::AccountId, BlockNumberFor<T>>> {
		let cur = CurrentSessionSnapshot::<T>::get()
			.map_or_else(T::SessionInterface::current_index, |s| s.session_index);
		let window_blocks = T::StateDisputeWindow::get();
		let min_session = cur.saturating_sub(Self::dispute_window_sessions(window_blocks));
		let next_block = frame_system::Pallet::<T>::block_number().saturating_add(One::one());

		let mut out = Vec::new();
		for session_index in min_session..=cur {
			for ((slot, who), record) in StateProofs::<T>::iter_prefix(session_index) {
				if record.challenged
					|| next_block > record.submitted_at.saturating_add(window_blocks)
				{
					continue;
				}
				out.push(UnchallengedStateProof {
					session_index,
					slot,
					validator: who,
					challenge_block: record.challenge_block,
					block_hash: record.block_hash,
					digest: record.digest,
				});
			}
		}
		out
	}

	fn dispute_window_sessions(window_blocks: BlockNumberFor<T>) -> u32 {
		let period = T::SessionPeriod::get().saturated_into::<u32>().max(1);
		window_blocks
			.saturated_into::<u32>()
			.div_ceil(period)
			.saturating_add(1)
	}

	pub(crate) fn prune_state_proofs(end_index: u32) {
		let retain_sessions = Self::dispute_window_sessions(T::StateDisputeWindow::get());
		if let Some(old_session) = end_index.checked_sub(retain_sessions) {
			let _ = StateProofs::<T>::clear_prefix(old_session, u32::MAX, None);
		}
	}

	fn collect_validator_challenges_at(
		snap: &SessionSnapshot<BlockNumberFor<T>>,
		period_u32: u32,
		target_u32: u32,
		who: &T::AccountId,
		info: &SessionValidatorInfo,
		out: &mut Vec<StateChallengeSlot<T::AccountId>>,
	) {
		let start_u32 = snap.start_block.saturated_into();
		let encoded = who.encode();
		for slot in 0..CHALLENGES_PER_SESSION {
			if challenge_block_for_validator(start_u32, period_u32, snap.seed, &encoded, slot)
				== Some(target_u32)
			{
				out.push(StateChallengeSlot {
					session_index: snap.session_index,
					slot,
					validator: who.clone(),
					grandpa_id: info.grandpa_id.clone(),
				});
			}
		}
	}

	pub(crate) fn fraud_challenge_cache_key(challenge: &FraudChallengeRef<'_, T>) -> H256 {
		BlakeTwo256::hash(&challenge.encode())
	}

	pub(crate) fn verify_state_proof_submission(
		proof: &StateProofInput<BlockNumberFor<T>>,
		signature: &AuthoritySignature,
		id: &AuthorityId,
		mode: ValidationMode,
	) -> Result<(T::AccountId, bool), Error<T>> {
		ensure!(proof.slot < CHALLENGES_PER_SESSION, Error::<T>::InvalidStateChallenge);
		ensure!(proof.block_hash != H256::zero(), Error::<T>::UnknownBlockHash);
		let snap = CurrentSessionSnapshot::<T>::get().ok_or(Error::<T>::InvalidStateChallenge)?;
		let now = frame_system::Pallet::<T>::block_number();

		let (who, is_canonical) = if proof.session_index == snap.session_index {
			Self::verify_current_session_state_proof(proof, &snap, id, now, mode)?
		} else if mode.is_pool() && proof.session_index == snap.session_index.saturating_add(1) {
			Self::verify_next_session_pool_state_proof(proof, &snap, id, now)?
		} else {
			return Err(Error::<T>::InvalidStateChallenge);
		};

		let challenge_u32: u32 = proof.challenge_block.saturated_into();
		let payload = state_challenge_payload(
			proof.session_index,
			proof.slot,
			challenge_u32,
			proof.block_hash,
			proof.digest,
		);
		ensure!(id.verify(&payload, signature), Error::<T>::InvalidSignature);

		Ok((who, is_canonical))
	}

	fn verify_current_session_state_proof(
		proof: &StateProofInput<BlockNumberFor<T>>,
		snap: &SessionSnapshot<BlockNumberFor<T>>,
		id: &AuthorityId,
		now: BlockNumberFor<T>,
		mode: ValidationMode,
	) -> Result<(T::AccountId, bool), Error<T>> {
		let who = SessionGrandpaOwner::<T>::get(id).ok_or(Error::<T>::UnknownAuthority)?;
		ensure!(Self::is_eligibly_seated(&who), Error::<T>::InvalidStatus);
		ensure!(
			!StateProofs::<T>::contains_key(proof.session_index, (proof.slot, &who)),
			Error::<T>::StateProofAlreadySubmitted,
		);

		let expected = Self::expected_challenge_block(snap, &who, proof.slot)?;
		if proof.challenge_block.saturated_into::<u32>() != expected {
			ensure!(
				mode.is_pool()
					&& Self::pool_accepts_alternate_schedule(
						proof.challenge_block,
						snap.start_block,
						now
					),
				Error::<T>::InvalidStateChallenge,
			);
			return Ok((who, false));
		}
		let is_canonical = Self::classify_challenge_block_hash(proof, now, mode)?;
		Ok((who, is_canonical))
	}

	fn expected_challenge_block(
		snap: &SessionSnapshot<BlockNumberFor<T>>,
		who: &T::AccountId,
		slot: u8,
	) -> Result<u32, Error<T>> {
		let start_u32 = snap.start_block.saturated_into();
		let period_u32 = T::SessionPeriod::get().saturated_into();
		challenge_block_for_validator(start_u32, period_u32, snap.seed, &who.encode(), slot)
			.ok_or(Error::<T>::InvalidStateChallenge)
	}

	fn pool_accepts_alternate_schedule(
		challenge: BlockNumberFor<T>,
		start: BlockNumberFor<T>,
		now: BlockNumberFor<T>,
	) -> bool {
		let lag: BlockNumberFor<T> = MAX_FORK_HASH_LAG_BLOCKS.into();
		let max_age = T::StateChallengeMaxBlockDelay::get().saturating_add(lag);
		AnchoredFinality::<T>::get().block_number < start
			&& challenge >= start.saturating_add(2u32.into())
			&& challenge < start.saturating_add(T::SessionPeriod::get())
			&& challenge <= now.saturating_add(lag)
			&& now.saturating_sub(challenge) <= max_age
	}

	fn classify_challenge_block_hash(
		proof: &StateProofInput<BlockNumberFor<T>>,
		now: BlockNumberFor<T>,
		mode: ValidationMode,
	) -> Result<bool, Error<T>> {
		let lag: BlockNumberFor<T> = MAX_FORK_HASH_LAG_BLOCKS.into();
		if mode.is_pool() && proof.challenge_block >= now {
			ensure!(
				proof.challenge_block <= now.saturating_add(lag),
				Error::<T>::InvalidStateChallenge,
			);
			return Ok(false);
		}

		ensure!(proof.challenge_block < now, Error::<T>::InvalidStateChallenge);
		Self::check_state_challenge_deadline(proof.challenge_block, now, mode)?;

		let canonical_hash = frame_system::Pallet::<T>::block_hash(proof.challenge_block);
		if canonical_hash != H256::zero() && canonical_hash == proof.block_hash {
			return Ok(true);
		}
		if mode.is_pool()
			&& proof.challenge_block > AnchoredFinality::<T>::get().block_number
			&& now.saturating_sub(proof.challenge_block) <= lag
		{
			return Ok(false);
		}
		Err(Error::<T>::UnknownBlockHash)
	}

	fn verify_next_session_pool_state_proof(
		proof: &StateProofInput<BlockNumberFor<T>>,
		snap: &SessionSnapshot<BlockNumberFor<T>>,
		id: &AuthorityId,
		now: BlockNumberFor<T>,
	) -> Result<(T::AccountId, bool), Error<T>> {
		ensure!(!Self::is_equivocated_authority(id), Error::<T>::UnknownAuthority);
		let who = T::SessionInterface::queued_grandpa_owner(id)
			.ok_or(Error::<T>::UnknownAuthority)?;
		ensure!(Self::is_eligibly_seated(&who), Error::<T>::InvalidStatus);
		ensure!(
			!StateProofs::<T>::contains_key(proof.session_index, (proof.slot, &who)),
			Error::<T>::StateProofAlreadySubmitted,
		);
		let period = T::SessionPeriod::get();
		let next_start = Self::next_session_start_block(snap.start_block);
		ensure!(
			proof.challenge_block >= next_start.saturating_add(2u32.into())
				&& proof.challenge_block < next_start.saturating_add(period)
				&& proof.challenge_block <= now.saturating_add(MAX_FORK_HASH_LAG_BLOCKS.into()),
			Error::<T>::InvalidStateChallenge,
		);
		Ok((who, false))
	}

	fn check_state_challenge_deadline(
		challenge_block: BlockNumberFor<T>,
		now: BlockNumberFor<T>,
		mode: ValidationMode,
	) -> Result<(), Error<T>> {
		let block_delay = now.saturating_sub(challenge_block);
		if block_delay <= One::one() {
			return Ok(());
		}
		ensure!(
			block_delay <= T::StateChallengeMaxBlockDelay::get(),
			Error::<T>::StateChallengeExpired,
		);
		if mode.is_pool() {
			return Ok(());
		}
		let now_ms = T::TimeProvider::now();
		let next_block = challenge_block.saturating_add(One::one());
		let baseline_ts = RecentBlockTimestamps::<T>::get()
			.iter()
			.filter(|(b, _)| *b == challenge_block || *b == next_block)
			.map(|(_, ts)| *ts)
			.max()
			.ok_or(Error::<T>::StateChallengeExpired)?;
		ensure!(
			now_ms.saturating_sub(baseline_ts) <= T::StateChallengeDeadlineMs::get(),
			Error::<T>::StateChallengeExpired,
		);
		Ok(())
	}

	pub(crate) fn do_submit_state_proof(
		proof: StateProofInput<BlockNumberFor<T>>,
		signature: AuthoritySignature,
		id: AuthorityId,
	) -> DispatchResult {
		let (who, _) = Self::verify_state_proof_submission(
			&proof,
			&signature,
			&id,
			ValidationMode::InBlock,
		)?;
		let now = frame_system::Pallet::<T>::block_number();
		StateProofs::<T>::insert(
			proof.session_index,
			(proof.slot, &who),
			StateChallengeRecord {
				challenge_block: proof.challenge_block,
				block_hash: proof.block_hash,
				digest: proof.digest,
				submitted_at: now,
				challenged: false,
			},
		);
		Self::deposit_event(Event::StateProofSubmitted {
			who,
			session_index: proof.session_index,
			slot: proof.slot,
			challenge_block: proof.challenge_block,
			digest: proof.digest,
		});
		Ok(())
	}

	pub(crate) fn verify_state_proof_fraud(
		challenge: &FraudChallengeRef<'_, T>,
	) -> Result<(StateChallengeRecord<BlockNumberFor<T>>, H256), Error<T>> {
		let record = StateProofs::<T>::get(
			challenge.session_index,
			(challenge.slot, challenge.offender),
		)
		.ok_or(Error::<T>::ProofNotFound)?;
		let expected = Self::verify_state_proof_fraud_record(&record, challenge)?;
		Ok((record, expected))
	}

	fn verify_state_proof_fraud_record(
		record: &StateChallengeRecord<BlockNumberFor<T>>,
		challenge: &FraudChallengeRef<'_, T>,
	) -> Result<H256, Error<T>> {
		let header = challenge.header;
		ensure!(!record.challenged, Error::<T>::AlreadyChallenged);

		let now = frame_system::Pallet::<T>::block_number();
		let deadline = record
			.submitted_at
			.saturating_add(T::StateDisputeWindow::get());
		ensure!(now <= deadline, Error::<T>::DisputeWindowExpired);
		ensure!(
			*header.number() == record.challenge_block && header.hash() == record.block_hash,
			Error::<T>::InvalidHeader,
		);

		let expected = algorithm::verify_proof_nodes(
			*header.state_root(),
			challenge.proof_nodes.iter().map(|n| n.as_slice()),
			record.block_hash,
			challenge.session_index,
			challenge.slot,
			&challenge.offender.encode(),
		)
		.map_err(|_| Error::<T>::InvalidStateProof)?;

		ensure!(expected != record.digest, Error::<T>::StateProofValid);
		Ok(expected)
	}

	pub(crate) fn do_challenge_state_proof(challenge: FraudChallengeRef<'_, T>) -> DispatchResult {
		let call_hash = Self::fraud_challenge_cache_key(&challenge);
		let (mut record, expected) = match VerifiedFraudChallengeCache::<T>::take() {
			Some((cached_hash, cached_record, cached_expected)) if cached_hash == call_hash => {
				(cached_record, cached_expected)
			},
			_ => Self::verify_state_proof_fraud(&challenge)?,
		};

		let FraudChallengeRef {
			session_index,
			slot,
			offender,
			..
		} = challenge;
		record.challenged = true;
		let submitted = record.digest;
		let challenge_block = record.challenge_block;
		StateProofs::<T>::insert(session_index, (slot, offender), record);

		Self::slash_validator(offender, KickReason::StateFraud);
		Self::deposit_event(Event::StateProofFraudSlashed {
			who: offender.clone(),
			session_index,
			slot,
			challenge_block,
			submitted,
			expected,
		});
		Ok(())
	}
}
