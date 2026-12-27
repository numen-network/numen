//! GRANDPA equivocation authority-set lookup, verification, deduplication, and retirement.

use alloc::vec::Vec;
use codec::{Encode, MaxEncodedLen};
use frame_support::{
	traits::Get,
	weights::{constants::WEIGHT_REF_TIME_PER_MILLIS, Weight},
};
use frame_system::pallet_prelude::BlockNumberFor;
use sp_consensus_grandpa::{AuthorityId, EquivocationProof, SetId};
use sp_core::H256;
use sp_crypto_hashing::blake2_256;
use sp_session::{GetSessionNumber, GetValidatorCount, MembershipProof};

use super::{LookupPolicy, RetainedGrandpaSet};
use crate::{
	AnchoredFinality, Config, EquivocatedAccountKeys, EquivocatedAuthorities, EquivocatedSetIds,
	EquivocationRetireQueue, Event, GrandpaAuthoritySets, GrandpaInterface, GrandpaSetRecordOf,
	HighestSeenGrandpaSetId, KickReason, OldestRetainedSetId, Pallet, UnsettledForcedSet,
	VerifiedEquivocationCache, WeightInfo, MAX_DISCARDED_SETS_PER_ID, MAX_UNSETTLED_FORCED_SETS,
};

/// Maximum historical trie nodes accepted in a GRANDPA key-ownership proof.
pub const MAX_KEY_OWNER_PROOF_NODES: usize = 32;

/// Maximum combined encoded byte length accepted across trie nodes in a
/// GRANDPA key-ownership proof.
pub const MAX_KEY_OWNER_PROOF_BYTES: usize = 8_192;

/// Failure reasons returned while checking or processing GRANDPA equivocation evidence.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EquivocationVerifyError {
	/// Key-ownership proof exceeded size bounds, fell outside set retention, or
	/// failed authority ownership verification.
	InvalidKeyOwnershipProof,
	/// Cryptographic GRANDPA equivocation proof verification failed.
	InvalidEquivocationProof,
	/// Equivocation was already recorded and slashed for this offender.
	DuplicateReport,
}

impl<T: Config> Pallet<T> {
	/// Return the worst-case pallet-side weight incurred while verifying and
	/// slashing a GRANDPA equivocation report across retained authority sets
	/// and a bounded historical membership proof.
	pub fn equivocation_report_weight() -> Weight {
		let max_validators = T::MaxValidators::get();
		let slash = T::WeightInfo::force_slash_and_kick(1);
		let record_pov = GrandpaSetRecordOf::<T>::max_encoded_len() as u64;
		// A lookup may read the live window, one superseded set and the entire archive key.
		let max_sets = u64::from(MAX_UNSETTLED_FORCED_SETS) + 1 + u64::from(MAX_DISCARDED_SETS_PER_ID);
		let resolution_pov = record_pov
			.saturating_mul(max_sets)
			.saturating_add(MAX_KEY_OWNER_PROOF_BYTES as u64);
		let resolution = Weight::from_parts(
			56u64
				.saturating_mul(WEIGHT_REF_TIME_PER_MILLIS)
				.saturating_add(10_000_000u64.saturating_mul(u64::from(max_validators))),
			resolution_pov,
		)
		.saturating_add(T::DbWeight::get().reads_writes(25, 5));
		slash.saturating_add(resolution)
	}

	/// Whether `id` has a recorded GRANDPA equivocation within the active retention window.
	pub(crate) fn is_equivocated_authority(id: &AuthorityId) -> bool {
		EquivocatedAuthorities::<T>::contains_key(id)
	}

	fn evidence_hash(
		equivocation_proof: &EquivocationProof<H256, BlockNumberFor<T>>,
		key_owner_proof: &MembershipProof,
	) -> H256 {
		H256::from(blake2_256(&(equivocation_proof, key_owner_proof).encode()))
	}

	fn matches_equivocation_candidate(
		rec: &GrandpaSetRecordOf<T>,
		last_session: u32,
		authority_id: &AuthorityId,
		proof_session: u32,
	) -> bool {
		rec.session_index <= proof_session
			&& proof_session <= last_session
			&& rec.members.iter().any(|m| &m.authority_id == authority_id)
	}

	fn resolve_equivocation_set_record_unchecked(
		set_id: SetId,
		authority_id: &AuthorityId,
		proof_session: u32,
	) -> Option<(GrandpaSetRecordOf<T>, u32)> {
		let anchored_id = AnchoredFinality::<T>::get().set_id;
		let unset_win = UnsettledForcedSet::<T>::get();
		Self::find_retained_grandpa_set(
			set_id,
			anchored_id,
			unset_win.as_ref(),
			LookupPolicy::EquivocationReport,
			|candidate| match candidate {
				RetainedGrandpaSet::Live {
					live_set_id,
					record,
				} => {
					if record.session_index > proof_session
						|| !record.members.iter().any(|m| &m.authority_id == authority_id)
					{
						return None;
					}
					let last_session = T::SessionInterface::grandpa_set_last_session(live_set_id)
						.unwrap_or(record.session_index)
						.max(record.session_index);
					(proof_session <= last_session).then_some((record, last_session))
				},
				RetainedGrandpaSet::Superseded(sup) | RetainedGrandpaSet::Discarded(sup) => {
					let last_session = sup.last_session.max(sup.record.session_index);
					Self::matches_equivocation_candidate(
						&sup.record,
						last_session,
						authority_id,
						proof_session,
					)
					.then_some((sup.record, last_session))
				},
			},
		)
	}

	#[cfg(test)]
	pub(crate) fn resolve_equivocation_set_record(
		set_id: SetId,
		authority_id: &AuthorityId,
		proof_session: u32,
	) -> Option<(GrandpaSetRecordOf<T>, u32)> {
		if set_id < OldestRetainedSetId::<T>::get() {
			return None;
		}
		Self::resolve_equivocation_set_record_unchecked(set_id, authority_id, proof_session)
	}

	fn record_matches_proof_query(
		set_id: SetId,
		rec: &GrandpaSetRecordOf<T>,
		authority_id: &AuthorityId,
		require_unreported: bool,
	) -> bool {
		let Some(member) = rec.members.iter().find(|m| &m.authority_id == authority_id) else {
			return false;
		};
		let Some(ref owner) = member.owner else {
			return false;
		};
		!require_unreported || !Self::is_known_equivocation(set_id, owner, authority_id)
	}

	fn find_equivocation_proof_record_pass(
		set_id: SetId,
		anchored_id: SetId,
		unset_win: Option<&crate::ForcedSetWindowOf<T>>,
		authority_id: &AuthorityId,
		require_unreported: bool,
	) -> Option<GrandpaSetRecordOf<T>> {
		Self::find_retained_grandpa_set(
			set_id,
			anchored_id,
			unset_win,
			LookupPolicy::OwnershipProof,
			|candidate| {
				let record = match candidate {
					RetainedGrandpaSet::Live { record, .. } => record,
					RetainedGrandpaSet::Superseded(sup) | RetainedGrandpaSet::Discarded(sup) => {
						sup.record
					},
				};
				Self::record_matches_proof_query(set_id, &record, authority_id, require_unreported)
					.then_some(record)
			},
		)
	}

	pub(crate) fn find_equivocation_proof_record(
		set_id: SetId,
		authority_id: &AuthorityId,
	) -> Option<GrandpaSetRecordOf<T>> {
		if set_id < OldestRetainedSetId::<T>::get() {
			return None;
		}
		let anchored_id = AnchoredFinality::<T>::get().set_id;
		let unset_win = UnsettledForcedSet::<T>::get();
		Self::find_equivocation_proof_record_pass(
			set_id,
			anchored_id,
			unset_win.as_ref(),
			authority_id,
			true,
		)
		.or_else(|| {
			Self::find_equivocation_proof_record_pass(
				set_id,
				anchored_id,
				unset_win.as_ref(),
				authority_id,
				false,
			)
		})
	}

	/// Build a GRANDPA key-ownership [`MembershipProof`] for `authority_id` under `set_id`
	/// whenever a retained set attributes the key to a known owner.
	pub fn prove_equivocation_for_set(
		set_id: SetId,
		authority_id: &AuthorityId,
	) -> Option<MembershipProof> {
		let record = Self::find_equivocation_proof_record(set_id, authority_id)?;
		let validator_count = u32::try_from(record.members.len()).ok()?;
		Some(MembershipProof {
			session: record.session_index,
			trie_nodes: Vec::new(),
			validator_count,
		})
	}

	// A later session can assign a still-live authority key to a different account.
	pub(super) fn installation_session(set_id: SetId, last_session: u32) -> Option<u32> {
		let start = match set_id.checked_sub(1) {
			None => 0,
			Some(prev) => T::SessionInterface::grandpa_set_last_session(prev)?.saturating_add(1),
		};
		(start <= last_session).then_some(start)
	}

	fn resolve_reported_offender<F>(
		raw_set_id: SetId,
		offender_id: &AuthorityId,
		key_owner_proof: &MembershipProof,
		check_historical: F,
	) -> Option<T::AccountId>
	where
		F: FnOnce(&AuthorityId, &MembershipProof, bool) -> Option<T::AccountId>,
	{
		let proof_session = key_owner_proof.session();
		if let Some((rec, last_session)) =
			Self::resolve_equivocation_set_record_unchecked(raw_set_id, offender_id, proof_session)
		{
			let member = rec.members.iter().find(|m| &m.authority_id == offender_id)?;
			let Some(ref owner) = member.owner else {
				if proof_session != rec.session_index
					|| Self::installation_session(raw_set_id, last_session)? != rec.session_index
				{
					return None;
				}
				return check_historical(offender_id, key_owner_proof, true);
			};
			if key_owner_proof.trie_nodes.is_empty() {
				let expected_count = u32::try_from(rec.members.len()).ok()?;
				return (key_owner_proof.validator_count() == expected_count)
					.then(|| owner.clone());
			}
			return check_historical(offender_id, key_owner_proof, false).filter(|hist| hist == owner);
		}
		let is_unrecorded_pre_upgrade = raw_set_id < Self::active_grandpa_set_id()
			&& !GrandpaAuthoritySets::<T>::contains_key(raw_set_id);
		if !is_unrecorded_pre_upgrade {
			return None;
		}
		let last_session = T::SessionInterface::grandpa_set_last_session(raw_set_id)?;
		if proof_session != Self::installation_session(raw_set_id, last_session)? {
			return None;
		}
		check_historical(offender_id, key_owner_proof, true)
	}

	fn verify_equivocation_report<F>(
		equivocation_proof: EquivocationProof<H256, BlockNumberFor<T>>,
		key_owner_proof: &MembershipProof,
		check_historical: F,
	) -> Result<(SetId, T::AccountId, AuthorityId), EquivocationVerifyError>
	where
		F: FnOnce(&AuthorityId, &MembershipProof, bool) -> Option<T::AccountId>,
	{
		if key_owner_proof.trie_nodes.len() > MAX_KEY_OWNER_PROOF_NODES {
			return Err(EquivocationVerifyError::InvalidKeyOwnershipProof);
		}
		let total_bytes = key_owner_proof
			.trie_nodes
			.iter()
			.fold(0usize, |acc, node| acc.saturating_add(node.len()));
		if total_bytes > MAX_KEY_OWNER_PROOF_BYTES {
			return Err(EquivocationVerifyError::InvalidKeyOwnershipProof);
		}

		let raw_set_id = equivocation_proof.set_id();
		let offender_id = equivocation_proof.offender().clone();
		if raw_set_id < OldestRetainedSetId::<T>::get() {
			return Err(EquivocationVerifyError::InvalidKeyOwnershipProof);
		}

		if !sp_consensus_grandpa::check_equivocation_proof(equivocation_proof) {
			return Err(EquivocationVerifyError::InvalidEquivocationProof);
		}

		let offender = Self::resolve_reported_offender(
			raw_set_id,
			&offender_id,
			key_owner_proof,
			check_historical,
		)
		.ok_or(EquivocationVerifyError::InvalidKeyOwnershipProof)?;

		if Self::is_known_equivocation(raw_set_id, &offender, &offender_id) {
			return Err(EquivocationVerifyError::DuplicateReport);
		}

		Ok((raw_set_id, offender, offender_id))
	}

	/// Validate GRANDPA equivocation evidence during unsigned `pre_dispatch` and cache
	/// the verified offender in [`VerifiedEquivocationCache`] for single-pass dispatch.
	pub fn check_equivocation_evidence<F>(
		equivocation_proof: EquivocationProof<H256, BlockNumberFor<T>>,
		key_owner_proof: &MembershipProof,
		check_historical: F,
	) -> Result<(), EquivocationVerifyError>
	where
		F: FnOnce(&AuthorityId, &MembershipProof, bool) -> Option<T::AccountId>,
	{
		let hash = Self::evidence_hash(&equivocation_proof, key_owner_proof);
		let (set_id, offender, offender_id) =
			Self::verify_equivocation_report(equivocation_proof, key_owner_proof, check_historical)?;
		VerifiedEquivocationCache::<T>::put((hash, set_id, offender, offender_id));
		Ok(())
	}

	/// Consume cached verification or verify GRANDPA equivocation evidence on demand,
	/// then deduplicate and slash the offending validator.
	pub fn process_equivocation_evidence<F>(
		equivocation_proof: EquivocationProof<H256, BlockNumberFor<T>>,
		key_owner_proof: &MembershipProof,
		check_historical: F,
	) -> Result<(), EquivocationVerifyError>
	where
		F: FnOnce(&AuthorityId, &MembershipProof, bool) -> Option<T::AccountId>,
	{
		let hash = Self::evidence_hash(&equivocation_proof, key_owner_proof);
		let (set_id, offender, offender_id) = match VerifiedEquivocationCache::<T>::take() {
			Some((cached_hash, set_id, offender, offender_id)) if cached_hash == hash => {
				(set_id, offender, offender_id)
			},
			_ => Self::verify_equivocation_report(
				equivocation_proof,
				key_owner_proof,
				check_historical,
			)?,
		};
		if !Self::report_equivocation(set_id, &offender, &offender_id) {
			return Err(EquivocationVerifyError::DuplicateReport);
		}
		Ok(())
	}

	/// Share the session budget across legacy entries and queued keys. Return true
	/// only when both prefixes are empty and the set can be evicted.
	pub(super) fn retire_equivocations_for_set(evicted_set_id: SetId, remaining: &mut u32) -> bool {
		let res = EquivocatedSetIds::<T>::clear_prefix(evicted_set_id, *remaining, None);
		*remaining = remaining.saturating_sub(res.backend.max(res.unique));
		if res.maybe_cursor.is_some() {
			return false;
		}
		if *remaining == 0 {
			return EquivocationRetireQueue::<T>::iter_key_prefix(evicted_set_id).next().is_none();
		}

		// Look ahead one key so an exact fit finishes in this session.
		let mut keys = EquivocationRetireQueue::<T>::iter_key_prefix(evicted_set_id)
			.take((*remaining as usize).saturating_add(1))
			.collect::<Vec<_>>();
		let has_more = keys.len() > *remaining as usize;
		if has_more {
			keys.pop();
		}
		let retired = u32::try_from(keys.len()).unwrap_or(u32::MAX);
		for (who, id) in keys {
			EquivocationRetireQueue::<T>::remove(evicted_set_id, (&who, &id));
			Self::retire_equivocated_account_key(who, id, evicted_set_id);
		}
		if has_more {
			*remaining = 0;
			return false;
		}
		*remaining = remaining.saturating_sub(retired);
		true
	}

	fn retire_equivocated_account_key(
		who: T::AccountId,
		id: AuthorityId,
		evicted_set_id: SetId,
	) {
		let pair = (who, id);
		if EquivocatedAccountKeys::<T>::get(&pair).is_some_and(|s| s <= evicted_set_id) {
			EquivocatedAccountKeys::<T>::remove(&pair);
		}
		if EquivocatedAuthorities::<T>::get(&pair.1).is_some_and(|s| s <= evicted_set_id) {
			EquivocatedAuthorities::<T>::remove(&pair.1);
		}
	}

	pub(crate) fn is_known_equivocation(
		set_id: SetId,
		who: &T::AccountId,
		authority_id: &AuthorityId,
	) -> bool {
		let pair = (who.clone(), authority_id.clone());
		EquivocatedAccountKeys::<T>::contains_key(&pair)
			|| EquivocatedSetIds::<T>::contains_key(set_id, &pair.0)
	}

	/// Record a pre-upgrade equivocation entry for `(set_id, who)` during storage migration.
	/// Return true only when a new entry was inserted.
	pub fn record_legacy_equivocation(set_id: SetId, who: &T::AccountId) -> bool {
		if EquivocatedSetIds::<T>::contains_key(set_id, who) {
			return false;
		}
		EquivocatedSetIds::<T>::insert(set_id, who, ());
		true
	}

	/// Deduplicate and slash a proven GRANDPA equivocation for `(set_id, authority_id)`
	/// owned by `who`, returning `false` when already processed.
	pub(crate) fn report_equivocation(
		set_id: SetId,
		who: &T::AccountId,
		authority_id: &AuthorityId,
	) -> bool {
		if Self::is_known_equivocation(set_id, who, authority_id) {
			return false;
		}
		let current = T::SessionInterface::current_grandpa_set_id();
		let max_shifted = current.saturating_add(Self::max_set_id_offset_at(current));
		let retire_set_id = set_id
			.max(max_shifted)
			.max(Self::max_active_grandpa_set_id())
			.max(HighestSeenGrandpaSetId::<T>::get());
		EquivocatedAuthorities::<T>::mutate(authority_id, |slot| {
			*slot = Some(slot.map_or(retire_set_id, |prev| prev.max(retire_set_id)));
		});
		let pair = (who.clone(), authority_id.clone());
		EquivocatedAccountKeys::<T>::insert(&pair, retire_set_id);
		EquivocationRetireQueue::<T>::insert(retire_set_id, &pair, ());
		Self::evict_sitting_authority(authority_id);
		Self::deposit_event(Event::EquivocationReported { who: who.clone() });
		Self::slash_validator(who, KickReason::Equivocation);
		true
	}
}
