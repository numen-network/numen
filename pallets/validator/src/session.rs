//! Session rotation hooks, sitting-session snapshot management, and status queries.

use alloc::{
	collections::{BTreeMap, BTreeSet},
	vec::Vec,
};
use codec::Encode;
use frame_support::{traits::Get, BoundedVec};
use frame_system::pallet_prelude::BlockNumberFor;
use sp_consensus_grandpa::AuthorityId;
use sp_core::H256;
use sp_crypto_hashing::blake2_256;
use sp_runtime::traits::{One, Saturating, Zero};

use crate::{
	ActiveSetEnactedBlock, AnchoredFinality as AnchoredFinalityStorage, BalanceOf, BondInfo,
	Config, CurrentSessionSnapshot, DesiredValidators, Event, GrandpaInterface, Pallet,
	PendingValidators, PreviousSittingValidators, QualityStatus, SessionGrandpaOwner,
	SessionInterface, SessionSnapshot, SessionValidatorInfo, SessionValidators, StalledSessions,
	ValidatorBonds, ValidatorStatus, VotedThisSession,
};

/// Scope of active or scheduled validator duty checked across session and GRANDPA sets.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DutyScope {
	/// Sitting in `pallet-session` or queued for the next session.
	SessionOnly,
	/// `SessionOnly` plus owners in `GrandpaAuthoritySets[current_set_id]`.
	Scheduled,
	/// `Scheduled` plus owners in `GrandpaAuthoritySets[active_set_id]` during a pending change.
	ScheduledOrActiveGrandpa,
}

struct SessionQualification<AccountId> {
	qualified_active: Vec<AccountId>,
	qualified_paid: Vec<(AccountId, u64)>,
	unqualified_active: Vec<(AccountId, u64)>,
	active_count: u32,
	total_active_weight: u64,
}

struct SnapshotMembers<AccountId> {
	accepted: BTreeMap<AccountId, (SessionValidatorInfo, bool)>,
	owner_by_key: BTreeMap<AuthorityId, AccountId>,
}

impl<AccountId: Clone + Ord> SnapshotMembers<AccountId> {
	fn upsert(&mut self, who: AccountId, info: SessionValidatorInfo, is_active: bool) {
		if let Some(previous) = self.owner_by_key.remove(&info.grandpa_id) {
			self.accepted.remove(&previous);
		}
		if let Some((previous, _)) = self.accepted.remove(&who) {
			self.owner_by_key.remove(&previous.grandpa_id);
		}
		self.owner_by_key
			.insert(info.grandpa_id.clone(), who.clone());
		self.accepted.insert(who, (info, is_active));
	}
}

impl<T: Config> Pallet<T> {
	pub(crate) fn collect_duty_accounts(scope: DutyScope) -> BTreeSet<T::AccountId> {
		let mut set: BTreeSet<T::AccountId> = T::SessionInterface::validators()
			.into_iter()
			.chain(T::SessionInterface::queued_validators())
			.collect();
		if matches!(scope, DutyScope::Scheduled | DutyScope::ScheduledOrActiveGrandpa) {
			set.extend(Self::current_grandpa_set_owners());
		}
		if scope == DutyScope::ScheduledOrActiveGrandpa
			&& T::SessionInterface::has_pending_grandpa_change()
		{
			set.extend(Self::active_grandpa_set_owners());
		}
		set
	}

	pub(crate) fn has_duty(who: &T::AccountId, scope: DutyScope) -> bool {
		if T::SessionInterface::validators().contains(who)
			|| T::SessionInterface::queued_validators().contains(who)
		{
			return true;
		}
		if scope == DutyScope::SessionOnly {
			return false;
		}
		if Self::is_in_current_grandpa_set(who) {
			return true;
		}
		scope == DutyScope::ScheduledOrActiveGrandpa
			&& T::SessionInterface::has_pending_grandpa_change()
			&& Self::is_in_active_grandpa_set(who)
	}

	/// Return consolidated on-chain validator quality and GRANDPA anchoring status.
	pub fn quality_status() -> QualityStatus<BlockNumberFor<T>> {
		let snap = CurrentSessionSnapshot::<T>::get();
		let anchored = AnchoredFinalityStorage::<T>::get();
		QualityStatus {
			session_index: snap.as_ref().map_or(0, |s| s.session_index),
			start_block: snap.as_ref().map_or_else(Zero::zero, |s| s.start_block),
			anchored_block: anchored.block_number,
			anchored_set_id: anchored.set_id,
			anchored_round: anchored.round,
			stalled_sessions: StalledSessions::<T>::get(),
			active_set_id: Self::active_grandpa_set_id(),
			max_active_set_id: Self::max_active_grandpa_set_id(),
		}
	}

	/// Whether `who` already has a verified GRANDPA vote recorded in the active session.
	pub fn has_voted_this_session(who: &T::AccountId) -> bool {
		VotedThisSession::<T>::contains_key(who)
	}

	pub(crate) fn evict_sitting_validator(who: &T::AccountId) {
		if let Some(info) = SessionValidators::<T>::take(who) {
			SessionGrandpaOwner::<T>::remove(&info.grandpa_id);
		}
	}

	pub(crate) fn evict_sitting_authority(id: &AuthorityId) {
		if let Some(owner) = SessionGrandpaOwner::<T>::take(id) {
			SessionValidators::<T>::remove(&owner);
		}
	}

	pub(crate) fn has_usable_keys(who: &T::AccountId) -> bool {
		T::SessionInterface::next_grandpa_key(who)
			.is_some_and(|key| !Self::is_equivocated_authority(&key))
	}

	pub(crate) fn align_session_boundary(block: BlockNumberFor<T>) -> BlockNumberFor<T> {
		let period = T::SessionPeriod::get().max(One::one());
		let offset = T::SessionOffset::get();
		if block <= offset {
			return offset;
		}
		let since_offset = block.saturating_sub(offset);
		let rem = since_offset % period;
		if rem.is_zero() {
			block
		} else {
			block.saturating_add(period.saturating_sub(rem))
		}
	}

	pub(crate) fn next_session_start_block(start_block: BlockNumberFor<T>) -> BlockNumberFor<T> {
		let period = T::SessionPeriod::get().max(One::one());
		let offset = T::SessionOffset::get();
		if start_block < offset {
			return offset;
		}
		let elapsed = start_block.saturating_sub(offset);
		let index = elapsed / period;
		offset.saturating_add(index.saturating_add(One::one()).saturating_mul(period))
	}

	/// Freeze sitting validator keys, weights, and session seed into [`CurrentSessionSnapshot`].
	fn eligible_snapshot_member(
		who: &T::AccountId,
		grandpa_id: AuthorityId,
		is_migration_grace: bool,
	) -> Option<(SessionValidatorInfo, bool)> {
		if Self::is_equivocated_authority(&grandpa_id) {
			return None;
		}
		let bond = ValidatorBonds::<T>::get(who).filter(|b| b.status != ValidatorStatus::Kicked)?;
		let is_active = bond.status == ValidatorStatus::Active
			&& (is_migration_grace || Self::has_usable_keys(who));
		let paid_weight = if is_active && bond.amount >= T::MinBond::get() {
			Self::bond_to_weight(bond.amount)
		} else {
			0
		};
		let effective_weight = Self::grandpa_weight_for_bond(Some(&bond));
		Some((
			SessionValidatorInfo {
				grandpa_id,
				paid_weight,
				effective_weight,
			},
			is_active,
		))
	}

	/// Rebuild the sitting validator and GRANDPA owner indexes for a new session.
	pub fn record_session_snapshot_with(
		session_index: u32,
		start_block: BlockNumberFor<T>,
		is_migration_grace: bool,
		sitting_keys: Vec<(T::AccountId, AuthorityId)>,
	) {
		let _ = SessionValidators::<T>::clear(u32::MAX, None);
		let _ = SessionGrandpaOwner::<T>::clear(u32::MAX, None);

		let mut members = SnapshotMembers {
			accepted: BTreeMap::new(),
			owner_by_key: BTreeMap::new(),
		};
		for (who, grandpa_id) in sitting_keys {
			if let Some((info, active)) =
				Self::eligible_snapshot_member(&who, grandpa_id, is_migration_grace)
			{
				members.upsert(who, info, active);
			}
		}

		let mut total_paid_weight = 0u64;
		let mut total_effective_weight = 0u64;
		for (who, (info, is_active)) in members.accepted {
			if is_active {
				total_paid_weight = total_paid_weight.saturating_add(info.paid_weight);
				total_effective_weight =
					total_effective_weight.saturating_add(info.effective_weight);
			}
			SessionGrandpaOwner::<T>::insert(&info.grandpa_id, &who);
			SessionValidators::<T>::insert(&who, info);
		}

		let parent_hash = frame_system::Pallet::<T>::parent_hash();
		let seed = H256::from(blake2_256(&(parent_hash, session_index).encode()));
		CurrentSessionSnapshot::<T>::put(SessionSnapshot {
			session_index,
			start_block,
			seed,
			total_paid_weight,
			total_effective_weight,
			finality_advanced: false,
			anchor_count: 0,
			is_migration_grace,
		});
	}

	pub(crate) fn record_session_snapshot(
		session_index: u32,
		sitting_keys: Vec<(T::AccountId, AuthorityId)>,
	) {
		let now = frame_system::Pallet::<T>::block_number();
		Self::record_session_snapshot_with(session_index, now, false, sitting_keys);
	}

	pub(crate) fn prune_old_session_evidence(end_index: u32) {
		Self::prune_state_proofs(end_index);
		Self::prune_stall_evidence(end_index);
	}

	fn active_bond(who: &T::AccountId) -> Option<BondInfo<BalanceOf<T>, BlockNumberFor<T>>> {
		ValidatorBonds::<T>::get(who).filter(|bond| bond.status == ValidatorStatus::Active)
	}

	fn collect_session_qualification(
		end_index: u32,
		sitting: &[T::AccountId],
		snapshot: Option<&SessionSnapshot<BlockNumberFor<T>>>,
	) -> SessionQualification<T::AccountId> {
		let is_grace_session = snapshot.is_some_and(|s| s.is_migration_grace);
		let desired_vec = DesiredValidators::<T>::get();
		let desired: BTreeSet<&T::AccountId> = desired_vec.iter().collect();
		let vote_exempt = snapshot
			.is_some_and(|s| ActiveSetEnactedBlock::<T>::get() > s.start_block)
			|| T::SessionInterface::has_pending_grandpa_change();
		let active_grandpa_owners = if vote_exempt {
			BTreeSet::new()
		} else {
			Self::active_grandpa_set_owners()
		};

		let mut qualified_active: Vec<T::AccountId> = Vec::new();
		let mut qualified_paid: Vec<(T::AccountId, u64)> = Vec::new();
		let mut unqualified_active: Vec<(T::AccountId, u64)> = Vec::new();
		let mut active_count = 0u32;
		let mut total_active_weight = 0u64;

		for who in sitting {
			let Some(snap_info) = SessionValidators::<T>::get(who) else {
				continue;
			};
			if !desired.contains(who) || Self::active_bond(who).is_none() {
				continue;
			}
			active_count = active_count.saturating_add(1);
			total_active_weight = total_active_weight.saturating_add(snap_info.effective_weight);

			let qualified = is_grace_session
				|| Self::is_validator_qualified(end_index, who, &active_grandpa_owners);
			if qualified {
				qualified_active.push(who.clone());
				if snap_info.paid_weight > 0 {
					qualified_paid.push((who.clone(), snap_info.paid_weight));
				}
			} else {
				unqualified_active.push((who.clone(), snap_info.effective_weight));
			}
		}

		SessionQualification {
			qualified_active,
			qualified_paid,
			unqualified_active,
			active_count,
			total_active_weight,
		}
	}
}

impl<T: Config> pallet_session::SessionManager<T::AccountId> for Pallet<T> {
	fn new_session(_new_index: u32) -> Option<Vec<T::AccountId>> {
		let previous = DesiredValidators::<T>::get();
		let now = frame_system::Pallet::<T>::block_number();
		let mut next: BoundedVec<T::AccountId, T::MaxValidators> = BoundedVec::default();
		let mut scheduled_duty: Option<BTreeSet<T::AccountId>> = None;

		for who in previous.iter() {
			let Some(bond) = Self::active_bond(who) else {
				continue;
			};
			if !Self::has_usable_keys(who) {
				let set = scheduled_duty
					.get_or_insert_with(|| Self::collect_duty_accounts(DutyScope::Scheduled));
				Self::transition_to_exit(who, bond, now, set.contains(who));
				Self::deposit_event(Event::ValidatorExitRequested { who: who.clone() });
				continue;
			}
			let _ = next.try_push(who.clone());
		}

		let pending = PendingValidators::<T>::take();
		for who in pending {
			let Some(bond) = Self::active_bond(&who) else {
				continue;
			};
			if next.contains(&who) {
				continue;
			}
			if !Self::has_usable_keys(&who) || next.is_full() {
				let set = scheduled_duty
					.get_or_insert_with(|| Self::collect_duty_accounts(DutyScope::Scheduled));
				Self::transition_to_exit(&who, bond, now, set.contains(&who));
				Self::deposit_event(Event::PendingValidatorDropped { who });
				continue;
			}
			let _ = next.try_push(who);
		}

		DesiredValidators::<T>::put(&next);

		if next.is_empty() {
			let sitting = T::SessionInterface::validators();
			let sitting_len = sitting.len();
			let retained: Vec<T::AccountId> = sitting
				.into_iter()
				.filter(Self::has_usable_keys)
				.collect();
			return (!retained.is_empty()
				&& (retained.len() != sitting_len
					|| !T::SessionInterface::keys_match_queued(&retained)))
			.then_some(retained);
		}
		if next == previous && T::SessionInterface::keys_match_queued(&next) {
			return None;
		}
		Some(next.into_inner())
	}

	fn end_session(end_index: u32) {
		let snapshot = CurrentSessionSnapshot::<T>::get();
		let is_grace_session = snapshot.as_ref().is_some_and(|s| s.is_migration_grace);
		let finality_advanced = snapshot.as_ref().is_some_and(|s| s.finality_advanced);
		let total_paid_weight = snapshot.as_ref().map_or(0, |s| s.total_paid_weight);

		if finality_advanced {
			StalledSessions::<T>::kill();
			Self::retire_stall_hash_cache();
		} else if !is_grace_session {
			StalledSessions::<T>::mutate(|s| *s = s.saturating_add(1));
		}

		let sitting = T::SessionInterface::validators();
		let qualification =
			Self::collect_session_qualification(end_index, &sitting, snapshot.as_ref());
		Self::distribute_session_rewards(
			end_index,
			finality_advanced || is_grace_session,
			total_paid_weight,
			&qualification.qualified_paid,
		);

		if !is_grace_session && finality_advanced {
			Self::process_offline_quality(
				end_index,
				&qualification.qualified_active,
				&qualification.unqualified_active,
				qualification.total_active_weight,
				qualification.active_count,
			);
		}

		let finalized = AnchoredFinalityStorage::<T>::get().block_number;
		Self::process_unbonding_payouts(finality_advanced, finalized);

		if !sitting.is_empty() {
			PreviousSittingValidators::<T>::put(
				BoundedVec::<T::AccountId, T::MaxValidators>::truncate_from(sitting),
			);
		}

		let _ = VotedThisSession::<T>::clear(u32::MAX, None);
		Self::prune_old_session_evidence(end_index);
	}

	fn start_session(start_index: u32) {
		let now = frame_system::Pallet::<T>::block_number();
		let sitting_keys = T::SessionInterface::queued_grandpa_keys();
		let new_sitting_set: BTreeSet<&T::AccountId> =
			sitting_keys.iter().map(|(who, _)| who).collect();
		let current_grandpa = Self::current_grandpa_set_owners();
		for who in PreviousSittingValidators::<T>::take() {
			if !new_sitting_set.contains(&who) && !current_grandpa.contains(&who) {
				Self::schedule_unbonding(&who, now);
			}
		}

		Self::record_session_snapshot(start_index, sitting_keys);
	}

	fn new_session_genesis(_new_index: u32) -> Option<Vec<T::AccountId>> {
		Some(DesiredValidators::<T>::get().into_inner())
	}
}
