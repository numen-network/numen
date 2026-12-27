//! `try-runtime` state invariant verification for `pallet-validator`.

use alloc::collections::{BTreeMap, BTreeSet};
use frame_support::{
	ensure,
	traits::{fungible::Inspect as FungibleInspect, Get},
};
use frame_system::pallet_prelude::BlockNumberFor;
use sp_runtime::traits::{Saturating, Zero};

use crate::{
	session::DutyScope, AnchoredFinality, BalanceOf, Config, CurrentSessionSnapshot,
	DesiredValidators, DiscardedGrandpaSets, EquivocatedAccountKeys, EquivocatedAuthorities,
	EquivocationRetireQueue, GrandpaAuthoritySets, GrandpaInterface, HighestSeenGrandpaSetId,
	OldestRetainedSetId, Pallet, PendingValidators, SessionGrandpaOwner, SessionInterface,
	SessionValidators, StallCacheEpoch, StallCachePruneRange, StallValidatorTargets,
	StallVerifiedBlockHashes, SupersededGrandpaSets, TotalBondedEscrow, TotalUnbondingCount,
	UnbondingAt, UnbondingCursor, UnsettledForcedSet, ValidatorBonds, ValidatorStatus,
	MAX_SUPERSEDED_STANDARD_SETS, MAX_UNSETTLED_FORCED_SETS,
};

impl<T: Config> Pallet<T> {
	/// Verify escrow totals, unbonding queue indexes, and validator queue disjointness.
	pub fn do_try_state() -> Result<(), sp_runtime::TryRuntimeError> {
		let min_bond = T::MinBond::get();
		let mut sum_bonds = BalanceOf::<T>::zero();
		let mut expected_unbonding = 0u32;

		for (who, bond) in ValidatorBonds::<T>::iter() {
			sum_bonds = sum_bonds.saturating_add(bond.amount);
			Self::check_bond_invariant(&who, &bond, min_bond, &mut expected_unbonding)?;
		}

		let tracked_total = TotalBondedEscrow::<T>::get();
		ensure!(
			sum_bonds == tracked_total,
			"TotalBondedEscrow diverges from ValidatorBonds sum"
		);
		let escrow_free =
			<T::Currency as frame_support::traits::Currency<T::AccountId>>::free_balance(
				&T::BondEscrow::get(),
			);
		ensure!(
			escrow_free >= tracked_total,
			"BondEscrow balance below TotalBondedEscrow"
		);
		let total_issuance =
			<T::Currency as FungibleInspect<T::AccountId>>::total_issuance();
		let active_issuance =
			<T::Currency as FungibleInspect<T::AccountId>>::active_issuance();
		ensure!(
			total_issuance.saturating_sub(active_issuance) >= tracked_total,
			"inactive issuance below TotalBondedEscrow"
		);

		Self::check_unbonding_index_invariants(expected_unbonding)?;
		Self::check_validator_queue_invariants()?;
		Self::check_session_snapshot_invariants()?;
		Self::check_grandpa_set_invariants()?;
		Self::check_stall_cache_invariants()
	}

	fn check_bond_invariant(
		who: &T::AccountId,
		bond: &crate::BondInfo<BalanceOf<T>, BlockNumberFor<T>>,
		min_bond: BalanceOf<T>,
		expected_unbonding: &mut u32,
	) -> Result<(), sp_runtime::TryRuntimeError> {
		if bond.status == ValidatorStatus::Active {
			ensure!(bond.unlock_block.is_none(), "active bond must not carry unlock_block");
			ensure!(
				bond.amount.is_zero() || bond.amount >= min_bond,
				"active bond must be zero or at least MinBond"
			);
		}
		if let Some(unlock_block) = bond.unlock_block {
			ensure!(!bond.amount.is_zero(), "zero bond must not be in unbonding");
			ensure!(
				bond.status != ValidatorStatus::Active,
				"active bond must not be in unbonding"
			);
			ensure!(
				UnbondingAt::<T>::contains_key(unlock_block, who),
				"unbonding bond missing from UnbondingAt index"
			);
			*expected_unbonding = expected_unbonding.saturating_add(1);
		} else if bond.status != ValidatorStatus::Active {
			ensure!(
				Self::has_duty(who, DutyScope::Scheduled),
				"non-active bond without unlock_block must remain in session or GRANDPA duty"
			);
		}
		Ok(())
	}

	fn check_unbonding_index_invariants(
		expected_unbonding: u32,
	) -> Result<(), sp_runtime::TryRuntimeError> {
		let mut actual_unbonding = 0u32;
		let mut min_unbonding_block: Option<BlockNumberFor<T>> = None;
		for (unlock_block, _, _) in UnbondingAt::<T>::iter() {
			actual_unbonding = actual_unbonding.saturating_add(1);
			min_unbonding_block =
				Some(min_unbonding_block.map_or(unlock_block, |m| m.min(unlock_block)));
		}
		ensure!(
			actual_unbonding == TotalUnbondingCount::<T>::get()
				&& actual_unbonding == expected_unbonding,
			"UnbondingAt count diverges from TotalUnbondingCount or ValidatorBonds"
		);
		if let Some(min_block) = min_unbonding_block {
			ensure!(
				UnbondingCursor::<T>::get() <= min_block,
				"UnbondingCursor skipped ahead of pending UnbondingAt entry"
			);
		}
		Ok(())
	}

	fn check_validator_queue_invariants() -> Result<(), sp_runtime::TryRuntimeError> {
		let desired = DesiredValidators::<T>::get();
		let pending = PendingValidators::<T>::get();
		let desired_set: BTreeSet<&T::AccountId> = desired.iter().collect();
		let pending_set: BTreeSet<&T::AccountId> = pending.iter().collect();
		ensure!(desired_set.len() == desired.len(), "duplicate entries in DesiredValidators");
		ensure!(pending_set.len() == pending.len(), "duplicate entries in PendingValidators");
		ensure!(
			desired_set.is_disjoint(&pending_set),
			"DesiredValidators and PendingValidators must be disjoint"
		);
		ensure!(
			desired.len().saturating_add(pending.len()) <= T::MaxValidators::get() as usize,
			"desired plus pending exceeds MaxValidators"
		);
		for who in pending.iter() {
			let bond = ValidatorBonds::<T>::get(who)
				.ok_or("PendingValidators entry missing from ValidatorBonds")?;
			ensure!(
				bond.status == ValidatorStatus::Active && bond.unlock_block.is_none(),
				"PendingValidators entry must carry Active bond without unlock_block"
			);
		}
		Ok(())
	}

	fn check_session_snapshot_invariants() -> Result<(), sp_runtime::TryRuntimeError> {
		let mut val_count = 0usize;
		let mut sum_paid = 0u64;
		let mut sum_all_effective = 0u64;
		let mut sum_paid_effective = 0u64;
		for (who, info) in SessionValidators::<T>::iter() {
			val_count = val_count.saturating_add(1);
			ensure!(
				Self::is_eligibly_seated(&who),
				"SessionValidators contains kicked or unbonded validator"
			);
			ensure!(
				!Self::is_equivocated_authority(&info.grandpa_id),
				"SessionValidators contains banned equivocated authority key"
			);
			ensure!(
				SessionGrandpaOwner::<T>::get(&info.grandpa_id).as_ref() == Some(&who),
				"SessionGrandpaOwner missing or mismatched for SessionValidators entry"
			);
			sum_paid = sum_paid.saturating_add(info.paid_weight);
			sum_all_effective = sum_all_effective.saturating_add(info.effective_weight);
			if info.paid_weight > 0 {
				sum_paid_effective = sum_paid_effective.saturating_add(info.effective_weight);
			}
		}
		let owner_count = SessionGrandpaOwner::<T>::iter().count();
		ensure!(
			val_count == owner_count,
			"SessionValidators and SessionGrandpaOwner counts diverge"
		);
		if let Some(snap) = CurrentSessionSnapshot::<T>::get() {
			ensure!(
				sum_paid <= snap.total_paid_weight,
				"SessionValidators paid_weight sum exceeds CurrentSessionSnapshot"
			);
			ensure!(
				sum_paid_effective <= snap.total_effective_weight,
				"SessionValidators active effective_weight sum exceeds CurrentSessionSnapshot"
			);
			let any_sitting_excluded = T::SessionInterface::validators()
				.iter()
				.any(|v| !Self::is_eligibly_seated(v) || !SessionValidators::<T>::contains_key(v));
			if !any_sitting_excluded {
				ensure!(
					sum_paid == snap.total_paid_weight,
					"CurrentSessionSnapshot total_paid_weight diverges from SessionValidators"
				);
				ensure!(
					snap.total_effective_weight <= sum_all_effective,
					"CurrentSessionSnapshot total_effective_weight exceeds SessionValidators sum"
				);
			}
		}
		Ok(())
	}

	fn check_grandpa_record_weights(
		rec: &crate::GrandpaSetRecordOf<T>,
	) -> Result<(), sp_runtime::TryRuntimeError> {
		ensure!(!rec.members.is_empty(), "GrandpaAuthoritySets record has empty members");
		let sum_weight = rec
			.members
			.iter()
			.fold(0u64, |acc, m| acc.saturating_add(m.weight));
		ensure!(
			rec.total_weight == sum_weight,
			"GrandpaAuthoritySets total_weight diverges from member weights"
		);
		Ok(())
	}

	fn check_superseded_records(
		records: &[crate::SupersededStandardSetOf<T>],
	) -> Result<(), sp_runtime::TryRuntimeError> {
		for entry in records {
			Self::check_grandpa_record_weights(&entry.record)?;
		}
		Ok(())
	}

	fn check_grandpa_set_invariants() -> Result<(), sp_runtime::TryRuntimeError> {
		let highest_seen = HighestSeenGrandpaSetId::<T>::get();
		let mut has_authority_sets = false;
		for (set_id, rec) in GrandpaAuthoritySets::<T>::iter() {
			has_authority_sets = true;
			ensure!(
				highest_seen >= set_id,
				"HighestSeenGrandpaSetId below GrandpaAuthoritySets key"
			);
			Self::check_grandpa_record_weights(&rec)?;
		}
		if has_authority_sets {
			ensure!(
				highest_seen >= T::SessionInterface::current_grandpa_set_id(),
				"HighestSeenGrandpaSetId below current GRANDPA set_id"
			);
		}
		for (disc_id, list) in DiscardedGrandpaSets::<T>::iter() {
			ensure!(
				highest_seen >= disc_id,
				"HighestSeenGrandpaSetId below DiscardedGrandpaSets key"
			);
			Self::check_superseded_records(&list)?;
		}
		let anchored_set_id = AnchoredFinality::<T>::get().set_id;
		let oldest = OldestRetainedSetId::<T>::get();
		ensure!(
			oldest <= anchored_set_id,
			"OldestRetainedSetId exceeds AnchoredFinality set_id"
		);
		for (_, retire_set) in EquivocatedAuthorities::<T>::iter() {
			ensure!(
				retire_set >= oldest,
				"EquivocatedAuthorities retire_set precedes OldestRetainedSetId"
			);
		}
		for ((who, id), retire_set) in EquivocatedAccountKeys::<T>::iter() {
			ensure!(
				EquivocationRetireQueue::<T>::contains_key(retire_set, (&who, &id)),
				"EquivocatedAccountKeys entry missing from EquivocationRetireQueue"
			);
			ensure!(
				EquivocatedAuthorities::<T>::get(&id).is_some_and(|s| s >= retire_set),
				"EquivocatedAuthorities missing or retires before EquivocatedAccountKeys"
			);
		}
		Self::check_unsettled_forced_window_invariants(anchored_set_id)
	}

	fn check_unsettled_forced_window_invariants(
		anchored_set_id: sp_consensus_grandpa::SetId,
	) -> Result<(), sp_runtime::TryRuntimeError> {
		let Some(w) = UnsettledForcedSet::<T>::get() else {
			ensure!(
				SupersededGrandpaSets::<T>::iter_keys().next().is_none(),
				"SupersededGrandpaSets not empty when UnsettledForcedSet is closed"
			);
			return Ok(());
		};
		let current_id = T::SessionInterface::current_grandpa_set_id();
		ensure!(
			w.max_offset > 0 && w.max_offset <= MAX_SUPERSEDED_STANDARD_SETS,
			"UnsettledForcedSet max_offset outside valid bounds"
		);
		ensure!(
			w.superseded_count == 0 || w.superseded_count == w.max_offset,
			"UnsettledForcedSet superseded_count inconsistent with max_offset"
		);
		ensure!(
			w.first_forced_set_id >= anchored_set_id && w.first_forced_set_id <= current_id,
			"UnsettledForcedSet first_forced_set_id outside valid range"
		);
		ensure!(
			current_id.saturating_sub(w.first_forced_set_id)
				< sp_consensus_grandpa::SetId::from(MAX_UNSETTLED_FORCED_SETS),
			"UnsettledForcedSet exceeds the live forced set limit"
		);
		ensure!(
			GrandpaAuthoritySets::<T>::get(w.first_forced_set_id).is_some_and(|rec| rec.is_forced),
			"UnsettledForcedSet does not reference a forced authority set"
		);
		for idx in 0..w.superseded_count {
			let entry = SupersededGrandpaSets::<T>::get(idx)
				.ok_or("SupersededGrandpaSets missing dense window entry")?;
			Self::check_grandpa_record_weights(&entry.record)?;
		}
		ensure!(
			SupersededGrandpaSets::<T>::iter_keys().count() == w.superseded_count as usize,
			"SupersededGrandpaSets contains trailing keys outside superseded_count"
		);
		Ok(())
	}

	fn check_stall_cache_invariants() -> Result<(), sp_runtime::TryRuntimeError> {
		let active_epoch = StallCacheEpoch::<T>::get();
		let Some((min_e, max_e)) = StallCachePruneRange::<T>::get() else {
			ensure!(
				StallValidatorTargets::<T>::iter().next().is_none()
					&& StallVerifiedBlockHashes::<T>::iter().next().is_none(),
				"stall hash caches must be empty when StallCachePruneRange is None"
			);
			return Ok(());
		};
		ensure!(
			min_e <= max_e && max_e <= active_epoch,
			"StallCachePruneRange bounds diverge from StallCacheEpoch"
		);
		for (epoch, _, _) in StallValidatorTargets::<T>::iter() {
			ensure!(
				epoch >= min_e && epoch <= max_e,
				"StallValidatorTargets contains epoch outside StallCachePruneRange"
			);
		}
		for (epoch, _, _) in StallVerifiedBlockHashes::<T>::iter() {
			ensure!(
				epoch >= min_e && epoch <= max_e,
				"StallVerifiedBlockHashes contains epoch outside StallCachePruneRange"
			);
		}

		let mut expected_refs: BTreeMap<BlockNumberFor<T>, u32> = BTreeMap::new();
		for (_, height) in StallValidatorTargets::<T>::iter_prefix(active_epoch) {
			let count = expected_refs.entry(height).or_insert(0);
			*count = count.saturating_add(1);
		}
		let mut actual_heights = 0usize;
		for (height, (hash, refcount)) in StallVerifiedBlockHashes::<T>::iter_prefix(active_epoch) {
			actual_heights = actual_heights.saturating_add(1);
			ensure!(hash != sp_core::H256::zero(), "StallVerifiedBlockHashes contains zero hash");
			ensure!(
				refcount > 0 && expected_refs.get(&height) == Some(&refcount),
				"StallVerifiedBlockHashes refcount diverges from StallValidatorTargets"
			);
		}
		ensure!(
			actual_heights == expected_refs.len(),
			"StallValidatorTargets references height missing from StallVerifiedBlockHashes"
		);
		Ok(())
	}
}
