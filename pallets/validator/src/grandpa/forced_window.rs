//! Archive superseded standard changes and settle forced-set offsets at finality.

use alloc::{collections::BTreeSet, vec::Vec};
use frame_support::{
	traits::{ConstU32, Defensive},
	BoundedVec,
};
use frame_system::pallet_prelude::BlockNumberFor;
use sp_consensus_grandpa::{AuthorityId, SetId};
use sp_runtime::traits::{One, Saturating};

use crate::{
	ActiveSetEnactedBlock, AnchoredFinality, Config, DiscardedGrandpaSets, ForcedSetWindow,
	GrandpaAuthoritySets, GrandpaInterface, GrandpaSetInput, GrandpaSetRecordOf,
	HighestSeenGrandpaSetId, Pallet, SetIdShift, SupersededGrandpaSets, SupersededStandardSet,
	SupersededStandardSetOf, UnsettledForcedSet, MAX_SUPERSEDED_STANDARD_SETS,
	MAX_UNSETTLED_FORCED_SETS,
};

impl<T: Config> Pallet<T> {
	fn insert_record_owners(
		record: &GrandpaSetRecordOf<T>,
		candidates: &mut BTreeSet<T::AccountId>,
	) {
		for member in &record.members {
			if let Some(ref owner) = member.owner {
				candidates.insert(owner.clone());
			}
		}
	}

	/// Close the old record and register its standard successor.
	pub(crate) fn note_grandpa_set_change(
		old_set_id: SetId,
		new_session_index: u32,
		effective_block: BlockNumberFor<T>,
		next_members: Vec<(T::AccountId, AuthorityId, u64)>,
	) {
		let mut departed_candidates: BTreeSet<T::AccountId> = BTreeSet::new();
		GrandpaAuthoritySets::<T>::mutate(old_set_id, |maybe_old| {
			if let Some(old) = maybe_old {
				old.end_block = Some(effective_block);
				Self::insert_record_owners(old, &mut departed_candidates);
			}
		});
		let next_owners: BTreeSet<T::AccountId> = next_members
			.iter()
			.map(|(owner, _, _)| owner.clone())
			.collect();
		Self::record_grandpa_set(GrandpaSetInput::standard(
			old_set_id.saturating_add(1),
			new_session_index,
			effective_block,
			next_members,
		));
		ActiveSetEnactedBlock::<T>::put(effective_block);
		Self::schedule_departed_grandpa_owners(departed_candidates, &next_owners, effective_block);
	}

	/// Bound the median by anchored finality, forced changes and archival capacity.
	pub(crate) fn clamp_forced_change_median(median: BlockNumberFor<T>) -> BlockNumberFor<T> {
		let anchored = AnchoredFinality::<T>::get();
		let mut floor = anchored.block_number;
		let current_id = T::SessionInterface::current_grandpa_set_id();
		let max_superseded = u64::from(MAX_SUPERSEDED_STANDARD_SETS);
		let cap_set_id = (current_id.saturating_sub(anchored.set_id) > max_superseded)
			.then(|| current_id.saturating_sub(max_superseded));
		for set_id in (anchored.set_id.saturating_add(1)..=current_id).rev() {
			let Some(rec) = GrandpaAuthoritySets::<T>::get(set_id) else {
				break;
			};
			// A forced set above the cap already leaves fewer than eight
			// successors. Otherwise the cap is newer and supplies the floor.
			if rec.is_forced || cap_set_id == Some(set_id) {
				floor = floor.max(rec.effective_block);
				break;
			}
		}
		let ceiling = frame_system::Pallet::<T>::block_number().saturating_sub(One::one());
		median.min(ceiling).max(floor)
	}

	/// Archive superseded changes and record the tentative forced set.
	pub(crate) fn note_grandpa_forced_change(
		current_set_id: SetId,
		new_session_index: u32,
		effective_median: BlockNumberFor<T>,
		enact_block: BlockNumberFor<T>,
		next_members: Vec<(T::AccountId, AuthorityId, u64)>,
	) -> SetId {
		// Keep recovery available even if no commit has settled a full window.
		if let Some(win) = UnsettledForcedSet::<T>::get()
			&& current_set_id.saturating_sub(win.first_forced_set_id).saturating_add(1)
				>= SetId::from(MAX_UNSETTLED_FORCED_SETS)
		{
			Self::roll_over_forced_window(win);
		}

		let mut base_set_id = AnchoredFinality::<T>::get().set_id;
		let mut departed_candidates: BTreeSet<T::AccountId> = BTreeSet::new();
		if let Some(base_rec) = GrandpaAuthoritySets::<T>::get(base_set_id) {
			Self::insert_record_owners(&base_rec, &mut departed_candidates);
		}
		for set_id in (base_set_id.saturating_add(1)..=current_set_id).rev() {
			let Some(rec) = GrandpaAuthoritySets::<T>::get(set_id) else {
				break;
			};
			Self::insert_record_owners(&rec, &mut departed_candidates);
			if rec.is_forced || rec.effective_block <= effective_median {
				base_set_id = base_set_id.max(set_id);
			}
			// Earlier departures were considered when this forced set was installed.
			if rec.is_forced {
				break;
			}
		}

		let archived = Self::archive_discarded_standard_sets(base_set_id, current_set_id);
		GrandpaAuthoritySets::<T>::mutate(base_set_id, |maybe_base| {
			if let Some(base) = maybe_base
				&& base.end_block.is_none()
			{
				base.end_block = Some(enact_block);
			}
		});

		let next_owners: BTreeSet<T::AccountId> = next_members
			.iter()
			.map(|(owner, _, _)| owner.clone())
			.collect();
		let optional_members = next_members
			.into_iter()
			.map(|(owner, authority_id, weight)| (Some(owner), authority_id, weight))
			.collect();
		let new_set_id = base_set_id.saturating_add(1);
		Self::record_grandpa_set(GrandpaSetInput {
			set_id: new_set_id,
			session_index: new_session_index,
			effective_block: effective_median,
			enact_block,
			end_block: None,
			is_forced: true,
			members: optional_members,
		});
		Self::update_unsettled_forced_window(new_set_id, enact_block, archived);
		ActiveSetEnactedBlock::<T>::put(enact_block);
		Self::schedule_departed_grandpa_owners(departed_candidates, &next_owners, enact_block);
		new_set_id
	}

	/// Retire the oldest live set without deciding which transitions the client finalized.
	fn roll_over_forced_window(mut win: ForcedSetWindow<BlockNumberFor<T>>) {
		let oldest = win.first_forced_set_id;
		Self::archive_unrestored_superseded_sets(oldest, 0, win.superseded_count);
		win.superseded_count = 0;

		if let Some(record) = GrandpaAuthoritySets::<T>::take(oldest) {
			let last_session = T::SessionInterface::grandpa_set_last_session(oldest)
				.unwrap_or(record.session_index);
			T::SessionInterface::remove_grandpa_set_session(oldest);
			let archived = SupersededStandardSet { record, last_session };
			let highest = oldest.saturating_add(SetId::from(win.max_offset));
			for client_id in oldest..=highest {
				DiscardedGrandpaSets::<T>::mutate(client_id, |entries| {
					let _ = entries.try_push(archived.clone()).defensive();
				});
			}
			HighestSeenGrandpaSetId::<T>::mutate(|h| *h = (*h).max(highest));
		}
		win.first_forced_set_id = oldest.saturating_add(1);
		UnsettledForcedSet::<T>::put(win);
	}

	fn archive_discarded_standard_sets(
		base_set_id: SetId,
		current_set_id: SetId,
	) -> BoundedVec<SupersededStandardSetOf<T>, ConstU32<MAX_SUPERSEDED_STANDARD_SETS>> {
		let mut archived = BoundedVec::default();
		for discarded in base_set_id.saturating_add(1)..=current_set_id {
			if let Some(record) = GrandpaAuthoritySets::<T>::take(discarded) {
				let last_session = T::SessionInterface::grandpa_set_last_session(discarded)
					.unwrap_or(record.session_index);
				let _ = archived
					.try_push(SupersededStandardSet {
						record,
						last_session,
					})
					.defensive();
			}
		}
		archived
	}

	fn push_superseded_window_entries(
		start_count: u32,
		archived: BoundedVec<SupersededStandardSetOf<T>, ConstU32<MAX_SUPERSEDED_STANDARD_SETS>>,
	) -> u32 {
		let mut count = start_count;
		for item in archived {
			let Some(slot) = (count < MAX_SUPERSEDED_STANDARD_SETS)
				.then_some(count)
				.defensive()
			else {
				break;
			};
			SupersededGrandpaSets::<T>::insert(slot, item);
			count = count.saturating_add(1);
		}
		count
	}

	fn update_unsettled_forced_window(
		new_set_id: SetId,
		enact_block: BlockNumberFor<T>,
		archived: BoundedVec<SupersededStandardSetOf<T>, ConstU32<MAX_SUPERSEDED_STANDARD_SETS>>,
	) {
		if let Some(mut win) = UnsettledForcedSet::<T>::get() {
			win.superseded_count =
				Self::push_superseded_window_entries(win.superseded_count, archived);
			win.max_offset = win.max_offset.max(win.superseded_count);
			win.enact_block = enact_block;
			UnsettledForcedSet::<T>::put(win);
		} else if !archived.is_empty() {
			let superseded_count = Self::push_superseded_window_entries(0, archived);
			UnsettledForcedSet::<T>::put(ForcedSetWindow {
				first_forced_set_id: new_set_id,
				enact_block,
				superseded_count,
				max_offset: superseded_count,
			});
		}
	}

	fn archive_unrestored_superseded_sets(
		initial_first_set_id: SetId,
		start_idx: u32,
		old_count: u32,
	) {
		for idx in start_idx..old_count {
			let Some(sup) = SupersededGrandpaSets::<T>::take(idx) else {
				continue;
			};
			let original_set_id = initial_first_set_id.saturating_add(SetId::from(idx));
			HighestSeenGrandpaSetId::<T>::mutate(|h| *h = (*h).max(original_set_id));
			DiscardedGrandpaSets::<T>::mutate(original_set_id, |entries| {
				let _ = entries.try_push(sup).defensive();
			});
		}
	}

	/// Restore the confirmed prefix and archive the rest for equivocation reports.
	pub(super) fn settle_forced_set_offset(confirmed_delta: SetId) {
		let Some(win) = UnsettledForcedSet::<T>::get() else {
			return;
		};
		let initial_first = win.first_forced_set_id;
		let delta = u32::try_from(confirmed_delta).unwrap_or(u32::MAX).min(win.max_offset);
		let restored = delta.min(win.superseded_count);
		if delta > 0 {
			Self::shift_and_restore_superseded_sets(initial_first, delta, restored);
		}
		Self::archive_unrestored_superseded_sets(initial_first, restored, win.superseded_count);
		UnsettledForcedSet::<T>::kill();
	}

	fn restore_superseded_set(
		restored_id: SetId,
		mut sup: SupersededStandardSetOf<T>,
		forced_enact_end: Option<BlockNumberFor<T>>,
	) -> u32 {
		if let Some(end_bound) = forced_enact_end {
			sup.record.end_block = Some(end_bound.max(sup.record.effective_block));
		}
		GrandpaAuthoritySets::<T>::insert(restored_id, sup.record);
		sup.last_session
	}

	fn shift_and_restore_superseded_sets(first: SetId, delta: u32, restored: u32) {
		let shift = SetIdShift {
			from: first,
			through: T::SessionInterface::current_grandpa_set_id(),
			delta: SetId::from(delta),
		};
		let mut first_forced_enact = None;
		for (old_id, new_id) in shift.descending_moves() {
			if let Some(rec) = GrandpaAuthoritySets::<T>::take(old_id) {
				if old_id == shift.from {
					first_forced_enact = Some(rec.enact_block);
				}
				GrandpaAuthoritySets::<T>::insert(new_id, rec);
			}
		}
		let mut restored_sessions: Vec<(SetId, u32)> = Vec::with_capacity(restored as usize);
		for offset in 0..restored {
			if let Some(sup) = SupersededGrandpaSets::<T>::take(offset) {
				let restored_id = first.saturating_add(SetId::from(offset));
				let end_override = (offset + 1 == restored)
					.then_some(first_forced_enact)
					.flatten();
				let last_session = Self::restore_superseded_set(restored_id, sup, end_override);
				restored_sessions.push((restored_id, last_session));
			}
		}
		T::SessionInterface::restore_and_shift_grandpa_sets(shift, &restored_sessions);
		HighestSeenGrandpaSetId::<T>::mutate(|h| *h = (*h).max(shift.shifted_top()));
	}
}
