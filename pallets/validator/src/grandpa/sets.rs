//! GRANDPA authority records, enacted set IDs and bounded historical retention.

use alloc::collections::BTreeSet;
use frame_support::{traits::Defensive, BoundedVec};
use frame_system::pallet_prelude::BlockNumberFor;
use sp_consensus_grandpa::SetId;

use crate::{
	AnchoredFinality, Config, DiscardedGrandpaSets, GrandpaAuthoritySets, GrandpaInterface,
	GrandpaSetInput, GrandpaSetMember, GrandpaSetRecord, GrandpaSetRecordOf, HighestSeenGrandpaSetId,
	OldestRetainedSetId, Pallet, StalledSessions, SupersededGrandpaSets, UnsettledForcedSet,
};

struct SetIds {
	current: SetId,
	pending: bool,
}

impl SetIds {
	fn enacted(&self) -> Option<SetId> {
		self.current.checked_sub(SetId::from(self.pending))
	}

	fn max_active<T: Config>(&self) -> SetId {
		self.current
			.saturating_add(Pallet::<T>::max_set_id_offset_at(self.current))
			.saturating_sub(SetId::from(self.pending))
	}
}

impl<T: Config> Pallet<T> {
	/// Whether an unsettled forced GRANDPA authority-set window is awaiting commit settlement.
	pub fn has_unsettled_forced_set() -> bool {
		UnsettledForcedSet::<T>::exists()
	}

	fn grandpa_set_ids() -> SetIds {
		SetIds {
			current: T::SessionInterface::current_grandpa_set_id(),
			pending: T::SessionInterface::has_pending_grandpa_change(),
		}
	}

	/// Return the currently enacted GRANDPA set ID, stepping back by one while a
	/// `pallet-grandpa` `PendingChange` is awaiting enactment.
	pub fn active_grandpa_set_id() -> SetId {
		Self::enacted_grandpa_set_id().unwrap_or_default()
	}

	/// Return no ID while the first set is pending enactment.
	pub(super) fn enacted_grandpa_set_id() -> Option<SetId> {
		Self::grandpa_set_ids().enacted()
	}

	/// Whether this client set ID is beyond the enacted range.
	pub(crate) fn is_future_grandpa_set(set_id: SetId) -> bool {
		let ids = Self::grandpa_set_ids();
		ids.enacted().is_none() || set_id > ids.max_active::<T>()
	}

	fn enacted_grandpa_set_record() -> Option<GrandpaSetRecordOf<T>> {
		let ids = Self::grandpa_set_ids();
		// The first forced change can reuse the outgoing standard set's ID
		// before the new authorities actually take over.
		if ids.pending
			&& let Some(win) = UnsettledForcedSet::<T>::get()
			&& ids.current == win.first_forced_set_id
			&& win.superseded_count > 0
		{
			return SupersededGrandpaSets::<T>::get(win.superseded_count - 1).map(|sup| sup.record);
		}
		GrandpaAuthoritySets::<T>::get(ids.enacted().unwrap_or_default())
	}

	pub(crate) fn active_grandpa_set_owners() -> BTreeSet<T::AccountId> {
		Self::enacted_grandpa_set_record()
			.map(|record| record.members.into_iter().filter_map(|m| m.owner).collect())
			.unwrap_or_default()
	}

	pub(crate) fn is_in_active_grandpa_set(who: &T::AccountId) -> bool {
		Self::enacted_grandpa_set_record()
			.is_some_and(|record| record.members.iter().any(|m| m.owner.as_ref() == Some(who)))
	}

	pub(crate) fn current_grandpa_set_owners() -> BTreeSet<T::AccountId> {
		GrandpaAuthoritySets::<T>::get(T::SessionInterface::current_grandpa_set_id())
			.map(|record| record.members.into_iter().filter_map(|m| m.owner).collect())
			.unwrap_or_default()
	}

	pub(crate) fn is_in_current_grandpa_set(who: &T::AccountId) -> bool {
		GrandpaAuthoritySets::<T>::get(T::SessionInterface::current_grandpa_set_id())
			.is_some_and(|record| record.members.iter().any(|m| m.owner.as_ref() == Some(who)))
	}

	pub(crate) fn max_set_id_offset_at(tentative_set_id: SetId) -> SetId {
		UnsettledForcedSet::<T>::get()
			.filter(|win| tentative_set_id >= win.first_forced_set_id)
			.map_or(0, |win| SetId::from(win.max_offset))
	}

	/// Return the inclusive upper bound on enacted GRANDPA set IDs accounting for
	/// any active [`UnsettledForcedSet`] window and pending `ForcedChange` delay.
	pub fn max_active_grandpa_set_id() -> SetId {
		Self::grandpa_set_ids().max_active::<T>()
	}

	/// Store a [`GrandpaSetRecord`] in [`GrandpaAuthoritySets`] from `input`.
	pub fn record_grandpa_set(input: GrandpaSetInput<BlockNumberFor<T>, T::AccountId>) {
		let mut total_weight = 0u64;
		let mut bounded: BoundedVec<GrandpaSetMember<T::AccountId>, T::MaxValidators> =
			BoundedVec::default();
		for (owner, authority_id, weight) in input.members {
			if bounded
				.try_push(GrandpaSetMember {
					authority_id,
					owner,
					weight,
				})
				.defensive()
				.is_ok()
			{
				total_weight = total_weight.saturating_add(weight);
			}
		}
		if bounded.is_empty() {
			return;
		}
		GrandpaAuthoritySets::<T>::insert(
			input.set_id,
			GrandpaSetRecord {
				session_index: input.session_index,
				effective_block: input.effective_block,
				enact_block: input.enact_block,
				end_block: input.end_block,
				is_forced: input.is_forced,
				total_weight,
				members: bounded,
			},
		);
		HighestSeenGrandpaSetId::<T>::mutate(|h| *h = (*h).max(input.set_id));
	}

	/// Evict only sets strictly behind the finality anchor and retire their evidence.
	pub(crate) fn evict_grandpa_set(evicted_set_id: SetId, remaining: &mut u32) -> bool {
		if evicted_set_id >= AnchoredFinality::<T>::get().set_id {
			return false;
		}
		if !Self::retire_equivocations_for_set(evicted_set_id, remaining) {
			return false;
		}
		DiscardedGrandpaSets::<T>::remove(evicted_set_id);
		GrandpaAuthoritySets::<T>::remove(evicted_set_id);
		true
	}

	/// Bound per-session eviction work and keep history needed by retained sets.
	pub(super) fn prune_historical_grandpa_window(current_set_id: SetId, session_index: u32) {
		const MAX_PRUNE_STEPS_PER_SESSION: u32 = 16;

		let max_entries = T::SessionInterface::max_grandpa_set_id_session_entries().max(1);
		let mut cursor = OldestRetainedSetId::<T>::get();
		if current_set_id >= max_entries {
			let max_evict = current_set_id.saturating_sub(max_entries);
			let mut steps = 0u32;
			let mut remaining_retires = crate::MAX_EQUIVOCATION_RETIRES_PER_SESSION;
			while cursor <= max_evict
				&& steps < MAX_PRUNE_STEPS_PER_SESSION
				&& remaining_retires > 0
			{
				if !Self::evict_grandpa_set(cursor, &mut remaining_retires) {
					break;
				}
				// The next set's installation session depends on this set's last session.
				if let Some(prev) = cursor.checked_sub(1) {
					T::SessionInterface::remove_grandpa_set_session(prev);
				}
				cursor = cursor.saturating_add(1);
				steps = steps.saturating_add(1);
			}
			OldestRetainedSetId::<T>::put(cursor);
		}

		if StalledSessions::<T>::get() > 0 {
			return;
		}
		let Some((start, _)) = T::SessionInterface::historical_stored_range() else {
			return;
		};
		let max_entries_u32 = u32::try_from(max_entries).unwrap_or(u32::MAX);
		let last_session = T::SessionInterface::grandpa_set_last_session(cursor);
		let mut min_retained_session = last_session
			.unwrap_or(session_index)
			.min(session_index.saturating_sub(max_entries_u32));
		match GrandpaAuthoritySets::<T>::get(cursor) {
			Some(rec) if rec.members.iter().any(|m| m.owner.is_none()) => {
				min_retained_session = min_retained_session.min(rec.session_index.saturating_sub(1));
			},
			None if cursor < Self::active_grandpa_set_id() => {
				if let Some(install) = last_session.and_then(|s| Self::installation_session(cursor, s)) {
					min_retained_session = min_retained_session.min(install.saturating_sub(1));
				}
			},
			_ => {},
		}
		if start < min_retained_session {
			T::SessionInterface::prune_historical_sessions_up_to(
				min_retained_session.min(start.saturating_add(64)),
			);
		}
	}
}
