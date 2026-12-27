//! Session-driven rotation of bond-weighted GRANDPA authorities.

use alloc::{collections::BTreeSet, vec::Vec};
use frame_support::traits::Get;
use frame_system::pallet_prelude::BlockNumberFor;
use sp_consensus_grandpa::{AuthorityId, AuthorityList, SetId};
use sp_runtime::traits::{One, Saturating, Zero};

use crate::{
	session::DutyScope, Config, GrandpaAuthoritySets, GrandpaInterface, GrandpaSetInput, Pallet,
	SessionInterface, StalledSessions, UnsettledForcedSet,
};

impl<T: Config> Pallet<T> {
	fn collect_weighted_grandpa_members<'a, I>(
		validators: I,
	) -> (Vec<(T::AccountId, AuthorityId, u64)>, AuthorityList)
	where
		I: 'a + Iterator<Item = (&'a T::AccountId, AuthorityId)>,
	{
		let mut members = Vec::new();
		let mut authorities = Vec::new();
		for (who, key) in validators {
			if Self::is_equivocated_authority(&key) {
				continue;
			}
			let weight = Self::grandpa_weight(who);
			members.push((who.clone(), key.clone(), weight));
			authorities.push((key, weight));
		}
		(members, authorities)
	}

	fn current_grandpa_set_matches(
		current_set_id: SetId,
		next_members: &[(T::AccountId, AuthorityId, u64)],
	) -> bool {
		let Some(record) = GrandpaAuthoritySets::<T>::get(current_set_id) else {
			return false;
		};
		if record.members.len() != next_members.len() {
			return false;
		}
		record
			.members
			.iter()
			.zip(next_members.iter())
			.all(|(m, (who, key, weight))| {
				m.owner.as_ref() == Some(who) && &m.authority_id == key && m.weight == *weight
			})
	}

	/// Schedule unbonding for departing owners who have no remaining session duty.
	pub(super) fn schedule_departed_grandpa_owners(
		candidates: BTreeSet<T::AccountId>,
		next_owners: &BTreeSet<T::AccountId>,
		departure_block: BlockNumberFor<T>,
	) {
		if candidates.is_empty() {
			return;
		}
		let in_session = Self::collect_duty_accounts(DutyScope::SessionOnly);
		for owner in candidates {
			if !next_owners.contains(&owner) && !in_session.contains(&owner) {
				Self::schedule_unbonding(&owner, departure_block);
			}
		}
	}

	fn apply_scheduled_grandpa_change(
		current_set_id: SetId,
		session_index: u32,
		now: BlockNumberFor<T>,
		forced: Option<(BlockNumberFor<T>, BlockNumberFor<T>)>,
		next_members: Vec<(T::AccountId, AuthorityId, u64)>,
	) -> SetId {
		let (new_set_id, discard_range) = match forced {
			Some((effective_median, enact_block)) => {
				let new_id = Self::note_grandpa_forced_change(
					current_set_id,
					session_index,
					effective_median,
					enact_block,
					next_members,
				);
				(new_id, Some(new_id.saturating_add(1)..=current_set_id))
			},
			None => {
				Self::note_grandpa_set_change(current_set_id, session_index, now, next_members);
				(current_set_id.saturating_add(1), None)
			},
		};
		T::SessionInterface::finish_grandpa_change(new_set_id, discard_range);
		new_set_id
	}

	fn try_schedule_grandpa_change(
		current_set_id: SetId,
		session_index: u32,
		stalled: Option<(BlockNumberFor<T>, BlockNumberFor<T>)>,
		next_authorities: AuthorityList,
		next_members: Vec<(T::AccountId, AuthorityId, u64)>,
	) -> SetId {
		let now = frame_system::Pallet::<T>::block_number();
		let max_wait = T::SessionPeriod::get().saturating_sub(One::one());
		let (scheduled, forced) = match stalled {
			Some((further_wait, median)) => {
				let clamped_wait = further_wait.min(max_wait);
				let enact_block = now.saturating_add(clamped_wait);
				let effective_median = Self::clamp_forced_change_median(median);
				let accepted = T::SessionInterface::schedule_grandpa_change(
					next_authorities,
					clamped_wait,
					Some(effective_median),
				);
				(accepted, Some((effective_median, enact_block)))
			},
			None => (
				T::SessionInterface::schedule_grandpa_change(
					next_authorities,
					BlockNumberFor::<T>::zero(),
					None,
				),
				None,
			),
		};
		if scheduled {
			Self::apply_scheduled_grandpa_change(
				current_set_id,
				session_index,
				now,
				forced,
				next_members,
			)
		} else {
			current_set_id
		}
	}

	/// Initialize genesis bond-weighted GRANDPA authorities and `SetIdSession(0, 0)`.
	pub fn on_genesis_grandpa_session<'a, I>(validators: I)
	where
		I: 'a + Iterator<Item = (&'a T::AccountId, AuthorityId)>,
	{
		let (members, authorities) = Self::collect_weighted_grandpa_members(validators);
		if !authorities.is_empty() {
			T::SessionInterface::init_grandpa_genesis_authorities(authorities);
			Self::record_grandpa_set(GrandpaSetInput::standard(
				0,
				0,
				BlockNumberFor::<T>::zero(),
				members,
			));
		}
		T::SessionInterface::set_grandpa_set_session(0, 0);
	}

	/// Coordinate bond-weighted GRANDPA authority rotation, `SetIdSession` tracking,
	/// and bounded historical window pruning at each session boundary.
	pub fn on_new_grandpa_session<'a, I>(changed: bool, validators: I)
	where
		I: 'a + Iterator<Item = (&'a T::AccountId, AuthorityId)>,
	{
		let mut current_set_id = T::SessionInterface::current_grandpa_set_id();
		let session_index = T::SessionInterface::current_index();
		let (next_members, next_authorities) = Self::collect_weighted_grandpa_members(validators);
		let stalled = T::SessionInterface::grandpa_stalled();
		let standard_paused = StalledSessions::<T>::get() > 0 || UnsettledForcedSet::<T>::exists();
		let can_schedule = stalled.is_some()
			|| (!standard_paused
				&& (changed || !Self::current_grandpa_set_matches(current_set_id, &next_members)));

		if !next_authorities.is_empty() && can_schedule {
			current_set_id = Self::try_schedule_grandpa_change(
				current_set_id,
				session_index,
				stalled,
				next_authorities,
				next_members,
			);
		}

		T::SessionInterface::set_grandpa_set_session(current_set_id, session_index);
		Self::prune_historical_grandpa_window(current_set_id, session_index);
	}

	/// Install the first weighted set when a mock session starts without a genesis record.
	#[cfg(test)]
	pub(crate) fn seed_initial_grandpa_set<'a, I>(
		set_id: SetId,
		session_index: u32,
		effective_block: BlockNumberFor<T>,
		validators: I,
	) where
		I: 'a + Iterator<Item = (&'a T::AccountId, AuthorityId)>,
	{
		let (members, _) = Self::collect_weighted_grandpa_members(validators);
		if !members.is_empty() {
			Self::record_grandpa_set(GrandpaSetInput::standard(
				set_id,
				session_index,
				effective_block,
				members,
			));
		}
		T::SessionInterface::set_grandpa_set_session(set_id, session_index);
	}
}
