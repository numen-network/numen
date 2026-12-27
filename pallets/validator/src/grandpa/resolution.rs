//! Resolve client GRANDPA IDs against live, superseded and discarded records.

use alloc::vec::Vec;
use frame_system::pallet_prelude::BlockNumberFor;
use sp_consensus_grandpa::{AuthorityId, AuthorityList, SetId};
use sp_runtime::traits::Zero;

use crate::{
	AnchoredFinality, Config, DiscardedGrandpaSets, Error, ForcedSetWindowOf, GrandpaAuthoritySets,
	GrandpaInterface, GrandpaSetRecordOf, Pallet, SessionSnapshot, SupersededGrandpaSets,
	SupersededStandardSetOf, UnsettledForcedSet,
};

/// Which retained records can satisfy a lookup, in priority order.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LookupPolicy {
	/// Live then superseded. Discarded sets have no voting rights.
	StallVote,
	/// Live then superseded, with discarded records as a final fallback.
	EquivocationReport,
	/// Prefer superseded records before live and discarded records.
	OwnershipProof,
}

/// Authority-set entry yielded by [`Pallet::find_retained_grandpa_set`].
pub(super) enum RetainedGrandpaSet<T: Config> {
	Live {
		live_set_id: SetId,
		record: GrandpaSetRecordOf<T>,
	},
	Superseded(SupersededStandardSetOf<T>),
	Discarded(SupersededStandardSetOf<T>),
}

/// Live authority set and offset that can explain a client commit.
pub(super) struct ResolvedCommitSet<T: Config> {
	window_enact_block: Option<BlockNumberFor<T>>,
	tentative_set_id: SetId,
	/// Offset between the live and client set IDs.
	pub(super) confirmed_delta: SetId,
	/// Authority list and validity interval for the candidate.
	pub(super) record: GrandpaSetRecordOf<T>,
}

impl<T: Config> ResolvedCommitSet<T> {
	/// Whether the candidate is the active set with no pending successor.
	pub(super) fn is_active_live_set(&self) -> bool {
		self.tentative_set_id == Pallet::<T>::active_grandpa_set_id()
			&& !T::SessionInterface::has_pending_grandpa_change()
			&& self.record.end_block.is_none()
	}

	/// Check the session boundary, allowing equality only for the active set.
	pub(super) fn advances_session(
		&self,
		target_number: BlockNumberFor<T>,
		snap: &SessionSnapshot<BlockNumberFor<T>>,
	) -> bool {
		if self.is_active_live_set() {
			target_number >= snap.start_block
		} else {
			target_number > snap.start_block
		}
	}

	/// Whether this set can settle the open window at the commit target.
	pub(super) fn closes_window_at(&self, target_number: BlockNumberFor<T>) -> bool {
		self.window_enact_block.is_some_and(|enact| {
			target_number >= enact
				&& self.record.enact_block >= enact
				&& self.record.end_block.is_none_or(|end| end > enact)
		})
	}

	/// Whether this candidate was resolved inside a forced-change window.
	pub(super) fn has_open_window(&self) -> bool {
		self.window_enact_block.is_some()
	}

	/// Return the highest set proven enacted by this target after settlement.
	pub(super) fn enacted_set_id(
		&self,
		target_number: BlockNumberFor<T>,
		anchored_set_id: SetId,
	) -> SetId {
		if self.has_open_window() && !self.closes_window_at(target_number) {
			return anchored_set_id;
		}
		Pallet::<T>::highest_enacted_set_at(self.tentative_set_id, target_number, anchored_set_id)
			.saturating_add(self.confirmed_delta)
	}
}

impl<T: Config> Pallet<T> {
	/// Check whether a client ID can identify the given live set in this window.
	pub(super) fn client_set_matches_live(
		set_id: SetId,
		s: SetId,
		win: &ForcedSetWindowOf<T>,
	) -> bool {
		if s >= win.first_forced_set_id {
			let max_off = SetId::from(win.max_offset);
			set_id >= s && set_id <= s.saturating_add(max_off)
		} else {
			s == set_id
		}
	}

	fn live_window_bounds_with_active(
		set_id: SetId,
		anchored_id: SetId,
		active_id: SetId,
		win: &ForcedSetWindowOf<T>,
	) -> Option<(SetId, SetId)> {
		let max_off = SetId::from(win.max_offset);
		let lower = anchored_id.max(set_id.saturating_sub(max_off));
		let upper = active_id.min(set_id);
		(lower <= upper).then_some((lower, upper))
	}

	fn get_superseded_window_set(
		set_id: SetId,
		win: &ForcedSetWindowOf<T>,
	) -> Option<SupersededStandardSetOf<T>> {
		let idx = u32::try_from(set_id.checked_sub(win.first_forced_set_id)?).ok()?;
		if idx >= win.superseded_count {
			return None;
		}
		SupersededGrandpaSets::<T>::get(idx)
	}

	fn visit_enacted_live_sets<R>(
		set_id: SetId,
		anchored_id: SetId,
		active_id: SetId,
		unset_win: Option<&ForcedSetWindowOf<T>>,
		mut visit: impl FnMut(SetId, SetId, GrandpaSetRecordOf<T>) -> Option<R>,
	) -> Option<R> {
		match unset_win {
			Some(win) if set_id >= anchored_id => {
				let (lower, upper) =
					Self::live_window_bounds_with_active(set_id, anchored_id, active_id, win)?;
				for s in (lower..=upper).rev() {
					if !Self::client_set_matches_live(set_id, s, win) {
						continue;
					}
					let Some(rec) = GrandpaAuthoritySets::<T>::get(s) else {
						continue;
					};
					let delta = if s >= win.first_forced_set_id {
						set_id.saturating_sub(s)
					} else {
						0
					};
					if let Some(found) = visit(s, delta, rec) {
						return Some(found);
					}
				}
				None
			},
			_ => {
				if set_id > active_id {
					return None;
				}
				let rec = GrandpaAuthoritySets::<T>::get(set_id)?;
				visit(set_id, 0, rec)
			},
		}
	}

	/// Return the first eligible match in the order required by the lookup policy.
	pub(super) fn find_retained_grandpa_set<R>(
		set_id: SetId,
		anchored_id: SetId,
		unset_win: Option<&ForcedSetWindowOf<T>>,
		policy: LookupPolicy,
		mut match_set: impl FnMut(RetainedGrandpaSet<T>) -> Option<R>,
	) -> Option<R> {
		let superseded = || {
			let win = unset_win.filter(|_| set_id >= anchored_id)?;
			Self::get_superseded_window_set(set_id, win).map(RetainedGrandpaSet::Superseded)
		};
		if policy == LookupPolicy::OwnershipProof
			&& let Some(found) = superseded().and_then(&mut match_set)
		{
			return Some(found);
		}
		if let Some(active_id) = Self::enacted_grandpa_set_id()
			&& let Some(found) = Self::visit_enacted_live_sets(
				set_id,
				anchored_id,
				active_id,
				unset_win,
				|live_set_id, _, record| {
					match_set(RetainedGrandpaSet::Live {
						live_set_id,
						record,
					})
				},
			) {
			return Some(found);
		}
		if policy != LookupPolicy::OwnershipProof
			&& let Some(found) = superseded().and_then(&mut match_set)
		{
			return Some(found);
		}
		if policy == LookupPolicy::StallVote {
			return None;
		}
		DiscardedGrandpaSets::<T>::get(set_id)
			.into_iter()
			.find_map(|sup| match_set(RetainedGrandpaSet::Discarded(sup)))
	}

	fn record_to_authority_list(record: GrandpaSetRecordOf<T>) -> AuthorityList {
		record
			.members
			.into_iter()
			.map(|m| (m.authority_id, m.weight))
			.collect()
	}

	/// Return candidate `(AuthorityId, weight)` lists for `(set_id, target_number)` in
	/// priority order across live and unsettled forced-window authority sets.
	pub fn grandpa_set_authorities(
		set_id: SetId,
		target_number: BlockNumberFor<T>,
	) -> Vec<AuthorityList> {
		if target_number.is_zero() || set_id < AnchoredFinality::<T>::get().set_id {
			return GrandpaAuthoritySets::<T>::get(set_id)
				.into_iter()
				.map(Self::record_to_authority_list)
				.collect();
		}
		match Self::resolve_commit_set_candidates(set_id, target_number) {
			Ok(candidates) => candidates
				.into_iter()
				.map(|c| Self::record_to_authority_list(c.record))
				.collect(),
			Err(_) => Vec::new(),
		}
	}

	/// Whether a commit for `commit_set_id` at `target_number` advances the enacted
	/// GRANDPA authority set ID above [`AnchoredFinality`].
	pub fn has_unanchored_set_transition(
		commit_set_id: SetId,
		target_number: BlockNumberFor<T>,
	) -> bool {
		let anchored = AnchoredFinality::<T>::get();
		if commit_set_id < anchored.set_id {
			return false;
		}
		match Self::resolve_commit_set_candidates(commit_set_id, target_number) {
			Ok(candidates) => matches!(candidates.as_slice(), [only]
				if only.enacted_set_id(target_number, anchored.set_id) > anchored.set_id),
			Err(_) => {
				UnsettledForcedSet::<T>::get().is_none_or(|w| target_number >= w.enact_block)
					&& Self::highest_enacted_set_at(commit_set_id, target_number, anchored.set_id)
						> anchored.set_id
			},
		}
	}

	/// Resolve a key to its recorded owner, if known.
	pub(super) fn owner_in_record(
		rec: &GrandpaSetRecordOf<T>,
		id: &AuthorityId,
	) -> Option<T::AccountId> {
		rec.members
			.iter()
			.find(|m| &m.authority_id == id)
			.and_then(|m| m.owner.clone())
	}

	fn target_in_set_bounds(
		set_id: SetId,
		record: &GrandpaSetRecordOf<T>,
		target_number: BlockNumberFor<T>,
	) -> bool {
		let above_start =
			(set_id == 0 && !record.is_forced) || target_number > record.effective_block;
		let within_end = record
			.end_block
			.is_none_or(|max_block| target_number <= max_block);
		above_start && within_end
	}

	/// Collect live sets that can sign this target, newest first.
	pub(super) fn resolve_commit_set_candidates(
		set_id: SetId,
		target_number: BlockNumberFor<T>,
	) -> Result<Vec<ResolvedCommitSet<T>>, Error<T>> {
		let active_id = Self::enacted_grandpa_set_id().ok_or(Error::<T>::InvalidAuthoritySet)?;
		let anchored_id = AnchoredFinality::<T>::get().set_id;
		let unset_win = UnsettledForcedSet::<T>::get();
		if unset_win.is_some() && set_id < anchored_id {
			return Err(Error::<T>::InvalidAuthoritySet);
		}

		let mut saw_matching_set = false;
		let mut candidates = Vec::new();
		Self::visit_enacted_live_sets::<()>(
			set_id,
			anchored_id,
			active_id,
			unset_win.as_ref(),
			|live_set_id, confirmed_delta, record| {
				if record.total_weight > 0 {
					saw_matching_set = true;
					if Self::target_in_set_bounds(live_set_id, &record, target_number) {
						candidates.push(ResolvedCommitSet {
							window_enact_block: unset_win.as_ref().map(|win| win.enact_block),
							tentative_set_id: live_set_id,
							confirmed_delta,
							record,
						});
					}
				}
				None
			},
		);

		if !candidates.is_empty() {
			Ok(candidates)
		} else if saw_matching_set {
			Err(Error::<T>::InvalidVoteTarget)
		} else {
			Err(Error::<T>::InvalidAuthoritySet)
		}
	}

	/// Follow standard transitions up to the target or the first forced change.
	pub(super) fn highest_enacted_set_at(
		commit_set_id: SetId,
		target_number: BlockNumberFor<T>,
		anchored_set_id: SetId,
	) -> SetId {
		let mut highest = anchored_set_id.max(commit_set_id);
		let active_id = Self::active_grandpa_set_id();
		for candidate in highest.saturating_add(1)..=active_id {
			let Some(rec) = GrandpaAuthoritySets::<T>::get(candidate) else {
				break;
			};
			if rec.is_forced || target_number < rec.effective_block {
				break;
			}
			highest = candidate;
		}
		highest
	}
}
