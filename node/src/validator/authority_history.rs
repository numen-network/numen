//! GRANDPA set history for staging and authoring across handoffs and forced rollbacks.

use codec::{DecodeAll, Encode};
use numen_runtime::{apis::ValidatorQualityApi, BlockNumber};
use pallet_validator::QualityStatus;
use sc_consensus_grandpa::{AuthoritySetChanges, SharedAuthoritySet};
use sp_api::ProvideRuntimeApi;
use sp_consensus_grandpa::{GrandpaApi, SetId};
use sp_core::H256;
use sp_runtime::traits::Header as HeaderT;

use super::common::has_quality_api_with_parent;
use crate::service::FullClient;

const MAX_CANDIDATE_SET_ID_SPAN: usize = 16;

/// Local GRANDPA history decoded once for a collection or proposal pass.
pub(super) struct AuthorityHistory {
	local_set_id: SetId,
	changes: Option<Vec<(SetId, BlockNumber)>>,
}

impl AuthorityHistory {
	/// Local set at the time this history was captured.
	pub(super) fn local_set_id(&self) -> SetId {
		self.local_set_id
	}

	/// Reuse the decoded history only while the captured set is still local.
	pub(super) fn refresh(&mut self, current: SetId, capture: impl FnOnce() -> Self) -> SetId {
		if self.local_set_id() != current {
			*self = capture();
		}
		self.local_set_id()
	}

	/// Capture local limits before consulting the parent runtime for candidate sets.
	pub(super) fn capture(shared: &SharedAuthoritySet<H256, BlockNumber>) -> Self {
		// The SDK exposes separate reads. Retry if a handoff crossed the snapshot.
		loop {
			let local_set_id = shared.set_id();
			let changes = shared.authority_set_changes();
			if shared.set_id() == local_set_id {
				return Self::from_changes(local_set_id, &changes);
			}
		}
	}

	/// Decode the retained portion of the transition history.
	pub(super) fn from_changes(
		local_set_id: SetId,
		changes: &AuthoritySetChanges<BlockNumber>,
	) -> Self {
		Self {
			local_set_id,
			changes: decode_authority_set_changes(changes),
		}
	}

	/// Check the target against every later rollback, including a rollback to genesis.
	pub(super) fn accepts(&self, set_id: SetId, target: BlockNumber) -> bool {
		if target == 0 || set_id > self.local_set_id {
			return false;
		}
		if set_id == self.local_set_id {
			return true;
		}
		let Some(entries) = self
			.changes
			.as_deref()
			.filter(|entries| !entries.is_empty())
		else {
			return true;
		};
		// A missing prefix is possible after warp sync. A gap inside known history is not.
		let mut known = set_id < entries[0].0;
		for &(historical_id, end_block) in entries {
			known |= historical_id == set_id;
			if historical_id >= set_id && target > end_block {
				return false;
			}
		}
		known
	}

	/// An older local set must also advance an unanchored transition at the queried state.
	pub(super) fn accepts_at(
		&self,
		client: &FullClient,
		at: H256,
		set_id: SetId,
		target: BlockNumber,
	) -> Result<bool, sp_api::ApiError> {
		Ok(self.accepts(set_id, target)
			&& (set_id == self.local_set_id
				|| client
					.runtime_api()
					.has_unanchored_set_transition(at, set_id, target)?))
	}

	/// Discover plausible signing sets in priority order, including the target's parent.
	pub(super) fn candidate_set_ids(
		&self,
		client: &FullClient,
		at: H256,
		status: &QualityStatus<BlockNumber>,
		target_hash: H256,
	) -> Vec<SetId> {
		let (parent_active, parent_max_active, parent_current) =
			parent_candidate_set_ids(client, target_hash);
		let mut ids = collect_candidate_set_ids(CandidateSetIdInputs {
			active: status.active_set_id,
			max_active: status.max_active_set_id,
			anchored: status.anchored_set_id,
			current: client.runtime_api().current_set_id(at).ok(),
			parent_active,
			parent_max_active,
			parent_current,
		});
		ids.retain(|id| *id <= self.local_set_id);
		ids
	}
}

fn push_unique_set_id(candidates: &mut Vec<SetId>, set_id: SetId) {
	if !candidates.contains(&set_id) {
		candidates.push(set_id);
	}
}

#[derive(Clone, Copy)]
struct CandidateSetIdInputs {
	active: SetId,
	max_active: SetId,
	current: Option<SetId>,
	anchored: SetId,
	parent_active: Option<SetId>,
	parent_max_active: Option<SetId>,
	parent_current: Option<SetId>,
}

fn collect_candidate_set_ids(inputs: CandidateSetIdInputs) -> Vec<SetId> {
	let mut candidates: Vec<SetId> = Vec::with_capacity(MAX_CANDIDATE_SET_ID_SPAN);
	push_unique_set_id(&mut candidates, inputs.active);
	if inputs.active > 0 {
		push_unique_set_id(&mut candidates, inputs.active - 1);
	}
	if let Some(current) = inputs.current {
		push_unique_set_id(&mut candidates, current);
	}
	push_unique_set_id(&mut candidates, inputs.max_active);
	push_unique_set_id(&mut candidates, inputs.anchored);
	push_unique_set_id(&mut candidates, inputs.anchored.saturating_add(1));
	let parents = [inputs.parent_active, inputs.parent_max_active, inputs.parent_current];
	let upper = parents.into_iter().flatten().chain(inputs.current)
		.fold(inputs.max_active.max(inputs.active), SetId::max);
	for set_id in (inputs.anchored..=upper).rev().take(MAX_CANDIDATE_SET_ID_SPAN) {
		push_unique_set_id(&mut candidates, set_id);
	}
	for parent_id in parents.into_iter().flatten() {
		push_unique_set_id(&mut candidates, parent_id);
	}
	candidates
}

// Upstream iter_from(0) excludes changes at zero, rejects a missing prefix and
// binary-searches by height. Forced rollbacks can make those heights nonmonotonic.
// Decode the complete SCALE wrapper and reject trailing bytes if its layout changes.
fn decode_authority_set_changes(
	changes: &AuthoritySetChanges<BlockNumber>,
) -> Option<Vec<(SetId, BlockNumber)>> {
	Vec::<(SetId, BlockNumber)>::decode_all(&mut &changes.encode()[..]).ok()
}

fn parent_candidate_set_ids(
	client: &FullClient,
	target_hash: H256,
) -> (Option<SetId>, Option<SetId>, Option<SetId>) {
	let Ok(Some(header)) = client.header(target_hash) else {
		return (None, None, None);
	};
	let parent = *header.parent_hash();
	let (p_active, p_max_active) = if has_quality_api_with_parent(client, parent).unwrap_or(false) {
		match client.runtime_api().quality_status(parent) {
			Ok(status) => (Some(status.active_set_id), Some(status.max_active_set_id)),
			Err(_) => (None, None),
		}
	} else {
		(None, None)
	};
	let p_current = client.runtime_api().current_set_id(parent).ok();
	(p_active, p_max_active, p_current)
}

#[cfg(test)]
#[path = "tests/authority_history.rs"]
mod tests;
