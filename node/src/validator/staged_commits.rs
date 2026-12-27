//! Staged GRANDPA justifications and parent-specific commit selection.

use numen_runtime::{
	apis::ValidatorQualityApi,
	opaque::{Block, Header},
	BlockNumber,
};
use pallet_validator::{CommitInherentStatus, GrandpaCommit, ProtocolLimits, QualityStatus};
use sc_consensus_grandpa::SharedAuthoritySet;
use sp_api::ProvideRuntimeApi;
use sp_blockchain::HeaderBackend;
use sp_consensus_grandpa::{AuthorityList, Commit, SetId};
use sp_core::H256;
use std::{
	borrow::Cow,
	sync::{Arc, Mutex},
};

use super::{
	authority_history::AuthorityHistory,
	commit_cleaner::clean_justification_for_set,
	inherent_source::AuthoringState,
	common::{has_quality_api_with_parent, is_ancestor_of, Evaluation},
};
use crate::service::FullClient;

const STAGED_COMMIT_CAPACITY: usize = 8;

#[derive(Clone, PartialEq)]
struct CachedCleanCommit {
	authorities: AuthorityList,
	cleaned: Commit<Header>,
	ancestries: Vec<Header>,
	max_precommit_number: BlockNumber,
	max_votes_ancestries: usize,
}

#[derive(Clone, PartialEq)]
struct PendingCommit {
	set_id: SetId,
	round: u64,
	commit: Commit<Header>,
	votes_ancestries: Vec<Header>,
	precleaned: CachedCleanCommit,
}

impl PendingCommit {
	fn target_hash(&self) -> H256 {
		self.commit.target_hash
	}

	fn target_number(&self) -> BlockNumber {
		self.commit.target_number
	}

	#[cfg(test)]
	fn new(
		set_id: SetId,
		round: u64,
		commit: Commit<Header>,
		votes_ancestries: Vec<Header>,
		candidate_sets: Vec<AuthorityList>,
	) -> Self {
		let precleaned = select_best_cached_clean_commit(
			set_id,
			round,
			&commit,
			&votes_ancestries,
			candidate_sets,
			super::test_helpers::ANCESTRY_LIMIT,
		)
		.expect("only cleanable commits enter the buffer");
		Self {
			set_id,
			round,
			commit,
			votes_ancestries,
			precleaned,
		}
	}
}

// A strict improvement preserves the runtime's priority order on equal vote counts.
fn most_precommits<T>(
	candidates: impl Iterator<Item = T>,
	count: impl Fn(&T) -> usize,
) -> Option<T> {
	candidates.reduce(|best, next| {
		if count(&next) > count(&best) {
			next
		} else {
			best
		}
	})
}

fn select_best_cached_clean_commit(
	set_id: SetId,
	round: u64,
	commit: &Commit<Header>,
	votes_ancestries: &[Header],
	candidate_sets: Vec<AuthorityList>,
	max_votes_ancestries: usize,
) -> Option<CachedCleanCommit> {
	let candidates = candidate_sets.into_iter().filter_map(|authorities| {
		let (cleaned, ancestries) = clean_justification_for_set(
			set_id,
			round,
			commit,
			votes_ancestries,
			&authorities,
			BlockNumber::MAX,
			max_votes_ancestries,
		)?;
		let max_precommit_number = cleaned
			.precommits
			.iter()
			.map(|s| s.precommit.target_number)
			.max()
			.unwrap_or(commit.target_number);
		Some(CachedCleanCommit {
			authorities,
			cleaned,
			ancestries,
			max_precommit_number,
			max_votes_ancestries,
		})
	});
	most_precommits(candidates, |c| c.cleaned.precommits.len())
}

type ResolvedCleanCommit<'a> = (Cow<'a, Commit<Header>>, Cow<'a, [Header]>);

fn resolve_clean_commit<'a>(
	entry: &'a PendingCommit,
	authorities: &AuthorityList,
	next_block: BlockNumber,
	max_votes_ancestries: usize,
) -> Option<ResolvedCleanCommit<'a>> {
	let cached = &entry.precleaned;
	if &cached.authorities == authorities
		&& cached.max_precommit_number < next_block
		&& cached.max_votes_ancestries == max_votes_ancestries
	{
		return Some((
			Cow::Borrowed(&cached.cleaned),
			Cow::Borrowed(&cached.ancestries),
		));
	}
	let (cleaned, ancestries) = clean_justification_for_set(
		entry.set_id,
		entry.round,
		&entry.commit,
		&entry.votes_ancestries,
		authorities,
		next_block,
		max_votes_ancestries,
	)?;
	Some((Cow::Owned(cleaned), Cow::Owned(ancestries)))
}

fn resolve_clean_commit_for_candidates<'a>(
	entry: &'a PendingCommit,
	candidate_sets: &[AuthorityList],
	next_block: BlockNumber,
	max_votes_ancestries: usize,
) -> Option<ResolvedCleanCommit<'a>> {
	let candidates = candidate_sets.iter().filter_map(|authorities| {
		resolve_clean_commit(entry, authorities, next_block, max_votes_ancestries)
	});
	most_precommits(candidates, |(commit, _)| commit.precommits.len())
}

fn to_prepared_commit(
	entry: &PendingCommit,
	cleaned: Cow<'_, Commit<Header>>,
	ancestries: Cow<'_, [Header]>,
	is_urgent: bool,
) -> PreparedCommitInherent {
	PreparedCommitInherent {
		set_id: entry.set_id,
		round: entry.round,
		commit: cleaned.into_owned().into(),
		votes_ancestries: ancestries.into_owned(),
		is_urgent,
	}
}

/// A parent-verified commit ready to compete with fraud proofs for the inherent slot.
pub(super) struct PreparedCommitInherent {
	/// Signing authority set.
	pub(super) set_id: SetId,
	/// GRANDPA round of the commit.
	pub(super) round: u64,
	/// Verified quorum for the target.
	pub(super) commit: GrandpaCommit<Header>,
	/// Headers required by the retained votes.
	pub(super) votes_ancestries: Vec<Header>,
	/// Whether the anchor takes priority over a fraud proof.
	pub(super) is_urgent: bool,
}

#[derive(Clone, Copy)]
struct ParentAnchorBounds {
	parent_number: BlockNumber,
	parent_last_anchored: BlockNumber,
	parent_anchored_set_id: SetId,
	hash_window: BlockNumber,
	max_votes_ancestries: usize,
}

trait CommitLookup {
	fn ancestor(&self, hash: H256) -> Result<bool, sp_blockchain::Error>;
	fn sets(&self, id: SetId, target: BlockNumber) -> Result<Vec<AuthorityList>, sp_blockchain::Error>;
	fn classify(
		&self,
		id: SetId,
		round: u64,
		commit: &Commit<Header>,
		headers: &[Header],
	) -> Result<CommitInherentStatus, sp_blockchain::Error>;
}

fn select_entries_inherent<'a>(
	entries: impl IntoIterator<Item = &'a PendingCommit>,
	bounds: ParentAnchorBounds,
	lookup: &impl CommitLookup,
) -> Evaluation<Option<PreparedCommitInherent>> {
	let next = bounds.parent_number.saturating_add(1);
	let mut selected = None;
	let mut incomplete = false;
	for entry in entries {
		let target = entry.target_number();
		if target <= bounds.parent_last_anchored || target >= next
			|| entry.set_id < bounds.parent_anchored_set_id
			|| next.saturating_sub(target) > bounds.hash_window
		{
			continue;
		}
		let sets = match lookup.ancestor(entry.target_hash()).and_then(|canonical| {
			if canonical { lookup.sets(entry.set_id, target) } else { Ok(Vec::new()) }
		}) {
			Ok(sets) => sets,
			Err(_) => {
				incomplete = true;
				continue;
			},
		};
		let Some((cleaned, headers)) = resolve_clean_commit_for_candidates(
			entry, &sets, next, bounds.max_votes_ancestries,
		) else {
			continue;
		};
		match lookup.classify(entry.set_id, entry.round, &cleaned, &headers) {
			Ok(CommitInherentStatus::Urgent) => {
				selected = Some(to_prepared_commit(entry, cleaned, headers, true));
				break;
			},
			Ok(CommitInherentStatus::Periodic) if selected.is_none() => {
				selected = Some(to_prepared_commit(entry, cleaned, headers, false));
			},
			Err(_) => incomplete = true,
			_ => {},
		}
	}
	if incomplete { Evaluation::Incomplete(selected) } else { Evaluation::Complete(selected) }
}

/// Bounded, priority-ordered justifications shared by the collector and author.
#[derive(Default)]
pub(super) struct StagedCommitBuffer {
	seq: u64,
	entries: Vec<Arc<PendingCommit>>,
}

impl StagedCommitBuffer {
	/// Generation of the entries visible to the author.
	pub(super) fn seq(&self) -> u64 {
		self.seq
	}

	fn highest_target(&self) -> BlockNumber {
		self.entries
			.iter()
			.map(|e| e.target_number())
			.max()
			.unwrap_or(0)
	}

	fn snapshot(&self) -> (u64, Vec<Arc<PendingCommit>>) {
		(self.seq, self.entries.clone())
	}

	fn record(&mut self, candidate: PendingCommit) {
		if candidate.target_number() == 0 || candidate.commit.precommits.is_empty() {
			return;
		}
		if let Some(existing) = self
			.entries
			.iter_mut()
			.find(|e| e.set_id == candidate.set_id && e.target_hash() == candidate.target_hash())
		{
			if candidate.round < existing.round || existing.as_ref() == &candidate {
				return;
			}
			*existing = Arc::new(candidate);
		} else {
			if self.entries.len() == STAGED_COMMIT_CAPACITY
				&& self.entries.last().is_some_and(|last| {
					(candidate.set_id, candidate.target_number(), candidate.round)
						<= (last.set_id, last.target_number(), last.round)
				})
			{
				return;
			}
			self.entries.push(Arc::new(candidate));
		}
		self.entries
			.sort_by_key(|e| std::cmp::Reverse((e.set_id, e.target_number(), e.round)));
		self.entries.truncate(STAGED_COMMIT_CAPACITY);
		self.seq = self.seq.wrapping_add(1);
	}

	fn retain(&mut self, keep: impl Fn(&PendingCommit) -> bool) {
		let before = self.entries.len();
		self.entries.retain(|entry| keep(entry));
		if self.entries.len() != before {
			self.seq = self.seq.wrapping_add(1);
		}
	}

	fn prune_finalized(
		&mut self,
		finalized_number: BlockNumber,
		fin_anchored: BlockNumber,
		fin_set_id: SetId,
		hash_window: BlockNumber,
	) {
		self.retain(|entry| {
			entry.target_number() > fin_anchored
				&& entry.set_id >= fin_set_id
				&& finalized_number.saturating_sub(entry.target_number()) < hash_window
		});
	}

	fn prune_discredited_local(&mut self, history: &AuthorityHistory) {
		self.retain(|entry| history.accepts(entry.set_id, entry.target_number()));
	}
}

impl CommitLookup for CommitContext<'_> {
	fn ancestor(&self, hash: H256) -> Result<bool, sp_blockchain::Error> {
		is_ancestor_of(self.client, hash, self.at)
	}

	fn sets(&self, id: SetId, target: BlockNumber) -> Result<Vec<AuthorityList>, sp_blockchain::Error> {
		Ok(self.authorities(id, target)?)
	}

	fn classify(
		&self,
		id: SetId,
		round: u64,
		commit: &Commit<Header>,
		headers: &[Header],
	) -> Result<CommitInherentStatus, sp_blockchain::Error> {
		Ok(self.client.runtime_api().classify_commit_inherent(
			self.at, self.at, id, round, commit.clone().into(), headers.to_vec(),
		)?)
	}
}

/// Local history and runtime parameters shared by all candidates at one block.
pub(super) struct CommitContext<'a> {
	client: &'a FullClient,
	at: H256,
	history: AuthorityHistory,
	status: QualityStatus<BlockNumber>,
	limits: ProtocolLimits<BlockNumber>,
}

impl<'a> CommitContext<'a> {
	/// Load the runtime view only after the quality API activation check.
	pub(super) fn load(
		client: &'a FullClient,
		shared: &SharedAuthoritySet<H256, BlockNumber>,
		at: H256,
	) -> Result<Self, sp_api::ApiError> {
		Ok(Self {
			client,
			at,
			history: AuthorityHistory::capture(shared),
			status: client.runtime_api().quality_status(at)?,
			limits: client.runtime_api().protocol_limits(at)?,
		})
	}

	/// Refresh the local view across a handoff without reloading parent state.
	pub(super) fn refresh_history(&mut self, shared: &SharedAuthoritySet<H256, BlockNumber>) -> SetId {
		self.history.refresh(shared.set_id(), || AuthorityHistory::capture(shared))
	}

	/// Runtime bounds at the exact parent used for commit selection.
	pub(super) fn limits(&self) -> &ProtocolLimits<BlockNumber> {
		&self.limits
	}

	fn authorities(
		&self,
		set_id: SetId,
		target: BlockNumber,
	) -> Result<Vec<AuthorityList>, sp_api::ApiError> {
		if !self
			.history
			.accepts_at(self.client, self.at, set_id, target)?
		{
			return Ok(Vec::new());
		}
		self.client
			.runtime_api()
			.grandpa_set_authorities(self.at, set_id, target)
	}

	fn build_pending_commit(
		&self,
		inner: sp_consensus_grandpa::GrandpaJustification<Header>,
	) -> Result<Option<PendingCommit>, sp_api::ApiError> {
		if inner.commit.precommits.is_empty() {
			return Ok(None);
		}
		let ids = self.history.candidate_set_ids(
			self.client,
			self.at,
			&self.status,
			inner.commit.target_hash,
		);
		let mut lookup_error = None;
		for set_id in ids {
			let sets = match self.authorities(set_id, inner.commit.target_number) {
				Ok(sets) => sets,
				Err(err) => {
					lookup_error = Some(err);
					continue;
				},
			};
			if let Some(precleaned) = select_best_cached_clean_commit(
				set_id,
				inner.round,
				&inner.commit,
				&inner.votes_ancestries,
				sets,
				self.limits.max_votes_ancestries as usize,
			) {
				return Ok(Some(PendingCommit {
					set_id,
					round: inner.round,
					commit: inner.commit,
					votes_ancestries: inner.votes_ancestries,
					precleaned,
				}));
			}
		}
		match lookup_error {
			Some(err) => Err(err),
			None => Ok(None),
		}
	}

	/// Verify outside the buffer lock and publish only cleanable justifications.
	pub(super) fn note_justification(
		&self,
		buffer: &Mutex<AuthoringState>,
		justification: sp_consensus_grandpa::GrandpaJustification<Header>,
	) -> Result<(), sp_blockchain::Error> {
		if let Some(candidate) = self.build_pending_commit(justification)? {
			lock_buffer(buffer)?.staged_commits.record(candidate);
		}
		Ok(())
	}

	/// Discard commits ruled out by local rollbacks or irreversibly anchored state.
	pub(super) fn prune_staged_commits(
		&self,
		buffer: &Mutex<AuthoringState>,
	) -> Result<(), sp_blockchain::Error> {
		lock_buffer(buffer)?.staged_commits.prune_discredited_local(&self.history);
		let info = self.client.info();
		let at = info.finalized_hash;
		if info.finalized_number > 0 && has_quality_api_with_parent(self.client, at)? {
			let api = self.client.runtime_api();
			let status = api.quality_status(at)?;
			let limits = api.protocol_limits(at)?;
			lock_buffer(buffer)?.staged_commits.prune_finalized(
				info.finalized_number,
				status.anchored_block,
				status.anchored_set_id,
				limits.block_hash_count,
			);
		}
		Ok(())
	}

	/// Recover the persisted best justification when finality outruns the buffer.
	pub(super) fn seed_best_justification(
		&self,
		buffer: &Mutex<AuthoringState>,
	) -> Result<(), sp_blockchain::Error> {
		let finalized = self.client.info().finalized_number;
		if finalized <= self.status.anchored_block
			|| finalized <= lock_buffer(buffer)?.staged_commits.highest_target()
		{
			return Ok(());
		}
		if let Some(just) =
			sc_consensus_grandpa::best_justification::<FullClient, Block>(self.client)?
			&& just.justification.commit.target_number > self.status.anchored_block
		{
			self.note_justification(buffer, just.justification)?;
		}
		Ok(())
	}

	/// Select for this parent only. The collector normally maintains the buffer.
	pub(super) fn prepare_commit_inherent_at(
		&self,
		buffer: &Mutex<AuthoringState>,
		parent_number: BlockNumber,
	) -> Result<(u64, Evaluation<Option<PreparedCommitInherent>>), sp_blockchain::Error> {
		let (mut seq, mut snapshot) = lock_buffer(buffer)?.staged_commits.snapshot();
		if snapshot.is_empty() {
			// The first proposal can race the collector's startup read.
			self.seed_best_justification(buffer)?;
			(seq, snapshot) = lock_buffer(buffer)?.staged_commits.snapshot();
		}
		let bounds = ParentAnchorBounds {
			parent_number,
			parent_last_anchored: self.status.anchored_block,
			parent_anchored_set_id: self.status.anchored_set_id,
			hash_window: self.limits.block_hash_count,
			max_votes_ancestries: self.limits.max_votes_ancestries as usize,
		};
		Ok((seq, select_entries_inherent(snapshot.iter().map(Arc::as_ref), bounds, self)))
	}
}

fn lock_buffer(
	buffer: &Mutex<AuthoringState>,
) -> Result<std::sync::MutexGuard<'_, AuthoringState>, sp_blockchain::Error> {
	buffer.lock().map_err(|_| sp_blockchain::Error::Backend("authoring lock poisoned".into()))
}

#[cfg(test)]
#[path = "tests/staged_commits.rs"]
mod tests;
