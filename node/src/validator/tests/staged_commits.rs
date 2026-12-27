use super::*;
use crate::validator::{
	commit_cleaner::{clean_justification_calls, reset_clean_justification_calls},
	test_helpers::{block_hash_window, sample_signed_precommit, ANCESTRY_LIMIT},
};
use sp_consensus_grandpa::AuthorityId;
use sp_core::{ed25519, Pair};
use sp_runtime::traits::Header as HeaderT;

fn sample_pending_commit(
	pair: &ed25519::Pair,
	authorities: &AuthorityList,
	set_id: SetId,
	round: u64,
	target_number: BlockNumber,
	tag: u8,
) -> PendingCommit {
	let target_hash = H256::repeat_byte(tag);
	let commit = Commit::<Header> {
		target_hash,
		target_number,
		precommits: vec![sample_signed_precommit(
			pair,
			set_id,
			round,
			target_number,
			target_hash,
		)],
	};
	PendingCommit::new(set_id, round, commit, Vec::new(), vec![authorities.clone()])
}

impl StagedCommitBuffer {
	pub(in crate::validator) fn stage_round(&mut self, round: u64) {
		let pair = sp_keyring::Ed25519Keyring::Alice.pair();
		let authorities = vec![(AuthorityId::from(pair.public()), 1)];
		self.record(sample_pending_commit(&pair, &authorities, 1, round, 20, 20));
	}
}

fn bounds(parent: BlockNumber) -> ParentAnchorBounds {
	ParentAnchorBounds {
		parent_number: parent,
		parent_last_anchored: 1,
		parent_anchored_set_id: 1,
		hash_window: block_hash_window(),
		max_votes_ancestries: ANCESTRY_LIMIT,
	}
}

#[derive(Clone, Copy)]
enum Failure {
	Route,
	Authorities,
	Classification,
}

struct Lookup {
	sets: Vec<AuthorityList>,
	orphan: Option<H256>,
	failure: Option<Failure>,
	urgent: Option<u64>,
}

impl Lookup {
	fn new(sets: Vec<AuthorityList>) -> Self {
		Self { sets, orphan: None, failure: None, urgent: None }
	}

	fn select(&self, entries: &[PendingCommit], parent: BlockNumber) -> Option<PreparedCommitInherent> {
		let Evaluation::Complete(result) = select_entries_inherent(entries, bounds(parent), self)
			else { panic!("unexpected backend failure") };
		result
	}
}

fn unavailable() -> sp_blockchain::Error {
	sp_blockchain::Error::Backend("unavailable".into())
}

impl CommitLookup for Lookup {
	fn ancestor(&self, hash: H256) -> Result<bool, sp_blockchain::Error> {
		if hash == H256::repeat_byte(21) && matches!(self.failure, Some(Failure::Route)) {
			return Err(unavailable());
		}
		Ok(self.orphan != Some(hash))
	}

	fn sets(&self, _: SetId, target: BlockNumber) -> Result<Vec<AuthorityList>, sp_blockchain::Error> {
		if target == 21 && matches!(self.failure, Some(Failure::Authorities)) {
			return Err(unavailable());
		}
		Ok(self.sets.clone())
	}

	fn classify(&self, _: SetId, round: u64, commit: &Commit<Header>, _: &[Header])
		-> Result<CommitInherentStatus, sp_blockchain::Error>
	{
		if commit.target_number == 21 && matches!(self.failure, Some(Failure::Classification)) {
			return Err(unavailable());
		}
		Ok(if self.urgent == Some(round) {
			CommitInherentStatus::Urgent
		} else {
			CommitInherentStatus::Periodic
		})
	}
}

fn two_entries() -> ([PendingCommit; 2], Lookup) {
	let pair = sp_keyring::Ed25519Keyring::Alice.pair();
	let set = vec![(AuthorityId::from(pair.public()), 1)];
	let entries = [21, 20].map(|n| sample_pending_commit(&pair, &set, 1, n, n as u32, n as u8));
	(entries, Lookup::new(vec![set]))
}

#[test]
fn first_periodic_commit_yields_only_to_an_urgent_candidate() {
	let (entries, mut lookup) = two_entries();
	assert_eq!(lookup.select(&entries, 21).unwrap().round, 21);
	lookup.urgent = Some(20);
	let selected = lookup.select(&entries, 21).unwrap();
	assert!(selected.is_urgent);
	assert_eq!(selected.round, 20);
}

#[test]
fn an_unreadable_candidate_does_not_hide_an_urgent_fallback_or_allow_memoization() {
	for error in [Failure::Route, Failure::Authorities, Failure::Classification] {
		let (entries, mut lookup) = two_entries();
		lookup.failure = Some(error);
		lookup.urgent = Some(20);
		let result = select_entries_inherent(&entries, bounds(21), &lookup);
		assert!(matches!(result, Evaluation::Incomplete(Some(c)) if c.round == 20));
	}
}

#[test]
fn a_noncanonical_candidate_can_return_after_a_reorg() {
	let (entries, mut lookup) = two_entries();
	lookup.orphan = Some(entries[0].target_hash());
	assert_eq!(lookup.select(&entries, 21).unwrap().round, 20);
	lookup.orphan = Some(entries[1].target_hash());
	assert_eq!(lookup.select(&entries, 21).unwrap().round, 21);
}

#[test]
fn parent_bounds_admit_only_retained_unanchored_targets_from_current_or_later_sets() {
	let pair = sp_keyring::Ed25519Keyring::Alice.pair();
	let set = vec![(AuthorityId::from(pair.public()), 1)];
	let lookup = Lookup::new(vec![set.clone()]);
	let window = block_hash_window();
	let parent = window * 2;
	let first = parent + 1 - window;
	for (target, anchored, id, allowed) in [
		(first - 1, 1, 1, false),
		(first, 1, 1, true),
		(parent, parent, 1, false),
		(parent, parent - 1, 1, true),
		(parent + 1, parent - 1, 1, false),
		(parent, parent - 1, 0, false),
	] {
		let mut limits = bounds(parent);
		limits.parent_last_anchored = anchored;
		let entry = sample_pending_commit(&pair, &set, id, 1, target, 1);
		let result = select_entries_inherent(&[entry], limits, &lookup);
		assert!(matches!(result, Evaluation::Complete(value) if value.is_some() == allowed));
	}
}

#[test]
fn finalized_pruning_keeps_the_first_unanchored_height_inside_the_hash_window() {
	let pair = sp_keyring::Ed25519Keyring::Alice.pair();
	let set = vec![(AuthorityId::from(pair.public()), 1)];
	let window = block_hash_window();
	let finalized = window * 2;
	let first = finalized - window + 1;
	for (target, anchored, id, keep) in [
		(first - 1, 1, 1, false),
		(first, 1, 1, true),
		(first, first, 1, false),
		(first, first - 1, 1, true),
		(first, first - 1, 0, false),
	] {
		let mut buffer = StagedCommitBuffer::default();
		buffer.record(sample_pending_commit(&pair, &set, id, 1, target, 1));
		buffer.prune_finalized(finalized, anchored, 1, window);
		assert_eq!(buffer.entries.len(), usize::from(keep));
	}
}

fn candidate(sets: &[Vec<usize>]) -> (PendingCommit, Lookup) {
	use sp_keyring::Ed25519Keyring::*;
	let signers = [Alice, Bob, Charlie, Dave, Eve].map(|k| k.pair());
	let target_hash = H256::repeat_byte(20);
	let commit = Commit::<Header> {
		target_hash,
		target_number: 20,
		precommits: signers[..4].iter()
			.map(|p| sample_signed_precommit(p, 1, 1, 20, target_hash)).collect(),
	};
	let lists: Vec<AuthorityList> = sets.iter().map(|indices| {
		indices.iter().map(|i| (AuthorityId::from(signers[*i].public()), 1)).collect()
	}).collect();
	(PendingCommit::new(1, 1, commit, vec![], lists.clone()), Lookup::new(lists))
}

#[test]
fn candidate_sets_prefer_the_largest_valid_vote_count_at_staging_and_selection() {
	let (pending, lookup) = candidate(&[vec![0, 4], vec![0, 1, 2], vec![0, 1, 2, 3, 4]]);
	assert_eq!(pending.precleaned.authorities, lookup.sets[2]);
	reset_clean_justification_calls();
	assert_eq!(lookup.select(&[pending], 20).unwrap().commit.precommits.len(), 4);
	assert_eq!(clean_justification_calls(), 2);
}

#[test]
fn candidate_ties_follow_runtime_priority_even_after_the_order_changes() {
	let (pending, mut lookup) = candidate(&[vec![0, 1, 2], vec![0, 1, 3]]);
	assert_eq!(pending.precleaned.authorities, lookup.sets[0]);
	lookup.sets.reverse();
	let selected = lookup.select(&[pending], 20).unwrap();
	assert_eq!(selected.commit.precommits.len(), 3);
	assert!(selected.commit.precommits.iter().any(|pc| pc.id == lookup.sets[0][2].0));
}

#[test]
fn discredited_sets_cannot_reuse_a_cached_commit() {
	let (pending, _) = candidate(&[vec![0, 1, 2]]);
	reset_clean_justification_calls();
	assert!(Lookup::new(vec![]).select(&[pending], 20).is_none());
	assert_eq!(clean_justification_calls(), 0);
}

#[test]
fn parent_authority_changes_invalidate_precleaned_votes() {
	let (pending, lookup) = candidate(&[vec![0, 1, 2, 3]]);
	let changed = Lookup::new(vec![lookup.sets[0][..3].to_vec()]);
	reset_clean_justification_calls();
	assert_eq!(changed.select(&[pending], 20).unwrap().commit.precommits.len(), 3);
	assert_eq!(clean_justification_calls(), 1);
}

#[test]
fn only_proposals_above_the_highest_precommit_reuse_the_cached_commit() {
	let (mut pending, lookup) = candidate(&[vec![0, 1, 2, 3]]);
	let tip = Header::new(21, H256::zero(), H256::zero(), pending.target_hash(), Default::default());
	pending.commit.precommits[3] = sample_signed_precommit(
		&sp_keyring::Ed25519Keyring::Dave.pair(), 1, 1, 21, tip.hash(),
	);
	let staged = PendingCommit::new(1, 1, pending.commit, vec![tip], lookup.sets.clone());
	for (parent, calls, votes, headers) in [(20, 1, 3, 0), (21, 0, 4, 1)] {
		reset_clean_justification_calls();
		let picked = lookup.select(std::slice::from_ref(&staged), parent).unwrap();
		assert_eq!(clean_justification_calls(), calls);
		assert_eq!(picked.commit.precommits.len(), votes);
		assert_eq!(picked.votes_ancestries.len(), headers);
	}
}

#[test]
fn replay_of_a_visible_commit_keeps_the_snapshot_generation() {
	let mut buffer = StagedCommitBuffer::default();
	buffer.stage_round(1);
	let (seq, snapshot) = buffer.snapshot();
	buffer.stage_round(1);
	assert_eq!(buffer.seq(), seq);
	assert!(Arc::ptr_eq(&snapshot[0], &buffer.entries[0]));
}

fn full_staged_buffer() -> (StagedCommitBuffer, ed25519::Pair, AuthorityList) {
	let p1 = ed25519::Pair::from_seed(&[131u8; 32]);
	let p2 = ed25519::Pair::from_seed(&[132u8; 32]);
	let authorities = vec![
		(AuthorityId::from(p1.public()), 70),
		(AuthorityId::from(p2.public()), 30),
	];

	let mut buffer = StagedCommitBuffer::default();
	assert!(buffer.entries.is_empty());
	assert_eq!(buffer.seq(), 0);

	assert_eq!(buffer.highest_target(), 0);
	let initial_entries = [
		(1u64, 1u64, 15u32, 0x11u8),
		(1, 1, 20, 0x12),
		(1, 1, 30, 0x13),
		(1, 1, 40, 0x14),
		(1, 3, 50, 0x16),
		(1, 8, 50, 0x15),
		(1, 5, 90, 0x19),
		(2, 1, 10, 0x21),
	];
	assert_eq!(initial_entries.len(), STAGED_COMMIT_CAPACITY);
	for (set_id, round, target_number, tag) in initial_entries {
		buffer.record(sample_pending_commit(
			&p1,
			&authorities,
			set_id,
			round,
			target_number,
			tag,
		));
	}
	(buffer, p1, authorities)
}

#[test]
fn staged_buffer_evicts_the_lowest_priority_entry_at_capacity() {
	let (mut buffer, p1, authorities) = full_staged_buffer();
	assert!(!buffer.entries.is_empty());
	assert_eq!(buffer.entries.len(), STAGED_COMMIT_CAPACITY);
	assert_eq!(buffer.seq(), STAGED_COMMIT_CAPACITY as u64);
	assert_eq!(buffer.highest_target(), 90);
	let order: Vec<(SetId, BlockNumber, u64)> = buffer
		.entries
		.iter()
		.map(|e| (e.set_id, e.target_number(), e.round))
		.collect();
	assert_eq!(
		order,
		vec![
			(2, 10, 1),
			(1, 90, 5),
			(1, 50, 8),
			(1, 50, 3),
			(1, 40, 1),
			(1, 30, 1),
			(1, 20, 1),
			(1, 15, 1),
		],
	);

	buffer.record(sample_pending_commit(&p1, &authorities, 1, 2, 25, 0x25));
	assert_eq!(buffer.entries.len(), STAGED_COMMIT_CAPACITY);
	assert_eq!(buffer.seq(), STAGED_COMMIT_CAPACITY as u64 + 1);
	assert!(buffer
		.entries
		.iter()
		.all(|e| !(e.set_id == 1 && e.target_number() == 15)));
	assert!(buffer
		.entries
		.iter()
		.any(|e| e.set_id == 1 && e.target_number() == 25 && e.round == 2));
}

#[test]
fn an_immediately_truncated_candidate_does_not_advance_the_generation() {
	let (mut buffer, pair, authorities) = full_staged_buffer();
	let (seq, snapshot) = buffer.snapshot();
	let last = snapshot.last().unwrap();
	buffer.record(sample_pending_commit(
		&pair, &authorities, last.set_id, last.round, last.target_number() - 1, 0x99,
	));
	assert_eq!(buffer.seq(), seq);
	assert_eq!(buffer.entries.len(), snapshot.len());
	assert!(buffer.entries.iter().zip(snapshot).all(|(a, b)| Arc::ptr_eq(a, &b)));
}

#[test]
fn staged_buffer_replaces_only_equal_or_newer_rounds() {
	let (mut buffer, p1, authorities) = full_staged_buffer();
	let p2 = ed25519::Pair::from_seed(&[132u8; 32]);
	let seq_before_dedup = buffer.seq();
	buffer.record(sample_pending_commit(&p1, &authorities, 1, 7, 50, 0x15));
	assert_eq!(buffer.seq(), seq_before_dedup);
	let dup_target = H256::repeat_byte(0x15);
	let kept_lower = buffer
		.entries
		.iter()
		.find(|e| e.set_id == 1 && e.target_hash() == dup_target)
		.unwrap();
	assert_eq!(kept_lower.round, 8);
	assert_eq!(kept_lower.commit.precommits.len(), 1);

	let same_round_commit = Commit::<Header> {
		target_hash: dup_target,
		target_number: 50,
		precommits: vec![
			sample_signed_precommit(&p1, 1, 8, 50, dup_target),
			sample_signed_precommit(&p2, 1, 8, 50, dup_target),
		],
	};
	buffer.record(PendingCommit::new(
		1,
		8,
		same_round_commit,
		Vec::new(),
		vec![authorities.clone()],
	));
	assert_eq!(buffer.entries.len(), STAGED_COMMIT_CAPACITY);
	assert_eq!(buffer.seq(), seq_before_dedup + 1);
	let replaced_equal = buffer
		.entries
		.iter()
		.find(|e| e.set_id == 1 && e.target_hash() == dup_target)
		.unwrap();
	assert_eq!(replaced_equal.round, 8);
	assert_eq!(replaced_equal.commit.precommits.len(), 2);
}

#[test]
fn staged_buffer_reorders_the_lower_fork_after_a_round_upgrade() {
	let (mut buffer, p1, authorities) = full_staged_buffer();
	let before = buffer.seq();
	let fork = H256::repeat_byte(0x16);
	assert_eq!(buffer.entries[3].target_hash(), fork);
	buffer.record(sample_pending_commit(&p1, &authorities, 1, 10, 50, 0x16));
	let (seq, entries) = buffer.snapshot();
	assert_eq!(seq, before + 1);
	for view in [&buffer.entries, &entries] {
		assert_eq!(view[2].target_hash(), fork);
		assert_eq!(view[3].target_hash(), H256::repeat_byte(0x15));
		assert_eq!(
			view.iter()
				.map(|e| (e.set_id, e.target_number(), e.round))
				.collect::<Vec<_>>(),
			[
				(2, 10, 1),
				(1, 90, 5),
				(1, 50, 10),
				(1, 50, 8),
				(1, 40, 1),
				(1, 30, 1),
				(1, 20, 1),
				(1, 15, 1)
			]
		);
	}
}

#[test]
fn discredited_sets_prune_only_beyond_their_rollback_heights() {
	let p1 = sp_keyring::Ed25519Keyring::Alice.pair();
	let authorities = vec![(AuthorityId::from(p1.public()), 1)];
	let mut prune_buf = StagedCommitBuffer::default();
	let mut prune_none_buf = StagedCommitBuffer::default();
	for (set_id, target_number, tag) in [
		(0u64, 10u32, 0x30u8),
		(0, 11, 0x31),
		(1, 10, 0x32),
		(1, 11, 0x33),
		(2, 25, 0x34),
		(3, 30, 0x35),
	] {
		let entry = sample_pending_commit(&p1, &authorities, set_id, 1, target_number, tag);
		prune_buf.record(entry.clone());
		prune_none_buf.record(entry);
	}

	let changes = sc_consensus_grandpa::AuthoritySetChanges::from(vec![(0, 18), (1, 10)]);
	prune_buf.prune_discredited_local(&AuthorityHistory::from_changes(2, &changes));
	let kept_after_rollback: Vec<(SetId, BlockNumber)> = prune_buf
		.entries
		.iter()
		.map(|e| (e.set_id, e.target_number()))
		.collect();
	assert_eq!(kept_after_rollback, vec![(2, 25), (1, 10), (0, 10)]);

	let empty = sc_consensus_grandpa::AuthoritySetChanges::from(Vec::new());
	prune_none_buf.prune_discredited_local(&AuthorityHistory::from_changes(2, &empty));
	let kept_without_changes: Vec<(SetId, BlockNumber)> = prune_none_buf
		.entries
		.iter()
		.map(|e| (e.set_id, e.target_number()))
		.collect();
	assert_eq!(
		kept_without_changes,
		vec![(2, 25), (1, 11), (1, 10), (0, 11), (0, 10)],
	);
}

#[test]
fn changing_the_parent_ancestry_budget_rechecks_the_raw_votes() {
	let alice = sp_keyring::Ed25519Keyring::Alice.pair();
	let bob = sp_keyring::Ed25519Keyring::Bob.pair();
	let authorities = vec![
		(AuthorityId::from(alice.public()), 3),
		(AuthorityId::from(bob.public()), 1),
	];
	let target_hash = H256::repeat_byte(20);
	let header = Header::new(
		21,
		H256::zero(),
		H256::repeat_byte(21),
		target_hash,
		Default::default(),
	);
	let commit = Commit::<Header> {
		target_hash,
		target_number: 20,
		precommits: vec![
			sample_signed_precommit(&alice, 2, 7, 20, target_hash),
			sample_signed_precommit(&bob, 2, 7, 21, header.hash()),
		],
	};
	for (staging_limit, parent_limit, expected_votes) in [(0, 1, 2), (1, 0, 1)] {
		let votes_ancestries = vec![header.clone()];
		let precleaned = select_best_cached_clean_commit(
			2,
			7,
			&commit,
			&votes_ancestries,
			vec![authorities.clone()],
			staging_limit,
		)
		.unwrap();
		assert_eq!(precleaned.ancestries.len(), staging_limit);
		let pending = PendingCommit {
			set_id: 2,
			round: 7,
			commit: commit.clone(),
			votes_ancestries,
			precleaned,
		};
		let (cleaned, headers) =
			resolve_clean_commit(&pending, &authorities, 22, parent_limit).unwrap();
		assert_eq!(cleaned.precommits.len(), expected_votes);
		assert_eq!(headers.len(), parent_limit);
	}
}

#[test]
fn pruning_invalidates_snapshots_only_when_the_buffer_changes() {
	let alice = sp_keyring::Ed25519Keyring::Alice.pair();
	let authorities = vec![(AuthorityId::from(alice.public()), 1)];
	let mut buffer = StagedCommitBuffer::default();
	buffer.record(sample_pending_commit(&alice, &authorities, 1, 3, 20, 20));
	let (seq, snapshot) = buffer.snapshot();
	assert!(Arc::ptr_eq(&snapshot[0], &buffer.entries[0]));
	buffer.prune_finalized(21, 19, 1, block_hash_window());
	assert_eq!(buffer.seq(), seq);
	buffer.prune_finalized(21, 20, 1, block_hash_window());
	assert_ne!(buffer.seq(), seq);
	assert!(buffer.entries.is_empty());
	assert_eq!(snapshot[0].target_number(), 20);
}
