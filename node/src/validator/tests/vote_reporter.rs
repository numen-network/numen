use super::*;
use crate::validator::test_helpers::MockTreeBackend;
use futures::{channel::mpsc::unbounded, poll, stream};
use sp_consensus_grandpa::{localized_payload, SignedMessage};
use sp_core::{ed25519, Pair};
use std::cell::{Cell, RefCell};

fn sample_pending_precommit(
	pair: &ed25519::Pair,
	set_id: SetId,
	round: u64,
	target_number: BlockNumber,
	target_hash: H256,
) -> PendingPrecommit {
	let precommit = Precommit::<Header> { target_hash, target_number };
	let msg = Message::<Header>::Precommit(precommit.clone());
	let payload = localized_payload(round, set_id, &msg);
	let signature = AuthoritySignature::from(pair.sign(&payload));
	PendingPrecommit {
		set_id,
		round,
		precommit,
		signature,
		id: AuthorityId::from(pair.public()),
	}
}

fn sample_prevote(
	pair: &ed25519::Pair,
	set_id: SetId,
	round: u64,
	target_number: BlockNumber,
	target_hash: H256,
) -> PendingPrevote {
	let prevote = Prevote::<Header> { target_hash, target_number };
	let msg = Message::<Header>::Prevote(prevote.clone());
	let payload = localized_payload(round, set_id, &msg);
	let signature = AuthoritySignature::from(pair.sign(&payload));
	PendingPrevote {
		set_id,
		round,
		prevote,
		signature,
		id: AuthorityId::from(pair.public()),
	}
}

fn stall_history() -> LocalPrevoteHistory {
	let pair = ed25519::Pair::generate().0;
	let mut history = LocalPrevoteHistory::default();
	history.record(sample_prevote(&pair, 3, 0, 99, H256::repeat_byte(99)));
	history.record(sample_prevote(&pair, 2, 13, 98, H256::repeat_byte(98)));
	history
}

#[test]
fn stall_selection_stops_at_the_newest_eligible_vote() {
	let history = stall_history();
	let selected = history.select_for_stall(|vote| {
		assert_eq!((vote.set_id, vote.round), (3, 0));
		Ok::<_, ()>(StallPrevoteEligibility::Eligible)
	});
	assert_eq!(selected, StallSelection::Submit(&history.entries[0]));
}

#[test]
fn stall_selection_can_fall_back_to_an_eligible_previous_set() {
	use StallPrevoteEligibility::*;
	let history = stall_history();
	let selected = history
		.select_for_stall(|vote| Ok::<_, ()>(if vote.set_id == 3 { NotYet } else { Eligible }));
	assert_eq!(selected, StallSelection::Submit(&history.entries[1]));
}

#[test]
fn recorded_older_prevote_cannot_suppress_a_prompt_retry() {
	use StallPrevoteEligibility::*;
	let history = stall_history();
	for newest in [Ok(InCooldown { remaining: 1 }), Ok(NotYet), Err(())] {
		let result = history.select_for_stall(|vote| {
			if vote.set_id == 3 {
				newest
			} else {
				Ok(NotNewer)
			}
		});
		assert_eq!(result, StallSelection::RetryNextBlock);
	}
}

#[test]
fn stall_selection_throttles_only_exhausted_history() {
	use StallPrevoteEligibility::*;
	let mut history = LocalPrevoteHistory::default();
	let classify = |vote: &PendingPrevote| {
		Ok::<_, ()>(if vote.set_id == 3 {
			NotNewer
		} else {
			Ineligible
		})
	};
	assert_eq!(history.select_for_stall(classify), StallSelection::Throttle);
	history = stall_history();
	assert_eq!(history.select_for_stall(classify), StallSelection::Throttle);
}

#[test]
fn prevote_history_deduplicates_rounds_and_retains_newest_within_capacity() {
	const EXTRA: u64 = 4;
	let pair = ed25519::Pair::from_seed(&[11u8; 32]);
	let mut history = LocalPrevoteHistory::default();

	for round in 1..=(LOCAL_PREVOTE_HISTORY_CAPACITY as u64 + EXTRA) {
		let hash = H256::repeat_byte(round as u8);
		history.record(sample_prevote(&pair, 2, round, round as u32 + 100, hash));
		history.record(sample_prevote(&pair, 2, round, round as u32 + 100, hash));
	}

	assert_eq!(history.entries.len(), LOCAL_PREVOTE_HISTORY_CAPACITY);
	assert_eq!(
		history.entries.first().unwrap().round,
		LOCAL_PREVOTE_HISTORY_CAPACITY as u64 + EXTRA,
	);
	assert_eq!(history.entries.last().unwrap().round, EXTRA + 1);

	let target_round = EXTRA + 2;
	let base_height = target_round as u32 + 100;
	let base_hash = H256::repeat_byte(target_round as u8);
	let lower_hash = H256::repeat_byte(0xF0);
	let same_height_hash = H256::repeat_byte(0xF2);
	let higher_hash = H256::repeat_byte(0xF1);

	history.record(sample_prevote(&pair, 2, target_round, base_height - 1, lower_hash));
	let kept = history.entries.iter().find(|e| e.round == target_round).unwrap();
	assert_eq!(kept.prevote.target_number, base_height);
	assert_eq!(
		kept.prevote,
		Prevote::<Header> {
			target_hash: base_hash,
			target_number: base_height,
		},
	);

	history.record(sample_prevote(&pair, 2, target_round, base_height, same_height_hash));
	let same_height_replaced = history.entries.iter().find(|e| e.round == target_round).unwrap();
	assert_eq!(
		same_height_replaced.prevote,
		Prevote::<Header> {
			target_hash: same_height_hash,
			target_number: base_height,
		},
	);

	history.record(sample_prevote(&pair, 2, target_round, base_height + 1, higher_hash));
	let replaced = history.entries.iter().find(|e| e.round == target_round).unwrap();
	assert_eq!(replaced.prevote.target_number, base_height + 1);
	assert_eq!(
		replaced.prevote,
		Prevote::<Header> {
			target_hash: higher_hash,
			target_number: base_height + 1,
		},
	);
	assert_eq!(history.entries.len(), LOCAL_PREVOTE_HISTORY_CAPACITY);

	history.record(sample_prevote(&pair, 3, 0, 10, H256::repeat_byte(0xF3)));
	assert_eq!(history.entries.len(), LOCAL_PREVOTE_HISTORY_CAPACITY);
	assert_eq!((history.entries[0].set_id, history.entries[0].round), (3, 0));
	assert_eq!(history.entries.last().unwrap().round, EXTRA + 2);

	history.record(sample_prevote(&pair, 1, 999, 999, H256::repeat_byte(0xF4)));
	assert_eq!(history.entries.len(), LOCAL_PREVOTE_HISTORY_CAPACITY);
	assert!(history.entries.iter().all(|e| e.set_id != 1));
}

#[test]
fn should_replace_pending_precommit_prefers_canonical_over_higher_orphan() {
	let rank = |set_id, round, target_number, is_canonical| PendingPrecommitRank {
		set_id,
		round,
		target_number,
		is_canonical,
	};
	assert!(!should_replace_pending_precommit(rank(1, 5, 10, true), rank(9, 99, 999, false)));
	assert!(should_replace_pending_precommit(rank(9, 99, 999, false), rank(1, 1, 10, true)));
	for is_canonical in [true, false] {
		assert!(should_replace_pending_precommit(
			rank(2, 99, 99, is_canonical),
			rank(3, 0, 1, is_canonical),
		));
		assert!(!should_replace_pending_precommit(
			rank(3, 0, 1, is_canonical),
			rank(2, 99, 99, is_canonical),
		));
		assert!(!should_replace_pending_precommit(
			rank(2, 5, 10, is_canonical),
			rank(2, 4, 99, is_canonical),
		));
		assert!(should_replace_pending_precommit(
			rank(2, 5, 10, is_canonical),
			rank(2, 6, 1, is_canonical),
		));
		assert!(!should_replace_pending_precommit(
			rank(2, 5, 10, is_canonical),
			rank(2, 5, 9, is_canonical),
		));
		assert!(should_replace_pending_precommit(
			rank(2, 5, 10, is_canonical),
			rank(2, 5, 10, is_canonical),
		));
		assert!(should_replace_pending_precommit(
			rank(2, 5, 10, is_canonical),
			rank(2, 5, 11, is_canonical),
		));
	}
}

#[test]
fn branch_retry_throttle_unblocks_equal_and_higher_reorgs_while_throttling_descendants() {
	let mut tree = MockTreeBackend::default();
	let base_num: BlockNumber = 56;
	let mut trunk = tree.insert(0, H256::zero(), 0);
	for n in 1..base_num {
		trunk = tree.insert(n, trunk, 0x10);
	}
	let h_parent = trunk;

	let mut branch_a = Vec::new();
	let mut parent_a = h_parent;
	for offset in 0..=RETRY_INTERVAL_BLOCKS {
		parent_a = tree.insert(base_num + offset, parent_a, 0xA0u8.wrapping_add(offset as u8));
		branch_a.push(parent_a);
	}

	let mut branch_b = Vec::new();
	let mut parent_b = h_parent;
	for offset in 0..RETRY_INTERVAL_BLOCKS {
		parent_b = tree.insert(base_num + offset, parent_b, 0xB0u8.wrapping_add(offset as u8));
		branch_b.push(parent_b);
	}

	let stamp_base = Some(RetryStamp {
		session_index: 4,
		block_number: base_num,
		block_hash: branch_a[0],
	});
	assert!(!is_branch_retry_throttled(&tree, None, 4, base_num, branch_a[0]));
	assert!(!is_branch_retry_throttled(&tree, stamp_base, 4, base_num - 1, h_parent));
	for offset in 0..RETRY_INTERVAL_BLOCKS {
		assert!(is_branch_retry_throttled(
			&tree,
			stamp_base,
			4,
			base_num + offset,
			branch_a[offset as usize],
		));
	}
	assert!(!is_branch_retry_throttled(
		&tree,
		stamp_base,
		4,
		base_num + RETRY_INTERVAL_BLOCKS,
		branch_a[RETRY_INTERVAL_BLOCKS as usize],
	));
	assert!(!is_branch_retry_throttled(&tree, stamp_base, 5, base_num + 1, branch_a[1]));

	for offset in 0..RETRY_INTERVAL_BLOCKS {
		assert!(!is_branch_retry_throttled(
			&tree,
			stamp_base,
			4,
			base_num + offset,
			branch_b[offset as usize],
		));
	}
}

#[test]
fn only_unactionable_submissions_discard_the_pending_vote() {
	let pair = ed25519::Pair::generate().0;
	let mut tree = MockTreeBackend::default();
	let hash = tree.insert(1, H256::zero(), 1);
	let stamp = RetryStamp { session_index: 1, block_number: 1, block_hash: hash };
	for (outcome, keep, expected_stamp) in [
		(PoolSubmitOutcome::Accepted, true, Some(stamp)),
		(PoolSubmitOutcome::Retryable, true, None),
		(PoolSubmitOutcome::Unactionable, false, Some(stamp)),
		(PoolSubmitOutcome::Terminal, true, Some(stamp)),
	] {
		let mut state = ReporterState::default();
		state.retain_best_precommit(&tree, sample_pending_precommit(&pair, 1, 1, 1, hash));
		state.record_vote_attempt(stamp, outcome);
		assert_eq!(state.pending_precommit.is_some(), keep);
		assert_eq!(state.last_vote_attempt, expected_stamp);
	}
}

#[test]
fn terminal_precommit_attempt_throttles_its_head_but_allows_a_sibling_retry() {
	let pair = ed25519::Pair::generate().0;
	let mut tree = MockTreeBackend::default();
	let genesis = tree.insert(0, H256::zero(), 0);
	let target = tree.insert(1, genesis, 1);
	let best = tree.insert(2, target, 1);
	let head = RetryStamp { session_index: 0, block_number: 2, block_hash: best };
	let mut state = ReporterState::default();
	let vote = sample_pending_precommit(&pair, 1, 1, 1, target);
	state.retain_best_precommit(&tree, vote.clone());
	state.record_vote_attempt(head, PoolSubmitOutcome::Terminal);
	assert_eq!(state.pending_precommit.as_ref(), Some(&vote));
	let preflight = |tree: &MockTreeBackend, head| {
		evaluate_precommit_preflight(
			tree, &tree.info(), head, 0, state.last_vote_attempt,
			state.pending_precommit.as_ref().unwrap(),
			|| precommit_transition(Some(GrandpaVoteEligibility::Eligible), || unreachable!()),
		)
	};
	assert_eq!(preflight(&tree, head), PrecommitPreflight::Keep);
	let sibling = RetryStamp { block_hash: tree.insert(2, target, 2), ..head };
	assert_eq!(preflight(&tree, sibling), PrecommitPreflight::Submit);
}

#[test]
fn an_unknown_route_cannot_discredit_a_finalized_height_vote() {
	use PrecommitPreflight::*;
	assert_eq!(precommit_lineage(Ok(false), 2, 1), Some(Keep));
	assert_eq!(precommit_lineage(Ok(false), 2, 2), Some(Clear));
	assert_eq!(precommit_lineage(Ok(true), 2, 2), None);
	let error = sp_blockchain::Error::Backend("route unavailable".into());
	assert_eq!(precommit_lineage(Err(error), 2, 2), Some(Keep));
}

#[test]
fn an_unreadable_pending_vote_yields_only_to_an_equal_or_higher_canonical_rank() {
	let pair = ed25519::Pair::generate().0;
	let mut tree = MockTreeBackend::default();
	let genesis = tree.insert(0, H256::zero(), 0);
	let parent = tree.insert(1, genesis, 1);
	let old = tree.insert(2, parent, 2);
	let pending = sample_pending_precommit(&pair, 2, 2, 2, old);
	let stamp = RetryStamp { session_index: 1, block_number: 2, block_hash: old };
	let orphan = tree.insert(2, parent, 3);
	let sibling = tree.insert(2, parent, 4);
	let best = tree.insert(3, sibling, 5);
	tree.headers.remove(&old);
	assert!(is_ancestor_of(&tree, old, best).is_err());
	assert!(is_branch_retry_throttled(&tree, Some(stamp), 1, 3, best));

	for (set, round, number, hash, replace) in [
		(1, 3, 3, best, false),
		(2, 1, 3, best, false),
		(2, 2, 1, parent, false),
		(2, 2, 2, sibling, true),
		(2, 2, 3, best, true),
		(2, 3, 2, sibling, true),
		(3, 1, 3, best, true),
		(2, 3, 2, orphan, false),
		(2, 3, 2, old, false),
	] {
		let mut state = ReporterState::default();
		state.retain_best_precommit(&tree, pending.clone());
		state.record_vote_attempt(stamp, PoolSubmitOutcome::Accepted);
		let candidate = sample_pending_precommit(&pair, set, round, number, hash);
		state.retain_best_precommit(&tree, candidate.clone());
		assert_eq!(state.pending_precommit.as_ref(), Some(if replace { &candidate } else { &pending }));
		assert_eq!(state.last_vote_attempt, (!replace).then_some(stamp));
	}
}

#[test]
fn unreadable_precommits_expire_at_the_first_block_of_the_next_session() {
	let pair = ed25519::Pair::generate().0;
	let mut tree = MockTreeBackend::default();
	let old = tree.insert(1, H256::zero(), 1);
	let best = tree.insert(2, old, 2);
	tree.headers.remove(&old);
	let vote = sample_pending_precommit(&pair, 1, 1, 1, old);
	let mut tip = best;
	for number in 2..=4 {
		if number > 2 {
			tip = tree.insert(number, tip, 3);
		}
		assert!(is_ancestor_of(&tree, old, tip).is_err());
		let head = RetryStamp { session_index: 2, block_number: number, block_hash: tip };
		for (start, expected) in [(1, PrecommitPreflight::Keep), (2, PrecommitPreflight::Clear)] {
			let decision = evaluate_precommit_preflight(
				&tree, &tree.info(), head, start, None, &vote,
				|| panic!("unreadable vote must not reach classification"),
			);
			assert_eq!(decision, expected);
		}
	}
}

#[test]
fn only_a_distinct_canonical_replacement_resets_the_precommit_throttle() {
	let pair = ed25519::Pair::generate().0;
	let mut tree = MockTreeBackend::default();
	let genesis = tree.insert(0, H256::zero(), 0);
	let a = tree.insert(1, genesis, 1);
	let b = tree.insert(1, genesis, 2);
	let best = tree.insert(2, b, 3);
	tree.set_best(best, 2);
	let mut state = ReporterState::default();
	let orphan = sample_pending_precommit(&pair, 1, 6, 1, a);
	let canonical = sample_pending_precommit(&pair, 1, 5, 1, b);
	let newer = sample_pending_precommit(&pair, 1, 7, 2, best);

	let stamp = RetryStamp { session_index: 1, block_number: 2, block_hash: best };
	for (candidate, expected, retained) in [
		(&orphan, Some(stamp), &orphan),
		(&canonical, None, &canonical),
		(&canonical, Some(stamp), &canonical),
		(&orphan, Some(stamp), &canonical),
		(&newer, None, &newer),
		(&canonical, Some(stamp), &newer),
	] {
		state.record_vote_attempt(stamp, PoolSubmitOutcome::Accepted);
		state.retain_best_precommit(&tree, candidate.clone());
		assert_eq!(state.last_vote_attempt, expected);
		assert_eq!(state.pending_precommit.as_ref(), Some(retained));
	}
}

#[test]
fn only_finalized_credit_in_the_same_session_clears_an_already_voted_precommit() {
	use GrandpaVoteEligibility::*;
	let credit = AlreadyVoted { session_index: 7 };
	for finalized in [
		None,
		Some(AlreadyVoted { session_index: 6 }),
		Some(Eligible),
		Some(NotYet),
		Some(Ineligible),
	] {
		assert_eq!(
			precommit_transition(Some(credit), || finalized),
			PrecommitPreflight::Throttle
		);
	}
	assert_eq!(
		precommit_transition(Some(credit), || Some(credit)),
		PrecommitPreflight::Clear,
	);
}

#[test]
fn uncredited_precommits_do_not_require_finalized_state() {
	use GrandpaVoteEligibility::*;
	use PrecommitPreflight::*;
	for (best, expected) in [
		(Some(Eligible), Submit),
		(Some(Ineligible), Clear),
		(Some(NotYet), Keep),
		(None, Keep),
	] {
		assert_eq!(
			precommit_transition(best, || panic!("unexpected finalized read")),
			expected
		);
	}
}

#[test]
fn precommit_height_preflight_enforces_pending_ahead_and_ready_boundaries() {
	let best: BlockNumber = 100;
	assert_eq!(precommit_height_preflight(best - 1, best), None);
	assert_eq!(precommit_height_preflight(best, best), None);
	assert_eq!(
		precommit_height_preflight(best + 1, best),
		Some(PrecommitPreflight::Keep),
	);
	assert_eq!(
		precommit_height_preflight(best + MAX_PENDING_AHEAD_BLOCKS - 1, best),
		Some(PrecommitPreflight::Keep),
	);
	assert_eq!(
		precommit_height_preflight(best + MAX_PENDING_AHEAD_BLOCKS, best),
		Some(PrecommitPreflight::Keep),
	);
	assert_eq!(
		precommit_height_preflight(best + MAX_PENDING_AHEAD_BLOCKS + 1, best),
		Some(PrecommitPreflight::Clear),
	);
	assert_eq!(precommit_height_preflight(BlockNumber::MAX, BlockNumber::MAX), None);
}

#[test]
fn canonical_tip_precommit_reaches_classification_for_the_next_block() {
	let pair = ed25519::Pair::generate().0;
	let mut tree = MockTreeBackend::default();
	let genesis = tree.insert(0, H256::zero(), 0);
	let parent = tree.insert(1, genesis, 1);
	let best = tree.insert(2, parent, 1);
	let head = RetryStamp { session_index: 0, block_number: 2, block_hash: best };
	let vote = sample_pending_precommit(&pair, 1, 1, head.block_number, best);
	let decision = precommit_height_preflight(vote.precommit.target_number, head.block_number)
		.unwrap_or_else(|| evaluate_precommit_preflight(
			&tree, &tree.info(), head, 0, None, &vote,
			|| precommit_transition(Some(GrandpaVoteEligibility::Eligible), || unreachable!()),
		));
	assert_eq!(decision, PrecommitPreflight::Submit);
}

#[test]
fn stall_prevote_window_opens_at_the_delay_only_while_stalled() {
	let start: BlockNumber = 50;
	assert!(!is_stall_prevote_window_open(
		0,
		start,
		start + STALL_PREVOTE_START_DELAY_BLOCKS
	));
	assert!(!is_stall_prevote_window_open(
		1,
		start,
		start + STALL_PREVOTE_START_DELAY_BLOCKS - 1
	));
	assert!(is_stall_prevote_window_open(
		1,
		start,
		start + STALL_PREVOTE_START_DELAY_BLOCKS
	));
	assert!(is_stall_prevote_window_open(
		1,
		start,
		start + STALL_PREVOTE_START_DELAY_BLOCKS + 1
	));
}

const REPORT_HEAD: BlockNumber = 118;
const REPORT_STATUS: QualityStatus<BlockNumber> = QualityStatus {
	session_index: 1,
	start_block: 100,
	anchored_block: 0,
	anchored_set_id: 0,
	anchored_round: 0,
	stalled_sessions: 1,
	active_set_id: 1,
	max_active_set_id: 1,
};

fn reporter_tree() -> MockTreeBackend {
	let mut tree = MockTreeBackend::default();
	let mut parent = H256::zero();
	for number in 0..=REPORT_HEAD {
		parent = tree.insert(number, parent, 1);
	}
	tree
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VoteKind {
	Precommit,
	Prevote,
}

struct Script<'a> {
	tree: Cell<&'a MockTreeBackend>,
	now: Instant,
	ready: Cell<bool>,
	waits: RefCell<Vec<H256>>,
	precommit: Cell<PoolSubmitOutcome>,
	prevote: Cell<PoolSubmitOutcome>,
	submitted: RefCell<Vec<(RetryStamp, VoteKind)>>,
}

impl<'a> Script<'a> {
	fn new(tree: &'a MockTreeBackend) -> Self {
		Self {
			tree: Cell::new(tree),
			now: Instant::now(),
			ready: Cell::new(true),
			waits: RefCell::default(),
			precommit: Cell::new(PoolSubmitOutcome::Accepted),
			prevote: Cell::new(PoolSubmitOutcome::Accepted),
			submitted: RefCell::default(),
		}
	}

	fn head(&self) -> RetryStamp {
		let info = self.backend().info();
		RetryStamp {
			session_index: REPORT_STATUS.session_index,
			block_number: info.best_number,
			block_hash: info.best_hash,
		}
	}

	fn vote(&self, kind: VoteKind, pair: &ed25519::Pair) -> LocalGrandpaVote {
		let target_number = REPORT_HEAD - 1;
		let target_hash = self.backend().hash(target_number).unwrap().unwrap();
		let message = match kind {
			VoteKind::Precommit => Message::<Header>::Precommit(Precommit::<Header> {
				target_number, target_hash,
			}),
			VoteKind::Prevote => Message::<Header>::Prevote(Prevote::<Header> {
				target_number, target_hash,
			}),
		};
		let set_id = REPORT_STATUS.active_set_id;
		let round = 1;
		let signature = pair.sign(&localized_payload(round, set_id, &message)).into();
		LocalGrandpaVote {
			set_id,
			round,
			signed: SignedMessage::<Header> { message, signature, id: pair.public().into() },
		}
	}

	fn pending(&self, kinds: &[VoteKind]) -> ReporterState {
		let mut state = ReporterState::default();
		let pair = ed25519::Pair::generate().0;
		for &kind in kinds {
			state.record_local_vote(self.backend(), self.vote(kind, &pair)).unwrap();
		}
		state
	}
}

impl VoteReporterIo for Script<'_> {
	type Backend = MockTreeBackend;

	fn now(&self) -> Instant { self.now }
	fn backend(&self) -> &MockTreeBackend { self.tree.get() }
	fn syncing(&self) -> bool { false }
	fn supported(&self, _: H256) -> bool { true }

	fn status(&self, hash: H256) -> Option<QualityStatus<BlockNumber>> {
		assert_eq!(hash, self.backend().info().best_hash);
		Some(REPORT_STATUS)
	}

	fn classify_precommit(&self, at: H256, _: &PendingPrecommit) -> Option<GrandpaVoteEligibility> {
		assert_eq!(at, self.head().block_hash);
		Some(GrandpaVoteEligibility::Eligible)
	}

	fn classify_prevote(
		&self,
		head: RetryStamp,
		_: &PendingPrevote,
	) -> Result<StallPrevoteEligibility<BlockNumber>, sp_api::ApiError> {
		assert_eq!(head, self.head());
		Ok(StallPrevoteEligibility::Eligible)
	}

	async fn ready(&self, hash: H256) -> bool {
		self.waits.borrow_mut().push(hash);
		self.ready.get()
	}

	async fn submit(&self, head: RetryStamp, call: RuntimeCall, _: &str) -> PoolSubmitOutcome {
		let (kind, outcome) = match call {
			RuntimeCall::Validator(pallet_validator::Call::submit_grandpa_vote { .. }) =>
				(VoteKind::Precommit, self.precommit.get()),
			RuntimeCall::Validator(pallet_validator::Call::submit_stall_prevote { .. }) =>
				(VoteKind::Prevote, self.prevote.get()),
			_ => panic!("unexpected vote call"),
		};
		self.submitted.borrow_mut().push((head, kind));
		outcome
	}
}

#[tokio::test]
async fn pool_timeouts_stop_after_three_retries_and_reset_on_the_next_block() {
	let tree = reporter_tree();
	let mut io = Script::new(&tree);
	let mut state = io.pending(&[VoteKind::Prevote, VoteKind::Precommit]);
	let head = io.head();
	io.ready.set(false);

	for attempt in 1..=MAX_SAME_HEAD_RETRIES + 1 {
		state.reconcile_best_head(&io, Trigger::BestHead).await;
		assert_eq!(io.waits.borrow().len(), usize::from(attempt));
		assert!(io.submitted.borrow().is_empty());
		assert_eq!(state.last_vote_attempt, None);
		assert_eq!(state.last_stall_attempt, None);
		if attempt <= MAX_SAME_HEAD_RETRIES {
			assert_eq!(state.same_head_retries, Some((head.block_hash, attempt)));
			assert_eq!(state.retry_at, Some(io.now + RETRY_DELAY));
			io.now += RETRY_DELAY;
		} else {
			assert_eq!(state.retry_at, None);
		}
	}

	let mut next = reporter_tree();
	let child = next.insert(head.block_number + 1, head.block_hash, 1);
	io.tree.set(&next);
	state.reconcile_best_head(&io, Trigger::BestHead).await;
	assert_eq!(io.waits.borrow().last(), Some(&child));
	assert_eq!(state.same_head_retries, Some((child, 1)));
	assert_eq!(state.retry_at, Some(io.now + RETRY_DELAY));
	io.now += RETRY_DELAY;
	io.ready.set(true);
	state.reconcile_best_head(&io, Trigger::BestHead).await;
	assert_eq!(*io.submitted.borrow(), [
		(io.head(), VoteKind::Precommit), (io.head(), VoteKind::Prevote),
	]);
	assert_eq!(state.last_vote_attempt, Some(io.head()));
	assert_eq!(state.last_stall_attempt, Some(io.head()));
	assert_eq!(state.retry_at, None);
	assert_eq!(state.same_head_retries, None);
}

#[tokio::test]
async fn retryable_votes_exhaust_their_timer_without_throttling_the_next_block() {
	for kind in [VoteKind::Precommit, VoteKind::Prevote] {
		let tree = reporter_tree();
		let mut io = Script::new(&tree);
		let mut state = io.pending(&[kind]);
		let head = io.head();
		io.precommit.set(PoolSubmitOutcome::Retryable);
		io.prevote.set(PoolSubmitOutcome::Retryable);
		for attempt in 1..=MAX_SAME_HEAD_RETRIES + 1 {
			state.reconcile_best_head(&io, Trigger::BestHead).await;
			assert_eq!(io.submitted.borrow().len(), usize::from(attempt));
			assert_eq!(io.submitted.borrow().last(), Some(&(head, kind)));
			match kind {
				VoteKind::Precommit => assert_eq!(state.last_vote_attempt, None),
				VoteKind::Prevote => assert_eq!(state.last_stall_attempt, None),
			}
			let retry = (attempt <= MAX_SAME_HEAD_RETRIES).then_some(io.now + RETRY_DELAY);
			assert_eq!(state.retry_at, retry);
			io.now += RETRY_DELAY;
		}

		let mut next = reporter_tree();
		next.insert(head.block_number + 1, head.block_hash, 1);
		io.tree.set(&next);
		io.precommit.set(PoolSubmitOutcome::Accepted);
		io.prevote.set(PoolSubmitOutcome::Accepted);
		state.reconcile_best_head(&io, Trigger::BestHead).await;
		assert_eq!(io.submitted.borrow().last(), Some(&(io.head(), kind)));
		match kind {
			VoteKind::Precommit => assert_eq!(state.last_vote_attempt, Some(io.head())),
			VoteKind::Prevote => assert_eq!(state.last_stall_attempt, Some(io.head())),
		}
		assert_eq!(state.retry_at, None);
		assert_eq!(state.same_head_retries, None);
	}
}

#[tokio::test]
async fn simultaneous_retryable_votes_share_one_timer_until_both_resolve() {
	let tree = reporter_tree();
	let mut io = Script::new(&tree);
	let mut state = io.pending(&[VoteKind::Prevote, VoteKind::Precommit]);
	let head = io.head();
	io.precommit.set(PoolSubmitOutcome::Retryable);
	io.prevote.set(PoolSubmitOutcome::Retryable);
	state.reconcile_best_head(&io, Trigger::BestHead).await;
	assert_eq!(state.same_head_retries, Some((head.block_hash, 1)));
	assert_eq!(state.last_vote_attempt, None);
	assert_eq!(state.last_stall_attempt, None);

	io.now = state.retry_at.unwrap();
	io.prevote.set(PoolSubmitOutcome::Terminal);
	state.reconcile_best_head(&io, Trigger::BestHead).await;
	assert_eq!(state.same_head_retries, Some((head.block_hash, 2)));
	assert_eq!(state.last_vote_attempt, None);
	assert_eq!(state.last_stall_attempt, Some(head));

	io.now = state.retry_at.unwrap();
	io.precommit.set(PoolSubmitOutcome::Accepted);
	state.reconcile_best_head(&io, Trigger::BestHead).await;
	assert_eq!(*io.submitted.borrow(), [
		(head, VoteKind::Precommit), (head, VoteKind::Prevote),
		(head, VoteKind::Precommit), (head, VoteKind::Prevote),
		(head, VoteKind::Precommit),
	]);
	assert_eq!(state.last_vote_attempt, Some(head));
	assert_eq!(state.retry_at, None);
	assert_eq!(state.same_head_retries, None);
}

#[tokio::test]
async fn the_retry_timer_submits_as_soon_as_the_pool_recovers_without_notifications() {
	let tree = reporter_tree();
	let io = Script::new(&tree);
	let vote = io.vote(VoteKind::Precommit, &ed25519::Pair::generate().0);
	let votes = stream::iter([vote]).chain(stream::pending());
	io.ready.set(false);
	let driver = drive_vote_reporter(&io, stream::pending(), stream::pending::<()>(), votes);
	tokio::pin!(driver);
	assert!(poll!(&mut driver).is_pending());
	assert_eq!(*io.waits.borrow(), [io.head().block_hash]);
	assert!(io.submitted.borrow().is_empty());
	io.ready.set(true);
	tokio::time::sleep_until(io.now + RETRY_DELAY).await;
	assert!(poll!(&mut driver).is_pending());
	assert_eq!(*io.waits.borrow(), [io.head().block_hash; 2]);
	assert_eq!(*io.submitted.borrow(), [(io.head(), VoteKind::Precommit)]);
}

#[tokio::test]
async fn finality_alone_retries_a_terminal_precommit_on_a_sibling() {
	let tree = reporter_tree();
	let io = Script::new(&tree);
	let original = io.head();
	let mut sibling = reporter_tree();
	let parent = sibling.hash(REPORT_HEAD - 1).unwrap().unwrap();
	sibling.insert(REPORT_HEAD, parent, 2);
	let vote = io.vote(VoteKind::Precommit, &ed25519::Pair::generate().0);
	let votes = stream::iter([vote]).chain(stream::pending());
	let (tx, finalities) = unbounded();
	io.precommit.set(PoolSubmitOutcome::Terminal);
	let driver = drive_vote_reporter(&io, stream::pending(), finalities, votes);
	tokio::pin!(driver);
	assert!(poll!(&mut driver).is_pending());
	assert_eq!(*io.submitted.borrow(), [(original, VoteKind::Precommit)]);

	io.tree.set(&sibling);
	io.precommit.set(PoolSubmitOutcome::Accepted);
	assert!(poll!(&mut driver).is_pending());
	assert_eq!(io.submitted.borrow().len(), 1);
	tx.unbounded_send(()).unwrap();
	assert!(poll!(&mut driver).is_pending());
	assert_eq!(*io.submitted.borrow(), [
		(original, VoteKind::Precommit), (io.head(), VoteKind::Precommit),
	]);
}

#[tokio::test]
async fn closing_any_required_stream_stops_the_reporter_even_with_a_pending_timer() {
	for stream in 0..3 {
		let tree = reporter_tree();
		let io = Script::new(&tree);
		io.ready.set(false);
		let (import_tx, imports) = unbounded();
		let (finality_tx, finalities) = unbounded::<()>();
		let (vote_tx, votes) = unbounded();
		vote_tx.unbounded_send(io.vote(VoteKind::Prevote, &ed25519::Pair::generate().0)).unwrap();
		let driver = drive_vote_reporter(&io, imports, finalities, votes);
		tokio::pin!(driver);
		assert!(poll!(&mut driver).is_pending());
		assert_eq!(*io.waits.borrow(), [io.head().block_hash]);
		match stream {
			0 => drop(import_tx),
			1 => drop(finality_tx),
			_ => drop(vote_tx),
		}
		assert!(poll!(&mut driver).is_ready());
		assert!(io.submitted.borrow().is_empty());
	}
}
