use super::*;
use crate::validator::{
	common::{classify_pool_error, classify_submit_error, is_ancestor_of},
	test_helpers::MockTreeBackend,
};
use codec::{DecodeAll, Encode};
use sc_transaction_pool_api::error::Error as TxPoolError;
use sp_core::{TypedGet, Pair};
use std::{
	cell::{Cell, RefCell},
	collections::VecDeque,
};

#[test]
fn historical_sync_filter_honors_age_boundary_and_live_origins() {
	let sync = BlockOrigin::NetworkInitialSync;
	for now in [0, HISTORICAL_SYNC_AGE_MS] {
		assert!(should_skip_historical_sync(sync, 0, now));
		assert!(!should_skip_historical_sync(sync, 1, now));
	}
	let now = 2 * HISTORICAL_SYNC_AGE_MS;
	assert!(!should_skip_historical_sync(sync, now + 1, now));
	assert!(!should_skip_historical_sync(
		BlockOrigin::ConsensusBroadcast,
		0,
		now
	));
	assert!(!should_skip_historical_sync(
		BlockOrigin::NetworkInitialSync,
		now - HISTORICAL_SYNC_AGE_MS,
		now,
	));
	assert!(should_skip_historical_sync(
		BlockOrigin::NetworkInitialSync,
		now - HISTORICAL_SYNC_AGE_MS - 1,
		now,
	));
	assert!(!should_skip_historical_sync(
		BlockOrigin::NetworkBroadcast,
		0,
		now
	));
	assert!(!should_skip_historical_sync(
		BlockOrigin::Own,
		now - HISTORICAL_SYNC_AGE_MS - 1,
		now
	));
}

#[test]
fn is_ancestor_of_checks_lineage_reverse_sibling_and_unknown_hashes() {
	let mut tree = MockTreeBackend::default();
	let h0 = tree.insert(0, H256::zero(), 0);
	let h1 = tree.insert(1, h0, 1);
	let h2a = tree.insert(2, h1, 0x2A);
	let h3a = tree.insert(3, h2a, 0x3A);
	let h4a = tree.insert(4, h3a, 0x4A);
	let h2b = tree.insert(2, h1, 0x2B);
	let unknown = H256::repeat_byte(0xFF);

	assert!(is_ancestor_of(&tree, h2a, h2a).unwrap());
	assert!(is_ancestor_of(&tree, h2a, h4a).unwrap());
	assert!(!is_ancestor_of(&tree, h4a, h2a).unwrap());
	assert!(!is_ancestor_of(&tree, h2b, h4a).unwrap());
	assert!(!is_ancestor_of(&tree, h2a, h2b).unwrap());
	assert!(is_ancestor_of(&tree, unknown, h4a).is_err());
	assert!(is_ancestor_of(&tree, h2a, unknown).is_err());
}

#[test]
fn classify_pool_error_separates_retryable_and_terminal_outcomes() {
	use sp_runtime::transaction_validity::{InvalidTransaction, UnknownTransaction};

	assert_eq!(
		classify_pool_error(&TxPoolError::Unactionable),
		PoolSubmitOutcome::Unactionable,
	);
	for err in [
		TxPoolError::TemporarilyBanned,
		TxPoolError::ImmediatelyDropped,
		TxPoolError::InvalidBlockId("missing view".into()),
		TxPoolError::RejectedFutureTransaction,
		TxPoolError::AlreadyImported(Box::new(())),
		TxPoolError::TooLowPriority { old: 2, new: 1 },
		TxPoolError::InvalidTransaction(InvalidTransaction::Future),
	] {
		assert_eq!(classify_pool_error(&err), PoolSubmitOutcome::Retryable,);
	}
	for err in [
		TxPoolError::UnknownTransaction(UnknownTransaction::Custom(1)),
		TxPoolError::InvalidTransaction(InvalidTransaction::Stale),
		TxPoolError::InvalidTransaction(InvalidTransaction::BadProof),
		TxPoolError::InvalidTransaction(InvalidTransaction::Custom(1)),
		TxPoolError::NoTagsProvided,
		TxPoolError::CycleDetected,
	] {
		assert_eq!(classify_pool_error(&err), PoolSubmitOutcome::Terminal,);
	}
}

#[test]
fn classify_submit_error_treats_non_pool_client_and_runtime_errors_as_retryable() {
	use sc_transaction_pool::error::Error as ClientPoolError;
	use sp_runtime::transaction_validity::InvalidTransaction;

	let (canceled_outcome, canceled_msg) = classify_submit_error(ClientPoolError::RuntimeApi(
		"Validation was canceled".into(),
	));
	assert_eq!(canceled_outcome, PoolSubmitOutcome::Retryable,);
	assert!(canceled_msg.contains("Validation was canceled"));

	for err in [
		ClientPoolError::Blockchain(ClientError::Backend(
			"transient backend read failure".into(),
		)),
		ClientPoolError::BlockIdConversion("unknown block id".into()),
		ClientPoolError::Pool(TxPoolError::TemporarilyBanned),
	] {
		let (outcome, _) = classify_submit_error(err);
		assert_eq!(outcome, PoolSubmitOutcome::Retryable,);
	}

	let (terminal_outcome, _) = classify_submit_error(
		ClientPoolError::Pool(TxPoolError::InvalidTransaction(InvalidTransaction::BadProof)),
	);
	assert_eq!(terminal_outcome, PoolSubmitOutcome::Terminal);

	let (unactionable_outcome, _) = classify_submit_error(
		ClientPoolError::Pool(TxPoolError::Unactionable),
	);
	assert_eq!(unactionable_outcome, PoolSubmitOutcome::Unactionable);
}

#[test]
fn local_window_includes_exactly_the_blocks_eligible_in_the_next_proposal() {
	assert_eq!(
		ACTIVE_CHALLENGE_WINDOW_BLOCKS,
		<numen_runtime::Runtime as pallet_validator::Config>::StateChallengeMaxBlockDelay::get(),
	);
}

type StatusReads = BTreeMap<(H256, ProofKey), VecDeque<Option<bool>>>;

struct Script {
	tree: MockTreeBackend,
	now: Instant,
	first: H256,
	assignments: BTreeMap<H256, Vec<Assignment>>,
	keys: Vec<ed25519::Pair>,
	refreshes: Cell<usize>,
	discovered: RefCell<Vec<H256>>,
	digests: RefCell<Vec<(H256, AccountId)>>,
	submitted: RefCell<Vec<(H256, OpaqueExtrinsic)>>,
	syncing: bool,
	historical_reads: RefCell<VecDeque<Option<bool>>>,
	missing_header: Option<H256>,
	unsupported: bool,
	fail_api: bool,
	fail_discovery: bool,
	fail_digest: Cell<bool>,
	sign_error: RefCell<Option<Option<KeystoreError>>>,
	landed_reads: RefCell<StatusReads>,
	landed_queries: RefCell<Vec<(H256, ProofKey)>>,
	best_after_submit: Option<Head>,
	ready: bool,
	outcome: PoolSubmitOutcome,
}

impl Script {
	fn new() -> Self {
		let mut tree = MockTreeBackend::default();
		let genesis = tree.insert(0, H256::zero(), 0);
		let first = tree.insert(1, genesis, 1);
		let mut io = Self {
			tree, first, now: Instant::now(), assignments: BTreeMap::new(), keys: vec![],
			refreshes: Cell::default(), discovered: RefCell::default(), digests: RefCell::default(),
			submitted: RefCell::default(), syncing: false, missing_header: None, unsupported: false,
			historical_reads: RefCell::default(), landed_reads: RefCell::default(),
			best_after_submit: None,
			fail_api: false, fail_discovery: false, fail_digest: Cell::default(),
			sign_error: RefCell::default(), landed_queries: RefCell::default(), ready: true,
			outcome: PoolSubmitOutcome::Accepted,
		};
		io.assign(first);
		io
	}

	fn assign(&mut self, hash: H256) {
		let pair = ed25519::Pair::generate().0;
		self.assignments.entry(hash).or_default().push(Assignment {
			session_index: 1, slot: 0, validator: pair.public().0.into(),
			grandpa_id: pair.public().into(),
		});
		self.keys.push(pair);
	}

	fn extend(&mut self) -> H256 {
		let (parent, height) = self.best();
		self.tree.insert(height + 1, parent, 1)
	}

	async fn run(&self, service: &mut ChallengeService) {
		service.reconcile(self, None).await;
	}

	fn submissions(&self) -> Vec<H256> {
		self.submitted.borrow().iter().map(|(h, _)| *h).collect()
	}

	fn proof_key(&self) -> ProofKey {
		let slot = &self.assignments[&self.first][0];
		(slot.session_index, slot.slot, slot.validator.clone())
	}

	fn set_landed_reads(&mut self, head: H256, reads: impl Into<VecDeque<Option<bool>>>) {
		let query = (head, self.proof_key());
		self.landed_reads.get_mut().insert(query, reads.into());
	}

	fn assert_landed_queries(&self, heads: &[H256]) {
		let expected: Vec<_> = heads.iter().map(|&head| (head, self.proof_key())).collect();
		assert_eq!(*self.landed_queries.borrow(), expected);
	}
}

fn failed_read() -> ClientError {
	ClientError::Backend("temporary read failure".into())
}

impl ChallengeIo for Script {
	fn now(&self) -> Instant { self.now }
	fn best(&self) -> Head {
		if let Some(head) = self.best_after_submit && !self.submitted.borrow().is_empty() {
			return head;
		}
		let info = self.tree.info();
		(info.best_hash, info.best_number)
	}
	fn syncing(&self) -> bool { self.syncing }
	fn block_timestamp(&self, hash: H256) -> Result<u64, ClientError> {
		assert_eq!(hash, self.best().0);
		match self.historical_reads.borrow_mut().pop_front().unwrap_or(Some(true)) {
			Some(true) => Ok(0),
			Some(false) => Ok(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64),
			None => Err(failed_read()),
		}
	}

	fn parent(&self, hash: H256) -> Result<H256, ClientError> {
		if self.missing_header == Some(hash) { return Err(failed_read()); }
		Ok(*self.tree.expect_header(hash)?.parent_hash())
	}

	fn supported(&self, _: H256) -> Result<bool, ClientError> {
		if self.fail_api { Err(failed_read()) } else { Ok(!self.unsupported) }
	}

	fn discover(&self, hash: H256, _: BlockNumber) -> Result<Vec<Assignment>, ClientError> {
		self.discovered.borrow_mut().push(hash);
		if self.fail_discovery { return Err(failed_read()); }
		Ok(self.assignments.get(&hash).cloned().unwrap_or_default())
	}

	fn keys(&self) -> Vec<ed25519::Public> {
		self.refreshes.set(self.refreshes.get() + 1);
		self.keys.iter().map(Pair::public).collect()
	}

	fn digest(&self, hash: H256, a: &Assignment) -> Result<H256, StateReadError> {
		self.digests.borrow_mut().push((hash, a.validator.clone()));
		if self.fail_digest.take() { return Err(failed_read().into()); }
		Ok(sp_crypto_hashing::blake2_256(hash.as_bytes()).into())
	}

	fn sign(&self, key: &ed25519::Public, payload: &[u8])
		-> Result<Option<ed25519::Signature>, KeystoreError>
	{
		if let Some(error) = self.sign_error.take() {
			return error.map_or(Ok(None), Err);
		}
		Ok(self.keys.iter().find(|p| p.public() == *key).map(|p| p.sign(payload)))
	}

	fn landed(&self, head: H256, key: &ProofKey) -> Result<bool, ClientError> {
		let query = (head, key.clone());
		self.landed_queries.borrow_mut().push(query.clone());
		self.landed_reads.borrow_mut().get_mut(&query)
			.and_then(VecDeque::pop_front).unwrap_or(Some(false)).ok_or_else(failed_read)
	}
	async fn ready(&self, _: H256) -> bool { self.ready }
	async fn submit(&self, hash: H256, xt: OpaqueExtrinsic) -> PoolSubmitOutcome {
		self.submitted.borrow_mut().push((hash, xt));
		self.outcome
	}
}

#[tokio::test]
async fn failed_discovery_recovers_on_the_same_head_or_the_last_eligible_head() {
	for delay in [0, ACTIVE_CHALLENGE_WINDOW_BLOCKS - 1] {
		for capability in [false, true] {
			let mut io = Script::new();
			let mut service = ChallengeService::default();
			io.fail_api = capability;
			io.fail_discovery = !capability;
			io.run(&mut service).await;
			assert!(service.window.blocks[&io.first].assignments.is_none());
			io.now = service.retry_at.unwrap();
			io.fail_api = false;
			io.fail_discovery = false;
			for _ in 0..delay { io.extend(); }
			io.run(&mut service).await;
			assert_eq!(io.submissions(), [io.best().0]);
			assert_eq!(io.digests.borrow()[0].0, io.first);
			assert!(service.retry_at.is_none());
		}
	}
}

#[tokio::test]
async fn unsupported_api_concludes_discovery_without_a_retry() {
	let mut io = Script::new();
	io.unsupported = true;
	let mut service = ChallengeService::default();
	io.run(&mut service).await;
	assert_eq!(service.window.blocks[&io.first].assignments, Some(vec![]));
	assert!(io.discovered.borrow().is_empty());
	assert!(service.retry_at.is_none());
}

#[tokio::test]
async fn initial_sync_without_the_quality_api_skips_the_timestamp_and_retry() {
	let mut io = Script::new();
	io.unsupported = true;
	io.historical_reads.get_mut().push_back(None);
	let mut service = ChallengeService::default();
	service.reconcile(&io, Some(BlockOrigin::NetworkInitialSync)).await;
	assert_eq!(io.historical_reads.borrow().len(), 1);
	assert_eq!(service.retry_historical, None);
	assert_eq!(service.retry_at, None);
	assert_eq!(service.historical_head, None);
	assert_eq!(service.window.blocks[&io.first].assignments, Some(vec![]));
	assert!(io.discovered.borrow().is_empty());
}

#[tokio::test]
async fn a_failed_digest_does_not_delay_or_repeat_a_sibling_submission() {
	let mut io = Script::new();
	io.assign(io.first);
	io.fail_digest.set(true);
	let mut service = ChallengeService::default();
	io.run(&mut service).await;
	assert_eq!(io.submissions(), [io.first]);
	io.now = service.retry_at.unwrap();
	io.run(&mut service).await;
	assert_eq!(io.submissions(), [io.first, io.first]);
	assert_ne!(io.submitted.borrow()[0].1, io.submitted.borrow()[1].1);
	assert_eq!(io.discovered.borrow().as_slice(), [io.first]);
	assert_eq!(io.digests.borrow().len(), 3);
}

#[tokio::test]
async fn transient_signing_failures_retry_with_refreshed_keys_when_necessary() {
	for error in [None, Some(KeystoreError::Unavailable), Some(KeystoreError::Other("busy".into()))] {
		let mut io = Script::new();
		let refresh = !matches!(error, Some(KeystoreError::Other(_)));
		io.sign_error.replace(Some(error));
		let mut service = ChallengeService::default();
		io.run(&mut service).await;
		assert!(io.submissions().is_empty());
		io.now = service.retry_at.unwrap();
		io.run(&mut service).await;
		assert_eq!(io.submissions(), [io.first]);
		assert_eq!(io.refreshes.get(), if refresh { 2 } else { 1 });
	}
}

#[tokio::test]
async fn permanent_signing_failure_suppresses_only_the_rejected_assignment() {
	for error in [
		KeystoreError::KeyNotSupported(GRANDPA_KEY_TYPE),
		KeystoreError::ValidationError("invalid".into()),
	] {
		let mut io = Script::new();
		io.assign(io.first);
		io.sign_error.replace(Some(Some(error)));
		let mut service = ChallengeService::default();
		io.run(&mut service).await;
		io.run(&mut service).await;
		assert_eq!(io.submissions(), [io.first]);
		assert_eq!(io.digests.borrow().len(), 2);
		assert!(service.retry_at.is_none());
	}
}

#[tokio::test]
async fn newly_available_key_is_loaded_at_the_refresh_boundary() {
	let mut io = Script::new();
	let key = io.keys.pop().unwrap();
	let mut service = ChallengeService::default();
	io.run(&mut service).await;
	let due = io.now + KEY_REFRESH;
	assert_eq!(service.retry_at, Some(due));
	io.keys.push(key);
	io.now = due - Duration::from_nanos(1);
	io.run(&mut service).await;
	assert_eq!(io.refreshes.get(), 1);
	assert!(io.submissions().is_empty());
	io.now = due;
	io.run(&mut service).await;
	assert_eq!(io.refreshes.get(), 2);
	assert_eq!(io.submissions(), [io.first]);
}

#[tokio::test]
async fn partial_walk_retains_work_but_submits_only_for_confirmed_blocks() {
	let mut io = Script::new();
	let mut service = ChallengeService::default();
	io.run(&mut service).await;
	let second = io.extend();
	let tip = io.extend();
	io.assign(tip);
	io.now += KEY_REFRESH;
	io.missing_header = Some(second);
	io.run(&mut service).await;
	assert!(service.window.blocks.contains_key(&io.first));
	assert_eq!(io.submissions(), [io.first, tip]);
	io.missing_header = None;
	io.now = service.retry_at.unwrap();
	io.run(&mut service).await;
	assert_eq!(io.submissions(), [io.first, tip, tip]);
	assert_eq!(io.submitted.borrow()[0].1, io.submitted.borrow()[2].1);
}

#[tokio::test]
async fn identical_assignments_on_sibling_blocks_require_distinct_signed_proofs() {
	let mut io = Script::new();
	let mut service = ChallengeService::default();
	io.run(&mut service).await;
	let sibling = io.tree.insert(1, io.parent(io.first).unwrap(), 2);
	io.assignments.insert(sibling, io.assignments[&io.first].clone());
	io.run(&mut service).await;
	assert_eq!(io.submissions(), [io.first, sibling]);
	io.assert_landed_queries(&[io.first, sibling]);
	let slot = &io.assignments[&io.first][0];
	for (hash, xt) in io.submitted.borrow().iter() {
		let decoded = numen_runtime::UncheckedExtrinsic::decode_all(&mut &xt.encode()[..]).unwrap();
		let RuntimeCall::Validator(pallet_validator::Call::submit_state_proof {
			proof, signature, id,
		}) = decoded.0.function else { panic!("expected a state proof") };
		let height = io.tree.number(*hash).unwrap().unwrap();
		assert_eq!(id, slot.grandpa_id);
		assert_eq!((proof.session_index, proof.slot), (slot.session_index, slot.slot));
		assert_eq!(proof.challenge_block, height);
		assert_eq!(proof.block_hash, *hash);
		assert_eq!(proof.digest, H256::from(sp_crypto_hashing::blake2_256(hash.as_bytes())));
		let payload = state_challenge_payload(slot.session_index, slot.slot, height, *hash, proof.digest);
		assert!(ed25519::Pair::verify(&signature.into(), &payload, &io.keys[0].public()));
	}
	assert!(!service.window.blocks.contains_key(&io.first));
}

#[tokio::test]
async fn finality_can_move_best_to_a_lower_branch_and_reopen_a_landed_proof() {
	let mut io = Script::new();
	let mut service = ChallengeService::default();
	io.run(&mut service).await;
	io.extend();
	let tip = io.extend();
	io.set_landed_reads(tip, [Some(true)]);
	io.run(&mut service).await;
	assert_eq!(io.submissions(), [io.first]);
	let lower = io.tree.insert(2, io.first, 2);
	io.run(&mut service).await;
	assert_eq!(io.submissions(), [io.first, lower]);
	io.assert_landed_queries(&[io.first, tip, lower]);
	assert_eq!(io.digests.borrow().len(), 1);
	assert_eq!(service.window.blocks.len(), 2);
}

#[tokio::test]
async fn unknown_status_retains_the_proof_without_speculative_submission() {
	let mut io = Script::new();
	let mut service = ChallengeService::default();
	io.set_landed_reads(io.first, [None]);
	io.run(&mut service).await;
	assert!(io.submissions().is_empty());
	io.now = service.retry_at.unwrap();
	io.run(&mut service).await;
	assert_eq!(io.submissions(), [io.first]);
	assert_eq!(io.digests.borrow().len(), 1);
}

#[tokio::test]
async fn terminal_pool_outcomes_suppress_only_the_same_head() {
	for outcome in [PoolSubmitOutcome::Terminal, PoolSubmitOutcome::Unactionable] {
		for descendant in [true, false] {
			let mut io = Script::new();
			let mut service = ChallengeService::default();
			io.outcome = outcome;
			let attempt = io.extend();
			io.run(&mut service).await;
			io.run(&mut service).await;
			assert_eq!(io.submissions(), [attempt]);
			assert!(service.retry_at.is_none());

			let next = if descendant { io.extend() } else { io.tree.insert(2, io.first, 2) };
			io.outcome = PoolSubmitOutcome::Accepted;
			io.run(&mut service).await;
			assert_eq!(io.submissions(), [attempt, next]);
			if outcome == PoolSubmitOutcome::Terminal {
				io.assert_landed_queries(&[attempt, attempt, next]);
			} else {
				io.assert_landed_queries(&[attempt, next]);
			}
			assert!(service.retry_at.is_none());
		}
	}
}

#[tokio::test]
async fn a_best_change_during_terminal_submission_does_not_poison_the_original_branch() {
	let mut io = Script::new();
	let mut service = ChallengeService::default();
	let original = io.extend();
	let sibling = io.tree.insert(2, io.first, 2);
	io.tree.set_best(original, 2);
	io.best_after_submit = Some((sibling, 2));
	io.outcome = PoolSubmitOutcome::Terminal;
	io.run(&mut service).await;
	assert_eq!(io.best().0, sibling);
	assert_eq!(service.retry_at, Some(io.now));

	// Finality moves best back to the original branch before the retry runs.
	io.best_after_submit = None;
	io.outcome = PoolSubmitOutcome::Accepted;
	io.run(&mut service).await;
	assert_eq!(io.submissions(), [original, original]);
	io.assert_landed_queries(&[original, original]);
	assert_eq!(io.submitted.borrow()[0].1, io.submitted.borrow()[1].1);
	assert!(service.retry_at.is_none());
}

#[tokio::test]
async fn a_proof_landed_during_terminal_submission_can_be_resubmitted_after_reorg() {
	let mut io = Script::new();
	let mut service = ChallengeService::default();
	let attempt = io.extend();
	io.set_landed_reads(attempt, [Some(false), Some(true)]);
	io.outcome = PoolSubmitOutcome::Terminal;
	io.run(&mut service).await;
	io.assert_landed_queries(&[attempt, attempt]);
	assert!(service.window.blocks[&io.first].proofs.values().next().unwrap().last_attempt.is_none());
	let sibling = io.tree.insert(2, io.first, 2);
	io.outcome = PoolSubmitOutcome::Accepted;
	io.run(&mut service).await;
	assert_eq!(io.submissions(), [attempt, sibling]);
	io.assert_landed_queries(&[attempt, attempt, sibling]);
	assert_eq!(io.submitted.borrow()[0].1, io.submitted.borrow()[1].1);
}

#[tokio::test]
async fn live_submissions_retry_once_per_new_best_head() {
	for outcome in [PoolSubmitOutcome::Accepted, PoolSubmitOutcome::Retryable] {
		let mut io = Script::new();
		io.outcome = outcome;
		let mut service = ChallengeService::default();
		io.run(&mut service).await;
		let due = (outcome == PoolSubmitOutcome::Retryable).then_some(io.now + RETRY_DELAY);
		assert_eq!(service.retry_at, due);
		io.now += RETRY_DELAY - Duration::from_nanos(1);
		io.run(&mut service).await;
		assert_eq!(service.retry_at, due);
		assert_eq!(io.submissions(), [io.first]);
		let next = io.extend();
		io.outcome = PoolSubmitOutcome::Accepted;
		io.run(&mut service).await;
		assert_eq!(io.submissions(), [io.first, next]);
		assert!(service.retry_at.is_none());
		assert_eq!(io.digests.borrow().len(), 1);
	}
}

#[tokio::test]
async fn retryable_submission_recovers_on_the_last_eligible_head_at_the_deadline() {
	let mut io = Script::new();
	for _ in 1..ACTIVE_CHALLENGE_WINDOW_BLOCKS { io.extend(); }
	let last = io.best().0;
	let mut service = ChallengeService::default();
	io.outcome = PoolSubmitOutcome::Retryable;
	io.run(&mut service).await;
	let deadline = io.now + RETRY_DELAY;
	assert_eq!(service.retry_at, Some(deadline));
	io.outcome = PoolSubmitOutcome::Accepted;
	io.now = deadline - Duration::from_nanos(1);
	io.run(&mut service).await;
	assert_eq!(io.submissions(), [last]);
	assert_eq!(service.retry_at, Some(deadline));

	io.now = deadline;
	io.run(&mut service).await;
	assert_eq!(io.submissions(), [last, last]);
	assert_eq!(io.submitted.borrow()[0].1, io.submitted.borrow()[1].1);
	assert!(service.retry_at.is_none());
	io.now += RETRY_DELAY;
	io.run(&mut service).await;
	assert_eq!(io.submissions(), [last, last]);
	assert_eq!(io.digests.borrow().len(), 1);
}

#[tokio::test]
async fn a_retryable_proof_that_landed_before_the_deadline_is_not_resubmitted() {
	let mut io = Script::new();
	let mut service = ChallengeService::default();
	io.outcome = PoolSubmitOutcome::Retryable;
	io.run(&mut service).await;
	io.now += RETRY_DELAY;
	io.set_landed_reads(io.first, [Some(true)]);
	io.run(&mut service).await;
	assert_eq!(io.submissions(), [io.first]);
	assert!(service.retry_at.is_none());
	assert!(service.window.blocks[&io.first].proofs.values().next().unwrap().last_attempt.is_none());
}

#[tokio::test]
async fn startup_walk_excludes_genesis_and_expires_at_the_first_ineligible_proposal() {
	for depth in [ACTIVE_CHALLENGE_WINDOW_BLOCKS - 1, ACTIVE_CHALLENGE_WINDOW_BLOCKS] {
		let mut io = Script::new();
		for _ in 0..depth { io.extend(); }
		let mut service = ChallengeService::default();
		io.run(&mut service).await;
		let expected = depth < ACTIVE_CHALLENGE_WINDOW_BLOCKS;
		assert_eq!(io.submissions().len(), usize::from(expected));
		assert_eq!(io.discovered.borrow().contains(&io.first), expected);
		assert_eq!(io.discovered.borrow().len(), ACTIVE_CHALLENGE_WINDOW_BLOCKS as usize);
		assert_eq!(io.discovered.borrow().last(), Some(&io.best().0));
	}
}

#[tokio::test]
async fn repeated_notifications_cannot_postpone_the_pool_deadline() {
	let mut io = Script::new();
	io.ready = false;
	let mut service = ChallengeService::default();
	io.run(&mut service).await;
	let deadline = io.now + RETRY_DELAY;
	io.ready = true;
	for _ in 1..RETRY_DELAY.as_millis() {
		io.now += Duration::from_millis(1);
		io.run(&mut service).await;
		assert_eq!(service.retry_at, Some(deadline));
	}
	assert!(io.submissions().is_empty());
	io.now = deadline;
	io.run(&mut service).await;
	assert_eq!(io.submissions(), [io.first]);
	assert!(service.retry_at.is_none());
}

#[tokio::test]
async fn leaving_major_sync_rebuilds_the_window_without_an_import() {
	let mut io = Script::new();
	let mut service = ChallengeService::default();
	io.run(&mut service).await;
	io.syncing = true;
	io.run(&mut service).await;
	assert!(service.window.blocks.is_empty());
	io.syncing = false;
	io.now = service.retry_at.unwrap();
	io.run(&mut service).await;
	assert_eq!(io.discovered.borrow().as_slice(), [io.first, io.first]);
	assert_eq!(io.submissions(), [io.first, io.first]);
}

#[tokio::test]
async fn a_failed_sync_timestamp_is_retried_before_submitting_for_the_same_head() {
	let mut io = Script::new();
	let mut service = ChallengeService::default();
	io.historical_reads.get_mut().extend([None, Some(false)]);
	service.reconcile(&io, Some(BlockOrigin::NetworkInitialSync)).await;
	assert_eq!(service.retry_at, Some(io.now + RETRY_DELAY));
	assert!(io.discovered.borrow().is_empty());
	assert!(io.submissions().is_empty());

	let deadline = io.now + RETRY_DELAY;
	io.now = deadline - Duration::from_nanos(1);
	io.run(&mut service).await;
	assert_eq!(service.retry_at, Some(deadline));
	assert!(io.submissions().is_empty());
	io.now = deadline;
	io.run(&mut service).await;
	assert!(io.historical_reads.borrow().is_empty());
	assert_eq!(io.submissions(), [io.first]);
	assert_eq!(service.retry_at, None);
}

#[tokio::test]
async fn a_pending_timestamp_retry_does_not_classify_a_new_best_as_an_initial_sync_import() {
	let mut io = Script::new();
	let mut service = ChallengeService::default();
	io.historical_reads.get_mut().push_back(None);
	service.reconcile(&io, Some(BlockOrigin::NetworkInitialSync)).await;
	let next = io.extend();
	io.run(&mut service).await;
	assert_eq!(io.submissions(), [next]);
	assert_eq!(service.retry_at, None);
}

#[tokio::test]
async fn finality_cannot_bypass_the_historical_import_guard_for_the_same_head() {
	let mut io = Script::new();
	let mut service = ChallengeService::default();
	let best = io.extend();
	io.assign(best);
	service.reconcile(&io, Some(BlockOrigin::NetworkInitialSync)).await;
	assert_eq!(io.submissions(), [best]);
	assert_eq!(io.digests.borrow()[0].0, best);
	io.run(&mut service).await;
	assert_eq!(*io.discovered.borrow(), [best]);
	assert_eq!(io.submissions(), [best]);
	assert!(!service.window.blocks.contains_key(&io.first));
	let next = io.extend();
	service.reconcile(&io, Some(BlockOrigin::NetworkBroadcast)).await;
	assert_eq!(io.submissions(), [best, next, next]);
	assert!(service.window.blocks.contains_key(&io.first));
}

#[tokio::test]
async fn repeated_discovery_errors_do_not_push_back_an_existing_deadline() {
	let mut io = Script::new();
	io.fail_api = true;
	let mut service = ChallengeService::default();
	io.run(&mut service).await;
	let due = io.now + RETRY_DELAY;
	io.now = due - Duration::from_nanos(1);
	io.run(&mut service).await;
	assert_eq!(service.retry_at, Some(due));
	io.now = due;
	io.run(&mut service).await;
	assert_eq!(service.retry_at, Some(due + RETRY_DELAY));
}

#[tokio::test]
async fn startup_at_genesis_never_looks_up_assignments() {
	let mut io = Script::new();
	io.tree.set_best(io.parent(io.first).unwrap(), 0);
	let mut service = ChallengeService::default();
	io.run(&mut service).await;
	assert!(io.discovered.borrow().is_empty());
	assert!(service.window.blocks.is_empty());
	assert!(service.retry_at.is_none());
}

#[tokio::test]
async fn eligible_blocks_are_prepared_oldest_first_even_when_the_pool_times_out() {
	let mut io = Script::new();
	let next = io.extend();
	io.assign(next);
	let tip = io.extend();
	io.assign(tip);
	io.ready = false;
	let mut service = ChallengeService::default();
	io.run(&mut service).await;
	assert_eq!(*io.discovered.borrow(), [io.first, next, tip]);
	assert_eq!(io.digests.borrow().len(), 3);
	assert_eq!(io.refreshes.get(), 1);
	io.now = service.retry_at.unwrap();
	io.ready = true;
	io.run(&mut service).await;
	assert_eq!(io.submissions(), [tip; 3]);
	assert_eq!(io.digests.borrow().len(), 3);
}
