//! Zero-fork GRANDPA vote reporter wrapping the GRANDPA voter keystore to
//! mirror local precommits and stall-mode prevotes into `pallet-validator`.

use futures::{Stream, StreamExt};
use numen_runtime::{
	apis::ValidatorQualityApi,
	opaque::{Block, Header},
	BlockNumber, RuntimeCall,
};
use pallet_validator::{
	GrandpaVoteEligibility, GrandpaVoteInput, QualityStatus, StallPrevoteEligibility,
	StallPrevoteInput,
};
use sc_client_api::BlockchainEvents;
use sc_transaction_pool::TransactionPoolHandle;
use sp_api::ProvideRuntimeApi;
use sp_blockchain::{HeaderBackend, HeaderMetadata};
use sp_consensus::{BlockOrigin, SyncOracle};
use sp_consensus_grandpa::{AuthorityId, AuthoritySignature, Message, Precommit, Prevote, SetId};
use sp_core::H256;
use std::{sync::Arc, time::Duration};
use tokio::{sync::mpsc, time::Instant};

use super::{
	common::{
		bare_extrinsic, has_quality_api_with_parent, is_ancestor_of, submit_local_extrinsic,
		wait_pool_ready, PoolSubmitOutcome,
	},
	tap_keystore::LocalGrandpaVote,
};
use crate::service::FullClient;

const LOG_TARGET: &str = "grandpa-reporter";
const LOCAL_PREVOTE_HISTORY_CAPACITY: usize = 8;
const IMPORT_BATCH_SIZE: usize = 64;
const RETRY_INTERVAL_BLOCKS: BlockNumber = 3;
const RETRY_DELAY: Duration = Duration::from_millis(500);
const MAX_SAME_HEAD_RETRIES: u8 = 3;
const MAX_PENDING_AHEAD_BLOCKS: BlockNumber = 4;
const STALL_PREVOTE_START_DELAY_BLOCKS: BlockNumber = 4;

#[derive(Clone, Copy)]
struct PendingPrecommitRank {
	set_id: SetId,
	round: u64,
	target_number: BlockNumber,
	is_canonical: bool,
}

fn should_replace_pending_precommit(
	prev: PendingPrecommitRank,
	cand: PendingPrecommitRank,
) -> bool {
	if prev.is_canonical != cand.is_canonical {
		return cand.is_canonical;
	}
	(cand.set_id, cand.round, cand.target_number) >= (prev.set_id, prev.round, prev.target_number)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingPrecommit {
	set_id: SetId,
	round: u64,
	precommit: Precommit<Header>,
	signature: AuthoritySignature,
	id: AuthorityId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingPrevote {
	set_id: SetId,
	round: u64,
	prevote: Prevote<Header>,
	signature: AuthoritySignature,
	id: AuthorityId,
}

impl PendingPrecommit {
	fn rank(&self, is_canonical: bool) -> PendingPrecommitRank {
		PendingPrecommitRank {
			set_id: self.set_id,
			round: self.round,
			target_number: self.precommit.target_number,
			is_canonical,
		}
	}

	fn input(&self) -> GrandpaVoteInput<BlockNumber> {
		GrandpaVoteInput {
			set_id: self.set_id,
			round: self.round,
			target_hash: self.precommit.target_hash,
			target_number: self.precommit.target_number,
		}
	}
}

impl PendingPrevote {
	fn input(&self, session_index: u32) -> StallPrevoteInput<BlockNumber> {
		StallPrevoteInput {
			session_index,
			set_id: self.set_id,
			round: self.round,
			target_hash: self.prevote.target_hash,
			target_number: self.prevote.target_number,
		}
	}
}

#[derive(Debug, PartialEq, Eq)]
enum StallSelection<'a> {
	Submit(&'a PendingPrevote),
	RetryNextBlock,
	Throttle,
}

#[derive(Default)]
struct LocalPrevoteHistory {
	entries: Vec<PendingPrevote>,
}

impl LocalPrevoteHistory {
	fn record(&mut self, vote: PendingPrevote) {
		if let Some(existing) = self
			.entries
			.iter_mut()
			.find(|e| e.set_id == vote.set_id && e.round == vote.round)
		{
			if vote.prevote.target_number >= existing.prevote.target_number {
				*existing = vote;
			}
		} else {
			self.entries.push(vote);
		}
		self.entries.sort_by(|a, b| {
			(b.set_id, b.round, b.prevote.target_number).cmp(&(
				a.set_id,
				a.round,
				a.prevote.target_number,
			))
		});
		self.entries.truncate(LOCAL_PREVOTE_HISTORY_CAPACITY);
	}

	fn select_for_stall<E>(
		&self,
		mut classify: impl FnMut(&PendingPrevote) -> Result<StallPrevoteEligibility<BlockNumber>, E>,
	) -> StallSelection<'_> {
		use StallPrevoteEligibility::*;

		let mut fallback = StallSelection::Throttle;
		for vote in &self.entries {
			match classify(vote) {
				Ok(Eligible) => return StallSelection::Submit(vote),
				Ok(InCooldown { .. } | NotYet) => fallback = StallSelection::RetryNextBlock,
				Ok(NotNewer | Ineligible) => {},
				Err(_) => return StallSelection::RetryNextBlock,
			}
		}
		fallback
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RetryStamp {
	session_index: u32,
	block_number: BlockNumber,
	block_hash: H256,
}

fn is_branch_retry_throttled<B>(
	backend: &B,
	stamp: Option<RetryStamp>,
	session_index: u32,
	best_number: BlockNumber,
	best_hash: H256,
) -> bool
where
	B: HeaderBackend<Block> + HeaderMetadata<Block, Error = sp_blockchain::Error>,
{
	stamp.is_some_and(|prev| {
		prev.session_index == session_index
			&& best_number >= prev.block_number
			&& best_number < prev.block_number.saturating_add(RETRY_INTERVAL_BLOCKS)
			&& is_ancestor_of(backend, prev.block_hash, best_hash).unwrap_or(true)
	})
}

#[derive(Debug, PartialEq, Eq)]
enum PrecommitPreflight {
	Submit,
	Keep,
	Clear,
	Throttle,
}

fn precommit_transition(
	best: Option<GrandpaVoteEligibility>,
	finalized: impl FnOnce() -> Option<GrandpaVoteEligibility>,
) -> PrecommitPreflight {
	use GrandpaVoteEligibility::*;
	use PrecommitPreflight::*;

	match best {
		Some(Eligible) => PrecommitPreflight::Submit,
		Some(AlreadyVoted { session_index }) => {
			if finalized() == Some(AlreadyVoted { session_index }) {
				Clear
			} else {
				PrecommitPreflight::Throttle
			}
		},
		Some(NotYet) | None => Keep,
		Some(Ineligible) => Clear,
	}
}

fn precommit_height_preflight(
	target_number: BlockNumber,
	best_number: BlockNumber,
) -> Option<PrecommitPreflight> {
	if target_number > best_number.saturating_add(MAX_PENDING_AHEAD_BLOCKS) {
		return Some(PrecommitPreflight::Clear);
	}
	if target_number > best_number {
		return Some(PrecommitPreflight::Keep);
	}
	None
}

fn precommit_lineage(
	canonical: Result<bool, sp_blockchain::Error>,
	target: BlockNumber,
	finalized: BlockNumber,
) -> Option<PrecommitPreflight> {
	match canonical {
		Ok(true) => None,
		Ok(false) if target <= finalized => Some(PrecommitPreflight::Clear),
		Ok(false) | Err(_) => Some(PrecommitPreflight::Keep),
	}
}

fn evaluate_precommit_preflight<B>(
	client: &B,
	info: &sp_blockchain::Info<Block>,
	head: RetryStamp,
	start_block: BlockNumber,
	last_attempt: Option<RetryStamp>,
	vote: &PendingPrecommit,
	classify: impl FnOnce() -> PrecommitPreflight,
) -> PrecommitPreflight
where
	B: HeaderBackend<Block> + HeaderMetadata<Block, Error = sp_blockchain::Error>,
{
	use PrecommitPreflight::*;

	if vote.precommit.target_number < start_block {
		return Clear;
	}
	if head.block_number < start_block.saturating_add(2) {
		return Keep;
	}
	if let Some(decision) = precommit_lineage(
		is_ancestor_of(client, vote.precommit.target_hash, head.block_hash),
		vote.precommit.target_number,
		info.finalized_number,
	) {
		return decision;
	}
	if is_branch_retry_throttled(
		client,
		last_attempt,
		head.session_index,
		head.block_number,
		head.block_hash,
	) {
		return Keep;
	}

	classify()
}

fn is_stall_prevote_window_open(
	stalled_sessions: u32,
	start_block: BlockNumber,
	best_number: BlockNumber,
) -> bool {
	stalled_sessions > 0
		&& best_number >= start_block.saturating_add(STALL_PREVOTE_START_DELAY_BLOCKS)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Trigger {
	BestHead,
	LocalPrecommit,
	LocalPrevote,
}

trait VoteReporterIo {
	type Backend: HeaderBackend<Block> + HeaderMetadata<Block, Error = sp_blockchain::Error>;

	fn now(&self) -> Instant {
		Instant::now()
	}
	fn backend(&self) -> &Self::Backend;
	fn syncing(&self) -> bool;
	fn supported(&self, hash: H256) -> bool;
	fn status(&self, hash: H256) -> Option<QualityStatus<BlockNumber>>;
	fn classify_precommit(&self, at: H256, vote: &PendingPrecommit) -> Option<GrandpaVoteEligibility>;
	fn classify_prevote(
		&self,
		head: RetryStamp,
		vote: &PendingPrevote,
	) -> Result<StallPrevoteEligibility<BlockNumber>, sp_api::ApiError>;
	async fn ready(&self, hash: H256) -> bool;
	async fn submit(&self, head: RetryStamp, call: RuntimeCall, label: &str) -> PoolSubmitOutcome;
}

struct ClientIo {
	client: Arc<FullClient>,
	pool: Arc<TransactionPoolHandle<Block>>,
	sync_oracle: Arc<dyn SyncOracle + Send + Sync>,
}

impl VoteReporterIo for ClientIo {
	type Backend = FullClient;

	fn backend(&self) -> &FullClient {
		&self.client
	}

	fn syncing(&self) -> bool {
		self.sync_oracle.is_major_syncing()
	}

	fn supported(&self, hash: H256) -> bool {
		has_quality_api_with_parent(&self.client, hash).unwrap_or(false)
	}

	fn status(&self, hash: H256) -> Option<QualityStatus<BlockNumber>> {
		self.client.runtime_api().quality_status(hash).ok()
	}

	fn classify_precommit(&self, at: H256, vote: &PendingPrecommit) -> Option<GrandpaVoteEligibility> {
		self.client.runtime_api().classify_grandpa_vote(at, vote.input(), vote.id.clone()).ok()
	}

	fn classify_prevote(
		&self,
		head: RetryStamp,
		vote: &PendingPrevote,
	) -> Result<StallPrevoteEligibility<BlockNumber>, sp_api::ApiError> {
		self.client.runtime_api().classify_stall_prevote(
			head.block_hash, head.block_hash, vote.input(head.session_index), vote.id.clone(),
		)
	}

	async fn ready(&self, hash: H256) -> bool {
		wait_pool_ready(self.pool.as_ref(), hash).await
	}

	async fn submit(&self, head: RetryStamp, call: RuntimeCall, label: &str) -> PoolSubmitOutcome {
		let (outcome, error) =
			submit_local_extrinsic(self.pool.as_ref(), head.block_hash, bare_extrinsic(call)).await;
		if let Some(msg) = error && outcome != PoolSubmitOutcome::Unactionable {
			log::debug!(
				target: LOG_TARGET,
				"{} pool submit at #{} returned {:?}: {}",
				label, head.block_number, outcome, msg,
			);
		}
		outcome
	}
}

#[derive(Default)]
struct ReporterState {
	last_vote_attempt: Option<RetryStamp>,
	last_stall_attempt: Option<RetryStamp>,
	pending_precommit: Option<PendingPrecommit>,
	prevote_history: LocalPrevoteHistory,
	retry_at: Option<Instant>,
	same_head_retries: Option<(H256, u8)>,
}

impl ReporterState {
	fn schedule_same_head_retry(&mut self, head: H256, now: Instant) {
		let retries = self.same_head_retries
			.filter(|(hash, _)| *hash == head)
			.map_or(0, |(_, count)| count);
		if retries >= MAX_SAME_HEAD_RETRIES {
			self.retry_at = None;
			return;
		}
		self.same_head_retries = Some((head, retries + 1));
		self.retry_at = Some(now + RETRY_DELAY);
	}

	fn prepare_precommit(
		&self,
		io: &impl VoteReporterIo,
		info: &sp_blockchain::Info<Block>,
		head: RetryStamp,
		start_block: BlockNumber,
	) -> PrecommitPreflight {
		let Some(vote) = &self.pending_precommit else { return PrecommitPreflight::Keep };
		evaluate_precommit_preflight(
			io.backend(),
			info,
			head,
			start_block,
			self.last_vote_attempt,
			vote,
			|| precommit_transition(io.classify_precommit(head.block_hash, vote), || {
				if io.supported(info.finalized_hash) {
					io.classify_precommit(info.finalized_hash, vote)
				} else {
					None
				}
			}),
		)
	}

	fn prepare_stall_prevote(
		&self,
		io: &impl VoteReporterIo,
		head: RetryStamp,
		status: &QualityStatus<BlockNumber>,
	) -> StallSelection<'_> {
		if !is_stall_prevote_window_open(
			status.stalled_sessions,
			status.start_block,
			head.block_number,
		) || is_branch_retry_throttled(
			io.backend(),
			self.last_stall_attempt,
			head.session_index,
			head.block_number,
			head.block_hash,
		) {
			return StallSelection::RetryNextBlock;
		}
		self.prevote_history.select_for_stall(|vote| io.classify_prevote(head, vote))
	}

	async fn reconcile_best_head(&mut self, io: &impl VoteReporterIo, trigger: Trigger) {
		// A local vote must not cancel an outstanding retry for the other vote type.
		let trigger = if self.retry_at.is_some() { Trigger::BestHead } else { trigger };
		if !io.syncing() && let Some(head) = self.report_votes(io, trigger).await {
			self.schedule_same_head_retry(head, io.now());
		} else {
			self.retry_at = None;
			self.same_head_retries = None;
		}
	}

	// Return the head to retry, sharing one pool wait and one timer across both votes.
	async fn report_votes(&mut self, io: &impl VoteReporterIo, trigger: Trigger) -> Option<H256> {
		let info = io.backend().info();
		let mut check_precommit = trigger != Trigger::LocalPrevote;
		if check_precommit
			&& let Some(vote) = &self.pending_precommit
			&& let Some(disposition) =
				precommit_height_preflight(vote.precommit.target_number, info.best_number)
		{
			if disposition == PrecommitPreflight::Clear {
				self.pending_precommit = None;
			}
			check_precommit = false;
		}
		let best_hash = info.best_hash;
		if !io.supported(best_hash) {
			return None;
		}
		let status = io.status(best_hash)?;
		let head = RetryStamp {
			session_index: status.session_index,
			block_number: info.best_number,
			block_hash: best_hash,
		};

		let preflight = if check_precommit {
			self.prepare_precommit(io, &info, head, status.start_block)
		} else {
			PrecommitPreflight::Keep
		};
		if preflight == PrecommitPreflight::Clear {
			self.pending_precommit = None;
		}
		let precommit = self.pending_precommit.as_ref()
			.filter(|_| preflight == PrecommitPreflight::Submit);
		let prevote = if trigger != Trigger::LocalPrecommit {
			self.prepare_stall_prevote(io, head, &status)
		} else {
			StallSelection::RetryNextBlock
		};

		if (precommit.is_some() || matches!(prevote, StallSelection::Submit(_)))
			&& !io.ready(best_hash).await
		{
			return Some(best_hash);
		}
		let outcome = if let Some(vote) = precommit {
			let call = RuntimeCall::Validator(pallet_validator::Call::submit_grandpa_vote {
				vote: vote.input(),
				signature: vote.signature.clone(),
				id: vote.id.clone(),
			});
			Some(io.submit(head, call, "precommit vote").await)
		} else {
			None
		};
		let mut retry = false;
		if let StallSelection::Submit(vote) = prevote {
			let call = RuntimeCall::Validator(pallet_validator::Call::submit_stall_prevote {
				prevote: vote.input(head.session_index),
				signature: vote.signature.clone(),
				id: vote.id.clone(),
			});
			let result = io.submit(head, call, "stall prevote").await;
			if result == PoolSubmitOutcome::Accepted {
				log::info!(
					target: LOG_TARGET,
					"submitted stall GRANDPA prevote session={} round={} target=#{}",
					head.session_index, vote.round, vote.prevote.target_number,
				);
			}
			if result == PoolSubmitOutcome::Retryable {
				retry = true;
			} else {
				self.last_stall_attempt = Some(head);
			}
		} else if prevote == StallSelection::Throttle {
			self.last_stall_attempt = Some(head);
		}
		if let Some(outcome) = outcome {
			self.record_vote_attempt(head, outcome);
			retry |= outcome == PoolSubmitOutcome::Retryable;
		} else if preflight == PrecommitPreflight::Throttle {
			self.last_vote_attempt = Some(head);
		}
		retry.then_some(best_hash)
	}

	fn record_vote_attempt(&mut self, head: RetryStamp, outcome: PoolSubmitOutcome) {
		if outcome == PoolSubmitOutcome::Retryable {
			return;
		}
		self.last_vote_attempt = Some(head);
		// A terminal rejection may come from a different pool view.
		if outcome == PoolSubmitOutcome::Unactionable {
			self.pending_precommit = None;
		}
	}

	fn record_local_vote<B>(&mut self, backend: &B, vote: LocalGrandpaVote) -> Option<Trigger>
	where
		B: HeaderBackend<Block> + HeaderMetadata<Block, Error = sp_blockchain::Error>,
	{
		let LocalGrandpaVote {
			set_id,
			round,
			signed,
		} = vote;
		match signed.message {
			Message::<Header>::Precommit(precommit) => {
				let candidate = PendingPrecommit {
					set_id,
					round,
					precommit,
					signature: signed.signature,
					id: signed.id,
				};
				self.retain_best_precommit(backend, candidate);
				Some(Trigger::LocalPrecommit)
			},
			Message::<Header>::Prevote(prevote) => {
				self.prevote_history.record(PendingPrevote {
					set_id,
					round,
					prevote,
					signature: signed.signature,
					id: signed.id,
				});
				self.last_stall_attempt = None;
				Some(Trigger::LocalPrevote)
			},
			Message::<Header>::PrimaryPropose(_) => None,
		}
	}

	fn retain_best_precommit<B>(
		&mut self,
		backend: &B,
		candidate: PendingPrecommit,
	)
	where
		B: HeaderBackend<Block> + HeaderMetadata<Block, Error = sp_blockchain::Error>,
	{
		let best = backend.info().best_hash;
		let canonical = |vote: &PendingPrecommit| {
			is_ancestor_of(backend, vote.precommit.target_hash, best)
		};
		let next = canonical(&candidate);
		let mut reset = matches!(next, Ok(true));
		if let Some(prev) = self.pending_precommit.as_ref() {
			let Ok(new) = next else { return };
			// Give an unreadable vote the same protection as a canonical one.
			let old = canonical(prev).unwrap_or(true);
			if !should_replace_pending_precommit(prev.rank(old), candidate.rank(new)) {
				return;
			}
			reset &= (prev.set_id, prev.round, &prev.precommit)
				!= (candidate.set_id, candidate.round, &candidate.precommit);
		}
		if reset {
			self.last_vote_attempt = None;
		}
		self.pending_precommit = Some(candidate);
	}
}

/// Spawnable authority-only background task submitting local GRANDPA precommit
/// votes and stall-mode prevotes into `pallet-validator`.
///
/// All three streams are required for reporting and retries. Returning on stream closure
/// lets the essential task supervisor stop a node that can no longer report votes.
pub async fn run_vote_reporter(
	client: Arc<FullClient>,
	pool: Arc<TransactionPoolHandle<Block>>,
	mut vote_rx: mpsc::Receiver<LocalGrandpaVote>,
	sync_oracle: Arc<dyn SyncOracle + Send + Sync>,
) {
	let imports = client
		.import_notification_stream()
		.map(|event| (event.is_new_best, event.origin));
	let finalities = client.finality_notification_stream();
	let votes = futures::stream::poll_fn(|cx| vote_rx.poll_recv(cx));
	let io = ClientIo { client, pool, sync_oracle };
	drive_vote_reporter(&io, imports, finalities, votes).await;
}

async fn drive_vote_reporter(
	io: &impl VoteReporterIo,
	imports: impl Stream<Item = (bool, BlockOrigin)> + Unpin,
	mut finalities: impl Stream + Unpin,
	mut votes: impl Stream<Item = LocalGrandpaVote> + Unpin,
) {
	// Coalesce queued imports without starving the local vote receiver.
	let mut imports = imports.ready_chunks(IMPORT_BATCH_SIZE);
	let mut state = ReporterState::default();

	loop {
		let trigger = tokio::select! {
			_ = async {
				if let Some(at) = state.retry_at {
					tokio::time::sleep_until(at).await;
				} else {
					futures::future::pending::<()>().await;
				}
			} => Some(Trigger::BestHead),
			batch = imports.next() => {
				let Some(batch) = batch else {
					log::error!(target: LOG_TARGET, "vote reporter import stream terminated");
					break;
				};
				batch.iter().any(|&(best, origin)| best && origin != BlockOrigin::NetworkInitialSync)
					.then_some(Trigger::BestHead)
			}
			event = finalities.next() => {
				if event.is_none() {
					log::error!(target: LOG_TARGET, "vote reporter finality stream terminated");
					break;
				}
				Some(Trigger::BestHead)
			}
			maybe_vote = votes.next() => {
				let Some(vote) = maybe_vote else {
					log::error!(target: LOG_TARGET, "local GRANDPA vote stream terminated");
					break;
				};
				state.record_local_vote(io.backend(), vote)
			}
		};
		if let Some(trigger) = trigger {
			state.reconcile_best_head(io, trigger).await;
		}
	}
}

#[cfg(test)]
#[path = "tests/vote_reporter.rs"]
mod tests;
