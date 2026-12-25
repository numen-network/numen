//! Answer scheduled state challenges on the current best chain.

use futures::StreamExt;
use numen_runtime::{apis::ValidatorQualityApi, opaque::Block, AccountId, BlockNumber, RuntimeCall};
use pallet_validator::{state_challenge_payload, StateChallengeSlot, StateProofInput};
use sc_client_api::BlockchainEvents;
use sc_transaction_pool::TransactionPoolHandle;
use sp_api::ProvideRuntimeApi;
use sp_blockchain::{Error as ClientError, HeaderBackend};
use sp_consensus::{BlockOrigin, SyncOracle};
use sp_consensus_grandpa::{AuthoritySignature, KEY_TYPE as GRANDPA_KEY_TYPE};
use sp_core::{ed25519, H256};
use sp_keystore::{Error as KeystoreError, KeystorePtr};
use sp_runtime::{traits::Header as HeaderT, OpaqueExtrinsic};
use std::{
	collections::BTreeMap,
	sync::Arc,
	time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::Instant;

use super::common::{
	bare_extrinsic, compute_digest_at, has_quality_api_with_parent, submit_local_extrinsic,
	wait_pool_ready, PoolSubmitOutcome, StateReadError,
};
use crate::service::{FullBackend, FullClient};

const LOG_TARGET: &str = "state-challenge";
const HISTORICAL_SYNC_AGE_MS: u64 = 60_000;
const ACTIVE_CHALLENGE_WINDOW_BLOCKS: BlockNumber = 3;
const RETRY_DELAY: Duration = Duration::from_millis(500);
const KEY_REFRESH: Duration = Duration::from_secs(1);

type Assignment = StateChallengeSlot<AccountId>;
type ProofKey = (u32, u8, AccountId);
type Head = (H256, BlockNumber);

#[derive(Clone, Copy)]
enum AttemptState {
	Accepted { head: H256 },
	Retryable { head: H256, retry_at: Instant },
	Terminal { head: H256 },
}

struct PendingStateProof {
	xt: OpaqueExtrinsic,
	last_attempt: Option<AttemptState>,
}

struct ChallengeBlock {
	number: BlockNumber,
	assignments: Option<Vec<Assignment>>,
	proofs: BTreeMap<ProofKey, PendingStateProof>,
}

#[derive(Default)]
struct ChallengeWindow {
	blocks: BTreeMap<H256, ChallengeBlock>,
}

impl ChallengeWindow {
	// A partial walk can confirm new work but cannot disprove old membership.
	fn reconcile(
		&mut self,
		io: &impl ChallengeIo,
		head: Head,
		depth: BlockNumber,
		retry: &mut Option<Instant>,
	) -> Vec<Head> {
		let (mut hash, number) = head;
		let mut chain = Vec::new();
		for offset in 0..number.min(depth) {
			if offset > 0 {
				let Ok(parent) = io.parent(hash) else {
					schedule(retry, io.now() + RETRY_DELAY);
					return chain;
				};
				hash = parent;
			}
			chain.push((hash, number - offset));
		}
		self.blocks.retain(|hash, _| chain.iter().any(|(h, _)| h == hash));
		chain
	}
}

fn should_skip_historical_sync(origin: BlockOrigin, block_ts: u64, now_ms: u64) -> bool {
	matches!(origin, BlockOrigin::NetworkInitialSync)
		&& (block_ts == 0 || now_ms.saturating_sub(block_ts) > HISTORICAL_SYNC_AGE_MS)
}

trait ChallengeIo {
	fn now(&self) -> Instant {
		Instant::now()
	}
	fn best(&self) -> Head;
	fn syncing(&self) -> bool;
	fn block_timestamp(&self, hash: H256) -> Result<u64, ClientError>;
	fn historical(&self, hash: H256, origin: BlockOrigin) -> Result<bool, ClientError> {
		if origin != BlockOrigin::NetworkInitialSync || !self.supported(hash)? {
			return Ok(false);
		}
		let timestamp = self.block_timestamp(hash)?;
		let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
		Ok(should_skip_historical_sync(origin, timestamp, now.as_millis() as u64))
	}
	fn parent(&self, hash: H256) -> Result<H256, ClientError>;
	fn supported(&self, hash: H256) -> Result<bool, ClientError>;
	fn discover(&self, hash: H256, number: BlockNumber) -> Result<Vec<Assignment>, ClientError>;
	fn keys(&self) -> Vec<ed25519::Public>;
	fn digest(&self, hash: H256, assignment: &Assignment) -> Result<H256, StateReadError>;
	fn sign(&self, key: &ed25519::Public, payload: &[u8])
		-> Result<Option<ed25519::Signature>, KeystoreError>;
	fn landed(&self, head: H256, key: &ProofKey) -> Result<bool, ClientError>;
	async fn ready(&self, head: H256) -> bool;
	async fn submit(&self, head: H256, xt: OpaqueExtrinsic) -> PoolSubmitOutcome;
}

struct ClientIo {
	client: Arc<FullClient>,
	backend: Arc<FullBackend>,
	pool: Arc<TransactionPoolHandle<Block>>,
	keystore: KeystorePtr,
	sync_oracle: Arc<dyn SyncOracle + Send + Sync>,
}

impl ChallengeIo for ClientIo {
	fn best(&self) -> Head {
		let info = self.client.info();
		(info.best_hash, info.best_number)
	}

	fn syncing(&self) -> bool {
		self.sync_oracle.is_major_syncing()
	}

	fn block_timestamp(&self, hash: H256) -> Result<u64, ClientError> {
		Ok(self.client.runtime_api().block_timestamp(hash)?)
	}

	fn parent(&self, hash: H256) -> Result<H256, ClientError> {
		Ok(*self.client.expect_header(hash)?.parent_hash())
	}

	fn supported(&self, hash: H256) -> Result<bool, ClientError> {
		has_quality_api_with_parent(&self.client, hash)
	}

	fn discover(&self, hash: H256, number: BlockNumber) -> Result<Vec<Assignment>, ClientError> {
		Ok(self.client.runtime_api().challenges_at_block(hash, number)?)
	}

	fn keys(&self) -> Vec<ed25519::Public> {
		self.keystore.ed25519_public_keys(GRANDPA_KEY_TYPE)
	}

	fn digest(&self, hash: H256, a: &Assignment) -> Result<H256, StateReadError> {
		compute_digest_at(&self.backend, hash, a.session_index, a.slot, &a.validator)
	}

	fn sign(&self, key: &ed25519::Public, payload: &[u8])
		-> Result<Option<ed25519::Signature>, KeystoreError>
	{
		self.keystore.ed25519_sign(GRANDPA_KEY_TYPE, key, payload)
	}

	fn landed(&self, head: H256, key: &ProofKey) -> Result<bool, ClientError> {
		Ok(self.client.runtime_api()
			.state_proof_status(head, key.0, key.1, key.2.clone())?.is_some())
	}

	async fn ready(&self, head: H256) -> bool {
		wait_pool_ready(self.pool.as_ref(), head).await
	}

	async fn submit(&self, head: H256, xt: OpaqueExtrinsic) -> PoolSubmitOutcome {
		let (outcome, error) = submit_local_extrinsic(self.pool.as_ref(), head, xt).await;
		if let Some(err) = error {
			log::debug!(target: LOG_TARGET, "state proof at {head:?}: {outcome:?}: {err}");
		}
		outcome
	}
}

#[derive(Default)]
struct ChallengeService {
	window: ChallengeWindow,
	keys: Vec<ed25519::Public>,
	refresh_at: Option<Instant>,
	retry_at: Option<Instant>,
	pool_wait: Option<(H256, Instant)>,
	historical_head: Option<H256>,
	retry_historical: Option<H256>,
}

fn schedule(deadline: &mut Option<Instant>, at: Instant) {
	*deadline = Some(deadline.map_or(at, |old| old.min(at)));
}

impl ChallengeBlock {
	fn prepare(
		&mut self,
		io: &impl ChallengeIo,
		hash: H256,
		keys: &mut Vec<ed25519::Public>,
		refresh_at: &mut Option<Instant>,
		retry: &mut Option<Instant>,
	) {
		if self.assignments.is_none() {
			match io.supported(hash).and_then(|supported| {
				if supported { io.discover(hash, self.number) } else { Ok(Vec::new()) }
			}) {
				Ok(slots) => self.assignments = Some(slots),
				Err(err) => {
					log::debug!(target: LOG_TARGET, "challenge discovery at {hash:?}: {err}");
					schedule(retry, io.now() + RETRY_DELAY);
					return;
				},
			}
		}
		let Some(assignments) = &mut self.assignments else { return };
		// Drop only assignments the keystore permanently rejects on this block.
		assignments.retain(|a| {
			let key = (a.session_index, a.slot, a.validator.clone());
			if self.proofs.contains_key(&key) {
				return true;
			}
			let now = io.now();
			if refresh_at.is_none_or(|at| at <= now) {
				*keys = io.keys();
				*refresh_at = Some(now + KEY_REFRESH);
			}
			let target: &[u8] = a.grandpa_id.as_ref();
			let Some(public) = keys.iter().find(|k| AsRef::<[u8]>::as_ref(*k) == target) else {
				schedule(retry, refresh_at.unwrap_or(now + KEY_REFRESH));
				return true;
			};
			let digest = match io.digest(hash, a) {
				Ok(digest) => digest,
				Err(err) => {
					log::debug!(target: LOG_TARGET, "challenge digest at {hash:?}: {err}");
					schedule(retry, io.now() + RETRY_DELAY);
					return true;
				},
			};
			let payload = state_challenge_payload(a.session_index, a.slot, self.number, hash, digest);
			let signature = match io.sign(public, &payload) {
				Ok(Some(sig)) => AuthoritySignature::from(sig),
				Ok(None) | Err(KeystoreError::Unavailable) => {
					schedule(retry, refresh_at.unwrap_or(now + KEY_REFRESH));
					return true;
				},
				Err(KeystoreError::KeyNotSupported(_) | KeystoreError::ValidationError(_)) => {
					log::warn!(target: LOG_TARGET, "cannot sign challenge at {hash:?} slot {}", a.slot);
					return false;
				},
				Err(_) => {
					schedule(retry, io.now() + RETRY_DELAY);
					return true;
				},
			};
			let call = RuntimeCall::Validator(pallet_validator::Call::submit_state_proof {
				proof: StateProofInput {
					session_index: a.session_index,
					slot: a.slot,
					challenge_block: self.number,
					block_hash: hash,
					digest,
				},
				signature,
				id: a.grandpa_id.clone(),
			});
			self.proofs.insert(key, PendingStateProof { xt: bare_extrinsic(call), last_attempt: None });
			true
		});
	}
}

impl ChallengeService {
	async fn reconcile(&mut self, io: &impl ChallengeIo, origin: Option<BlockOrigin>) {
		let (best, number) = io.best();
		let now = io.now();
		if io.syncing() {
			self.window.blocks.clear();
			self.pool_wait = None;
			self.retry_at = Some(self.retry_at.filter(|at| *at > now).unwrap_or(now + KEY_REFRESH));
			return;
		}
		let retry_sync = self.retry_historical == Some(best);
		if retry_sync && origin.is_none() && self.retry_at.is_some_and(|at| at > now) {
			return;
		}
		self.retry_historical = None;
		if let Some(origin) = origin.or(retry_sync.then_some(BlockOrigin::NetworkInitialSync)) {
			match io.historical(best, origin) {
				Ok(historical) => self.historical_head = historical.then_some(best),
				Err(_) => {
					self.retry_historical = Some(best);
					self.retry_at = Some(now + RETRY_DELAY);
					return;
				},
			}
		}
		// The first child can answer its parent even after the wall-clock deadline.
		let depth = if self.historical_head == Some(best) {
			1
		} else {
			self.historical_head = None;
			ACTIVE_CHALLENGE_WINDOW_BLOCKS
		};
		let mut retry = None;
		let chain = self.window.reconcile(io, (best, number), depth, &mut retry);
		let mut ready = false;
		let mut waiting = self.pool_wait.filter(|(h, at)| *h == best && *at > now);
		for &(hash, height) in chain.iter().rev() {
			let block = self.window.blocks.entry(hash).or_insert_with(|| ChallengeBlock {
				number: height,
				assignments: None,
				proofs: BTreeMap::new(),
			});
			block.prepare(io, hash, &mut self.keys, &mut self.refresh_at, &mut retry);
			for (key, proof) in &mut block.proofs {
				match proof.last_attempt {
					Some(AttemptState::Accepted { head }) if head == best => continue,
					Some(AttemptState::Retryable { head, retry_at }) if head == best && now < retry_at => {
						schedule(&mut retry, retry_at);
						continue;
					},
					// A rejection from another pool view must not suppress a live descendant.
					Some(AttemptState::Terminal { head }) if head == best => continue,
					_ => {},
				}
				match io.landed(best, key) {
					Ok(true) => {
						proof.last_attempt = None;
						continue;
					},
					Ok(false) => {},
					Err(_) => {
						schedule(&mut retry, io.now() + RETRY_DELAY);
						continue;
					},
				}
				if waiting.is_none() && !ready {
					ready = io.ready(best).await;
					if !ready {
						waiting = Some((best, io.now() + RETRY_DELAY));
					}
				}
				if let Some((_, at)) = waiting {
					schedule(&mut retry, at);
					continue;
				}
				proof.last_attempt = match io.submit(best, proof.xt.clone()).await {
					PoolSubmitOutcome::Accepted => Some(AttemptState::Accepted { head: best }),
					PoolSubmitOutcome::Retryable => {
						let retry_at = io.now() + RETRY_DELAY;
						schedule(&mut retry, retry_at);
						Some(AttemptState::Retryable { head: best, retry_at })
					},
					// A different pool view may have rejected a proof that is still live here.
					PoolSubmitOutcome::Terminal if io.best().0 != best => {
						schedule(&mut retry, io.now());
						None
					},
					PoolSubmitOutcome::Terminal => match io.landed(best, key) {
						Ok(true) => None,
						Ok(false) => Some(AttemptState::Terminal { head: best }),
						Err(_) => {
							schedule(&mut retry, io.now() + RETRY_DELAY);
							None
						},
					},
					PoolSubmitOutcome::Unactionable => Some(AttemptState::Terminal { head: best }),
				};
			}
		}
		self.pool_wait = waiting;
		if retry.is_some() && let Some(at) = self.retry_at.filter(|at| *at > now) {
			schedule(&mut retry, at);
		}
		self.retry_at = retry;
	}
}

/// Sign local state-challenge responses until either best-chain notification stream closes.
pub async fn run_state_challenge_service(
	client: Arc<FullClient>,
	backend: Arc<FullBackend>,
	pool: Arc<TransactionPoolHandle<Block>>,
	keystore: KeystorePtr,
	sync_oracle: Arc<dyn SyncOracle + Send + Sync>,
) {
	let mut imports = client.import_notification_stream().ready_chunks(64);
	let mut finalities = client.finality_notification_stream();
	let io = ClientIo { client, backend, pool, keystore, sync_oracle };
	let mut service = ChallengeService::default();
	service.reconcile(&io, None).await;
	loop {
		let origin = tokio::select! {
			biased;
			_ = async {
				if let Some(at) = service.retry_at {
					tokio::time::sleep_until(at).await;
				} else {
					futures::future::pending::<()>().await;
				}
			} => None,
			event = finalities.next() => {
				if event.is_none() { break; }
				None
			},
			event = imports.next() => {
				let Some(batch) = event else { break };
				let Some(latest) = batch.iter().rev().find(|event| event.is_new_best) else {
					continue;
				};
				Some(latest.origin)
			},
		};
		service.reconcile(&io, origin).await;
	}
	log::error!(target: LOG_TARGET, "state challenge notification stream terminated");
}

#[cfg(test)]
#[path = "tests/state_challenge.rs"]
mod tests;
