//! Parent-state scanner verifying unchallenged state-challenge proofs and
//! building bounded fraud-proof inherents for block authors.

use codec::Encode;
use numen_runtime::{apis::ValidatorQualityApi, opaque::Header, AccountId, BlockNumber};
use pallet_validator::{
	compute_state_challenge_digest_with_proof, ProtocolLimits, UnchallengedStateProof,
	ValidatorInherentPayload,
};
use sc_client_api::{Backend as BackendT, TrieCacheContext};
use sp_api::ProvideRuntimeApi;
use sp_core::H256;
use sp_state_machine::backend::AsTrieBackend;
use std::{
	collections::{HashMap, VecDeque},
	sync::{Arc, Mutex},
	time::{Duration, Instant},
};

use super::common::{compute_digest_at, is_ancestor_of, Evaluation, StateReadError};
use crate::service::{FullBackend, FullClient};

const LOG_TARGET: &str = "state-challenge";
/// Maximum number of retained challenge digests across forks.
const DIGEST_CACHE_CAPACITY: usize = 16_384;
/// Includes both digest and proof-recording walks, even on failure.
const MAX_WALKS: usize = 8;
const STATE_RETRY_DELAY: Duration = Duration::from_secs(2);

/// Identifies one validator challenge on one fork.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct ChallengeKey {
	/// Session that scheduled the challenge.
	session_index: u32,
	/// Assigned slot in that session.
	slot: u8,
	/// Validator whose submitted digest is being verified.
	offender: AccountId,
	/// Hash of the block whose state was challenged.
	block_hash: H256,
}

/// Proof record returned by the parent runtime.
type UnchallengedStateProofEntry = UnchallengedStateProof<AccountId, BlockNumber>;
/// A concrete validator inherent for the node's block and account types.
pub(super) type InherentPayload = ValidatorInherentPayload<AccountId, Header>;

/// Reusable result of a state walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CachedStateDigest {
	/// Digest computed from the challenge block's state.
	Computed(H256),
	/// Historical state or proof data is unavailable locally.
	RetryAfter { until: Instant, expected: Option<H256> },
}

/// FIFO digest cache with session-based pruning.
struct BoundedDigestCache {
	capacity: usize,
	lowest_session: Option<u32>,
	order: VecDeque<ChallengeKey>,
	map: HashMap<ChallengeKey, CachedStateDigest>,
	resume: Option<ChallengeKey>,
}

impl BoundedDigestCache {
	/// Create an empty cache with a fixed entry limit.
	fn new(capacity: usize) -> Self {
		Self {
			capacity,
			lowest_session: None,
			order: VecDeque::with_capacity(capacity),
			map: HashMap::with_capacity(capacity),
			resume: None,
		}
	}

	/// Expiring a missing snapshot must not reset the cooldown or lose a known digest.
	fn lookup(&mut self, key: &ChallengeKey, now: Instant) -> Option<CachedStateDigest> {
		let value = self.map.get(key).copied()?;
		match value {
			CachedStateDigest::RetryAfter { until, expected } if now >= until => {
				if let Some(digest) = expected {
					let restored = CachedStateDigest::Computed(digest);
					self.map.insert(key.clone(), restored);
					Some(restored)
				} else {
					self.map.remove(key);
					self.order.retain(|old| old != key);
					None
				}
			},
			_ => Some(value),
		}
	}

	/// Number of retained challenge keys.
	#[cfg(test)]
	fn len(&self) -> usize {
		self.map.len()
	}

	/// Update a known challenge or evict the oldest entry at capacity.
	fn insert(&mut self, key: ChallengeKey, value: CachedStateDigest) {
		if self.capacity == 0 {
			return;
		}
		if let Some(existing) = self.map.get_mut(&key) {
			*existing = value;
			return;
		}
		if self.map.len() >= self.capacity
			&& let Some(evicted) = self.order.pop_front()
		{
			self.map.remove(&evicted);
		}
		self.lowest_session = Some(
			self.lowest_session
				.map_or(key.session_index, |low| low.min(key.session_index)),
		);
		self.order.push_back(key.clone());
		self.map.insert(key, value);
	}

	/// Evict sessions older than the earliest outstanding proof.
	fn prune_before_session(&mut self, min_session: u32) {
		if self
			.lowest_session
			.is_none_or(|lowest| lowest >= min_session)
		{
			return;
		}
		self.order.retain(|key| {
			if key.session_index < min_session {
				self.map.remove(key);
				false
			} else {
				true
			}
		});
		debug_assert_eq!(self.order.len(), self.map.len());
		self.lowest_session = self.order.iter().map(|key| key.session_index).min();
	}
}

enum ProofError {
	Read(StateReadError),
	NodeLimit,
}

trait ScannerBackend {
	fn ancestor(&self, hash: H256, parent: H256) -> Result<bool, sp_blockchain::Error>;
	fn digest(&self, key: &ChallengeKey) -> Result<H256, StateReadError>;
	fn proof(&self, key: &ChallengeKey) -> Result<(H256, Vec<Vec<u8>>), ProofError>;
	fn header(&self, hash: H256) -> Result<Option<Header>, sp_blockchain::Error>;
}

impl From<&UnchallengedStateProofEntry> for ChallengeKey {
	fn from(entry: &UnchallengedStateProofEntry) -> Self {
		Self {
			session_index: entry.session_index,
			slot: entry.slot,
			offender: entry.validator.clone(),
			block_hash: entry.block_hash,
		}
	}
}

fn scan_unchallenged_proofs(
	cache: &Mutex<BoundedDigestCache>,
	io: &impl ScannerBackend,
	parent: H256,
	parent_number: BlockNumber,
	hash_window: BlockNumber,
	entries: &[UnchallengedStateProofEntry],
	now: Instant,
) -> Evaluation<Option<InherentPayload>> {
	let start = {
		let Ok(mut guard) = cache.lock() else { return Evaluation::Incomplete(None) };
		if let Some(min) = entries.iter().map(|e| e.session_index).min() {
			guard.prune_before_session(min);
		}
		guard.resume.take()
			.and_then(|key| entries.iter().position(|e| ChallengeKey::from(e) == key))
			.unwrap_or(0)
	};

	let next = parent_number.saturating_add(1);
	let mut remaining = MAX_WALKS;
	let mut incomplete = false;
	let mut result = None;
	for entry in entries[start..].iter().chain(&entries[..start]) {
		if entry.challenge_block == 0 || entry.challenge_block > parent_number
			|| next.saturating_sub(entry.challenge_block) > hash_window
		{
			continue;
		}
		let key = ChallengeKey::from(entry);
		let mut expected = {
			let Ok(mut guard) = cache.lock() else { return Evaluation::Incomplete(None) };
			match guard.lookup(&key, now) {
				Some(CachedStateDigest::Computed(digest)) => Some(digest),
				Some(CachedStateDigest::RetryAfter { .. }) => {
					incomplete = true;
					continue;
				},
				None => None,
			}
		};
		if expected == Some(entry.digest) {
			continue;
		}
		match io.ancestor(key.block_hash, parent) {
			Ok(false) => continue,
			Err(_) => {
				incomplete = true;
				continue;
			},
			Ok(true) => {},
		}

		let save = |value| {
			if let Ok(mut guard) = cache.lock() {
				guard.insert(key.clone(), value);
			}
		};
		let cooldown = |expected| save(CachedStateDigest::RetryAfter {
			until: now + STATE_RETRY_DELAY,
			expected,
		});
		if expected.is_none() && remaining > 0 {
			remaining -= 1;
			match io.digest(&key) {
				Ok(digest) => {
					expected = Some(digest);
					save(CachedStateDigest::Computed(digest));
					if entry.digest == digest {
						continue;
					}
				},
				Err(err) => {
					incomplete = true;
					if matches!(err, StateReadError::MissingState(_)) {
						cooldown(None);
					}
					log::debug!(target: LOG_TARGET, "challenge digest unavailable: {err}");
					continue;
				},
			}
		}
		if remaining == 0 {
			if let Ok(mut guard) = cache.lock() {
				guard.resume = Some(key);
			}
			return Evaluation::Incomplete(None);
		}

		remaining -= 1;
		let (_, proof_nodes) = match io.proof(&key) {
			Ok(pair) => pair,
			Err(ProofError::NodeLimit) => continue,
			Err(ProofError::Read(err)) => {
				incomplete = true;
				if matches!(err, StateReadError::MissingState(_)) {
					cooldown(expected);
				}
				log::debug!(target: LOG_TARGET, "challenge proof unavailable: {err}");
				continue;
			},
		};
		let header = match io.header(key.block_hash) {
			Ok(Some(header)) => header,
			Ok(None) => {
				incomplete = true;
				cooldown(expected);
				continue;
			},
			Err(_) => {
				incomplete = true;
				continue;
			},
		};
		log::warn!(target: LOG_TARGET, "state challenge fraud at #{} session={} slot={}",
			entry.challenge_block, key.session_index, key.slot);
		result = Some(ValidatorInherentPayload::ChallengeStateProof {
			session_index: key.session_index,
			slot: key.slot,
			offender: key.offender,
			header,
			proof_nodes,
		});
		break;
	}
	if incomplete { Evaluation::Incomplete(result) } else { Evaluation::Complete(result) }
}

fn build_fraud_proof_at(
	backend: &FullBackend,
	key: &ChallengeKey,
	limits: &ProtocolLimits<BlockNumber>,
) -> Result<(H256, Vec<Vec<u8>>), ProofError> {
	let state = backend
		.state_at(key.block_hash, TrieCacheContext::Untrusted)
		.map_err(|err| ProofError::Read(err.into()))?;
	let trie_backend = state.as_trie_backend();
	let root = *trie_backend.root();

	let (expected, raw_nodes) = compute_state_challenge_digest_with_proof(
		trie_backend.essence(),
		root,
		key.block_hash,
		key.session_index,
		key.slot,
		&key.offender.encode(),
	)
	.map_err(|err| ProofError::Read(StateReadError::Walk(err)))?;

	if raw_nodes.len() > limits.max_state_proof_nodes as usize
		|| raw_nodes
			.iter()
			.any(|node| node.len() > limits.max_state_proof_node_size as usize)
	{
		return Err(ProofError::NodeLimit);
	}
	Ok((expected, raw_nodes))
}

struct ParentBackend<'a> {
	scanner: &'a FraudScanner,
	limits: &'a ProtocolLimits<BlockNumber>,
}

impl ScannerBackend for ParentBackend<'_> {
	fn ancestor(&self, hash: H256, parent: H256) -> Result<bool, sp_blockchain::Error> {
		is_ancestor_of(self.scanner.client.as_ref(), hash, parent)
	}

	fn digest(&self, key: &ChallengeKey) -> Result<H256, StateReadError> {
		compute_digest_at(&self.scanner.backend, key.block_hash, key.session_index, key.slot, &key.offender)
	}

	fn proof(&self, key: &ChallengeKey) -> Result<(H256, Vec<Vec<u8>>), ProofError> {
		build_fraud_proof_at(&self.scanner.backend, key, self.limits)
	}

	fn header(&self, hash: H256) -> Result<Option<Header>, sp_blockchain::Error> {
		self.scanner.client.header(hash)
	}
}

/// Cached scanner inspecting parent runtime `StateProofs` for fraud challenges.
pub(super) struct FraudScanner {
	client: Arc<FullClient>,
	backend: Arc<FullBackend>,
	digest_cache: Mutex<BoundedDigestCache>,
}

impl FraudScanner {
	/// Start with a cold digest cache.
	pub(super) fn new(client: Arc<FullClient>, backend: Arc<FullBackend>) -> Self {
		Self {
			client,
			backend,
			digest_cache: Mutex::new(BoundedDigestCache::new(DIGEST_CACHE_CAPACITY)),
		}
	}

	/// Scan outstanding proofs using the limits at the proposal parent.
	pub(super) fn find_first_fraud_at(
		&self,
		parent_hash: H256,
		parent_number: BlockNumber,
		limits: &ProtocolLimits<BlockNumber>,
	) -> Evaluation<Option<InherentPayload>> {
		let Ok(unchallenged) = self
			.client
			.runtime_api()
			.unchallenged_state_proofs(parent_hash)
		else {
			return Evaluation::Incomplete(None);
		};
		scan_unchallenged_proofs(
			&self.digest_cache,
			&ParentBackend { scanner: self, limits },
			parent_hash,
			parent_number,
			limits.block_hash_count,
			&unchallenged,
			Instant::now(),
		)
	}
}

#[cfg(test)]
#[path = "tests/fraud_scanner.rs"]
mod tests;
