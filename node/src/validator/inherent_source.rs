//! Block-author `valqual0` inherent data provider coordinating staged GRANDPA
//! commits with parent-state fraud scanning and background justification collection.

use codec::Decode;
use futures::StreamExt;
use numen_runtime::{
	opaque::{Block, Header},
	BlockNumber,
};
use pallet_validator::{InherentError, ValidatorInherentPayload, INHERENT_IDENTIFIER};
use sc_client_api::BlockchainEvents;
use sc_consensus_grandpa::{GrandpaJustificationStream, SharedAuthoritySet};
use sp_blockchain::HeaderBackend;
use sp_consensus::{BlockOrigin, SyncOracle};
use sp_consensus_grandpa::SetId;
use sp_core::H256;
use sp_inherents::{InherentData, InherentIdentifier};
use sp_runtime::traits::Header as HeaderT;
use std::sync::{Arc, Mutex};

use super::{
	common::{has_quality_api_with_parent, Evaluation},
	fraud_scanner::{FraudScanner, InherentPayload},
	staged_commits::{CommitContext, PreparedCommitInherent, StagedCommitBuffer},
};
use crate::service::{FullBackend, FullClient};

const LOG_TARGET: &str = "grandpa-commit-collector";
const JUSTIFICATION_QUEUE_WARN_THRESHOLD: usize = 100_000;

#[derive(Debug, PartialEq, Eq)]
struct MemoizedInherent {
	parent_hash: H256,
	seq: u64,
	local_set_id: SetId,
	payload: Arc<Option<InherentPayload>>,
}

/// Collector updates and memo publication share the same generation lock.
#[derive(Default)]
pub(super) struct AuthoringState {
	/// Verified justifications visible to the author.
	pub(super) staged_commits: StagedCommitBuffer,
	memoized: Option<MemoizedInherent>,
}

impl AuthoringState {
	fn cached(&self, parent: H256, local_set_id: SetId) -> Option<Arc<Option<InherentPayload>>> {
		self.memoized.as_ref()
			.filter(|m| {
				m.parent_hash == parent && m.seq == self.staged_commits.seq()
					&& m.local_set_id == local_set_id
			})
			.map(|m| Arc::clone(&m.payload))
	}
}

fn commit_to_inherent_payload(commit: PreparedCommitInherent) -> InherentPayload {
	ValidatorInherentPayload::AnchorCommit {
		set_id: commit.set_id,
		round: commit.round,
		commit: commit.commit,
		votes_ancestries: commit.votes_ancestries,
	}
}

fn select_inherent_payload(
	commit: Option<PreparedCommitInherent>,
	fraud: impl FnOnce() -> Evaluation<Arc<Option<InherentPayload>>>,
) -> Evaluation<Arc<Option<InherentPayload>>> {
	if commit.as_ref().is_some_and(|c| c.is_urgent) {
		return Evaluation::Complete(Arc::new(commit.map(commit_to_inherent_payload)));
	}
	fraud().map(|proof| {
		if proof.is_some() || commit.is_none() {
			proof
		} else {
			Arc::new(commit.map(commit_to_inherent_payload))
		}
	})
}

/// Inherent data provider injecting at most one optional `valqual0` validator
/// quality inherent payload into a newly proposed block.
pub struct ValidatorInherentDataProvider(
	/// Payload chosen for the proposed block, if any.
	pub Option<InherentPayload>,
);

#[async_trait::async_trait]
impl sp_inherents::InherentDataProvider for ValidatorInherentDataProvider {
	async fn provide_inherent_data(
		&self,
		inherent_data: &mut InherentData,
	) -> Result<(), sp_inherents::Error> {
		if let Some(ref payload) = self.0 {
			inherent_data.put_data(INHERENT_IDENTIFIER, payload)?;
		}
		Ok(())
	}

	async fn try_handle_error(
		&self,
		identifier: &InherentIdentifier,
		mut error: &[u8],
	) -> Option<Result<(), sp_inherents::Error>> {
		if *identifier != INHERENT_IDENTIFIER {
			return None;
		}
		let msg = match InherentError::decode(&mut error) {
			Ok(err) => format!("validator inherent rejected {:?}", err),
			Err(_) => "undecodable validator inherent error".to_string(),
		};
		Some(Err(sp_inherents::Error::Application(Box::from(msg))))
	}
}

/// Shared block-author state staging verified GRANDPA commits and scanning
/// parent runtime storage for state-challenge fraud proofs.
pub struct ValidatorInherentSource {
	client: Arc<FullClient>,
	shared_authority_set: SharedAuthoritySet<H256, BlockNumber>,
	state: Mutex<AuthoringState>,
	fraud_scanner: FraudScanner,
}

// A collector update or handoff can invalidate selection but never the parent-specific scan.
fn propose(
	state: &Mutex<AuthoringState>,
	parent: H256,
	current_local_set_id: impl Fn() -> SetId,
	mut select: impl FnMut() -> Result<
		(u64, SetId, Evaluation<Option<PreparedCommitInherent>>),
		sp_blockchain::Error,
	>,
	scan: impl FnOnce() -> Evaluation<Option<InherentPayload>>,
) -> Result<ValidatorInherentDataProvider, sp_blockchain::Error> {
	let fraud = std::cell::LazyCell::new(|| scan().map(Arc::new));
	let mut evaluate = || {
		let (seq, local_set_id, prepared) = select()?;
		let result = prepared.and_then(|commit| {
			select_inherent_payload(commit, || (*fraud).clone())
		});
		let mut guard = state.lock()
			.map_err(|_| sp_blockchain::Error::Backend("authoring lock poisoned".into()))?;
		let current = guard.staged_commits.seq() == seq && current_local_set_id() == local_set_id;
		let payload = match result {
			Evaluation::Complete(payload) if current => {
				guard.memoized = Some(MemoizedInherent {
					parent_hash: parent,
					seq,
					local_set_id,
					payload: Arc::clone(&payload),
				});
				payload
			},
			Evaluation::Complete(payload) | Evaluation::Incomplete(payload) => payload,
		};
		Ok::<_, sp_blockchain::Error>((current, payload))
	};
	let (current, first) = evaluate()?;
	let chosen = if current { first } else { evaluate()?.1 };
	Ok(ValidatorInherentDataProvider(Arc::unwrap_or_clone(chosen)))
}

impl ValidatorInherentSource {
	/// Create a new inherent source backed by `client`, `backend`, and `shared_authority_set`.
	pub fn new(
		client: Arc<FullClient>,
		backend: Arc<FullBackend>,
		shared_authority_set: SharedAuthoritySet<H256, BlockNumber>,
	) -> Self {
		let fraud_scanner = FraudScanner::new(client.clone(), backend);
		Self {
			client,
			shared_authority_set,
			state: Mutex::new(AuthoringState::default()),
			fraud_scanner,
		}
	}

	fn context_at(&self, hash: H256) -> Result<Option<CommitContext<'_>>, sp_blockchain::Error> {
		if !has_quality_api_with_parent(&self.client, hash)? {
			return Ok(None);
		}
		Ok(Some(CommitContext::load(
			&self.client,
			&self.shared_authority_set,
			hash,
		)?))
	}

	fn maintain_staged_commits(&self) -> Result<(), sp_blockchain::Error> {
		if let Some(context) = self.context_at(self.client.info().best_hash)? {
			let pruned = context.prune_staged_commits(&self.state);
			context.seed_best_justification(&self.state)?;
			pruned?;
		}
		Ok(())
	}

	fn note_justification(
		&self,
		just: sp_consensus_grandpa::GrandpaJustification<Header>,
	) -> Result<(), sp_blockchain::Error> {
		if let Some(context) = self.context_at(self.client.info().best_hash)? {
			context.note_justification(&self.state, just)?;
		}
		Ok(())
	}

	/// Build the inherent data provider for a block authored on top of `parent_hash`.
	pub fn provider_at(&self, parent_hash: H256) -> ValidatorInherentDataProvider {
		let cached = self.state.lock().ok()
			.and_then(|s| s.cached(parent_hash, self.shared_authority_set.set_id()));
		if let Some(payload) = cached {
			return ValidatorInherentDataProvider((*payload).clone());
		}
		self.proposal(parent_hash).unwrap_or_else(|err| {
			log::debug!(target: LOG_TARGET, "incomplete validator proposal at {parent_hash:?}: {err}");
			ValidatorInherentDataProvider(None)
		})
	}

	fn proposal(&self, parent: H256) -> Result<ValidatorInherentDataProvider, sp_blockchain::Error> {
		let Some(mut context) = self.context_at(parent)? else {
			return Ok(ValidatorInherentDataProvider(None));
		};
		let number = *self.client.expect_header(parent)?.number();
		let limits = *context.limits();
		propose(
			&self.state,
			parent,
			|| self.shared_authority_set.set_id(),
			|| {
				let set_id = context.refresh_history(&self.shared_authority_set);
				let (seq, prepared) = context.prepare_commit_inherent_at(&self.state, number)?;
				Ok((seq, set_id, prepared))
			},
			|| self.fraud_scanner.find_first_fraud_at(parent, number, &limits),
		)
	}
}

/// Spawnable miner-only background task staging GRANDPA finality justifications
/// into [`ValidatorInherentSource`] for block-author `valqual0` inherents.
///
/// Each input keeps the staged view current. A closed stream ends this essential
/// task so the supervisor detects that authoring has lost a source of updates.
pub async fn run_commit_collector(
	client: Arc<FullClient>,
	justification_stream: GrandpaJustificationStream<Block>,
	sync_oracle: Arc<dyn SyncOracle + Send + Sync>,
	inherent_source: Arc<ValidatorInherentSource>,
) {
	let mut justifications = justification_stream.subscribe(JUSTIFICATION_QUEUE_WARN_THRESHOLD);
	let mut imports = client.import_notification_stream();
	let mut finalities = client.finality_notification_stream();

	let maintain = || {
		if !sync_oracle.is_major_syncing()
			&& let Err(err) = inherent_source.maintain_staged_commits()
		{
			log::debug!(target: LOG_TARGET, "could not refresh staged commits: {err}");
		}
	};
	maintain();
	loop {
		tokio::select! {
			maybe_import = imports.next() => {
				let Some(notification) = maybe_import else {
					log::error!(target: LOG_TARGET, "commit collector import stream terminated");
					break;
				};
				if notification.is_new_best && notification.origin != BlockOrigin::NetworkInitialSync {
					maintain();
				}
			}
			maybe_finality = finalities.next() => {
				if maybe_finality.is_none() {
					log::error!(target: LOG_TARGET, "commit collector finality stream terminated");
					break;
				}
				maintain();
			}
			maybe_just = justifications.next() => {
				let Some(just) = maybe_just else {
					log::error!(target: LOG_TARGET, "commit collector justification stream terminated");
					break;
				};
				if !sync_oracle.is_major_syncing()
					&& let Err(err) = inherent_source.note_justification(just.justification)
				{
					log::debug!(target: LOG_TARGET, "could not stage justification: {err}");
				}
			}
		}
	}
}

#[cfg(test)]
#[path = "tests/inherent_source.rs"]
mod tests;
