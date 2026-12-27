//! Shared client, runtime-API, transaction-pool, and state-digest helpers for
//! node validator services.

use codec::Encode;
use numen_runtime::{
	apis::ValidatorQualityApi, opaque::Block, AccountId, RuntimeCall, UncheckedExtrinsic,
};
use pallet_validator::compute_state_challenge_digest;
use sc_client_api::{Backend as BackendT, TrieCacheContext};
use sc_transaction_pool::TransactionPoolHandle;
use sc_transaction_pool_api::{
	error::{Error as TxPoolError, IntoPoolError},
	TransactionPool, TransactionSource,
};
use sp_api::{ApiExt, ProvideRuntimeApi};
use sp_blockchain::{HeaderBackend, HeaderMetadata};
use sp_core::H256;
use sp_runtime::{traits::Header as HeaderT, OpaqueExtrinsic};
use sp_state_machine::backend::AsTrieBackend;
use std::time::Duration;

use crate::service::{FullBackend, FullClient};

/// Maximum time to wait for `ForkAwareTxPool::maintain` to publish a view for `head`.
pub(super) const POOL_READY_TIMEOUT: Duration = Duration::from_millis(500);

/// Return `true` only once both `hash` and, for non-genesis blocks, its parent
/// expose `ValidatorQualityApi`, skipping the `set_code` activation block before
/// migration runs.
pub(crate) fn has_quality_api_with_parent(
	client: &FullClient,
	hash: H256,
) -> Result<bool, sp_blockchain::Error> {
	let header = client.expect_header(hash)?;
	let api = client.runtime_api();
	Ok(api.has_api::<dyn ValidatorQualityApi<Block>>(hash)?
		&& (*header.number() == 0
			|| api.has_api::<dyn ValidatorQualityApi<Block>>(*header.parent_hash())?))
}

/// Only complete evaluations can be reused for another proposal on the same parent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Evaluation<T> {
	/// The result is conclusive, including a conclusive absence of a payload.
	Complete(T),
	/// The result can be used now but must be recomputed on the next request.
	Incomplete(T),
}

impl<T> Evaluation<T> {
	/// Combine dependent evaluations. Either stage can rule out memoization.
	pub(super) fn and_then<U>(self, f: impl FnOnce(T) -> Evaluation<U>) -> Evaluation<U> {
		match self {
			Self::Complete(value) => f(value),
			Self::Incomplete(value) => match f(value) {
				Evaluation::Complete(next) | Evaluation::Incomplete(next) => {
					Evaluation::Incomplete(next)
				},
			},
		}
	}

	/// Transform a value without losing its cache policy.
	pub(super) fn map<U>(self, f: impl FnOnce(T) -> U) -> Evaluation<U> {
		match self {
			Self::Complete(value) => Evaluation::Complete(f(value)),
			Self::Incomplete(value) => Evaluation::Incomplete(f(value)),
		}
	}
}

/// Return `true` when `ancestor` lies on the chain ending at `descendant`.
pub(crate) fn is_ancestor_of<B>(
	backend: &B,
	ancestor: H256,
	descendant: H256,
) -> Result<bool, sp_blockchain::Error>
where
	B: HeaderBackend<Block> + HeaderMetadata<Block, Error = sp_blockchain::Error>,
{
	if ancestor == descendant {
		return Ok(true);
	}
	sp_blockchain::tree_route(backend, ancestor, descendant)
		.map(|route| route.retracted().is_empty())
}

/// Wait up to `timeout` for the transaction pool to expose a view at `at`.
pub(crate) async fn wait_pool_ready_with_timeout<P: TransactionPool<Block = Block> + ?Sized>(
	pool: &P,
	at: H256,
	timeout: Duration,
) -> bool {
	tokio::time::timeout(timeout, pool.ready_at(at))
		.await
		.is_ok()
}

/// Wait up to [`POOL_READY_TIMEOUT`] for the transaction pool to expose a view at `at`.
pub(crate) async fn wait_pool_ready(pool: &TransactionPoolHandle<Block>, at: H256) -> bool {
	wait_pool_ready_with_timeout(pool, at, POOL_READY_TIMEOUT).await
}

/// Wrap `call` into an unsigned opaque runtime extrinsic.
pub(crate) fn bare_extrinsic(call: RuntimeCall) -> OpaqueExtrinsic {
	let xt: UncheckedExtrinsic = sp_runtime::generic::UncheckedExtrinsic::new_bare(call).into();
	xt.into()
}

/// Pool classification independent of the caller's retry schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PoolSubmitOutcome {
	/// The pool accepted the extrinsic.
	Accepted,
	/// A later view may accept this extrinsic.
	Retryable,
	/// The pool cannot act on this submission.
	Unactionable,
	/// Retrying the same extrinsic is unlikely to succeed.
	Terminal,
}

/// Classify a pool rejection for local validator submissions.
pub(super) fn classify_pool_error(err: &TxPoolError) -> PoolSubmitOutcome {
	use sp_runtime::transaction_validity::InvalidTransaction;

	match err {
		TxPoolError::Unactionable => PoolSubmitOutcome::Unactionable,
		err if err.is_retriable() => PoolSubmitOutcome::Retryable,
		TxPoolError::AlreadyImported(_)
		| TxPoolError::TooLowPriority { .. }
		| TxPoolError::InvalidTransaction(InvalidTransaction::Future) => PoolSubmitOutcome::Retryable,
		_ => PoolSubmitOutcome::Terminal,
	}
}

/// Preserve the diagnostic and treat non-pool failures as transient.
pub(super) fn classify_submit_error<E: IntoPoolError>(err: E) -> (PoolSubmitOutcome, String) {
	let msg = err.to_string();
	let outcome = match err.into_pool_error() {
		Ok(pool_err) => classify_pool_error(&pool_err),
		Err(_) => PoolSubmitOutcome::Retryable,
	};
	(outcome, msg)
}

/// Submit once at the selected view, leaving logging and retry scheduling to the caller.
pub(super) async fn submit_local_extrinsic(
	pool: &TransactionPoolHandle<Block>,
	at: H256,
	xt: OpaqueExtrinsic,
) -> (PoolSubmitOutcome, Option<String>) {
	match pool.submit_one(at, TransactionSource::Local, xt).await {
		Ok(_) => (PoolSubmitOutcome::Accepted, None),
		Err(err) => {
			let (outcome, msg) = classify_submit_error(err);
			(outcome, Some(msg))
		},
	}
}

/// Failures while opening or walking a challenge snapshot.
#[derive(Debug)]
pub(super) enum StateReadError {
	/// State is missing or pruned.
	MissingState(sp_blockchain::Error),
	/// The backend failed without establishing absence.
	Backend(sp_blockchain::Error),
	/// The state was opened but the walk failed.
	Walk(pallet_validator::StateChallengeError),
}

impl From<sp_blockchain::Error> for StateReadError {
	fn from(error: sp_blockchain::Error) -> Self {
		match error {
			sp_blockchain::Error::UnknownBlock(_) | sp_blockchain::Error::MissingHeader(_) =>
				Self::MissingState(error),
			_ => Self::Backend(error),
		}
	}
}

impl std::fmt::Display for StateReadError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::MissingState(err) | Self::Backend(err) => err.fmt(f),
			Self::Walk(err) => write!(f, "trie walk failed: {err:?}"),
		}
	}
}

/// Compute the scheduled challenge digest from local state at the challenge block.
pub(super) fn compute_digest_at(
	backend: &FullBackend,
	block_hash: H256,
	session_index: u32,
	slot: u8,
	validator: &AccountId,
) -> Result<H256, StateReadError> {
	let state = backend.state_at(block_hash, TrieCacheContext::Untrusted)?;
	let trie_backend = state.as_trie_backend();
	let root = *trie_backend.root();
	compute_state_challenge_digest(
		trie_backend.essence(),
		root,
		block_hash,
		session_index,
		slot,
		&validator.encode(),
	)
	.map_err(StateReadError::Walk)
}
