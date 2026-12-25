//! Shared mock blockchain backend and GRANDPA vote builders for node validator tests.

use finality_grandpa::SignedPrecommit;
use numen_runtime::{
	opaque::{Block, Header},
	BlockNumber, Runtime,
};
use sp_blockchain::{BlockStatus, CachedHeaderMetadata, Error as ClientError, HeaderBackend, HeaderMetadata, Info};
use sp_consensus_grandpa::{
	localized_payload, AuthorityId, AuthoritySignature, Message, Precommit, SetId,
};
use sp_core::{ed25519, Pair, H256};
use sp_runtime::traits::Header as HeaderT;
use std::collections::HashMap;

/// Shared ancestry budget for constructing test justifications.
pub(super) const ANCESTRY_LIMIT: usize = 64;

/// Retention window for boundary tests using the test build of the runtime.
pub(super) fn block_hash_window() -> BlockNumber {
	<Runtime as frame_system::Config>::BlockHashCount::get()
}

/// In-memory header tree for canonicality and reorganization tests.
#[derive(Default)]
pub(super) struct MockTreeBackend {
	/// Headers indexed by their computed block hashes.
	pub(super) headers: HashMap<H256, Header>,
	genesis: H256,
	best_hash: H256,
	best_number: BlockNumber,
}

impl MockTreeBackend {
	/// Add a header distinguished from its siblings by the supplied tag.
	pub(super) fn insert(&mut self, number: BlockNumber, parent: H256, tag: u8) -> H256 {
		let hdr = Header::new(
			number,
			H256::zero(),
			H256::repeat_byte(tag),
			parent,
			Default::default(),
		);
		let hash = hdr.hash();
		if number == 0 {
			self.genesis = hash;
		}
		self.headers.insert(hash, hdr);
		self.best_hash = hash;
		self.best_number = number;
		hash
	}

	/// Select the tip to expose through the backend info query.
	pub(super) fn set_best(&mut self, hash: H256, number: BlockNumber) {
		self.best_hash = hash;
		self.best_number = number;
	}
}

impl HeaderBackend<Block> for MockTreeBackend {
	fn header(&self, hash: H256) -> Result<Option<Header>, ClientError> {
		Ok(self.headers.get(&hash).cloned())
	}

	fn info(&self) -> Info<Block> {
		Info {
			best_hash: self.best_hash,
			best_number: self.best_number,
			genesis_hash: self.genesis,
			finalized_hash: self.genesis,
			finalized_number: 0,
			finalized_state: None,
			number_leaves: 1,
			block_gap: None,
		}
	}

	fn status(&self, hash: H256) -> Result<BlockStatus, ClientError> {
		Ok(if self.headers.contains_key(&hash) {
			BlockStatus::InChain
		} else {
			BlockStatus::Unknown
		})
	}

	fn number(&self, hash: H256) -> Result<Option<BlockNumber>, ClientError> {
		Ok(self.headers.get(&hash).map(|h| *h.number()))
	}

	fn hash(&self, number: BlockNumber) -> Result<Option<H256>, ClientError> {
		Ok(self
			.headers
			.iter()
			.find(|(_, h)| *h.number() == number)
			.map(|(hash, _)| *hash))
	}
}

impl HeaderMetadata<Block> for MockTreeBackend {
	type Error = ClientError;

	fn header_metadata(
		&self,
		hash: H256,
	) -> Result<CachedHeaderMetadata<Block>, Self::Error> {
		self.headers
			.get(&hash)
			.map(CachedHeaderMetadata::from)
			.ok_or_else(|| ClientError::UnknownBlock(format!("{hash:?}")))
	}

	fn insert_header_metadata(
		&self,
		_hash: H256,
		_header_metadata: CachedHeaderMetadata<Block>,
	) {
	}

	fn remove_header_metadata(&self, _hash: H256) {}
}


/// Sign a localized precommit for a test set, round, and target.
pub(super) fn sample_signed_precommit(
	pair: &ed25519::Pair,
	set_id: SetId,
	round: u64,
	target_number: BlockNumber,
	target_hash: H256,
) -> SignedPrecommit<H256, BlockNumber, AuthoritySignature, AuthorityId> {
	let precommit = Precommit::<Header> { target_hash, target_number };
	let payload =
		localized_payload(round, set_id, &Message::<Header>::Precommit(precommit.clone()));
	let signature = AuthoritySignature::from(pair.sign(&payload));
	SignedPrecommit {
		precommit,
		signature,
		id: AuthorityId::from(pair.public()),
	}
}

