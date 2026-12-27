//! Deterministic 128-step state-tree branch random walk shared by the WASM
//! runtime fraud verifier and the native full-node challenger.

use alloc::{collections::BTreeMap, vec, vec::Vec};
use codec::Encode;
use hash_db::HashDBRef;
use sp_core::H256;
use sp_runtime::traits::{BlakeTwo256, Hash};
use sp_trie::{DBValue, LayoutV1, StorageProof, TrieLayout};
use trie_db::{
	node::{Node, NodeHandle, Value},
	NibbleSlice, NibbleVec, NodeCodec as NodeCodecT,
};

/// Domain prefix separating state challenge payloads from GRANDPA vote encodings.
///
/// The first byte is `0x4e` (`'N'`), disjoint from GRANDPA `Message` enum
/// discriminants (`0x00`, `0x01`, `0x02`).
pub const STATE_CHALLENGE_DOMAIN: &[u8; 12] = b"NUMN_CHAL_V1";

/// Domain prefix for deriving staggered challenge block heights.
pub const STATE_SLOT_DOMAIN: &[u8; 12] = b"NUMN_SLOT_V1";

/// Number of serial root-to-leaf random walks across the state trie.
pub const STATE_CHALLENGE_STEPS: usize = 128;

/// Number of challenge slots assigned to each sitting validator per session.
pub const CHALLENGES_PER_SESSION: u8 = 2;

const SESSION_END_MARGIN: u32 = 5;
pub(crate) const MAX_TRIE_WALK_DEPTH: usize = 512;

/// Maximum cumulative key length per walk, including branch nibbles.
pub const MAX_TRIE_WALK_KEY_BYTES: usize = 512;

/// Errors returned while executing or verifying a state-tree challenge.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StateChallengeError {
	/// Provided storage proof could not decode or lacked required trie nodes.
	TrieError,
	/// State trie contained no keys at all.
	EmptyTrie,
	/// Leaf or branch value hash could not be decoded.
	MissingValueHash,
}

/// Compute the deterministic block number for `(session_seed, validator, slot)`.
///
/// Splits the usable window of a session into two disjoint halves so every
/// sitting validator is challenged twice per session without burst congestion.
pub fn challenge_block_for_validator(
	session_start: u32,
	session_period: u32,
	session_seed: H256,
	validator_encoded: &[u8],
	slot: u8,
) -> Option<u32> {
	if slot >= CHALLENGES_PER_SESSION || session_period < 5 {
		return None;
	}

	let usable = session_period
		.saturating_sub(SESSION_END_MARGIN)
		.saturating_sub(1)
		.max(2);
	let first_half = (usable / 2).max(1);
	let second_half = usable.saturating_sub(first_half).max(1);

	let hash = BlakeTwo256::hash(&(STATE_SLOT_DOMAIN, session_seed, validator_encoded, slot).encode());
	let draw = u32::from_le_bytes([hash[0], hash[1], hash[2], hash[3]]);

	let offset = if slot == 0 {
		2u32.saturating_add(draw % first_half)
	} else {
		2u32.saturating_add(first_half).saturating_add(draw % second_half)
	};

	let max_block = session_start.saturating_add(session_period.saturating_sub(1));
	Some(session_start.saturating_add(offset).min(max_block))
}

/// Build the domain-separated byte payload signed by a validator's GRANDPA
/// (`gran`) key for a state challenge submission.
pub fn state_challenge_payload(
	session_index: u32,
	slot: u8,
	challenge_block: u32,
	block_hash: H256,
	digest: H256,
) -> Vec<u8> {
	let mut out = Vec::with_capacity(STATE_CHALLENGE_DOMAIN.len() + 4 + 1 + 4 + 32 + 32);
	out.extend_from_slice(STATE_CHALLENGE_DOMAIN);
	(session_index, slot, challenge_block, block_hash, digest).encode_to(&mut out);
	out
}

fn value_hash(value: &Value<'_>) -> Result<H256, StateChallengeError> {
	match value {
		Value::Inline(bytes) => Ok(BlakeTwo256::hash(bytes)),
		Value::Node(bytes) if bytes.len() == 32 => Ok(H256::from_slice(bytes)),
		Value::Node(_) => Err(StateChallengeError::MissingValueHash),
	}
}

struct WalkNode<'a, Child> {
	partial: NibbleSlice<'a>,
	children: Vec<(u8, Child)>,
	value: Option<Value<'a>>,
}

impl<'a, Child> WalkNode<'a, Child> {
	fn decode(
		bytes: &'a [u8],
		mut resolve: impl FnMut(NodeHandle<'a>) -> Child,
	) -> Result<Self, StateChallengeError> {
		let plan = <LayoutV1<BlakeTwo256> as TrieLayout>::Codec::decode_plan(bytes)
			.map_err(|_| StateChallengeError::TrieError)?;
		match plan.build(bytes) {
			Node::Empty => Err(StateChallengeError::EmptyTrie),
			Node::Leaf(partial, value) => Ok(Self { partial, children: Vec::new(), value: Some(value) }),
			Node::NibbledBranch(partial, children, value) => {
				let children = children.into_iter().enumerate()
					.filter_map(|(i, child)| child.map(|handle| (i as u8, resolve(handle))))
					.collect();
				Ok(Self { partial, children, value })
			},
			// LayoutV1 encodes every branch with a partial key.
			Node::Branch(..) | Node::Extension(..) => Err(StateChallengeError::TrieError),
		}
	}

	fn advance(
		&self,
		path: &mut NibbleVec,
		acc: &mut H256,
		rng: &mut H256,
	) -> Result<Option<&Child>, StateChallengeError> {
		if self.partial.len() > MAX_TRIE_WALK_KEY_BYTES * 2 - path.len() {
			return Err(StateChallengeError::TrieError);
		}
		path.append_partial(self.partial.right());
		if !self.children.is_empty() {
			let choices = self.children.len() + usize::from(self.value.is_some());
			let draw = u32::from_le_bytes([rng[0], rng[1], rng[2], rng[3]]) as usize;
			*rng = BlakeTwo256::hash(rng.as_bytes());
			if let Some((nibble, child)) = self.children.get(draw % choices) {
				if path.len() == MAX_TRIE_WALK_KEY_BYTES * 2 {
					return Err(StateChallengeError::TrieError);
				}
				path.push(*nibble);
				return Ok(Some(child));
			}
		}
		let value = self.value.as_ref().ok_or(StateChallengeError::EmptyTrie)?;
		let hash = value_hash(value)?;
		*acc = BlakeTwo256::hash(&(*acc, path.inner(), path.len() as u32, hash).encode());
		Ok(None)
	}
}

fn walk_trie_steps<C>(
	block_hash: H256,
	session_index: u32,
	slot: u8,
	validator_encoded: &[u8],
	mut advance: impl FnMut(Option<C>, &mut NibbleVec, &mut H256, &mut H256)
		-> Result<Option<C>, StateChallengeError>,
) -> Result<H256, StateChallengeError> {
	let mut acc = BlakeTwo256::hash(
		&(STATE_CHALLENGE_DOMAIN, block_hash, session_index, slot, validator_encoded).encode(),
	);
	// NibbleVec retains its backing allocation on clear and has no reserve method.
	let mut path = NibbleVec::new();
	path.append_partial(((0, 0), &[0; MAX_TRIE_WALK_KEY_BYTES]));
	'walk: for _ in 0..STATE_CHALLENGE_STEPS {
		path.clear();
		let mut rng = acc;
		let mut cursor = None;
		for _ in 0..MAX_TRIE_WALK_DEPTH {
			cursor = advance(cursor, &mut path, &mut acc, &mut rng)?;
			if cursor.is_none() {
				continue 'walk;
			}
		}
		return Err(StateChallengeError::TrieError);
	}
	Ok(acc)
}

fn walk_database(
	db: &dyn HashDBRef<BlakeTwo256, DBValue>,
	root: H256,
	block_hash: H256,
	session_index: u32,
	slot: u8,
	validator_encoded: &[u8],
	mut record_node: impl FnMut(H256, &[u8]),
) -> Result<H256, StateChallengeError> {
	let mut load = |hash, path: &NibbleVec| {
		let bytes = db.get(&hash, path.as_prefix()).ok_or(StateChallengeError::TrieError)?;
		record_node(hash, &bytes);
		Ok(bytes)
	};
	walk_trie_steps(block_hash, session_index, slot, validator_encoded, |cursor, path, acc, rng| {
		let bytes = match cursor {
			Some(bytes) => bytes,
			None => load(root, path)?,
		};
		let node = WalkNode::decode(&bytes, |handle| handle)?;
		match node.advance(path, acc, rng)? {
			None => Ok(None),
			Some(NodeHandle::Inline(bytes)) => Ok(Some(bytes.to_vec())),
			Some(NodeHandle::Hash(bytes)) => load(H256::from_slice(bytes), path).map(Some),
		}
	})
}

/// Execute the 128-step serial trie-branch random walk over `db` rooted at `root`
/// and return the final 32-byte digest.
///
/// At every branch node the walk chooses uniformly among populated children and
/// any branch-attached value, descending into interior keys of every storage map
/// while hashing external values via their embedded `LayoutV1` hash so large
/// blobs such as `:code` never enter storage proofs.
pub fn compute_state_challenge_digest(
	db: &dyn HashDBRef<BlakeTwo256, DBValue>,
	root: H256,
	block_hash: H256,
	session_index: u32,
	slot: u8,
	validator_encoded: &[u8],
) -> Result<H256, StateChallengeError> {
	walk_database(db, root, block_hash, session_index, slot, validator_encoded, |_, _| {})
}

/// Execute the 128-step walk while recording the minimal deduplicated set of
/// encoded trie nodes needed by [`verify_state_challenge_proof`].
pub fn compute_state_challenge_digest_with_proof(
	db: &dyn HashDBRef<BlakeTwo256, DBValue>,
	root: H256,
	block_hash: H256,
	session_index: u32,
	slot: u8,
	validator_encoded: &[u8],
) -> Result<(H256, Vec<Vec<u8>>), StateChallengeError> {
	let mut recorded: BTreeMap<H256, Vec<u8>> = BTreeMap::new();
	let digest = walk_database(
		db,
		root,
		block_hash,
		session_index,
		slot,
		validator_encoded,
		|hash, bytes| {
			recorded.entry(hash).or_insert_with(|| bytes.to_vec());
		},
	)?;
	Ok((digest, recorded.into_values().collect()))
}

/// Recompute the expected challenge digest strictly from a `StorageProof`
/// anchored at `state_root`, rejecting missing roots and unused trie nodes.
pub fn verify_state_challenge_proof(
	state_root: H256,
	proof: StorageProof,
	block_hash: H256,
	session_index: u32,
	slot: u8,
	validator_encoded: &[u8],
) -> Result<H256, StateChallengeError> {
	verify_proof_nodes(
		state_root,
		proof.iter_nodes().map(Vec::as_slice),
		block_hash,
		session_index,
		slot,
		validator_encoded,
	)
}

struct ProofNode<'a> {
	bytes: &'a [u8],
	plan: Option<WalkNode<'a, Option<usize>>>,
}

fn prepare_node<'a>(
	nodes: &mut Vec<ProofNode<'a>>,
	index: &BTreeMap<H256, usize>,
	id: usize,
) -> Result<(), StateChallengeError> {
	let plan = WalkNode::decode(nodes[id].bytes, |handle| match handle {
		// Only the selected child needs to be in a minimal proof.
		NodeHandle::Hash(bytes) => index.get(&H256::from_slice(bytes)).copied(),
		NodeHandle::Inline(bytes) => {
			let child = nodes.len();
			nodes.push(ProofNode { bytes, plan: None });
			Some(child)
		},
	})?;
	nodes[id].plan = Some(plan);
	Ok(())
}

pub(super) fn verify_proof_nodes<'a>(
	state_root: H256,
	proof: impl Iterator<Item = &'a [u8]>,
	block_hash: H256,
	session_index: u32,
	slot: u8,
	validator_encoded: &[u8],
) -> Result<H256, StateChallengeError> {
	let mut index = BTreeMap::new();
	let mut nodes = Vec::with_capacity(proof.size_hint().0);
	for bytes in proof {
		if index.insert(BlakeTwo256::hash(bytes), nodes.len()).is_some() {
			return Err(StateChallengeError::TrieError);
		}
		nodes.push(ProofNode { bytes, plan: None });
	}
	let root = *index.get(&state_root).ok_or(StateChallengeError::TrieError)?;
	let mut visited = vec![false; nodes.len()];
	for id in 0..visited.len() {
		prepare_node(&mut nodes, &index, id)?;
	}
	let digest = walk_trie_steps(block_hash, session_index, slot, validator_encoded, |cursor, path, acc, rng| {
		let id = cursor.unwrap_or(root);
		if let Some(flag) = visited.get_mut(id) {
			*flag = true;
		} else if nodes[id].plan.is_none() {
			// Inline children share their parent's proof bytes and have no proof entry.
			prepare_node(&mut nodes, &index, id)?;
		}
		let node = nodes[id].plan.as_ref().ok_or(StateChallengeError::TrieError)?;
		node.advance(path, acc, rng)?.map(|child| child.ok_or(StateChallengeError::TrieError)).transpose()
	})?;
	if !visited.into_iter().all(|used| used) {
		return Err(StateChallengeError::TrieError);
	}
	Ok(digest)
}
