//! In-memory header ancestry chain and weighted precommit GHOST verification.

use alloc::{
	collections::{BTreeMap, BTreeSet},
	vec::Vec,
};
use finality_grandpa::{
	vote_graph::VoteGraph, voter_set::VoterSet, BlockNumberOps, Chain as GrandpaChain,
	Error as GrandpaError, SignedPrecommit as RawSignedPrecommit,
};
use sp_consensus_grandpa::{AuthorityId, AuthoritySignature, Commit};
use sp_core::H256;
use sp_runtime::{
	traits::{CheckedSub, Header as HeaderT, One},
	SaturatedConversion,
};

/// In-memory header ancestry map implementing [`finality_grandpa::Chain`] for
/// verifying and cleaning GRANDPA commit justifications.
pub struct CommitAncestryChain<'a, Header: HeaderT> {
	headers: BTreeMap<Header::Hash, &'a Header>,
}

impl<'a, Header: HeaderT> CommitAncestryChain<'a, Header> {
	/// Build an ancestry lookup table rejecting duplicate headers.
	pub fn build_strict(ancestries: &'a [Header]) -> Option<Self> {
		let mut headers = BTreeMap::new();
		for header in ancestries {
			let hash = header.hash();
			if headers.insert(hash, header).is_some() {
				return None;
			}
		}
		Some(Self { headers })
	}

	/// Build an ancestry lookup table deduplicating repeated headers.
	pub fn from_slice_dedup(ancestries: &'a [Header]) -> Self {
		let mut headers = BTreeMap::new();
		for header in ancestries {
			headers.entry(header.hash()).or_insert(header);
		}
		Self { headers }
	}

	/// Walk parent links from `(tip_hash, tip_number)` back to `(base_hash, base_number)`,
	/// verifying header numbers on every hop and returning every visited descendant hash
	/// above `base_hash`, or `None` when ancestry links or heights do not match.
	pub fn route_from_base(
		&self,
		base_hash: Header::Hash,
		base_number: Header::Number,
		tip_hash: Header::Hash,
		tip_number: Header::Number,
	) -> Option<Vec<Header::Hash>> {
		if tip_number < base_number {
			return None;
		}
		let mut visited = Vec::new();
		let mut current = tip_hash;
		let mut curr_num = tip_number;
		while current != base_hash {
			if curr_num <= base_number {
				return None;
			}
			let hdr = self.headers.get(&current)?;
			if *hdr.number() != curr_num {
				return None;
			}
			visited.push(current);
			current = *hdr.parent_hash();
			curr_num = curr_num.checked_sub(&One::one())?;
		}
		(curr_num == base_number).then_some(visited)
	}

	/// Collect cloned headers whose hashes appear in `keep`.
	pub fn retain_headers(&self, keep: &BTreeSet<Header::Hash>) -> Vec<Header> {
		self.headers
			.iter()
			.filter(|(hash, _)| keep.contains(hash))
			.map(|(_, hdr)| (*hdr).clone())
			.collect()
	}
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct AdditiveVoteWeight(u128);

impl core::ops::AddAssign<&Self> for AdditiveVoteWeight {
	fn add_assign(&mut self, rhs: &Self) {
		self.0 = self.0.saturating_add(rhs.0);
	}
}

enum TrackedPrecommit<'a, Number> {
	Single((H256, Number), &'a AuthoritySignature),
	Equivocated(
		((H256, Number), &'a AuthoritySignature),
		((H256, Number), &'a AuthoritySignature),
	),
}

impl<'a, Number: PartialEq> TrackedPrecommit<'a, Number> {
	fn contains(&self, target: &(H256, Number), sig: &AuthoritySignature) -> bool {
		match self {
			Self::Single(v, s) => v == target && *s == sig,
			Self::Equivocated((v1, s1), (v2, s2)) => {
				(v1 == target && *s1 == sig) || (v2 == target && *s2 == sig)
			},
		}
	}
}

fn record_tracked_precommit<'a, Number: Copy + PartialEq>(
	tracked: &mut BTreeMap<&'a AuthorityId, TrackedPrecommit<'a, Number>>,
	first_targets: &mut Vec<(&'a AuthorityId, H256, Number)>,
	id: &'a AuthorityId,
	target: (H256, Number),
	signature: &'a AuthoritySignature,
) {
	let Some(existing) = tracked.get_mut(id) else {
		tracked.insert(id, TrackedPrecommit::Single(target, signature));
		first_targets.push((id, target.0, target.1));
		return;
	};
	if existing.contains(&target, signature) {
		return;
	}
	if let TrackedPrecommit::Single(first_target, first_sig) = *existing {
		*existing = TrackedPrecommit::Equivocated((first_target, first_sig), (target, signature));
	}
}

pub(super) fn supermajority_threshold(total_weight: u64) -> Option<u128> {
	let total = u128::from(total_weight);
	(total > 0).then(|| total - (total - 1) / 3)
}

type HeaderSignedPrecommit<Header> =
	RawSignedPrecommit<H256, <Header as HeaderT>::Number, AuthoritySignature, AuthorityId>;

impl<'a, Header: HeaderT<Hash = H256>> CommitAncestryChain<'a, Header> {
	/// Build a strict ancestry lookup table for `commit`, verify every route down to the
	/// clamped base height, reject unused headers, and return `(chain, base_hash, base_number)`.
	pub(super) fn build_strict_for_commit(
		commit: &Commit<Header>,
		ancestries: &'a [Header],
	) -> Option<(Self, H256, Header::Number)> {
		let chain = Self::build_strict(ancestries)?;
		let (base_hash, base_number) = commit
			.precommits
			.iter()
			.min_by_key(|s| s.precommit.target_number)
			.map(|s| {
				if s.precommit.target_number < commit.target_number {
					(s.precommit.target_hash, s.precommit.target_number)
				} else {
					(commit.target_hash, commit.target_number)
				}
			})?;
		let mut visited: BTreeSet<H256> = BTreeSet::new();
		let target_route =
			chain.route_from_base(base_hash, base_number, commit.target_hash, commit.target_number)?;
		visited.extend(target_route);
		for signed in &commit.precommits {
			let route = chain.route_from_base(
				base_hash,
				base_number,
				signed.precommit.target_hash,
				signed.precommit.target_number,
			)?;
			visited.extend(route);
		}
		(visited.len() == ancestries.len()).then_some((chain, base_hash, base_number))
	}

	/// Verify the weighted precommit GHOST against an already-verified clamped base and
	/// pre-deduplicated voter summary `(first_hash, first_number, weight, is_single)`.
	pub(super) fn validate_prechecked_ghost(
		&self,
		commit: &Commit<Header>,
		base_hash: H256,
		base_num: Header::Number,
		threshold: u128,
		observed_voters: impl Iterator<Item = (H256, Header::Number, u64, bool)>,
	) -> bool {
		let mut graph = VoteGraph::new(
			base_hash,
			base_num.saturated_into::<u64>(),
			AdditiveVoteWeight(0),
		);
		let mut total_weight = 0u128;
		let mut equivocation_weight = 0u128;
		for (hash, num, weight, is_single) in observed_voters {
			let w = u128::from(weight);
			total_weight = total_weight.saturating_add(w);
			let direct_weight = if is_single {
				w
			} else {
				equivocation_weight = equivocation_weight.saturating_add(w);
				0
			};
			if graph
				.insert(
					hash,
					num.saturated_into::<u64>(),
					AdditiveVoteWeight(direct_weight),
					self,
				)
				.is_err()
			{
				return false;
			}
		}

		if total_weight < threshold {
			return false;
		}
		let ghost = graph.find_ghost(None, |v| {
			v.0.saturating_add(equivocation_weight) >= threshold
		});
		ghost == Some((commit.target_hash, commit.target_number.saturated_into::<u64>()))
	}

	/// Verify that `commit` has valid ancestry routes down to its clamped base and
	/// that the weighted precommit GHOST equals the commit target.
	pub fn validate_commit(
		&self,
		commit: &Commit<Header>,
		voters: &VoterSet<AuthorityId>,
	) -> bool {
		let valid_pcs: Vec<_> = commit
			.precommits
			.iter()
			.filter(|signed| voters.contains(&signed.id))
			.collect();
		let Some((base_hash, base_num)) = self.clamped_valid_base(commit, &valid_pcs) else {
			return false;
		};
		let mut tracked = BTreeMap::new();
		let mut first_targets = Vec::with_capacity(valid_pcs.len());
		for signed in &valid_pcs {
			let target = (signed.precommit.target_hash, signed.precommit.target_number);
			record_tracked_precommit(
				&mut tracked,
				&mut first_targets,
				&signed.id,
				target,
				&signed.signature,
			);
		}
		let mut observed = Vec::with_capacity(first_targets.len());
		for (id, hash, num) in first_targets {
			let Some(info) = voters.get(id) else {
				return false;
			};
			let is_single = matches!(tracked.get(id), Some(TrackedPrecommit::Single(_, _)));
			observed.push((hash, num, info.weight().get(), is_single));
		}
		self.validate_prechecked_ghost(
			commit,
			base_hash,
			base_num,
			u128::from(voters.threshold().get()),
			observed.into_iter(),
		)
	}

	fn clamped_valid_base(
		&self,
		commit: &Commit<Header>,
		valid_pcs: &[&HeaderSignedPrecommit<Header>],
	) -> Option<(H256, Header::Number)> {
		let min_pc = valid_pcs
			.iter()
			.min_by_key(|signed| signed.precommit.target_number)?;
		let (base_hash, base_num) = if min_pc.precommit.target_number < commit.target_number {
			(min_pc.precommit.target_hash, min_pc.precommit.target_number)
		} else {
			(commit.target_hash, commit.target_number)
		};
		self.route_from_base(base_hash, base_num, commit.target_hash, commit.target_number)?;
		for signed in valid_pcs {
			self.route_from_base(
				base_hash,
				base_num,
				signed.precommit.target_hash,
				signed.precommit.target_number,
			)?;
		}
		Some((base_hash, base_num))
	}
}

impl<Header: HeaderT<Hash = H256>, N: BlockNumberOps> GrandpaChain<H256, N>
	for CommitAncestryChain<'_, Header>
{
	fn ancestry(&self, base: H256, block: H256) -> Result<Vec<H256>, GrandpaError> {
		let max_hops = self.headers.len();
		let mut route = Vec::new();
		let mut current = block;
		while current != base {
			if route.len() >= max_hops {
				return Err(GrandpaError::NotDescendent);
			}
			let header = self.headers.get(&current).ok_or(GrandpaError::NotDescendent)?;
			current = *header.parent_hash();
			route.push(current);
		}
		route.pop();
		Ok(route)
	}
}
