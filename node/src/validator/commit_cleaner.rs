//! Verify a GRANDPA justification and select a bounded, exact-GHOST quorum.

use codec::Encode;
use finality_grandpa::voter_set::VoterSet;
use numen_runtime::{opaque::Header, BlockNumber};
use pallet_validator::CommitAncestryChain;
use sp_consensus_grandpa::{
	localized_payload, AuthorityId, AuthorityList, AuthoritySignature, Commit, Message, SetId,
};
use sp_core::H256;
use sp_runtime::{traits::Header as HeaderT, RuntimeAppPublic};
use std::{
	cmp::Reverse,
	collections::{BTreeMap, BTreeSet, HashMap},
};

type Vote = finality_grandpa::SignedPrecommit<H256, BlockNumber, AuthoritySignature, AuthorityId>;
type Cleaned = (Commit<Header>, Vec<Header>);
type HeaderId = u32;

const MAX_AUTHORITIES: usize = 1_000;
const MAX_RAW_PRECOMMITS: usize = 4_096;
const MAX_RAW_HEADERS: usize = 131_072;
const MAX_RAW_BYTES: usize = 64 * 1024 * 1024;
const MAX_CLEANER_HEADER_BUDGET: usize = 256;
const MAX_ATTEMPTS: usize = 8_192;

#[cfg(test)]
thread_local! {
	static CLEAN_JUSTIFICATION_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
	static SEARCH_WORK: std::cell::Cell<[(usize, usize); 2]> = const { std::cell::Cell::new([(0, 0); 2]) };
}

#[cfg(test)]
pub(super) fn reset_clean_justification_calls() {
	CLEAN_JUSTIFICATION_CALLS.set(0);
}

#[cfg(test)]
pub(super) fn clean_justification_calls() -> usize {
	CLEAN_JUSTIFICATION_CALLS.get()
}

#[derive(Default)]
struct Group {
	eligible: Vec<usize>,
	verified: usize,
	weight: u64,
}

fn collect_verified_votes(
	set_id: SetId,
	round: u64,
	commit: &Commit<Header>,
	voters: &VoterSet<AuthorityId>,
	limit: BlockNumber,
) -> Option<Vec<Group>> {
	let mut groups = BTreeMap::<_, Group>::new();
	let mut seen = BTreeSet::new();
	let mut possible = 0;
	for (index, vote) in commit.precommits.iter().enumerate() {
		let Some(voter) = voters.get(&vote.id) else {
			continue;
		};
		let pc = &vote.precommit;
		let identity = (&vote.id, pc.target_hash, pc.target_number);
		if pc.target_number == 0 || seen.contains(&identity) {
			continue;
		}
		let message = Message::<Header>::Precommit(pc.clone());
		let payload = localized_payload(round, set_id, &message);
		if !vote.id.verify(&payload, &vote.signature) {
			continue;
		}
		seen.insert(identity);
		// Height filtering cannot turn a verified equivocator into an ordinary voter.
		let group = groups.entry(&vote.id).or_default();
		group.verified += 1;
		if pc.target_number < limit {
			if group.eligible.is_empty() {
				group.weight = voter.weight().get();
				possible += group.weight;
			}
			group.eligible.push(index);
		}
	}
	if possible < voters.threshold().get() {
		return None;
	}
	let mut groups: Vec<_> = groups.into_values().filter(|g| !g.eligible.is_empty()).collect();
	groups.sort_unstable_by_key(|g| g.eligible[0]);
	Some(groups)
}

struct HeaderIndex<'a> {
	ids: HashMap<H256, HeaderId>,
	headers: Vec<&'a Header>,
	budget: usize,
}

impl<'a> HeaderIndex<'a> {
	fn new(raw: &'a [Header], budget: usize) -> Self {
		let mut ids = HashMap::with_capacity(raw.len());
		let mut headers = Vec::new();
		for header in raw {
			ids.entry(header.hash()).or_insert_with(|| {
				headers.push(header);
				(headers.len() - 1) as HeaderId
			});
		}
		Self { ids, headers, budget }
	}

	fn step(&self, hash: H256, number: BlockNumber) -> Option<(HeaderId, H256)> {
		let id = *self.ids.get(&hash)?;
		let header = self.headers[id as usize];
		(*header.number() == number).then_some((id, *header.parent_hash()))
	}
}

// Validate the full selection. A disconnected half of a pair invalidates the candidate.
fn try_pack_bounded_commit<'a>(
	target: &Commit<Header>,
	votes: impl Iterator<Item = &'a Vote>,
	index: &HeaderIndex<'_>,
	voters: &VoterSet<AuthorityId>,
) -> Option<Cleaned> {
	let votes: Vec<_> = votes.collect();
	let lowest = &votes.iter().min_by_key(|v| v.precommit.target_number)?.precommit;
	let (base, height) = if lowest.target_number < target.target_number {
		(lowest.target_hash, lowest.target_number)
	} else {
		(target.target_hash, target.target_number)
	};
	let mut union = BTreeSet::new();
	let mut connect = |mut hash, mut number| {
		while number > height {
			let (id, parent) = index.step(hash, number)?;
			union.insert(id);
			if union.len() > index.budget {
				return None;
			}
			hash = parent;
			number -= 1;
		}
		(hash == base && number == height).then_some(())
	};
	connect(target.target_hash, target.target_number)?;
	let mut counts = BTreeMap::new();
	for vote in &votes {
		let count = counts.entry(&vote.id).or_insert(0);
		*count += 1;
		if *count > 2 {
			return None;
		}
		connect(vote.precommit.target_hash, vote.precommit.target_number)?;
	}
	let headers: Vec<_> = union.into_iter().map(|id| index.headers[id as usize].clone()).collect();
	let commit = Commit::<Header> {
		target_hash: target.target_hash,
		target_number: target.target_number,
		precommits: votes.into_iter().cloned().collect(),
	};
	let chain = CommitAncestryChain::build_strict(&headers)?;
	chain.validate_commit(&commit, voters).then_some((commit, headers))
}

// Depth zero is T. A side branch needs a vote at its junction with T or farther back.
struct TargetChain {
	depths: HashMap<H256, usize>,
	path: Vec<HeaderId>,
	height: BlockNumber,
}

impl TargetChain {
	fn new(commit: &Commit<Header>, index: &HeaderIndex<'_>) -> Self {
		let height = commit.target_number;
		let mut hash = commit.target_hash;
		let mut depths = HashMap::from([(hash, 0)]);
		let mut path = Vec::new();
		while path.len() < index.budget && path.len() + 1 < height as usize {
			let Some((id, parent)) = index.step(hash, height - path.len() as u32) else { break };
			path.push(id);
			depths.insert(parent, path.len());
			hash = parent;
		}
		Self { depths, path, height }
	}

	fn route(&self, index: &HeaderIndex<'_>, vote: &Vote, order: usize) -> Option<Route> {
		let mut hash = vote.precommit.target_hash;
		let mut height = vote.precommit.target_number;
		let mut headers = Vec::new();
		loop {
			if let Some(&depth) = self.depths.get(&hash) {
				if height != self.height - depth as u32 || headers.len() + depth > index.budget {
					return None;
				}
				let voted = if headers.is_empty() { depth } else { 0 };
				headers.extend_from_slice(&self.path[..depth]);
				return Some(Route { order, headers, required: depth, voted });
			}
			if height == 0 || headers.len() == index.budget {
				return None;
			}
			let (id, parent) = index.step(hash, height)?;
			headers.push(id);
			hash = parent;
			height -= 1;
		}
	}
}

struct Route {
	order: usize,
	headers: Vec<HeaderId>,
	required: usize,
	voted: usize,
}

impl Route {
	fn rank(&self) -> (u8, usize, usize) {
		let class = if self.required == 0 {
			0
		} else if self.voted > 0 {
			1
		} else {
			2
		};
		(class, self.headers.len(), self.order)
	}
}

struct Choice {
	votes: Vec<usize>,
	headers: Vec<HeaderId>,
	required_depth: usize,
	voted_depth: usize,
	supporting_weight: u64,
	branch_weight: u64,
	direct: bool,
}

impl Choice {
	fn new(routes: &[Route], weight: u64, branches: &[u64]) -> Self {
		let mut headers = Vec::new();
		let mut votes = Vec::new();
		let mut required_depth = 0;
		let mut voted_depth = 0;
		let mut branch_weight = 0;
		let mut direct = false;
		for route in routes {
			votes.push(route.order);
			headers.extend_from_slice(&route.headers);
			required_depth = required_depth.max(route.required);
			voted_depth = voted_depth.max(route.voted);
			direct |= route.headers.is_empty();
			// The first child above T aggregates every ordinary vote on that branch.
			if route.required == 0 && let Some(&id) = route.headers.last() {
				branch_weight = branch_weight.max(branches[id as usize]);
			}
		}
		headers.sort_unstable();
		headers.dedup();
		let supports = routes.len() == 2 || required_depth == 0;
		Self {
			votes,
			headers,
			required_depth,
			voted_depth,
			branch_weight,
			direct,
			supporting_weight: if supports { weight } else { 0 },
		}
	}

	fn priority(&self) -> (usize, bool, Reverse<u64>, usize, usize) {
		(
			self.required_depth,
			!self.direct,
			Reverse(self.branch_weight),
			self.headers.len(),
			self.votes[0],
		)
	}
}

struct VoterUnit {
	choices: Vec<Choice>,
	equivocated: bool,
}

impl VoterUnit {
	fn allowed(&self, downgrade: bool) -> &[Choice] {
		if downgrade || !self.equivocated {
			&self.choices
		} else {
			&self.choices[..usize::from(self.choices[0].votes.len() == 2)]
		}
	}
}

fn build_units(
	commit: &Commit<Header>,
	groups: &[Group],
	index: &HeaderIndex<'_>,
) -> Vec<VoterUnit> {
	let chain = TargetChain::new(commit, index);
	let mut branches = vec![0u64; index.headers.len()];
	let mut routed = Vec::new();
	for group in groups {
		let mut routes: Vec<_> = group.eligible.iter()
			.filter_map(|&i| chain.route(index, &commit.precommits[i], i)).collect();
		if routes.is_empty() {
			continue;
		}
		if routes.len() > 2 {
			routes.sort_unstable_by_key(Route::rank);
			routes.truncate(2);
			routes.sort_unstable_by_key(|r| r.order);
		}
		if group.verified == 1 && routes[0].required == 0 {
			for &id in &routes[0].headers {
				branches[id as usize] += group.weight;
			}
		}
		routed.push((group, routes));
	}
	let mut units = Vec::new();
	for (group, routes) in routed {
		let mut choices: Vec<_> = routes.iter()
			.map(|r| Choice::new(std::slice::from_ref(r), group.weight, &branches)).collect();
		choices.sort_by_key(Choice::priority);
		if routes.len() == 2 {
			let pair = Choice::new(&routes, group.weight, &branches);
			if pair.headers.len() <= index.budget {
				choices.insert(0, pair);
			}
		}
		units.push(VoterUnit { choices, equivocated: group.verified > 1 });
	}
	units.sort_by_key(|u| u.choices[0].priority());
	units
}

#[derive(Default, Clone, Copy)]
struct Frame {
	next: usize,
	weight: u64,
	required: usize,
	voted: usize,
}

struct SearchState<'a> {
	path: Vec<Option<&'a Choice>>,
	header_refs: Vec<u16>,
	used: usize,
}

impl<'a> SearchState<'a> {
	fn push(&mut self, choice: Option<&'a Choice>) {
		self.path.push(choice);
		if let Some(choice) = choice {
			for &id in &choice.headers {
				let count = &mut self.header_refs[id as usize];
				self.used += usize::from(*count == 0);
				*count += 1;
			}
		}
	}

	fn pop(&mut self) {
		if let Some(Some(choice)) = self.path.pop() {
			for &id in &choice.headers {
				let count = &mut self.header_refs[id as usize];
				*count -= 1;
				self.used -= usize::from(*count == 0);
			}
		}
	}
}

fn search(
	commit: &Commit<Header>,
	index: &HeaderIndex<'_>,
	voters: &VoterSet<AuthorityId>,
	units: &[VoterUnit],
	downgrade: bool,
) -> Option<Cleaned> {
	let threshold = voters.threshold().get();
	let validation_limit = if units.len() <= 4 { 340 } else { 8 };
	// Each remaining voter can supply at most one weight and one deepest base.
	let mut remaining = vec![(0u64, 0usize); units.len() + 1];
	for (i, unit) in units.iter().enumerate().rev() {
		let choices = unit.allowed(downgrade);
		let weight = choices.iter().map(|c| c.supporting_weight).max().unwrap_or(0);
		let depth = choices.iter().map(|c| c.voted_depth).max().unwrap_or(0);
		remaining[i] = (remaining[i + 1].0 + weight, remaining[i + 1].1.max(depth));
	}
	if remaining[0].0 < threshold {
		return None;
	}

	let mut state = SearchState {
		path: Vec::with_capacity(units.len()),
		header_refs: vec![0; index.headers.len()],
		used: 0,
	};
	// Each frame owns a choice cursor. Popping it releases exactly one path entry.
	let mut stack = vec![Frame::default()];
	let mut attempts = 0;
	let mut validations = 0;
	while let Some(frame) = stack.last_mut() {
		let i = state.path.len();
		let choices = units[i].allowed(downgrade);
		if frame.next > choices.len() {
			stack.pop();
			state.pop();
			continue;
		}
		if attempts == MAX_ATTEMPTS {
			break;
		}
		attempts += 1;
		#[cfg(test)]
		SEARCH_WORK.set({
			let mut work = SEARCH_WORK.get();
			work[usize::from(downgrade)].0 = attempts;
			work
		});
		let choice = choices.get(frame.next); // Omission follows the explicit choices.
		frame.next += 1;
		let mut next = Frame { next: 0, ..*frame };
		if let Some(c) = choice {
			next.weight += c.supporting_weight;
			next.required = next.required.max(c.required_depth);
			next.voted = next.voted.max(c.voted_depth);
		}
		let (supply, depth) = remaining[i + 1];
		if next.weight + supply < threshold || next.required > next.voted.max(depth) {
			continue;
		}
		state.push(choice);
		if state.used > index.budget {
			state.pop();
			continue;
		}
		if next.weight < threshold && state.used > 0 && i + 1 < units.len() {
			// Count each remaining voter once, ignoring choices that cannot fit this path.
			let available = index.budget - state.used;
			let mut fit_supply = 0;
			let mut fit_depth = next.voted;
			for unit in &units[i + 1..] {
				let mut weight = 0;
				for c in unit.allowed(downgrade) {
					if c.headers.len() > available && c.headers.iter()
						.filter(|&&id| state.header_refs[id as usize] == 0).count() > available
					{
						continue;
					}
					weight = weight.max(c.supporting_weight);
					fit_depth = fit_depth.max(c.voted_depth);
				}
				fit_supply += weight;
				if next.weight + fit_supply >= threshold && next.required <= fit_depth {
					break;
				}
			}
			if next.weight + fit_supply < threshold || next.required > fit_depth {
				state.pop();
				continue;
			}
		}
		// The clamped base must be supplied by a vote, unless it is T itself.
		if choice.is_some() && next.weight >= threshold && next.required == next.voted {
			validations += 1;
			#[cfg(test)]
			SEARCH_WORK.set({
				let mut work = SEARCH_WORK.get();
				work[usize::from(downgrade)] = (attempts, validations);
				work
			});
			let selected = state.path.iter().flatten()
				.flat_map(|c| c.votes.iter().map(|&n| &commit.precommits[n]));
			if let Some(cleaned) = try_pack_bounded_commit(commit, selected, index, voters) {
				return Some(cleaned);
			}
			if validations == validation_limit {
				break;
			}
		}
		if i + 1 < units.len() {
			stack.push(next);
		} else {
			state.pop();
		}
	}
	None
}

/// Verify a candidate set and fit an exact quorum below the proposal height.
pub(super) fn clean_justification_for_set(
	set_id: SetId,
	round: u64,
	commit: &Commit<Header>,
	headers: &[Header],
	authorities: &AuthorityList,
	limit_block: BlockNumber,
	max_votes_ancestries: usize,
) -> Option<Cleaned> {
	#[cfg(test)]
	{
		CLEAN_JUSTIFICATION_CALLS.set(CLEAN_JUSTIFICATION_CALLS.get() + 1);
		SEARCH_WORK.set([(0, 0); 2]);
	}
	if authorities.len() > MAX_AUTHORITIES
		|| commit.precommits.len() > MAX_RAW_PRECOMMITS
		|| headers.len() > MAX_RAW_HEADERS
		|| commit.target_number == 0
		|| commit.target_number >= limit_block
	{
		return None;
	}
	let mut bytes = 0usize;
	for header in headers {
		bytes = bytes.checked_add(header.encoded_size())?;
		if bytes > MAX_RAW_BYTES {
			return None;
		}
	}
	let voters = VoterSet::new(authorities.iter().cloned())?;
	let groups = collect_verified_votes(set_id, round, commit, &voters, limit_block)?;
	let index = HeaderIndex::new(headers, max_votes_ancestries.min(MAX_CLEANER_HEADER_BUDGET));
	// The fast path is legal only when it represents every verified pair intact.
	if groups.iter().all(|g| g.verified == g.eligible.len() && g.verified <= 2) {
		let votes = groups.iter().flat_map(|g| g.eligible.iter().map(|&i| &commit.precommits[i]));
		if let Some(cleaned) = try_pack_bounded_commit(commit, votes, &index, &voters) {
			return Some(cleaned);
		}
	}
	let units = build_units(commit, &groups, &index);
	search(commit, &index, &voters, &units, false).or_else(|| {
		if units.iter().any(|unit| unit.equivocated) {
			search(commit, &index, &voters, &units, true)
		} else {
			None
		}
	})
}

#[cfg(test)]
#[path = "tests/commit_cleaner.rs"]
mod tests;
