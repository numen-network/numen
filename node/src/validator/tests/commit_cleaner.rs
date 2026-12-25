use super::*;
use crate::validator::test_helpers::{sample_signed_precommit, ANCESTRY_LIMIT};
use sp_core::{ed25519, Pair};
use sp_keyring::Ed25519Keyring;

type Point = (H256, BlockNumber);
const SET: SetId = 0;
const ROUND: u64 = 7;

struct CommitFixture {
	pairs: Vec<ed25519::Pair>,
	authorities: AuthorityList,
	commit: Commit<Header>,
	headers: Vec<Header>,
	limit: BlockNumber,
}

impl CommitFixture {
	fn new(weights: &[u64]) -> Self {
		let pairs: Vec<_> = (0..weights.len()).map(|i| {
			ed25519::Pair::from_seed(&sp_crypto_hashing::blake2_256(&(i as u32).encode()))
		}).collect();
		let authorities = pairs.iter().zip(weights)
			.map(|(pair, weight)| (AuthorityId::from(pair.public()), *weight)).collect();
		Self {
			pairs,
			authorities,
			commit: Commit::<Header> {
				target_hash: H256::repeat_byte(10),
				target_number: 10,
				precommits: Vec::new(),
			},
			headers: Vec::new(),
			limit: BlockNumber::MAX,
		}
	}

	fn target(&self) -> Point {
		(self.commit.target_hash, self.commit.target_number)
	}

	fn extend(&mut self, mut parent: Point, length: usize, tag: u64) -> Point {
		for _ in 0..length {
			let header = Header::new(
				parent.1 + 1, H256::zero(), H256::from_low_u64_be(tag), parent.0, Default::default(),
			);
			parent = (header.hash(), *header.number());
			self.headers.push(header);
		}
		parent
	}

	fn branch(&mut self, length: usize, tag: u64) -> Point {
		self.extend(self.target(), length, tag)
	}

	fn with_ancestor(&mut self, distance: u32) -> Point {
		assert!(self.commit.precommits.is_empty() && self.headers.is_empty());
		let ancestor = (H256::repeat_byte(1), self.commit.target_number - distance);
		let (hash, _) = self.extend(ancestor, distance as usize, 1);
		self.commit.target_hash = hash;
		ancestor
	}

	fn vote(&mut self, who: usize, point: Point) {
		self.commit.precommits.push(sample_signed_precommit(
			&self.pairs[who], SET, ROUND, point.1, point.0,
		));
	}

	fn direct(&mut self, who: usize) {
		self.vote(who, self.target());
	}

	fn count(&self, result: &Cleaned, who: usize) -> usize {
		result.0.precommits.iter().filter(|v| v.id == self.authorities[who].0).count()
	}

	fn clean(&self, budget: usize) -> Option<Cleaned> {
		clean_justification_for_set(
			SET, ROUND, &self.commit, &self.headers, &self.authorities, self.limit, budget,
		)
	}

	fn valid(&self, budget: usize) -> Cleaned {
		let result = self.clean(budget).expect("a bounded exact quorum exists");
		assert_valid_cleaned_commit(self, &result, budget);
		result
	}
}

fn required_headers(
	commit: &Commit<Header>,
	chain: &CommitAncestryChain<'_, Header>,
) -> Option<BTreeSet<H256>> {
	let minimum = &commit.precommits.iter().min_by_key(|v| v.precommit.target_number)?.precommit;
	let mut base = (commit.target_hash, commit.target_number);
	if minimum.target_number < base.1 {
		base = (minimum.target_hash, minimum.target_number);
	}
	let mut hashes = BTreeSet::new();
	hashes.extend(chain.route_from_base(base.0, base.1, commit.target_hash, commit.target_number)?);
	for vote in &commit.precommits {
		let pc = &vote.precommit;
		hashes.extend(chain.route_from_base(base.0, base.1, pc.target_hash, pc.target_number)?);
	}
	Some(hashes)
}

fn assert_valid_cleaned_commit(f: &CommitFixture, result: &Cleaned, budget: usize) {
	let (commit, headers) = result;
	assert_eq!((commit.target_hash, commit.target_number), f.target());
	assert!(headers.len() <= budget.min(MAX_CLEANER_HEADER_BUDGET));
	let voters = VoterSet::new(f.authorities.clone()).unwrap();
	let mut targets = BTreeMap::<_, BTreeSet<_>>::new();
	let mut weight = 0;
	for vote in &commit.precommits {
		let pc = &vote.precommit;
		assert!((1..f.limit).contains(&pc.target_number));
		assert!(f.commit.precommits.contains(vote));
		let payload = localized_payload(ROUND, SET, &Message::<Header>::Precommit(pc.clone()));
		assert!(vote.id.verify(&payload, &vote.signature));
		let per_voter = targets.entry(&vote.id).or_default();
		if per_voter.is_empty() {
			weight += voters.get(&vote.id).unwrap().weight().get();
		}
		assert!(per_voter.insert((pc.target_hash, pc.target_number)));
		assert!(per_voter.len() <= 2);
	}
	assert!(weight >= voters.threshold().get());
	assert!(headers.iter().all(|h| f.headers.contains(h)));
	let chain = CommitAncestryChain::build_strict(headers).unwrap();
	let required = required_headers(commit, &chain).unwrap();
	assert_eq!(required, headers.iter().map(Header::hash).collect());
	assert!(chain.validate_commit(commit, &voters));
}

#[test]
fn shared_branch_beats_a_short_outlier_at_the_exact_header_limit() {
	let mut f = CommitFixture::new(&[1; 4]);
	let long = f.branch(ANCESTRY_LIMIT, 1);
	let short = f.branch(1, 2);
	f.direct(0);
	f.vote(1, short);
	f.vote(2, long);
	f.vote(3, long);
	let cleaned = f.valid(ANCESTRY_LIMIT);
	assert_eq!(cleaned.1.len(), 64);
	assert_eq!(cleaned.0.precommits.len(), 3);
	assert_eq!(f.count(&cleaned, 1), 0);
	assert!(f.clean(ANCESTRY_LIMIT - 1).is_none());
	assert_eq!(f.valid(ANCESTRY_LIMIT + 1).0.precommits.len(), 4);
}

#[test]
fn two_short_minority_branches_cannot_displace_a_68_percent_quorum() {
	let mut f = CommitFixture::new(&[34, 34, 16, 16]);
	let long = f.branch(ANCESTRY_LIMIT, 1);
	let short_a = f.branch(1, 2);
	let short_b = f.branch(1, 3);
	f.vote(2, short_a);
	f.vote(3, short_b);
	f.vote(1, long);
	f.direct(0);
	let cleaned = f.valid(ANCESTRY_LIMIT);
	assert_eq!(cleaned.1.len(), ANCESTRY_LIMIT);
	assert_eq!(cleaned.0.precommits.len(), 2);
	assert_eq!(f.count(&cleaned, 0), 1);
	assert_eq!(f.count(&cleaned, 1), 1);
}

#[test]
fn a_heavy_shared_branch_cannot_exhaust_search_before_a_two_branch_quorum() {
	let mut weights = [1; 17];
	weights[0] = 14;
	weights[15..].fill(13);
	let mut f = CommitFixture::new(&weights);
	let voters = VoterSet::new(f.authorities.clone()).unwrap();
	assert_eq!(voters.total_weight().get(), 54);
	assert_eq!(voters.threshold().get(), 37);
	let half = ANCESTRY_LIMIT / 2;
	let a = f.branch(half + 1, 1);
	let b = f.branch(half, 2);
	let c = f.branch(half, 3);
	f.direct(0);
	for voter in 1..=14 {
		f.vote(voter, a);
	}
	f.vote(15, b);
	f.vote(16, c);

	let cleaned = f.valid(ANCESTRY_LIMIT);
	assert_eq!(cleaned.1.len(), 64);
	assert_eq!(cleaned.0.precommits.len(), 3);
	for voter in [0, 15, 16] {
		assert_eq!(f.count(&cleaned, voter), 1);
	}
	let (attempts, validations) = SEARCH_WORK.get()[0];
	assert_eq!(validations, 1);
	assert!(attempts <= 2 * weights.len() && attempts < MAX_ATTEMPTS);
	assert!(f.clean(ANCESTRY_LIMIT - 1).is_none());
}

#[test]
fn cumulative_ordinary_weight_orders_shared_descendant_branches_first() {
	let mut f = CommitFixture::new(&[1, 2, 2, 2]);
	let short = f.branch(1, 1);
	let trunk = f.branch(2, 2);
	let left = f.extend(trunk, 1, 3);
	let right = f.extend(trunk, 1, 4);
	f.vote(1, short);
	f.vote(2, left);
	f.vote(3, right);
	f.direct(0);
	let cleaned = f.valid(4);
	assert_eq!(f.count(&cleaned, 1), 0);
	assert_eq!(SEARCH_WORK.get()[0], (3, 1));
}

#[test]
fn a_pair_is_preserved_before_downgrading_even_when_a_singleton_is_cheaper() {
	let mut f = CommitFixture::new(&[1; 4]);
	let left = f.branch(1, 1);
	let right = f.branch(1, 2);
	let outlier = f.branch(3, 3);
	f.vote(0, left);
	f.vote(0, right);
	f.direct(1);
	f.direct(2);
	f.vote(3, outlier);
	let cleaned = f.valid(2);
	assert_eq!(f.count(&cleaned, 0), 2);
	assert_eq!(cleaned.1.len(), 2);
	assert_eq!(SEARCH_WORK.get(), [(3, 1), (0, 0)]);
}

#[test]
fn a_preserving_subset_is_preferred_to_a_larger_downgraded_quorum() {
	let mut f = CommitFixture::new(&[1; 4]);
	let left = f.branch(1, 1);
	let right = f.branch(1, 2);
	f.vote(0, left);
	f.vote(0, right);
	for who in 1..4 { f.direct(who); }
	let cleaned = f.valid(1);
	assert_eq!(f.count(&cleaned, 0), 0);
	assert_eq!(cleaned.0.precommits.len(), 3);
	assert_eq!(SEARCH_WORK.get()[1], (0, 0));
}

#[test]
fn a_necessary_downgrade_retains_the_shorter_usable_vote() {
	let mut f = CommitFixture::new(&[1; 3]);
	let long = f.branch(2, 1);
	let short = f.branch(1, 2);
	f.vote(0, long);
	f.vote(0, short);
	f.direct(1);
	f.direct(2);
	let cleaned = f.valid(2);
	assert_eq!(f.count(&cleaned, 0), 1);
	assert_eq!(cleaned.1.len(), 1);
	assert_eq!(cleaned.1[0].hash(), short.0);
	assert_eq!(SEARCH_WORK.get()[1].1, 1);
}

#[test]
fn downgrade_can_use_the_second_vote_when_only_its_trunk_is_shared() {
	let mut f = CommitFixture::new(&[1; 3]);
	let short = f.branch(1, 1);
	let trunk = f.branch(ANCESTRY_LIMIT - 1, 2);
	let long = f.extend(trunk, 1, 3);
	f.vote(0, short);
	f.vote(0, trunk);
	f.vote(1, long);
	f.direct(2);
	let cleaned = f.valid(ANCESTRY_LIMIT);
	assert_eq!(f.count(&cleaned, 0), 1);
	assert!(cleaned.0.precommits.contains(&f.commit.precommits[1]));
	assert_eq!(cleaned.1.len(), ANCESTRY_LIMIT);
}

#[test]
fn disconnected_vote_cannot_silently_turn_a_pair_into_a_fast_path_singleton() {
	let mut f = CommitFixture::new(&[1; 3]);
	f.direct(0);
	f.vote(0, (H256::repeat_byte(33), f.target().1));
	f.direct(1);
	f.direct(2);
	let index = HeaderIndex::new(&f.headers, 1);
	let voters = VoterSet::new(f.authorities.clone()).unwrap();
	assert!(try_pack_bounded_commit(&f.commit, f.commit.precommits.iter(), &index, &voters).is_none());
	let cleaned = f.valid(1);
	assert_eq!(f.count(&cleaned, 0), 1);
	assert_eq!(SEARCH_WORK.get()[1].1, 1);
}

#[test]
fn strict_packing_rejects_a_third_distinct_vote_by_one_authority() {
	let mut f = CommitFixture::new(&[1; 3]);
	let a = f.branch(1, 1);
	let b = f.branch(1, 2);
	f.direct(0);
	f.vote(0, a);
	f.vote(0, b);
	f.direct(1);
	f.direct(2);
	let voters = VoterSet::new(f.authorities.clone()).unwrap();
	let index = HeaderIndex::new(&f.headers, 2);
	assert!(try_pack_bounded_commit(&f.commit, f.commit.precommits.iter(), &index, &voters).is_none());
	let cleaned = f.valid(2);
	assert_eq!(f.count(&cleaned, 0), 2);
	assert!(cleaned.0.precommits.contains(&f.commit.precommits[1]));
	assert!(!cleaned.0.precommits.contains(&f.commit.precommits[2]));
}

#[test]
fn extra_votes_prefer_descendants_over_ancestors_and_connected_side_branches() {
	let mut f = CommitFixture::new(&[1; 3]);
	let base = f.with_ancestor(1);
	let side = f.extend(base, 1, 2);
	let child = f.branch(2, 3);
	f.vote(0, side);
	f.vote(0, base);
	f.vote(0, child);
	f.direct(1);
	f.direct(2);
	let cleaned = f.valid(3);
	assert!(cleaned.0.precommits.contains(&f.commit.precommits[1]));
	assert!(cleaned.0.precommits.contains(&f.commit.precommits[2]));
	assert!(!cleaned.0.precommits.contains(&f.commit.precommits[0]));
}

#[test]
fn unusable_votes_cannot_crowd_out_the_two_shortest_connected_descendants() {
	let mut f = CommitFixture::new(&[1; 3]);
	let long = f.branch(3, 1);
	let short = f.branch(1, 2);
	let middle = f.branch(2, 3);
	f.vote(0, (H256::repeat_byte(88), f.target().1));
	f.vote(0, long);
	f.vote(0, short);
	f.vote(0, middle);
	f.direct(1);
	f.direct(2);
	let cleaned = f.valid(3);
	assert!(cleaned.0.precommits.contains(&f.commit.precommits[2]));
	assert!(cleaned.0.precommits.contains(&f.commit.precommits[3]));
}

#[test]
fn ancestor_base_can_supply_a_side_branch_pair_below_the_target() {
	let mut f = CommitFixture::new(&[1, 1, 1, 1]);
	let base = f.with_ancestor(2);
	let side = f.extend(base, 1, 2);
	let child = f.branch(1, 3);
	f.vote(0, side);
	f.vote(0, child);
	f.vote(1, base);
	f.direct(2);
	f.direct(3);
	let cleaned = f.valid(4);
	assert_eq!(f.count(&cleaned, 0), 2);
	assert_eq!(f.count(&cleaned, 1), 1);
	assert_eq!(cleaned.1.len(), 4);
}

#[test]
fn fallback_finds_an_ancestor_base_after_omitting_an_over_budget_vote() {
	let mut f = CommitFixture::new(&[1, 1, 2, 2, 1]);
	let base = f.with_ancestor(1);
	let side = f.extend(base, 1, 2);
	let distant = f.branch(3, 3);
	f.vote(0, side);
	f.vote(0, base);
	f.vote(1, base);
	f.direct(2);
	f.direct(3);
	f.vote(4, distant);
	let cleaned = f.valid(2);
	assert_eq!(f.count(&cleaned, 0), 2);
	assert_eq!(cleaned.1.len(), 2);
	assert_eq!(f.count(&cleaned, 4), 0);
	assert_eq!(SEARCH_WORK.get()[0].1, 1);
}

#[test]
fn a_side_branch_needs_an_actual_vote_at_or_below_its_junction() {
	let mut f = CommitFixture::new(&[1; 3]);
	let base = f.with_ancestor(1);
	let side = f.extend(base, 1, 2);
	let other = f.extend(base, 1, 3);
	f.vote(0, side);
	f.vote(0, other);
	f.direct(1);
	f.direct(2);
	assert!(f.clean(3).is_none());
	assert_eq!(SEARCH_WORK.get()[0].1, 0);
}

#[test]
fn extra_votes_that_shift_ghost_are_omitted_even_when_all_headers_fit() {
	let mut f = CommitFixture::new(&[1; 4]);
	let child = f.branch(1, 1);
	f.direct(0);
	for who in 1..4 { f.vote(who, child); }
	let cleaned = f.valid(1);
	assert_eq!(cleaned.0.precommits.len(), 3);
	assert_eq!(f.count(&cleaned, 0), 1);
	assert_eq!(cleaned.1.len(), 1);
}

#[test]
fn a_quorum_only_above_the_target_cannot_certify_the_target() {
	let mut f = CommitFixture::new(&[1; 4]);
	let child = f.branch(1, 1);
	for who in 0..4 { f.vote(who, child); }
	assert!(f.clean(1).is_none());
	assert!(SEARCH_WORK.get()[0].1 > 0);
}

#[test]
fn two_descendant_branches_can_certify_an_unvoted_target() {
	let mut f = CommitFixture::new(&[1; 3]);
	let left = f.branch(1, 1);
	let right = f.branch(1, 2);
	f.vote(0, left);
	f.vote(1, right);
	f.vote(2, right);
	let cleaned = f.valid(2);
	assert_eq!(cleaned.0.precommits.len(), 3);
	assert_eq!(cleaned.1.len(), 2);
	assert!(f.clean(1).is_none());
}

#[test]
fn future_votes_become_eligible_only_after_their_target_height() {
	let mut f = CommitFixture::new(&[1; 3]);
	let child = f.branch(1, 1);
	f.vote(0, child);
	f.direct(1);
	f.direct(2);
	f.limit = child.1;
	assert!(f.clean(1).is_none());
	f.limit += 1;
	assert_eq!(f.valid(1).0.precommits.len(), 3);
}

#[test]
fn a_future_half_does_not_erase_verified_equivocation() {
	let mut f = CommitFixture::new(&[1; 4]);
	let future = f.branch(1, 1);
	f.direct(0);
	f.vote(0, future);
	for who in 1..4 { f.direct(who); }
	f.limit = future.1;
	let cleaned = f.valid(1);
	assert_eq!(f.count(&cleaned, 0), 0);
	assert_eq!(SEARCH_WORK.get()[1], (0, 0));
	f.limit += 1;
	assert_eq!(f.count(&f.valid(1), 0), 2);
}

#[test]
fn a_single_height_eligible_half_is_used_only_when_necessary() {
	let mut f = CommitFixture::new(&[1; 3]);
	let future = f.branch(1, 1);
	f.vote(0, future);
	f.direct(0);
	f.direct(1);
	f.direct(2);
	f.limit = future.1;
	let cleaned = f.valid(1);
	assert_eq!(f.count(&cleaned, 0), 1);
	assert_eq!(SEARCH_WORK.get()[0], (0, 0));
	assert_eq!(SEARCH_WORK.get()[1].1, 1);
}

#[test]
fn invalid_future_signatures_do_not_taint_an_ordinary_voter() {
	let mut f = CommitFixture::new(&[1; 4]);
	let future = f.branch(1, 1);
	let invalid = sample_signed_precommit(&f.pairs[0], SET, ROUND + 1, future.1, future.0);
	f.commit.precommits.push(invalid);
	for who in 0..4 { f.direct(who); }
	f.limit = future.1;
	assert_eq!(f.valid(0).0.precommits.len(), 4);
}

#[test]
fn distinct_eligible_weight_is_checked_before_building_the_header_index() {
	let mut f = CommitFixture::new(&[2, 1, 1]);
	let child = f.branch(1, 1);
	f.direct(0);
	f.direct(0);
	f.vote(0, child);
	f.vote(1, child);
	let voters = VoterSet::new(f.authorities.clone()).unwrap();
	assert_eq!(voters.threshold().get(), 3);
	assert!(collect_verified_votes(SET, ROUND, &f.commit, &voters, child.1).is_none());
	let groups = collect_verified_votes(SET, ROUND, &f.commit, &voters, child.1 + 1).unwrap();
	assert_eq!(groups.len(), 2);
	assert_eq!(groups[0].eligible, [0, 2]);
	assert_eq!(groups[0].verified, 2);
	assert_eq!(groups[1].eligible, [3]);
}

#[test]
fn a_bad_signature_before_a_valid_duplicate_cannot_reserve_the_target() {
	let mut f = CommitFixture::new(&[1]);
	let (hash, number) = f.target();
	let invalid = sample_signed_precommit(&f.pairs[0], SET + 1, ROUND, number, hash);
	f.commit.precommits.push(invalid);
	assert!(f.clean(0).is_none());
	f.direct(0);
	f.direct(0);
	let cleaned = f.valid(0);
	assert_eq!(cleaned.0.precommits, f.commit.precommits[1..2]);
}

#[test]
fn unknown_authorities_do_not_contribute_to_the_quorum() {
	let mut f = CommitFixture::new(&[1; 3]);
	let (hash, number) = f.target();
	let outsider = Ed25519Keyring::Alice.pair();
	f.commit.precommits.push(sample_signed_precommit(&outsider, SET, ROUND, number, hash));
	f.direct(0);
	f.direct(1);
	assert!(f.clean(0).is_none());
	f.direct(2);
	assert_eq!(f.valid(0).0.precommits.len(), 3);
}

#[test]
fn genesis_is_not_an_anchor_even_if_a_split_quorum_supports_it() {
	for height in [0, 1] {
		let mut f = CommitFixture::new(&[1, 1]);
		f.commit.target_number = height;
		let left = f.branch(1, 1);
		let right = f.branch(1, 2);
		f.vote(0, left);
		f.vote(1, right);
		if height == 0 {
			assert!(f.clean(2).is_none());
		} else {
			assert_eq!(f.valid(2).1.len(), 2);
		}
	}
}

#[test]
fn zero_height_votes_cannot_supply_a_base() {
	for height in [0, 1] {
		let mut f = CommitFixture::new(&[1; 4]);
		f.commit.target_number = height + 1;
		let ancestor = f.with_ancestor(1);
		f.vote(0, ancestor);
		for who in 1..4 { f.direct(who); }
		assert_eq!(f.count(&f.valid(1), 0), usize::from(height == 1));
	}
}

#[test]
fn a_misnumbered_header_cannot_connect_a_signed_tip() {
	let mut f = CommitFixture::new(&[1; 3]);
	let tip = f.branch(1, 1);
	f.vote(0, (tip.0, tip.1 + 1));
	f.direct(1);
	f.direct(2);
	assert!(f.clean(2).is_none());
}

#[test]
fn a_missing_intermediate_header_cannot_be_inferred_from_the_tip() {
	let mut f = CommitFixture::new(&[1; 3]);
	let tip = f.branch(2, 1);
	f.vote(0, tip);
	f.direct(1);
	f.direct(2);
	assert_eq!(f.valid(2).1.len(), 2);
	f.headers.remove(0);
	assert!(f.clean(2).is_none());
}

#[test]
fn header_union_discards_unrelated_and_duplicate_raw_headers() {
	let mut f = CommitFixture::new(&[1; 3]);
	let tip = f.branch(2, 1);
	f.branch(1, 2);
	f.headers.push(f.headers[0].clone());
	f.headers.reverse();
	f.vote(0, tip);
	f.vote(1, tip);
	f.direct(2);
	let cleaned = f.valid(2);
	assert_eq!(cleaned.1.len(), 2);
	assert_eq!(cleaned.0.precommits.len(), 3);
	assert_eq!(SEARCH_WORK.get(), [(0, 0); 2]);
}

#[test]
fn the_local_header_cap_allows_the_runtime_to_exceed_sixty_four() {
	assert_eq!(MAX_CLEANER_HEADER_BUDGET, 256);
	for depth in [MAX_CLEANER_HEADER_BUDGET, MAX_CLEANER_HEADER_BUDGET + 1] {
		let mut f = CommitFixture::new(&[1; 3]);
		let tip = f.branch(depth, 1);
		f.vote(0, tip);
		f.direct(1);
		f.direct(2);
		if depth <= MAX_CLEANER_HEADER_BUDGET {
			assert!(f.clean(depth - 1).is_none());
			assert_eq!(f.valid(depth).1.len(), depth);
		} else {
			assert!(f.clean(depth).is_none());
		}
	}
}

#[test]
fn an_oversized_authority_list_is_rejected_without_truncation() {
	assert_eq!(MAX_AUTHORITIES, 1_000);
	let mut weights = vec![1; MAX_AUTHORITIES + 1];
	weights[0] = (MAX_AUTHORITIES as u64) * 3;
	let mut f = CommitFixture::new(&weights);
	f.direct(0);
	assert!(f.clean(0).is_none());
	f.authorities.pop();
	assert_eq!(f.valid(0).0.precommits.len(), 1);
}

#[test]
fn the_raw_vote_limit_precedes_duplicate_elimination() {
	assert_eq!(MAX_RAW_PRECOMMITS, 4_096);
	let mut f = CommitFixture::new(&[1]);
	f.direct(0);
	let vote = f.commit.precommits[0].clone();
	f.commit.precommits.resize(MAX_RAW_PRECOMMITS, vote.clone());
	assert_eq!(f.valid(0).0.precommits.len(), 1);
	f.commit.precommits.push(vote);
	assert!(f.clean(0).is_none());
}

#[test]
fn the_raw_header_limit_precedes_deduplication() {
	assert_eq!(MAX_RAW_HEADERS, 131_072);
	let mut f = CommitFixture::new(&[1]);
	f.direct(0);
	f.branch(1, 1);
	let header = f.headers[0].clone();
	f.headers.resize(MAX_RAW_HEADERS, header.clone());
	assert!(f.valid(0).1.is_empty());
	f.headers.push(header);
	assert!(f.clean(0).is_none());
}

fn padded_header(encoded_bytes: usize) -> Header {
	use sp_runtime::generic::DigestItem;
	let mut header = Header::new(1, H256::zero(), H256::zero(), H256::zero(), Default::default());
	let overhead = header.encoded_size() + DigestItem::Other(Vec::new()).encoded_size() - 1
		+ codec::Compact(encoded_bytes as u32).encoded_size();
	header.digest_mut().push(DigestItem::Other(vec![0; encoded_bytes - overhead]));
	assert_eq!(header.encoded_size(), encoded_bytes);
	header
}

#[test]
fn the_raw_byte_cap_rejects_one_extra_encoded_byte_even_for_an_unused_header() {
	assert_eq!(MAX_RAW_BYTES, 64 * 1024 * 1024);
	let mut f = CommitFixture::new(&[1]);
	f.direct(0);
	f.headers.push(padded_header(MAX_RAW_BYTES));
	assert!(f.valid(0).1.is_empty());
	f.headers[0] = padded_header(MAX_RAW_BYTES + 1);
	assert!(f.clean(0).is_none());
}

#[test]
fn the_raw_byte_cap_is_aggregate_across_headers() {
	let mut f = CommitFixture::new(&[1]);
	f.direct(0);
	f.headers.push(padded_header(MAX_RAW_BYTES / 2));
	f.headers.push(padded_header(MAX_RAW_BYTES / 2 + 1));
	assert!(f.clean(0).is_none());
}

#[test]
fn an_empty_authority_set_cannot_clean_a_signed_commit() {
	let mut f = CommitFixture::new(&[1]);
	f.direct(0);
	assert!(clean_justification_for_set(
		SET, ROUND, &f.commit, &[], &vec![], f.limit, 0,
	).is_none());
}

#[test]
fn changing_only_the_round_invalidates_the_localized_signature() {
	let mut f = CommitFixture::new(&[1]);
	f.direct(0);
	assert!(clean_justification_for_set(
		SET, ROUND + 1, &f.commit, &[], &f.authorities, f.limit, 0,
	).is_none());
	assert_eq!(f.valid(0).0.precommits.len(), 1);
}

// Enumerate raw vote subsets independently of the cleaner's grouping and search order.
// Fixtures here have distinct valid signatures and at most two targets per voter.
fn oracle(f: &CommitFixture, budget: usize) -> Option<bool> {
	assert!(f.authorities.len() <= 4);
	let voters = VoterSet::new(f.authorities.clone()).unwrap();
	let chain = CommitAncestryChain::from_slice_dedup(&f.headers);
	let votes = &f.commit.precommits;
	let mut downgraded = None;
	for mask in 1..(1usize << votes.len()) {
		let chosen = votes.iter().enumerate()
			.filter(|(i, _)| mask & (1 << i) != 0)
			.map(|(_, v)| v.clone()).collect::<Vec<_>>();
		if chosen.iter().any(|v| v.precommit.target_number >= f.limit) {
			continue;
		}
		let subset = Commit::<Header> {
			target_hash: f.target().0,
			target_number: f.target().1,
			precommits: chosen,
		};
		let Some(hashes) = required_headers(&subset, &chain) else { continue };
		if hashes.len() > budget || !chain.validate_commit(&subset, &voters) {
			continue;
		}
		if preserves_pairs(f, &subset) {
			return Some(true);
		}
		downgraded = Some(false);
	}
	downgraded
}

fn preserves_pairs(f: &CommitFixture, cleaned: &Commit<Header>) -> bool {
	f.authorities.iter().all(|(id, _)| {
		let original = f.commit.precommits.iter().filter(|v| &v.id == id).count();
		let kept = cleaned.precommits.iter().filter(|v| &v.id == id).count();
		kept == 0 || kept == original
	})
}

fn oracle_fixture(weights: &[u64], votes: &[&[usize]]) -> CommitFixture {
	let mut f = CommitFixture::new(weights);
	let base = f.with_ancestor(1);
	let left = f.branch(1, 2);
	let right = f.branch(1, 3);
	let deeper = f.extend(left, 1, 4);
	let side = f.extend(base, 1, 5);
	let targets = [f.target(), left, right, deeper, base, side];
	for (who, points) in votes.iter().enumerate() {
		for &i in *points { f.vote(who, targets[i]); }
	}
	f
}

#[test]
fn bounded_search_agrees_with_all_subsets_on_existence_and_pair_preference() {
	let scenarios: &[&[&[usize]]] = &[
		&[&[0], &[1], &[1], &[2]],
		&[&[0], &[1, 2], &[3], &[0]],
		&[&[1, 3], &[0, 2], &[0], &[4]],
		&[&[4], &[5, 1], &[0], &[2]],
		&[&[5], &[4], &[3, 0], &[1, 2]],
		&[&[0, 1], &[0, 3], &[1, 2], &[2, 3]],
		&[&[1], &[1], &[1], &[0]],
		&[&[4, 5], &[1, 2], &[3, 4], &[0, 5]],
	];
	for weights in [[1; 4], [3, 1, 2, 1], [1, 2, 4, 3]] {
		for &votes in scenarios {
			let mut f = oracle_fixture(&weights, votes);
			let highest = f.headers.iter().map(|h| *h.number()).max().unwrap();
			for limit in [highest, highest + 1] {
				f.limit = limit;
				for budget in 0..=f.headers.len() {
					let expected = oracle(&f, budget);
					let actual = f.clean(budget).map(|cleaned| {
						assert_valid_cleaned_commit(&f, &cleaned, budget);
						preserves_pairs(&f, &cleaned.0)
					});
					assert_eq!(actual, expected,
						"weights={weights:?} votes={votes:?} limit={limit} budget={budget}");
				}
			}
		}
	}
}

#[test]
fn the_full_authority_set_search_has_bounded_work_and_a_strict_result() {
	let mut f = CommitFixture::new(&[1; MAX_AUTHORITIES]);
	for i in 0..MAX_AUTHORITIES {
		let fork = f.branch(1, i as u64 + 1);
		f.direct(i);
		f.vote(i, fork);
	}
	assert_eq!(f.commit.precommits.len(), 2_000);
	let cleaned = f.valid(ANCESTRY_LIMIT);
	assert!(cleaned.0.precommits.len() >= 667);
	assert_eq!(cleaned.1.len(), ANCESTRY_LIMIT);
	let work = SEARCH_WORK.get();
	assert_eq!(work[0], (8_192, 0));
	assert!(work[1].0 > 0);
	for (attempts, validations) in work {
		assert!(attempts <= 8_192);
		assert!(validations <= 8);
	}
}

#[test]
fn large_invalid_ghost_search_stops_at_the_exact_validation_bound() {
	let mut f = CommitFixture::new(&[1; 7]);
	let child = f.branch(1, 1);
	for who in 0..7 { f.vote(who, child); }
	assert!(f.clean(1).is_none());
	assert_eq!(SEARCH_WORK.get()[0].1, 8);
}

fn runtime_fixture() -> sp_io::TestExternalities {
	use numen_runtime::{genesis_config_presets, RuntimeGenesisConfig, SessionKeys};
	use sp_keyring::Sr25519Keyring;
	use sp_runtime::BuildStorage;

	let mut config = serde_json::to_value(RuntimeGenesisConfig::default()).unwrap();
	let patch = genesis_config_presets::development_config_genesis();
	for (pallet, fields) in patch.as_object().unwrap() {
		config[pallet].as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
	}
	let mut genesis: RuntimeGenesisConfig = serde_json::from_value(config).unwrap();
	for (account, grandpa) in [
		(Sr25519Keyring::Bob, Ed25519Keyring::Bob),
		(Sr25519Keyring::Charlie, Ed25519Keyring::Charlie),
		(Sr25519Keyring::Dave, Ed25519Keyring::Dave),
	] {
		let who = account.to_account_id();
		genesis.validator.initial_validators.push(who.clone());
		genesis.session.keys.push((who.clone(), who, SessionKeys { grandpa: grandpa.public().into() }));
	}
	genesis.build_storage().unwrap().into()
}

fn runtime_block(parent: H256) -> Header {
	use numen_runtime::{Block, Executive, Runtime, System};
	use sp_block_builder::runtime_decl_for_block_builder::BlockBuilderV6;
	let next = System::block_number() + 1;
	let header = Header::new(next, H256::zero(), H256::zero(), parent, Default::default());
	let mut data = sp_inherents::InherentData::new();
	data.put_data(sp_timestamp::INHERENT_IDENTIFIER, &(u64::from(next) * 10_000)).unwrap();
	let inherents = <Runtime as BlockBuilderV6<Block>>::inherent_extrinsics(data);
	let _ = Executive::initialize_block(&header);
	for xt in inherents {
		Executive::apply_extrinsic(xt).unwrap().unwrap();
	}
	Executive::finalize_block()
}

fn runtime_cleaned() -> Cleaned {
	use numen_runtime::{Runtime, System, Validator};
	use sp_core::TypedGet;

	let target = runtime_block(System::block_hash(0));
	let child = runtime_block(target.hash());
	runtime_block(child.hash());
	let authorities = Validator::grandpa_set_authorities(SET, *target.number()).remove(0);
	assert_eq!(authorities.len(), 4);
	let mut f = CommitFixture::new(&[]);
	f.pairs = [Ed25519Keyring::Alice, Ed25519Keyring::Bob, Ed25519Keyring::Charlie,
		Ed25519Keyring::Dave].into_iter().map(|k| k.pair()).collect();
	f.authorities = authorities;
	f.commit.target_number = *target.number();
	f.commit.target_hash = target.hash();
	f.limit = System::block_number();
	f.direct(0);
	for i in 1..4 { f.vote(i, (child.hash(), *child.number())); }
	f.headers.push(child);
	let budget = <Runtime as pallet_validator::Config>::MaxVotesAncestries::get() as usize;
	let cleaned = f.valid(budget);
	assert_eq!(cleaned.0.precommits.len(), 3);
	assert_eq!(cleaned.1.len(), 1);
	cleaned
}

#[test]
fn runtime_classifies_the_cleaned_exact_ghost_as_an_urgent_anchor() {
	use numen_runtime::Validator;
	use pallet_validator::CommitInherentStatus;

	runtime_fixture().execute_with(|| {
		let (commit, headers) = runtime_cleaned();
		assert_eq!(
			Validator::classify_anchor_inherent(SET, ROUND, &commit, &headers),
			CommitInherentStatus::Urgent,
		);
	});
}

#[test]
fn runtime_rejects_corrupted_versions_of_the_cleaned_anchor() {
	use numen_runtime::Validator;
	use pallet_validator::CommitInherentStatus;

	runtime_fixture().execute_with(|| {
		let (commit, headers) = runtime_cleaned();
		let mut wrong_signature = commit.clone();
		wrong_signature.precommits[0].signature = commit.precommits[1].signature.clone();
		let mut duplicate_vote = commit.clone();
		duplicate_vote.precommits.push(commit.precommits[0].clone());
		let mut duplicate_header = headers.clone();
		duplicate_header.push(headers[0].clone());
		for (candidate, ancestry) in [
			(&wrong_signature, headers.as_slice()),
			(&duplicate_vote, &headers),
			(&commit, &duplicate_header),
			(&commit, &[]),
		] {
			assert_eq!(
				Validator::classify_anchor_inherent(SET, ROUND, candidate, ancestry),
				CommitInherentStatus::Invalid,
			);
		}
	});
}
