use super::*;
use crate::{GrandpaVoteEligibility as Vote, SetIdShift, StallPrevoteEligibility as Stall};

fn with_validators(test: impl FnOnce()) {
	let bond = min_bond();
	new_test_ext(vec![
		(ALICE, bond * 4),
		(BOB, bond * 2),
		(TREASURY, existential_deposit()),
	])
	.execute_with(|| {
		for who in [ALICE, BOB] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		seat_initial_validators(&[ALICE, BOB]);
		test();
	});
}

fn vote_at(target_number: u64) -> GrandpaVoteInput<u64> {
	GrandpaVoteInput {
		set_id: Validator::active_grandpa_set_id(),
		round: 1,
		target_number,
		target_hash: block_hash_for(target_number),
	}
}

fn prevote_at(target_number: u64) -> StallPrevoteInput<u64> {
	StallPrevoteInput {
		session_index: CurrentSession::get(),
		set_id: Validator::active_grandpa_set_id(),
		round: 1,
		target_number,
		target_hash: block_hash_for(target_number),
	}
}

fn start_stall() {
	run_to_block(session_period());
	rotate_session(0, &mut vec![ALICE, BOB]);
	assert_eq!(StalledSessions::<Test>::get(), 1);
}

fn submit_prevote(who: AccountId, vote: StallPrevoteInput<u64>) {
	assert_ok!(Validator::submit_stall_prevote(
		RuntimeOrigin::none(),
		vote,
		sign_prevote(
			who,
			vote.round,
			vote.set_id,
			vote.target_hash,
			vote.target_number
		),
		grandpa_id(who),
	));
}

fn classify(prevote: StallPrevoteInput<u64>, who: AccountId) -> Stall<u64> {
	Validator::classify_stall_prevote(
		block_hash_for(System::block_number()),
		&prevote,
		&grandpa_id(who),
	)
}

#[test]
fn missing_session_snapshot_disables_both_report_types() {
	new_test_ext(vec![]).execute_with(|| {
		assert_eq!(
			Validator::classify_grandpa_vote(&vote_at(1), &grandpa_id(ALICE)),
			Vote::Ineligible
		);
		assert_eq!(classify(prevote_at(1), ALICE), Stall::Ineligible);
	});
}

#[test]
fn vote_credit_at_finalized_height_precedes_newer_target_deferral() {
	with_validators(|| {
		run_to_block(4);
		let now = System::block_number();
		let id = grandpa_id(ALICE);
		let vote = vote_at(now - 1);
		assert_eq!(Validator::classify_grandpa_vote(&vote, &id), Vote::Eligible);
		assert_eq!(Validator::classify_grandpa_vote(&vote_at(now), &id), Vote::Eligible);
		assert_eq!(Validator::classify_grandpa_vote(&vote_at(now + 1), &id), Vote::NotYet);
		assert_ok!(Validator::submit_grandpa_vote(
			RuntimeOrigin::none(),
			vote,
			sign_precommit(
				ALICE,
				vote.round,
				vote.set_id,
				vote.target_hash,
				vote.target_number
			),
			id.clone(),
		));
		for target in [now - 1, now, now + 1] {
			assert_eq!(
				Validator::classify_grandpa_vote(&vote_at(target), &id),
				Vote::AlreadyVoted { session_index: 0 },
			);
		}
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn only_current_session_votes_from_the_active_set_are_eligible() {
	with_validators(|| {
		start_stall();
		let start = session_period();
		run_to_block(start + 1);
		let id = grandpa_id(ALICE);
		let vote = vote_at(start);
		assert_eq!(Validator::classify_grandpa_vote(&vote, &id), Vote::Eligible);
		assert_eq!(
			Validator::classify_grandpa_vote(&vote_at(start - 1), &id),
			Vote::Ineligible
		);
		let wrong_set = GrandpaVoteInput {
			set_id: vote.set_id + 1,
			..vote
		};
		assert_eq!(
			Validator::classify_grandpa_vote(&wrong_set, &id),
			Vote::Ineligible
		);
		assert_eq!(
			Validator::classify_grandpa_vote(&vote, &grandpa_id(EVE)),
			Vote::Ineligible
		);
		assert!(Validator::report_equivocation(vote.set_id, &ALICE, &id));
		assert_eq!(
			Validator::classify_grandpa_vote(&vote, &id),
			Vote::Ineligible
		);
	});
}

#[test]
fn pending_rotation_defers_precommits_and_the_unenacted_stall_set() {
	with_validators(|| {
		let period = session_period();
		run_to_block(period);
		let pending = forced_rotate(0, &mut vec![ALICE, BOB], period - 2, 3);
		run_to_block(period + 1);
		assert!(HasPendingGrandpaChange::get());
		assert_eq!(
			Validator::classify_grandpa_vote(&vote_at(period), &grandpa_id(ALICE)),
			Vote::NotYet
		);
		let prevote = StallPrevoteInput {
			set_id: pending,
			..prevote_at(period)
		};
		assert_eq!(classify(prevote, ALICE), Stall::NotYet);
		run_to_block(period + 4);
		assert_eq!(classify(prevote, ALICE), Stall::Eligible);
	});
}

#[test]
fn stall_prevotes_wait_for_stall_and_parent_height() {
	with_validators(|| {
		assert_eq!(classify(prevote_at(1), ALICE), Stall::NotYet);
		start_stall();
		let parent = System::block_number();
		assert_eq!(classify(prevote_at(parent - 1), ALICE), Stall::Eligible);
		assert_eq!(classify(prevote_at(parent), ALICE), Stall::Eligible);
		assert_eq!(classify(prevote_at(parent + 1), ALICE), Stall::NotYet);
	});
}

#[test]
fn parent_hash_is_canonical_before_system_records_it() {
	with_validators(|| {
		start_stall();
		let parent = System::block_number();
		let vote = prevote_at(parent);
		assert_eq!(System::block_hash(parent), H256::zero());
		let canonical = |hash| {
			Validator::is_stall_target_canonical(
				&vote,
				&ALICE,
				parent + 1,
				&AnchoredFinality::<Test>::get(),
				Some((parent, hash)),
			)
		};
		assert!(canonical(vote.target_hash));
		assert!(!canonical(block_hash_for(parent - 1)));
		assert_eq!(classify(vote, ALICE), Stall::Eligible);
	});
}

#[test]
fn stall_upgrade_cooldown_counts_from_the_child_block_only_for_newer_tuples() {
	with_validators(|| {
		start_stall();
		let now = System::block_number();
		let vote = prevote_at(now - 1);
		submit_prevote(ALICE, vote);
		assert_eq!(classify(vote, ALICE), Stall::NotNewer);
		assert_eq!(classify(prevote_at(now - 2), ALICE), Stall::NotNewer);
		let upgrade = StallPrevoteInput {
			round: vote.round + 1,
			..vote
		};
		let delay = u64::from(STALL_PREVOTE_UPDATE_COOLDOWN);
		assert_eq!(
			classify(upgrade, ALICE),
			Stall::InCooldown {
				remaining: delay - 1
			}
		);
		run_to_block(now + delay - 2);
		assert_eq!(classify(upgrade, ALICE), Stall::InCooldown { remaining: 1 });
		run_to_block(now + delay - 1);
		assert_eq!(classify(upgrade, ALICE), Stall::Eligible);
		run_to_block(now + delay);
		assert_eq!(classify(upgrade, ALICE), Stall::Eligible);
		assert_eq!(classify(vote, ALICE), Stall::NotNewer);
	});
}

#[test]
fn stall_classification_rejects_invalid_session_target_and_authority() {
	with_validators(|| {
		start_stall();
		let vote = prevote_at(session_period() - 1);
		for invalid in [
			StallPrevoteInput {
				session_index: vote.session_index - 1,
				..vote
			},
			StallPrevoteInput {
				session_index: vote.session_index + 1,
				..vote
			},
			StallPrevoteInput {
				target_hash: H256::zero(),
				..vote
			},
			StallPrevoteInput { round: 0, ..vote },
		] {
			assert_eq!(classify(invalid, ALICE), Stall::Ineligible);
		}
		assert_eq!(classify(vote, EVE), Stall::Ineligible);
		assert!(Validator::report_equivocation(
			vote.set_id,
			&BOB,
			&grandpa_id(BOB)
		));
		assert_eq!(classify(vote, BOB), Stall::Ineligible);
	});
}

#[test]
fn stall_prevotes_must_advance_the_anchor_without_regressing_its_height() {
	with_validators(|| {
		let period = session_period();
		let mut queued = vec![ALICE, BOB];
		run_to_block(period - 1);
		anchor_commit(&queued, period - 2, 1);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), min_bond()));
		run_to_block(period);
		rotate_session(0, &mut queued);
		run_to_block(period + 3);
		anchor_commit(&queued, period + 2, 3);
		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		run_to_block(period * 3);
		rotate_session(2, &mut queued);
		let anchor = AnchoredFinality::<Test>::get();
		assert_eq!((anchor.set_id, anchor.round), (1, 3));
		let newer = StallPrevoteInput {
			round: anchor.round + 1,
			..prevote_at(anchor.block_number)
		};
		assert_eq!(classify(newer, ALICE), Stall::Eligible);
		let stale_set = StallPrevoteInput {
			set_id: anchor.set_id - 1,
			..newer
		};
		assert_eq!(classify(stale_set, ALICE), Stall::Ineligible);
		let stale_round = StallPrevoteInput {
			round: anchor.round,
			..newer
		};
		assert_eq!(classify(stale_round, ALICE), Stall::Ineligible);
		let stale_target = StallPrevoteInput {
			round: newer.round,
			..prevote_at(anchor.block_number - 1)
		};
		assert_eq!(classify(stale_target, ALICE), Stall::Ineligible);
	});
}

#[test]
fn stall_canonical_upgrade_uses_another_validators_verified_hash_after_pruning() {
	with_validators(|| {
		let mut queued = vec![ALICE, BOB];
		let period = session_period();
		let height = 2;
		let pruned_at = height + block_hash_count() + 2;
		for index in 1..=pruned_at / period {
			run_to_block(index * period);
			rotate_session(index as u32 - 1, &mut queued);
		}
		run_to_block(pruned_at - 1);
		let vote = prevote_at(height);
		assert_eq!(System::block_hash(height), vote.target_hash);
		submit_prevote(ALICE, vote);
		submit_prevote(
			BOB,
			StallPrevoteInput {
				target_hash: block_hash_for(height + 1),
				..vote
			},
		);
		run_to_block(pruned_at);
		assert_eq!(System::block_hash(height), H256::zero());
		assert_eq!(
			StallVerifiedBlockHashes::<Test>::get(StallCacheEpoch::<Test>::get(), height),
			Some((vote.target_hash, 1))
		);
		assert_eq!(
			classify(vote, BOB),
			Stall::InCooldown {
				remaining: u64::from(STALL_PREVOTE_UPDATE_COOLDOWN) - 2,
			}
		);
		assert_eq!(classify(vote, ALICE), Stall::NotNewer);
	});
}

#[test]
fn set_id_moves_preserve_overlapping_sources_and_saturate_destinations() {
	let shift = SetIdShift {
		from: 3,
		through: 6,
		delta: 2,
	};
	assert_eq!(
		shift.descending_moves().collect::<Vec<_>>(),
		[(6, 8), (5, 7), (4, 6), (3, 5)]
	);
	assert_eq!(shift.shifted_top(), 8);
	let zero = SetIdShift { delta: 0, ..shift };
	assert!(zero.is_empty());
	assert_eq!(zero.descending_moves().next(), None);
	let gap = SetIdShift { from: 7, ..shift };
	assert_eq!(gap.descending_moves().next(), None);
	assert_eq!(gap.shifted_top(), 8);
	let top = SetIdShift {
		from: SetId::MAX,
		through: SetId::MAX,
		delta: 1,
	};
	assert_eq!(
		top.descending_moves().collect::<Vec<_>>(),
		[(SetId::MAX, SetId::MAX)]
	);
	assert_eq!(top.shifted_top(), SetId::MAX);
}

#[test]
fn eviction_keeps_anchor_and_evidence_until_the_next_set_is_finalized() {
	with_validators(|| {
		assert!(Validator::record_legacy_equivocation(0, &BOB));
		assert!(!Validator::record_legacy_equivocation(0, &BOB));
		let mut remaining = crate::MAX_EQUIVOCATION_RETIRES_PER_SESSION;
		assert!(!Validator::evict_grandpa_set(0, &mut remaining));
		assert!(GrandpaAuthoritySets::<Test>::contains_key(0));
		assert!(EquivocatedSetIds::<Test>::contains_key(0, BOB));
		let period = session_period();
		run_to_block(period - 1);
		anchor_commit(&[ALICE, BOB], period - 2, 1);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), min_bond()));
		run_to_block(period);
		rotate_session(0, &mut vec![ALICE, BOB]);
		run_to_block(period + 1);
		anchor_commit(&[ALICE, BOB], period, 2);
		assert_eq!(AnchoredFinality::<Test>::get().set_id, 1);
		assert!(Validator::evict_grandpa_set(0, &mut remaining));
		assert!(!GrandpaAuthoritySets::<Test>::contains_key(0));
		assert!(!EquivocatedSetIds::<Test>::contains_key(0, BOB));
		assert!(!Validator::evict_grandpa_set(1, &mut remaining));
		assert!(GrandpaAuthoritySets::<Test>::contains_key(1));
	});
}
