use super::*;

fn queue_validators(validators: &[AccountId]) -> Vec<AccountId> {
	let list = validators.to_vec();
	DesiredValidators::<Test>::put(BoundedVec::try_from(list.clone()).unwrap());
	PendingValidators::<Test>::kill();
	QueuedValidators::set(list.clone());
	QueuedGrandpaKeys::set(list.iter().map(|&who| (who, grandpa_id(who))).collect());
	list
}

fn enter_stall_after_std1(initial: &[AccountId], std1: &[AccountId]) {
	let period = session_period();
	seat_initial_validators(initial);
	run_to_block(12);
	anchor_commit(initial, 10, 1);
	assert_eq!(AnchoredFinality::<Test>::get().set_id, 0);

	let mut queued = queue_validators(std1);
	run_to_block(period);
	rotate_session(0, &mut queued);
	assert_eq!(CurrentSetId::get(), 1);

	run_to_block(period * 2);
	rotate_session(1, &mut queued);
	assert_eq!(StalledSessions::<Test>::get(), 1);
}

#[test]
fn note_grandpa_set_change_closes_previous_set_and_records_exact_member_weights() {
	let max = max_validators();
	let orphan_key = rotated_grandpa_id(ALICE, 1);
	new_test_ext(vec![]).execute_with(|| {
		Validator::record_grandpa_set(GrandpaSetInput {
			set_id: 4,
			session_index: 4,
			effective_block: 40,
			enact_block: 40,
			end_block: None,
			is_forced: false,
			members: vec![(Some(ALICE), grandpa_id(ALICE), 100), (None, orphan_key.clone(), 50)],
		});
		AnchoredFinality::<Test>::put(AnchoredFinalityState {
			block_number: 40,
			block_hash: block_hash_for(40),
			set_id: 4,
			round: 1,
		});
		assert_eq!(GrandpaAuthoritySets::<Test>::get(4).unwrap().total_weight, 150);

		let members: Vec<_> = (1..=u64::from(max)).map(|i| (i, grandpa_id(i), i * 100)).collect();
		let expected_members: Vec<_> = (1..=u64::from(max))
			.map(|i| crate::GrandpaSetMember {
				authority_id: grandpa_id(i),
				owner: Some(i),
				weight: i * 100,
			})
			.collect();
		let expected_total: u64 = (1..=u64::from(max)).map(|i| i * 100).sum();
		Validator::note_grandpa_set_change(4, 5, 55, members);

		let old_rec = GrandpaAuthoritySets::<Test>::get(4).expect("previous set updated");
		assert_eq!(old_rec.session_index, 4);
		assert_eq!(old_rec.effective_block, 40);
		assert_eq!(old_rec.enact_block, 40);
		assert_eq!(old_rec.end_block, Some(55));
		assert!(!old_rec.is_forced);
		assert_eq!(
			old_rec.members.as_slice(),
			&[
				crate::GrandpaSetMember {
					authority_id: grandpa_id(ALICE),
					owner: Some(ALICE),
					weight: 100,
				},
				crate::GrandpaSetMember {
					authority_id: orphan_key,
					owner: None,
					weight: 50,
				},
			],
		);

		let next_rec = GrandpaAuthoritySets::<Test>::get(5).expect("new set recorded");
		assert_eq!(next_rec.session_index, 5);
		assert_eq!(next_rec.effective_block, 55);
		assert_eq!(next_rec.enact_block, 55);
		assert_eq!(next_rec.end_block, None);
		assert!(!next_rec.is_forced);
		assert_eq!(next_rec.members.len(), max as usize);
		assert_eq!(next_rec.members.as_slice(), expected_members.as_slice());
		assert_eq!(next_rec.total_weight, expected_total);
		assert_eq!(crate::ActiveSetEnactedBlock::<Test>::get(), 55);
		assert_eq!(crate::HighestSeenGrandpaSetId::<Test>::get(), 5);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn grandpa_authority_sets_keep_old_key_and_reject_new_entrant_for_prior_set() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);
		let old_alice = grandpa_id(ALICE);

		run_to_block(12);
		anchor_commit(&[ALICE], 10, 1);

		let new_alice_pair = rotated_grandpa_pair(ALICE, 1);
		let new_alice = rotated_grandpa_id(ALICE, 1);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		NextGrandpaKeys::mutate(|m| {
			m.insert(ALICE, new_alice.clone());
		});
		let mut queued = queue_validators(&[ALICE, BOB]);
		QueuedGrandpaKeys::set(vec![(ALICE, new_alice.clone()), (BOB, grandpa_id(BOB))]);
		run_to_block(period);
		rotate_session(0, &mut queued);
		assert_eq!(CurrentSetId::get(), 1);

		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);
		assert_eq!(Validator::resolve_stall_authority_owner(0, &old_alice), Some(ALICE));
		assert_eq!(Validator::resolve_stall_authority_owner(0, &new_alice), None);
		assert_eq!(Validator::resolve_stall_authority_owner(0, &grandpa_id(BOB)), None);
		assert_eq!(Validator::resolve_stall_authority_owner(1, &new_alice), Some(ALICE));
		assert_eq!(Validator::resolve_stall_authority_owner(1, &grandpa_id(BOB)), Some(BOB));

		run_to_block(period * 2 + 2);
		let h10 = block_hash_for(10);
		assert_noop!(
			Validator::submit_stall_prevote(
				RuntimeOrigin::none(),
				StallPrevoteInput {
					session_index: 2,
					set_id: 0,
					round: 2,
					target_hash: h10,
					target_number: 10,
				},
				sign_prevote(BOB, 2, 0, h10, 10),
				grandpa_id(BOB),
			),
			Error::<Test>::UnknownAuthority
		);
		assert_noop!(
			Validator::submit_stall_prevote(
				RuntimeOrigin::none(),
				StallPrevoteInput {
					session_index: 2,
					set_id: 0,
					round: 2,
					target_hash: h10,
					target_number: 10,
				},
				sign_prevote_with(&new_alice_pair, 2, 0, h10, 10),
				new_alice,
			),
			Error::<Test>::UnknownAuthority
		);
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 2,
				set_id: 0,
				round: 2,
				target_hash: h10,
				target_number: 10,
			},
			sign_prevote(ALICE, 2, 0, h10, 10),
			old_alice,
		));
		assert_eq!(StallPrevotes::<Test>::get(2, ALICE).unwrap().set_id, 0);
		assert_ok!(Validator::do_try_state());
	});
}

fn with_unanchored_weight_change(test: impl FnOnce(&mut Vec<AccountId>, u64)) {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![
		(ALICE, bond * 3),
		(BOB, bond * 2),
		(TREASURY, existential_deposit()),
	])
	.execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);
		// A migrated set-specific report must survive reassignment of subsequent IDs.
		Validator::record_legacy_equivocation(0, &BOB);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), weight_unit()));
		let mut queued = vec![ALICE, BOB];
		run_to_block(period);
		let anchored = period - anchor_interval();
		anchor_commit(&queued, anchored, 1);
		rotate_session(0, &mut queued);
		assert_eq!(CurrentSetId::get(), 1);
		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);
		run_to_block(period * 3 - 1);
		assert!(Validator::report_equivocation(1, &BOB, &grandpa_id(BOB)));
		assert_ok!(Validator::do_try_state());
		run_to_block(period * 3);
		test(&mut queued, anchored);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn forced_median_cannot_fall_below_anchored_finality() {
	for delta in [-1, 0, 1] {
		with_unanchored_weight_change(|queued, anchored| {
			let requested = anchored.checked_add_signed(delta).unwrap();
			let id = forced_rotate(2, queued, requested, 0);
			let record = GrandpaAuthoritySets::<Test>::get(id).unwrap();
			assert!(record.is_forced);
			assert_eq!(
				record.effective_block,
				if delta == 1 { anchored + 1 } else { anchored }
			);
			assert_eq!(last_anchored_block(), anchored);
		});
	}
}

#[test]
fn forced_rotation_supersedes_only_changes_above_the_median() {
	let period = session_period();
	for (median, expected_id) in [(period - 1, 1), (period, 2)] {
		with_unanchored_weight_change(|queued, _| {
			let id = forced_rotate(2, queued, median, 0);
			assert_eq!(id, expected_id);
			assert!(EquivocatedSetIds::<Test>::contains_key(0, BOB));
			assert!(Validator::is_known_equivocation(1, &BOB, &grandpa_id(BOB)));
			assert!(Validator::is_equivocated_authority(&grandpa_id(BOB)));
			let forced = GrandpaAuthoritySets::<Test>::get(id).unwrap();
			assert!(forced.is_forced);
			assert_eq!(forced.effective_block, median);
			assert_eq!(
				GrandpaAuthoritySets::<Test>::get(0).unwrap().end_block,
				Some(period)
			);
			if expected_id == 1 {
				let win = crate::UnsettledForcedSet::<Test>::get().unwrap();
				assert_eq!((win.first_forced_set_id, win.superseded_count), (1, 1));
				assert!(
					!crate::SupersededGrandpaSets::<Test>::get(0)
						.unwrap()
						.record
						.is_forced
				);
				assert!(!GrandpaAuthoritySets::<Test>::contains_key(2));
			} else {
				let retained = GrandpaAuthoritySets::<Test>::get(1).unwrap();
				assert!(!retained.is_forced);
				assert_eq!(retained.end_block, Some(period * 3));
				assert!(!crate::UnsettledForcedSet::<Test>::exists());
			}
		});
	}
}

#[test]
fn consecutive_unanchored_forced_changes_clamp_decreasing_median() {
	let bond = min_bond();
	let period = session_period();
	let w = expected_weight(bond);
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);
		StalledSessions::<Test>::put(1);
		let m0 = vec![(ALICE, grandpa_id(ALICE), w)];

		run_to_block(12);
		AnchoredFinality::<Test>::put(AnchoredFinalityState {
			block_number: 12,
			block_hash: block_hash_for(12),
			set_id: 0,
			round: 1,
		});
		let first_median = period + 10;
		run_to_block(period * 2);
		let first_id =
			Validator::note_grandpa_forced_change(0, 1, first_median, period * 2, m0.clone());
		CurrentSetId::set(first_id);
		assert_eq!(first_id, 1);

		run_to_block(period * 3);
		assert_eq!(Validator::clamp_forced_change_median(first_median - 1), first_median);
		assert_eq!(Validator::clamp_forced_change_median(first_median), first_median);
		assert_eq!(Validator::clamp_forced_change_median(first_median + 1), first_median + 1);

		let clamped = Validator::clamp_forced_change_median(first_median - 1);
		let second_id = Validator::note_grandpa_forced_change(1, 2, clamped, period * 3, m0);
		CurrentSetId::set(second_id);
		assert_eq!(second_id, 2);
		assert_eq!(GrandpaAuthoritySets::<Test>::get(1).unwrap().end_block, Some(period * 3));
		let set2 = GrandpaAuthoritySets::<Test>::get(2).unwrap();
		assert!(set2.is_forced);
		assert_eq!(set2.effective_block, first_median);
		assert_eq!(set2.enact_block, period * 3);
		assert!(crate::UnsettledForcedSet::<Test>::get().is_none());
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn unsettled_forced_window_shifts_multiple_forced_sets_on_quorum_commit() {
	let bond = min_bond();
	let ed = existential_deposit();
	let period = session_period();
	new_test_ext(vec![
		(ALICE, bond * 3),
		(BOB, bond * 3),
		(CHARLIE, bond * 3),
		(DAVE, bond * 3),
		(EVE, bond * 3),
		(TREASURY, ed),
	])
	.execute_with(|| {
		for who in [ALICE, BOB, CHARLIE, DAVE, EVE] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		enter_stall_after_std1(
			&[ALICE, BOB, CHARLIE, DAVE],
			&[ALICE, BOB, CHARLIE, EVE],
		);

		let mut queued = queue_validators(&[ALICE, BOB, CHARLIE, DAVE]);
		run_to_block(period * 3);
		let delay_1 = 5u64;
		let enact_1 = period * 3 + delay_1;
		let forced_1 = forced_rotate(2, &mut queued, 15, delay_1);
		assert_eq!(forced_1, 1);
		let window = crate::UnsettledForcedSet::<Test>::get().expect("unsettled forced set open");
		assert_eq!(window.first_forced_set_id, 1);
		assert_eq!(window.enact_block, enact_1);
		assert_eq!(window.superseded_count, 1);
		assert_eq!(crate::SupersededGrandpaSets::<Test>::iter().count(), 1);
		assert_ok!(Validator::do_try_state());

		assert!(Validator::report_equivocation(1, &DAVE, &grandpa_id(DAVE)));
		assert_eq!(
			crate::EquivocatedAccountKeys::<Test>::get((DAVE, grandpa_id(DAVE))),
			Some(2),
		);
		assert_eq!(crate::EquivocatedAuthorities::<Test>::get(grandpa_id(DAVE)), Some(2));
		assert_ok!(Validator::do_try_state());

		queued = queue_validators(&[ALICE, BOB, CHARLIE, EVE]);
		run_to_block(period * 4);
		let delay_2 = 6u64;
		let enact_2 = period * 4 + delay_2;
		let forced_2 = forced_rotate(3, &mut queued, 15, delay_2);
		assert_eq!(forced_2, 2);
		assert_eq!(crate::UnsettledForcedSet::<Test>::get().unwrap().enact_block, enact_2);
		assert_ok!(Validator::do_try_state());

		run_to_block(enact_2 + 2);
		assert!(!HasPendingGrandpaChange::get());

		let (pre_enact_commit, pre_enact_anc) =
			build_commit(&[ALICE, BOB, EVE], 3, enact_2 - 1, 1);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			3,
			1,
			pre_enact_commit,
			pre_enact_anc,
		));
		assert!(crate::UnsettledForcedSet::<Test>::get().is_some());
		assert_eq!(CurrentSetId::get(), 2);
		assert_eq!(AnchoredFinality::<Test>::get().set_id, 0);
		assert_eq!(AnchoredFinality::<Test>::get().block_number, enact_2 - 1);
		assert_eq!(VotedThisSession::<Test>::iter().count(), 0);

		let (underweight, under_anc) = build_commit(&[ALICE, BOB], 3, enact_2, 2);
		assert_noop!(
			Validator::anchor_grandpa_commit(RuntimeOrigin::none(), 3, 2, underweight, under_anc),
			Error::<Test>::InsufficientVotingWeight
		);
		assert_eq!(CurrentSetId::get(), 2);
		assert!(crate::UnsettledForcedSet::<Test>::get().is_some());

		let (close_commit, close_anc) = build_commit(&[ALICE, BOB, EVE], 3, enact_2, 2);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			3,
			2,
			close_commit,
			close_anc,
		));
		assert!(crate::UnsettledForcedSet::<Test>::get().is_none());
		assert!(crate::SupersededGrandpaSets::<Test>::iter_keys().next().is_none());
		assert_eq!(CurrentSetId::get(), 3);
		assert_eq!(
			AnchoredFinality::<Test>::get(),
			AnchoredFinalityState {
				block_number: enact_2,
				block_hash: block_hash_for(enact_2),
				set_id: 3,
				round: 2,
			},
		);
		let restored_std1 = GrandpaAuthoritySets::<Test>::get(1).expect("superseded set 1 restored");
		assert!(!restored_std1.is_forced);
		assert_eq!(restored_std1.effective_block, period);
		assert_eq!(restored_std1.end_block, Some(enact_1));
		let shifted_forced1 = GrandpaAuthoritySets::<Test>::get(2).expect("forced 1 shifted to 2");
		assert!(shifted_forced1.is_forced);
		assert_eq!((shifted_forced1.effective_block, shifted_forced1.end_block), (15, Some(enact_2)));
		let shifted_forced2 = GrandpaAuthoritySets::<Test>::get(3).expect("forced 2 shifted to 3");
		assert!(shifted_forced2.is_forced);
		assert_eq!((shifted_forced2.effective_block, shifted_forced2.end_block), (15, None));
		let set_sessions = MockSetIdSession::get();
		assert_eq!(set_sessions.get(&1), Some(&2));
		assert_eq!(set_sessions.get(&2), Some(&3));
		assert_eq!(set_sessions.get(&3), Some(&4));
		assert_eq!(
			crate::EquivocatedAccountKeys::<Test>::get((DAVE, grandpa_id(DAVE))),
			Some(2),
		);
		assert!(Validator::is_known_equivocation(2, &DAVE, &grandpa_id(DAVE)));
		System::assert_last_event(
			Event::FinalityAnchored {
				target_number: enact_2,
				target_hash: block_hash_for(enact_2),
				set_id: 3,
				round: 2,
				voter_count: 3,
			}
			.into(),
		);
		assert!(VotedThisSession::<Test>::contains_key(ALICE));
		assert!(VotedThisSession::<Test>::contains_key(BOB));
		assert!(VotedThisSession::<Test>::contains_key(EVE));
		assert!(!VotedThisSession::<Test>::contains_key(CHARLIE));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn open_forced_window_accepts_shifted_grandpa_vote_without_settling_window() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![
		(ALICE, bond * 3),
		(BOB, bond * 3),
		(CHARLIE, bond * 3),
		(DAVE, bond * 3),
		(EVE, bond * 3),
	])
	.execute_with(|| {
		for who in [ALICE, BOB, CHARLIE, DAVE, EVE] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		enter_stall_after_std1(
			&[ALICE, BOB, CHARLIE, DAVE],
			&[ALICE, BOB, CHARLIE, EVE],
		);

		let mut queued = queue_validators(&[ALICE, BOB, CHARLIE, DAVE]);
		run_to_block(period * 3);
		let delay = 5u64;
		let enact_block = period * 3 + delay;
		let forced_id = forced_rotate(2, &mut queued, 15, delay);
		assert_eq!(forced_id, 1);

		run_to_block(enact_block + 2);
		assert!(!HasPendingGrandpaChange::get());
		let vote_block = enact_block + 1;
		let vote_hash = block_hash_for(vote_block);

		assert_noop!(
			Validator::submit_grandpa_vote(
				RuntimeOrigin::none(),
				GrandpaVoteInput {
					set_id: 3,
					round: 1,
					target_hash: vote_hash,
					target_number: vote_block,
				},
				sign_precommit(ALICE, 1, 3, vote_hash, vote_block),
				grandpa_id(ALICE),
			),
			Error::<Test>::InvalidAuthoritySet
		);

		assert_ok!(Validator::submit_grandpa_vote(
			RuntimeOrigin::none(),
			GrandpaVoteInput {
				set_id: 2,
				round: 1,
				target_hash: vote_hash,
				target_number: vote_block,
			},
			sign_precommit(ALICE, 1, 2, vote_hash, vote_block),
			grandpa_id(ALICE),
		));
		assert!(VotedThisSession::<Test>::contains_key(ALICE));
		System::assert_last_event(
			Event::GrandpaVoteRecorded {
				who: ALICE,
				session_index: 3,
				round: 1,
				target_number: vote_block,
			}
			.into(),
		);
		assert_eq!(CurrentSetId::get(), 1);
		assert!(crate::UnsettledForcedSet::<Test>::get().is_some());
		assert!(!GrandpaAuthoritySets::<Test>::contains_key(2));

		assert_ok!(Validator::submit_grandpa_vote(
			RuntimeOrigin::none(),
			GrandpaVoteInput {
				set_id: 1,
				round: 1,
				target_hash: vote_hash,
				target_number: vote_block,
			},
			sign_precommit(BOB, 1, 1, vote_hash, vote_block),
			grandpa_id(BOB),
		));
		assert!(VotedThisSession::<Test>::contains_key(BOB));
		assert!(crate::UnsettledForcedSet::<Test>::get().is_some());
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn stale_pre_enact_commit_keeps_forced_window_open_and_settlement_restores_superseded_set() {
	let bond = min_bond();
	let ed = existential_deposit();
	let period = session_period();
	new_test_ext(vec![
		(ALICE, bond * 3),
		(BOB, bond * 3),
		(CHARLIE, bond * 3),
		(DAVE, bond * 3),
		(EVE, bond * 3),
		(TREASURY, ed),
	])
	.execute_with(|| {
		for who in [ALICE, BOB, CHARLIE, DAVE, EVE] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		enter_stall_after_std1(
			&[ALICE, BOB, CHARLIE, DAVE],
			&[ALICE, BOB, CHARLIE, EVE],
		);
		assert_eq!(MockSetIdSession::get().get(&1), Some(&2));

		let mut queued = queue_validators(&[ALICE, BOB, CHARLIE, DAVE]);

		run_to_block(period * 3);
		let delay = 10u64;
		let enact_block = period * 3 + delay;
		let forced_id = forced_rotate(2, &mut queued, 15, delay);
		assert_eq!(forced_id, 1);
		let window = crate::UnsettledForcedSet::<Test>::get().expect("forced window open");
		assert_eq!(window.first_forced_set_id, 1);
		assert_eq!(window.enact_block, enact_block);
		assert_eq!(window.superseded_count, 1);
		assert!(crate::SupersededGrandpaSets::<Test>::contains_key(0));
		assert_ok!(Validator::do_try_state());

		run_to_block(enact_block + 5);
		assert!(!HasPendingGrandpaChange::get());

		let pre_enact_target = enact_block - 1;
		let (stale_commit, stale_anc) =
			build_commit(&[ALICE, BOB, CHARLIE], 1, pre_enact_target, 2);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			1,
			2,
			stale_commit,
			stale_anc,
		));
		assert_eq!(AnchoredFinality::<Test>::get().block_number, pre_enact_target);
		assert_eq!(AnchoredFinality::<Test>::get().set_id, 0);
		assert!(crate::UnsettledForcedSet::<Test>::get().is_some());
		assert_eq!(CurrentSetId::get(), 1);
		assert_ok!(Validator::do_try_state());

		let (settled_commit, settled_anc) =
			build_commit(&[ALICE, BOB, DAVE], 2, enact_block, 1);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			2,
			1,
			settled_commit,
			settled_anc,
		));
		assert!(crate::UnsettledForcedSet::<Test>::get().is_none());
		assert!(crate::SupersededGrandpaSets::<Test>::iter_keys().next().is_none());
		assert_eq!(CurrentSetId::get(), 2);
		assert_eq!(AnchoredFinality::<Test>::get().set_id, 2);
		assert_eq!(AnchoredFinality::<Test>::get().block_number, enact_block);

		let restored = GrandpaAuthoritySets::<Test>::get(1).expect("superseded set 1 restored");
		assert!(!restored.is_forced);
		assert_eq!(restored.effective_block, period);
		assert!(restored.members.iter().any(|m| m.owner == Some(EVE)));
		assert_eq!(MockSetIdSession::get().get(&1), Some(&2));
		assert!(GrandpaAuthoritySets::<Test>::get(2).unwrap().is_forced);
		assert_ok!(Validator::do_try_state());

		assert!(Validator::resolve_equivocation_set_record(1, &grandpa_id(EVE), 1).is_some());
		assert!(Validator::resolve_equivocation_set_record(1, &grandpa_id(EVE), 2).is_some());
		assert!(Validator::resolve_equivocation_set_record(1, &grandpa_id(EVE), 3).is_none());
		let treasury_before = Balances::free_balance(TREASURY);
		assert!(Validator::report_equivocation(1, &EVE, &grandpa_id(EVE)));
		assert_eq!(Balances::free_balance(TREASURY), treasury_before + bond);
		assert!(Validator::is_equivocated_authority(&grandpa_id(EVE)));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn discarded_grandpa_sets_retain_accountability_after_zero_delta_forced_settlement() {
	let bond = min_bond();
	let ed = existential_deposit();
	let period = session_period();
	new_test_ext(vec![
		(ALICE, bond * 3),
		(BOB, bond * 3),
		(CHARLIE, bond * 3),
		(DAVE, bond * 3),
		(EVE, bond * 3),
		(TREASURY, ed),
	])
	.execute_with(|| {
		for who in [ALICE, BOB, CHARLIE, DAVE, EVE] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		seat_initial_validators(&[ALICE, BOB, CHARLIE, DAVE]);

		run_to_block(12);
		anchor_commit(&[ALICE, BOB, CHARLIE], 10, 1);

		let mut queued = queue_validators(&[ALICE, BOB, CHARLIE, EVE]);

		run_to_block(period);
		rotate_session(0, &mut queued);
		assert_eq!(CurrentSetId::get(), 1);
		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(EVE)));
		assert!(ValidatorBonds::<Test>::get(EVE).unwrap().unlock_block.is_none());

		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);

		queued = queue_validators(&[ALICE, BOB, CHARLIE, DAVE]);

		run_to_block(period * 3);
		let delay = 6u64;
		let enact_block = period * 3 + delay;
		let forced_id = forced_rotate(2, &mut queued, 15, delay);
		assert_eq!(forced_id, 1);
		assert!(ValidatorBonds::<Test>::get(EVE).unwrap().unlock_block.is_some());

		run_to_block(enact_block + 2);
		let (superseded_commit, sup_anc) =
			build_commit(&[ALICE, BOB, EVE], 1, period + 5, 1);
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				1,
				1,
				superseded_commit,
				sup_anc,
			),
			Error::<Test>::UnknownAuthority
		);

		let (settled_commit, settled_anc) =
			build_commit(&[ALICE, BOB, DAVE], 1, enact_block, 1);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			1,
			1,
			settled_commit,
			settled_anc,
		));
		assert!(crate::UnsettledForcedSet::<Test>::get().is_none());
		assert_eq!(CurrentSetId::get(), 1);
		assert_eq!(AnchoredFinality::<Test>::get().set_id, 1);
		assert_eq!(crate::DiscardedGrandpaSets::<Test>::get(1).len(), 1);
		assert_ok!(Validator::do_try_state());

		let (resolved, last_sess) =
			Validator::resolve_equivocation_set_record(1, &grandpa_id(EVE), 1)
				.expect("discarded std1 resolves for equivocation");
		assert!(resolved.members.iter().any(|m| m.owner == Some(EVE)));
		assert_eq!(last_sess, 2);
		assert!(Validator::resolve_equivocation_set_record(1, &grandpa_id(EVE), 3).is_none());

		let treasury_before = Balances::free_balance(TREASURY);
		assert!(Validator::report_equivocation(1, &EVE, &grandpa_id(EVE)));
		assert_eq!(Balances::free_balance(TREASURY), treasury_before + bond);
		assert!(ValidatorBonds::<Test>::get(EVE).is_none());
		assert!(Validator::is_equivocated_authority(&grandpa_id(EVE)));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn zero_delta_forced_rollback_pins_retire_set_to_highest_seen_discarded_set() {
	let bond = min_bond();
	let ed = existential_deposit();
	let period = session_period();
	let w = expected_weight(bond);
	new_test_ext(vec![
		(ALICE, bond * 3),
		(BOB, bond * 3),
		(EVE, bond * 3),
		(TREASURY, ed),
	])
	.execute_with(|| {
		for who in [ALICE, BOB, EVE] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		seat_initial_validators(&[ALICE, BOB]);
		run_to_block(12);
		anchor_commit(&[ALICE, BOB], 10, 1);

		run_to_block(period);
		Validator::note_grandpa_set_change(
			0,
			1,
			period,
			vec![(ALICE, grandpa_id(ALICE), w), (EVE, grandpa_id(EVE), w)],
		);
		CurrentSetId::set(1);
		run_to_block(period * 2);
		Validator::note_grandpa_set_change(
			1,
			2,
			period * 2,
			vec![(ALICE, grandpa_id(ALICE), w), (BOB, grandpa_id(BOB), w), (EVE, grandpa_id(EVE), w)],
		);
		CurrentSetId::set(2);
		assert_eq!(crate::HighestSeenGrandpaSetId::<Test>::get(), 2);

		run_to_block(period * 2 + 4);
		StalledSessions::<Test>::put(1);
		let enact_block = System::block_number();
		let forced_id = Validator::note_grandpa_forced_change(
			2,
			3,
			15,
			enact_block,
			vec![(ALICE, grandpa_id(ALICE), w), (BOB, grandpa_id(BOB), w)],
		);
		CurrentSetId::set(forced_id);
		assert_eq!(forced_id, 1);

		run_to_block(enact_block + 2);
		let (zero_shift, zero_anc) = build_commit(&[ALICE, BOB], 1, enact_block, 1);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			1,
			1,
			zero_shift,
			zero_anc,
		));
		assert!(crate::UnsettledForcedSet::<Test>::get().is_none());
		assert_eq!(CurrentSetId::get(), 1);
		assert_eq!(crate::DiscardedGrandpaSets::<Test>::get(2).len(), 1);
		assert_eq!(crate::HighestSeenGrandpaSetId::<Test>::get(), 2);

		let eve_key = grandpa_id(EVE);
		assert!(Validator::report_equivocation(1, &EVE, &eve_key));
		assert_eq!(crate::EquivocatedAuthorities::<Test>::get(&eve_key), Some(2));
		assert_eq!(crate::EquivocatedAccountKeys::<Test>::get((EVE, eve_key.clone())), Some(2));

		for next in [2u64, 3] {
			let eff = enact_block + next * 5;
			Validator::note_grandpa_set_change(
				next - 1,
				next as u32 + 2,
				eff,
				vec![(ALICE, grandpa_id(ALICE), w), (BOB, grandpa_id(BOB), w)],
			);
			CurrentSetId::set(next);
		}
		run_to_block(enact_block + 20);
		let (c3, anc3) = build_commit(&[ALICE, BOB], 3, enact_block + 18, 1);
		assert_ok!(Validator::anchor_grandpa_commit(RuntimeOrigin::none(), 3, 1, c3, anc3));

		let mut remaining = crate::MAX_EQUIVOCATION_RETIRES_PER_SESSION;
		assert!(Validator::evict_grandpa_set(0, &mut remaining));
		assert!(Validator::evict_grandpa_set(1, &mut remaining));
		crate::OldestRetainedSetId::<Test>::put(2);
		assert!(crate::DiscardedGrandpaSets::<Test>::get(1).is_empty());
		assert_eq!(crate::DiscardedGrandpaSets::<Test>::get(2).len(), 1);
		assert!(Validator::is_equivocated_authority(&eve_key));
		assert!(Validator::is_known_equivocation(2, &EVE, &eve_key));
		assert_ok!(Validator::do_try_state());

		assert!(Validator::evict_grandpa_set(2, &mut remaining));
		crate::OldestRetainedSetId::<Test>::put(3);
		assert!(crate::DiscardedGrandpaSets::<Test>::get(2).is_empty());
		assert!(!Validator::is_equivocated_authority(&eve_key));
		assert!(!crate::EquivocatedAccountKeys::<Test>::contains_key((EVE, eve_key)));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn deferred_forced_window_closes_after_latest_enact_and_archives_unrestored_set() {
	let bond = min_bond();
	let period = session_period();
	let w = expected_weight(bond);
	new_test_ext(vec![
		(ALICE, bond * 3),
		(BOB, bond * 3),
		(CHARLIE, bond * 3),
		(DAVE, bond * 3),
		(EVE, bond * 3),
	])
	.execute_with(|| {
		for who in [ALICE, BOB, CHARLIE, DAVE, EVE] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		seat_initial_validators(&[ALICE, BOB]);
		run_to_block(12);
		anchor_commit(&[ALICE, BOB], 10, 1);

		run_to_block(period);
		Validator::note_grandpa_set_change(
			0,
			1,
			period,
			vec![(ALICE, grandpa_id(ALICE), w), (CHARLIE, grandpa_id(CHARLIE), w)],
		);
		CurrentSetId::set(1);
		MockSetIdSession::mutate(|m| {
			m.insert(1, 1);
		});

		run_to_block(period * 2);
		Validator::note_grandpa_set_change(
			1,
			2,
			period * 2,
			vec![(ALICE, grandpa_id(ALICE), w), (EVE, grandpa_id(EVE), w)],
		);
		CurrentSetId::set(2);
		MockSetIdSession::mutate(|m| {
			m.insert(2, 2);
		});

		run_to_block(period * 3);
		StalledSessions::<Test>::put(1);
		let enact_1 = period * 3 + 4;
		let forced_1 = Validator::note_grandpa_forced_change(
			2,
			3,
			15,
			enact_1,
			vec![(ALICE, grandpa_id(ALICE), w), (BOB, grandpa_id(BOB), w)],
		);
		CurrentSetId::set(forced_1);
		MockSetIdSession::mutate(|m| {
			m.remove(&2);
			m.insert(forced_1, 3);
		});
		assert_eq!(forced_1, 1);
		assert_eq!(crate::UnsettledForcedSet::<Test>::get().unwrap().superseded_count, 2);
		assert!(crate::SupersededGrandpaSets::<Test>::contains_key(0));
		assert!(crate::SupersededGrandpaSets::<Test>::contains_key(1));
		assert_ok!(Validator::do_try_state());

		run_to_block(period * 4);
		let enact_2 = period * 4 + 10;
		let forced_2 = Validator::note_grandpa_forced_change(
			forced_1,
			4,
			15,
			enact_2,
			vec![(ALICE, grandpa_id(ALICE), w), (DAVE, grandpa_id(DAVE), w)],
		);
		CurrentSetId::set(forced_2);
		MockSetIdSession::mutate(|m| {
			m.insert(forced_2, 4);
		});
		assert_eq!(forced_2, 2);

		run_to_block(enact_2 + 3);
		let forged_zero_target = enact_1 + 5;
		let (forged_zero_commit, forged_zero_anc) =
			build_commit(&[ALICE, BOB], 1, forged_zero_target, 1);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			1,
			1,
			forged_zero_commit,
			forged_zero_anc,
		));
		let after_zero_win =
			crate::UnsettledForcedSet::<Test>::get().expect("window stays deferred");
		assert_eq!(after_zero_win.first_forced_set_id, 1);
		assert_eq!(after_zero_win.superseded_count, 2);
		assert!(crate::SupersededGrandpaSets::<Test>::contains_key(0));
		assert!(crate::SupersededGrandpaSets::<Test>::contains_key(1));
		assert_eq!(CurrentSetId::get(), 2);
		assert_eq!(AnchoredFinality::<Test>::get().block_number, forged_zero_target);
		assert_eq!(AnchoredFinality::<Test>::get().set_id, 0);

		let partial_target = enact_2 - anchor_interval();
		let (partial_commit, partial_anc) = build_commit(&[ALICE, BOB], 2, partial_target, 2);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			2,
			2,
			partial_commit,
			partial_anc,
		));

		let mid_win = crate::UnsettledForcedSet::<Test>::get().expect("window stays deferred");
		assert_eq!(mid_win.first_forced_set_id, 1);
		assert_eq!(mid_win.enact_block, enact_2);
		assert_eq!(mid_win.superseded_count, 2);
		assert!(crate::SupersededGrandpaSets::<Test>::contains_key(0));
		assert!(crate::SupersededGrandpaSets::<Test>::contains_key(1));
		assert!(crate::DiscardedGrandpaSets::<Test>::get(2).is_empty());
		assert_eq!(CurrentSetId::get(), 2);
		assert_eq!(AnchoredFinality::<Test>::get().block_number, partial_target);
		assert_eq!(AnchoredFinality::<Test>::get().set_id, 0);
		assert_ok!(Validator::do_try_state());

		let (boundary_commit, boundary_anc) = build_commit(&[ALICE, DAVE], 3, enact_2, 3);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			3,
			3,
			boundary_commit,
			boundary_anc,
		));
		assert!(crate::UnsettledForcedSet::<Test>::get().is_some());
		assert_eq!(CurrentSetId::get(), 2);
		assert_eq!(AnchoredFinality::<Test>::get().block_number, enact_2);
		assert_eq!(AnchoredFinality::<Test>::get().set_id, 0);

		let (close_commit, close_anc) = build_commit(&[ALICE, DAVE], 3, enact_2 + 1, 4);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			3,
			4,
			close_commit,
			close_anc,
		));
		assert!(crate::UnsettledForcedSet::<Test>::get().is_none());
		assert!(crate::SupersededGrandpaSets::<Test>::iter_keys().next().is_none());
		let restored_std1 = GrandpaAuthoritySets::<Test>::get(1).expect("std1 restored at 1");
		assert!(!restored_std1.is_forced);
		assert_eq!(restored_std1.end_block, Some(enact_1));
		assert!(restored_std1.members.iter().any(|m| m.owner == Some(CHARLIE)));
		let shifted_f1 = GrandpaAuthoritySets::<Test>::get(2).expect("forced 1 shifted to 2");
		assert!(shifted_f1.is_forced);
		assert_eq!(shifted_f1.end_block, Some(enact_2));
		let shifted_f2 = GrandpaAuthoritySets::<Test>::get(3).expect("forced 2 shifted to 3");
		assert!(shifted_f2.is_forced);
		assert_eq!(shifted_f2.end_block, None);
		let set_sessions = MockSetIdSession::get();
		assert_eq!(set_sessions.get(&1), Some(&1));
		assert_eq!(set_sessions.get(&2), Some(&3));
		assert_eq!(set_sessions.get(&3), Some(&4));
		assert_eq!(crate::DiscardedGrandpaSets::<Test>::get(2).len(), 1);
		assert_eq!(CurrentSetId::get(), 3);
		assert_eq!(AnchoredFinality::<Test>::get().set_id, 3);
		System::assert_last_event(
			Event::FinalityAnchored {
				target_number: enact_2 + 1,
				target_hash: block_hash_for(enact_2 + 1),
				set_id: 3,
				round: 4,
				voter_count: 2,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn consecutive_forced_changes_with_distinct_sets_fall_through_to_earlier_forced_set() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![
		(ALICE, bond * 3),
		(BOB, bond * 3),
		(CHARLIE, bond * 3),
		(DAVE, bond * 3),
		(EVE, bond * 3),
		(FERDIE, bond * 3),
		(GRACE, bond * 3),
	])
	.execute_with(|| {
		for who in [ALICE, BOB, CHARLIE, DAVE, EVE, FERDIE, GRACE] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		enter_stall_after_std1(
			&[ALICE, BOB, CHARLIE, DAVE],
			&[ALICE, BOB, CHARLIE, EVE],
		);

		let mut queued = queue_validators(&[ALICE, BOB, CHARLIE, DAVE]);

		run_to_block(period * 3);
		let delay = 5u64;
		let enact_1 = period * 3 + delay;
		let forced_1 = forced_rotate(2, &mut queued, 15, delay);
		assert_eq!(forced_1, 1);
		assert_eq!(GrandpaAuthoritySets::<Test>::get(1).unwrap().enact_block, enact_1);

		queued = queue_validators(&[ALICE, FERDIE, GRACE]);

		run_to_block(period * 4);
		let enact_2 = period * 4 + delay;
		let forced_2 = forced_rotate(3, &mut queued, 15, delay);
		assert_eq!(forced_2, 2);
		assert_eq!(GrandpaAuthoritySets::<Test>::get(2).unwrap().enact_block, enact_2);

		run_to_block(enact_2 + 2);
		assert!(!HasPendingGrandpaChange::get());
		assert_eq!(Validator::active_grandpa_set_id(), 2);

		let delayed_target = enact_1 + 3;
		let w = expected_weight(bond);
		assert_eq!(
			Validator::grandpa_set_authorities(2, delayed_target),
			vec![
				vec![
					(grandpa_id(ALICE), w),
					(grandpa_id(FERDIE), w),
					(grandpa_id(GRACE), w),
				],
				vec![
					(grandpa_id(ALICE), w),
					(grandpa_id(BOB), w),
					(grandpa_id(CHARLIE), w),
					(grandpa_id(DAVE), w),
				],
			],
		);
		assert!(!Validator::has_unanchored_set_transition(2, delayed_target));
		assert!(Validator::has_unanchored_set_transition(3, enact_2));
		let (delayed_commit, delayed_anc) =
			build_commit(&[ALICE, BOB, DAVE], 2, delayed_target, 1);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			2,
			1,
			delayed_commit,
			delayed_anc,
		));

		let mid_win = crate::UnsettledForcedSet::<Test>::get().expect("window remains deferred until enact_2");
		assert_eq!(mid_win.first_forced_set_id, 1);
		assert_eq!(mid_win.enact_block, enact_2);
		assert_eq!(mid_win.superseded_count, 1);
		assert!(Validator::has_unsettled_forced_set());
		assert!(crate::SupersededGrandpaSets::<Test>::contains_key(0));
		assert_eq!(CurrentSetId::get(), 2);
		assert_eq!(AnchoredFinality::<Test>::get().block_number, delayed_target);
		assert_eq!(AnchoredFinality::<Test>::get().set_id, 0);
		assert_eq!(VotedThisSession::<Test>::iter().count(), 0);
		assert_ok!(Validator::do_try_state());

		let (close_commit, close_anc) =
			build_commit(&[ALICE, FERDIE, GRACE], 3, enact_2, 1);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			3,
			1,
			close_commit,
			close_anc,
		));
		assert!(crate::UnsettledForcedSet::<Test>::get().is_none());
		assert!(!Validator::has_unsettled_forced_set());
		assert!(crate::SupersededGrandpaSets::<Test>::iter_keys().next().is_none());
		assert_eq!(CurrentSetId::get(), 3);
		assert_eq!(AnchoredFinality::<Test>::get().set_id, 3);
		let restored_std1 = GrandpaAuthoritySets::<Test>::get(1).expect("std1 restored at 1");
		assert!(!restored_std1.is_forced);
		assert_eq!(restored_std1.end_block, Some(enact_1));
		assert!(restored_std1.members.iter().any(|m| m.owner == Some(EVE)));
		assert!(GrandpaAuthoritySets::<Test>::get(2).unwrap().is_forced);
		assert!(GrandpaAuthoritySets::<Test>::get(3).unwrap().is_forced);
		assert!(VotedThisSession::<Test>::contains_key(ALICE));
		assert!(VotedThisSession::<Test>::contains_key(FERDIE));
		assert!(VotedThisSession::<Test>::contains_key(GRACE));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn consecutive_identical_forced_changes_defer_before_enact_and_settle_zero_delta() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![
		(ALICE, bond * 3),
		(BOB, bond * 3),
		(CHARLIE, bond * 3),
		(DAVE, bond * 3),
		(EVE, bond * 3),
	])
	.execute_with(|| {
		for who in [ALICE, BOB, CHARLIE, DAVE, EVE] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		enter_stall_after_std1(
			&[ALICE, BOB, CHARLIE, DAVE],
			&[ALICE, BOB, CHARLIE, EVE],
		);

		let mut queued = queue_validators(&[ALICE, BOB, CHARLIE, DAVE]);

		run_to_block(period * 3);
		let delay = 5u64;
		let forced_1 = forced_rotate(2, &mut queued, 15, delay);
		assert_eq!(forced_1, 1);

		run_to_block(period * 4);
		let enact_2 = period * 4 + delay;
		let forced_2 = forced_rotate(3, &mut queued, 15, delay);
		assert_eq!(forced_2, 2);

		run_to_block(enact_2 + 3);
		assert_eq!(Validator::active_grandpa_set_id(), 2);

		let (round1_commit, round1_anc) = build_commit(&[ALICE, BOB, DAVE], 2, enact_2, 1);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			2,
			1,
			round1_commit,
			round1_anc,
		));

		let open_win = crate::UnsettledForcedSet::<Test>::get().expect("window stays deferred");
		assert_eq!(open_win.first_forced_set_id, 1);
		assert_eq!(open_win.superseded_count, 1);
		assert_eq!(CurrentSetId::get(), 2);
		assert_eq!(AnchoredFinality::<Test>::get().block_number, enact_2);
		assert_eq!(AnchoredFinality::<Test>::get().set_id, 0);
		assert_eq!(VotedThisSession::<Test>::iter().count(), 0);
		assert_ok!(Validator::do_try_state());

		let post_enact_target = enact_2 + 1;
		let (round2_commit, round2_anc) =
			build_commit(&[ALICE, BOB, DAVE], 2, post_enact_target, 2);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			2,
			2,
			round2_commit,
			round2_anc,
		));

		assert!(crate::UnsettledForcedSet::<Test>::get().is_none());
		assert!(crate::SupersededGrandpaSets::<Test>::iter_keys().next().is_none());
		assert_eq!(CurrentSetId::get(), 2);
		assert_eq!(AnchoredFinality::<Test>::get().block_number, post_enact_target);
		assert_eq!(AnchoredFinality::<Test>::get().set_id, 2);
		assert_eq!(crate::DiscardedGrandpaSets::<Test>::get(1).len(), 1);
		assert!(VotedThisSession::<Test>::contains_key(ALICE));
		assert!(VotedThisSession::<Test>::contains_key(BOB));
		assert!(VotedThisSession::<Test>::contains_key(DAVE));
		assert_ok!(Validator::do_try_state());
	});
}

fn with_kicked_cartel(test: impl FnOnce(u64)) {
	let bond = min_bond();
	let period = session_period();
	let all = [ALICE, BOB, CHARLIE, DAVE, EVE, FERDIE, GRACE];
	new_test_ext(all.iter().map(|&who| (who, bond * 3)).collect()).execute_with(|| {
		for who in [ALICE, BOB, CHARLIE, EVE] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		let mut queued = vec![ALICE, BOB, CHARLIE, EVE];
		seat_initial_validators(&queued);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), weight_unit()));
		run_to_block(period);
		let median = period - 1;
		anchor_commit(&queued, median, 1);
		rotate_session(0, &mut queued);
		assert_eq!(CurrentSetId::get(), 1);
		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(EVE)));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(DAVE), bond));
		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);
		assert_eq!(queued, [ALICE, BOB, CHARLIE, DAVE]);
		for who in [BOB, CHARLIE, DAVE] {
			assert_ok!(Validator::request_exit(RuntimeOrigin::signed(who)));
		}
		for who in [FERDIE, GRACE] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		run_to_block(period * 3);
		assert_eq!(forced_rotate(2, &mut queued, median, 1), 1);
		assert_eq!(queued, [ALICE, FERDIE, GRACE]);
		let cartel = BoundedVec::try_from(vec![BOB, CHARLIE, DAVE]).unwrap();
		assert_ok!(Validator::force_slash_and_kick(
			RuntimeOrigin::root(),
			cartel
		));
		run_to_block(period * 4);
		let delay = anchor_interval();
		let enact = period * 4 + delay;
		assert_eq!(forced_rotate(3, &mut queued, median, delay), 2);
		run_to_block(enact + 1);
		assert_eq!(
			GrandpaAuthoritySets::<Test>::get(1).unwrap().end_block,
			Some(enact)
		);
		test(enact);
		assert_ok!(Validator::do_try_state());
	});
}

fn assert_deferred_cartel_window(enact: u64, target: u64) {
	let win = crate::UnsettledForcedSet::<Test>::get().unwrap();
	assert_eq!(
		(
			win.first_forced_set_id,
			win.enact_block,
			win.superseded_count
		),
		(1, enact, 1)
	);
	assert!(crate::SupersededGrandpaSets::<Test>::contains_key(0));
	assert!(crate::DiscardedGrandpaSets::<Test>::get(1).is_empty());
	assert_eq!(CurrentSetId::get(), 2);
	assert_eq!(AnchoredFinality::<Test>::get().set_id, 0);
	assert_eq!(last_anchored_block(), target);
	assert_eq!(VotedThisSession::<Test>::iter().count(), 0);
}

fn anchor_window_commit(voters: &[AccountId], round: u64, target: u64) {
	let (commit, anc) = build_commit(voters, 2, target, round);
	assert_ok!(Validator::anchor_grandpa_commit(
		RuntimeOrigin::none(),
		2,
		round,
		commit,
		anc
	));
	System::assert_last_event(
		Event::FinalityAnchored {
			set_id: 2,
			round,
			target_number: target,
			target_hash: block_hash_for(target),
			voter_count: 3,
		}
		.into(),
	);
}

#[test]
fn deferred_cartel_commits_still_obey_the_anchor_interval() {
	with_kicked_cartel(|enact| {
		let interval = anchor_interval();
		let target = enact - 2 * interval;
		anchor_window_commit(&[ALICE, FERDIE, GRACE], 1, target);
		assert_deferred_cartel_window(enact, target);
		let (early, anc) = build_commit(&[BOB, CHARLIE, DAVE], 2, target + interval - 1, 2);
		assert_noop!(
			Validator::anchor_grandpa_commit(RuntimeOrigin::none(), 2, 2, early, anc),
			Error::<Test>::CommitNotAdvancing
		);
		assert_deferred_cartel_window(enact, target);
		assert!(!Validator::has_unanchored_set_transition(
			2,
			target + interval
		));
		anchor_window_commit(&[BOB, CHARLIE, DAVE], 2, target + interval);
		assert_deferred_cartel_window(enact, target + interval);
	});
}

#[test]
fn forced_window_blocks_kicked_earlier_cartel_from_closing_at_latest_enact() {
	with_kicked_cartel(|enact| {
		let cartel = [BOB, CHARLIE, DAVE];
		let before = enact - anchor_interval();
		anchor_window_commit(&cartel, 1, before);
		let (wrong_set, anc) = build_commit(&cartel, 3, enact, 2);
		assert_noop!(
			Validator::anchor_grandpa_commit(RuntimeOrigin::none(), 3, 2, wrong_set, anc),
			Error::<Test>::UnknownAuthority
		);
		assert_deferred_cartel_window(enact, before);
		anchor_window_commit(&cartel, 2, enact);
		assert_deferred_cartel_window(enact, enact);
		run_to_block(System::block_number() + 1);
		let (late, anc) = build_commit(&cartel, 2, enact + 1, 3);
		assert_noop!(
			Validator::anchor_grandpa_commit(RuntimeOrigin::none(), 2, 3, late, anc),
			Error::<Test>::UnknownAuthority
		);
		assert_deferred_cartel_window(enact, enact);
		anchor_window_commit(&[ALICE, FERDIE, GRACE], 3, enact + 1);
		assert!(crate::UnsettledForcedSet::<Test>::get().is_none());
		assert!(
			crate::SupersededGrandpaSets::<Test>::iter_keys()
				.next()
				.is_none()
		);
		assert_eq!(crate::DiscardedGrandpaSets::<Test>::get(1).len(), 1);
		assert_eq!(CurrentSetId::get(), 2);
		assert_eq!(AnchoredFinality::<Test>::get().set_id, 2);
		assert!(VotedThisSession::<Test>::contains_key(ALICE));
		assert!(VotedThisSession::<Test>::contains_key(FERDIE));
		assert!(VotedThisSession::<Test>::contains_key(GRACE));
		assert!(!VotedThisSession::<Test>::contains_key(BOB));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn shrunk_forced_set_pre_enact_stripped_commit_defers_settlement_and_preserves_positive_delta() {
	let bond = min_bond();
	let ed = existential_deposit();
	let period = session_period();
	let w = expected_weight(bond);
	new_test_ext(vec![
		(ALICE, bond * 3),
		(BOB, bond * 3),
		(CHARLIE, bond * 3),
		(DAVE, bond * 3),
		(EVE, bond * 3),
		(TREASURY, ed),
	])
	.execute_with(|| {
		for who in [ALICE, BOB, CHARLIE, DAVE, EVE] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		enter_stall_after_std1(
			&[ALICE, BOB, CHARLIE],
			&[ALICE, BOB, CHARLIE, DAVE, EVE],
		);

		let slashed = BoundedVec::try_from(vec![DAVE, EVE]).unwrap();
		assert_ok!(Validator::force_slash_and_kick(RuntimeOrigin::root(), slashed));

		let mut queued = queue_validators(&[ALICE, BOB, CHARLIE]);

		run_to_block(period * 3);
		let delay = 15u64;
		let enact_1 = period * 3 + delay;
		let forced_1 = forced_rotate(2, &mut queued, 15, delay);
		assert_eq!(forced_1, 1);

		let stripped_target = enact_1 - 1;
		let forced1_list = vec![
			(grandpa_id(ALICE), w),
			(grandpa_id(BOB), w),
			(grandpa_id(CHARLIE), w),
		];
		assert!(Validator::grandpa_set_authorities(1, stripped_target).is_empty());

		run_to_block(enact_1 + 4);
		assert_eq!(
			Validator::grandpa_set_authorities(1, stripped_target),
			vec![forced1_list.clone()],
		);
		assert_eq!(
			Validator::grandpa_set_authorities(1, enact_1),
			vec![forced1_list],
		);
		let (stripped_commit, stripped_anc) =
			build_commit(&[ALICE, BOB, CHARLIE], 1, stripped_target, 1);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			1,
			1,
			stripped_commit,
			stripped_anc,
		));

		let open_win =
			crate::UnsettledForcedSet::<Test>::get().expect("shrunk pre-enact commit defers settlement");
		assert_eq!(open_win.first_forced_set_id, 1);
		assert_eq!(open_win.enact_block, enact_1);
		assert_eq!(open_win.superseded_count, 1);
		assert!(crate::SupersededGrandpaSets::<Test>::contains_key(0));
		assert!(crate::DiscardedGrandpaSets::<Test>::get(1).is_empty());
		assert_eq!(CurrentSetId::get(), 1);
		assert_eq!(AnchoredFinality::<Test>::get().block_number, stripped_target);
		assert_eq!(AnchoredFinality::<Test>::get().set_id, 0);
		assert!(finality_advanced_this_session());
		assert_eq!(StalledSessions::<Test>::get(), 0);
		assert_eq!(VotedThisSession::<Test>::iter().count(), 0);
		assert_ok!(Validator::do_try_state());

		let (settled_commit, settled_anc) =
			build_commit(&[ALICE, BOB, CHARLIE], 2, enact_1, 2);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			2,
			2,
			settled_commit,
			settled_anc,
		));

		assert!(crate::UnsettledForcedSet::<Test>::get().is_none());
		assert!(crate::SupersededGrandpaSets::<Test>::iter_keys().next().is_none());
		assert!(crate::DiscardedGrandpaSets::<Test>::get(1).is_empty());
		assert_eq!(CurrentSetId::get(), 2);
		assert_eq!(AnchoredFinality::<Test>::get().block_number, enact_1);
		assert_eq!(AnchoredFinality::<Test>::get().set_id, 2);
		assert!(finality_advanced_this_session());
		assert_eq!(StalledSessions::<Test>::get(), 0);
		let restored_std1 = GrandpaAuthoritySets::<Test>::get(1).expect("std1 restored at 1");
		assert!(!restored_std1.is_forced);
		assert_eq!(restored_std1.end_block, Some(enact_1));
		assert_eq!(restored_std1.members.len(), 5);
		assert!(GrandpaAuthoritySets::<Test>::get(2).unwrap().is_forced);
		assert!(VotedThisSession::<Test>::contains_key(ALICE));
		assert!(VotedThisSession::<Test>::contains_key(BOB));
		assert!(VotedThisSession::<Test>::contains_key(CHARLIE));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn clamp_forced_change_median_caps_at_parent_height_so_zero_delay_set_finalizes_enact_block() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![
		(ALICE, bond * 3),
		(BOB, bond * 3),
		(CHARLIE, bond * 3),
		(DAVE, bond * 3),
	])
	.execute_with(|| {
		for who in [ALICE, BOB, CHARLIE, DAVE] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		enter_stall_after_std1(&[ALICE, BOB], &[ALICE, CHARLIE]);

		let mut queued = queue_validators(&[ALICE, BOB]);

		run_to_block(period * 3);
		assert_eq!(forced_rotate(2, &mut queued, 15, 5), 1);

		queued = queue_validators(&[ALICE, DAVE]);

		let now = period * 4;
		run_to_block(now);
		assert_eq!(Validator::clamp_forced_change_median(now - 2), now - 2);
		assert_eq!(Validator::clamp_forced_change_median(now - 1), now - 1);
		assert_eq!(Validator::clamp_forced_change_median(now), now - 1);
		assert_eq!(Validator::clamp_forced_change_median(u64::MAX), now - 1);

		let forced_id = forced_rotate(3, &mut queued, u64::MAX, 0);
		assert_eq!(forced_id, 2);
		let forced_rec = GrandpaAuthoritySets::<Test>::get(forced_id).unwrap();
		assert_eq!(forced_rec.effective_block, now - 1);
		assert_eq!(forced_rec.enact_block, now);
		assert!(crate::UnsettledForcedSet::<Test>::exists());

		run_to_block(now + 1);
		let commit_set_id = forced_id + 1;
		let (commit_at_enact, anc_at_enact) =
			build_commit(&[ALICE, DAVE], commit_set_id, now, 1);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			commit_set_id,
			1,
			commit_at_enact,
			anc_at_enact,
		));
		assert!(!crate::UnsettledForcedSet::<Test>::exists());
		assert_eq!(AnchoredFinality::<Test>::get().block_number, now);
		assert_eq!(AnchoredFinality::<Test>::get().set_id, commit_set_id);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn forced_change_median_clamp_bounds_superseded_standard_sets_at_max() {
	let bond = min_bond();
	let period = session_period();
	let w = expected_weight(bond);
	let max_sup = u64::from(MAX_SUPERSEDED_STANDARD_SETS);
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);
		run_to_block(12);
		anchor_commit(&[ALICE], 10, 1);
		assert_eq!(AnchoredFinality::<Test>::get().set_id, 0);

		let members = || vec![(ALICE, grandpa_id(ALICE), w)];
		for sid in 1..=max_sup {
			let eff = sid * period;
			run_to_block(eff);
			Validator::note_grandpa_set_change(sid - 1, sid as u32, eff, members());
			CurrentSetId::set(sid);
			MockSetIdSession::mutate(|m| {
				m.insert(sid, sid as u32);
			});
		}

		let at_cap_block = (max_sup + 1) * period;
		run_to_block(at_cap_block);
		assert_eq!(Validator::clamp_forced_change_median(10), 10);
		assert_eq!(Validator::clamp_forced_change_median(period - 1), period - 1);

		let over_cap_set = max_sup + 1;
		Validator::note_grandpa_set_change(max_sup, over_cap_set as u32, at_cap_block, members());
		CurrentSetId::set(over_cap_set);
		MockSetIdSession::mutate(|m| {
			m.insert(over_cap_set, over_cap_set as u32);
		});

		let forced_at = (max_sup + 2) * period;
		run_to_block(forced_at);
		assert_eq!(Validator::clamp_forced_change_median(10), period);
		assert_eq!(Validator::clamp_forced_change_median(period - 1), period);
		assert_eq!(Validator::clamp_forced_change_median(period), period);
		assert_eq!(Validator::clamp_forced_change_median(period + 1), period + 1);

		let mut queued = queue_validators(&[ALICE]);
		let delay = 5u64;
		let forced_id = forced_rotate(0, &mut queued, 10, delay);
		assert_eq!(forced_id, 2);
		let kept_set1 = GrandpaAuthoritySets::<Test>::get(1).expect("set 1 preserved");
		assert!(!kept_set1.is_forced);
		assert_eq!(kept_set1.effective_block, period);
		let forced_rec = GrandpaAuthoritySets::<Test>::get(2).expect("forced set at 2");
		assert!(forced_rec.is_forced);
		assert_eq!(forced_rec.effective_block, period);
		assert_eq!(forced_rec.enact_block, forced_at + delay);
		assert!(GrandpaAuthoritySets::<Test>::get(3).is_none());
		let win = crate::UnsettledForcedSet::<Test>::get().expect("forced window open");
		assert_eq!(win.first_forced_set_id, 2);
		assert_eq!(win.superseded_count, MAX_SUPERSEDED_STANDARD_SETS);
		assert_eq!(
			crate::SupersededGrandpaSets::<Test>::iter().count(),
			MAX_SUPERSEDED_STANDARD_SETS as usize,
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn old_set_commit_below_forced_enact_does_not_advance_anchored_set_without_window() {
	let bond = min_bond();
	let period = session_period();
	let interval = anchor_interval();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);
		let mut queued = vec![ALICE, BOB];

		run_to_block(12);
		anchor_commit(&[ALICE, BOB], 10, 1);
		assert_eq!(AnchoredFinality::<Test>::get().set_id, 0);

		run_to_block(period);
		rotate_session(0, &mut queued);
		assert_eq!(CurrentSetId::get(), 0);

		run_to_block(period * 2);
		let effective_median = 10 + interval;
		let delay = 15u64;
		let enact_block = period * 2 + delay;
		let forced_id = forced_rotate(1, &mut queued, effective_median, delay);
		assert_eq!(forced_id, 1);
		assert!(crate::UnsettledForcedSet::<Test>::get().is_none());
		assert_eq!(GrandpaAuthoritySets::<Test>::get(0).unwrap().end_block, Some(enact_block));
		let forced_rec = GrandpaAuthoritySets::<Test>::get(1).unwrap();
		assert!(forced_rec.is_forced);
		assert_eq!(forced_rec.effective_block, effective_median);
		assert_eq!(forced_rec.enact_block, enact_block);

		run_to_block(enact_block + 2);
		assert!(!HasPendingGrandpaChange::get());
		assert_eq!(Validator::active_grandpa_set_id(), 1);
		assert!(!Validator::has_unanchored_set_transition(0, effective_median));

		let (first_old_commit, first_old_anc) =
			build_commit(&[ALICE, BOB], 0, effective_median, 2);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			0,
			2,
			first_old_commit,
			first_old_anc,
		));
		assert_eq!(
			AnchoredFinality::<Test>::get(),
			AnchoredFinalityState {
				block_number: effective_median,
				block_hash: block_hash_for(effective_median),
				set_id: 0,
				round: 2,
			},
		);

		let second_old_target = effective_median + interval;
		assert!(second_old_target < enact_block);
		let (second_old_commit, second_old_anc) =
			build_commit(&[ALICE, BOB], 0, second_old_target, 3);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			0,
			3,
			second_old_commit,
			second_old_anc,
		));
		assert_eq!(
			AnchoredFinality::<Test>::get(),
			AnchoredFinalityState {
				block_number: second_old_target,
				block_hash: block_hash_for(second_old_target),
				set_id: 0,
				round: 3,
			},
		);

		let (forced_commit, forced_anc) = build_commit(&[ALICE, BOB], 1, enact_block, 1);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			1,
			1,
			forced_commit,
			forced_anc,
		));
		assert_eq!(
			AnchoredFinality::<Test>::get(),
			AnchoredFinalityState {
				block_number: enact_block,
				block_hash: block_hash_for(enact_block),
				set_id: 1,
				round: 1,
			},
		);
		assert_ok!(Validator::do_try_state());
	});
}

pub(super) fn with_departing_standard_owner(test: impl FnOnce(&mut Vec<AccountId>, u64)) {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2), (TREASURY, existential_deposit())])
	.execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		let mut queued = vec![ALICE];
		for index in 0..2 {
			run_to_block(period * (u64::from(index) + 1));
			anchor_commit(&[ALICE], System::block_number() - anchor_interval(), u64::from(index) + 1);
			rotate_session(index, &mut queued);
		}
		assert_eq!(CurrentSetId::get(), 1);
		assert!(Validator::is_in_active_grandpa_set(&BOB));
		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(BOB)));
		run_to_block(period * 3);
		rotate_session(2, &mut queued);
		assert_eq!(queued, [ALICE]);
		assert_eq!(StalledSessions::<Test>::get(), 1);
		run_to_block(period * 4);
		assert_ok!(Validator::do_try_state());
		test(&mut queued, last_anchored_block());
	});
}

#[test]
fn forced_recovery_past_the_live_limit_archives_the_outgoing_set_without_losing_reports() {
	use crate::{
		DiscardedGrandpaSets, SupersededGrandpaSets, UnsettledForcedSet, MAX_UNSETTLED_FORCED_SETS,
	};

	with_departing_standard_owner(|queued, median| {
		let outgoing = GrandpaAuthoritySets::<Test>::get(1).unwrap();
		let last_session = CurrentSession::get();
		let proof = Validator::prove_equivocation_for_set(1, &grandpa_id(BOB)).unwrap();
		assert_eq!(MAX_UNSETTLED_FORCED_SETS, 9);
		assert_eq!(forced_rotate(CurrentSession::get(), queued, median, 0), 1);
		let forced_proof = Validator::prove_equivocation_for_set(2, &grandpa_id(ALICE)).unwrap();
		for count in 1..=MAX_UNSETTLED_FORCED_SETS {
			assert_eq!(CurrentSetId::get(), SetId::from(count));
			let window = UnsettledForcedSet::<Test>::get().expect("window remains open through the limit");
			assert_eq!((window.first_forced_set_id, window.superseded_count), (1, 1));
			assert_eq!(SupersededGrandpaSets::<Test>::get(0).unwrap().record, outgoing);
			assert!(DiscardedGrandpaSets::<Test>::get(1).is_empty());
			assert_ok!(Validator::do_try_state());
			if count < MAX_UNSETTLED_FORCED_SETS {
				run_to_block(System::block_number() + session_period());
				forced_rotate(CurrentSession::get(), queued, median, 0);
			}
		}

		let oldest = GrandpaAuthoritySets::<Test>::get(1).unwrap();
		let forced_last = MockSetIdSession::get()[&1];
		run_to_block(System::block_number() + session_period());
		let next = forced_rotate(CurrentSession::get(), queued, median, 0);
		assert_eq!(next, SetId::from(MAX_UNSETTLED_FORCED_SETS) + 1);
		assert!(GrandpaAuthoritySets::<Test>::get(next).unwrap().is_forced);
		let window = UnsettledForcedSet::<Test>::get().unwrap();
		assert_eq!(window.first_forced_set_id, 2);
		assert_eq!((window.superseded_count, window.max_offset), (0, 1));
		assert!(SupersededGrandpaSets::<Test>::iter_keys().next().is_none());
		assert!(!GrandpaAuthoritySets::<Test>::contains_key(1));
		assert!(!MockSetIdSession::get().contains_key(&1));
		let archived = DiscardedGrandpaSets::<Test>::get(1);
		assert_eq!(archived.len(), 2);
		assert_eq!(archived[0].record, outgoing);
		assert_eq!(archived[0].last_session, last_session);
		assert_eq!(archived[1].record, oldest);
		assert_eq!(archived[1].last_session, forced_last);
		assert_eq!(DiscardedGrandpaSets::<Test>::get(2).as_slice(), &archived[1..]);
		assert_ok!(Validator::do_try_state());

		let before = Balances::free_balance(TREASURY);
		assert_ok!(Validator::process_equivocation_evidence(
			super::grandpa_equivocation::signed_equivocation_for_set(BOB, BOB, 1),
			&proof,
			|_, _, _| panic!("the archived record identifies Bob"),
		));
		assert_eq!(Balances::free_balance(TREASURY), before + min_bond());
		assert!(!ValidatorBonds::<Test>::contains_key(BOB));
		assert!(Validator::is_equivocated_authority(&grandpa_id(BOB)));
		assert_ok!(Validator::process_equivocation_evidence(
			super::grandpa_equivocation::signed_equivocation_for_set(ALICE, ALICE, 2),
			&forced_proof,
			|_, _, _| panic!("the rolled-over forced set identifies Alice"),
		));
		assert_eq!(Balances::free_balance(TREASURY), before + 2 * min_bond());
		let bond = ValidatorBonds::<Test>::get(ALICE).unwrap();
		assert_eq!((bond.amount, bond.status), (0, ValidatorStatus::Kicked));
		assert!(Validator::is_equivocated_authority(&grandpa_id(ALICE)));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn forced_window_rollover_preserves_the_client_offset_until_a_commit_anchors_it() {
	with_departing_standard_owner(|queued, median| {
		let changes = crate::MAX_UNSETTLED_FORCED_SETS + 1;
		assert_eq!(changes, 10);
		for count in 1..=changes {
			assert_eq!(forced_rotate(CurrentSession::get(), queued, median, 0), SetId::from(count));
			if count < changes {
				run_to_block(System::block_number() + session_period());
			}
		}
		// The client finalized the outgoing standard change before the first forced change.
		let client_id = SetId::from(changes) + 1;
		assert_eq!(Validator::max_active_grandpa_set_id(), client_id);
		let live: Vec<_> = (2..=CurrentSetId::get())
			.map(|id| {
				let record = GrandpaAuthoritySets::<Test>::get(id).unwrap();
				(id, record, MockSetIdSession::get()[&id])
			})
			.collect();
		assert_ok!(Validator::do_try_state());

		let target = System::block_number();
		run_to_block(target + 1);
		let (commit, ancestry) = build_commit(&[ALICE], client_id, target, 1);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			client_id,
			1,
			commit,
			ancestry,
		));
		assert_eq!(CurrentSetId::get(), 11);
		let anchor = AnchoredFinality::<Test>::get();
		assert_eq!((anchor.set_id, anchor.block_number), (11, target));
		assert_eq!(anchor.block_hash, block_hash_for(target));
		assert!(!Validator::has_unsettled_forced_set());
		assert!(!GrandpaAuthoritySets::<Test>::contains_key(2));
		assert!(!MockSetIdSession::get().contains_key(&2));
		for (id, record, session) in live {
			assert_eq!(GrandpaAuthoritySets::<Test>::get(id + 1), Some(record));
			assert_eq!(MockSetIdSession::get()[&(id + 1)], session);
		}
		assert_ok!(Validator::do_try_state());
	});
}
