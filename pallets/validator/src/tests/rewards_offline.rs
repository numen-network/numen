use super::*;

#[test]
fn rewards_use_session_start_paid_weight_despite_a_top_up() {
	let bond = min_bond();
	let ed = existential_deposit();
	let period = session_period();
	let pot_with_dust = 10_003u128;
	new_test_ext(vec![
		(ALICE, bond * 5),
		(BOB, bond * 5),
		(CHARLIE, bond),
		(REWARD_POT, pot_with_dust + ed),
		(TREASURY, ed),
	])
	.execute_with(|| {
		GenesisConfig::<Test> {
			initial_validators: vec![CHARLIE], // paid weight 0
			..Default::default()
		}
		.build();
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond)); // 25%
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond * 3)); // 75%
		seat_initial_validators(&[ALICE, BOB, CHARLIE]);

		// Mid-session top-up by ALICE must NOT inflate her share for the current session.
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond * 2));

		satisfy_state_challenges(&[ALICE, BOB, CHARLIE]);
		run_to_block(period - 1);
		anchor_commit(&[ALICE, BOB, CHARLIE], period - 2, 1);

		let alice_before = Balances::free_balance(ALICE);
		let bob_before = Balances::free_balance(BOB);
		let charlie_before = Balances::free_balance(CHARLIE);
		let treasury_before = Balances::free_balance(TREASURY);

		let mut queued = vec![ALICE, BOB, CHARLIE];
		let deposits_before = TreasuryDepositCount::get();
		System::reset_events();
		run_to_block(period);
		rotate_session(0, &mut queued);

		assert_eq!(Balances::free_balance(ALICE), alice_before + 2_500);
		assert_eq!(Balances::free_balance(BOB), bob_before + 7_502);
		assert_eq!(Balances::free_balance(CHARLIE), charlie_before);
		assert_eq!(Balances::free_balance(TREASURY), treasury_before + 1);
		assert_eq!(Balances::free_balance(REWARD_POT), ed);
		assert_eq!(TreasuryDepositCount::get(), deposits_before + 1);
		System::assert_has_event(
			Event::UnallocatedRewardsToTreasury {
				session_index: 0,
				amount: 1,
			}
			.into(),
		);
		System::assert_has_event(
			Event::SessionRewardsDistributed {
				session_index: 0,
				total_paid: 10_002,
				to_treasury: 1,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn unqualified_paid_weight_goes_to_the_treasury() {
	let bond = min_bond();
	let ed = existential_deposit();
	let period = session_period();
	new_test_ext(vec![
		(ALICE, bond * 2),
		(BOB, bond * 2),
		(REWARD_POT, ed + 10_000),
		(TREASURY, ed),
	])
	.execute_with(|| {
		for who in [ALICE, BOB] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		seat_initial_validators(&[ALICE, BOB]);
		let mut queued = vec![ALICE, BOB];
		let deposits_before = TreasuryDepositCount::get();
		satisfy_state_challenges(&[ALICE]);
		run_to_block(period);
		anchor_commit(&[ALICE, BOB], period - 1, 1);
		let alice_before = Balances::free_balance(ALICE);
		let bob_before = Balances::free_balance(BOB);
		let treasury_before = Balances::free_balance(TREASURY);
		System::reset_events();
		rotate_session(0, &mut queued);

		assert_eq!(Balances::free_balance(ALICE), alice_before + 5_000);
		assert_eq!(Balances::free_balance(BOB), bob_before);
		assert_eq!(Balances::free_balance(TREASURY), treasury_before + 5_000);
		assert_eq!(Balances::free_balance(REWARD_POT), ed);
		assert_eq!(TreasuryDepositCount::get(), deposits_before + 1);
		System::assert_has_event(
			Event::UnallocatedRewardsToTreasury {
				session_index: 0,
				amount: 5_000,
			}
			.into(),
		);
		System::assert_has_event(
			Event::SessionRewardsDistributed {
				session_index: 0,
				total_paid: 5_000,
				to_treasury: 5_000,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn stalled_session_routes_the_entire_pot_away_from_a_qualified_paid_voter() {
	let bond = min_bond();
	let ed = existential_deposit();
	let period = session_period();
	let pot_even = 10_000;
	new_test_ext(vec![
		(ALICE, bond * 2),
		(REWARD_POT, ed + pot_even),
		(TREASURY, ed),
	])
	.execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);
		let mut queued = vec![ALICE];
		let deposits_before = TreasuryDepositCount::get();
		satisfy_state_challenges(&[ALICE]);
		let target_number = System::block_number() - 1;
		let target_hash = block_hash_for(target_number);
		assert_ok!(Validator::submit_grandpa_vote(
			RuntimeOrigin::none(),
			GrandpaVoteInput {
				set_id: 0,
				round: 1,
				target_number,
				target_hash
			},
			sign_precommit(ALICE, 1, 0, target_hash, target_number),
			grandpa_id(ALICE),
		));
		assert!(VotedThisSession::<Test>::contains_key(ALICE));
		assert_eq!(
			SessionValidators::<Test>::get(ALICE).unwrap().paid_weight,
			expected_weight(bond)
		);
		assert!(!finality_advanced_this_session());
		let alice_before = Balances::free_balance(ALICE);
		let treasury_before = Balances::free_balance(TREASURY);
		run_to_block(period);
		System::reset_events();
		rotate_session(0, &mut queued);

		assert_eq!(Balances::free_balance(ALICE), alice_before);
		assert_eq!(Balances::free_balance(TREASURY), treasury_before + pot_even);
		assert_eq!(Balances::free_balance(REWARD_POT), ed);
		assert_eq!(TreasuryDepositCount::get(), deposits_before + 1);
		System::assert_has_event(
			Event::UnallocatedRewardsToTreasury {
				session_index: 0,
				amount: pot_even,
			}
			.into(),
		);
		assert!(!System::events().iter().any(|r| matches!(
			r.event,
			RuntimeEvent::Validator(Event::SessionRewardsDistributed {
				session_index: 0,
				..
			})
		)));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn offline_single_offender_counts_by_one_resets_on_recovery_and_kicks_at_threshold() {
	let bond = min_bond();
	let period = session_period();
	let threshold = offline_threshold();
	let cooldown = cooldown_period();
	let all = [ALICE, BOB, CHARLIE, DAVE, EVE];
	let balances: Vec<_> = all.iter().map(|&a| (a, bond * 2)).collect();

	new_test_ext(balances).execute_with(|| {
		for &acc in &all {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(acc), bond));
		}
		seat_initial_validators(&all);
		let mut queued = all.to_vec();

		satisfy_state_challenges(&[ALICE, BOB, CHARLIE, DAVE]);
		run_to_block(period);
		anchor_commit(&[ALICE, BOB, CHARLIE, DAVE], period - 4, 1);
		rotate_session(0, &mut queued);
		assert_eq!(OfflineSessionCount::<Test>::get(EVE), 1);

		satisfy_state_challenges(&all);
		run_to_block(period * 2);
		anchor_commit(&all, period * 2 - 4, 2);
		rotate_session(1, &mut queued);
		assert_eq!(OfflineSessionCount::<Test>::get(EVE), 0);

		for offset in 0..(threshold - 1) {
			let s = 2 + offset;
			let end = u64::from(s + 1) * period;
			satisfy_state_challenges(&[ALICE, BOB, CHARLIE, DAVE]);
			run_to_block(end);
			anchor_commit(&[ALICE, BOB, CHARLIE, DAVE], end - 4, u64::from(s) + 1);
			rotate_session(s, &mut queued);
		}
		assert_eq!(OfflineSessionCount::<Test>::get(EVE), threshold - 1);
		assert_eq!(ValidatorBonds::<Test>::get(EVE).unwrap().status, ValidatorStatus::Active);

		let kick_s = 2 + threshold - 1;
		let kick_end = u64::from(kick_s + 1) * period;
		satisfy_state_challenges(&[ALICE, BOB, CHARLIE, DAVE]);
		run_to_block(kick_end);
		anchor_commit(&[ALICE, BOB, CHARLIE, DAVE], kick_end - 4, u64::from(kick_s) + 1);
		System::reset_events();
		rotate_session(kick_s, &mut queued);
		assert_eq!(ValidatorBonds::<Test>::get(EVE).unwrap().status, ValidatorStatus::Kicked);
		assert_eq!(ValidatorBonds::<Test>::get(EVE).unwrap().amount, bond);
		assert_eq!(OfflineSessionCount::<Test>::get(EVE), 0);
		assert_eq!(RejoinCooldown::<Test>::get(EVE), Some(kick_end + cooldown));
		System::assert_has_event(
			Event::ValidatorKicked {
				who: EVE,
				reason: KickReason::Offline,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn offline_mass_unqualified_and_correlated_acceleration_behave_at_boundaries() {
	let bond = min_bond();
	let w = expected_weight(bond);
	let period = session_period();
	let threshold = offline_threshold();
	let corr_kicks = threshold.div_ceil(2);
	let cooldown = cooldown_period();
	let all = [ALICE, BOB, CHARLIE, DAVE, EVE, FERDIE];
	let balances: Vec<_> = all.iter().map(|&a| (a, bond * 10)).collect();

	new_test_ext(balances).execute_with(|| {
		for &acc in &all {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(acc), bond));
		}
		seat_initial_validators(&all);
		let mut queued = all.to_vec();

		// Exact 1/3 unqualified weight (2/6) trips the mass-unqualified breaker with active_count = 6 > 4.
		satisfy_state_challenges(&[ALICE, BOB, CHARLIE, DAVE]);
		run_to_block(period);
		anchor_commit(&[ALICE, BOB, CHARLIE, DAVE, EVE], period - 4, 1);
		System::reset_events();
		rotate_session(0, &mut queued);
		assert_eq!(OfflineSessionCount::<Test>::get(EVE), 0);
		assert_eq!(OfflineSessionCount::<Test>::get(FERDIE), 0);
		System::assert_has_event(
			Event::OfflineKickCircuitBreakerTriggered {
				session_index: 0,
				unqualified_weight: w * 2,
				total_weight: w * 6,
				active_count: 6,
			}
			.into(),
		);

		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond * 3));
		satisfy_state_challenges(&all);
		run_to_block(period * 2);
		anchor_commit(&all, period * 2 - 4, 2);
		rotate_session(1, &mut queued);

		for offset in 0..(corr_kicks - 1) {
			let s = 2 + offset;
			let end = u64::from(s + 1) * period;
			satisfy_state_challenges(&[ALICE, BOB, CHARLIE, DAVE]);
			run_to_block(end);
			anchor_commit(&[ALICE, BOB, CHARLIE, DAVE], end - 4, u64::from(s) + 2);
			rotate_session(s, &mut queued);
		}
		assert_eq!(OfflineSessionCount::<Test>::get(EVE), (corr_kicks - 1) * 2);
		assert_eq!(OfflineSessionCount::<Test>::get(FERDIE), (corr_kicks - 1) * 2);
		assert_eq!(ValidatorBonds::<Test>::get(EVE).unwrap().status, ValidatorStatus::Active);

		let kick_s = 2 + corr_kicks - 1;
		let kick_end = u64::from(kick_s + 1) * period;
		satisfy_state_challenges(&[ALICE, BOB, CHARLIE, DAVE]);
		run_to_block(kick_end);
		anchor_commit(&[ALICE, BOB, CHARLIE, DAVE], kick_end - 4, u64::from(kick_s) + 2);
		System::reset_events();
		rotate_session(kick_s, &mut queued);
		for who in [EVE, FERDIE] {
			assert_eq!(ValidatorBonds::<Test>::get(who).unwrap().status, ValidatorStatus::Kicked);
			assert_eq!(ValidatorBonds::<Test>::get(who).unwrap().amount, bond);
			assert_eq!(RejoinCooldown::<Test>::get(who), Some(kick_end + cooldown));
			System::assert_has_event(
				Event::ValidatorKicked {
					who,
					reason: KickReason::Offline,
				}
				.into(),
			);
		}
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn offline_24h_entry_breaker_blocks_counting_above_min_active_floor() {
	let bond = min_bond();
	let w = expected_weight(bond);
	let period = session_period();
	let threshold = offline_threshold();
	let corr_kicks = threshold.div_ceil(2);
	let kick_window = offline_kick_window();
	let all = [ALICE, BOB, CHARLIE, DAVE, EVE, FERDIE, HEIDI, GRACE];
	let balances: Vec<_> = all.iter().map(|&a| (a, bond * 10)).collect();

	new_test_ext(balances).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond * 2));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond * 3));
		for &acc in &all[2..] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(acc), bond));
		}
		seat_initial_validators(&all);
		let mut queued = all.to_vec();

		let online_initial = [ALICE, BOB, CHARLIE, DAVE, EVE, FERDIE];
		for s in 0..corr_kicks {
			let end = u64::from(s + 1) * period;
			satisfy_state_challenges(&online_initial);
			run_to_block(end);
			anchor_commit(&online_initial, end - 4, u64::from(s) + 1);
			rotate_session(s, &mut queued);
		}
		let kick_block = System::block_number();
		assert_eq!(ValidatorBonds::<Test>::get(HEIDI).unwrap().status, ValidatorStatus::Kicked);
		assert_eq!(ValidatorBonds::<Test>::get(GRACE).unwrap().status, ValidatorStatus::Kicked);

		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(BOB)));
		let drain_s1 = corr_kicks;
		satisfy_state_challenges(&online_initial);
		run_to_block(u64::from(drain_s1 + 1) * period);
		anchor_commit(&online_initial, u64::from(drain_s1 + 1) * period - 4, u64::from(drain_s1) + 1);
		rotate_session(drain_s1, &mut queued);

		let drain_s2 = corr_kicks + 1;
		let survivors = [ALICE, CHARLIE, DAVE, EVE, FERDIE];
		satisfy_state_challenges(&survivors);
		run_to_block(u64::from(drain_s2 + 1) * period);
		anchor_commit(&online_initial, u64::from(drain_s2 + 1) * period - 4, u64::from(drain_s2) + 1);
		rotate_session(drain_s2, &mut queued);

		// FERDIE is 1/6 (< 1/3) with active_count = 5 (> min_active), so only the 24h entry breaker fires.
		let window_sessions = (kick_window / period) as u32;
		let last_blocked_s = corr_kicks + window_sessions - 1;
		let four_online = [ALICE, CHARLIE, DAVE, EVE];
		for s in (drain_s2 + 1)..=last_blocked_s {
			let end = u64::from(s + 1) * period;
			satisfy_state_challenges(&four_online);
			run_to_block(end);
			anchor_commit(&four_online, end - 4, u64::from(s) + 1);
			System::reset_events();
			rotate_session(s, &mut queued);
			assert!(end - kick_block <= kick_window);
			assert_eq!(OfflineSessionCount::<Test>::get(FERDIE), 0);
			System::assert_has_event(
				Event::OfflineKickCircuitBreakerTriggered {
					session_index: s,
					unqualified_weight: w,
					total_weight: w * 6,
					active_count: 5,
				}
				.into(),
			);
		}
		assert_eq!(System::block_number(), kick_block + kick_window);

		let clear_s = last_blocked_s + 1;
		let end = u64::from(clear_s + 1) * period;
		assert!(end - kick_block > kick_window);
		satisfy_state_challenges(&four_online);
		run_to_block(end);
		anchor_commit(&four_online, end - 4, u64::from(clear_s) + 1);
		rotate_session(clear_s, &mut queued);
		assert!(RecentOfflineKickWeights::<Test>::get().is_empty());
		assert_eq!(OfflineSessionCount::<Test>::get(FERDIE), 1);
		assert_eq!(count_breaker_events(clear_s), 0);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn offline_min_active_floor_blocks_counting_with_empty_kick_history() {
	let bond = min_bond();
	let w = expected_weight(bond);
	let period = session_period();
	let all = [ALICE, BOB, CHARLIE, DAVE];
	let min_active = min_active_for_offline_kick();
	assert_eq!(all.len() as u32, min_active);
	let balances: Vec<_> = all.iter().map(|&a| (a, bond * 2)).collect();

	new_test_ext(balances).execute_with(|| {
		for &acc in &all {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(acc), bond));
		}
		seat_initial_validators(&all);
		let mut queued = all.to_vec();

		satisfy_state_challenges(&[ALICE, BOB, CHARLIE]);
		run_to_block(period);
		anchor_commit(&[ALICE, BOB, CHARLIE], period - 4, 1);
		System::reset_events();
		rotate_session(0, &mut queued);
		assert!(RecentOfflineKickWeights::<Test>::get().is_empty());
		assert_eq!(OfflineSessionCount::<Test>::get(DAVE), 0);
		System::assert_has_event(
			Event::OfflineKickCircuitBreakerTriggered {
				session_index: 0,
				unqualified_weight: w,
				total_weight: w * u64::from(min_active),
				active_count: min_active,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn offline_24h_breaker_persists_whale_count_and_continues_to_kick_smaller_offender() {
	let bond = min_bond();
	let period = session_period();
	let threshold = offline_threshold();
	let corr_kicks = threshold.div_ceil(2);
	let all = [ALICE, BOB, CHARLIE, DAVE, EVE, FERDIE];
	let balances: Vec<_> = all.iter().map(|&a| (a, bond * 10)).collect();

	new_test_ext(balances).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond * 4));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond * 4));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(CHARLIE), bond * 4));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(DAVE), bond * 2));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(EVE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(FERDIE), bond));
		seat_initial_validators(&all);
		let mut queued = all.to_vec();

		for s in 0..corr_kicks {
			let end = u64::from(s + 1) * period - 1;
			satisfy_state_challenges(&[BOB, CHARLIE, DAVE, EVE]);
			run_to_block(end);
			anchor_commit(&[BOB, CHARLIE, DAVE, EVE], end - 4, u64::from(s) + 1);
			System::reset_events();
			rotate_session(s, &mut queued);
		}

		assert_eq!(ValidatorBonds::<Test>::get(ALICE).unwrap().status, ValidatorStatus::Active);
		assert_eq!(OfflineSessionCount::<Test>::get(ALICE), threshold);
		assert_eq!(ValidatorBonds::<Test>::get(FERDIE).unwrap().status, ValidatorStatus::Kicked);
		assert_eq!(count_breaker_events(corr_kicks - 1), 1);
		System::assert_has_event(
			Event::ValidatorKicked {
				who: FERDIE,
				reason: KickReason::Offline,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn offline_kicks_in_same_block_aggregate_into_one_history_record() {
	let bond = min_bond();
	let ed = existential_deposit();
	let threshold = offline_threshold();
	let period = session_period();
	let all = [ALICE, BOB, CHARLIE, DAVE, EVE, FERDIE, GRACE];
	new_test_ext(vec![
		(ALICE, bond * 30),
		(BOB, bond * 2),
		(CHARLIE, bond * 2),
		(DAVE, bond * 2),
		(EVE, bond * 2),
		(FERDIE, bond * 2),
		(GRACE, bond * 2),
		(REWARD_POT, ed),
		(TREASURY, ed),
	])
	.execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond * 20));
		for &who in &all[1..] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		seat_initial_validators(&all);
		let mut queued = all.to_vec();
		OfflineSessionCount::<Test>::insert(BOB, threshold - 1);
		OfflineSessionCount::<Test>::insert(CHARLIE, threshold - 1);

		let healthy = [ALICE, DAVE, EVE, FERDIE, GRACE];
		satisfy_state_challenges(&healthy);
		let t = System::block_number() - 1;
		anchor_commit(&healthy, t, 1);
		run_to_block(period);
		rotate_session(0, &mut queued);

		let history = RecentOfflineKickWeights::<Test>::get();
		assert_eq!(history.len(), 1);
		assert_eq!(history[0].block, period);
		assert_eq!(history[0].weight, expected_weight(bond) * 2);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn stalled_session_freezes_offline_counting_and_preserves_existing_counts() {
	let bond = min_bond();
	let period = session_period();
	let min_active = min_active_for_offline_kick();
	let all = [ALICE, BOB, CHARLIE, DAVE, EVE];
	assert_eq!(all.len() as u32, min_active + 1);
	let balances: Vec<_> = all.iter().map(|&a| (a, bond * 2)).collect();
	new_test_ext(balances).execute_with(|| {
		for &who in &all {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		seat_initial_validators(&all);
		OfflineSessionCount::<Test>::insert(DAVE, 1);
		OfflineSessionCount::<Test>::insert(EVE, 1);

		let qualified = [ALICE, BOB, CHARLIE, DAVE];
		satisfy_state_challenges(&qualified);
		run_to_block(period);
		let vote_target = period - 2;
		let vote_hash = block_hash_for(vote_target);
		for &who in &qualified {
			assert_ok!(Validator::submit_grandpa_vote(
				RuntimeOrigin::none(),
				GrandpaVoteInput {
					set_id: 0,
					round: 1,
					target_hash: vote_hash,
					target_number: vote_target,
				},
				sign_precommit(who, 1, 0, vote_hash, vote_target),
				grandpa_id(who),
			));
		}

		let mut queued = all.to_vec();
		System::reset_events();
		rotate_session(0, &mut queued);

		assert_eq!(StalledSessions::<Test>::get(), 1);
		assert_eq!(OfflineSessionCount::<Test>::get(DAVE), 1);
		assert_eq!(OfflineSessionCount::<Test>::get(EVE), 1);
		assert!(!System::events().iter().any(|rec| matches!(
			rec.event,
			RuntimeEvent::Validator(
				Event::OfflineKickCircuitBreakerTriggered { .. } | Event::ValidatorKicked { .. }
			)
		)));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn rejoining_resets_offline_count_and_stalled_departed_slash_clears_tombstone() {
	let bond = min_bond();
	let period = session_period();
	let cooldown = cooldown_period();
	let ed = existential_deposit();
	let all = [ALICE, BOB, CHARLIE, DAVE, EVE, FERDIE];
	let mut balances: Vec<_> = all.iter().map(|&a| (a, bond * 4)).collect();
	balances.push((TREASURY, ed));
	new_test_ext(balances).execute_with(|| {
		for &who in &all {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		seat_initial_validators(&all);
		let mut queued = all.to_vec();

		// Session 0 advances finality while EVE misses quality so EVE legitimately records count 1.
		satisfy_state_challenges(&[ALICE, BOB, CHARLIE, DAVE, FERDIE]);
		run_to_block(period);
		anchor_commit(&[ALICE, BOB, CHARLIE, DAVE, FERDIE], period - 2, 1);
		rotate_session(0, &mut queued);
		assert_eq!(OfflineSessionCount::<Test>::get(EVE), 1);

		// EVE requests exit while keeping its offline count, departs, and later rejoins clearing the count.
		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(EVE)));
		satisfy_state_challenges(&[ALICE, BOB, CHARLIE, DAVE, FERDIE]);
		run_to_block(period * 2);
		anchor_commit(&[ALICE, BOB, CHARLIE, DAVE, FERDIE], period * 2 - 2, 2);
		rotate_session(1, &mut queued);

		// Session 2 keeps 5 active validators while BOB omits state challenges to accumulate offline count 1.
		satisfy_state_challenges(&[ALICE, CHARLIE, DAVE, FERDIE]);
		run_to_block(period * 3);
		anchor_commit(&[ALICE, BOB, CHARLIE, DAVE, FERDIE], period * 3 - 2, 3);
		rotate_session(2, &mut queued);
		assert!(ValidatorBonds::<Test>::get(EVE).unwrap().unlock_block.is_some());
		assert_eq!(OfflineSessionCount::<Test>::get(EVE), 1);
		assert_eq!(OfflineSessionCount::<Test>::get(BOB), 1);
		let eve_deadline = RejoinCooldown::<Test>::get(EVE).unwrap();
		if System::block_number() <= eve_deadline {
			run_to_block(eve_deadline + 1);
		}
		assert_ok!(Validator::lock(RuntimeOrigin::signed(EVE), 0));
		assert_eq!(OfflineSessionCount::<Test>::get(EVE), 0);

		// BOB exits voluntarily while GRANDPA stalls across two session rotations.
		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(BOB)));
		run_to_block(period * 4);
		rotate_session(3, &mut queued);
		run_to_block(period * 5);
		rotate_session(4, &mut queued);
		assert!(!SittingValidators::get().contains(&BOB));
		assert!(Validator::is_in_active_grandpa_set(&BOB));
		assert_eq!(ValidatorBonds::<Test>::get(BOB).unwrap().unlock_block, None);
		assert_eq!(OfflineSessionCount::<Test>::get(BOB), 1);

		// Slashing BOB while still in the stalled GRANDPA set retains a zero-bond Kicked tombstone
		// and clears BOB's accumulated offline count.
		assert_ok!(Validator::force_slash_and_kick(
			RuntimeOrigin::root(),
			BoundedVec::try_from(vec![BOB]).unwrap(),
		));
		assert_eq!(OfflineSessionCount::<Test>::get(BOB), 0);
		assert_eq!(
			ValidatorBonds::<Test>::get(BOB),
			Some(BondInfo {
				amount: 0,
				unlock_block: None,
				status: ValidatorStatus::Kicked,
			}),
		);

		let commit_target = period * 5;
		run_to_block(commit_target + 1);
		anchor_commit(&[ALICE, BOB, CHARLIE, DAVE, FERDIE], commit_target, 4);
		run_to_block(period * 6);
		rotate_session(5, &mut queued);
		assert!(!Validator::is_in_active_grandpa_set(&BOB));
		assert!(ValidatorBonds::<Test>::get(BOB).is_none());

		run_to_block(period * 6 + cooldown + 1);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		assert_eq!(OfflineSessionCount::<Test>::get(BOB), 0);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn offline_24h_circuit_breaker_uses_unified_cohort_denominator_across_sessions() {
	let bond = min_bond();
	let period = session_period();
	let threshold = offline_threshold();
	let all = [ALICE, BOB, CHARLIE, DAVE, EVE, FERDIE, GRACE];
	let balances: Vec<_> = all.iter().map(|&a| (a, bond * 5)).collect();

	new_test_ext(balances).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond * 3));
		for &who in &all[1..] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		seat_initial_validators(&all);
		let mut queued = all.to_vec();

		OfflineSessionCount::<Test>::insert(GRACE, threshold - 1);
		satisfy_state_challenges(&all[..6]);
		run_to_block(period);
		anchor_commit(&all[..6], period - 2, 1);
		rotate_session(0, &mut queued);
		assert_eq!(ValidatorBonds::<Test>::get(GRACE).unwrap().status, ValidatorStatus::Kicked);

		satisfy_state_challenges(&all[..6]);
		run_to_block(period * 2);
		anchor_commit(&all[..6], period * 2 - 2, 2);
		rotate_session(1, &mut queued);

		OfflineSessionCount::<Test>::insert(EVE, threshold - 1);
		OfflineSessionCount::<Test>::insert(FERDIE, threshold - 1);
		satisfy_state_challenges(&all[..4]);
		run_to_block(period * 3);
		anchor_commit(&all[..4], period * 3 - 2, 3);
		rotate_session(2, &mut queued);

		assert_eq!(ValidatorBonds::<Test>::get(EVE).unwrap().status, ValidatorStatus::Kicked);
		assert_eq!(OfflineSessionCount::<Test>::get(EVE), 0);
		assert_eq!(ValidatorBonds::<Test>::get(FERDIE).unwrap().status, ValidatorStatus::Active);
		assert_eq!(OfflineSessionCount::<Test>::get(FERDIE), threshold);
		assert_eq!(count_breaker_events(2), 1);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn offline_kicked_paid_validator_drops_to_unit_grandpa_weight_and_exits_session_maps() {
	let bond = min_bond();
	let period = session_period();
	let threshold = offline_threshold();
	let all = [ALICE, BOB, CHARLIE, DAVE, EVE];
	new_test_ext(vec![
		(ALICE, bond * 5),
		(BOB, bond * 5),
		(CHARLIE, bond * 5),
		(DAVE, bond * 5),
		(EVE, bond * 5),
	])
	.execute_with(|| {
		for &who in &all[..4] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond * 3));
		}
		assert_ok!(Validator::lock(RuntimeOrigin::signed(EVE), bond * 2));
		seat_initial_validators(&all);
		let mut queued = all.to_vec();
		assert_eq!(Validator::grandpa_weight(&EVE), expected_weight(bond * 2));

		OfflineSessionCount::<Test>::insert(EVE, threshold - 1);
		satisfy_state_challenges(&all[..4]);
		run_to_block(period);
		anchor_commit(&all[..4], period - 2, 1);
		rotate_session(0, &mut queued);

		// EVE was kicked for offline at session 0 end and remains in SittingValidators for session 1
		// tail buffer, yet drops immediately to weight 1 and is excluded from SessionValidators & SessionGrandpaOwner.
		assert_eq!(ValidatorBonds::<Test>::get(EVE).unwrap().status, ValidatorStatus::Kicked);
		assert_eq!(ValidatorBonds::<Test>::get(EVE).unwrap().amount, bond * 2);
		assert_eq!(Validator::grandpa_weight(&EVE), 1);
		assert!(!SessionValidators::<Test>::contains_key(EVE));
		assert_eq!(SessionGrandpaOwner::<Test>::get(grandpa_id(EVE)), None);
		assert_eq!(Validator::challenge_blocks_for(&EVE), None);
		let set1 = GrandpaAuthoritySets::<Test>::get(CurrentSetId::get()).unwrap();
		let eve_member = set1
			.members
			.iter()
			.find(|m| m.owner == Some(EVE))
			.expect("tail session GRANDPA member");
		assert_eq!(eve_member.weight, 1);

		run_to_block(period + 2);
		let target_h = block_hash_for(period + 1);
		assert_noop!(
			Validator::submit_grandpa_vote(
				RuntimeOrigin::none(),
				GrandpaVoteInput {
					set_id: CurrentSetId::get(),
					round: 2,
					target_hash: target_h,
					target_number: period + 1,
				},
				sign_precommit(EVE, 2, CurrentSetId::get(), target_h, period + 1),
				grandpa_id(EVE),
			),
			Error::<Test>::UnknownAuthority
		);
		assert_ok!(Validator::do_try_state());
	});
}

fn with_offline_kicks(test: impl FnOnce(Vec<AccountId>, u64)) {
	let bond = min_bond();
	let period = session_period();
	let threshold = offline_threshold();
	let all = [ALICE, BOB, CHARLIE, DAVE, EVE, FERDIE];
	let balances: Vec<_> = all.iter().map(|&a| (a, bond * 7)).collect();

	new_test_ext(balances).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond * 5));
		for &who in &all[1..] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		seat_initial_validators(&all);
		let mut queued = all.to_vec();

		let rounds = threshold.div_ceil(2);
		for index in 0..rounds {
			let end = period * u64::from(index + 1);
			satisfy_state_challenges(&all[..4]);
			run_to_block(end);
			anchor_commit(&all[..4], end - 1, u64::from(index + 1));
			rotate_session(index, &mut queued);
			if index + 1 < rounds {
				for who in [EVE, FERDIE] {
					assert_eq!(OfflineSessionCount::<Test>::get(who), (index + 1) * 2);
				}
			}
		}
		let deadline = System::block_number() + cooldown_period();
		test(queued, deadline);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn offline_kicks_schedule_intact_bonds_only_after_rotation() {
	let bond = min_bond();
	with_offline_kicks(|mut queued, cooldown_deadline| {
		for who in [EVE, FERDIE] {
			assert_eq!(
				ValidatorBonds::<Test>::get(who),
				Some(BondInfo {
					amount: bond,
					unlock_block: None,
					status: ValidatorStatus::Kicked,
				}),
			);
			assert_eq!(RejoinCooldown::<Test>::get(who), Some(cooldown_deadline));
			assert_noop!(
				Validator::lock(RuntimeOrigin::signed(who), 0),
				Error::<Test>::AlreadyValidator
			);
			assert_eq!(
				ValidatorBonds::<Test>::get(who),
				Some(BondInfo {
					amount: bond,
					unlock_block: None,
					status: ValidatorStatus::Kicked,
				}),
			);
		}
		assert_eq!(TotalUnbondingCount::<Test>::get(), 0);
		let expected_unlock = rotate_out_kicked(&mut queued);
		assert_eq!(TotalUnbondingCount::<Test>::get(), 2);
		for who in [EVE, FERDIE] {
			assert_eq!(
				ValidatorBonds::<Test>::get(who),
				Some(BondInfo {
					amount: bond,
					unlock_block: Some(expected_unlock),
					status: ValidatorStatus::Kicked,
				}),
			);
			assert!(UnbondingAt::<Test>::contains_key(expected_unlock, who));
			System::assert_has_event(
				Event::UnbondingScheduled {
					who,
					amount: bond,
					unlock_block: expected_unlock,
				}
				.into(),
			);
		}
		assert_ok!(Validator::do_try_state());
	});
}

fn rotate_out_kicked(queued: &mut Vec<AccountId>) -> u64 {
	let end = System::block_number() + session_period();
	satisfy_state_challenges(&[ALICE, BOB, CHARLIE, DAVE]);
	run_to_block(end);
	let session = CurrentSession::get();
	anchor_commit(
		&[ALICE, BOB, CHARLIE, DAVE],
		end - 1,
		u64::from(session + 1),
	);
	rotate_session(session, queued);
	expected_unlock_block(end)
}

#[test]
fn offline_rejoin_reuses_the_bond_only_after_cooldown() {
	let bond = min_bond();
	with_offline_kicks(|mut queued, cooldown_deadline| {
		let expected_unlock = rotate_out_kicked(&mut queued);
		assert_eq!(System::block_number(), cooldown_deadline);
		let before = ValidatorBonds::<Test>::get(FERDIE);
		assert_noop!(
			Validator::lock(RuntimeOrigin::signed(FERDIE), 0),
			Error::<Test>::InCooldown
		);
		assert_eq!(ValidatorBonds::<Test>::get(FERDIE), before);
		assert!(UnbondingAt::<Test>::contains_key(expected_unlock, FERDIE));
		assert_eq!(TotalUnbondingCount::<Test>::get(), 2);
		assert!(PendingValidators::<Test>::get().is_empty());
		run_to_block(cooldown_deadline + 1);
		System::reset_events();
		assert_ok!(Validator::lock(RuntimeOrigin::signed(FERDIE), 0));
		assert_eq!(
			ValidatorBonds::<Test>::get(FERDIE),
			Some(BondInfo {
				amount: bond,
				unlock_block: None,
				status: ValidatorStatus::Active,
			}),
		);
		assert!(!UnbondingAt::<Test>::contains_key(expected_unlock, FERDIE));
		assert_eq!(TotalUnbondingCount::<Test>::get(), 1);
		assert_eq!(PendingValidators::<Test>::get().into_inner(), vec![FERDIE]);
		assert!(RejoinCooldown::<Test>::get(FERDIE).is_none());
		System::assert_last_event(
			Event::ValidatorBonded {
				who: FERDIE,
				added: 0,
				total_bond: bond,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn offline_exit_refunds_the_full_bond_after_finality() {
	let bond = min_bond();
	let period = session_period();
	with_offline_kicks(|mut queued, _| {
		let expected_unlock = rotate_out_kicked(&mut queued);
		let mut session = CurrentSession::get();
		while u64::from(session + 1) * period <= expected_unlock {
			let sitting = SittingValidators::get();
			satisfy_state_challenges(&sitting);
			let end = u64::from(session + 1) * period;
			run_to_block(end);
			anchor_commit(&sitting, end - 1, u64::from(session) + 1);
			rotate_session(session, &mut queued);
			session += 1;
		}
		assert_eq!(
			ValidatorBonds::<Test>::get(EVE).unwrap().unlock_block,
			Some(expected_unlock),
		);
		assert_eq!(TotalUnbondingCount::<Test>::get(), 2);

		let sitting = SittingValidators::get();
		satisfy_state_challenges(&sitting);
		let refund_end = u64::from(session + 1) * period;
		run_to_block(refund_end);
		let commit_target = refund_end - 1;
		anchor_commit(&sitting, commit_target, u64::from(session) + 1);

		let ferdie_before = Balances::free_balance(FERDIE);
		let eve_before = Balances::free_balance(EVE);
		let escrow_before = TotalBondedEscrow::<Test>::get();
		System::reset_events();
		rotate_session(session, &mut queued);

		assert!(ValidatorBonds::<Test>::get(EVE).is_none());
		assert_eq!(Balances::free_balance(FERDIE), ferdie_before + bond);
		assert_eq!(Balances::free_balance(EVE), eve_before + bond);
		assert_eq!(TotalBondedEscrow::<Test>::get(), escrow_before - bond * 2);
		assert_eq!(TotalUnbondingCount::<Test>::get(), 0);
		assert!(!UnbondingAt::<Test>::contains_key(expected_unlock, EVE));
		assert!(RejoinCooldown::<Test>::get(EVE).is_none());
		System::assert_has_event(
			Event::BondRefunded {
				who: EVE,
				amount: bond,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn offline_kick_loop_stops_when_remaining_active_reaches_minimum() {
	let bond = min_bond();
	let w = expected_weight(bond);
	let period = session_period();
	let threshold = offline_threshold();
	let min_active = min_active_for_offline_kick();
	let all = [ALICE, BOB, CHARLIE, DAVE, EVE];
	let balances: Vec<_> = all.iter().map(|&a| (a, bond * 7)).collect();

	new_test_ext(balances).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond * 5));
		for &who in &all[1..] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		seat_initial_validators(&all);
		let mut queued = all.to_vec();

		OfflineSessionCount::<Test>::insert(DAVE, threshold.saturating_sub(1));
		OfflineSessionCount::<Test>::insert(EVE, threshold.saturating_sub(1));
		satisfy_state_challenges(&[ALICE, BOB, CHARLIE]);
		run_to_block(period);
		anchor_commit(&[ALICE, BOB, CHARLIE], period - 4, 1);

		System::reset_events();
		rotate_session(0, &mut queued);

		assert_eq!(ValidatorBonds::<Test>::get(DAVE).unwrap().status, ValidatorStatus::Kicked);
		assert_eq!(OfflineSessionCount::<Test>::get(DAVE), 0);
		System::assert_has_event(
			Event::ValidatorKicked {
				who: DAVE,
				reason: KickReason::Offline,
			}
			.into(),
		);
		assert_eq!(ValidatorBonds::<Test>::get(EVE).unwrap().status, ValidatorStatus::Active);
		assert_eq!(OfflineSessionCount::<Test>::get(EVE), threshold);
		System::assert_has_event(
			Event::OfflineKickCircuitBreakerTriggered {
				session_index: 0,
				unqualified_weight: w * 2,
				total_weight: w * 9,
				active_count: min_active,
			}
			.into(),
		);
		assert_eq!(count_breaker_events(0), 1);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn missing_second_state_challenge_slot_disqualifies_reward_and_counts_offline() {
	let bond = min_bond();
	let ed = existential_deposit();
	let period = session_period();
	let pot = 10_000u128;
	let all = [ALICE, BOB, CHARLIE, DAVE, EVE];
	let mut balances: Vec<_> = all.iter().map(|&a| (a, bond * 2)).collect();
	balances.push((REWARD_POT, pot + ed));
	balances.push((TREASURY, ed));

	new_test_ext(balances).execute_with(|| {
		for &who in &all {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		seat_initial_validators(&all);
		let mut queued = all.to_vec();

		let mut schedule: Vec<(u64, u32, u8, AccountId)> = Vec::new();
		for &who in &all[..4] {
			let (s, b0, b1) = Validator::challenge_blocks_for(&who).unwrap();
			schedule.push((b0, s, 0, who));
			schedule.push((b1, s, 1, who));
		}
		let (eve_s, eve_b0, _) = Validator::challenge_blocks_for(&EVE).unwrap();
		schedule.push((eve_b0, eve_s, 0, EVE));
		schedule.sort_by_key(|(b, _, _, _)| *b);

		for (challenge_block, session_index, slot, who) in schedule {
			if System::block_number() <= challenge_block {
				run_to_block(challenge_block + 1);
			}
			let bh = block_hash_for(challenge_block);
			let digest = H256::repeat_byte((who as u8) ^ slot ^ 0x55);
			let sig = sign_state_proof(who, session_index, slot, challenge_block as u32, bh, digest);
			assert_ok!(Validator::submit_state_proof(
				RuntimeOrigin::none(),
				StateProofInput {
					session_index,
					slot,
					challenge_block,
					block_hash: bh,
					digest,
				},
				sig,
				grandpa_id(who),
			));
		}
		assert!(StateProofs::<Test>::contains_key(0, (0, EVE)));
		assert!(!StateProofs::<Test>::contains_key(0, (1, EVE)));

		run_to_block(period - 1);
		anchor_commit(&all, period - 4, 1);
		assert!(VotedThisSession::<Test>::contains_key(EVE));

		let alice_before = Balances::free_balance(ALICE);
		let eve_before = Balances::free_balance(EVE);
		let treasury_before = Balances::free_balance(TREASURY);
		System::reset_events();
		rotate_session(0, &mut queued);

		assert_eq!(Balances::free_balance(ALICE), alice_before + 2_000);
		assert_eq!(Balances::free_balance(EVE), eve_before);
		assert_eq!(Balances::free_balance(TREASURY), treasury_before + 2_000);
		assert_eq!(OfflineSessionCount::<Test>::get(EVE), 1);
		assert_eq!(OfflineSessionCount::<Test>::get(ALICE), 0);
		System::assert_has_event(
			Event::UnallocatedRewardsToTreasury {
				session_index: 0,
				amount: 2_000,
			}
			.into(),
		);
		System::assert_has_event(
			Event::SessionRewardsDistributed {
				session_index: 0,
				total_paid: 8_000,
				to_treasury: 2_000,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn offline_kick_loop_deduplicates_breaker_event_across_multiple_blocked_offenders() {
	let bond = min_bond();
	let w = expected_weight(bond);
	let period = session_period();
	let threshold = offline_threshold();
	let min_active = min_active_for_offline_kick();
	let all = [ALICE, BOB, CHARLIE, DAVE, EVE];
	assert_eq!(all.len() as u32, min_active + 1);
	let balances: Vec<_> = all.iter().map(|&a| (a, bond * 8)).collect();

	new_test_ext(balances).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond * 6));
		for &who in &all[1..] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		seat_initial_validators(&all);
		let mut queued = all.to_vec();

		for &offender in &[CHARLIE, DAVE, EVE] {
			OfflineSessionCount::<Test>::insert(offender, threshold - 1);
		}
		satisfy_state_challenges(&[ALICE, BOB]);
		run_to_block(period);
		anchor_commit(&[ALICE, BOB], period - 4, 1);

		System::reset_events();
		rotate_session(0, &mut queued);

		assert_eq!(ValidatorBonds::<Test>::get(CHARLIE).unwrap().status, ValidatorStatus::Kicked);
		assert_eq!(OfflineSessionCount::<Test>::get(CHARLIE), 0);
		assert_eq!(ValidatorBonds::<Test>::get(DAVE).unwrap().status, ValidatorStatus::Active);
		assert_eq!(OfflineSessionCount::<Test>::get(DAVE), threshold);
		assert_eq!(ValidatorBonds::<Test>::get(EVE).unwrap().status, ValidatorStatus::Active);
		assert_eq!(OfflineSessionCount::<Test>::get(EVE), threshold);
		assert_eq!(count_breaker_events(0), 1);
		System::assert_has_event(
			Event::OfflineKickCircuitBreakerTriggered {
				session_index: 0,
				unqualified_weight: w * 3,
				total_weight: w * 10,
				active_count: min_active,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn offline_mass_unqualified_breaker_does_not_trip_one_weight_below_one_third() {
	let bond = min_bond();
	let unit = weight_unit();
	let period = session_period();
	let all = [ALICE, BOB, CHARLIE, DAVE, EVE, FERDIE];
	let balances: Vec<_> = all.iter().map(|&a| (a, bond * 2)).collect();

	new_test_ext(balances).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond + unit));
		for &who in &all[1..] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		seat_initial_validators(&all);
		let mut queued = all.to_vec();

		let snap = CurrentSessionSnapshot::<Test>::get().unwrap();
		let unqualified_w = expected_weight(bond) * 2;
		assert_eq!(unqualified_w * 3, snap.total_effective_weight - 1);

		satisfy_state_challenges(&[ALICE, BOB, CHARLIE, DAVE]);
		run_to_block(period);
		anchor_commit(&[ALICE, BOB, CHARLIE, DAVE], period - 4, 1);
		System::reset_events();
		rotate_session(0, &mut queued);

		assert_eq!(count_breaker_events(0), 0);
		assert_eq!(OfflineSessionCount::<Test>::get(EVE), 2);
		assert_eq!(OfflineSessionCount::<Test>::get(FERDIE), 2);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn rewards_skip_empty_pot_and_route_dust_shares_to_treasury() {
	let bond = min_bond();
	let ed = existential_deposit();
	let period = session_period();
	new_test_ext(vec![
		(ALICE, bond * 2),
		(BOB, bond * 2),
		(REWARD_POT, ed),
		(TREASURY, ed),
	])
	.execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);
		let mut queued = vec![ALICE, BOB];

		satisfy_state_challenges(&[ALICE, BOB]);
		run_to_block(period);
		anchor_commit(&[ALICE, BOB], period - 2, 1);
		let alice_before = Balances::free_balance(ALICE);
		let bob_before = Balances::free_balance(BOB);
		let treasury_before = Balances::free_balance(TREASURY);
		let deposits_before = TreasuryDepositCount::get();
		System::reset_events();
		rotate_session(0, &mut queued);

		assert_eq!(Balances::free_balance(ALICE), alice_before);
		assert_eq!(Balances::free_balance(BOB), bob_before);
		assert_eq!(Balances::free_balance(TREASURY), treasury_before);
		assert_eq!(Balances::free_balance(REWARD_POT), ed);
		assert_eq!(TreasuryDepositCount::get(), deposits_before);
		assert!(!System::events().iter().any(|r| matches!(
			r.event,
			RuntimeEvent::Validator(
				Event::SessionRewardsDistributed { .. } | Event::UnallocatedRewardsToTreasury { .. }
			)
		)));

		let _ = Balances::deposit_creating(&REWARD_POT, 1);
		satisfy_state_challenges(&[ALICE, BOB]);
		run_to_block(period * 2);
		anchor_commit(&[ALICE, BOB], period * 2 - 2, 2);
		System::reset_events();
		rotate_session(1, &mut queued);

		assert_eq!(Balances::free_balance(ALICE), alice_before);
		assert_eq!(Balances::free_balance(BOB), bob_before);
		assert_eq!(Balances::free_balance(TREASURY), treasury_before + 1);
		assert_eq!(Balances::free_balance(REWARD_POT), ed);
		assert_eq!(TreasuryDepositCount::get(), deposits_before + 1);
		System::assert_has_event(
			Event::UnallocatedRewardsToTreasury {
				session_index: 1,
				amount: 1,
			}
			.into(),
		);
		System::assert_has_event(
			Event::SessionRewardsDistributed {
				session_index: 1,
				total_paid: 0,
				to_treasury: 1,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn rewards_route_entire_pot_to_treasury_when_only_genesis_validators_sit() {
	let ed = existential_deposit();
	let period = session_period();
	let pot = 10_000u128;
	new_test_ext(vec![
		(ALICE, ed),
		(BOB, ed),
		(REWARD_POT, pot + ed),
		(TREASURY, ed),
	])
	.execute_with(|| {
		GenesisConfig::<Test> {
			initial_validators: vec![ALICE, BOB],
			..Default::default()
		}
		.build();
		seat_initial_validators(&[ALICE, BOB]);
		let mut queued = vec![ALICE, BOB];
		assert_eq!(CurrentSessionSnapshot::<Test>::get().unwrap().total_paid_weight, 0);

		satisfy_state_challenges(&[ALICE, BOB]);
		run_to_block(period);
		anchor_commit(&[ALICE, BOB], period - 2, 1);
		assert!(finality_advanced_this_session());

		let alice_before = Balances::free_balance(ALICE);
		let bob_before = Balances::free_balance(BOB);
		let treasury_before = Balances::free_balance(TREASURY);
		let deposits_before = TreasuryDepositCount::get();
		System::reset_events();
		rotate_session(0, &mut queued);

		assert_eq!(Balances::free_balance(ALICE), alice_before);
		assert_eq!(Balances::free_balance(BOB), bob_before);
		assert_eq!(Balances::free_balance(TREASURY), treasury_before + pot);
		assert_eq!(Balances::free_balance(REWARD_POT), ed);
		assert_eq!(TreasuryDepositCount::get(), deposits_before + 1);
		System::assert_has_event(
			Event::UnallocatedRewardsToTreasury {
				session_index: 0,
				amount: pot,
			}
			.into(),
		);
		assert!(!System::events().iter().any(|r| matches!(
			r.event,
			RuntimeEvent::Validator(Event::SessionRewardsDistributed { session_index: 0, .. })
		)));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn pending_grandpa_change_at_end_session_exempts_votes_while_requiring_state_proofs() {
	let bond = min_bond();
	let ed = existential_deposit();
	let period = session_period();
	let pot = 7_000u128;
	let all = [ALICE, BOB, CHARLIE, DAVE, EVE];
	new_test_ext(vec![
		(ALICE, bond * 5),
		(BOB, bond * 2),
		(CHARLIE, bond * 2),
		(DAVE, bond * 2),
		(EVE, bond * 2),
		(REWARD_POT, pot + ed),
		(TREASURY, ed),
	])
	.execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond * 3));
		for &who in &all[1..] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		seat_initial_validators(&all);
		let mut queued = all.to_vec();

		OfflineSessionCount::<Test>::insert(DAVE, 1);
		satisfy_state_challenges(&[ALICE, BOB, CHARLIE, DAVE]);
		run_to_block(period);
		anchor_commit(&[ALICE, BOB, CHARLIE], period - 2, 1);
		assert!(!VotedThisSession::<Test>::contains_key(DAVE));
		assert!(!VotedThisSession::<Test>::contains_key(EVE));

		let snap = CurrentSessionSnapshot::<Test>::get().unwrap();
		assert!(crate::ActiveSetEnactedBlock::<Test>::get() <= snap.start_block);
		set_has_pending_grandpa_change(true);
		assert!(HasPendingGrandpaChange::get());

		let dave_before = Balances::free_balance(DAVE);
		let eve_before = Balances::free_balance(EVE);
		let treasury_before = Balances::free_balance(TREASURY);
		System::reset_events();
		rotate_session(0, &mut queued);

		assert_eq!(Balances::free_balance(DAVE), dave_before + 1_000);
		assert_eq!(OfflineSessionCount::<Test>::get(DAVE), 0);
		assert_eq!(Balances::free_balance(EVE), eve_before);
		assert_eq!(Balances::free_balance(TREASURY), treasury_before + 1_000);
		assert_eq!(OfflineSessionCount::<Test>::get(EVE), 1);
		System::assert_has_event(
			Event::SessionRewardsDistributed {
				session_index: 0,
				total_paid: 6_000,
				to_treasury: 1_000,
			}
			.into(),
		);
		System::assert_has_event(
			Event::UnallocatedRewardsToTreasury {
				session_index: 0,
				amount: 1_000,
			}
			.into(),
		);

		assert!(!HasPendingGrandpaChange::get());
		let snap1 = CurrentSessionSnapshot::<Test>::get().unwrap();
		assert!(crate::ActiveSetEnactedBlock::<Test>::get() <= snap1.start_block);
		satisfy_state_challenges(&all);
		run_to_block(period * 2);
		anchor_commit(&[ALICE, BOB, CHARLIE], period * 2 - 2, 2);
		let eve_vote_hash = block_hash_for(period * 2 - 2);
		assert_ok!(Validator::submit_grandpa_vote(
			RuntimeOrigin::none(),
			GrandpaVoteInput {
				set_id: CurrentSetId::get(),
				round: 2,
				target_hash: eve_vote_hash,
				target_number: period * 2 - 2,
			},
			sign_precommit(EVE, 2, CurrentSetId::get(), eve_vote_hash, period * 2 - 2),
			grandpa_id(EVE),
		));
		assert!(!VotedThisSession::<Test>::contains_key(DAVE));

		let _ = Balances::make_free_balance_be(&REWARD_POT, pot + ed);
		let dave_s1_before = Balances::free_balance(DAVE);
		rotate_session(1, &mut queued);

		assert_eq!(Balances::free_balance(DAVE), dave_s1_before);
		assert_eq!(OfflineSessionCount::<Test>::get(DAVE), 1);
		assert_ok!(Validator::do_try_state());
	});
}
