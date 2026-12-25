use super::*;

#[test]
fn lock_transfers_to_escrow_and_deactivates_issuance() {
	let bond = min_bond();
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		let active_before = Balances::active_issuance();
		let inactive_before = Balances::inactive_issuance();

		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));

		assert_eq!(Balances::free_balance(ALICE), bond);
		assert_eq!(Balances::free_balance(BOND_ESCROW), bond);
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond);
		assert_eq!(Balances::inactive_issuance(), inactive_before + bond);
		assert_eq!(Balances::active_issuance(), active_before - bond);
		assert_eq!(
			ValidatorBonds::<Test>::get(ALICE),
			Some(BondInfo {
				amount: bond,
				unlock_block: None,
				status: ValidatorStatus::Active,
			})
		);
		assert_eq!(PendingValidators::<Test>::get().into_inner(), vec![ALICE]);
		System::assert_last_event(
			Event::ValidatorBonded {
				who: ALICE,
				added: bond,
				total_bond: bond,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn lock_rejects_below_min_bond_at_boundary() {
	let bond = min_bond();
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		for too_small in [0, bond - 1] {
			assert_noop!(
				Validator::lock(RuntimeOrigin::signed(ALICE), too_small),
				Error::<Test>::AmountBelowMinimum
			);
			assert!(ValidatorBonds::<Test>::get(ALICE).is_none());
		}
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
	});
}

#[test]
fn lock_rejects_frozen_or_vesting_balance() {
	let bond = min_bond();
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		Balances::set_lock(*b"vesting ", &ALICE, bond + 1, WithdrawReasons::all());
		assert_noop!(
			Validator::lock(RuntimeOrigin::signed(ALICE), bond),
			Error::<Test>::InsufficientBalance
		);
		assert_eq!(Balances::free_balance(BOND_ESCROW), 0);
		assert_eq!(TotalBondedEscrow::<Test>::get(), 0);

		Balances::set_lock(*b"vesting ", &ALICE, bond, WithdrawReasons::all());
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond);
	});
}

#[test]
fn lock_preserves_existential_deposit_at_boundary() {
	let bond = min_bond();
	let ed = existential_deposit();
	new_test_ext(vec![(ALICE, bond), (BOB, bond + ed)]).execute_with(|| {
		assert_noop!(
			Validator::lock(RuntimeOrigin::signed(ALICE), bond),
			Error::<Test>::InsufficientBalance
		);
		assert!(ValidatorBonds::<Test>::get(ALICE).is_none());
		assert_eq!(Balances::free_balance(ALICE), bond);
		assert_eq!(Balances::free_balance(BOND_ESCROW), 0);
		assert_eq!(TotalBondedEscrow::<Test>::get(), 0);

		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		assert_eq!(Balances::free_balance(BOB), ed);
		assert_eq!(Balances::free_balance(BOND_ESCROW), bond);
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond);
		assert_eq!(
			ValidatorBonds::<Test>::get(BOB),
			Some(BondInfo {
				amount: bond,
				unlock_block: None,
				status: ValidatorStatus::Active,
			}),
		);
		System::assert_last_event(
			Event::ValidatorBonded {
				who: BOB,
				added: bond,
				total_bond: bond,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn lock_enforces_gates_and_capacity() {
	let bond = min_bond();
	let max = max_validators();
	let balances: Vec<_> = (1..=u64::from(max + 1)).map(|id| (id, bond * 2)).collect();

	new_test_ext(balances).execute_with(|| {
		MissingSessionKeys::mutate(|s| {
			s.insert(ALICE);
		});
		assert_noop!(
			Validator::lock(RuntimeOrigin::signed(ALICE), bond),
			Error::<Test>::SessionKeysNotRegistered
		);
		assert!(ValidatorBonds::<Test>::get(ALICE).is_none());
		MissingSessionKeys::set(Default::default());

		UnqualifiedIdentities::mutate(|s| {
			s.insert(ALICE);
		});
		assert_noop!(
			Validator::lock(RuntimeOrigin::signed(ALICE), bond),
			Error::<Test>::IdentityNotQualified
		);
		assert!(ValidatorBonds::<Test>::get(ALICE).is_none());
		UnqualifiedIdentities::set(Default::default());

		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);
		for id in 3..=u64::from(max) {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(id), bond));
		}
		assert_eq!(DesiredValidators::<Test>::get().len(), 2);
		assert_eq!(PendingValidators::<Test>::get().len(), (max - 2) as usize);
		assert_noop!(
			Validator::lock(RuntimeOrigin::signed(u64::from(max + 1)), bond),
			Error::<Test>::TooManyValidators
		);
		assert!(ValidatorBonds::<Test>::get(u64::from(max + 1)).is_none());
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn rejoin_after_kick_respects_cooldown_boundary() {
	let bond = min_bond();
	let cooldown = cooldown_period();
	new_test_ext(vec![(ALICE, bond * 3), (TREASURY, existential_deposit())]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		let kicked_at = System::block_number();
		let offenders = BoundedVec::try_from(vec![ALICE]).unwrap();
		assert_ok!(Validator::force_slash_and_kick(RuntimeOrigin::root(), offenders));

		let deadline = kicked_at + cooldown;
		assert_eq!(RejoinCooldown::<Test>::get(ALICE), Some(deadline));

		run_to_block(deadline);
		assert_noop!(
			Validator::lock(RuntimeOrigin::signed(ALICE), bond),
			Error::<Test>::InCooldown
		);
		assert!(ValidatorBonds::<Test>::get(ALICE).is_none());
		run_to_block(deadline + 1);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert!(RejoinCooldown::<Test>::get(ALICE).is_none());
		assert_eq!(ValidatorBonds::<Test>::get(ALICE).unwrap().status, ValidatorStatus::Active);
		System::assert_last_event(
			Event::ValidatorBonded {
				who: ALICE,
				added: bond,
				total_bond: bond,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn active_validator_top_up_enforces_weight_unit_minimum() {
	let bond = min_bond();
	let unit = weight_unit();
	assert!(unit > 1);
	new_test_ext(vec![(ALICE, bond * 4)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		for too_small in [0, unit - 1] {
			assert_noop!(
				Validator::lock(RuntimeOrigin::signed(ALICE), too_small),
				Error::<Test>::AmountBelowMinimum
			);
		}

		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), unit));

		assert_eq!(ValidatorBonds::<Test>::get(ALICE).unwrap().amount, bond + unit);
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond + unit);
		assert_eq!(Balances::inactive_issuance(), bond + unit);
		System::assert_last_event(
			Event::ValidatorBondIncreased {
				who: ALICE,
				added: unit,
				total_bond: bond + unit,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn active_validator_top_up_rejects_insufficient_reducible_balance() {
	let bond = min_bond();
	let unit = weight_unit();
	let ed = existential_deposit();
	new_test_ext(vec![(ALICE, bond + ed + unit - 1)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_eq!(Balances::free_balance(ALICE), ed + unit - 1);

		assert_noop!(
			Validator::lock(RuntimeOrigin::signed(ALICE), unit),
			Error::<Test>::InsufficientBalance
		);
		assert_eq!(ValidatorBonds::<Test>::get(ALICE).unwrap().amount, bond);
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond);
		assert_eq!(Balances::free_balance(ALICE), ed + unit - 1);

		let _ = Balances::deposit_creating(&ALICE, 1);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), unit));
		assert_eq!(Balances::free_balance(ALICE), ed);
		assert_eq!(ValidatorBonds::<Test>::get(ALICE).unwrap().amount, bond + unit);
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond + unit);
		System::assert_last_event(
			Event::ValidatorBondIncreased {
				who: ALICE,
				added: unit,
				total_bond: bond + unit,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn genesis_weight_rises_only_after_the_minimum_bond() {
	let bond = min_bond();
	let unit = weight_unit();
	let top_up = bond + unit;
	let min_weight = expected_weight(bond);
	new_test_ext(vec![
		(ALICE, bond * 2),
		(BOB, bond * 2),
		(CHARLIE, bond * 2),
	])
	.execute_with(|| {
		GenesisConfig::<Test> {
			initial_validators: vec![ALICE, BOB, CHARLIE],
			..Default::default()
		}
		.build();

		assert_eq!(ValidatorBonds::<Test>::get(ALICE).unwrap().amount, 0);
		assert_eq!(Validator::grandpa_weight(&ALICE), min_weight);

		assert_noop!(
			Validator::lock(RuntimeOrigin::signed(ALICE), bond - 1),
			Error::<Test>::AmountBelowMinimum
		);
		assert_eq!(ValidatorBonds::<Test>::get(ALICE).unwrap().amount, 0);
		assert_eq!(TotalBondedEscrow::<Test>::get(), 0);

		let alice_before = Balances::free_balance(ALICE);
		let inactive_before = Balances::inactive_issuance();
		System::reset_events();
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_eq!(ValidatorBonds::<Test>::get(ALICE).unwrap().amount, bond);
		assert_eq!(Validator::grandpa_weight(&ALICE), min_weight);
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond);
		System::assert_last_event(
			Event::ValidatorBondIncreased {
				who: ALICE,
				added: bond,
				total_bond: bond,
			}
			.into(),
		);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), unit));
		assert_eq!(ValidatorBonds::<Test>::get(ALICE).unwrap().amount, top_up);
		assert_eq!(Validator::grandpa_weight(&ALICE), expected_weight(top_up));
		assert!(Validator::grandpa_weight(&ALICE) > min_weight);
		assert_eq!(Balances::free_balance(ALICE), alice_before - top_up);
		assert_eq!(Balances::inactive_issuance(), inactive_before + top_up);
		assert_eq!(TotalBondedEscrow::<Test>::get(), top_up);
		System::assert_last_event(
			Event::ValidatorBondIncreased {
				who: ALICE,
				added: unit,
				total_bond: top_up,
			}
			.into(),
		);

		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn zero_bond_genesis_seats_keep_exit_weight_but_lose_it_on_kick() {
	let bond = min_bond();
	let min_weight = expected_weight(bond);
	new_test_ext(vec![
		(ALICE, bond * 2),
		(BOB, bond * 2),
		(CHARLIE, bond * 2),
	])
	.execute_with(|| {
		GenesisConfig::<Test> {
			initial_validators: vec![ALICE, BOB, CHARLIE],
			..Default::default()
		}
		.build();
		seat_initial_validators(&[ALICE, BOB, CHARLIE]);
		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(BOB)));
		assert_eq!(Validator::grandpa_weight(&BOB), min_weight);

		let deposits = TreasuryDepositCount::get();
		let offenders = BoundedVec::try_from(vec![CHARLIE]).unwrap();
		assert_ok!(Validator::force_slash_and_kick(
			RuntimeOrigin::root(),
			offenders
		));
		assert_eq!(
			ValidatorBonds::<Test>::get(CHARLIE).unwrap().status,
			ValidatorStatus::Kicked
		);
		assert_eq!(Validator::grandpa_weight(&CHARLIE), 1);
		assert_eq!(TreasuryDepositCount::get(), deposits);
		assert_eq!(
			RejoinCooldown::<Test>::get(CHARLIE),
			Some(System::block_number() + cooldown_period())
		);
		System::assert_has_event(
			Event::ValidatorKicked {
				who: CHARLIE,
				reason: KickReason::StallSlash,
			}
			.into(),
		);
		assert!(!System::events().iter().any(|e| matches!(
			e.event,
			RuntimeEvent::Validator(Event::ValidatorSlashed { .. })
		)));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn genesis_validator_exits_without_unbonding_and_must_bond_to_rejoin() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		GenesisConfig::<Test> {
			initial_validators: vec![ALICE, BOB],
			..Default::default()
		}
		.build();
		seat_initial_validators(&[ALICE, BOB]);

		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(BOB)));
		let mut queued = vec![ALICE, BOB];
		run_to_block(period);
		anchor_commit(&[ALICE, BOB], period - 5, 1);
		rotate_session(0, &mut queued);
		run_to_block(period * 2);
		anchor_commit(&[ALICE, BOB], period * 2 - 5, 2);
		rotate_session(1, &mut queued);

		assert!(ValidatorBonds::<Test>::get(BOB).is_none());
		assert_eq!(TotalUnbondingCount::<Test>::get(), 0);
		assert_eq!(TotalBondedEscrow::<Test>::get(), 0);

		for too_small in [0, bond - 1] {
			assert_noop!(
				Validator::lock(RuntimeOrigin::signed(BOB), too_small),
				Error::<Test>::AmountBelowMinimum
			);
			assert!(ValidatorBonds::<Test>::get(BOB).is_none());
		}

		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		assert_eq!(ValidatorBonds::<Test>::get(BOB).unwrap().amount, bond);
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond);
		System::assert_last_event(
			Event::ValidatorBonded {
				who: BOB,
				added: bond,
				total_bond: bond,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn pending_exit_unbonds_only_after_unlock_block_and_finality_progress() {
	let bond = min_bond();
	let period = session_period();
	let expected_unlock = expected_unlock_block(1);

	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE]);

		System::reset_events();
		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(BOB)));
		let info = ValidatorBonds::<Test>::get(BOB).unwrap();
		assert_eq!(info.status, ValidatorStatus::ExitRequested);
		let unlock_block = info.unlock_block.expect("unbonding scheduled");
		assert_eq!(unlock_block, expected_unlock);
		assert!(UnbondingAt::<Test>::contains_key(unlock_block, BOB));
		System::assert_has_event(
			Event::UnbondingScheduled {
				who: BOB,
				amount: bond,
				unlock_block,
			}
			.into(),
		);
		System::assert_last_event(Event::ValidatorExitRequested { who: BOB }.into());

		let mut queued = vec![ALICE];
		run_to_block(period);
		anchor_commit(&[ALICE], period - 5, 1);
		rotate_session(0, &mut queued);
		run_to_block(period * 2);
		anchor_commit(&[ALICE], period * 2 - 5, 2);
		rotate_session(1, &mut queued);
		run_to_block(unlock_block);
		anchor_commit(&[ALICE], unlock_block - 1, 3);
		rotate_session(2, &mut queued);
		assert_eq!(last_anchored_block(), unlock_block - 1);
		assert_eq!(Balances::free_balance(BOB), bond);
		assert!(ValidatorBonds::<Test>::get(BOB).is_some());
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond * 2);

		run_to_block(unlock_block + 1);
		anchor_commit(&[ALICE], unlock_block, 4);
		run_to_block(unlock_block + period);
		System::reset_events();
		rotate_session(3, &mut queued);

		assert_eq!(Balances::free_balance(BOB), bond * 2);
		assert!(ValidatorBonds::<Test>::get(BOB).is_none());
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond);
		assert_eq!(Balances::inactive_issuance(), bond);
		assert_eq!(TotalUnbondingCount::<Test>::get(), 0);
		System::assert_has_event(Event::BondRefunded { who: BOB, amount: bond }.into());
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn sitting_exit_starts_unbonding_on_actual_departure_and_rejoin_reuses_escrow() {
	let bond = min_bond();
	let unbond = unbonding_duration();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);

		System::reset_events();
		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(BOB)));
		System::assert_last_event(Event::ValidatorExitRequested { who: BOB }.into());
		assert_eq!(ValidatorBonds::<Test>::get(BOB).unwrap().unlock_block, None);
		assert_eq!(
			RejoinCooldown::<Test>::get(BOB),
			Some(System::block_number() + cooldown_period()),
		);
		assert_noop!(
			Validator::lock(RuntimeOrigin::signed(BOB), 0),
			Error::<Test>::AlreadyValidator
		);

		let period = session_period();
		run_to_block(period);
		anchor_commit(&[ALICE, BOB], period - 5, 1);
		let mut queued = vec![ALICE, BOB];
		let planned = rotate_session(0, &mut queued);
		assert_eq!(planned, Some(vec![ALICE]));
		assert_eq!(ValidatorBonds::<Test>::get(BOB).unwrap().unlock_block, None);
		assert_noop!(
			Validator::lock(RuntimeOrigin::signed(BOB), 0),
			Error::<Test>::AlreadyValidator
		);

		run_to_block(period * 2);
		anchor_commit(&[ALICE, BOB], period * 2 - 5, 2);
		System::reset_events();
		rotate_session(1, &mut queued);
		let unlock_block = ValidatorBonds::<Test>::get(BOB).unwrap().unlock_block.unwrap();
		assert_eq!(unlock_block, period * 2 + unbond);
		System::assert_has_event(
			Event::UnbondingScheduled {
				who: BOB,
				amount: bond,
				unlock_block,
			}
			.into(),
		);

		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), 0));
		assert_eq!(ValidatorBonds::<Test>::get(BOB).unwrap().status, ValidatorStatus::Active);
		assert_eq!(ValidatorBonds::<Test>::get(BOB).unwrap().unlock_block, None);
		assert_eq!(ValidatorBonds::<Test>::get(BOB).unwrap().amount, bond);
		assert_eq!(TotalUnbondingCount::<Test>::get(), 0);
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond * 2);
		assert_eq!(Balances::inactive_issuance(), bond * 2);
		System::assert_last_event(
			Event::ValidatorBonded {
				who: BOB,
				added: 0,
				total_bond: bond,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn unbonding_payouts_respect_per_session_cap_and_drain_cleanly() {
	let bond = min_bond();
	let max_payouts = max_unbonding_payouts();
	let total_exiting = max_payouts + 1;
	assert_eq!(total_exiting, 3);
	let exiting = [BOB, CHARLIE, DAVE];
	new_test_ext(vec![
		(ALICE, bond * 2),
		(BOB, bond * 2),
		(CHARLIE, bond * 2),
		(DAVE, bond * 2),
	])
	.execute_with(|| {
		for acc in [ALICE, BOB, CHARLIE, DAVE] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(acc), bond));
		}
		seat_initial_validators(&[ALICE]);

		for acc in exiting {
			assert_ok!(Validator::request_exit(RuntimeOrigin::signed(acc)));
		}
		let unlock = ValidatorBonds::<Test>::get(BOB).unwrap().unlock_block.unwrap();
		assert_eq!(TotalUnbondingCount::<Test>::get(), total_exiting);

		run_to_block(unlock + 2);
		anchor_commit(&[ALICE], unlock, 1);

		let mut queued = vec![ALICE];
		System::reset_events();
		rotate_session(0, &mut queued);
		assert_eq!(TotalUnbondingCount::<Test>::get(), 1);
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond * 2);
		let refunded_after_s0 = exiting
			.iter()
			.filter(|&&who| Balances::free_balance(who) == bond * 2)
			.count();
		assert_eq!(refunded_after_s0, max_payouts as usize);
		let refund_events_s0 = System::events()
			.into_iter()
			.filter(|r| {
				matches!(
					r.event,
					RuntimeEvent::Validator(Event::BondRefunded { amount, .. }) if amount == bond
				)
			})
			.count();
		assert_eq!(refund_events_s0, max_payouts as usize);

		// A stalled session keeps the remaining entry locked even when AnchoredFinality.block_number >= unlock.
		let period = session_period();
		run_to_block(unlock + period);
		rotate_session(1, &mut queued);
		assert_eq!(TotalUnbondingCount::<Test>::get(), 1);
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond * 2);

		run_to_block(unlock + period * 2);
		anchor_commit(&[ALICE], unlock + period * 2 - 5, 2);
		System::reset_events();
		rotate_session(2, &mut queued);
		assert_eq!(TotalUnbondingCount::<Test>::get(), 0);
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond);
		for acc in exiting {
			assert_eq!(Balances::free_balance(acc), bond * 2);
			assert!(ValidatorBonds::<Test>::get(acc).is_none());
		}
		let refund_events_s2 = System::events()
			.into_iter()
			.filter(|r| {
				matches!(
					r.event,
					RuntimeEvent::Validator(Event::BondRefunded { amount, .. }) if amount == bond
				)
			})
			.count();
		assert_eq!(refund_events_s2, 1);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn force_slash_and_kick_requires_root_rejects_empty_and_slashes_offender() {
	let bond = min_bond();
	let ed = existential_deposit();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2), (TREASURY, ed)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);

		assert_noop!(
			Validator::force_slash_and_kick(RuntimeOrigin::root(), BoundedVec::default()),
			Error::<Test>::EmptyOffenders,
		);

		let offenders = BoundedVec::try_from(vec![BOB, CHARLIE]).unwrap();
		assert_noop!(
			Validator::force_slash_and_kick(RuntimeOrigin::signed(ALICE), offenders.clone()),
			DispatchError::BadOrigin
		);
		assert_noop!(
			Validator::force_slash_and_kick(RuntimeOrigin::none(), offenders.clone()),
			DispatchError::BadOrigin
		);
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond * 2);

		let treasury_before = Balances::free_balance(TREASURY);
		let deposits_before = TreasuryDepositCount::get();
		System::reset_events();
		assert_ok!(Validator::force_slash_and_kick(RuntimeOrigin::root(), offenders));

		assert_eq!(Balances::free_balance(TREASURY), treasury_before + bond);
		assert_eq!(TreasuryDepositCount::get(), deposits_before + 1);
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond);
		assert_eq!(ValidatorBonds::<Test>::get(BOB).unwrap().status, ValidatorStatus::Kicked);
		assert_eq!(ValidatorBonds::<Test>::get(BOB).unwrap().amount, 0);
		assert_eq!(
			RejoinCooldown::<Test>::get(BOB),
			Some(System::block_number() + cooldown_period()),
		);
		assert!(RejoinCooldown::<Test>::get(CHARLIE).is_none());
		System::assert_has_event(
			Event::ValidatorSlashed {
				who: BOB,
				amount: bond,
				reason: KickReason::StallSlash,
			}
			.into(),
		);
		System::assert_has_event(
			Event::ValidatorKicked {
				who: BOB,
				reason: KickReason::StallSlash,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn force_slash_and_kick_deduplicates_repeated_offenders() {
	let bond = min_bond();
	let ed = existential_deposit();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2), (TREASURY, ed)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);

		let treasury_before = Balances::free_balance(TREASURY);
		let offenders = frame_support::BoundedVec::try_from(vec![BOB, BOB]).unwrap();
		assert_ok!(Validator::force_slash_and_kick(RuntimeOrigin::root(), offenders));

		assert_eq!(Balances::free_balance(TREASURY), treasury_before + bond);
		let slash_events = System::events()
			.into_iter()
			.filter(|r| {
				matches!(
					r.event,
					RuntimeEvent::Validator(Event::ValidatorSlashed { who, .. }) if who == BOB
				)
			})
			.count();
		let kick_events = System::events()
			.into_iter()
			.filter(|r| {
				matches!(
					r.event,
					RuntimeEvent::Validator(Event::ValidatorKicked { who, .. }) if who == BOB
				)
			})
			.count();
		assert_eq!(slash_events, 1);
		assert_eq!(kick_events, 1);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn new_session_returns_some_when_keys_rotate_including_empty_fallback() {
	let bond = min_bond();
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);
		let mut queued = vec![ALICE];
		QueuedGrandpaKeys::set(vec![(ALICE, grandpa_id(ALICE))]);

		assert_eq!(rotate_session(0, &mut queued), None);

		let mut map = NextGrandpaKeys::get();
		map.insert(ALICE, rotated_grandpa_id(ALICE, 1));
		NextGrandpaKeys::set(map);
		assert_eq!(rotate_session(1, &mut queued), Some(vec![ALICE]));
		assert_eq!(rotate_session(2, &mut queued), None);

		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(ALICE)));
		assert_eq!(rotate_session(3, &mut queued), None);
		let mut map2 = NextGrandpaKeys::get();
		map2.insert(ALICE, rotated_grandpa_id(ALICE, 2));
		NextGrandpaKeys::set(map2);
		assert_eq!(rotate_session(4, &mut queued), Some(vec![ALICE]));
	});
}

#[test]
fn failed_slash_escrow_release_preserves_bond_and_schedules_unbonding() {
	let bond = min_bond();
	let ed = existential_deposit();
	new_test_ext(vec![(ALICE, bond * 4), (CHARLIE, bond * 2), (TREASURY, ed)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(CHARLIE), bond));
		seat_initial_validators(&[CHARLIE]);

		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		Balances::set_lock(*b"testlock", &BOND_ESCROW, bond * 2, WithdrawReasons::all());
		System::reset_events();
		assert_ok!(Validator::force_slash_and_kick(
			RuntimeOrigin::root(),
			BoundedVec::try_from(vec![ALICE]).unwrap(),
		));
		let alice_bond = ValidatorBonds::<Test>::get(ALICE).expect("bond preserved");
		let expected_alice_unlock = expected_unlock_block(System::block_number());
		assert_eq!(
			(alice_bond.amount, alice_bond.status, alice_bond.unlock_block),
			(bond, ValidatorStatus::Kicked, Some(expected_alice_unlock)),
		);
		assert!(UnbondingAt::<Test>::contains_key(expected_alice_unlock, ALICE));
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond * 2);
		assert!(!System::events().iter().any(|r| matches!(
			r.event,
			RuntimeEvent::Validator(Event::ValidatorSlashed { who, .. }) if who == ALICE
		)));
		System::assert_has_event(
			Event::UnbondingScheduled {
				who: ALICE,
				amount: bond,
				unlock_block: expected_alice_unlock,
			}
			.into(),
		);
		System::assert_has_event(
			Event::ValidatorKicked {
				who: ALICE,
				reason: KickReason::StallSlash,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn failed_unbonding_payout_reschedules_forward_without_blocking_later_bucket() {
	let bond = min_bond();
	let period = session_period();
	let unbond = unbonding_duration();
	new_test_ext(vec![(ALICE, bond * 4), (BOB, bond * 4), (CHARLIE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(CHARLIE), bond));
		seat_initial_validators(&[CHARLIE]);
		let mut queued = vec![CHARLIE];

		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond * 2));
		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(ALICE)));
		let b1 = ValidatorBonds::<Test>::get(ALICE).unwrap().unlock_block.unwrap();
		run_to_block(period + 1);
		rotate_session(0, &mut queued);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(BOB)));
		let b2 = ValidatorBonds::<Test>::get(BOB).unwrap().unlock_block.unwrap();
		assert!(b2 > b1);

		// Freeze `bond * 3` of `bond * 4` in BondEscrow so ALICE (`bond * 2`) fails while BOB (`bond`) succeeds.
		Balances::set_lock(*b"testlock", &BOND_ESCROW, bond * 3, WithdrawReasons::all());
		let target_s = ((b2 + unbond) / period) as u32 + 1;
		let target_h = u64::from(target_s) * period + 2;
		CurrentSession::set(target_s);
		run_to_block(target_h + 1);
		anchor_commit(&[CHARLIE], target_h, 1);
		run_to_block(u64::from(target_s + 1) * period);
		let bob_before = Balances::free_balance(BOB);
		System::reset_events();
		rotate_session(target_s, &mut queued);

		let expected_rescheduled = expected_session_boundary(target_h + 1);
		assert!(expected_rescheduled < expected_unlock_block(target_h + 1));
		assert!(ValidatorBonds::<Test>::get(BOB).is_none());
		assert_eq!(Balances::free_balance(BOB), bob_before + bond);
		System::assert_has_event(Event::BondRefunded { who: BOB, amount: bond }.into());
		assert_eq!(
			ValidatorBonds::<Test>::get(ALICE).unwrap().unlock_block,
			Some(expected_rescheduled),
		);
		assert_eq!(UnbondingAt::<Test>::iter_prefix(b1).count(), 0);
		assert!(UnbondingAt::<Test>::contains_key(expected_rescheduled, ALICE));
		assert!(UnbondingCursor::<Test>::get() > b1);
		assert!(UnbondingCursor::<Test>::get() <= expected_rescheduled);
		assert_eq!(TotalUnbondingCount::<Test>::get(), 1);
		assert_ok!(Validator::do_try_state());

		let far_s = target_s + crate::MAX_UNBONDING_BUCKETS_SCANNED + 4;
		let far_h = u64::from(far_s) * period + 2;
		CurrentSession::set(far_s);
		System::set_block_number(far_h);
		run_to_block(far_h + 1);
		anchor_commit(&[CHARLIE], far_h, 2);
		System::set_block_number(u64::from(far_s + 1) * period);
		rotate_session(far_s, &mut queued);

		let far_rescheduled = expected_session_boundary(far_h + 1);
		assert_eq!(
			ValidatorBonds::<Test>::get(ALICE).unwrap().unlock_block,
			Some(far_rescheduled),
		);
		assert_eq!(UnbondingCursor::<Test>::get(), far_rescheduled);
		Balances::remove_lock(*b"testlock", &BOND_ESCROW);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn request_exit_applies_cooldown_and_blocks_rejoin_until_departed_and_cooled_down() {
	let bond = min_bond();
	let period = session_period();
	let cooldown = cooldown_period();
	new_test_ext(vec![(ALICE, bond * 3), (BOB, bond * 3), (CHARLIE, bond * 3)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(CHARLIE), bond));
		seat_initial_validators(&[ALICE, CHARLIE]);
		let mut queued = vec![ALICE, CHARLIE];

		let bob_exit_at = System::block_number();
		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(BOB)));
		let bob_deadline = bob_exit_at + cooldown;
		assert_eq!(RejoinCooldown::<Test>::get(BOB), Some(bob_deadline));
		assert_eq!(TotalUnbondingCount::<Test>::get(), 1);

		run_to_block(bob_deadline);
		assert_noop!(
			Validator::lock(RuntimeOrigin::signed(BOB), 0),
			Error::<Test>::InCooldown
		);
		assert_eq!(ValidatorBonds::<Test>::get(BOB).unwrap().status, ValidatorStatus::ExitRequested);
		assert!(PendingValidators::<Test>::get().is_empty());

		run_to_block(bob_deadline + 1);
		System::reset_events();
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), 0));
		assert_eq!(
			ValidatorBonds::<Test>::get(BOB),
			Some(BondInfo {
				amount: bond,
				unlock_block: None,
				status: ValidatorStatus::Active,
			}),
		);
		assert!(RejoinCooldown::<Test>::get(BOB).is_none());
		assert_eq!(TotalUnbondingCount::<Test>::get(), 0);
		assert_eq!(PendingValidators::<Test>::get().into_inner(), vec![BOB]);
		System::assert_last_event(
			Event::ValidatorBonded {
				who: BOB,
				added: 0,
				total_bond: bond,
			}
			.into(),
		);

		let alice_exit_at = period * 2 - 1;
		run_to_block(alice_exit_at);
		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(ALICE)));
		let alice_deadline = alice_exit_at + cooldown;
		assert_eq!(RejoinCooldown::<Test>::get(ALICE), Some(alice_deadline));

		run_to_block(period * 2);
		rotate_session(0, &mut queued);
		run_to_block(period * 3);
		rotate_session(1, &mut queued);
		assert!(!SittingValidators::get().contains(&ALICE));
		assert!(!QueuedValidators::get().contains(&ALICE));
		assert!(!DesiredValidators::<Test>::get().contains(&ALICE));
		assert!(Validator::is_in_active_grandpa_set(&ALICE));

		if System::block_number() <= alice_deadline {
			run_to_block(alice_deadline + 1);
		}
		assert_eq!(System::block_number(), alice_deadline + 1);
		assert_noop!(
			Validator::lock(RuntimeOrigin::signed(ALICE), 0),
			Error::<Test>::AlreadyValidator
		);
		assert_eq!(
			ValidatorBonds::<Test>::get(ALICE),
			Some(BondInfo {
				amount: bond,
				unlock_block: None,
				status: ValidatorStatus::ExitRequested,
			}),
		);
		assert!(PendingValidators::<Test>::get().is_empty());
		assert_ok!(Validator::do_try_state());

		let recovery_target = System::block_number();
		run_to_block(recovery_target + 1);
		anchor_commit(&[ALICE, CHARLIE], recovery_target, 1);
		run_to_block(period * 4);
		rotate_session(2, &mut queued);
		assert!(!Validator::is_in_active_grandpa_set(&ALICE));
		assert!(ValidatorBonds::<Test>::get(ALICE).unwrap().unlock_block.is_some());
		assert_eq!(TotalUnbondingCount::<Test>::get(), 1);

		System::reset_events();
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), 0));
		assert_eq!(
			ValidatorBonds::<Test>::get(ALICE),
			Some(BondInfo {
				amount: bond,
				unlock_block: None,
				status: ValidatorStatus::Active,
			}),
		);
		assert!(RejoinCooldown::<Test>::get(ALICE).is_none());
		assert_eq!(TotalUnbondingCount::<Test>::get(), 0);
		assert_eq!(PendingValidators::<Test>::get().into_inner(), vec![ALICE]);
		System::assert_last_event(
			Event::ValidatorBonded {
				who: ALICE,
				added: 0,
				total_bond: bond,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn empty_session_fallback_filters_purged_keys_and_clears_empty_snapshot() {
	use pallet_session::SessionManager;

	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);

		MissingSessionKeys::mutate(|s| {
			s.insert(ALICE);
			s.insert(BOB);
		});
		assert_eq!(<Validator as SessionManager<AccountId>>::new_session(1), None);

		MissingSessionKeys::mutate(|s| {
			s.remove(&ALICE);
		});
		NextGrandpaKeys::mutate(|m| {
			m.insert(ALICE, rotated_grandpa_id(ALICE, 1));
		});
		assert_eq!(<Validator as SessionManager<AccountId>>::new_session(2), Some(vec![ALICE]));

		QueuedGrandpaKeys::set(vec![]);
		SittingValidators::set(vec![]);
		QueuedValidators::set(vec![]);
		PreviousSittingValidators::<Test>::put(
			frame_support::BoundedVec::truncate_from(vec![ALICE, BOB]),
		);
		run_to_block(period * 2);
		<Validator as SessionManager<AccountId>>::start_session(2);
		let snap = CurrentSessionSnapshot::<Test>::get().unwrap();
		assert_eq!(snap.session_index, 2);
		assert_eq!(snap.total_paid_weight, 0);
		assert_eq!(snap.total_effective_weight, 0);
		assert_eq!(SessionValidators::<Test>::iter().count(), 0);
		assert_eq!(SessionGrandpaOwner::<Test>::iter().count(), 0);
		assert!(PreviousSittingValidators::<Test>::get().is_empty());
		assert_eq!(ValidatorBonds::<Test>::get(ALICE).unwrap().unlock_block, None);
		assert_eq!(ValidatorBonds::<Test>::get(BOB).unwrap().unlock_block, None);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn purging_session_keys_applies_rejoin_cooldown_and_excludes_ghost_paid_weight() {
	let bond = min_bond();
	let period = session_period();
	let cooldown = cooldown_period();
	let ed = existential_deposit();
	new_test_ext(vec![
		(ALICE, bond * 3),
		(BOB, bond * 3),
		(REWARD_POT, 10_000 + ed),
		(TREASURY, ed),
	])
	.execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);

		MissingSessionKeys::mutate(|s| {
			s.insert(BOB);
		});
		let mut queued = vec![ALICE, BOB];
		run_to_block(period);
		System::reset_events();
		rotate_session(0, &mut queued);

		let deadline = period + cooldown;
		assert_eq!(RejoinCooldown::<Test>::get(BOB), Some(deadline));
		System::assert_has_event(Event::ValidatorExitRequested { who: BOB }.into());
		let bob_snap = SessionValidators::<Test>::get(BOB).expect("frozen session 1 validator");
		assert_eq!(bob_snap.grandpa_id, grandpa_id(BOB));
		assert_eq!(bob_snap.paid_weight, 0);
		assert_eq!(bob_snap.effective_weight, expected_weight(bond));
		let snap = CurrentSessionSnapshot::<Test>::get().unwrap();
		assert_eq!(snap.total_paid_weight, expected_weight(bond));
		assert_eq!(snap.total_effective_weight, expected_weight(bond));

		satisfy_state_challenges(&[ALICE]);
		let commit_target = System::block_number() - 1;
		anchor_commit(&[ALICE, BOB], commit_target, 2);

		let alice_before = Balances::free_balance(ALICE);
		let treasury_before = Balances::free_balance(TREASURY);
		let _ = Balances::make_free_balance_be(&REWARD_POT, 10_000 + ed);
		run_to_block(period * 2);
		rotate_session(1, &mut queued);

		assert_eq!(Balances::free_balance(ALICE), alice_before + 10_000);
		assert_eq!(Balances::free_balance(TREASURY), treasury_before);

		MissingSessionKeys::mutate(|s| {
			s.remove(&BOB);
		});
		run_to_block(deadline);
		assert_noop!(
			Validator::lock(RuntimeOrigin::signed(BOB), bond),
			Error::<Test>::InCooldown
		);
		assert_eq!(ValidatorBonds::<Test>::get(BOB).unwrap().status, ValidatorStatus::ExitRequested);
		run_to_block(deadline + 1);
		let bob_before = Balances::free_balance(BOB);
		assert_eq!(TotalUnbondingCount::<Test>::get(), 1);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		assert_eq!(
			ValidatorBonds::<Test>::get(BOB),
			Some(BondInfo {
				amount: bond * 2,
				unlock_block: None,
				status: ValidatorStatus::Active,
			}),
		);
		assert_eq!(TotalUnbondingCount::<Test>::get(), 0);
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond * 3);
		assert_eq!(PendingValidators::<Test>::get().into_inner(), vec![BOB]);
		assert!(RejoinCooldown::<Test>::get(BOB).is_none());
		assert_eq!(Balances::free_balance(BOB), bob_before - bond);
		System::assert_last_event(
			Event::ValidatorBonded {
				who: BOB,
				added: bond,
				total_bond: bond * 2,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn stalled_departure_holds_unbonding_until_grandpa_set_rotates_out() {
	let bond = min_bond();
	let period = session_period();
	let unbond = unbonding_duration();
	new_test_ext(vec![(ALICE, bond * 3), (BOB, bond * 3)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);

		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(BOB)));
		let mut queued = vec![ALICE, BOB];
		let stall_sessions = (unbond / period) as u32 + 3;
		for s in 0..stall_sessions {
			run_to_block(u64::from(s + 1) * period);
			rotate_session(s, &mut queued);
		}
		assert!(!SittingValidators::get().contains(&BOB));
		assert!(!QueuedValidators::get().contains(&BOB));
		assert!(Validator::is_in_active_grandpa_set(&BOB));
		assert_eq!(ValidatorBonds::<Test>::get(BOB).unwrap().unlock_block, None);
		assert_eq!(TotalUnbondingCount::<Test>::get(), 0);

		let recovery_block = u64::from(stall_sessions) * period + 2;
		run_to_block(recovery_block + 1);
		anchor_commit(&[ALICE, BOB], recovery_block, 4);
		let rotate_at = u64::from(stall_sessions + 1) * period;
		run_to_block(rotate_at);
		System::reset_events();
		rotate_session(stall_sessions, &mut queued);

		assert!(!Validator::is_in_active_grandpa_set(&BOB));
		let expected_unlock = expected_unlock_block(rotate_at);
		assert_eq!(ValidatorBonds::<Test>::get(BOB).unwrap().unlock_block, Some(expected_unlock));
		assert_eq!(TotalUnbondingCount::<Test>::get(), 1);
		assert_eq!(Balances::free_balance(BOB), bond * 2);
		System::assert_has_event(
			Event::UnbondingScheduled {
				who: BOB,
				amount: bond,
				unlock_block: expected_unlock,
			}
			.into(),
		);

		run_to_block(expected_unlock + 1);
		anchor_commit(&[ALICE], expected_unlock, 5);
		let refund_sess = (expected_unlock / period) as u32;
		CurrentSession::set(refund_sess);
		run_to_block(expected_unlock + period);
		System::reset_events();
		rotate_session(refund_sess, &mut queued);
		assert!(ValidatorBonds::<Test>::get(BOB).is_none());
		assert_eq!(Balances::free_balance(BOB), bond * 3);
		System::assert_has_event(Event::BondRefunded { who: BOB, amount: bond }.into());
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn empty_desired_set_fallback_allows_retained_validator_to_reactivate_in_place() {
	let bond = min_bond();
	let period = session_period();
	let cooldown = cooldown_period();
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);

		run_to_block(period - 2);
		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(ALICE)));
		let deadline = period - 2 + cooldown;
		let mut queued = vec![ALICE];
		run_to_block(period);
		anchor_commit(&[ALICE], period - 2, 1);
		assert_eq!(rotate_session(0, &mut queued), None);
		assert!(DesiredValidators::<Test>::get().is_empty());
		assert_eq!(SittingValidators::get(), vec![ALICE]);

		run_to_block(deadline);
		assert_noop!(
			Validator::lock(RuntimeOrigin::signed(ALICE), 0),
			Error::<Test>::InCooldown
		);
		assert_eq!(
			ValidatorBonds::<Test>::get(ALICE).unwrap().status,
			ValidatorStatus::ExitRequested,
		);

		run_to_block(period * 2);
		anchor_commit(&[ALICE], period * 2 - 2, 2);
		assert_eq!(rotate_session(1, &mut queued), None);
		assert!(DesiredValidators::<Test>::get().is_empty());
		assert_eq!(SittingValidators::get(), vec![ALICE]);
		assert_eq!(ValidatorBonds::<Test>::get(ALICE).unwrap().unlock_block, None);
		assert_eq!(
			ValidatorBonds::<Test>::get(ALICE).unwrap().status,
			ValidatorStatus::ExitRequested,
		);

		assert!(System::block_number() > deadline);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), 0));
		assert_eq!(ValidatorBonds::<Test>::get(ALICE).unwrap().status, ValidatorStatus::Active);
		assert_eq!(PendingValidators::<Test>::get().into_inner(), vec![ALICE]);
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond);

		run_to_block(period * 3);
		anchor_commit(&[ALICE], period * 3 - 2, 3);
		assert_eq!(rotate_session(2, &mut queued), Some(vec![ALICE]));
		assert_eq!(DesiredValidators::<Test>::get().into_inner(), vec![ALICE]);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn dispatchables_reject_invalid_signatures_missing_records_and_bad_status() {
	let bond = min_bond();
	let ed = existential_deposit();
	new_test_ext(vec![
		(ALICE, bond * 2),
		(BOB, bond * 2),
		(CHARLIE, bond * 2),
		(TREASURY, ed),
	])
	.execute_with(|| {
		assert_noop!(
			Validator::request_exit(RuntimeOrigin::signed(BOB)),
			Error::<Test>::NotValidator
		);
		assert!(ValidatorBonds::<Test>::get(BOB).is_none());

		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(CHARLIE), bond));
		seat_initial_validators(&[ALICE, CHARLIE]);

		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(BOB)));
		assert_noop!(
			Validator::request_exit(RuntimeOrigin::signed(BOB)),
			Error::<Test>::InvalidStatus
		);
		assert_eq!(
			ValidatorBonds::<Test>::get(BOB).unwrap().status,
			ValidatorStatus::ExitRequested,
		);

		assert_ok!(Validator::force_slash_and_kick(
			RuntimeOrigin::root(),
			BoundedVec::try_from(vec![CHARLIE]).unwrap(),
		));
		assert_noop!(
			Validator::request_exit(RuntimeOrigin::signed(CHARLIE)),
			Error::<Test>::InvalidStatus
		);
		assert_eq!(ValidatorBonds::<Test>::get(CHARLIE).unwrap().status, ValidatorStatus::Kicked);

		let (s, b0, _) = Validator::challenge_blocks_for(&ALICE).unwrap();
		run_to_block(b0 + 1);
		let bh = block_hash_for(b0);
		let bad_sig = sign_precommit(BOB, 1, 0, bh, b0);
		assert_noop!(
			Validator::submit_grandpa_vote(
				RuntimeOrigin::none(),
				GrandpaVoteInput { set_id: 0, round: 1, target_hash: bh, target_number: b0 },
				bad_sig,
				grandpa_id(ALICE),
			),
			Error::<Test>::InvalidSignature
		);
		assert!(!VotedThisSession::<Test>::contains_key(ALICE));

		let digest = H256::repeat_byte(0x44);
		let proof = StateProofInput {
			session_index: s,
			slot: 0,
			challenge_block: b0,
			block_hash: bh,
			digest,
		};
		let wrong_proof_sig = sign_state_proof(BOB, s, 0, b0 as u32, bh, digest);
		assert_noop!(
			Validator::submit_state_proof(
				RuntimeOrigin::none(),
				proof.clone(),
				wrong_proof_sig,
				grandpa_id(ALICE),
			),
			Error::<Test>::InvalidSignature
		);
		assert!(!StateProofs::<Test>::contains_key(s, (0, ALICE)));

		let valid_proof_sig = sign_state_proof(ALICE, s, 0, b0 as u32, bh, digest);
		assert_ok!(Validator::submit_state_proof(
			RuntimeOrigin::none(),
			proof.clone(),
			valid_proof_sig.clone(),
			grandpa_id(ALICE),
		));
		assert_noop!(
			Validator::submit_state_proof(
				RuntimeOrigin::none(),
				proof,
				valid_proof_sig,
				grandpa_id(ALICE),
			),
			Error::<Test>::StateProofAlreadySubmitted
		);
		assert_eq!(StateProofs::<Test>::get(s, (0, ALICE)).unwrap().digest, digest);

		let (hdr, _, nodes) = build_header_and_state_proof(b0, s, 0, ALICE);
		assert_noop!(
			Validator::challenge_state_proof(
				RuntimeOrigin::signed(BOB),
				s,
				1,
				ALICE,
				hdr.clone(),
				nodes.clone(),
			),
			Error::<Test>::ProofNotFound
		);
		assert!(!StateProofs::<Test>::contains_key(s, (1, ALICE)));
		assert_noop!(
			Validator::challenge_state_proof(
				RuntimeOrigin::signed(BOB),
				s,
				0,
				ALICE,
				hdr,
				nodes,
			),
			Error::<Test>::InvalidHeader
		);
		assert!(!StateProofs::<Test>::get(s, (0, ALICE)).unwrap().challenged);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn all_validators_purging_keys_clears_session_maps_and_allows_relock_after_cooldown() {
	let bond = min_bond();
	let period = session_period();
	let cooldown = cooldown_period();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);
		let mut queued = vec![ALICE, BOB];

		MissingSessionKeys::mutate(|s| {
			s.insert(ALICE);
			s.insert(BOB);
		});
		run_to_block(period);
		assert_eq!(rotate_session(0, &mut queued), None);
		assert!(DesiredValidators::<Test>::get().is_empty());
		assert!(QueuedGrandpaKeys::get().is_empty());
		assert_eq!(SessionValidators::<Test>::iter().count(), 2);
		assert_eq!(SessionValidators::<Test>::get(ALICE).unwrap().paid_weight, 0);
		assert_eq!(SessionValidators::<Test>::get(BOB).unwrap().paid_weight, 0);
		let s1_snap = CurrentSessionSnapshot::<Test>::get().unwrap();
		assert_eq!((s1_snap.total_paid_weight, s1_snap.total_effective_weight), (0, 0));

		run_to_block(period * 2);
		assert_eq!(rotate_session(1, &mut queued), None);
		let snap = CurrentSessionSnapshot::<Test>::get().unwrap();
		assert_eq!((snap.total_paid_weight, snap.total_effective_weight), (0, 0));
		assert_eq!(SessionValidators::<Test>::iter().count(), 0);
		assert_eq!(SessionGrandpaOwner::<Test>::iter().count(), 0);

		MissingSessionKeys::set(Default::default());
		let deadline = period + cooldown;
		assert_eq!(RejoinCooldown::<Test>::get(ALICE), Some(deadline));
		if System::block_number() < deadline {
			run_to_block(deadline);
		}
		assert_eq!(System::block_number(), deadline);
		assert_noop!(
			Validator::lock(RuntimeOrigin::signed(ALICE), 0),
			Error::<Test>::InCooldown
		);
		assert_eq!(ValidatorBonds::<Test>::get(ALICE).unwrap().status, ValidatorStatus::ExitRequested);
		run_to_block(deadline + 1);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), 0));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), 0));
		assert_eq!(PendingValidators::<Test>::get().into_inner(), vec![ALICE, BOB]);
		assert_eq!(ValidatorBonds::<Test>::get(ALICE).unwrap().status, ValidatorStatus::Active);
		assert_eq!(ValidatorBonds::<Test>::get(BOB).unwrap().status, ValidatorStatus::Active);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn refunds_retain_cooldown_through_the_deadline_only() {
	let bond = min_bond();
	let period = session_period();
	for elapsed in [0, 1] {
		new_test_ext(vec![(ALICE, bond * 2), (CHARLIE, bond * 2)]).execute_with(|| {
			for who in [ALICE, CHARLIE] {
				assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
			}
			seat_initial_validators(&[ALICE]);
			let mut queued = vec![ALICE];
			assert_ok!(Validator::request_exit(RuntimeOrigin::signed(CHARLIE)));
			let unlock = ValidatorBonds::<Test>::get(CHARLIE)
				.unwrap()
				.unlock_block
				.unwrap();
			let refund = unlock + period;
			let deadline = refund - elapsed;
			let extend = deadline - cooldown_period();
			for end in (period..=refund).step_by(period as usize) {
				if System::block_number() < extend && extend <= end {
					run_to_block(extend);
					// Exercise the cooldown extension independently of confiscation.
					Validator::apply_rejoin_cooldown(&CHARLIE, extend);
					assert_eq!(RejoinCooldown::<Test>::get(CHARLIE), Some(deadline));
				}
				run_to_block(end);
				anchor_commit(&[ALICE], end - 1, end / period);
				rotate_session(CurrentSession::get(), &mut queued);
			}
			assert_eq!(System::block_number(), deadline + elapsed);
			assert_eq!(
				RejoinCooldown::<Test>::get(CHARLIE),
				(elapsed == 0).then_some(deadline)
			);
			assert!(!ValidatorBonds::<Test>::contains_key(CHARLIE));
			assert_eq!(Balances::free_balance(CHARLIE), bond * 2);
			assert_eq!(TotalUnbondingCount::<Test>::get(), 0);
			System::assert_has_event(
				Event::BondRefunded {
					who: CHARLIE,
					amount: bond,
				}
				.into(),
			);
			assert_ok!(Validator::do_try_state());
		});
	}
}

#[test]
fn session_snapshot_deduplicates_colliding_accounts_and_authority_keys() {
	let bond = min_bond();
	let period = session_period();
	let w = expected_weight(bond);
	new_test_ext(vec![
		(ALICE, bond * 2),
		(BOB, bond * 3),
		(CHARLIE, bond * 4),
	])
	.execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond * 2));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(CHARLIE), bond * 3));
		seat_initial_validators(&[ALICE, BOB, CHARLIE]);

		let alice_alt_key = rotated_grandpa_id(ALICE, 1);
		let shared_key = rotated_grandpa_id(CHARLIE, 1);
		Validator::record_session_snapshot_with(
			1,
			period,
			false,
			vec![
				(ALICE, grandpa_id(ALICE)),
				(ALICE, alice_alt_key.clone()),
				(BOB, shared_key.clone()),
				(CHARLIE, shared_key.clone()),
			],
		);

		assert_eq!(SessionValidators::<Test>::iter().count(), 2);
		assert_eq!(SessionGrandpaOwner::<Test>::iter().count(), 2);
		assert!(SessionValidators::<Test>::get(BOB).is_none());
		assert_eq!(SessionValidators::<Test>::get(ALICE).unwrap().grandpa_id, alice_alt_key);
		assert_eq!(SessionValidators::<Test>::get(CHARLIE).unwrap().grandpa_id, shared_key);
		assert_eq!(SessionGrandpaOwner::<Test>::get(grandpa_id(ALICE)), None);
		assert_eq!(SessionGrandpaOwner::<Test>::get(&alice_alt_key), Some(ALICE));
		assert_eq!(SessionGrandpaOwner::<Test>::get(&shared_key), Some(CHARLIE));

		let snap = CurrentSessionSnapshot::<Test>::get().unwrap();
		assert_eq!(snap.total_paid_weight, w + w * 3);
		assert_eq!(snap.total_effective_weight, w + w * 3);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn dispatchables_enforce_strict_origin_requirements() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![(ALICE, bond * 3), (BOB, bond * 3)]).execute_with(|| {
		for bad_origin in [RuntimeOrigin::none(), RuntimeOrigin::root()] {
			assert_noop!(Validator::lock(bad_origin, bond), DispatchError::BadOrigin);
		}
		assert_eq!(TotalBondedEscrow::<Test>::get(), 0);

		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);

		for bad_origin in [RuntimeOrigin::none(), RuntimeOrigin::root()] {
			assert_noop!(Validator::request_exit(bad_origin), DispatchError::BadOrigin);
		}
		assert_eq!(ValidatorBonds::<Test>::get(ALICE).unwrap().status, ValidatorStatus::Active);

		let (s, b0, _) = Validator::challenge_blocks_for(&ALICE).unwrap();
		let (header, expected, nodes) = build_header_and_state_proof(b0, s, 0, ALICE);
		let bogus = H256::from_low_u64_be(expected.to_low_u64_be() ^ 1);
		run_to_block(b0 + 1);
		frame_system::BlockHash::<Test>::insert(b0, header.hash());

		let proof_input = StateProofInput {
			session_index: s,
			slot: 0,
			challenge_block: b0,
			block_hash: header.hash(),
			digest: bogus,
		};
		let proof_sig = sign_state_proof(ALICE, s, 0, b0 as u32, header.hash(), bogus);
		for bad_origin in [RuntimeOrigin::signed(ALICE), RuntimeOrigin::root()] {
			assert_noop!(
				Validator::submit_state_proof(
					bad_origin,
					proof_input.clone(),
					proof_sig.clone(),
					grandpa_id(ALICE),
				),
				DispatchError::BadOrigin
			);
		}
		assert!(!StateProofs::<Test>::contains_key(s, (0, ALICE)));

		assert_ok!(Validator::submit_state_proof(
			RuntimeOrigin::none(),
			proof_input,
			proof_sig,
			grandpa_id(ALICE),
		));

		for bad_origin in [RuntimeOrigin::none(), RuntimeOrigin::root()] {
			assert_noop!(
				Validator::challenge_state_proof(
					bad_origin,
					s,
					0,
					ALICE,
					header.clone(),
					nodes.clone(),
				),
				DispatchError::BadOrigin
			);
		}
		for bad_origin in [RuntimeOrigin::signed(BOB), RuntimeOrigin::root()] {
			assert_noop!(
				Validator::challenge_state_proof_unsigned(
					bad_origin,
					s,
					0,
					ALICE,
					header.clone(),
					nodes.clone(),
				),
				DispatchError::BadOrigin
			);
		}
		assert!(!StateProofs::<Test>::get(s, (0, ALICE)).unwrap().challenged);

		let vote_target = b0;
		let vote_hash = header.hash();
		let vote_input = GrandpaVoteInput {
			set_id: 0,
			round: 1,
			target_hash: vote_hash,
			target_number: vote_target,
		};
		let vote_sig = sign_precommit(ALICE, 1, 0, vote_hash, vote_target);
		for bad_origin in [RuntimeOrigin::signed(ALICE), RuntimeOrigin::root()] {
			assert_noop!(
				Validator::submit_grandpa_vote(
					bad_origin,
					vote_input,
					vote_sig.clone(),
					grandpa_id(ALICE),
				),
				DispatchError::BadOrigin
			);
		}
		assert!(!VotedThisSession::<Test>::contains_key(ALICE));

		let (commit, anc) = build_commit(&[ALICE], 0, 1, 1);
		for bad_origin in [RuntimeOrigin::signed(ALICE), RuntimeOrigin::root()] {
			assert_noop!(
				Validator::anchor_grandpa_commit(bad_origin, 0, 1, commit.clone(), anc.clone()),
				DispatchError::BadOrigin
			);
		}
		assert_eq!(last_anchored_block(), 0);

		let mut queued = vec![ALICE];
		run_to_block(period);
		rotate_session(0, &mut queued);
		run_to_block(period + 2);
		let stall_hash = block_hash_for(period + 1);
		let stall_input = StallPrevoteInput {
			session_index: 1,
			set_id: 0,
			round: 2,
			target_hash: stall_hash,
			target_number: period + 1,
		};
		let stall_sig = sign_prevote(ALICE, 2, 0, stall_hash, period + 1);
		for bad_origin in [RuntimeOrigin::signed(ALICE), RuntimeOrigin::root()] {
			assert_noop!(
				Validator::submit_stall_prevote(
					bad_origin,
					stall_input,
					stall_sig.clone(),
					grandpa_id(ALICE),
				),
				DispatchError::BadOrigin
			);
		}
		assert!(!StallPrevotes::<Test>::contains_key(1, ALICE));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn lock_rejects_arithmetic_overflow_on_top_up_and_rejoin() {
	let bond = min_bond();
	let cooldown = cooldown_period();
	let room = Balance::MAX - bond;
	new_test_ext(vec![(ALICE, bond * 3), (BOB, bond * 3)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE]);

		assert_noop!(
			Validator::lock(RuntimeOrigin::signed(ALICE), room),
			Error::<Test>::InsufficientBalance
		);
		assert_noop!(
			Validator::lock(RuntimeOrigin::signed(ALICE), room + 1),
			Error::<Test>::ArithmeticOverflow
		);
		assert_eq!(ValidatorBonds::<Test>::get(ALICE).unwrap().amount, bond);
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond * 2);

		let exit_block = System::block_number();
		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(BOB)));
		let bob_before = ValidatorBonds::<Test>::get(BOB).unwrap();
		assert_eq!(bob_before.status, ValidatorStatus::ExitRequested);
		assert!(bob_before.unlock_block.is_some());

		run_to_block(session_period());
		rotate_session(0, &mut vec![ALICE]);
		run_to_block(exit_block + cooldown + 1);
		assert_noop!(
			Validator::lock(RuntimeOrigin::signed(BOB), room),
			Error::<Test>::InsufficientBalance
		);
		assert_noop!(
			Validator::lock(RuntimeOrigin::signed(BOB), room + 1),
			Error::<Test>::ArithmeticOverflow
		);
		assert_eq!(ValidatorBonds::<Test>::get(BOB), Some(bob_before));
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond * 2);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn pending_validator_clearing_keys_before_rotation_is_dropped_and_unbonded() {
	let bond = min_bond();
	let period = session_period();
	let cooldown = cooldown_period();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);

		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		assert_eq!(PendingValidators::<Test>::get().into_inner(), vec![BOB]);

		MissingSessionKeys::mutate(|s| {
			s.insert(BOB);
		});
		let mut queued = vec![ALICE];
		run_to_block(period);
		anchor_commit(&[ALICE], period - 5, 1);
		System::reset_events();
		rotate_session(0, &mut queued);

		assert!(PendingValidators::<Test>::get().is_empty());
		assert_eq!(DesiredValidators::<Test>::get().into_inner(), vec![ALICE]);
		let expected_unlock = expected_unlock_block(period);
		assert_eq!(
			ValidatorBonds::<Test>::get(BOB),
			Some(BondInfo {
				amount: bond,
				unlock_block: Some(expected_unlock),
				status: ValidatorStatus::ExitRequested,
			}),
		);
		assert_eq!(RejoinCooldown::<Test>::get(BOB), Some(period + cooldown));
		assert!(UnbondingAt::<Test>::contains_key(expected_unlock, BOB));
		assert_eq!(TotalUnbondingCount::<Test>::get(), 1);
		System::assert_has_event(
			Event::UnbondingScheduled {
				who: BOB,
				amount: bond,
				unlock_block: expected_unlock,
			}
			.into(),
		);
		System::assert_has_event(Event::PendingValidatorDropped { who: BOB }.into());
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn unbonding_payout_scan_caps_at_max_buckets_per_session() {
	let bond = min_bond();
	let period = session_period();
	let unbond = unbonding_duration();
	let max_scan = u64::from(crate::MAX_UNBONDING_BUCKETS_SCANNED);

	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2), (CHARLIE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(CHARLIE), bond));
		seat_initial_validators(&[CHARLIE]);
		let mut queued = vec![CHARLIE];

		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(ALICE)));
		let early_unlock = ValidatorBonds::<Test>::get(ALICE).unwrap().unlock_block.unwrap();
		assert_eq!(UnbondingCursor::<Test>::get(), early_unlock);
		assert_eq!(TotalUnbondingCount::<Test>::get(), 1);

		let target_unlock = early_unlock + (max_scan + 1) * period;
		let bob_exit_block = target_unlock - unbond;
		System::set_block_number(bob_exit_block);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(BOB)));
		assert_eq!(ValidatorBonds::<Test>::get(BOB).unwrap().unlock_block, Some(target_unlock));
		assert_eq!(TotalUnbondingCount::<Test>::get(), 2);
		assert_eq!(UnbondingCursor::<Test>::get(), early_unlock);

		// Cancel ALICE's early unbonding so TotalUnbondingCount stays 1 while cursor stays pinned.
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), 0));
		assert_eq!(TotalUnbondingCount::<Test>::get(), 1);
		assert_eq!(UnbondingCursor::<Test>::get(), early_unlock);
		assert!(!UnbondingAt::<Test>::contains_key(early_unlock, ALICE));
		assert!(UnbondingAt::<Test>::contains_key(target_unlock, BOB));
		assert_ok!(Validator::do_try_state());

		let finalized_first = target_unlock + 2;
		System::set_block_number(finalized_first);
		run_to_block(finalized_first + 1);
		anchor_commit(&[CHARLIE], finalized_first, 1);

		let bob_before = Balances::free_balance(BOB);
		System::reset_events();
		rotate_session(0, &mut queued);

		assert_eq!(UnbondingCursor::<Test>::get(), early_unlock + max_scan * period);
		assert_eq!(TotalUnbondingCount::<Test>::get(), 1);
		assert_eq!(Balances::free_balance(BOB), bob_before);
		assert_eq!(ValidatorBonds::<Test>::get(BOB).unwrap().unlock_block, Some(target_unlock));
		assert!(!System::events().iter().any(|r| matches!(
			r.event,
			RuntimeEvent::Validator(Event::BondRefunded { who: BOB, .. })
		)));
		assert_ok!(Validator::do_try_state());

		let finalized_second = finalized_first + 2;
		run_to_block(finalized_second + 1);
		anchor_commit(&[CHARLIE], finalized_second, 2);

		System::reset_events();
		rotate_session(1, &mut queued);

		assert!(ValidatorBonds::<Test>::get(BOB).is_none());
		assert_eq!(Balances::free_balance(BOB), bob_before + bond);
		assert_eq!(TotalUnbondingCount::<Test>::get(), 0);
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond * 2);
		System::assert_has_event(Event::BondRefunded { who: BOB, amount: bond }.into());
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn pending_grandpa_change_blocks_rejoin_while_departed_validator_remains_in_active_set() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![(ALICE, bond * 3), (BOB, bond * 3)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);
		let mut queued = vec![ALICE, BOB];

		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(BOB)));
		let cooldown_deadline = RejoinCooldown::<Test>::get(BOB).unwrap();

		run_to_block(period);
		anchor_commit(&[ALICE, BOB], period - 2, 1);
		rotate_session(0, &mut queued);

		run_to_block(period * 2);
		anchor_commit(&[ALICE, BOB], period * 2 - 2, 2);
		begin_session_rotation(1, &mut queued);

		assert!(System::block_number() > cooldown_deadline);
		assert!(HasPendingGrandpaChange::get());
		assert_eq!(CurrentSetId::get(), 1);
		assert_eq!(Validator::active_grandpa_set_id(), 0);
		assert!(!SittingValidators::get().contains(&BOB));
		assert!(!QueuedValidators::get().contains(&BOB));
		assert!(GrandpaAuthoritySets::<Test>::get(1)
			.unwrap()
			.members
			.iter()
			.all(|m| m.owner != Some(BOB)));
		assert!(GrandpaAuthoritySets::<Test>::get(0)
			.unwrap()
			.members
			.iter()
			.any(|m| m.owner == Some(BOB)));

		let expected_unlock = expected_unlock_block(period * 2);
		let expected_bond = BondInfo {
			amount: bond,
			unlock_block: Some(expected_unlock),
			status: ValidatorStatus::ExitRequested,
		};
		assert_eq!(ValidatorBonds::<Test>::get(BOB), Some(expected_bond.clone()));

		assert_noop!(
			Validator::lock(RuntimeOrigin::signed(BOB), 0),
			Error::<Test>::AlreadyValidator
		);
		assert_eq!(ValidatorBonds::<Test>::get(BOB), Some(expected_bond));
		assert!(PendingValidators::<Test>::get().is_empty());
		assert_eq!(TotalUnbondingCount::<Test>::get(), 1);
		assert_ok!(Validator::do_try_state());

		enact_pending_grandpa_change();
		assert_eq!(Validator::active_grandpa_set_id(), 1);
		System::reset_events();
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), 0));
		assert_eq!(
			ValidatorBonds::<Test>::get(BOB),
			Some(BondInfo {
				amount: bond,
				unlock_block: None,
				status: ValidatorStatus::Active,
			}),
		);
		assert!(RejoinCooldown::<Test>::get(BOB).is_none());
		assert_eq!(TotalUnbondingCount::<Test>::get(), 0);
		assert_eq!(PendingValidators::<Test>::get().into_inner(), vec![BOB]);
		System::assert_last_event(
			Event::ValidatorBonded {
				who: BOB,
				added: 0,
				total_bond: bond,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn pending_grandpa_change_defers_unbonding_refund_while_validator_remains_in_active_set() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![(ALICE, bond * 3), (BOB, bond * 3)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);
		let mut queued = vec![ALICE, BOB];

		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(BOB)));

		run_to_block(period);
		anchor_commit(&[ALICE, BOB], period - 1, 1);
		rotate_session(0, &mut queued);

		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);
		assert!(!SittingValidators::get().contains(&BOB));
		assert!(!QueuedValidators::get().contains(&BOB));
		// A migrated exit can already be scheduled while GRANDPA still lags the sitting set.
		Validator::schedule_unbonding(&BOB, System::block_number());
		let unlock_block = ValidatorBonds::<Test>::get(BOB)
			.unwrap()
			.unlock_block
			.unwrap();
		while System::block_number() + period < unlock_block {
			run_to_block(System::block_number() + period);
			rotate_session(CurrentSession::get(), &mut queued);
		}
		run_to_block(unlock_block);
		assert_eq!(
			forced_rotate(CurrentSession::get(), &mut queued, last_anchored_block(), 1),
			1
		);
		run_to_block(unlock_block + 1);
		assert!(HasPendingGrandpaChange::get());
		assert_eq!(Validator::active_grandpa_set_id(), 0);
		assert_eq!(UnbondingCursor::<Test>::get(), unlock_block);
		assert_eq!(Balances::inactive_issuance(), bond * 2);
		let bob_before = Balances::free_balance(BOB);
		System::reset_events();
		// Isolate the live-duty defense for a change delayed past maturity.
		Validator::process_unbonding_payouts(true, unlock_block);

		let rescheduled = expected_session_boundary(unlock_block + 1);
		assert_eq!(Balances::free_balance(BOB), bob_before);
		assert_eq!(UnbondingCursor::<Test>::get(), rescheduled);
		assert_eq!(Balances::inactive_issuance(), bond * 2);
		assert_eq!(
			ValidatorBonds::<Test>::get(BOB).unwrap().unlock_block,
			Some(rescheduled)
		);
		assert!(!UnbondingAt::<Test>::contains_key(unlock_block, BOB));
		assert!(UnbondingAt::<Test>::contains_key(rescheduled, BOB));
		assert_eq!(TotalUnbondingCount::<Test>::get(), 1);
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond * 2);
		assert!(!System::events().iter().any(|r| matches!(
			r.event,
			RuntimeEvent::Validator(Event::BondRefunded { who: BOB, .. })
		)));
		assert_ok!(Validator::do_try_state());

		run_to_block(System::block_number() + 1);
		assert_eq!(Validator::active_grandpa_set_id(), 1);
		run_to_block(rescheduled);
		anchor_commit(&[ALICE], rescheduled - 1, 3);
		rotate_session(CurrentSession::get(), &mut queued);
		run_to_block(rescheduled + period);
		anchor_commit(&[ALICE], rescheduled + period - 1, 4);
		System::reset_events();
		rotate_session(CurrentSession::get(), &mut queued);
		assert_eq!(Balances::inactive_issuance(), bond);
		assert_eq!(UnbondingCursor::<Test>::get(), rescheduled + period);

		assert!(ValidatorBonds::<Test>::get(BOB).is_none());
		assert_eq!(Balances::free_balance(BOB), bob_before + bond);
		assert_eq!(TotalUnbondingCount::<Test>::get(), 0);
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond);
		System::assert_has_event(
			Event::BondRefunded {
				who: BOB,
				amount: bond,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn quality_status_tracks_session_anchoring_stall_and_forced_window() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_eq!(
			Validator::quality_status(),
			crate::QualityStatus {
				session_index: 0,
				start_block: 0,
				anchored_block: 0,
				anchored_set_id: 0,
				anchored_round: 0,
				stalled_sessions: 0,
				active_set_id: 0,
				max_active_set_id: 0,
			},
		);

		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE]);
		let mut queued = vec![ALICE];

		assert_eq!(
			Validator::quality_status(),
			crate::QualityStatus {
				session_index: 0,
				start_block: 1,
				anchored_block: 0,
				anchored_set_id: 0,
				anchored_round: 0,
				stalled_sessions: 0,
				active_set_id: 0,
				max_active_set_id: 0,
			},
		);

		run_to_block(period - 2);
		anchor_commit(&[ALICE], period - 4, 3);
		assert_eq!(
			Validator::quality_status(),
			crate::QualityStatus {
				session_index: 0,
				start_block: 1,
				anchored_block: period - 4,
				anchored_set_id: 0,
				anchored_round: 3,
				stalled_sessions: 0,
				active_set_id: 0,
				max_active_set_id: 0,
			},
		);

		run_to_block(period);
		rotate_session(0, &mut queued);
		run_to_block(period + 4);
		anchor_commit(&[ALICE], period + 2, 4);

		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		assert_eq!(
			Validator::quality_status(),
			crate::QualityStatus {
				session_index: 2,
				start_block: period * 2,
				anchored_block: period + 2,
				anchored_set_id: 0,
				anchored_round: 4,
				stalled_sessions: 0,
				active_set_id: 1,
				max_active_set_id: 1,
			},
		);

		run_to_block(period * 3);
		rotate_session(2, &mut queued);
		assert_eq!(
			Validator::quality_status(),
			crate::QualityStatus {
				session_index: 3,
				start_block: period * 3,
				anchored_block: period + 2,
				anchored_set_id: 0,
				anchored_round: 4,
				stalled_sessions: 1,
				active_set_id: 1,
				max_active_set_id: 1,
			},
		);

		run_to_block(period * 4);
		forced_rotate(3, &mut queued, period + 2, 5);
		assert!(HasPendingGrandpaChange::get());
		assert_eq!(crate::UnsettledForcedSet::<Test>::get().unwrap().superseded_count, 1);
		assert_eq!(
			Validator::quality_status(),
			crate::QualityStatus {
				session_index: 4,
				start_block: period * 4,
				anchored_block: period + 2,
				anchored_set_id: 0,
				anchored_round: 4,
				stalled_sessions: 2,
				active_set_id: 0,
				max_active_set_id: 1,
			},
		);

		run_to_block(period * 4 + 6);
		assert!(!HasPendingGrandpaChange::get());
		assert_eq!(
			Validator::quality_status(),
			crate::QualityStatus {
				session_index: 4,
				start_block: period * 4,
				anchored_block: period + 2,
				anchored_set_id: 0,
				anchored_round: 4,
				stalled_sessions: 2,
				active_set_id: 1,
				max_active_set_id: 2,
			},
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn a_superseded_owner_keeps_grandpa_duty_through_the_enactment_block() {
	use crate::session::DutyScope;

	super::grandpa_forced_window::with_departing_standard_owner(|queued, median| {
		let scheduled = System::block_number();
		let enact = scheduled + 1;
		assert_eq!(forced_rotate(CurrentSession::get(), queued, median, 1), 1);
		let unlock = expected_unlock_block(enact);
		assert_ne!(unlock, expected_unlock_block(scheduled));
		assert_eq!(ValidatorBonds::<Test>::get(BOB).unwrap().unlock_block, Some(unlock));
		assert!(UnbondingAt::<Test>::contains_key(unlock, BOB));
		assert!(!Validator::has_duty(&BOB, DutyScope::Scheduled));
		for block in [scheduled, enact] {
			run_to_block(block);
			assert!(Validator::collect_duty_accounts(DutyScope::ScheduledOrActiveGrandpa).contains(&BOB));
			assert_noop!(Validator::lock(RuntimeOrigin::signed(BOB), 0), Error::<Test>::AlreadyValidator);
		}
		run_to_block(enact + 1);
		assert!(!Validator::collect_duty_accounts(DutyScope::ScheduledOrActiveGrandpa).contains(&BOB));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), 0));
		assert!(!UnbondingAt::<Test>::contains_key(unlock, BOB));
		assert_eq!(PendingValidators::<Test>::get().into_inner(), [BOB]);
		assert_ok!(Validator::do_try_state());
	});
}
