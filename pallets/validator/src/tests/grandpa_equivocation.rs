use super::*;

#[test]
fn equivocation_slashes_during_unbonding_and_deduplicates_reports() {
	let bond = min_bond();
	let ed = existential_deposit();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2), (TREASURY, ed)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE]);

		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(BOB)));
		assert_eq!(TotalUnbondingCount::<Test>::get(), 1);

		let treasury_before = Balances::free_balance(TREASURY);
		let deposits_before = TreasuryDepositCount::get();
		let bob_key = grandpa_id(BOB);
		System::reset_events();
		assert!(Validator::report_equivocation(0, &BOB, &bob_key));
		assert!(Validator::is_known_equivocation(0, &BOB, &bob_key));
		assert!(!Validator::report_equivocation(0, &BOB, &bob_key));
		assert_eq!(TreasuryDepositCount::get(), deposits_before + 1);

		assert_eq!(Balances::free_balance(TREASURY), treasury_before + bond);
		assert_eq!(TotalUnbondingCount::<Test>::get(), 0);
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond);
		assert_eq!(Balances::inactive_issuance(), bond);
		assert!(ValidatorBonds::<Test>::get(BOB).is_none());
		assert_eq!(
			RejoinCooldown::<Test>::get(BOB),
			Some(System::block_number() + cooldown_period()),
		);
		System::assert_has_event(Event::EquivocationReported { who: BOB }.into());
		System::assert_has_event(
			Event::ValidatorSlashed {
				who: BOB,
				amount: bond,
				reason: KickReason::Equivocation,
			}
			.into(),
		);
		System::assert_has_event(
			Event::ValidatorKicked {
				who: BOB,
				reason: KickReason::Equivocation,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn report_equivocation_deduplicates_per_account_key_and_legacy_set_without_bloat() {
	let bond = min_bond();
	let ed = existential_deposit();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2), (TREASURY, ed)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);

		let bob_key = grandpa_id(BOB);
		let treasury_before = Balances::free_balance(TREASURY);
		System::reset_events();
		assert!(Validator::report_equivocation(0, &BOB, &bob_key));
		assert_eq!(Balances::free_balance(TREASURY), treasury_before + bond);
		System::assert_has_event(Event::EquivocationReported { who: BOB }.into());
		assert!(Validator::is_known_equivocation(0, &BOB, &bob_key));
		assert!(crate::EquivocatedAuthorities::<Test>::contains_key(&bob_key));
		assert!(crate::EquivocatedAccountKeys::<Test>::contains_key((BOB, bob_key.clone())));
		assert_eq!(EquivocatedSetIds::<Test>::iter().count(), 0);

		assert!(!Validator::report_equivocation(0, &BOB, &bob_key));
		assert_eq!(crate::EquivocatedAccountKeys::<Test>::iter().count(), 1);

		assert!(Validator::is_known_equivocation(1, &BOB, &bob_key));
		assert!(!Validator::report_equivocation(1, &BOB, &bob_key));
		let bob_rotated = rotated_grandpa_id(BOB, 1);
		assert!(!Validator::is_known_equivocation(1, &BOB, &bob_rotated));
		assert!(Validator::report_equivocation(1, &BOB, &bob_rotated));
		assert_eq!(Balances::free_balance(TREASURY), treasury_before + bond);
		assert!(Validator::is_known_equivocation(1, &BOB, &bob_rotated));
		assert_eq!(crate::EquivocatedAccountKeys::<Test>::iter().count(), 2);
		assert_eq!(EquivocatedSetIds::<Test>::iter().count(), 0);

		Validator::record_legacy_equivocation(2, &ALICE);
		assert!(Validator::is_known_equivocation(2, &ALICE, &grandpa_id(ALICE)));
		assert!(!Validator::is_known_equivocation(3, &ALICE, &grandpa_id(ALICE)));
		assert!(!Validator::report_equivocation(2, &ALICE, &rotated_grandpa_id(ALICE, 1)));
		assert!(EquivocatedSetIds::<Test>::contains_key(2, ALICE));
		assert_eq!(EquivocatedSetIds::<Test>::iter().count(), 1);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn accomplice_cannot_reuse_equivocated_authority_key_via_lock_or_session_rotation() {
	use crate::SessionInterface;

	let bond = min_bond();
	let ed = existential_deposit();
	let period = session_period();
	let w = expected_weight(bond);
	new_test_ext(vec![
		(ALICE, bond * 3),
		(BOB, bond * 3),
		(CHARLIE, bond * 3),
		(DAVE, bond * 3),
		(TREASURY, ed),
	])
	.execute_with(|| {
		for who in [ALICE, BOB, DAVE] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		seat_initial_validators(&[ALICE, BOB, DAVE]);
		let mut queued = vec![ALICE, BOB, DAVE];

		run_to_block(12);
		anchor_commit(&[ALICE, BOB, DAVE], 10, 1);

		let compromised_key = grandpa_id(BOB);
		run_to_block(period);
		Validator::note_grandpa_set_change(
			0,
			1,
			period,
			vec![
				(ALICE, grandpa_id(ALICE), w),
				(BOB, compromised_key.clone(), w),
				(DAVE, grandpa_id(DAVE), w),
			],
		);
		CurrentSetId::set(1);

		System::reset_events();
		assert!(Validator::report_equivocation(1, &BOB, &compromised_key));
		System::assert_has_event(Event::EquivocationReported { who: BOB }.into());
		MissingSessionKeys::mutate(|s| {
			s.insert(BOB);
		});

		NextGrandpaKeys::mutate(|m| {
			m.insert(CHARLIE, compromised_key.clone());
		});
		assert!(!Validator::has_usable_keys(&CHARLIE));
		assert_noop!(
			Validator::lock(RuntimeOrigin::signed(CHARLIE), bond),
			Error::<Test>::SessionKeysNotRegistered
		);
		assert!(ValidatorBonds::<Test>::get(CHARLIE).is_none());

		NextGrandpaKeys::mutate(|m| {
			m.insert(DAVE, compromised_key.clone());
		});
		assert!(!Validator::has_usable_keys(&DAVE));

		let planned = rotate_session(0, &mut queued);
		assert_eq!(planned, Some(vec![ALICE]));
		assert_eq!(DesiredValidators::<Test>::get().into_inner(), vec![ALICE]);
		assert_eq!(ValidatorBonds::<Test>::get(DAVE).unwrap().status, ValidatorStatus::ExitRequested);
		assert_eq!(MockSession::queued_grandpa_keys(), vec![(ALICE, grandpa_id(ALICE))]);

		// Feed a raw queued key list containing compromised_key directly through forced_rotate -> on_new_grandpa_session.
		run_to_block(period * 2);
		QueuedGrandpaKeys::set(vec![
			(ALICE, grandpa_id(ALICE)),
			(CHARLIE, compromised_key.clone()),
			(DAVE, compromised_key.clone()),
		]);
		let forced_id = forced_rotate(1, &mut queued, 12, 0);
		assert_eq!(forced_id, 1);
		let forced_rec = GrandpaAuthoritySets::<Test>::get(1).unwrap();
		assert_eq!(forced_rec.members.len(), 1);
		assert_eq!(forced_rec.members[0].owner, Some(ALICE));
		assert_eq!(forced_rec.members[0].authority_id, grandpa_id(ALICE));
		assert!(forced_rec.members.iter().all(|m| {
			m.authority_id != compromised_key && m.owner != Some(CHARLIE) && m.owner != Some(DAVE)
		}));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn equivocator_must_rotate_key_after_cooldown_and_old_key_replay_cannot_slash_new_bond() {
	let bond = min_bond();
	let ed = existential_deposit();
	let period = session_period();
	let w = expected_weight(bond);
	new_test_ext(vec![
		(ALICE, bond * 4),
		(BOB, bond * 4),
		(TREASURY, ed),
	])
	.execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);
		let mut queued = vec![ALICE, BOB];

		run_to_block(12);
		anchor_commit(&[ALICE, BOB], 10, 1);

		let old_key = grandpa_id(BOB);
		let fresh_key = rotated_grandpa_id(BOB, 1);
		run_to_block(period);
		Validator::note_grandpa_set_change(
			0,
			1,
			period,
			vec![(ALICE, grandpa_id(ALICE), w), (BOB, old_key.clone(), w)],
		);
		CurrentSetId::set(1);

		assert!(Validator::report_equivocation(1, &BOB, &old_key));
		let deadline = RejoinCooldown::<Test>::get(BOB).unwrap();

		rotate_session(0, &mut queued);
		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		Validator::note_grandpa_set_change(
			1,
			2,
			period * 2,
			vec![(ALICE, grandpa_id(ALICE), w)],
		);
		CurrentSetId::set(2);
		assert!(ValidatorBonds::<Test>::get(BOB).is_none());
		assert_ok!(Validator::do_try_state());

		run_to_block(deadline + 1);
		assert_noop!(
			Validator::lock(RuntimeOrigin::signed(BOB), bond),
			Error::<Test>::SessionKeysNotRegistered
		);

		NextGrandpaKeys::mutate(|m| {
			m.insert(BOB, fresh_key.clone());
		});
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		let treasury_before_replay = Balances::free_balance(TREASURY);

		assert!(Validator::is_known_equivocation(1, &BOB, &old_key));
		assert!(!Validator::report_equivocation(1, &BOB, &old_key));
		assert_eq!(ValidatorBonds::<Test>::get(BOB).unwrap().amount, bond);
		assert_eq!(Balances::free_balance(TREASURY), treasury_before_replay);

		StalledSessions::<Test>::put(1);
		let forced_id = Validator::note_grandpa_forced_change(
			CurrentSetId::get(),
			3,
			12,
			System::block_number(),
			vec![(ALICE, grandpa_id(ALICE), w), (BOB, fresh_key.clone(), w)],
		);
		CurrentSetId::set(forced_id);
		assert_eq!(forced_id, 1);
		assert!(Validator::is_equivocated_authority(&old_key));
		assert!(Validator::resolve_equivocation_set_record(1, &old_key, 1).is_some());
		assert!(Validator::is_known_equivocation(1, &BOB, &old_key));
		assert!(!Validator::report_equivocation(1, &BOB, &old_key));
		assert!(Validator::resolve_equivocation_set_record(1, &old_key, 3).is_none());
		assert_eq!(Validator::resolve_stall_authority_owner(1, &old_key), None);

		assert!(Validator::resolve_equivocation_set_record(1, &fresh_key, 3).is_some());
		assert!(Validator::resolve_equivocation_set_record(1, &fresh_key, 1).is_none());
		assert!(!Validator::is_known_equivocation(1, &BOB, &fresh_key));
		assert!(Validator::report_equivocation(1, &BOB, &fresh_key));
		assert_eq!(Balances::free_balance(TREASURY), treasury_before_replay + bond);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn historical_equivocation_by_exited_owner_revokes_sitting_key_reuser_cleanly() {
	let bond = min_bond();
	let ed = existential_deposit();
	let period = session_period();
	let unbond = unbonding_duration();
	new_test_ext(vec![
		(ALICE, bond * 3),
		(BOB, bond * 4),
		(CHARLIE, bond * 3),
		(TREASURY, ed),
	])
	.execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(CHARLIE), bond));
		seat_initial_validators(&[ALICE, CHARLIE]);
		let mut queued = vec![ALICE, CHARLIE];

		let shared_key = grandpa_id(CHARLIE);
		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(CHARLIE)));

		run_to_block(period);
		anchor_commit(&[ALICE, CHARLIE], period - 5, 1);
		rotate_session(0, &mut queued);

		run_to_block(period * 2);
		anchor_commit(&[ALICE, CHARLIE], period * 2 - 5, 2);
		rotate_session(1, &mut queued);

		let refund_end = period * 2 + unbond + period;
		let refund_sess = (refund_end / period) as u32 - 1;
		CurrentSession::set(refund_sess);
		run_to_block(refund_end);
		anchor_commit(&[ALICE], refund_end - 5, 3);
		rotate_session(refund_sess, &mut queued);
		assert!(ValidatorBonds::<Test>::get(CHARLIE).is_none());
		assert!(GrandpaAuthoritySets::<Test>::get(0).is_some());

		NextGrandpaKeys::mutate(|m| {
			m.insert(BOB, shared_key.clone());
		});
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond * 2));

		let s_join = CurrentSession::get();
		let h_join = System::block_number() + period;
		run_to_block(h_join);
		anchor_commit(&[ALICE], h_join - 5, 4);
		rotate_session(s_join, &mut queued);

		let s_sit = CurrentSession::get();
		let h_sit = System::block_number() + period;
		run_to_block(h_sit);
		anchor_commit(&[ALICE], h_sit - 5, 5);
		rotate_session(s_sit, &mut queued);

		assert_eq!(SittingValidators::get(), vec![ALICE, BOB]);
		assert_eq!(SessionGrandpaOwner::<Test>::get(&shared_key), Some(BOB));
		assert!(SessionValidators::<Test>::contains_key(BOB));
		assert_ok!(Validator::do_try_state());

		let treasury_before = Balances::free_balance(TREASURY);
		assert!(Validator::report_equivocation(0, &CHARLIE, &shared_key));
		assert!(Validator::is_equivocated_authority(&shared_key));
		assert_eq!(SessionGrandpaOwner::<Test>::get(&shared_key), None);
		assert!(!SessionValidators::<Test>::contains_key(BOB));
		let vote = GrandpaVoteInput {
			set_id: Validator::active_grandpa_set_id(),
			round: 1,
			target_number: h_sit,
			target_hash: block_hash_for(h_sit),
		};
		assert_eq!(
			Validator::classify_grandpa_vote(&vote, &shared_key),
			crate::GrandpaVoteEligibility::Ineligible,
		);
		assert_eq!(Validator::challenge_blocks_for(&BOB), None);
		assert_eq!(Balances::free_balance(TREASURY), treasury_before);
		assert_eq!(
			ValidatorBonds::<Test>::get(BOB),
			Some(BondInfo {
				amount: bond * 2,
				unlock_block: None,
				status: ValidatorStatus::Active,
			}),
		);
		assert_ok!(Validator::do_try_state());

		let next_h = System::block_number() + 2;
		run_to_block(next_h);
		let vote_target = next_h - 1;
		let vote_hash = block_hash_for(vote_target);
		assert_noop!(
			Validator::submit_grandpa_vote(
				RuntimeOrigin::none(),
				GrandpaVoteInput {
					set_id: CurrentSetId::get(),
					round: 6,
					target_hash: vote_hash,
					target_number: vote_target,
				},
				sign_precommit(CHARLIE, 6, CurrentSetId::get(), vote_hash, vote_target),
				shared_key,
			),
			Error::<Test>::UnknownAuthority
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn cross_set_old_key_equivocation_protects_rotated_relock_while_slashing_accomplice() {
	use codec::Decode;
	use sp_consensus_grandpa::EquivocationProof;

	let bond = min_bond();
	let ed = existential_deposit();
	let period = session_period();
	let k1_pair = grandpa_pair(BOB);
	let k1 = grandpa_id(BOB);
	let k2 = rotated_grandpa_id(BOB, 1);
	let make_k1_proof = |set_id: SetId, round: u64| -> EquivocationProof<H256, u64> {
		let first_vote = Prevote::<MockHeader> {
			target_hash: H256::repeat_byte(0x41),
			target_number: 5,
		};
		let second_vote = Prevote::<MockHeader> {
			target_hash: H256::repeat_byte(0x42),
			target_number: 5,
		};
		let first_sig = sign_prevote_with(&k1_pair, round, set_id, first_vote.target_hash, 5);
		let second_sig = sign_prevote_with(&k1_pair, round, set_id, second_vote.target_hash, 5);
		let encoded = (
			set_id,
			0u8,
			round,
			k1.clone(),
			(first_vote, first_sig),
			(second_vote, second_sig),
		)
			.encode();
		EquivocationProof::<H256, u64>::decode(&mut &encoded[..]).unwrap()
	};

	new_test_ext(vec![
		(ALICE, bond * 6),
		(BOB, bond * 4),
		(CHARLIE, bond * 4),
		(TREASURY, ed),
	])
	.execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond * 5));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);
		let mut queued = vec![ALICE, BOB];

		NextGrandpaKeys::mutate(|m| {
			m.insert(BOB, k2.clone());
			m.insert(CHARLIE, k1.clone());
		});
		assert_ok!(Validator::lock(RuntimeOrigin::signed(CHARLIE), bond));

		run_to_block(period);
		anchor_commit(&[ALICE, BOB], period - 5, 1);
		rotate_session(0, &mut queued);

		run_to_block(period * 2);
		anchor_commit(&[ALICE, BOB], period * 2 - 5, 2);
		rotate_session(1, &mut queued);

		assert_eq!(CurrentSetId::get(), 1);
		let set0 = GrandpaAuthoritySets::<Test>::get(0).unwrap();
		let set1 = GrandpaAuthoritySets::<Test>::get(1).unwrap();
		assert!(set0.members.iter().any(|m| m.owner == Some(BOB) && m.authority_id == k1));
		assert!(set0.members.iter().all(|m| m.owner != Some(CHARLIE)));
		assert!(set1.members.iter().any(|m| m.owner == Some(BOB) && m.authority_id == k2));
		assert!(set1.members.iter().any(|m| m.owner == Some(CHARLIE) && m.authority_id == k1));
		assert_eq!(set1.members.iter().filter(|m| m.authority_id == k1).count(), 1);

		let treasury_before = Balances::free_balance(TREASURY);
		let bob_key_proof = Validator::prove_equivocation_for_set(0, &k1).unwrap();
		assert_ok!(Validator::process_equivocation_evidence(
			make_k1_proof(0, 1),
			&bob_key_proof,
			|_, _, _| None,
		));
		assert_eq!(Balances::free_balance(TREASURY), treasury_before + bond);
		let cooldown_deadline = RejoinCooldown::<Test>::get(BOB).unwrap();

		run_to_block(period * 3);
		anchor_commit(&[ALICE], period * 3 - 5, 3);
		rotate_session(2, &mut queued);
		run_to_block(period * 4);
		anchor_commit(&[ALICE], period * 4 - 5, 4);
		rotate_session(3, &mut queued);
		if System::block_number() <= cooldown_deadline {
			run_to_block(cooldown_deadline + 1);
		}
		assert!(ValidatorBonds::<Test>::get(BOB).is_none());
		assert!(ValidatorBonds::<Test>::get(CHARLIE).is_some());

		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		let treasury_after_relock = Balances::free_balance(TREASURY);

		assert!(Validator::is_known_equivocation(0, &BOB, &k1));
		assert_eq!(
			Validator::process_equivocation_evidence(make_k1_proof(0, 2), &bob_key_proof, |_, _, _| {
				None
			}),
			Err(crate::EquivocationVerifyError::DuplicateReport),
		);
		assert!(!Validator::report_equivocation(0, &BOB, &k1));
		assert_eq!(
			ValidatorBonds::<Test>::get(BOB),
			Some(BondInfo {
				amount: bond,
				unlock_block: None,
				status: ValidatorStatus::Active,
			}),
		);
		assert_eq!(Balances::free_balance(TREASURY), treasury_after_relock);

		let (resolved_set1, last_sess) =
			Validator::resolve_equivocation_set_record(1, &k1, 2).unwrap();
		assert_eq!(last_sess, 2);
		assert_eq!(
			resolved_set1
				.members
				.iter()
				.find(|m| m.authority_id == k1)
				.and_then(|m| m.owner),
			Some(CHARLIE),
		);
		let charlie_key_proof = Validator::prove_equivocation_for_set(1, &k1).unwrap();
		assert!(!Validator::is_known_equivocation(1, &CHARLIE, &k1));
		assert_ok!(Validator::process_equivocation_evidence(
			make_k1_proof(1, 1),
			&charlie_key_proof,
			|_, _, _| None,
		));
		assert_eq!(Balances::free_balance(TREASURY), treasury_after_relock + bond);
		assert!(ValidatorBonds::<Test>::get(CHARLIE).is_none());
		assert!(Validator::is_known_equivocation(1, &CHARLIE, &k1));
		assert_eq!(ValidatorBonds::<Test>::get(BOB).unwrap().amount, bond);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn oldest_set_self_report_pins_retire_set_to_current_and_blocks_ban_evasion() {
	use crate::GrandpaInterface;

	let bond = min_bond();
	let ed = existential_deposit();
	let period = session_period();
	let cooldown = cooldown_period();
	let w = expected_weight(bond);
	let max_entries = MockSession::max_grandpa_set_id_session_entries();
	let cur_set = max_entries - 1;
	let cur_session = u32::try_from(cur_set).unwrap();
	let next_set = max_entries;
	let next_session = u32::try_from(next_set).unwrap();

	new_test_ext(vec![
		(ALICE, bond * 3),
		(BOB, bond * 3),
		(TREASURY, ed),
	])
	.execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);
		let k1 = grandpa_id(BOB);

		DesiredValidators::<Test>::put(BoundedVec::try_from(vec![ALICE]).unwrap());
		SittingValidators::set(vec![ALICE]);
		QueuedValidators::set(vec![ALICE]);
		CurrentSession::set(cur_session);
		CurrentSetId::set(cur_set);
		MockSetIdSession::mutate(|m| {
			m.insert(cur_set, cur_session);
		});
		Validator::record_grandpa_set(GrandpaSetInput::standard(
			cur_set,
			cur_session,
			period,
			vec![(ALICE, grandpa_id(ALICE), w)],
		));
		Validator::record_session_snapshot_with(
			cur_session,
			period,
			false,
			vec![(ALICE, grandpa_id(ALICE))],
		);
		let report_at = period + 5;
		run_to_block(report_at);

		let treasury_before = Balances::free_balance(TREASURY);
		assert!(Validator::report_equivocation(0, &BOB, &k1));
		assert_eq!(Balances::free_balance(TREASURY), treasury_before + bond);
		assert_eq!(crate::EquivocatedAuthorities::<Test>::get(&k1), Some(cur_set));
		assert_eq!(crate::EquivocatedAccountKeys::<Test>::get((BOB, k1.clone())), Some(cur_set));
		assert!(crate::EquivocationRetireQueue::<Test>::contains_key(cur_set, (&BOB, &k1)));
		assert!(!crate::EquivocationRetireQueue::<Test>::contains_key(0, (&BOB, &k1)));
		assert_ok!(Validator::do_try_state());

		let next_eff = report_at + cooldown + 1;
		Validator::note_grandpa_set_change(
			cur_set,
			next_session,
			next_eff,
			vec![(ALICE, grandpa_id(ALICE), w)],
		);
		CurrentSetId::set(next_set);
		MockSetIdSession::mutate(|m| {
			m.insert(next_set, next_session);
		});
		run_to_block(next_eff + 5);
		let (c_next, anc_next) = build_commit(&[ALICE], next_set, next_eff + 2, 1);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			next_set,
			1,
			c_next,
			anc_next,
		));
		assert_eq!(AnchoredFinality::<Test>::get().set_id, next_set);

		// Evicting set 0 must not retire k1 early, so BOB still cannot re-lock with k1 past cooldown.
		let mut remaining = crate::MAX_EQUIVOCATION_RETIRES_PER_SESSION;
		assert!(Validator::evict_grandpa_set(0, &mut remaining));
		crate::OldestRetainedSetId::<Test>::put(1);
		assert!(GrandpaAuthoritySets::<Test>::get(0).is_none());
		assert!(Validator::is_equivocated_authority(&k1));
		assert!(Validator::is_known_equivocation(0, &BOB, &k1));
		assert_noop!(
			Validator::lock(RuntimeOrigin::signed(BOB), bond),
			Error::<Test>::SessionKeysNotRegistered
		);
		assert!(ValidatorBonds::<Test>::get(BOB).is_none());
		assert_ok!(Validator::do_try_state());

		assert!(Validator::evict_grandpa_set(cur_set, &mut remaining));
		crate::OldestRetainedSetId::<Test>::put(next_set);
		assert!(!Validator::is_equivocated_authority(&k1));
		assert!(!Validator::is_known_equivocation(0, &BOB, &k1));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		assert_eq!(ValidatorBonds::<Test>::get(BOB).unwrap().status, ValidatorStatus::Active);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn pending_forced_change_equivocation_pins_retire_set_across_superseded_shift() {
	let bond = min_bond();
	let ed = existential_deposit();
	let period = session_period();
	let w = expected_weight(bond);
	new_test_ext(vec![
		(ALICE, bond * 3),
		(BOB, bond * 3),
		(CHARLIE, bond * 3),
		(DAVE, bond * 4),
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
		assert_eq!(AnchoredFinality::<Test>::get().set_id, 0);

		run_to_block(period);
		Validator::note_grandpa_set_change(
			0,
			1,
			period,
			vec![
				(ALICE, grandpa_id(ALICE), w),
				(BOB, grandpa_id(BOB), w),
				(CHARLIE, grandpa_id(CHARLIE), w),
				(EVE, grandpa_id(EVE), w),
			],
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
			vec![
				(ALICE, grandpa_id(ALICE), w),
				(BOB, grandpa_id(BOB), w),
				(CHARLIE, grandpa_id(CHARLIE), w),
				(DAVE, grandpa_id(DAVE), w),
			],
		);
		CurrentSetId::set(2);
		MockSetIdSession::mutate(|m| {
			m.insert(2, 2);
		});
		assert_eq!(crate::HighestSeenGrandpaSetId::<Test>::get(), 2);

		run_to_block(period * 2 + 5);
		StalledSessions::<Test>::put(1);
		let delay = 8u64;
		let enact_block = System::block_number() + delay;
		let new_set_id = Validator::note_grandpa_forced_change(
			CurrentSetId::get(),
			3,
			15,
			enact_block,
			vec![
				(ALICE, grandpa_id(ALICE), w),
				(BOB, grandpa_id(BOB), w),
				(CHARLIE, grandpa_id(CHARLIE), w),
				(DAVE, grandpa_id(DAVE), w),
			],
		);
		MockSetIdSession::mutate(|m| {
			m.remove(&2);
			m.insert(new_set_id, 3);
		});
		CurrentSetId::set(new_set_id);
		HasPendingGrandpaChange::set(true);
		PendingGrandpaEnactBlock::set(Some(enact_block));

		assert_eq!(new_set_id, 1);
		assert!(HasPendingGrandpaChange::get());
		let win = crate::UnsettledForcedSet::<Test>::get().expect("forced window active");
		let k = SetId::from(win.superseded_count);
		assert_eq!(k, 2);
		assert_eq!(Validator::max_active_grandpa_set_id(), new_set_id + k - 1);

		let dave_key = grandpa_id(DAVE);
		let treasury_before = Balances::free_balance(TREASURY);
		assert!(Validator::report_equivocation(new_set_id, &DAVE, &dave_key));
		assert_eq!(Balances::free_balance(TREASURY), treasury_before + bond);
		let shifted_target_set = new_set_id + k;
		assert_eq!(
			crate::EquivocatedAuthorities::<Test>::get(&dave_key),
			Some(shifted_target_set),
		);
		assert_eq!(
			crate::EquivocatedAccountKeys::<Test>::get((DAVE, dave_key.clone())),
			Some(shifted_target_set),
		);
		assert!(!crate::EquivocationRetireQueue::<Test>::contains_key(
			shifted_target_set - 1,
			(&DAVE, &dave_key),
		));
		assert!(crate::EquivocationRetireQueue::<Test>::contains_key(
			shifted_target_set,
			(&DAVE, &dave_key),
		));
		assert_ok!(Validator::do_try_state());

		run_to_block(enact_block + 2);
		assert!(!HasPendingGrandpaChange::get());
		let (settled_commit, settled_anc) =
			build_commit(&[ALICE, BOB, CHARLIE], shifted_target_set, enact_block, 1);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			shifted_target_set,
			1,
			settled_commit,
			settled_anc,
		));
		assert!(crate::UnsettledForcedSet::<Test>::get().is_none());
		assert_eq!(CurrentSetId::get(), shifted_target_set);
		assert_eq!(AnchoredFinality::<Test>::get().set_id, shifted_target_set);
		assert_eq!(crate::HighestSeenGrandpaSetId::<Test>::get(), shifted_target_set);

		let next_set = shifted_target_set + 1;
		Validator::note_grandpa_set_change(
			shifted_target_set,
			4,
			enact_block + 5,
			vec![
				(ALICE, grandpa_id(ALICE), w),
				(BOB, grandpa_id(BOB), w),
				(CHARLIE, grandpa_id(CHARLIE), w),
			],
		);
		CurrentSetId::set(next_set);
		MockSetIdSession::mutate(|m| {
			m.insert(next_set, 4);
		});
		run_to_block(enact_block + 8);
		let (next_commit, next_anc) =
			build_commit(&[ALICE, BOB, CHARLIE], next_set, enact_block + 6, 1);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			next_set,
			1,
			next_commit,
			next_anc,
		));
		assert_eq!(AnchoredFinality::<Test>::get().set_id, next_set);

		let mut remaining = crate::MAX_EQUIVOCATION_RETIRES_PER_SESSION;
		for evicted in 0..shifted_target_set {
			assert!(Validator::evict_grandpa_set(evicted, &mut remaining));
		}
		crate::OldestRetainedSetId::<Test>::put(shifted_target_set);
		assert!(Validator::is_equivocated_authority(&dave_key));
		assert!(crate::EquivocatedAccountKeys::<Test>::contains_key((DAVE, dave_key.clone())));
		assert!(Validator::is_known_equivocation(shifted_target_set, &DAVE, &dave_key));
		assert!(!Validator::report_equivocation(shifted_target_set, &DAVE, &dave_key));
		assert_ok!(Validator::do_try_state());

		assert!(Validator::evict_grandpa_set(shifted_target_set, &mut remaining));
		crate::OldestRetainedSetId::<Test>::put(next_set);
		assert!(!Validator::is_equivocated_authority(&dave_key));
		assert!(!crate::EquivocatedAccountKeys::<Test>::contains_key((DAVE, dave_key)));
		assert_ok!(Validator::do_try_state());
	});
}

fn signed_equivocation(
	who: AccountId,
	second_signer: AccountId,
) -> sp_consensus_grandpa::EquivocationProof<H256, u64> {
	signed_equivocation_for_set(who, second_signer, 0)
}

pub(super) fn signed_equivocation_for_set(
	who: AccountId,
	second_signer: AccountId,
	set_id: SetId,
) -> sp_consensus_grandpa::EquivocationProof<H256, u64> {
	use codec::Decode;
	let round = 1u64;
	let first_vote = Prevote::<MockHeader> {
		target_hash: H256::repeat_byte(0x31),
		target_number: 5,
	};
	let second_vote = Prevote::<MockHeader> {
		target_hash: H256::repeat_byte(0x32),
		target_number: 5,
	};
	let first_sig = sign_prevote(who, round, set_id, first_vote.target_hash, 5);
	let second_sig = sign_prevote(second_signer, round, set_id, second_vote.target_hash, 5);
	let encoded = (
		set_id,
		0u8,
		round,
		grandpa_id(who),
		(first_vote, first_sig),
		(second_vote, second_sig),
	)
		.encode();
	sp_consensus_grandpa::EquivocationProof::<H256, u64>::decode(&mut &encoded[..]).unwrap()
}

fn with_equivocation_voters(test: impl FnOnce()) {
	let bond = min_bond();
	let ed = existential_deposit();
	new_test_ext(vec![
		(ALICE, bond * 2),
		(BOB, bond * 2),
		(CHARLIE, bond * 2),
		(TREASURY, ed),
	])
	.execute_with(|| {
		for who in [ALICE, BOB, CHARLIE] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		seat_initial_validators(&[ALICE, BOB, CHARLIE]);
		test();
		assert_ok!(Validator::do_try_state());
	});
}

fn cache_evidence(who: AccountId) -> sp_session::MembershipProof {
	let proof = Validator::prove_equivocation_for_set(0, &grandpa_id(who)).unwrap();
	assert_ok!(Validator::check_equivocation_evidence(
		signed_equivocation(who, who),
		&proof,
		|_, _, _| None
	));
	assert!(crate::VerifiedEquivocationCache::<Test>::exists());
	proof
}

fn assert_bob_slashed_once() {
	let bond = min_bond();
	assert_eq!(
		Balances::free_balance(TREASURY),
		existential_deposit() + bond
	);
	assert_eq!(TotalBondedEscrow::<Test>::get(), bond * 2);
	assert_eq!(Balances::inactive_issuance(), bond * 2);
	assert_eq!(
		ValidatorBonds::<Test>::get(BOB),
		Some(BondInfo {
			amount: 0,
			unlock_block: None,
			status: ValidatorStatus::Kicked,
		})
	);
	assert!(!SessionValidators::<Test>::contains_key(BOB));
	assert!(!SessionGrandpaOwner::<Test>::contains_key(grandpa_id(BOB)));
	assert!(Validator::is_known_equivocation(0, &BOB, &grandpa_id(BOB)));
	assert!(Validator::is_equivocated_authority(&grandpa_id(BOB)));
	System::assert_has_event(Event::EquivocationReported { who: BOB }.into());
	System::assert_has_event(
		Event::ValidatorSlashed {
			who: BOB,
			amount: bond,
			reason: KickReason::Equivocation,
		}
		.into(),
	);
	System::assert_has_event(
		Event::ValidatorKicked {
			who: BOB,
			reason: KickReason::Equivocation,
		}
		.into(),
	);
	assert!(!crate::VerifiedEquivocationCache::<Test>::exists());
}

#[test]
fn cached_equivocation_slashes_its_owner_once() {
	with_equivocation_voters(|| {
		let key = cache_evidence(BOB);
		assert_ok!(Validator::process_equivocation_evidence(
			signed_equivocation(BOB, BOB),
			&key,
			|_, _, _| None
		));
		assert_bob_slashed_once();
	});
}

#[test]
fn forged_evidence_cannot_reuse_another_offenders_verification() {
	with_equivocation_voters(|| {
		cache_evidence(CHARLIE);
		let key = Validator::prove_equivocation_for_set(0, &grandpa_id(BOB)).unwrap();
		assert_eq!(
			Validator::process_equivocation_evidence(
				signed_equivocation(BOB, ALICE),
				&key,
				|_, _, _| None
			),
			Err(crate::EquivocationVerifyError::InvalidEquivocationProof)
		);
		assert!(!crate::VerifiedEquivocationCache::<Test>::exists());
		for who in [BOB, CHARLIE] {
			assert_eq!(
				ValidatorBonds::<Test>::get(who).unwrap().status,
				ValidatorStatus::Active
			);
			assert!(!Validator::is_known_equivocation(0, &who, &grandpa_id(who)));
		}
		assert_eq!(TotalBondedEscrow::<Test>::get(), min_bond() * 3);
		assert_ok!(Validator::process_equivocation_evidence(
			signed_equivocation(BOB, BOB),
			&key,
			|_, _, _| None
		));
		assert_bob_slashed_once();
	});
}

#[test]
fn cached_equivocation_detects_an_intervening_report_in_the_same_block() {
	with_equivocation_voters(|| {
		let key = cache_evidence(BOB);
		assert!(Validator::report_equivocation(0, &BOB, &grandpa_id(BOB)));
		let count = System::events().len();
		assert!(crate::VerifiedEquivocationCache::<Test>::exists());
		assert_eq!(
			Validator::process_equivocation_evidence(
				signed_equivocation(BOB, BOB),
				&key,
				|_, _, _| None
			),
			Err(crate::EquivocationVerifyError::DuplicateReport)
		);
		assert_eq!(System::events().len(), count);
		assert_bob_slashed_once();
	});
}

#[test]
fn failed_equivocation_checks_leave_no_verified_evidence() {
	use crate::EquivocationVerifyError::*;
	with_equivocation_voters(|| {
		let key = Validator::prove_equivocation_for_set(0, &grandpa_id(BOB)).unwrap();
		let mut wrong = key.clone();
		wrong.validator_count -= 1;
		for (signer, proof, expected) in [
			(ALICE, &key, InvalidEquivocationProof),
			(BOB, &wrong, InvalidKeyOwnershipProof),
		] {
			assert_noop!(
				Validator::check_equivocation_evidence(
					signed_equivocation(BOB, signer),
					proof,
					|_, _, _| None
				),
				expected
			);
			assert!(!crate::VerifiedEquivocationCache::<Test>::exists());
			assert_eq!(TotalBondedEscrow::<Test>::get(), min_bond() * 3);
		}
		assert!(Validator::report_equivocation(0, &BOB, &grandpa_id(BOB)));
		assert_noop!(
			Validator::check_equivocation_evidence(signed_equivocation(BOB, BOB), &key, |_, _, _| {
				None
			}),
			DuplicateReport
		);
		assert_bob_slashed_once();
	});
}

#[test]
fn transient_verified_equivocation_cache_clears_across_block_hooks() {
	use frame_support::traits::Hooks;
	with_equivocation_voters(|| {
		cache_evidence(CHARLIE);
		Validator::on_finalize(System::block_number());
		assert!(!crate::VerifiedEquivocationCache::<Test>::exists());
		cache_evidence(CHARLIE);
		Validator::on_initialize(System::block_number() + 1);
		assert!(!crate::VerifiedEquivocationCache::<Test>::exists());
	});
}

#[test]
fn windowed_equivocation_lookup_blocks_pending_set_and_prioritizes_superseded_and_latest_forced() {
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
		seat_initial_validators(&[ALICE, BOB]);
		run_to_block(12);
		anchor_commit(&[ALICE, BOB], 10, 1);

		let std1 = vec![ALICE, EVE];
		DesiredValidators::<Test>::put(BoundedVec::try_from(std1.clone()).unwrap());
		PendingValidators::<Test>::kill();
		let mut queued = std1;
		QueuedValidators::set(queued.clone());
		QueuedGrandpaKeys::set(queued.iter().map(|&who| (who, grandpa_id(who))).collect());

		run_to_block(period);
		begin_session_rotation(0, &mut queued);
		assert!(HasPendingGrandpaChange::get());
		assert!(Validator::find_equivocation_proof_record(1, &grandpa_id(EVE)).is_none());
		assert!(Validator::resolve_equivocation_set_record(1, &grandpa_id(EVE), 1).is_none());

		enact_pending_grandpa_change();
		assert_eq!(
			Validator::find_equivocation_proof_record(1, &grandpa_id(EVE))
				.map(|rec| rec.session_index),
			Some(1),
		);
		assert!(Validator::resolve_equivocation_set_record(1, &grandpa_id(EVE), 1).is_some());

		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);

		let forced1 = vec![ALICE, CHARLIE];
		DesiredValidators::<Test>::put(BoundedVec::try_from(forced1.clone()).unwrap());
		queued = forced1;
		QueuedValidators::set(queued.clone());
		QueuedGrandpaKeys::set(queued.iter().map(|&who| (who, grandpa_id(who))).collect());

		run_to_block(period * 3);
		let delay = 5u64;
		let enact_1 = period * 3 + delay;
		assert_eq!(forced_rotate(2, &mut queued, 15, delay), 1);
		run_to_block(enact_1 - 1);
		assert!(HasPendingGrandpaChange::get());
		assert_eq!(Validator::active_grandpa_set_id(), 0);

		assert!(Validator::find_equivocation_proof_record(1, &grandpa_id(CHARLIE)).is_none());
		assert!(Validator::resolve_equivocation_set_record(1, &grandpa_id(CHARLIE), 3).is_none());
		assert_eq!(
			Validator::find_equivocation_proof_record(1, &grandpa_id(EVE))
				.map(|rec| rec.session_index),
			Some(1),
		);
		assert_eq!(
			Validator::find_equivocation_proof_record(1, &grandpa_id(ALICE))
				.map(|rec| (rec.session_index, rec.is_forced)),
			Some((1, false)),
		);
		assert!(Validator::resolve_equivocation_set_record(1, &grandpa_id(EVE), 2).is_some());

		run_to_block(enact_1 + 1);
		assert!(!HasPendingGrandpaChange::get());
		assert_eq!(
			Validator::find_equivocation_proof_record(1, &grandpa_id(ALICE))
				.map(|rec| (rec.session_index, rec.is_forced)),
			Some((1, false)),
		);
		assert_eq!(
			Validator::find_equivocation_proof_record(1, &grandpa_id(CHARLIE))
				.map(|rec| (rec.session_index, rec.is_forced)),
			Some((3, true)),
		);
		assert!(Validator::resolve_equivocation_set_record(1, &grandpa_id(CHARLIE), 3).is_some());

		let forced2 = vec![ALICE, DAVE];
		DesiredValidators::<Test>::put(BoundedVec::try_from(forced2.clone()).unwrap());
		queued = forced2;
		QueuedValidators::set(queued.clone());
		QueuedGrandpaKeys::set(queued.iter().map(|&who| (who, grandpa_id(who))).collect());

		run_to_block(period * 4);
		assert_eq!(forced_rotate(3, &mut queued, 15, 0), 2);
		assert_eq!(
			Validator::find_equivocation_proof_record(1, &grandpa_id(ALICE))
				.map(|rec| (rec.session_index, rec.is_forced)),
			Some((1, false)),
		);
		assert_eq!(
			Validator::find_equivocation_proof_record(2, &grandpa_id(ALICE))
				.map(|rec| (rec.session_index, rec.is_forced)),
			Some((4, true)),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn equivocation_proof_lookup_unmasks_unslashed_key_reuser_across_window_and_discarded_sets() {
	let bond = min_bond();
	let ed = existential_deposit();
	let period = session_period();
	new_test_ext(vec![
		(ALICE, bond * 5),
		(BOB, bond * 3),
		(CHARLIE, bond * 3),
		(DAVE, bond * 3),
		(EVE, bond * 3),
		(FERDIE, bond * 3),
		(GRACE, bond * 3),
		(TREASURY, ed),
	])
	.execute_with(|| {
		let shared_open = grandpa_id(EVE);
		let shared_disc = grandpa_id(FERDIE);
		NextGrandpaKeys::mutate(|m| {
			m.insert(CHARLIE, shared_open.clone());
			m.insert(GRACE, shared_disc.clone());
		});
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond * 3));
		for who in [BOB, CHARLIE, DAVE, EVE, FERDIE, GRACE] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		seat_initial_validators(&[ALICE, BOB]);
		run_to_block(12);
		anchor_commit(&[ALICE, BOB], 10, 1);

		let std1 = vec![ALICE, EVE, FERDIE];
		DesiredValidators::<Test>::put(BoundedVec::try_from(std1.clone()).unwrap());
		PendingValidators::<Test>::kill();
		let mut queued = std1;
		QueuedValidators::set(queued.clone());
		QueuedGrandpaKeys::set(queued.iter().map(|&who| (who, grandpa_id(who))).collect());

		run_to_block(period);
		rotate_session(0, &mut queued);
		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);

		let forced1 = vec![ALICE, BOB, DAVE, CHARLIE, GRACE];
		DesiredValidators::<Test>::put(BoundedVec::try_from(forced1.clone()).unwrap());
		queued = forced1;
		QueuedValidators::set(queued.clone());
		QueuedGrandpaKeys::set(vec![
			(ALICE, grandpa_id(ALICE)),
			(BOB, grandpa_id(BOB)),
			(DAVE, grandpa_id(DAVE)),
			(CHARLIE, shared_open.clone()),
			(GRACE, shared_disc.clone()),
		]);

		run_to_block(period * 3);
		let enact_1 = period * 3;
		assert_eq!(forced_rotate(2, &mut queued, 15, 0), 1);

		// While the forced window is open, lookup checks SupersededFirst so EVE (session 1) ranks first.
		let initial_open = Validator::find_equivocation_proof_record(1, &shared_open).unwrap();
		assert_eq!((initial_open.session_index, initial_open.is_forced), (1, false));

		// Slashing first-ranked EVE while open forces lookup to switch to live CHARLIE in session 3.
		let treasury_before = Balances::free_balance(TREASURY);
		System::reset_events();
		assert!(Validator::report_equivocation(1, &EVE, &shared_open));
		assert_eq!(Balances::free_balance(TREASURY), treasury_before + bond);
		System::assert_has_event(Event::EquivocationReported { who: EVE }.into());
		assert!(Validator::is_known_equivocation(1, &EVE, &shared_open));
		assert!(!Validator::is_known_equivocation(1, &CHARLIE, &shared_open));
		let unmasked_live = Validator::find_equivocation_proof_record(1, &shared_open)
			.expect("unslashed live owner unmasked while window is open");
		assert_eq!((unmasked_live.session_index, unmasked_live.is_forced), (3, true));
		assert!(unmasked_live
			.members
			.iter()
			.any(|m| m.authority_id == shared_open && m.owner == Some(CHARLIE)));

		// Slash live GRACE for shared_disc so discarded FERDIE remains unslashed once the window closes.
		assert!(Validator::report_equivocation(1, &GRACE, &shared_disc));
		assert_eq!(Balances::free_balance(TREASURY), treasury_before + bond * 2);

		run_to_block(enact_1 + 2);
		let (close_commit, close_anc) = build_commit(&[ALICE, BOB, DAVE], 1, enact_1, 1);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			1,
			1,
			close_commit,
			close_anc,
		));
		assert!(crate::UnsettledForcedSet::<Test>::get().is_none());
		assert_eq!(crate::DiscardedGrandpaSets::<Test>::get(1).len(), 1);

		// After closing the window, live GRACE is skipped so discarded FERDIE in session 1 is unmasked.
		let unmasked_discarded = Validator::find_equivocation_proof_record(1, &shared_disc)
			.expect("unslashed discarded owner unmasked");
		assert_eq!((unmasked_discarded.session_index, unmasked_discarded.is_forced), (1, false));
		assert!(unmasked_discarded
			.members
			.iter()
			.any(|m| m.authority_id == shared_disc && m.owner == Some(FERDIE)));

		// Slashing the remaining owner in each pair exercises the pass-2 fallback to live forced set 1.
		assert!(Validator::report_equivocation(1, &FERDIE, &shared_disc));
		assert!(Validator::report_equivocation(1, &CHARLIE, &shared_open));
		assert_eq!(Balances::free_balance(TREASURY), treasury_before + bond * 4);
		for key in [&shared_open, &shared_disc] {
			let fallback = Validator::find_equivocation_proof_record(1, key)
				.expect("fallback returns live record after all owners slashed");
			assert_eq!((fallback.session_index, fallback.is_forced), (3, true));
		}
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn slash_during_pending_grandpa_change_leaves_no_zero_bond_record() {
	let bond = min_bond();
	let ed = existential_deposit();
	let period = session_period();
	new_test_ext(vec![
		(ALICE, bond * 2),
		(BOB, bond * 2),
		(TREASURY, ed),
	])
	.execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);
		let mut queued = vec![ALICE, BOB];

		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(BOB)));

		run_to_block(period);
		anchor_commit(&[ALICE, BOB], period - 5, 1);
		rotate_session(0, &mut queued);

		run_to_block(period * 2);
		anchor_commit(&[ALICE, BOB], period * 2 - 5, 2);
		begin_session_rotation(1, &mut queued);

		assert!(HasPendingGrandpaChange::get());
		assert_eq!(Validator::active_grandpa_set_id(), 0);
		assert_eq!(CurrentSetId::get(), 1);
		assert!(Validator::is_in_active_grandpa_set(&BOB));
		assert!(!Validator::has_duty(&BOB, crate::session::DutyScope::Scheduled));
		assert!(ValidatorBonds::<Test>::get(BOB).unwrap().unlock_block.is_some());

		let treasury_before = Balances::free_balance(TREASURY);
		assert!(Validator::report_equivocation(0, &BOB, &grandpa_id(BOB)));

		assert_eq!(Balances::free_balance(TREASURY), treasury_before + bond);
		assert!(ValidatorBonds::<Test>::get(BOB).is_none());
		assert_eq!(TotalUnbondingCount::<Test>::get(), 0);
		assert_ok!(Validator::do_try_state());

		enact_pending_grandpa_change();
		assert!(!HasPendingGrandpaChange::get());
		assert_eq!(Validator::active_grandpa_set_id(), 1);
		assert!(ValidatorBonds::<Test>::get(BOB).is_none());
		assert_ok!(Validator::do_try_state());

		run_to_block(period * 2 + 2);
		assert_ok!(Validator::do_try_state());
	});
}

fn historical_alice_membership(session: u32) -> (H256, sp_session::MembershipProof) {
	use sp_trie::{LayoutV1, MemoryDB, TrieDBMutBuilder, TrieMut};
	type Layout = LayoutV1<BlakeTwo256>;

	let mut db = MemoryDB::<BlakeTwo256>::default();
	let mut root = H256::zero();
	let key = grandpa_id(ALICE).encode();
	{
		let mut trie = TrieDBMutBuilder::<Layout>::new(&mut db, &mut root).build();
		trie.insert(&key, &ALICE.encode()).unwrap();
	}
	let proof = sp_session::MembershipProof {
		session,
		trie_nodes: sp_trie::generate_trie_proof::<Layout, _, _, _>(&db, root, [&key]).unwrap(),
		validator_count: 1,
	};
	(root, proof)
}

fn verify_historical_alice(
	id: &sp_consensus_grandpa::AuthorityId,
	proof: &sp_session::MembershipProof,
	historical_only: bool,
) -> Option<AccountId> {
	type Layout = sp_trie::LayoutV1<BlakeTwo256>;
	assert!(historical_only);
	let root = *MockHistoricalRoots::get().get(&proof.session)?;
	let claim = (id.encode(), Some(ALICE.encode()));
	sp_trie::verify_trie_proof::<Layout, _, _, _>(&root, &proof.trie_nodes, [&claim])
		.ok()
		.map(|()| ALICE)
}

#[test]
fn healthy_pruning_preserves_the_installation_root_of_an_unrecorded_genesis_set() {
	use crate::GrandpaInterface;

	let bond = min_bond();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2), (TREASURY, existential_deposit())])
	.execute_with(|| {
		for who in [ALICE, BOB] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}

		// Reconstruct a pre-upgrade set with only its last session and historical roots.
		let last = u32::try_from(MockSession::max_grandpa_set_id_session_entries()).unwrap();
		let (root, proof) = historical_alice_membership(0);
		MockSession::set_grandpa_set_session(0, last);
		CurrentSession::set(last + 1);
		System::set_block_number(u64::from(last + 1) * session_period());
		Validator::on_new_grandpa_session(true, [(&BOB, grandpa_id(BOB))].into_iter());
		enact_pending_grandpa_change();
		assert_eq!(Validator::active_grandpa_set_id(), 1);
		assert!(!GrandpaAuthoritySets::<Test>::contains_key(0));
		MockHistoricalRoots::set((0..=last).map(|session| (session, root)).collect());
		assert_ok!(Validator::do_try_state());

		CurrentSession::set(CurrentSession::get() + 1);
		System::set_block_number(System::block_number() + session_period());
		Validator::on_new_grandpa_session(false, [(&BOB, grandpa_id(BOB))].into_iter());
		assert_eq!(StalledSessions::<Test>::get(), 0);
		assert_eq!(crate::OldestRetainedSetId::<Test>::get(), 0);
		assert_eq!(MockHistoricalRoots::get().get(&0), Some(&root));
		assert_ok!(Validator::process_equivocation_evidence(
			signed_equivocation(ALICE, ALICE),
			&proof,
			verify_historical_alice,
		));
		assert!(!ValidatorBonds::<Test>::contains_key(ALICE));
		assert_eq!(Balances::free_balance(TREASURY), existential_deposit() + bond);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn pruning_keeps_the_predecessor_until_the_unrecorded_set_is_evicted() {
	use crate::GrandpaInterface;

	let bond = min_bond();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2), (TREASURY, existential_deposit())])
	.execute_with(|| {
		for who in [ALICE, BOB] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}

		// Pre-upgrade sets have session bounds and historical roots but no authority records.
		let s0 = 1;
		let installation = s0 + 1;
		let s1 = installation + 1;
		let (root, proof) = historical_alice_membership(installation);
		MockSession::set_grandpa_set_session(0, s0);
		MockSession::set_grandpa_set_session(1, s1);
		CurrentSetId::set(1);
		CurrentSession::set(s1);
		let previous = H256::repeat_byte(1);
		MockHistoricalRoots::set([(0, previous), (s0, previous), (installation, root), (s1, root)].into());
		prepare_full_grandpa_window();
		assert!(!GrandpaAuthoritySets::<Test>::contains_key(1));
		assert_eq!(MockHistoricalRoots::get().get(&0), Some(&previous));

		advance_bob_grandpa_session(true);
		assert_eq!(crate::OldestRetainedSetId::<Test>::get(), 1);
		assert_eq!(MockSetIdSession::get().get(&0), Some(&s0));
		assert!(!MockHistoricalRoots::get().contains_key(&0));
		assert_eq!(MockHistoricalRoots::get().get(&s0), Some(&previous));
		assert_eq!(MockHistoricalRoots::get().get(&installation), Some(&root));
		assert_ok!(Validator::do_try_state());

		let treasury_before = Balances::free_balance(TREASURY);
		assert_ok!(Validator::process_equivocation_evidence(
			signed_equivocation_for_set(ALICE, ALICE, 1),
			&proof,
			verify_historical_alice,
		));
		assert!(!ValidatorBonds::<Test>::contains_key(ALICE));
		assert_eq!(Balances::free_balance(TREASURY), treasury_before + bond);
		assert_ok!(Validator::do_try_state());

		advance_bob_grandpa_session(true);
		assert_eq!(crate::OldestRetainedSetId::<Test>::get(), 2);
		assert!(!MockSetIdSession::get().contains_key(&0));
		assert_eq!(MockSetIdSession::get().get(&1), Some(&s1));
		assert!(!MockHistoricalRoots::get().contains_key(&s0));
		assert_ok!(Validator::do_try_state());
	});
}

fn prepare_full_grandpa_window() {
	use crate::GrandpaInterface;

	// Skip intervening blocks while scheduling the thousands of sets before the first eviction.
	let max_entries = MockSession::max_grandpa_set_id_session_entries();
	let id = grandpa_id(BOB);
	for _ in CurrentSetId::get()..max_entries - 1 {
		CurrentSession::set(CurrentSession::get() + 1);
		System::set_block_number(u64::from(CurrentSession::get()) * session_period());
		Validator::on_new_grandpa_session(true, [(&BOB, id.clone())].into_iter());
		enact_pending_grandpa_change();
	}
	// An extra session makes the historical cutoff advance beyond set 1's installation.
	CurrentSession::set(CurrentSession::get() + 1);
	System::set_block_number(u64::from(CurrentSession::get()) * session_period());
	Validator::on_new_grandpa_session(false, [(&BOB, id)].into_iter());
	let target = System::block_number();
	run_to_block(target + 1);
	anchor_commit(&[BOB], target, 1);
	assert_eq!(AnchoredFinality::<Test>::get().set_id, max_entries - 1);
	assert_eq!(crate::OldestRetainedSetId::<Test>::get(), 0);
	assert_ok!(Validator::do_try_state());
}

fn advance_bob_grandpa_session(changed: bool) {
	let next_session = CurrentSession::get() + 1;
	run_to_block(u64::from(next_session) * session_period());
	CurrentSession::set(next_session);
	Validator::on_new_grandpa_session(changed, [(&BOB, grandpa_id(BOB))].into_iter());
	enact_pending_grandpa_change();
}

#[test]
fn grandpa_pruning_resumes_only_when_equivocations_exceed_the_session_budget() {
	use crate::{EquivocatedAccountKeys, EquivocatedAuthorities, EquivocationRetireQueue};

	let budget = crate::MAX_EQUIVOCATION_RETIRES_PER_SESSION;
	for total in [budget - 1, budget, budget + 1] {
		let mut ext = new_test_ext(vec![(BOB, min_bond() * 2)]);
		ext.execute_with(|| {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), min_bond()));
			Validator::on_genesis_grandpa_session([(&BOB, grandpa_id(BOB))].into_iter());
			// The mock cannot seat a full batch. Use the report path for every queue entry.
			assert!(max_validators() < total);
			for i in 1..=total {
				let who = TREASURY + u64::from(i);
				assert!(Validator::report_equivocation(0, &who, &grandpa_id(who)));
			}
			prepare_full_grandpa_window();
			assert_eq!(EquivocationRetireQueue::<Test>::iter_key_prefix(0).count(), total as usize);
			assert_eq!(EquivocatedAccountKeys::<Test>::iter_keys().count(), total as usize);
			assert!(GrandpaAuthoritySets::<Test>::contains_key(0));
		});
		ext.commit_all().unwrap();
		ext.execute_with(|| {
			advance_bob_grandpa_session(true);
			if total > budget {
				assert_eq!(EquivocationRetireQueue::<Test>::iter_key_prefix(0).count(), 1);
				assert_eq!(EquivocatedAccountKeys::<Test>::iter_keys().count(), 1);
				assert_eq!(EquivocatedAuthorities::<Test>::iter_keys().count(), 1);
				assert_eq!(crate::OldestRetainedSetId::<Test>::get(), 0);
				assert!(GrandpaAuthoritySets::<Test>::contains_key(0));
				assert_ok!(Validator::do_try_state());
				advance_bob_grandpa_session(false);
			}
			assert_eq!(EquivocationRetireQueue::<Test>::iter_key_prefix(0).count(), 0);
			assert_eq!(EquivocatedAccountKeys::<Test>::iter_keys().count(), 0);
			assert_eq!(EquivocatedAuthorities::<Test>::iter_keys().count(), 0);
			assert!(!GrandpaAuthoritySets::<Test>::contains_key(0));
			assert_eq!(crate::OldestRetainedSetId::<Test>::get(), 1);
			assert_ok!(Validator::do_try_state());
		});
	}
}

#[test]
fn the_last_retirement_slot_covers_one_legacy_or_queued_report() {
	for (legacy, queued, complete) in [
		(0, true, true),
		(1, false, true),
		(1, true, false),
		(2, false, false),
	] {
		let mut ext = new_test_ext(vec![(BOB, min_bond() * 2)]);
		ext.execute_with(|| {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), min_bond()));
			Validator::on_genesis_grandpa_session(
				[ALICE, BOB, CHARLIE].iter().map(|who| (who, grandpa_id(*who))),
			);
			for who in [ALICE, CHARLIE].into_iter().take(legacy) {
				assert!(Validator::record_legacy_equivocation(0, &who));
			}
			if queued {
				assert!(Validator::report_equivocation(0, &CHARLIE, &grandpa_id(CHARLIE)));
			}
			advance_bob_grandpa_session(true);
			let target = System::block_number() + 1;
			run_to_block(target + 1);
			anchor_commit(&[BOB], target, 1);
			assert_eq!(AnchoredFinality::<Test>::get().set_id, 1);
			assert_ok!(Validator::do_try_state());
		});
		// Backend prefix clearing observes the limit only after the writes are committed.
		ext.commit_all().unwrap();
		ext.execute_with(|| {
			let mut remaining = 1;
			assert_eq!(Validator::evict_grandpa_set(0, &mut remaining), complete);
			assert_eq!(remaining, 0);
			assert_eq!(
				EquivocatedSetIds::<Test>::iter_key_prefix(0).count(),
				legacy.saturating_sub(1),
			);
			assert_eq!(
				Validator::is_equivocated_authority(&grandpa_id(CHARLIE)),
				queued && !complete,
			);
			assert_eq!(GrandpaAuthoritySets::<Test>::contains_key(0), !complete);
			assert_ok!(Validator::do_try_state());
		});
	}
}

#[test]
fn grandpa_window_pruning_caps_evictions_at_sixteen_sets_per_session() {
	let bond = min_bond();
	let max_entries =
		<MockSession as crate::GrandpaInterface<u64>>::max_grandpa_set_id_session_entries();
	let pre_rotation_set = max_entries + 15;
	let post_rotation_set = max_entries + 16;

	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);

		let members = vec![
			(ALICE, grandpa_id(ALICE), Validator::grandpa_weight(&ALICE)),
			(BOB, grandpa_id(BOB), Validator::grandpa_weight(&BOB)),
		];
		for sid in 1..=17u64 {
			Validator::record_grandpa_set(GrandpaSetInput::standard(
				sid,
				sid as u32,
				sid,
				members.clone(),
			));
		}
		Validator::record_grandpa_set(GrandpaSetInput::standard(
			pre_rotation_set,
			pre_rotation_set as u32,
			18,
			members,
		));
		MockSetIdSession::mutate(|map| {
			for sid in 0..=17u64 {
				map.insert(sid, sid as u32);
			}
			map.insert(pre_rotation_set, pre_rotation_set as u32);
		});
		CurrentSetId::set(pre_rotation_set);
		CurrentSession::set(post_rotation_set as u32);
		AnchoredFinality::<Test>::put(AnchoredFinalityState {
			block_number: 18,
			block_hash: block_hash_for(18),
			set_id: pre_rotation_set,
			round: 1,
		});
		assert_ok!(Validator::do_try_state());

		let sitting_keys = [(ALICE, grandpa_id(ALICE)), (BOB, grandpa_id(BOB))];
		Validator::on_new_grandpa_session(
			true,
			sitting_keys.iter().map(|(who, id)| (who, id.clone())),
		);
		enact_pending_grandpa_change();

		assert_eq!(CurrentSetId::get(), post_rotation_set);
		assert_eq!(crate::OldestRetainedSetId::<Test>::get(), 16);
		for sid in 0..16u64 {
			assert!(!GrandpaAuthoritySets::<Test>::contains_key(sid));
		}
		for sid in 0..15u64 {
			assert!(!MockSetIdSession::get().contains_key(&sid));
		}
		assert_eq!(MockSetIdSession::get().get(&15), Some(&15));
		assert!(GrandpaAuthoritySets::<Test>::contains_key(16));
		assert!(MockSetIdSession::get().contains_key(&16));
		assert!(GrandpaAuthoritySets::<Test>::contains_key(17));
		assert_ok!(Validator::do_try_state());

		CurrentSession::set(post_rotation_set as u32 + 1);
		Validator::on_new_grandpa_session(
			false,
			sitting_keys.iter().map(|(who, id)| (who, id.clone())),
		);

		assert_eq!(crate::OldestRetainedSetId::<Test>::get(), 17);
		assert!(!GrandpaAuthoritySets::<Test>::contains_key(16));
		assert!(!MockSetIdSession::get().contains_key(&15));
		assert_eq!(MockSetIdSession::get().get(&16), Some(&16));
		assert!(GrandpaAuthoritySets::<Test>::contains_key(17));
		assert!(MockSetIdSession::get().contains_key(&17));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn shared_key_staggered_retirement_preserves_ban_until_highest_set_and_clears_pruned_maps() {
	let bond = min_bond();
	let ed = existential_deposit();
	let w = expected_weight(bond);
	new_test_ext(vec![
		(ALICE, bond * 2),
		(BOB, bond * 2),
		(CHARLIE, bond * 2),
		(TREASURY, ed),
	])
	.execute_with(|| {
		for who in [ALICE, BOB, CHARLIE] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		seat_initial_validators(&[ALICE, BOB]);

		let shared_key = grandpa_id(BOB);
		Validator::note_grandpa_set_change(
			0,
			1,
			10,
			vec![(ALICE, grandpa_id(ALICE), w), (CHARLIE, shared_key.clone(), w)],
		);
		CurrentSetId::set(1);
		Validator::record_legacy_equivocation(1, &DAVE);

		assert!(Validator::report_equivocation(0, &BOB, &shared_key));
		assert_eq!(crate::EquivocatedAccountKeys::<Test>::get((BOB, shared_key.clone())), Some(1));
		assert_eq!(crate::EquivocatedAuthorities::<Test>::get(&shared_key), Some(1));
		assert!(crate::EquivocationRetireQueue::<Test>::contains_key(1, (&BOB, &shared_key)));

		Validator::note_grandpa_set_change(1, 2, 15, vec![(ALICE, grandpa_id(ALICE), w)]);
		CurrentSetId::set(2);
		Validator::note_grandpa_set_change(2, 3, 20, vec![(ALICE, grandpa_id(ALICE), w)]);
		CurrentSetId::set(3);

		assert!(Validator::report_equivocation(1, &CHARLIE, &shared_key));
		assert_eq!(
			crate::EquivocatedAccountKeys::<Test>::get((CHARLIE, shared_key.clone())),
			Some(3),
		);
		assert_eq!(crate::EquivocatedAuthorities::<Test>::get(&shared_key), Some(3));
		assert!(crate::EquivocationRetireQueue::<Test>::contains_key(3, (&CHARLIE, &shared_key)));

		Validator::note_grandpa_set_change(3, 4, 25, vec![(ALICE, grandpa_id(ALICE), w)]);
		CurrentSetId::set(4);
		run_to_block(28);
		anchor_commit(&[ALICE], 26, 1);
		assert_eq!(AnchoredFinality::<Test>::get().set_id, 4);

		let mut remaining = crate::MAX_EQUIVOCATION_RETIRES_PER_SESSION;
		assert!(Validator::evict_grandpa_set(0, &mut remaining));
		assert!(Validator::evict_grandpa_set(1, &mut remaining));
		crate::OldestRetainedSetId::<Test>::put(2);
		assert!(!crate::EquivocatedAccountKeys::<Test>::contains_key((BOB, shared_key.clone())));
		assert!(!EquivocatedSetIds::<Test>::contains_key(1, DAVE));
		assert_eq!(crate::EquivocatedAuthorities::<Test>::get(&shared_key), Some(3));
		assert!(Validator::is_equivocated_authority(&shared_key));
		assert_eq!(
			crate::EquivocatedAccountKeys::<Test>::get((CHARLIE, shared_key.clone())),
			Some(3),
		);
		assert!(Validator::is_known_equivocation(1, &CHARLIE, &shared_key));
		assert_ok!(Validator::do_try_state());

		assert!(Validator::evict_grandpa_set(2, &mut remaining));
		crate::OldestRetainedSetId::<Test>::put(3);
		assert_eq!(crate::EquivocatedAuthorities::<Test>::get(&shared_key), Some(3));
		assert_eq!(
			crate::EquivocatedAccountKeys::<Test>::get((CHARLIE, shared_key.clone())),
			Some(3),
		);
		assert_ok!(Validator::do_try_state());

		assert!(Validator::evict_grandpa_set(3, &mut remaining));
		crate::OldestRetainedSetId::<Test>::put(4);
		assert!(!Validator::is_equivocated_authority(&shared_key));
		assert!(!crate::EquivocatedAccountKeys::<Test>::contains_key((CHARLIE, shared_key)));
		assert_ok!(Validator::do_try_state());
	});
}
