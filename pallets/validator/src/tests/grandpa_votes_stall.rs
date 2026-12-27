use super::*;

#[test]
fn submit_grandpa_vote_credits_non_commit_voter_and_blocks_previous_session_replay() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);

		run_to_block(period);
		let mut queued = vec![ALICE, BOB];
		rotate_session(0, &mut queued);
		run_to_block(period + 2);

		// One block before `start_block` is rejected; exact `start_block` succeeds once.
		let before_start = period - 1;
		let old_hash = block_hash_for(before_start);
		let old_sig = sign_precommit(BOB, 1, 0, old_hash, before_start);
		assert_noop!(
			Validator::submit_grandpa_vote(
				RuntimeOrigin::none(),
				GrandpaVoteInput {
					set_id: 0,
					round: 1,
					target_hash: old_hash,
					target_number: before_start,
				},
				old_sig,
				grandpa_id(BOB),
			),
			Error::<Test>::InvalidVoteTarget
		);
		assert!(!VotedThisSession::<Test>::contains_key(BOB));

		let start_hash = block_hash_for(period);
		let cur_sig = sign_precommit(BOB, 2, 0, start_hash, period);
		assert_ok!(Validator::submit_grandpa_vote(
			RuntimeOrigin::none(),
			GrandpaVoteInput {
				set_id: 0,
				round: 2,
				target_hash: start_hash,
				target_number: period,
			},
			cur_sig,
			grandpa_id(BOB),
		));
		assert!(VotedThisSession::<Test>::contains_key(BOB));
		System::assert_last_event(
			Event::GrandpaVoteRecorded {
				who: BOB,
				session_index: 1,
				round: 2,
				target_number: period,
			}
			.into(),
		);

		let next_target = period + 1;
		let next_hash = block_hash_for(next_target);
		let next_sig = sign_precommit(BOB, 3, 0, next_hash, next_target);
		assert_noop!(
			Validator::submit_grandpa_vote(
				RuntimeOrigin::none(),
				GrandpaVoteInput {
					set_id: 0,
					round: 3,
					target_hash: next_hash,
					target_number: next_target,
				},
				next_sig,
				grandpa_id(BOB),
			),
			Error::<Test>::AlreadyVoted
		);
		assert!(VotedThisSession::<Test>::contains_key(BOB));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn submit_stall_prevote_opens_only_after_one_stalled_session() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);

		run_to_block(5);
		let bh = block_hash_for(3);
		let sig = sign_prevote(ALICE, 1, 0, bh, 3);
		assert_noop!(
			Validator::submit_stall_prevote(
				RuntimeOrigin::none(),
				StallPrevoteInput {
					session_index: 0,
					set_id: 0,
					round: 1,
					target_hash: bh,
					target_number: 3,
				},
				sig,
				grandpa_id(ALICE),
			),
			Error::<Test>::NotStalled
		);
		assert!(!StallPrevotes::<Test>::contains_key(0, ALICE));

		run_to_block(period);
		let mut queued = vec![ALICE];
		rotate_session(0, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);

		let target_num = period + 2;
		run_to_block(period + 5);
		let bh2 = block_hash_for(target_num);
		let sig2 = sign_prevote(ALICE, 2, 0, bh2, target_num);
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 1,
				set_id: 0,
				round: 2,
				target_hash: bh2,
				target_number: target_num,
			},
			sig2.clone(),
			grandpa_id(ALICE),
		));
		let rec = StallPrevotes::<Test>::get(1, ALICE).expect("stall prevote stored");
		assert_eq!((rec.set_id, rec.round, rec.target_number, rec.is_canonical), (0, 2, target_num, true));
		System::assert_last_event(
			Event::StallPrevoteRecorded {
				who: ALICE,
				session_index: 1,
				round: 2,
				target_number: target_num,
				target_hash: bh2,
				is_canonical: true,
			}
			.into(),
		);

		assert_noop!(
			Validator::submit_stall_prevote(
				RuntimeOrigin::none(),
				StallPrevoteInput {
					session_index: 1,
					set_id: 0,
					round: 2,
					target_hash: bh2,
					target_number: target_num,
				},
				sig2,
				grandpa_id(ALICE),
			),
			Error::<Test>::StallPrevoteAlreadyRecorded
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn submit_stall_prevote_accepts_last_anchored_target_below_session_start() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);

		run_to_block(12);
		anchor_commit(&[ALICE], 10, 1);
		assert_eq!(last_anchored_block(), 10);

		run_to_block(period);
		let mut queued = vec![ALICE];
		rotate_session(0, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 0);

		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);
		run_to_block(period * 2 + 2);

		let below_hash = block_hash_for(9);
		let below_sig = sign_prevote(ALICE, 2, 0, below_hash, 9);
		assert_noop!(
			Validator::submit_stall_prevote(
				RuntimeOrigin::none(),
				StallPrevoteInput {
					session_index: 2,
					set_id: 0,
					round: 2,
					target_hash: below_hash,
					target_number: 9,
				},
				below_sig,
				grandpa_id(ALICE),
			),
			Error::<Test>::InvalidVoteTarget
		);

		let stall_hash = block_hash_for(10);
		let stall_sig = sign_prevote(ALICE, 2, 0, stall_hash, 10);
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 2,
				set_id: 0,
				round: 2,
				target_hash: stall_hash,
				target_number: 10,
			},
			stall_sig,
			grandpa_id(ALICE),
		));
		let rec = StallPrevotes::<Test>::get(2, ALICE).expect("stall prevote stored");
		assert_eq!((rec.target_number, rec.is_canonical), (10, true));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn submit_stall_prevote_accepts_pre_stall_set_id_after_unfinalized_set_changes() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2), (CHARLIE, bond * 2)]).execute_with(|| {
		for who in [ALICE, BOB, CHARLIE] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		seat_initial_validators(&[ALICE, BOB, CHARLIE]);

		let weight = expected_weight(bond);
		let members = || {
			vec![
				(ALICE, grandpa_id(ALICE), weight),
				(BOB, grandpa_id(BOB), weight),
				(CHARLIE, grandpa_id(CHARLIE), weight),
			]
		};
		Validator::record_grandpa_set(GrandpaSetInput::standard(1, 0, 0, members()));
		CurrentSetId::set(1);
		run_to_block(12);
		anchor_commit(&[ALICE, BOB, CHARLIE], 10, 1);
		assert_eq!(AnchoredFinality::<Test>::get().set_id, 1);

		run_to_block(period);
		let mut queued = vec![ALICE, BOB, CHARLIE];
		rotate_session(0, &mut queued);
		Validator::note_grandpa_set_change(1, 1, period, members());
		CurrentSetId::set(2);

		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		Validator::note_grandpa_set_change(2, 2, period * 2, members());
		CurrentSetId::set(3);
		assert_eq!(StalledSessions::<Test>::get(), 1);
		run_to_block(period * 2 + 2);

		let stall_hash = block_hash_for(10);

		for bad_set in [0, 4] {
			assert_noop!(
				Validator::submit_stall_prevote(
					RuntimeOrigin::none(),
					StallPrevoteInput {
						session_index: 2,
						set_id: bad_set,
						round: 2,
						target_hash: stall_hash,
						target_number: 10,
					},
					sign_prevote(ALICE, 2, bad_set, stall_hash, 10),
					grandpa_id(ALICE),
				),
				Error::<Test>::InvalidAuthoritySet
			);
		}

		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 2,
				set_id: 1,
				round: 2,
				target_hash: stall_hash,
				target_number: 10,
			},
			sign_prevote(ALICE, 2, 1, stall_hash, 10),
			grandpa_id(ALICE),
		));
		let rec = StallPrevotes::<Test>::get(2, ALICE).unwrap();
		assert_eq!((rec.set_id, rec.round, rec.target_number), (1, 2, 10));

		set_has_pending_grandpa_change(true);
		assert_noop!(
			Validator::submit_stall_prevote(
				RuntimeOrigin::none(),
				StallPrevoteInput {
					session_index: 2,
					set_id: 3,
					round: 0,
					target_hash: stall_hash,
					target_number: 10,
				},
				sign_prevote(BOB, 0, 3, stall_hash, 10),
				grandpa_id(BOB),
			),
			Error::<Test>::InvalidAuthoritySet
		);
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 2,
				set_id: 2,
				round: 0,
				target_hash: stall_hash,
				target_number: 10,
			},
			sign_prevote(CHARLIE, 0, 2, stall_hash, 10),
			grandpa_id(CHARLIE),
		));
		assert_eq!(StallPrevotes::<Test>::get(2, CHARLIE).unwrap().set_id, 2);

		set_has_pending_grandpa_change(false);
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 2,
				set_id: 3,
				round: 0,
				target_hash: stall_hash,
				target_number: 10,
			},
			sign_prevote(BOB, 0, 3, stall_hash, 10),
			grandpa_id(BOB),
		));
		assert_eq!(StallPrevotes::<Test>::get(2, BOB).unwrap().set_id, 3);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
#[allow(deprecated)]
fn validate_unsigned_enforces_source_limits_and_sibling_fork_priorities() {
	let bond = min_bond();
	let period = session_period();
	let base_priority = unsigned_priority();
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);

		let (s, b0, _) = Validator::challenge_blocks_for(&ALICE).unwrap();
		let now = System::block_number();

		let head_hash = block_hash_for(now);
		let (pending_head_commit, pending_head_anc) = build_commit(&[ALICE], 0, now, 1);
		let commit_call = crate::Call::anchor_grandpa_commit {
			set_id: 0,
			round: 1,
			commit: pending_head_commit,
			votes_ancestries: pending_head_anc,
		};
		for src in [
			TransactionSource::External,
			TransactionSource::Local,
			TransactionSource::InBlock,
		] {
			assert_eq!(
				Validator::validate_unsigned(src, &commit_call),
				Err(UnknownTransaction::NoUnsignedValidator.into()),
			);
		}
		assert_eq!(
			Validator::pre_dispatch(&commit_call),
			Err(InvalidTransaction::Future.into()),
		);

		let vote_call = crate::Call::submit_grandpa_vote {
			vote: GrandpaVoteInput {
				set_id: 0,
				round: 1,
				target_hash: head_hash,
				target_number: now,
			},
			signature: sign_precommit(ALICE, 1, 0, head_hash, now),
			id: grandpa_id(ALICE),
		};
		let pending_vote =
			Validator::validate_unsigned(TransactionSource::External, &vote_call).unwrap();
		assert_eq!(pending_vote.priority, base_priority.saturating_sub(1));
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::InBlock, &vote_call),
			Err(InvalidTransaction::Future.into()),
		);

		let stall_call = crate::Call::submit_stall_prevote {
			prevote: StallPrevoteInput {
				session_index: 0,
				set_id: 0,
				round: 1,
				target_hash: block_hash_for(1),
				target_number: 1,
			},
			signature: sign_prevote(ALICE, 1, 0, block_hash_for(1), 1),
			id: grandpa_id(ALICE),
		};
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::External, &stall_call),
			Err(TransactionValidityError::Invalid(InvalidTransaction::Custom(1))),
		);

		let (valid_header, expected_digest, valid_nodes) = build_header_and_state_proof(b0, s, 0, ALICE);
		let pending_fraud = crate::Call::challenge_state_proof_unsigned {
			session_index: s,
			slot: 0,
			offender: ALICE,
			header: valid_header.clone(),
			proof_nodes: valid_nodes,
		};
		let empty_fraud = crate::Call::challenge_state_proof_unsigned {
			session_index: s,
			slot: 0,
			offender: ALICE,
			header: valid_header.clone(),
			proof_nodes: Default::default(),
		};
		run_to_block(b0);
		for src in [
			TransactionSource::External,
			TransactionSource::Local,
			TransactionSource::InBlock,
		] {
			assert_eq!(
				Validator::validate_unsigned(src, &pending_fraud),
				Err(UnknownTransaction::NoUnsignedValidator.into()),
			);
			assert_eq!(
				Validator::validate_unsigned(src, &empty_fraud),
				Err(UnknownTransaction::NoUnsignedValidator.into()),
			);
		}
		assert_eq!(
			Validator::pre_dispatch(&pending_fraud),
			Err(InvalidTransaction::Future.into()),
		);

		let canonical_b0 = block_hash_for(b0);
		let mut fork_same_slot = H256::repeat_byte(0xBB);
		fork_same_slot.as_bytes_mut()[0] = (fork_same_slot.as_bytes()[0] & !0b111)
			| (canonical_b0.as_bytes()[0] & 0b111);
		if fork_same_slot == canonical_b0 {
			fork_same_slot.as_bytes_mut()[1] ^= 0xFF;
		}
		let mut fork_other_slot = H256::repeat_byte(0xCC);
		fork_other_slot.as_bytes_mut()[0] = canonical_b0.as_bytes()[0] ^ 0b001;

		let call_a =
			build_state_proof_call(ALICE, s, 0, b0, canonical_b0, H256::repeat_byte(0x11));
		let call_same =
			build_state_proof_call(ALICE, s, 0, b0, fork_same_slot, H256::repeat_byte(0x22));
		let call_other =
			build_state_proof_call(ALICE, s, 0, b0, fork_other_slot, H256::repeat_byte(0x33));
		let valid_a = Validator::validate_unsigned(TransactionSource::External, &call_a).unwrap();
		let valid_same =
			Validator::validate_unsigned(TransactionSource::External, &call_same).unwrap();
		let valid_other =
			Validator::validate_unsigned(TransactionSource::External, &call_other).unwrap();
		assert_eq!(valid_a.provides, valid_same.provides);
		assert_ne!(valid_a.provides, valid_other.provides);
		assert_eq!(valid_a.priority, valid_same.priority);

		run_to_block(b0 + 1);
		let canonical_valid =
			Validator::validate_unsigned(TransactionSource::External, &call_a).unwrap();
		let fork_valid =
			Validator::validate_unsigned(TransactionSource::External, &call_same).unwrap();
		let other_valid =
			Validator::validate_unsigned(TransactionSource::External, &call_other).unwrap();
		assert_eq!(canonical_valid.provides, valid_a.provides);
		assert_eq!(fork_valid.provides, valid_a.provides);
		assert_ne!(canonical_valid.provides, other_valid.provides);
		assert_eq!(canonical_valid.priority, base_priority + 6);
		assert_eq!(fork_valid.priority, base_priority + 5);
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::InBlock, &call_same),
			Err(InvalidTransaction::Stale.into()),
		);
		assert_eq!(
			Validator::pre_dispatch(&call_other),
			Err(InvalidTransaction::Stale.into()),
		);

		let mut forged_digest = expected_digest;
		forged_digest.as_bytes_mut()[0] ^= 0xFF;
		frame_system::BlockHash::<Test>::insert(b0, valid_header.hash());
		StateProofs::<Test>::insert(
			s,
			(0, ALICE),
			crate::StateChallengeRecord {
				challenge_block: b0,
				block_hash: valid_header.hash(),
				digest: forged_digest,
				submitted_at: b0 + 1,
				challenged: false,
			},
		);
		assert_eq!(
			Validator::pre_dispatch(&empty_fraud),
			Err(InvalidTransaction::Stale.into()),
		);
		assert_ok!(Validator::pre_dispatch(&pending_fraud));
		assert_eq!(
			Validator::pre_dispatch(&pending_fraud),
			Err(InvalidTransaction::Stale.into()),
		);
		<Validator as frame_support::traits::Hooks<u64>>::on_finalize(System::block_number());
		StateProofs::<Test>::remove(s, (0, ALICE));

		run_to_block(period);
		let mut queued = vec![ALICE];
		rotate_session(0, &mut queued);
		let (s1, _, s1_b1) = Validator::challenge_blocks_for(&ALICE).unwrap();
		let future_call = build_state_proof_call(
			ALICE,
			s1,
			1,
			s1_b1,
			block_hash_for(s1_b1),
			H256::repeat_byte(0x11),
		);
		let lag_limit = u64::from(MAX_FORK_HASH_LAG_BLOCKS);
		run_to_block(s1_b1 - lag_limit - 1);
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::External, &future_call),
			Err(TransactionValidityError::Invalid(InvalidTransaction::Custom(1))),
		);
		run_to_block(s1_b1 - lag_limit);
		assert_ok!(Validator::validate_unsigned(TransactionSource::External, &future_call));
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::InBlock, &future_call),
			Err(InvalidTransaction::Future.into()),
		);
		run_to_block(s1_b1);
		assert_ok!(Validator::validate_unsigned(TransactionSource::External, &future_call));
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::InBlock, &future_call),
			Err(InvalidTransaction::Future.into()),
		);
		run_to_block(s1_b1 + 1);
		assert_ok!(Validator::validate_unsigned(TransactionSource::InBlock, &future_call));
	});
}

#[test]
#[allow(deprecated)]
fn submit_stall_prevote_rejects_pre_stall_rounds_and_allows_cooldown_upgrade() {
	let bond = min_bond();
	let period = session_period();
	let cd = u64::from(STALL_PREVOTE_UPDATE_COOLDOWN);
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);
		let mut queued = vec![ALICE];

		run_to_block(12);
		anchor_commit(&[ALICE], 10, 5);
		assert_eq!(AnchoredFinality::<Test>::get().round, 5);

		run_to_block(period);
		rotate_session(0, &mut queued);
		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);

		let submit_at = period * 2 + 2;
		run_to_block(submit_at);
		let h10 = block_hash_for(10);

		for stale_round in [4u64, 5] {
			assert_noop!(
				Validator::submit_stall_prevote(
					RuntimeOrigin::none(),
					StallPrevoteInput {
						session_index: 2,
						set_id: 0,
						round: stale_round,
						target_hash: h10,
						target_number: 10,
					},
					sign_prevote(ALICE, stale_round, 0, h10, 10),
					grandpa_id(ALICE),
				),
				Error::<Test>::InvalidVoteTarget
			);
		}

		let call_r6 = crate::Call::submit_stall_prevote {
			prevote: StallPrevoteInput {
				session_index: 2,
				set_id: 0,
				round: 6,
				target_hash: h10,
				target_number: 10,
			},
			signature: sign_prevote(ALICE, 6, 0, h10, 10),
			id: grandpa_id(ALICE),
		};
		let call_r7 = crate::Call::submit_stall_prevote {
			prevote: StallPrevoteInput {
				session_index: 2,
				set_id: 0,
				round: 7,
				target_hash: h10,
				target_number: 10,
			},
			signature: sign_prevote(ALICE, 7, 0, h10, 10),
			id: grandpa_id(ALICE),
		};
		let v6 = Validator::validate_unsigned(TransactionSource::External, &call_r6).unwrap();
		let v7 = Validator::validate_unsigned(TransactionSource::External, &call_r7).unwrap();
		assert_eq!(v6.provides, v7.provides);
		assert!(v7.priority > v6.priority);
		assert!(v7.priority < unsigned_priority());

		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 2,
				set_id: 0,
				round: 6,
				target_hash: h10,
				target_number: 10,
			},
			sign_prevote(ALICE, 6, 0, h10, 10),
			grandpa_id(ALICE),
		));
		let rec = StallPrevotes::<Test>::get(2, ALICE).expect("stall prevote stored");
		assert_eq!((rec.set_id, rec.round, rec.target_number, rec.recorded_at), (0, 6, 10, submit_at));

		for mid in [submit_at + 1, submit_at + cd - 1] {
			run_to_block(mid);
			assert_ok!(Validator::validate_unsigned(TransactionSource::External, &call_r7));
			assert_eq!(
				Validator::validate_unsigned(TransactionSource::InBlock, &call_r7),
				Err(TransactionValidityError::Invalid(InvalidTransaction::Future)),
			);
			assert_eq!(
				Validator::pre_dispatch(&call_r7),
				Err(TransactionValidityError::Invalid(InvalidTransaction::Future)),
			);
		}
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::External, &call_r6),
			Err(TransactionValidityError::Invalid(InvalidTransaction::Stale)),
		);
		let mut forged_r7 = call_r7.clone();
		if let crate::Call::submit_stall_prevote { ref mut signature, .. } = forged_r7 {
			*signature = sp_consensus_grandpa::AuthoritySignature::from(
				sp_core::ed25519::Signature::from_raw([0u8; 64]),
			);
		}
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::External, &forged_r7),
			Err(TransactionValidityError::Invalid(InvalidTransaction::BadProof)),
		);
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::InBlock, &forged_r7),
			Err(TransactionValidityError::Invalid(InvalidTransaction::BadProof)),
		);
		assert_noop!(
			Validator::submit_stall_prevote(
				RuntimeOrigin::none(),
				StallPrevoteInput {
					session_index: 2,
					set_id: 0,
					round: 7,
					target_hash: h10,
					target_number: 10,
				},
				sign_prevote(ALICE, 7, 0, h10, 10),
				grandpa_id(ALICE),
			),
			Error::<Test>::StallPrevoteAlreadyRecorded
		);

		run_to_block(submit_at + cd);
		assert_noop!(
			Validator::submit_stall_prevote(
				RuntimeOrigin::none(),
				StallPrevoteInput {
					session_index: 2,
					set_id: 0,
					round: 6,
					target_hash: h10,
					target_number: 10,
				},
				sign_prevote(ALICE, 6, 0, h10, 10),
				grandpa_id(ALICE),
			),
			Error::<Test>::StallPrevoteAlreadyRecorded
		);
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 2,
				set_id: 0,
				round: 7,
				target_hash: h10,
				target_number: 10,
			},
			sign_prevote(ALICE, 7, 0, h10, 10),
			grandpa_id(ALICE),
		));
		let updated = StallPrevotes::<Test>::get(2, ALICE).unwrap();
		assert_eq!(updated.round, 7);
		assert_eq!(updated.recorded_at, submit_at + cd);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
#[allow(deprecated)]
fn submit_stall_prevote_accepts_pruned_and_sibling_fork_targets_without_block_hash_lookup() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);
		let mut queued = vec![ALICE];

		run_to_block(12);
		anchor_commit(&[ALICE], 10, 1);
		run_to_block(period);
		rotate_session(0, &mut queued);
		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);

		run_to_block(period * 2 + 2);
		let h10 = block_hash_for(10);

		assert_noop!(
			Validator::submit_stall_prevote(
				RuntimeOrigin::none(),
				StallPrevoteInput {
					session_index: 1,
					set_id: 0,
					round: 2,
					target_hash: h10,
					target_number: 10,
				},
				sign_prevote(ALICE, 2, 0, h10, 10),
				grandpa_id(ALICE),
			),
			Error::<Test>::InvalidVoteTarget
		);
		let next_sess_call = crate::Call::submit_stall_prevote {
			prevote: StallPrevoteInput {
				session_index: 3,
				set_id: 0,
				round: 2,
				target_hash: h10,
				target_number: 10,
			},
			signature: sign_prevote(ALICE, 2, 0, h10, 10),
			id: grandpa_id(ALICE),
		};
		assert_ok!(Validator::validate_unsigned(TransactionSource::External, &next_sess_call));
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::InBlock, &next_sess_call),
			Err(TransactionValidityError::Invalid(InvalidTransaction::Future)),
		);
		let far_sess_call = crate::Call::submit_stall_prevote {
			prevote: StallPrevoteInput {
				session_index: 4,
				set_id: 0,
				round: 2,
				target_hash: h10,
				target_number: 10,
			},
			signature: sign_prevote(ALICE, 2, 0, h10, 10),
			id: grandpa_id(ALICE),
		};
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::External, &far_sess_call),
			Err(TransactionValidityError::Invalid(InvalidTransaction::Custom(1))),
		);

		assert_noop!(
			Validator::submit_stall_prevote(
				RuntimeOrigin::none(),
				StallPrevoteInput {
					session_index: 2,
					set_id: 0,
					round: 2,
					target_hash: H256::zero(),
					target_number: 15,
				},
				sign_prevote(ALICE, 2, 0, H256::zero(), 15),
				grandpa_id(ALICE),
			),
			Error::<Test>::UnknownBlockHash
		);

		let sibling_fork_hash = H256::repeat_byte(0xFE);
		assert_ne!(System::block_hash(15), sibling_fork_hash);
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 2,
				set_id: 0,
				round: 2,
				target_hash: sibling_fork_hash,
				target_number: 15,
			},
			sign_prevote(ALICE, 2, 0, sibling_fork_hash, 15),
			grandpa_id(ALICE),
		));
		let fork_rec = StallPrevotes::<Test>::get(2, ALICE).unwrap();
		assert_eq!(fork_rec.target_number, 15);
		assert!(!fork_rec.is_canonical);
		assert_eq!(StallPrevoteRange::<Test>::get(), Some((2, 2)));

		frame_system::BlockHash::<Test>::remove(10);
		assert_eq!(System::block_hash(10), H256::zero());
		run_to_block(period * 3);
		rotate_session(2, &mut queued);
		run_to_block(period * 3 + 2);
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 3,
				set_id: 0,
				round: 3,
				target_hash: h10,
				target_number: 10,
			},
			sign_prevote(ALICE, 3, 0, h10, 10),
			grandpa_id(ALICE),
		));
		let pruned_rec = StallPrevotes::<Test>::get(3, ALICE).unwrap();
		assert_eq!(pruned_rec.target_number, 10);
		assert!(pruned_rec.is_canonical);
		assert_eq!(StallPrevoteRange::<Test>::get(), Some((2, 3)));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn stall_prevote_pruning_respects_retention_window_boundary() {
	let bond = min_bond();
	let period = session_period();
	let weight = expected_weight(bond);
	let retention = STALL_PREVOTE_RETENTION_SESSIONS;
	let mut ext = new_test_ext(vec![(ALICE, bond * 2)]);
	let mut queued = vec![ALICE];
	ext.execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);

		run_to_block(12);
		anchor_commit(&[ALICE], 10, 1);
		let dummy_rec = crate::StallPrevoteRecord {
			set_id: 0,
			round: 2,
			target_number: 10,
			target_hash: block_hash_for(10),
			is_canonical: true,
			recorded_at: 12,
		};

		StallPrevotes::<Test>::insert(3, ALICE, dummy_rec);
		StallPrevotes::<Test>::insert(3, BOB, dummy_rec);
		StallPrevotes::<Test>::insert(4, ALICE, dummy_rec);
		StallPrevoteRange::<Test>::put((3, 4));
	});
	let _ = ext.commit_all();

	let advance_recovered = |s_idx: u32, round: u64, queued: &mut Vec<AccountId>| {
		CurrentSession::set(s_idx);
		let t_rec = u64::from(s_idx) * period + 2;
		run_to_block(t_rec + 1);
		CurrentSessionSnapshot::<Test>::put(crate::SessionSnapshot {
			session_index: s_idx,
			start_block: u64::from(s_idx) * period,
			seed: H256::repeat_byte(0x01),
			total_paid_weight: weight,
			total_effective_weight: weight,
			finality_advanced: false,
			anchor_count: 0,
			is_migration_grace: false,
		});
		anchor_commit(&[ALICE], t_rec, round);
		run_to_block(u64::from(s_idx + 1) * period);
		rotate_session(s_idx, queued);
	};

	ext.execute_with(|| {
		advance_recovered(2 + retention, 3, &mut queued);
		assert_eq!(StallPrevotes::<Test>::iter_prefix(3).count(), 2);
		assert!(StallPrevotes::<Test>::contains_key(4, ALICE));
		assert_eq!(StallPrevoteRange::<Test>::get(), Some((3, 4)));
	});
	let _ = ext.commit_all();
	ext.execute_with(|| {
		advance_recovered(3 + retention, 4, &mut queued);
		assert_eq!(StallPrevotes::<Test>::iter_prefix(3).count(), 0);
		assert!(StallPrevotes::<Test>::contains_key(4, ALICE));
		assert_eq!(StallPrevoteRange::<Test>::get(), Some((4, 4)));
	});
	let _ = ext.commit_all();
	ext.execute_with(|| {
		advance_recovered(4 + retention, 5, &mut queued);
		assert_eq!(StallPrevotes::<Test>::iter().count(), 0);
		assert_eq!(StallPrevoteRange::<Test>::get(), None);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn stall_prevote_pruning_advances_only_after_the_last_key_at_the_budget() {
	let budget = MAX_STALL_PREVOTES_PRUNED_PER_END;
	let period = session_period();
	let retention = STALL_PREVOTE_RETENTION_SESSIONS;
	for total in [budget, budget + 1] {
		let mut ext = new_test_ext(vec![(ALICE, min_bond() * 2)]);
		let mut queued = vec![ALICE];
		ext.execute_with(|| {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), min_bond()));
			seat_initial_validators(&queued);
			run_to_block(period);
			rotate_session(0, &mut queued);
			run_to_block(period + 1);
			record_canonical_stall(ALICE, 1, period);
			let rec = StallPrevotes::<Test>::get(1, ALICE).unwrap();
			// The mock seats fewer validators than a single pruning batch.
			assert!(max_validators() < budget);
			for i in 1..total {
				StallPrevotes::<Test>::insert(1, ALICE + u64::from(i), rec);
			}
			for session in 1..=retention {
				run_to_block(period * u64::from(session + 1));
				rotate_session(session, &mut queued);
			}
			record_canonical_stall(ALICE, 2, System::block_number() - 1);
			assert_eq!(StallPrevoteRange::<Test>::get(), Some((1, retention + 1)));
			assert_ok!(Validator::do_try_state());
		});
		ext.commit_all().unwrap();
		ext.execute_with(|| {
			let end = period * u64::from(retention + 2);
			run_to_block(end);
			anchor_commit(&[ALICE], end - 1, 3);
			rotate_session(retention + 1, &mut queued);
			let (remaining, cursor) = if total == budget { (0, 2) } else { (1, 1) };
			assert_eq!(StallPrevotes::<Test>::iter_prefix(1).count(), remaining);
			assert_eq!(
				StallPrevoteRange::<Test>::get(),
				Some((cursor, retention + 1))
			);
			assert!(StallPrevotes::<Test>::contains_key(retention + 1, ALICE));
			assert_ok!(Validator::do_try_state());
		});
	}
}

#[test]
#[allow(deprecated)]
fn stall_priority_quantizes_round_deltas_and_supports_set_id_above_u16_max() {
	let bond = min_bond();
	let period = session_period();
	let w = expected_weight(bond);
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);
		let mut queued = vec![ALICE];
		run_to_block(12);
		anchor_commit(&[ALICE], 10, 5);
		run_to_block(period);
		rotate_session(0, &mut queued);
		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		run_to_block(period * 2 + 2);
		let h10 = block_hash_for(10);
		let h_recent = block_hash_for(period * 2 + 1);
		let fork_recent = H256::repeat_byte(0xCC);
		let prio = |set_id: SetId, round: u64, num: u64, hash: H256| {
			let call = crate::Call::submit_stall_prevote {
				prevote: StallPrevoteInput {
					session_index: 2,
					set_id,
					round,
					target_hash: hash,
					target_number: num,
				},
				signature: sign_prevote(ALICE, round, set_id, hash, num),
				id: grandpa_id(ALICE),
			};
			Validator::validate_unsigned(TransactionSource::External, &call).unwrap().priority
		};

		let mut prev = prio(0, 6, 10, h10);
		for delta in [
			2u64,
			32,
			33,
			64,
			1_000,
			MAX_STALL_ROUND_LINEAR_DELTA - 1,
			MAX_STALL_ROUND_LINEAR_DELTA,
		] {
			let cur = prio(0, 5 + delta, 10, h10);
			assert!(cur > prev, "delta {delta} must strictly increase");
			prev = cur;
		}
		let next_pow2 = MAX_STALL_ROUND_LINEAR_DELTA.next_power_of_two();
		let p_above = prio(0, 5 + MAX_STALL_ROUND_LINEAR_DELTA + 1, 10, h10);
		let p_pow2_end = prio(0, 5 + next_pow2 - 1, 10, h10);
		let p_next_pow2 = prio(0, 5 + next_pow2, 10, h10);
		assert!(p_above > prev);
		assert_eq!(p_above, p_pow2_end);
		assert!(p_next_pow2 > p_pow2_end);

		assert!(prio(0, 6, period * 2 + 1, h_recent) > prio(0, 6, period * 2 + 1, fork_recent));

		let high_round = 5 + MAX_STALL_ROUND_LINEAR_DELTA * 2;
		assert_eq!(prio(0, high_round + 1, 10, h10), prio(0, high_round + 2, 10, h10));
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 2,
				set_id: 0,
				round: high_round,
				target_hash: h10,
				target_number: 10,
			},
			sign_prevote(ALICE, high_round, 0, h10, 10),
			grandpa_id(ALICE),
		));
		assert!(prio(0, high_round + 2, 10, h10) > prio(0, high_round + 1, 10, h10));

		let hi_set = 0x1_0000u64;
		CurrentSetId::set(hi_set + 1);
		Validator::record_grandpa_set(GrandpaSetInput {
			set_id: hi_set,
			session_index: 1,
			effective_block: period,
			enact_block: period,
			end_block: Some(period * 2),
			is_forced: false,
			members: vec![(Some(ALICE), grandpa_id(ALICE), w)],
		});
		Validator::record_grandpa_set(GrandpaSetInput::standard(
			hi_set + 1,
			2,
			period * 2,
			vec![(ALICE, grandpa_id(ALICE), w)],
		));
		assert!(prio(hi_set, 1, 10, h10) > prio(hi_set, 0, 10, h10));
		assert!(prio(hi_set + 1, 0, 10, h10) > prio(hi_set, u64::MAX, 10, h10));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
#[allow(deprecated)]
fn validate_unsigned_admits_next_session_boundary_payloads_without_pool_ban() {
	let bond = min_bond();
	let period = session_period();
	let base_priority = unsigned_priority();
	let proof_longevity = state_challenge_max_block_delay().saturating_add(2).max(3);
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE]);
		QueuedValidators::set(vec![ALICE, BOB]);
		QueuedGrandpaKeys::set(vec![
			(ALICE, grandpa_id(ALICE)),
			(BOB, grandpa_id(BOB)),
		]);

		run_to_block(period - 1);
		let next_vote_hash = H256::repeat_byte(0xAB);
		let next_vote = crate::Call::submit_grandpa_vote {
			vote: GrandpaVoteInput {
				set_id: 1,
				round: 1,
				target_hash: next_vote_hash,
				target_number: period,
			},
			signature: sign_precommit(BOB, 1, 1, next_vote_hash, period),
			id: grandpa_id(BOB),
		};
		let valid_vote =
			Validator::validate_unsigned(TransactionSource::External, &next_vote).unwrap();
		assert_eq!(valid_vote.provides, vec![("ValidatorVote", (1u32, BOB)).encode()]);
		assert_eq!(valid_vote.priority, base_priority.saturating_sub(1));
		assert_eq!(valid_vote.longevity, 5);
		assert!(valid_vote.propagate);
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::InBlock, &next_vote),
			Err(InvalidTransaction::Future.into()),
		);

		let next_proof = build_state_proof_call(
			BOB,
			1,
			0,
			period + 2,
			H256::repeat_byte(0xCD),
			H256::repeat_byte(0xEF),
		);
		let valid_proof =
			Validator::validate_unsigned(TransactionSource::External, &next_proof).unwrap();
		assert_eq!(
			valid_proof.provides,
			vec![("ValidatorStateProof", (1u32, 0u8, BOB, 0xCDu8 & 0b111)).encode()],
		);
		assert_eq!(valid_proof.priority, base_priority + 5);
		assert_eq!(valid_proof.longevity, proof_longevity);
		assert!(valid_proof.propagate);
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::InBlock, &next_proof),
			Err(InvalidTransaction::Future.into()),
		);
	});
}

#[test]
#[allow(deprecated)]
fn validator_quality_dispatchables_use_operational_class_and_pays_no() {
	use frame_support::dispatch::{DispatchClass, GetDispatchInfo, Pays};

	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);

		let lock_call = crate::Call::<Test>::lock { amount: bond };
		let exit_call = crate::Call::<Test>::request_exit {};
		let force_kick_call = crate::Call::<Test>::force_slash_and_kick {
			offenders: BoundedVec::default(),
		};
		assert_eq!(lock_call.get_dispatch_info().class, DispatchClass::Normal);
		assert_eq!(exit_call.get_dispatch_info().class, DispatchClass::Normal);
		assert_eq!(force_kick_call.get_dispatch_info().class, DispatchClass::Normal);
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::External, &lock_call),
			Err(UnknownTransaction::NoUnsignedValidator.into()),
		);
		assert_eq!(
			Validator::pre_dispatch(&lock_call),
			Err(UnknownTransaction::NoUnsignedValidator.into()),
		);

		let (s0, b0, _) = Validator::challenge_blocks_for(&ALICE).unwrap();
		run_to_block(b0 + 1);
		let proof_hash = block_hash_for(b0);
		let digest = H256::repeat_byte(0x42);
		let proof_call = build_state_proof_call(ALICE, s0, 0, b0, proof_hash, digest);
		assert_eq!(proof_call.get_dispatch_info().class, DispatchClass::Operational);
		let proof_info = Validator::submit_state_proof(
			RuntimeOrigin::none(),
			StateProofInput {
				session_index: s0,
				slot: 0,
				challenge_block: b0,
				block_hash: proof_hash,
				digest,
			},
			sign_state_proof(ALICE, s0, 0, b0 as u32, proof_hash, digest),
			grandpa_id(ALICE),
		)
		.expect("state proof must succeed");
		assert_eq!(proof_info.pays_fee, Pays::No);

		let anchor_target = b0.max(10);
		run_to_block(anchor_target + 2);
		let (commit, anc) = build_commit(&[ALICE], 0, anchor_target, 1);
		let anchor_call = crate::Call::<Test>::anchor_grandpa_commit {
			set_id: 0,
			round: 1,
			commit: commit.clone(),
			votes_ancestries: anc.clone(),
		};
		assert_eq!(anchor_call.get_dispatch_info().class, DispatchClass::Operational);

		let future_anchor = crate::Call::<Test>::anchor_grandpa_commit {
			set_id: 1,
			round: 1,
			commit: commit.clone(),
			votes_ancestries: anc.clone(),
		};
		assert_eq!(
			Validator::pre_dispatch(&future_anchor),
			Err(InvalidTransaction::Future.into()),
		);

		let anchor_info = Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			0,
			1,
			commit,
			anc,
		)
		.expect("anchor commit must succeed");
		assert_eq!(anchor_info.pays_fee, Pays::No);

		let (hdr, _, nodes) = build_header_and_state_proof(b0, s0, 0, ALICE);
		let fraud_unsigned = crate::Call::<Test>::challenge_state_proof_unsigned {
			session_index: s0,
			slot: 0,
			offender: ALICE,
			header: hdr.clone(),
			proof_nodes: nodes.clone(),
		};
		let fraud_signed = crate::Call::<Test>::challenge_state_proof {
			session_index: s0,
			slot: 0,
			offender: ALICE,
			header: hdr,
			proof_nodes: nodes,
		};
		assert_eq!(fraud_unsigned.get_dispatch_info().class, DispatchClass::Operational);
		assert_eq!(fraud_signed.get_dispatch_info().class, DispatchClass::Operational);

		let mut queued = vec![ALICE];
		run_to_block(period);
		rotate_session(0, &mut queued);
		run_to_block(period + 2);
		let vote_target = period + 1;
		let vote_hash = block_hash_for(vote_target);
		let vote_sig = sign_precommit(ALICE, 2, 0, vote_hash, vote_target);
		let vote_call = crate::Call::<Test>::submit_grandpa_vote {
			vote: GrandpaVoteInput {
				set_id: 0,
				round: 2,
				target_hash: vote_hash,
				target_number: vote_target,
			},
			signature: vote_sig.clone(),
			id: grandpa_id(ALICE),
		};
		assert_eq!(vote_call.get_dispatch_info().class, DispatchClass::Operational);
		let vote_info = Validator::submit_grandpa_vote(
			RuntimeOrigin::none(),
			GrandpaVoteInput {
				set_id: 0,
				round: 2,
				target_hash: vote_hash,
				target_number: vote_target,
			},
			vote_sig,
			grandpa_id(ALICE),
		)
		.expect("grandpa vote must succeed");
		assert_eq!(vote_info.pays_fee, Pays::No);

		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);
		run_to_block(period * 2 + 2);
		let stall_hash = block_hash_for(anchor_target);
		let stall_sig = sign_prevote(ALICE, 3, 0, stall_hash, anchor_target);
		let stall_call = crate::Call::<Test>::submit_stall_prevote {
			prevote: StallPrevoteInput {
				session_index: 2,
				set_id: 0,
				round: 3,
				target_hash: stall_hash,
				target_number: anchor_target,
			},
			signature: stall_sig.clone(),
			id: grandpa_id(ALICE),
		};
		assert_eq!(stall_call.get_dispatch_info().class, DispatchClass::Operational);
		let stall_info = Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 2,
				set_id: 0,
				round: 3,
				target_hash: stall_hash,
				target_number: anchor_target,
			},
			stall_sig,
			grandpa_id(ALICE),
		)
		.expect("stall prevote must succeed");
		assert_eq!(stall_info.pays_fee, Pays::No);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
#[allow(deprecated)]
fn unsigned_validation_sets_exact_longevity_for_canonical_and_fork_payloads() {
	let bond = min_bond();
	let period = session_period();
	let base_priority = unsigned_priority();
	let proof_longevity = state_challenge_max_block_delay().saturating_add(2).max(3);
	let min_stall_longevity = u64::from(STALL_PREVOTE_UPDATE_COOLDOWN).saturating_add(5);
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);

		let (s0, b0, _) = Validator::challenge_blocks_for(&ALICE).unwrap();
		run_to_block(b0 + 1);
		let canon_b0 = block_hash_for(b0);
		let fork_b0 = H256::repeat_byte(0xAA);
		assert_ne!(canon_b0, fork_b0);

		let vote_canon = crate::Call::<Test>::submit_grandpa_vote {
			vote: GrandpaVoteInput {
				set_id: 0,
				round: 1,
				target_hash: canon_b0,
				target_number: b0,
			},
			signature: sign_precommit(ALICE, 1, 0, canon_b0, b0),
			id: grandpa_id(ALICE),
		};
		let vote_fork = crate::Call::<Test>::submit_grandpa_vote {
			vote: GrandpaVoteInput {
				set_id: 0,
				round: 1,
				target_hash: fork_b0,
				target_number: b0,
			},
			signature: sign_precommit(ALICE, 1, 0, fork_b0, b0),
			id: grandpa_id(ALICE),
		};
		let v_vote_canon =
			Validator::validate_unsigned(TransactionSource::External, &vote_canon).unwrap();
		let v_vote_fork =
			Validator::validate_unsigned(TransactionSource::External, &vote_fork).unwrap();
		assert_eq!(v_vote_canon.longevity, period.max(5));
		assert_eq!(v_vote_canon.priority, base_priority);
		assert_eq!(v_vote_fork.longevity, 5);
		assert_eq!(v_vote_fork.priority, base_priority.saturating_sub(1));

		let proof_canon = build_state_proof_call(ALICE, s0, 0, b0, canon_b0, H256::repeat_byte(0x11));
		let proof_fork = build_state_proof_call(ALICE, s0, 0, b0, fork_b0, H256::repeat_byte(0x22));
		let v_proof_canon =
			Validator::validate_unsigned(TransactionSource::External, &proof_canon).unwrap();
		let v_proof_fork =
			Validator::validate_unsigned(TransactionSource::External, &proof_fork).unwrap();
		assert_eq!(v_proof_canon.longevity, proof_longevity);
		assert_eq!(v_proof_canon.priority, base_priority + 6);
		assert_eq!(v_proof_fork.longevity, proof_longevity);
		assert_eq!(v_proof_fork.priority, base_priority + 5);

		let mut queued = vec![ALICE];
		run_to_block(period);
		rotate_session(0, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);
		run_to_block(period + 2);
		let stall_target = period + 1;
		let stall_canon_hash = block_hash_for(stall_target);
		let stall_fork_hash = H256::repeat_byte(0xBB);
		let stall_canon = crate::Call::<Test>::submit_stall_prevote {
			prevote: StallPrevoteInput {
				session_index: 1,
				set_id: 0,
				round: 2,
				target_hash: stall_canon_hash,
				target_number: stall_target,
			},
			signature: sign_prevote(ALICE, 2, 0, stall_canon_hash, stall_target),
			id: grandpa_id(ALICE),
		};
		let stall_fork = crate::Call::<Test>::submit_stall_prevote {
			prevote: StallPrevoteInput {
				session_index: 1,
				set_id: 0,
				round: 2,
				target_hash: stall_fork_hash,
				target_number: stall_target,
			},
			signature: sign_prevote(ALICE, 2, 0, stall_fork_hash, stall_target),
			id: grandpa_id(ALICE),
		};
		let v_stall_canon =
			Validator::validate_unsigned(TransactionSource::External, &stall_canon).unwrap();
		let v_stall_fork =
			Validator::validate_unsigned(TransactionSource::External, &stall_fork).unwrap();
		assert_eq!(v_stall_canon.longevity, period.max(min_stall_longevity));
		assert_eq!(v_stall_fork.longevity, min_stall_longevity);
		assert_eq!(v_stall_canon.priority, v_stall_fork.priority + 1);
	});
}

#[test]
fn submit_grandpa_vote_rejects_active_and_pending_sets_during_pending_change() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE]);

		let mut queued = vec![ALICE, BOB];
		QueuedValidators::set(queued.clone());
		QueuedGrandpaKeys::set(vec![
			(ALICE, grandpa_id(ALICE)),
			(BOB, grandpa_id(BOB)),
		]);

		run_to_block(period);
		anchor_commit(&[ALICE], period - 5, 1);
		begin_session_rotation(0, &mut queued);
		assert!(HasPendingGrandpaChange::get());
		assert_eq!(Validator::active_grandpa_set_id(), 0);
		assert_eq!(CurrentSetId::get(), 1);

		run_to_block(period + 2);
		let target_number = period + 1;
		let target_hash = block_hash_for(target_number);

		for who in [ALICE, BOB] {
			for blocked_set in [0u64, 1u64] {
				assert_noop!(
					Validator::submit_grandpa_vote(
						RuntimeOrigin::none(),
						GrandpaVoteInput {
							set_id: blocked_set,
							round: 2,
							target_hash,
							target_number,
						},
						sign_precommit(who, 2, blocked_set, target_hash, target_number),
						grandpa_id(who),
					),
					Error::<Test>::InvalidAuthoritySet
				);
			}
			assert!(!VotedThisSession::<Test>::contains_key(who));
		}

		enact_pending_grandpa_change();
		for who in [ALICE, BOB] {
			assert_noop!(
				Validator::submit_grandpa_vote(
					RuntimeOrigin::none(),
					GrandpaVoteInput {
						set_id: 0,
						round: 2,
						target_hash,
						target_number,
					},
					sign_precommit(who, 2, 0, target_hash, target_number),
					grandpa_id(who),
				),
				Error::<Test>::InvalidAuthoritySet
			);
			assert!(!VotedThisSession::<Test>::contains_key(who));
			assert_ok!(Validator::submit_grandpa_vote(
				RuntimeOrigin::none(),
				GrandpaVoteInput {
					set_id: 1,
					round: 2,
					target_hash,
					target_number,
				},
				sign_precommit(who, 2, 1, target_hash, target_number),
				grandpa_id(who),
			));
			assert!(VotedThisSession::<Test>::contains_key(who));
			System::assert_last_event(
				Event::GrandpaVoteRecorded {
					who,
					session_index: 1,
					round: 2,
					target_number,
				}
				.into(),
			);
		}
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
#[allow(deprecated)]
fn pool_admits_next_forced_set_stall_prevote_while_in_block_stays_future() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![
		(ALICE, bond * 2),
		(BOB, bond * 2),
		(CHARLIE, bond * 2),
	])
	.execute_with(|| {
		for who in [ALICE, BOB, CHARLIE] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		seat_initial_validators(&[ALICE, BOB]);

		let mut queued = vec![ALICE, BOB];
		run_to_block(period);
		rotate_session(0, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);
		assert_eq!(queued, [ALICE, BOB, CHARLIE]);

		run_to_block(period + 2);
		let target_num = period + 1;
		let target_hash = block_hash_for(target_num);
		let next_forced_stall = crate::Call::<Test>::submit_stall_prevote {
			prevote: StallPrevoteInput {
				session_index: 2,
				set_id: 1,
				round: 0,
				target_hash,
				target_number: target_num,
			},
			signature: sign_prevote(CHARLIE, 0, 1, target_hash, target_num),
			id: grandpa_id(CHARLIE),
		};
		let valid =
			Validator::validate_unsigned(TransactionSource::External, &next_forced_stall).unwrap();
		assert_eq!(
			valid.provides,
			vec![("ValidatorStallPrevote", (2u32, CHARLIE)).encode()]
		);
		assert!(valid.propagate);
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::InBlock, &next_forced_stall),
			Err(InvalidTransaction::Future.into()),
		);
		assert_eq!(
			Validator::pre_dispatch(&next_forced_stall),
			Err(InvalidTransaction::Future.into()),
		);

		assert_ok!(Validator::do_try_state());
	});
}

#[test]
#[allow(deprecated)]
fn session_boundary_pool_vote_keeps_next_session_tag_and_rejects_stalled_exited_voter() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);

		run_to_block(period - 1);
		let cur_hash = block_hash_for(period - 1);
		let cur_vote = crate::Call::<Test>::submit_grandpa_vote {
			vote: GrandpaVoteInput {
				set_id: 0,
				round: 1,
				target_hash: cur_hash,
				target_number: period - 1,
			},
			signature: sign_precommit(ALICE, 1, 0, cur_hash, period - 1),
			id: grandpa_id(ALICE),
		};
		let next_hash = H256::repeat_byte(0x77);
		let next_vote = crate::Call::<Test>::submit_grandpa_vote {
			vote: GrandpaVoteInput {
				set_id: 0,
				round: 2,
				target_hash: next_hash,
				target_number: period,
			},
			signature: sign_precommit(ALICE, 2, 0, next_hash, period),
			id: grandpa_id(ALICE),
		};
		let valid_cur = Validator::validate_unsigned(TransactionSource::External, &cur_vote).unwrap();
		let valid_next =
			Validator::validate_unsigned(TransactionSource::External, &next_vote).unwrap();
		assert_eq!(valid_cur.provides, vec![("ValidatorVote", (0u32, ALICE)).encode()]);
		assert_eq!(valid_next.provides, vec![("ValidatorVote", (1u32, ALICE)).encode()]);
		assert_ne!(valid_cur.provides, valid_next.provides);

		// Stall occurs while BOB requests exit and leaves `SessionValidators` across two rotations.
		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(BOB)));
		let mut queued = vec![ALICE, BOB];
		run_to_block(period);
		rotate_session(0, &mut queued);
		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		assert!(!SessionValidators::<Test>::contains_key(BOB));
		assert!(Validator::is_in_active_grandpa_set(&BOB));
		run_to_block(period * 2 + 2);
		let target = period * 2 + 1;
		let th = block_hash_for(target);
		let vote = GrandpaVoteInput {
			set_id: 0,
			round: 5,
			target_hash: th,
			target_number: target,
		};
		assert_eq!(
			Validator::classify_grandpa_vote(&vote, &grandpa_id(BOB)),
			crate::GrandpaVoteEligibility::Ineligible
		);
		assert_eq!(
			Validator::classify_grandpa_vote(&vote, &grandpa_id(ALICE)),
			crate::GrandpaVoteEligibility::Eligible
		);
		let bob_stall_vote = crate::Call::<Test>::submit_grandpa_vote {
			vote,
			signature: sign_precommit(BOB, 5, 0, th, target),
			id: grandpa_id(BOB),
		};
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::External, &bob_stall_vote),
			Err(TransactionValidityError::Invalid(InvalidTransaction::Custom(1))),
		);
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::InBlock, &bob_stall_vote),
			Err(InvalidTransaction::Stale.into()),
		);
		assert_noop!(
			Validator::submit_grandpa_vote(
				RuntimeOrigin::none(),
				GrandpaVoteInput {
					set_id: 0,
					round: 5,
					target_hash: th,
					target_number: target,
				},
				sign_precommit(BOB, 5, 0, th, target),
				grandpa_id(BOB),
			),
			Error::<Test>::UnknownAuthority
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
#[allow(deprecated)]
fn stall_prevote_records_target_hash_canonical_flag_and_rejects_head_height_in_block() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);

		run_to_block(12);
		anchor_commit(&[ALICE], 10, 2);
		let mut queued = vec![ALICE];
		run_to_block(period);
		rotate_session(0, &mut queued);
		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);

		let now = period * 2 + 5;
		run_to_block(now);
		let head_target_hash = H256::repeat_byte(0xAA);
		let head_call = crate::Call::submit_stall_prevote {
			prevote: StallPrevoteInput {
				session_index: 2,
				set_id: 0,
				round: 6,
				target_hash: head_target_hash,
				target_number: now,
			},
			signature: sign_prevote(ALICE, 6, 0, head_target_hash, now),
			id: grandpa_id(ALICE),
		};
		assert_ok!(Validator::validate_unsigned(TransactionSource::External, &head_call));
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::InBlock, &head_call),
			Err(InvalidTransaction::Future.into()),
		);
		assert_noop!(
			Validator::submit_stall_prevote(
				RuntimeOrigin::none(),
				StallPrevoteInput {
					session_index: 2,
					set_id: 0,
					round: 6,
					target_hash: head_target_hash,
					target_number: now,
				},
				sign_prevote(ALICE, 6, 0, head_target_hash, now),
				grandpa_id(ALICE),
			),
			Error::<Test>::InvalidVoteTarget
		);

		let target_num = now - 1;
		let fork_hash = H256::repeat_byte(0xBB);
		let canonical_hash = block_hash_for(target_num);
		assert_ne!(fork_hash, canonical_hash);
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 2,
				set_id: 0,
				round: 6,
				target_hash: fork_hash,
				target_number: target_num,
			},
			sign_prevote(ALICE, 6, 0, fork_hash, target_num),
			grandpa_id(ALICE),
		));
		let rec_fork = StallPrevotes::<Test>::get(2, ALICE).unwrap();
		assert_eq!(rec_fork.target_hash, fork_hash);
		assert!(!rec_fork.is_canonical);
		System::assert_last_event(
			Event::StallPrevoteRecorded {
				who: ALICE,
				session_index: 2,
				round: 6,
				target_number: target_num,
				target_hash: fork_hash,
				is_canonical: false,
			}
			.into(),
		);

		run_to_block(now + u64::from(STALL_PREVOTE_UPDATE_COOLDOWN));
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 2,
				set_id: 0,
				round: 6,
				target_hash: canonical_hash,
				target_number: target_num,
			},
			sign_prevote(ALICE, 6, 0, canonical_hash, target_num),
			grandpa_id(ALICE),
		));
		let rec_canon = StallPrevotes::<Test>::get(2, ALICE).unwrap();
		assert_eq!(rec_canon.target_hash, canonical_hash);
		assert!(rec_canon.is_canonical);
		System::assert_last_event(
			Event::StallPrevoteRecorded {
				who: ALICE,
				session_index: 2,
				round: 6,
				target_number: target_num,
				target_hash: canonical_hash,
				is_canonical: true,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
#[allow(deprecated)]
fn stall_verified_block_hashes_preserve_canonical_flag_past_hash_eviction_and_clear_on_recovery() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);
		let mut queued = vec![ALICE, BOB];

		run_to_block(12);
		anchor_commit(&[ALICE, BOB], 10, 1);
		run_to_block(period);
		rotate_session(0, &mut queued);
		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);

		run_to_block(period * 2 + 2);
		let target_num = 15u64;
		let canonical_15 = block_hash_for(target_num);
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 2,
				set_id: 0,
				round: 2,
				target_hash: canonical_15,
				target_number: target_num,
			},
			sign_prevote(ALICE, 2, 0, canonical_15, target_num),
			grandpa_id(ALICE),
		));
		assert_eq!(StallCacheEpoch::<Test>::get(), 0);
		assert_eq!(StallValidatorTargets::<Test>::get(0, ALICE), Some(target_num));
		assert_eq!(
			StallVerifiedBlockHashes::<Test>::get(0, target_num),
			Some((canonical_15, 1)),
		);
		assert_eq!(StallCachePruneRange::<Test>::get(), Some((0, 0)));

		// Evict System::BlockHash(15) and verify in-cooldown longevity cap + canonical preservation.
		frame_system::BlockHash::<Test>::remove(target_num);
		assert_eq!(System::block_hash(target_num), H256::zero());

		run_to_block(period * 2 + 5);
		assert!(!StallPrevotes::<Test>::contains_key(2, BOB));
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 2,
				set_id: 0,
				round: 2,
				target_hash: canonical_15,
				target_number: target_num,
			},
			sign_prevote(BOB, 2, 0, canonical_15, target_num),
			grandpa_id(BOB),
		));
		assert!(StallPrevotes::<Test>::get(2, BOB).unwrap().is_canonical);
		assert_eq!(StallValidatorTargets::<Test>::get(0, BOB), Some(target_num));
		assert_eq!(
			StallVerifiedBlockHashes::<Test>::get(0, target_num),
			Some((canonical_15, 2)),
		);

		let upgrade_call = crate::Call::submit_stall_prevote {
			prevote: StallPrevoteInput {
				session_index: 2,
				set_id: 0,
				round: 3,
				target_hash: canonical_15,
				target_number: target_num,
			},
			signature: sign_prevote(ALICE, 3, 0, canonical_15, target_num),
			id: grandpa_id(ALICE),
		};
		let pool_valid =
			Validator::validate_unsigned(TransactionSource::External, &upgrade_call).unwrap();
		let expected_remaining = u64::from(STALL_PREVOTE_UPDATE_COOLDOWN) - 3;
		assert_eq!(pool_valid.longevity, expected_remaining + 5);

		run_to_block(period * 2 + 2 + u64::from(STALL_PREVOTE_UPDATE_COOLDOWN));
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 2,
				set_id: 0,
				round: 3,
				target_hash: canonical_15,
				target_number: target_num,
			},
			sign_prevote(ALICE, 3, 0, canonical_15, target_num),
			grandpa_id(ALICE),
		));
		assert!(StallPrevotes::<Test>::get(2, ALICE).unwrap().is_canonical);
		assert_eq!(
			StallVerifiedBlockHashes::<Test>::get(0, target_num),
			Some((canonical_15, 2)),
		);
		assert_ok!(Validator::do_try_state());

		// Finality advancement retires the active stall cache epoch immediately, and end_session
		// drains the retired epoch and removes StallCachePruneRange.
		let rec_target = System::block_number() - 1;
		anchor_commit(&[ALICE, BOB], rec_target, 4);
		assert_eq!(StalledSessions::<Test>::get(), 0);
		assert_eq!(StallCacheEpoch::<Test>::get(), 1);
		assert_eq!(StallVerifiedBlockHashes::<Test>::get(1, target_num), None);
		assert_ok!(Validator::do_try_state());

		run_to_block(period * 3);
		rotate_session(2, &mut queued);
		assert_eq!(StallCacheEpoch::<Test>::get(), 1);
		assert_eq!(StallCachePruneRange::<Test>::get(), None);
		assert!(StallVerifiedBlockHashes::<Test>::iter().next().is_none());
		assert!(StallValidatorTargets::<Test>::iter().next().is_none());
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn stall_hash_cache_resists_adversarial_cycling_and_inherits_canonical_status_across_sessions() {
	let bond = min_bond();
	let period = session_period();
	let cd = u64::from(STALL_PREVOTE_UPDATE_COOLDOWN);
	new_test_ext(vec![
		(ALICE, bond * 2),
		(BOB, bond * 2),
		(CHARLIE, bond * 2),
		(DAVE, bond * 2),
	])
	.execute_with(|| {
		for who in [ALICE, BOB, CHARLIE, DAVE] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		seat_initial_validators(&[ALICE, BOB, CHARLIE, DAVE]);
		let mut queued = vec![ALICE, BOB, CHARLIE, DAVE];

		run_to_block(12);
		anchor_commit(&[ALICE, BOB, CHARLIE, DAVE], 10, 1);
		run_to_block(period);
		rotate_session(0, &mut queued);
		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);

		run_to_block(period * 2 + 2);
		let honest_a = 15u64;
		let honest_b = 16u64;
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 2,
				set_id: 0,
				round: 2,
				target_hash: block_hash_for(honest_a),
				target_number: honest_a,
			},
			sign_prevote(ALICE, 2, 0, block_hash_for(honest_a), honest_a),
			grandpa_id(ALICE),
		));
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 2,
				set_id: 0,
				round: 2,
				target_hash: block_hash_for(honest_b),
				target_number: honest_b,
			},
			sign_prevote(BOB, 2, 0, block_hash_for(honest_b), honest_b),
			grandpa_id(BOB),
		));

		let cycles = 20u64;
		for i in 0..cycles {
			let submit_at = period * 2 + 2 + i * cd;
			if System::block_number() < submit_at {
				run_to_block(submit_at);
			}
			let adv_target = 18 + i;
			let adv_hash = block_hash_for(adv_target);
			let adv_round = 3 + i;
			assert_ok!(Validator::submit_stall_prevote(
				RuntimeOrigin::none(),
				StallPrevoteInput {
					session_index: 2,
					set_id: 0,
					round: adv_round,
					target_hash: adv_hash,
					target_number: adv_target,
				},
				sign_prevote(CHARLIE, adv_round, 0, adv_hash, adv_target),
				grandpa_id(CHARLIE),
			));
		}

		let epoch = StallCacheEpoch::<Test>::get();
		let latest_charlie_target = 18 + cycles - 1;
		assert_eq!(StallVerifiedBlockHashes::<Test>::iter_prefix(epoch).count(), 3);
		assert_eq!(StallValidatorTargets::<Test>::iter_prefix(epoch).count(), 3);
		assert_eq!(StallValidatorTargets::<Test>::get(epoch, ALICE), Some(honest_a));
		assert_eq!(StallValidatorTargets::<Test>::get(epoch, BOB), Some(honest_b));
		assert_eq!(StallValidatorTargets::<Test>::get(epoch, CHARLIE), Some(latest_charlie_target));
		assert_eq!(
			StallVerifiedBlockHashes::<Test>::get(epoch, honest_a),
			Some((block_hash_for(honest_a), 1)),
		);
		assert_eq!(
			StallVerifiedBlockHashes::<Test>::get(epoch, honest_b),
			Some((block_hash_for(honest_b), 1)),
		);
		assert_eq!(StallVerifiedBlockHashes::<Test>::get(epoch, 18), None);
		assert_ok!(Validator::do_try_state());

		let post_window = expected_session_boundary(honest_b + block_hash_count() + 2);
		run_to_block(post_window);
		rotate_session(2, &mut queued);
		run_to_block(post_window + 2);

		assert_eq!(System::block_hash(honest_a), H256::zero());
		assert_eq!(System::block_hash(honest_b), H256::zero());

		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 3,
				set_id: 0,
				round: 100,
				target_hash: block_hash_for(honest_a),
				target_number: honest_a,
			},
			sign_prevote(DAVE, 100, 0, block_hash_for(honest_a), honest_a),
			grandpa_id(DAVE),
		));
		assert!(StallPrevotes::<Test>::get(3, DAVE).unwrap().is_canonical);
		assert_eq!(
			StallVerifiedBlockHashes::<Test>::get(epoch, honest_a),
			Some((block_hash_for(honest_a), 2)),
		);

		let recent_target = post_window + 1;
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 3,
				set_id: 0,
				round: 100,
				target_hash: block_hash_for(recent_target),
				target_number: recent_target,
			},
			sign_prevote(BOB, 100, 0, block_hash_for(recent_target), recent_target),
			grandpa_id(BOB),
		));
		assert_eq!(StallVerifiedBlockHashes::<Test>::get(epoch, honest_b), None);

		run_to_block(post_window + 2 + cd);
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 3,
				set_id: 0,
				round: 101,
				target_hash: block_hash_for(honest_b),
				target_number: honest_b,
			},
			sign_prevote(BOB, 101, 0, block_hash_for(honest_b), honest_b),
			grandpa_id(BOB),
		));
		assert!(StallPrevotes::<Test>::get(3, BOB).unwrap().is_canonical);
		assert_eq!(
			StallVerifiedBlockHashes::<Test>::get(epoch, honest_b),
			Some((block_hash_for(honest_b), 1)),
		);

		let forged_hash = H256::repeat_byte(0xEE);
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 3,
				set_id: 0,
				round: 101,
				target_hash: forged_hash,
				target_number: honest_b,
			},
			sign_prevote(CHARLIE, 101, 0, forged_hash, honest_b),
			grandpa_id(CHARLIE),
		));
		assert!(!StallPrevotes::<Test>::get(3, CHARLIE).unwrap().is_canonical);
		assert_eq!(
			StallVerifiedBlockHashes::<Test>::get(epoch, honest_b),
			Some((block_hash_for(honest_b), 1)),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
#[allow(deprecated)]
fn validate_unsigned_in_block_returns_future_for_grandpa_vote_during_pending_change() {
	let bond = min_bond();
	let period = session_period();
	let base_priority = unsigned_priority();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE]);

		let mut queued = vec![ALICE, BOB];
		QueuedValidators::set(queued.clone());
		QueuedGrandpaKeys::set(vec![
			(ALICE, grandpa_id(ALICE)),
			(BOB, grandpa_id(BOB)),
		]);

		run_to_block(period);
		anchor_commit(&[ALICE], period - 5, 1);
		begin_session_rotation(0, &mut queued);
		assert!(HasPendingGrandpaChange::get());
		assert_eq!(Validator::active_grandpa_set_id(), 0);
		assert_eq!(CurrentSetId::get(), 1);

		run_to_block(period + 2);
		let target_number = period + 1;
		let target_hash = block_hash_for(target_number);

		let vote_active_set = crate::Call::<Test>::submit_grandpa_vote {
			vote: GrandpaVoteInput {
				set_id: 0,
				round: 2,
				target_hash,
				target_number,
			},
			signature: sign_precommit(ALICE, 2, 0, target_hash, target_number),
			id: grandpa_id(ALICE),
		};
		let vote_bob_active_set = crate::Call::<Test>::submit_grandpa_vote {
			vote: GrandpaVoteInput {
				set_id: 0,
				round: 1,
				target_hash,
				target_number,
			},
			signature: sign_precommit(BOB, 1, 0, target_hash, target_number),
			id: grandpa_id(BOB),
		};
		let vote_pending_set = crate::Call::<Test>::submit_grandpa_vote {
			vote: GrandpaVoteInput {
				set_id: 1,
				round: 1,
				target_hash,
				target_number,
			},
			signature: sign_precommit(BOB, 1, 1, target_hash, target_number),
			id: grandpa_id(BOB),
		};

		assert_eq!(
			Validator::validate_unsigned(TransactionSource::External, &vote_active_set),
			Err(TransactionValidityError::Invalid(InvalidTransaction::Custom(1))),
		);
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::InBlock, &vote_active_set),
			Err(InvalidTransaction::Future.into()),
		);
		assert_eq!(
			Validator::pre_dispatch(&vote_active_set),
			Err(InvalidTransaction::Future.into()),
		);
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::External, &vote_bob_active_set),
			Err(TransactionValidityError::Invalid(InvalidTransaction::Custom(1))),
		);
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::InBlock, &vote_pending_set),
			Err(InvalidTransaction::Future.into()),
		);
		assert_eq!(
			Validator::pre_dispatch(&vote_pending_set),
			Err(InvalidTransaction::Future.into()),
		);
		for src in [TransactionSource::External, TransactionSource::Local] {
			let valid = Validator::validate_unsigned(src, &vote_pending_set).unwrap();
			assert_eq!(valid.provides, vec![("ValidatorVote", (1u32, BOB)).encode()]);
			assert_eq!(valid.priority, base_priority);
			assert_eq!(valid.longevity, period.max(5));
			assert!(valid.propagate);
		}

		enact_pending_grandpa_change();
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::InBlock, &vote_active_set),
			Err(InvalidTransaction::Stale.into()),
		);
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::External, &vote_bob_active_set),
			Err(TransactionValidityError::Invalid(InvalidTransaction::Custom(1))),
		);
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::InBlock, &vote_bob_active_set),
			Err(InvalidTransaction::Stale.into()),
		);
		let valid_enacted =
			Validator::validate_unsigned(TransactionSource::InBlock, &vote_pending_set).unwrap();
		assert_eq!(valid_enacted.provides, vec![("ValidatorVote", (1u32, BOB)).encode()]);
		assert_eq!(valid_enacted.priority, base_priority);
		assert_eq!(valid_enacted.longevity, period.max(5));
		assert_ok!(Validator::pre_dispatch(&vote_pending_set));
	});
}

#[test]
#[allow(deprecated)]
fn stall_rotated_session_keys_still_accept_grandpa_vote_from_frozen_active_set_key() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![(ALICE, bond * 3), (BOB, bond * 3)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);
		let mut queued = vec![ALICE, BOB];
		let k_old = grandpa_id(BOB);
		let k_new_pair = rotated_grandpa_pair(BOB, 1);
		let k_new = rotated_grandpa_id(BOB, 1);

		run_to_block(period);
		rotate_session(0, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);

		NextGrandpaKeys::mutate(|m| {
			m.insert(BOB, k_new.clone());
		});
		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		run_to_block(period * 3);
		rotate_session(2, &mut queued);

		assert_eq!(Validator::active_grandpa_set_id(), 0);
		assert!(GrandpaAuthoritySets::<Test>::get(0)
			.unwrap()
			.members
			.iter()
			.any(|m| m.owner == Some(BOB) && m.authority_id == k_old));
		assert_eq!(SessionValidators::<Test>::get(BOB).unwrap().grandpa_id, k_new);
		assert_eq!(SessionGrandpaOwner::<Test>::get(&k_old), None);
		assert_eq!(SessionGrandpaOwner::<Test>::get(&k_new), Some(BOB));

		run_to_block(period * 3 + 4);
		let target = period * 3 + 2;
		let target_hash = block_hash_for(target);

		assert_noop!(
			Validator::submit_grandpa_vote(
				RuntimeOrigin::none(),
				GrandpaVoteInput {
					set_id: 0,
					round: 2,
					target_hash,
					target_number: target,
				},
				sign_precommit_with(&k_new_pair, 2, 0, target_hash, target),
				k_new,
			),
			Error::<Test>::UnknownAuthority
		);

		let sig_old = sign_precommit(BOB, 2, 0, target_hash, target);
		let vote_call = crate::Call::<Test>::submit_grandpa_vote {
			vote: GrandpaVoteInput {
				set_id: 0,
				round: 2,
				target_hash,
				target_number: target,
			},
			signature: sig_old.clone(),
			id: k_old.clone(),
		};
		assert_ok!(Validator::validate_unsigned(TransactionSource::InBlock, &vote_call));
		assert_ok!(Validator::submit_grandpa_vote(
			RuntimeOrigin::none(),
			GrandpaVoteInput {
				set_id: 0,
				round: 2,
				target_hash,
				target_number: target,
			},
			sig_old,
			k_old,
		));
		assert!(VotedThisSession::<Test>::contains_key(BOB));
		System::assert_last_event(
			Event::GrandpaVoteRecorded {
				who: BOB,
				session_index: 3,
				round: 2,
				target_number: target,
			}
			.into(),
		);

		anchor_commit(&[ALICE, BOB], period * 3 + 3, 3);
		assert_eq!(StalledSessions::<Test>::get(), 0);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
#[allow(deprecated)]
fn pending_forced_stall_prevote_stays_future_in_block_without_shadowing_superseded_owner() {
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
		let shared_eve_key = grandpa_id(EVE);
		NextGrandpaKeys::mutate(|m| {
			m.insert(DAVE, shared_eve_key.clone());
		});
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
		rotate_session(0, &mut queued);
		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);

		let forced1 = vec![ALICE, CHARLIE, DAVE];
		DesiredValidators::<Test>::put(BoundedVec::try_from(forced1.clone()).unwrap());
		queued = forced1;
		QueuedValidators::set(queued.clone());
		QueuedGrandpaKeys::set(vec![
			(ALICE, grandpa_id(ALICE)),
			(CHARLIE, grandpa_id(CHARLIE)),
			(DAVE, shared_eve_key.clone()),
		]);

		run_to_block(period * 3);
		let delay = 5u64;
		let enact_block = period * 3 + delay;
		assert_eq!(forced_rotate(2, &mut queued, 15, delay), 1);

		run_to_block(enact_block - 1);
		assert!(HasPendingGrandpaChange::get());
		let vote_block = enact_block - 2;
		let vote_hash = block_hash_for(vote_block);

		let prevote = StallPrevoteInput {
			session_index: 3,
			set_id: 1,
			round: 2,
			target_hash: vote_hash,
			target_number: vote_block,
		};
		let parent = block_hash_for(System::block_number());
		assert_eq!(
			Validator::classify_stall_prevote(parent, &prevote, &grandpa_id(CHARLIE)),
			crate::StallPrevoteEligibility::NotYet,
		);
		let charlie_call = crate::Call::<Test>::submit_stall_prevote {
			prevote,
			signature: sign_prevote(CHARLIE, 2, 1, vote_hash, vote_block),
			id: grandpa_id(CHARLIE),
		};
		assert_ok!(Validator::validate_unsigned(TransactionSource::External, &charlie_call));
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::InBlock, &charlie_call),
			Err(InvalidTransaction::Future.into()),
		);
		assert_eq!(
			Validator::pre_dispatch(&charlie_call),
			Err(InvalidTransaction::Future.into()),
		);
		assert!(!crate::VerifiedStallPrevoteCache::<Test>::exists());

		assert_eq!(Validator::resolve_stall_authority_owner(1, &shared_eve_key), Some(EVE));
		let eve_sig = sign_prevote(EVE, 2, 1, vote_hash, vote_block);
		assert_eq!(
			Validator::classify_stall_prevote(parent, &prevote, &shared_eve_key),
			crate::StallPrevoteEligibility::Eligible,
		);
		let eve_call = crate::Call::<Test>::submit_stall_prevote {
			prevote,
			signature: eve_sig.clone(),
			id: shared_eve_key.clone(),
		};
		let pool_valid =
			Validator::validate_unsigned(TransactionSource::External, &eve_call).unwrap();
		assert_eq!(
			pool_valid.provides,
			vec![("ValidatorStallPrevote", (3u32, EVE)).encode()],
		);
		assert_ok!(Validator::pre_dispatch(&eve_call));
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 3,
				set_id: 1,
				round: 2,
				target_hash: vote_hash,
				target_number: vote_block,
			},
			eve_sig,
			shared_eve_key,
		));
		assert!(StallPrevotes::<Test>::contains_key(3, EVE));
		assert!(!StallPrevotes::<Test>::contains_key(3, DAVE));

		run_to_block(enact_block + 1);
		assert!(!HasPendingGrandpaChange::get());
		assert_ok!(Validator::pre_dispatch(&charlie_call));
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 3,
				set_id: 1,
				round: 2,
				target_hash: vote_hash,
				target_number: vote_block,
			},
			sign_prevote(CHARLIE, 2, 1, vote_hash, vote_block),
			grandpa_id(CHARLIE),
		));
		assert!(StallPrevotes::<Test>::contains_key(3, CHARLIE));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
#[allow(deprecated)]
fn verified_stall_prevote_cache_serves_matching_call_and_blocks_same_block_cooldown_bypass() {
	use crate::WeightInfo;
	use frame_support::{dispatch::GetDispatchInfo, traits::Hooks};

	let bond = min_bond();
	let period = session_period();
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
		let mut queued = vec![ALICE, BOB, CHARLIE];

		run_to_block(12);
		anchor_commit(&[ALICE, BOB, CHARLIE], 10, 1);
		run_to_block(period);
		rotate_session(0, &mut queued);
		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);

		let now = period * 2 + 4;
		run_to_block(now);
		let target_num = now - 1;
		let target_hash = block_hash_for(target_num);
		let bad_sig = sp_consensus_grandpa::AuthoritySignature::from(
			sp_core::ed25519::Signature::from_raw([0u8; 64]),
		);

		let sig_r2 = sign_prevote(ALICE, 2, 0, target_hash, target_num);
		let call_r2 = crate::Call::<Test>::submit_stall_prevote {
			prevote: StallPrevoteInput {
				session_index: 2,
				set_id: 0,
				round: 2,
				target_hash,
				target_number: target_num,
			},
			signature: sig_r2.clone(),
			id: grandpa_id(ALICE),
		};
		assert_eq!(
			call_r2.get_dispatch_info().call_weight,
			<() as WeightInfo>::submit_stall_prevote(),
		);

		assert_ok!(Validator::pre_dispatch(&call_r2));
		assert!(crate::VerifiedStallPrevoteCache::<Test>::exists());
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 2,
				set_id: 0,
				round: 2,
				target_hash,
				target_number: target_num,
			},
			sig_r2,
			grandpa_id(ALICE),
		));
		assert!(!crate::VerifiedStallPrevoteCache::<Test>::exists());
		assert_eq!(StallPrevotes::<Test>::get(2, ALICE).map(|r| r.round), Some(2));

		let prevote_bob = StallPrevoteInput {
			session_index: 2,
			set_id: 0,
			round: 2,
			target_hash,
			target_number: target_num,
		};
		crate::VerifiedStallPrevoteCache::<Test>::put((H256::repeat_byte(0xAA), BOB, true));
		assert_noop!(
			Validator::submit_stall_prevote(
				RuntimeOrigin::none(),
				prevote_bob,
				bad_sig.clone(),
				grandpa_id(BOB),
			),
			Error::<Test>::InvalidSignature
		);
		assert!(!StallPrevotes::<Test>::contains_key(2, BOB));
		crate::VerifiedStallPrevoteCache::<Test>::kill();

		let bob_key =
			Validator::stall_prevote_cache_key(&prevote_bob, &bad_sig, &grandpa_id(BOB));
		crate::VerifiedStallPrevoteCache::<Test>::put((bob_key, BOB, true));
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			prevote_bob,
			bad_sig.clone(),
			grandpa_id(BOB),
		));
		assert!(!crate::VerifiedStallPrevoteCache::<Test>::exists());
		assert_eq!(
			StallPrevotes::<Test>::get(2, BOB).map(|r| (r.round, r.is_canonical)),
			Some((2, true)),
		);

		let sig_r3 = sign_prevote(ALICE, 3, 0, target_hash, target_num);
		let prevote_r3 = StallPrevoteInput {
			session_index: 2,
			set_id: 0,
			round: 3,
			target_hash,
			target_number: target_num,
		};
		let call_r3 = crate::Call::<Test>::submit_stall_prevote {
			prevote: prevote_r3,
			signature: sig_r3,
			id: grandpa_id(ALICE),
		};
		assert_eq!(
			Validator::pre_dispatch(&call_r3),
			Err(InvalidTransaction::Future.into()),
		);
		assert!(!crate::VerifiedStallPrevoteCache::<Test>::exists());

		let r3_bad_key =
			Validator::stall_prevote_cache_key(&prevote_r3, &bad_sig, &grandpa_id(ALICE));
		crate::VerifiedStallPrevoteCache::<Test>::put((r3_bad_key, ALICE, true));
		assert_noop!(
			Validator::submit_stall_prevote(
				RuntimeOrigin::none(),
				prevote_r3,
				bad_sig.clone(),
				grandpa_id(ALICE),
			),
			Error::<Test>::StallPrevoteAlreadyRecorded
		);
		assert_eq!(StallPrevotes::<Test>::get(2, ALICE).map(|r| r.round), Some(2));
		crate::VerifiedStallPrevoteCache::<Test>::kill();

		let prevote_charlie = StallPrevoteInput {
			session_index: 2,
			set_id: 0,
			round: 2,
			target_hash,
			target_number: target_num,
		};
		let charlie_key = Validator::stall_prevote_cache_key(
			&prevote_charlie,
			&bad_sig,
			&grandpa_id(CHARLIE),
		);
		set_has_pending_grandpa_change(true);
		crate::VerifiedStallPrevoteCache::<Test>::put((charlie_key, CHARLIE, true));
		assert_noop!(
			Validator::submit_stall_prevote(
				RuntimeOrigin::none(),
				prevote_charlie,
				bad_sig.clone(),
				grandpa_id(CHARLIE),
			),
			Error::<Test>::InvalidAuthoritySet
		);
		assert!(!StallPrevotes::<Test>::contains_key(2, CHARLIE));
		set_has_pending_grandpa_change(false);

		assert!(Validator::report_equivocation(0, &CHARLIE, &grandpa_id(CHARLIE)));
		crate::VerifiedStallPrevoteCache::<Test>::put((charlie_key, CHARLIE, true));
		assert_noop!(
			Validator::submit_stall_prevote(
				RuntimeOrigin::none(),
				prevote_charlie,
				bad_sig,
				grandpa_id(CHARLIE),
			),
			Error::<Test>::UnknownAuthority
		);
		assert!(!StallPrevotes::<Test>::contains_key(2, CHARLIE));

		crate::VerifiedStallPrevoteCache::<Test>::put((r3_bad_key, ALICE, true));
		Validator::on_finalize(now);
		assert!(!crate::VerifiedStallPrevoteCache::<Test>::exists());
		crate::VerifiedStallPrevoteCache::<Test>::put((r3_bad_key, ALICE, true));
		let _ = Validator::on_initialize(now + 1);
		assert!(!crate::VerifiedStallPrevoteCache::<Test>::exists());
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn shared_stall_hash_lives_until_the_last_validator_moves() {
	let bond = min_bond();
	let period = session_period();
	let cd = u64::from(STALL_PREVOTE_UPDATE_COOLDOWN);
	let all = [ALICE, BOB, CHARLIE];
	new_test_ext(all.iter().map(|&who| (who, bond * 2)).collect()).execute_with(|| {
		for who in all {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		seat_initial_validators(&all);
		run_to_block(period);
		rotate_session(0, &mut all.to_vec());
		let shared = period - 1;
		let hash = block_hash_for(shared);
		for who in [ALICE, BOB] {
			record_canonical_stall(who, 1, shared);
		}
		assert_eq!(
			StallVerifiedBlockHashes::<Test>::get(0, shared),
			Some((hash, 2))
		);
		run_to_block(period + cd);
		record_canonical_stall(ALICE, 2, period);
		assert_eq!(
			StallVerifiedBlockHashes::<Test>::get(0, shared),
			Some((hash, 1))
		);
		record_canonical_stall(CHARLIE, 2, shared);
		assert_eq!(
			StallVerifiedBlockHashes::<Test>::get(0, shared),
			Some((hash, 2))
		);
		run_to_block(period + cd * 2);
		for who in [BOB, CHARLIE] {
			record_canonical_stall(who, 3, period + 1);
		}
		assert!(!StallVerifiedBlockHashes::<Test>::contains_key(0, shared));
		assert_eq!(
			StallVerifiedBlockHashes::<Test>::get(0, period + 1),
			Some((block_hash_for(period + 1), 2))
		);
		assert_ok!(Validator::do_try_state());
	});
}

fn record_canonical_stall(who: AccountId, round: u64, target_number: u64) {
	let target_hash = block_hash_for(target_number);
	let session_index = CurrentSession::get();
	assert_ok!(Validator::submit_stall_prevote(
		RuntimeOrigin::none(),
		StallPrevoteInput {
			session_index,
			set_id: 0,
			round,
			target_hash,
			target_number
		},
		sign_prevote(who, round, 0, target_hash, target_number),
		grandpa_id(who),
	));
	assert!(
		StallPrevotes::<Test>::get(session_index, who)
			.unwrap()
			.is_canonical
	);
}

#[test]
fn recovered_stall_epoch_drains_without_consuming_new_references_at_the_same_height() {
	let period = session_period();
	let height = period + 1;
	let budget = MAX_STALL_PREVOTES_PRUNED_PER_END;
	let mut queued = vec![ALICE];
	let mut ext = new_test_ext(vec![(ALICE, min_bond() * 2)]);
	ext.execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), min_bond()));
		seat_initial_validators(&queued);
		run_to_block(period);
		rotate_session(0, &mut queued);
		run_to_block(height + 1);
		record_canonical_stall(ALICE, 1, height);
		// Two complete batches of targets keep the old hashes alive across both rotations.
		// A long stall can accumulate targets from successive validator cohorts.
		assert!(max_validators() < budget);
		let other = period;
		for i in 1..budget * 2 {
			StallValidatorTargets::<Test>::insert(0, ALICE + u64::from(i), other);
		}
		StallVerifiedBlockHashes::<Test>::insert(0, other, (block_hash_for(other), budget * 2 - 1));
		assert_ok!(Validator::do_try_state());
		anchor_commit(&[ALICE], period, 2);
		assert_eq!(StalledSessions::<Test>::get(), 0);
		assert_eq!(StallCacheEpoch::<Test>::get(), 1);
	});
	for session in 1..=2 {
		ext.commit_all().unwrap();
		ext.execute_with(|| {
			run_to_block(period * u64::from(session + 1));
			rotate_session(session, &mut queued);
			assert_eq!(StalledSessions::<Test>::get(), session - 1);
			assert_eq!(StallCachePruneRange::<Test>::get(), Some((0, 0)));
			assert_eq!(
				StallValidatorTargets::<Test>::iter_prefix(0).count(),
				(budget * (2 - session)) as usize
			);
		});
	}
	ext.commit_all().unwrap();
	ext.execute_with(|| {
		assert!(!finality_advanced_this_session());
		record_canonical_stall(ALICE, 3, height);
		for epoch in [0, 1] {
			assert_eq!(
				StallVerifiedBlockHashes::<Test>::get(epoch, height),
				Some((block_hash_for(height), 1))
			);
		}
		assert_eq!(StallCachePruneRange::<Test>::get(), Some((0, 1)));
		run_to_block(period * 4);
		rotate_session(3, &mut queued);
		assert!(
			StallVerifiedBlockHashes::<Test>::iter_prefix(0)
				.next()
				.is_none()
		);
		assert_eq!(StallCachePruneRange::<Test>::get(), Some((1, 1)));
		assert_eq!(
			StallVerifiedBlockHashes::<Test>::get(1, height),
			Some((block_hash_for(height), 1))
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn retired_stall_hash_cache_prunes_across_sessions_under_per_end_budget() {
	let budget = MAX_STALL_PREVOTES_PRUNED_PER_END as usize;
	let seeded = budget + 44;
	let mut ext = new_test_ext(vec![]);
	ext.execute_with(|| {
		for i in 0..seeded {
			let who = 10_000u64 + i as u64;
			let height = 1_000u64 + i as u64;
			StallValidatorTargets::<Test>::insert(0, who, height);
			StallVerifiedBlockHashes::<Test>::insert(0, height, (H256::repeat_byte(0x11), 1));
		}
		StallCacheEpoch::<Test>::put(1);
		StallCachePruneRange::<Test>::put((0, 0));
		assert_ok!(Validator::do_try_state());
	});
	let _ = ext.commit_all();

	ext.execute_with(|| {
		// First end_session deletes at most 256 targets and leaves the cursor on epoch 0.
		Validator::prune_old_session_evidence(10);
		assert_eq!(StallValidatorTargets::<Test>::iter_prefix(0).count(), 44);
		assert_eq!(StallVerifiedBlockHashes::<Test>::iter_prefix(0).count(), seeded);
		assert_eq!(StallCachePruneRange::<Test>::get(), Some((0, 0)));
	});
	let _ = ext.commit_all();

	ext.execute_with(|| {
		// Second end_session clears the remaining 44 targets and 212 hashes (total 256).
		Validator::prune_old_session_evidence(11);
		assert_eq!(StallValidatorTargets::<Test>::iter_prefix(0).count(), 0);
		assert_eq!(
			StallVerifiedBlockHashes::<Test>::iter_prefix(0).count(),
			seeded - (budget - 44),
		);
		assert_eq!(StallCachePruneRange::<Test>::get(), Some((0, 0)));
	});
	let _ = ext.commit_all();

	ext.execute_with(|| {
		// Third end_session clears the final 88 hashes and removes StallCachePruneRange.
		Validator::prune_old_session_evidence(12);
		assert!(StallValidatorTargets::<Test>::iter().next().is_none());
		assert!(StallVerifiedBlockHashes::<Test>::iter().next().is_none());
		assert_eq!(StallCachePruneRange::<Test>::get(), None);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn stall_prevote_pruning_preserves_evidence_while_stalled_and_prunes_after_recovery() {
	let bond = min_bond();
	let period = session_period();
	let retention = STALL_PREVOTE_RETENTION_SESSIONS;
	let mut ext = new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]);
	let mut queued = vec![ALICE, BOB];

	ext.execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);

		let anchor_target = period / 2;
		run_to_block(anchor_target + 2);
		anchor_commit(&[ALICE, BOB], anchor_target, 1);

		run_to_block(period);
		rotate_session(0, &mut queued);
		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);

		run_to_block(period * 2 + 2);
		let prevote_target = anchor_target + 1;
		let prevote_hash = block_hash_for(prevote_target);
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 2,
				set_id: 0,
				round: 2,
				target_hash: prevote_hash,
				target_number: prevote_target,
			},
			sign_prevote(ALICE, 2, 0, prevote_hash, prevote_target),
			grandpa_id(ALICE),
		));
		assert_eq!(StallPrevoteRange::<Test>::get(), Some((2, 2)));
		assert_eq!(StallCachePruneRange::<Test>::get(), Some((0, 0)));

		for s in 2..(2 + retention) {
			run_to_block(u64::from(s + 1) * period);
			rotate_session(s, &mut queued);
		}
		assert!(StalledSessions::<Test>::get() >= 1);
		StallCacheEpoch::<Test>::put(1);
		assert_ok!(Validator::do_try_state());
	});
	let _ = ext.commit_all();

	ext.execute_with(|| {
		let stall_end_session = 2 + retention;
		run_to_block(u64::from(stall_end_session + 1) * period);
		rotate_session(stall_end_session, &mut queued);
		assert!(StalledSessions::<Test>::get() >= 1);
		assert!(StallValidatorTargets::<Test>::iter().next().is_none());
		assert!(StallVerifiedBlockHashes::<Test>::iter().next().is_none());
		assert_eq!(StallCachePruneRange::<Test>::get(), None);
		assert!(StallPrevotes::<Test>::contains_key(2, ALICE));
		assert_eq!(StallPrevoteRange::<Test>::get(), Some((2, 2)));
		assert_ok!(Validator::do_try_state());
	});
	let _ = ext.commit_all();

	ext.execute_with(|| {
		let recover_session = 3 + retention;
		let rec_target = u64::from(recover_session) * period;
		run_to_block(rec_target + 2);
		anchor_commit(&[ALICE, BOB], rec_target, 3);
		assert_eq!(StalledSessions::<Test>::get(), 0);

		run_to_block(u64::from(recover_session + 1) * period);
		rotate_session(recover_session, &mut queued);
		assert!(!StallPrevotes::<Test>::contains_key(2, ALICE));
		assert_eq!(StallPrevotes::<Test>::iter().count(), 0);
		assert_eq!(StallPrevoteRange::<Test>::get(), None);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
#[allow(deprecated)]
fn pool_admits_next_session_stall_prevote_only_before_current_session_advances_finality() {
	let bond = min_bond();
	let period = session_period();
	let min_stall_longevity = u64::from(STALL_PREVOTE_UPDATE_COOLDOWN).saturating_add(5);
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);

		run_to_block(5);
		assert_eq!(StalledSessions::<Test>::get(), 0);
		assert!(!finality_advanced_this_session());

		let target_hash = block_hash_for(3);
		let next_prevote = StallPrevoteInput {
			session_index: 1,
			set_id: 0,
			round: 1,
			target_hash,
			target_number: 3,
		};
		let next_sig = sign_prevote(ALICE, 1, 0, target_hash, 3);
		let next_call = crate::Call::<Test>::submit_stall_prevote {
			prevote: next_prevote,
			signature: next_sig.clone(),
			id: grandpa_id(ALICE),
		};

		for src in [TransactionSource::External, TransactionSource::Local] {
			let valid = Validator::validate_unsigned(src, &next_call).unwrap();
			assert_eq!(valid.provides, vec![("ValidatorStallPrevote", (1u32, ALICE)).encode()]);
			assert_eq!(valid.longevity, period.max(min_stall_longevity));
			assert!(valid.propagate);
		}
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::InBlock, &next_call),
			Err(InvalidTransaction::Future.into()),
		);
		assert_eq!(
			Validator::pre_dispatch(&next_call),
			Err(InvalidTransaction::Future.into()),
		);
		assert_noop!(
			Validator::submit_stall_prevote(
				RuntimeOrigin::none(),
				next_prevote,
				next_sig,
				grandpa_id(ALICE),
			),
			Error::<Test>::InvalidVoteTarget
		);
		assert!(!StallPrevotes::<Test>::contains_key(1, ALICE));

		anchor_commit(&[ALICE], 2, 1);
		assert!(finality_advanced_this_session());
		assert_eq!(StalledSessions::<Test>::get(), 0);

		let after_prevote = StallPrevoteInput {
			session_index: 1,
			set_id: 0,
			round: 2,
			target_hash,
			target_number: 3,
		};
		let after_sig = sign_prevote(ALICE, 2, 0, target_hash, 3);
		assert_eq!(
			Validator::verify_stall_prevote(
				&after_prevote,
				&after_sig,
				&grandpa_id(ALICE),
				crate::ValidationMode::Pool,
			)
			.map_err(DispatchError::from),
			Err(DispatchError::from(Error::<Test>::NotStalled)),
		);
		let after_call = crate::Call::<Test>::submit_stall_prevote {
			prevote: after_prevote,
			signature: after_sig,
			id: grandpa_id(ALICE),
		};
		for src in [TransactionSource::External, TransactionSource::Local] {
			assert_eq!(
				Validator::validate_unsigned(src, &after_call),
				Err(TransactionValidityError::Invalid(InvalidTransaction::Custom(1))),
			);
		}
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn retired_stall_hash_cache_enforces_exact_budget_and_cross_epoch_carryover() {
	let budget = MAX_STALL_PREVOTES_PRUNED_PER_END as usize;
	// Successive cohorts can exceed the mock validator limit before recovery.
	assert!(max_validators() < budget as u32);
	let per_small_epoch = budget / 3 + 1;
	let mut ext = new_test_ext(vec![]);

	ext.execute_with(|| {
		for i in 0..budget {
			let who = 10_000u64 + i as u64;
			// Two validators shared the last backend hash before retirement.
			let height = 1_000u64 + i.min(budget - 2) as u64;
			StallValidatorTargets::<Test>::insert(0, who, height);
			let references = if i + 1 == budget { 2 } else { 1 };
			StallVerifiedBlockHashes::<Test>::insert(
				0,
				height,
				(block_hash_for(height), references),
			);
		}
		for epoch in [1u32, 2u32] {
			for i in 0..per_small_epoch {
				let who = 20_000u64 + u64::from(epoch) * 1_000 + i as u64;
				let height = 5_000u64 + u64::from(epoch) * 1_000 + i as u64;
				StallValidatorTargets::<Test>::insert(epoch, who, height);
				StallVerifiedBlockHashes::<Test>::insert(
					epoch,
					height,
					(H256::repeat_byte(0x22), 1),
				);
			}
		}
		StallCacheEpoch::<Test>::put(3);
		StallCachePruneRange::<Test>::put((0, 2));
		assert_ok!(Validator::do_try_state());
	});
	ext.commit_all().unwrap();

	ext.execute_with(|| {
		Validator::prune_old_session_evidence(10);
		assert_eq!(StallValidatorTargets::<Test>::iter_prefix(0).count(), 0);
		assert_eq!(
			StallVerifiedBlockHashes::<Test>::iter_prefix(0).count(),
			budget - 1
		);
		assert_eq!(
			StallValidatorTargets::<Test>::iter_prefix(1).count(),
			per_small_epoch
		);
		assert_eq!(StallCachePruneRange::<Test>::get(), Some((0, 2)));
	});
	ext.commit_all().unwrap();

	ext.execute_with(|| {
		let overlay_height = 1_000u64 + (budget - 1) as u64;
		StallVerifiedBlockHashes::<Test>::insert(
			0,
			overlay_height,
			(block_hash_for(overlay_height), 1),
		);
		assert_ok!(Validator::do_try_state());
		Validator::prune_old_session_evidence(11);
		assert_eq!(StallVerifiedBlockHashes::<Test>::iter_prefix(0).count(), 0);
		// FRAME clear_prefix reports the backend count in both fields. The overlay
		// key disappears without consuming the final backend deletion.
		assert_eq!(
			StallValidatorTargets::<Test>::iter_prefix(1).count(),
			per_small_epoch - 1
		);
		assert_eq!(
			StallVerifiedBlockHashes::<Test>::iter_prefix(1).count(),
			per_small_epoch
		);
		assert_eq!(StallCachePruneRange::<Test>::get(), Some((1, 2)));
	});
	ext.commit_all().unwrap();

	ext.execute_with(|| {
		Validator::prune_old_session_evidence(12);
		assert_eq!(StallValidatorTargets::<Test>::iter_prefix(1).count(), 0);
		assert_eq!(StallVerifiedBlockHashes::<Test>::iter_prefix(1).count(), 0);
		let carried_budget = budget - (per_small_epoch - 1) - per_small_epoch;
		assert_eq!(
			StallValidatorTargets::<Test>::iter_prefix(2).count(),
			per_small_epoch - carried_budget,
		);
		assert_eq!(
			StallVerifiedBlockHashes::<Test>::iter_prefix(2).count(),
			per_small_epoch
		);
		assert_eq!(StallCachePruneRange::<Test>::get(), Some((2, 2)));
	});
	ext.commit_all().unwrap();

	ext.execute_with(|| {
		Validator::prune_old_session_evidence(13);
		assert!(StallValidatorTargets::<Test>::iter().next().is_none());
		assert!(StallVerifiedBlockHashes::<Test>::iter().next().is_none());
		assert_eq!(StallCachePruneRange::<Test>::get(), None);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
#[allow(deprecated)]
fn submit_grandpa_vote_enforces_hash_lag_boundaries_and_next_session_pool_guards() {
	let bond = min_bond();
	let period = session_period();
	let lag = u64::from(MAX_FORK_HASH_LAG_BLOCKS);
	let base_priority = unsigned_priority();
	let ed = existential_deposit();
	new_test_ext(vec![
		(ALICE, bond * 2),
		(BOB, bond * 2),
		(CHARLIE, bond * 2),
		(DAVE, bond * 2),
		(TREASURY, ed),
	])
	.execute_with(|| {
		for who in [ALICE, BOB, CHARLIE, DAVE] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		seat_initial_validators(&[ALICE, BOB]);

		let now = lag + 2;
		assert!(now + lag + 1 < period);
		run_to_block(now);

		let fork_hash = H256::repeat_byte(0xAA);
		let past_ok_call = crate::Call::<Test>::submit_grandpa_vote {
			vote: GrandpaVoteInput {
				set_id: 0,
				round: 1,
				target_hash: fork_hash,
				target_number: now - lag,
			},
			signature: sign_precommit(ALICE, 1, 0, fork_hash, now - lag),
			id: grandpa_id(ALICE),
		};
		for src in [TransactionSource::External, TransactionSource::Local] {
			let valid = Validator::validate_unsigned(src, &past_ok_call).unwrap();
			assert_eq!(valid.priority, base_priority.saturating_sub(1));
			assert_eq!(valid.longevity, 5);
		}

		let past_too_old = GrandpaVoteInput {
			set_id: 0,
			round: 1,
			target_hash: fork_hash,
			target_number: now - lag - 1,
		};
		let past_too_old_sig = sign_precommit(ALICE, 1, 0, fork_hash, now - lag - 1);
		assert_eq!(
			Validator::verify_grandpa_vote(
				&past_too_old,
				&past_too_old_sig,
				&grandpa_id(ALICE),
				crate::ValidationMode::Pool,
			)
			.map_err(DispatchError::from),
			Err(DispatchError::from(Error::<Test>::UnknownBlockHash)),
		);
		let past_too_old_call = crate::Call::<Test>::submit_grandpa_vote {
			vote: past_too_old,
			signature: past_too_old_sig,
			id: grandpa_id(ALICE),
		};
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::External, &past_too_old_call),
			Err(TransactionValidityError::Invalid(InvalidTransaction::Custom(1))),
		);

		let future_ok_call = crate::Call::<Test>::submit_grandpa_vote {
			vote: GrandpaVoteInput {
				set_id: 0,
				round: 1,
				target_hash: fork_hash,
				target_number: now + lag,
			},
			signature: sign_precommit(ALICE, 1, 0, fork_hash, now + lag),
			id: grandpa_id(ALICE),
		};
		for src in [TransactionSource::External, TransactionSource::Local] {
			let valid = Validator::validate_unsigned(src, &future_ok_call).unwrap();
			assert_eq!(valid.priority, base_priority.saturating_sub(1));
			assert_eq!(valid.longevity, 5);
		}
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::InBlock, &future_ok_call),
			Err(InvalidTransaction::Future.into()),
		);

		let future_too_far = GrandpaVoteInput {
			set_id: 0,
			round: 1,
			target_hash: fork_hash,
			target_number: now + lag + 1,
		};
		let future_too_far_sig = sign_precommit(ALICE, 1, 0, fork_hash, now + lag + 1);
		assert_eq!(
			Validator::verify_grandpa_vote(
				&future_too_far,
				&future_too_far_sig,
				&grandpa_id(ALICE),
				crate::ValidationMode::Pool,
			)
			.map_err(DispatchError::from),
			Err(DispatchError::from(Error::<Test>::InvalidVoteTarget)),
		);
		let future_too_far_call = crate::Call::<Test>::submit_grandpa_vote {
			vote: future_too_far,
			signature: future_too_far_sig,
			id: grandpa_id(ALICE),
		};
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::External, &future_too_far_call),
			Err(TransactionValidityError::Invalid(InvalidTransaction::Custom(1))),
		);

		assert_noop!(
			Validator::submit_grandpa_vote(
				RuntimeOrigin::none(),
				GrandpaVoteInput {
					set_id: 0,
					round: 1,
					target_hash: fork_hash,
					target_number: now,
				},
				sign_precommit(ALICE, 1, 0, fork_hash, now),
				grandpa_id(ALICE),
			),
			Error::<Test>::InvalidVoteTarget
		);
		assert!(!VotedThisSession::<Test>::contains_key(ALICE));

		assert_noop!(
			Validator::submit_grandpa_vote(
				RuntimeOrigin::none(),
				GrandpaVoteInput {
					set_id: 0,
					round: 1,
					target_hash: H256::zero(),
					target_number: now - 1,
				},
				sign_precommit(ALICE, 1, 0, H256::zero(), now - 1),
				grandpa_id(ALICE),
			),
			Error::<Test>::UnknownBlockHash
		);
		assert!(!VotedThisSession::<Test>::contains_key(ALICE));

		let bad_hash_input = GrandpaVoteInput {
			set_id: 0,
			round: 1,
			target_hash: fork_hash,
			target_number: now - 1,
		};
		let bad_hash_sig = sign_precommit(ALICE, 1, 0, fork_hash, now - 1);
		assert_noop!(
			Validator::submit_grandpa_vote(
				RuntimeOrigin::none(),
				bad_hash_input,
				bad_hash_sig.clone(),
				grandpa_id(ALICE),
			),
			Error::<Test>::UnknownBlockHash
		);
		assert!(!VotedThisSession::<Test>::contains_key(ALICE));
		let bad_hash_call = crate::Call::<Test>::submit_grandpa_vote {
			vote: bad_hash_input,
			signature: bad_hash_sig,
			id: grandpa_id(ALICE),
		};
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::InBlock, &bad_hash_call),
			Err(InvalidTransaction::Stale.into()),
		);
		assert_eq!(
			Validator::pre_dispatch(&bad_hash_call),
			Err(InvalidTransaction::Stale.into()),
		);

		run_to_block(period - 1);
		assert!(Validator::report_equivocation(0, &BOB, &grandpa_id(BOB)));
		assert_ok!(Validator::force_slash_and_kick(
			RuntimeOrigin::root(),
			BoundedVec::try_from(vec![DAVE]).unwrap(),
		));
		Validator::record_grandpa_set(GrandpaSetInput::standard(
			1,
			0,
			0,
			vec![(ALICE, grandpa_id(ALICE), expected_weight(bond))],
		));
		CurrentSetId::set(1);
		QueuedValidators::set(vec![ALICE, BOB, DAVE]);
		QueuedGrandpaKeys::set(vec![
			(ALICE, grandpa_id(ALICE)),
			(BOB, grandpa_id(BOB)),
			(DAVE, grandpa_id(DAVE)),
		]);

		let next_hash = H256::repeat_byte(0x99);
		for bad_set in [0u64, 3u64] {
			let bad_set_vote = GrandpaVoteInput {
				set_id: bad_set,
				round: 1,
				target_hash: next_hash,
				target_number: period,
			};
			let sig = sign_precommit(ALICE, 1, bad_set, next_hash, period);
			assert_eq!(
				Validator::verify_grandpa_vote(
					&bad_set_vote,
					&sig,
					&grandpa_id(ALICE),
					crate::ValidationMode::Pool,
				)
				.map_err(DispatchError::from),
				Err(DispatchError::from(Error::<Test>::InvalidAuthoritySet)),
			);
			let call = crate::Call::<Test>::submit_grandpa_vote {
				vote: bad_set_vote,
				signature: sig,
				id: grandpa_id(ALICE),
			};
			assert_eq!(
				Validator::validate_unsigned(TransactionSource::External, &call),
				Err(TransactionValidityError::Invalid(InvalidTransaction::Custom(1))),
			);
		}

		for (who, expected_err) in [
			(BOB, Error::<Test>::UnknownAuthority),
			(CHARLIE, Error::<Test>::UnknownAuthority),
			(DAVE, Error::<Test>::InvalidStatus),
		] {
			let vote = GrandpaVoteInput {
				set_id: 2,
				round: 1,
				target_hash: next_hash,
				target_number: period,
			};
			let sig = sign_precommit(who, 1, 2, next_hash, period);
			assert_eq!(
				Validator::verify_grandpa_vote(
					&vote,
					&sig,
					&grandpa_id(who),
					crate::ValidationMode::Pool,
				)
				.map_err(DispatchError::from),
				Err(DispatchError::from(expected_err)),
			);
			let call = crate::Call::<Test>::submit_grandpa_vote {
				vote,
				signature: sig,
				id: grandpa_id(who),
			};
			assert_eq!(
				Validator::validate_unsigned(TransactionSource::External, &call),
				Err(TransactionValidityError::Invalid(InvalidTransaction::Custom(1))),
			);
		}

		let next_lag_ok = crate::Call::<Test>::submit_grandpa_vote {
			vote: GrandpaVoteInput {
				set_id: 2,
				round: 1,
				target_hash: next_hash,
				target_number: period - 1 + lag,
			},
			signature: sign_precommit(ALICE, 1, 2, next_hash, period - 1 + lag),
			id: grandpa_id(ALICE),
		};
		for src in [TransactionSource::External, TransactionSource::Local] {
			let valid = Validator::validate_unsigned(src, &next_lag_ok).unwrap();
			assert_eq!(valid.provides, vec![("ValidatorVote", (1u32, ALICE)).encode()]);
		}

		let next_lag_far = GrandpaVoteInput {
			set_id: 2,
			round: 1,
			target_hash: next_hash,
			target_number: period + lag,
		};
		let next_lag_far_sig = sign_precommit(ALICE, 1, 2, next_hash, period + lag);
		assert_eq!(
			Validator::verify_grandpa_vote(
				&next_lag_far,
				&next_lag_far_sig,
				&grandpa_id(ALICE),
				crate::ValidationMode::Pool,
			)
			.map_err(DispatchError::from),
			Err(DispatchError::from(Error::<Test>::InvalidVoteTarget)),
		);
		assert_ok!(Validator::do_try_state());
	});
}

fn with_stalled_session(test: impl FnOnce(u64)) {
	let bond = min_bond();
	let period = session_period();
	let ed = existential_deposit();
	new_test_ext(vec![
		(ALICE, bond * 2),
		(BOB, bond * 2),
		(CHARLIE, bond * 2),
		(DAVE, bond * 2),
		(TREASURY, ed),
	])
	.execute_with(|| {
		for who in [ALICE, BOB, CHARLIE] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		let mut queued = vec![ALICE, BOB, CHARLIE];
		seat_initial_validators(&queued);
		run_to_block(period);
		rotate_session(0, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);
		assert!(!HasPendingGrandpaChange::get());
		assert_eq!(Validator::max_active_grandpa_set_id(), 0);
		run_to_block(period + 1);
		test(System::block_number());
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
#[allow(deprecated)]
fn in_block_votes_for_the_next_set_are_future_even_for_a_known_parent() {
	with_stalled_session(|now| {
		let target_number = now - 1;
		let target_hash = block_hash_for(target_number);
		let set_id = Validator::active_grandpa_set_id() + 1;
		let vote = GrandpaVoteInput {
			set_id,
			round: 1,
			target_hash,
			target_number,
		};
		let signature = sign_precommit(ALICE, 1, set_id, target_hash, target_number);
		let call = crate::Call::<Test>::submit_grandpa_vote {
			vote,
			signature: signature.clone(),
			id: grandpa_id(ALICE),
		};
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::InBlock, &call),
			Err(InvalidTransaction::Future.into())
		);
		assert_eq!(
			Validator::pre_dispatch(&call),
			Err(InvalidTransaction::Future.into())
		);
		assert_noop!(
			Validator::submit_grandpa_vote(
				RuntimeOrigin::none(),
				vote,
				signature,
				grandpa_id(ALICE)
			),
			Error::<Test>::InvalidAuthoritySet
		);
		assert!(!VotedThisSession::<Test>::contains_key(ALICE));
	});
}

#[test]
#[allow(deprecated)]
fn pool_stall_prevote_lag_ends_at_the_fork_limit() {
	with_stalled_session(|now| {
		let lag = u64::from(MAX_FORK_HASH_LAG_BLOCKS);
		let min_stall_longevity = u64::from(STALL_PREVOTE_UPDATE_COOLDOWN).saturating_add(5);
		let fork_hash = H256::repeat_byte(0xAA);

		let lag_ok_call = crate::Call::<Test>::submit_stall_prevote {
			prevote: StallPrevoteInput {
				session_index: 1,
				set_id: 0,
				round: 1,
				target_hash: fork_hash,
				target_number: now + lag,
			},
			signature: sign_prevote(ALICE, 1, 0, fork_hash, now + lag),
			id: grandpa_id(ALICE),
		};
		for src in [TransactionSource::External, TransactionSource::Local] {
			let valid = Validator::validate_unsigned(src, &lag_ok_call).unwrap();
			assert_eq!(
				valid.provides,
				vec![("ValidatorStallPrevote", (1u32, ALICE)).encode()]
			);
			assert_eq!(valid.longevity, min_stall_longevity);
		}
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::InBlock, &lag_ok_call),
			Err(InvalidTransaction::Future.into()),
		);

		let lag_too_far = StallPrevoteInput {
			session_index: 1,
			set_id: 0,
			round: 1,
			target_hash: fork_hash,
			target_number: now + lag + 1,
		};
		let lag_too_far_sig = sign_prevote(ALICE, 1, 0, fork_hash, now + lag + 1);
		assert_eq!(
			Validator::verify_stall_prevote(
				&lag_too_far,
				&lag_too_far_sig,
				&grandpa_id(ALICE),
				crate::ValidationMode::Pool,
			)
			.map_err(DispatchError::from),
			Err(DispatchError::from(Error::<Test>::InvalidVoteTarget)),
		);
		let lag_too_far_call = crate::Call::<Test>::submit_stall_prevote {
			prevote: lag_too_far,
			signature: lag_too_far_sig,
			id: grandpa_id(ALICE),
		};
		for src in [TransactionSource::External, TransactionSource::Local] {
			assert_eq!(
				Validator::validate_unsigned(src, &lag_too_far_call),
				Err(TransactionValidityError::Invalid(
					InvalidTransaction::Custom(1)
				)),
			);
		}
	});
}

#[test]
#[allow(deprecated)]
fn pool_accepts_only_the_next_forced_set_while_dispatch_requires_enactment() {
	with_stalled_session(|now| {
		let canon_target = now - 1;
		let canon_hash = block_hash_for(canon_target);

		let future_set_ok = crate::Call::<Test>::submit_stall_prevote {
			prevote: StallPrevoteInput {
				session_index: 1,
				set_id: 1,
				round: 0,
				target_hash: canon_hash,
				target_number: canon_target,
			},
			signature: sign_prevote(ALICE, 0, 1, canon_hash, canon_target),
			id: grandpa_id(ALICE),
		};
		for src in [TransactionSource::External, TransactionSource::Local] {
			let valid = Validator::validate_unsigned(src, &future_set_ok).unwrap();
			assert_eq!(
				valid.provides,
				vec![("ValidatorStallPrevote", (1u32, ALICE)).encode()]
			);
		}
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::InBlock, &future_set_ok),
			Err(InvalidTransaction::Future.into())
		);
		assert_eq!(
			Validator::pre_dispatch(&future_set_ok),
			Err(InvalidTransaction::Future.into())
		);
		let crate::Call::submit_stall_prevote {
			prevote,
			signature,
			id,
		} = future_set_ok
		else {
			unreachable!()
		};
		assert_noop!(
			Validator::submit_stall_prevote(RuntimeOrigin::none(), prevote, signature, id),
			Error::<Test>::InvalidAuthoritySet
		);
		assert!(!StallPrevotes::<Test>::contains_key(1, ALICE));

		let too_high_set = StallPrevoteInput {
			session_index: 1,
			set_id: 2,
			round: 0,
			target_hash: canon_hash,
			target_number: canon_target,
		};
		let too_high_sig = sign_prevote(ALICE, 0, 2, canon_hash, canon_target);
		assert_eq!(
			Validator::verify_stall_prevote(
				&too_high_set,
				&too_high_sig,
				&grandpa_id(ALICE),
				crate::ValidationMode::Pool,
			)
			.map_err(DispatchError::from),
			Err(DispatchError::from(Error::<Test>::InvalidAuthoritySet)),
		);
		let too_high_call = crate::Call::<Test>::submit_stall_prevote {
			prevote: too_high_set,
			signature: too_high_sig,
			id: grandpa_id(ALICE),
		};
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::External, &too_high_call),
			Err(TransactionValidityError::Invalid(
				InvalidTransaction::Custom(1)
			)),
		);
	});
}

#[test]
#[allow(deprecated)]
fn future_stall_voters_must_be_queued_and_free_of_equivocation() {
	with_stalled_session(|now| {
		assert!(Validator::report_equivocation(
			0,
			&CHARLIE,
			&grandpa_id(CHARLIE)
		));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(DAVE), min_bond()));
		assert!(QueuedValidators::get().contains(&CHARLIE));
		assert!(!QueuedValidators::get().contains(&DAVE));
		let canon_target = now - 1;
		let canon_hash = block_hash_for(canon_target);
		for who in [CHARLIE, DAVE] {
			let prevote = StallPrevoteInput {
				session_index: 1,
				set_id: 1,
				round: 0,
				target_hash: canon_hash,
				target_number: canon_target,
			};
			let sig = sign_prevote(who, 0, 1, canon_hash, canon_target);
			assert_eq!(
				Validator::verify_stall_prevote(
					&prevote,
					&sig,
					&grandpa_id(who),
					crate::ValidationMode::Pool,
				)
				.map_err(DispatchError::from),
				Err(DispatchError::from(Error::<Test>::UnknownAuthority)),
			);
			let call = crate::Call::<Test>::submit_stall_prevote {
				prevote,
				signature: sig,
				id: grandpa_id(who),
			};
			assert_eq!(
				Validator::validate_unsigned(TransactionSource::External, &call),
				Err(TransactionValidityError::Invalid(
					InvalidTransaction::Custom(1)
				)),
			);
		}
	});
}

#[test]
fn stall_prevote_rejects_a_signature_from_a_different_voter() {
	with_stalled_session(|now| {
		let canon_target = now - 1;
		let canon_hash = block_hash_for(canon_target);

		assert_noop!(
			Validator::submit_stall_prevote(
				RuntimeOrigin::none(),
				StallPrevoteInput {
					session_index: 1,
					set_id: 0,
					round: 1,
					target_hash: canon_hash,
					target_number: canon_target,
				},
				sign_prevote(BOB, 1, 0, canon_hash, canon_target),
				grandpa_id(ALICE),
			),
			Error::<Test>::InvalidSignature
		);
		assert!(!StallPrevotes::<Test>::contains_key(1, ALICE));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn stall_prevote_upgrade_enforces_lexicographic_tuple_order() {
	let bond = min_bond();
	let period = session_period();
	let cd = u64::from(STALL_PREVOTE_UPDATE_COOLDOWN);
	let weight = expected_weight(bond);
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);
		let mut queued = vec![ALICE];

		let anchor_target = period / 2;
		run_to_block(anchor_target + 2);
		anchor_commit(&[ALICE], anchor_target, 1);

		run_to_block(period);
		rotate_session(0, &mut queued);
		Validator::note_grandpa_set_change(
			0,
			1,
			period,
			vec![(ALICE, grandpa_id(ALICE), weight)],
		);
		CurrentSetId::set(1);

		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);

		let t0 = period * 2 + 2;
		run_to_block(t0);
		let base_target = anchor_target + 2;
		let base_hash = block_hash_for(base_target);
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 2,
				set_id: 0,
				round: 5,
				target_hash: base_hash,
				target_number: base_target,
			},
			sign_prevote(ALICE, 5, 0, base_hash, base_target),
			grandpa_id(ALICE),
		));
		let rec0 = StallPrevotes::<Test>::get(2, ALICE).unwrap();
		assert_eq!((rec0.set_id, rec0.round, rec0.target_number, rec0.is_canonical), (0, 5, base_target, true));

		let t1 = t0 + cd;
		run_to_block(t1);
		let fork_hash = H256::repeat_byte(0xFE);
		assert_noop!(
			Validator::submit_stall_prevote(
				RuntimeOrigin::none(),
				StallPrevoteInput {
					session_index: 2,
					set_id: 0,
					round: 5,
					target_hash: fork_hash,
					target_number: base_target,
				},
				sign_prevote(ALICE, 5, 0, fork_hash, base_target),
				grandpa_id(ALICE),
			),
			Error::<Test>::StallPrevoteAlreadyRecorded
		);
		assert!(StallPrevotes::<Test>::get(2, ALICE).unwrap().is_canonical);

		let lower_target = base_target - 1;
		let lower_hash = block_hash_for(lower_target);
		assert_noop!(
			Validator::submit_stall_prevote(
				RuntimeOrigin::none(),
				StallPrevoteInput {
					session_index: 2,
					set_id: 0,
					round: 5,
					target_hash: lower_hash,
					target_number: lower_target,
				},
				sign_prevote(ALICE, 5, 0, lower_hash, lower_target),
				grandpa_id(ALICE),
			),
			Error::<Test>::StallPrevoteAlreadyRecorded
		);
		assert_eq!(StallPrevotes::<Test>::get(2, ALICE).unwrap().target_number, base_target);

		let higher_target = base_target + 1;
		let higher_hash = block_hash_for(higher_target);
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 2,
				set_id: 0,
				round: 5,
				target_hash: higher_hash,
				target_number: higher_target,
			},
			sign_prevote(ALICE, 5, 0, higher_hash, higher_target),
			grandpa_id(ALICE),
		));
		let rec1 = StallPrevotes::<Test>::get(2, ALICE).unwrap();
		assert_eq!((rec1.set_id, rec1.round, rec1.target_number, rec1.is_canonical), (0, 5, higher_target, true));

		let t2 = t1 + cd;
		run_to_block(t2);
		let anchor_hash = block_hash_for(anchor_target);
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 2,
				set_id: 1,
				round: 0,
				target_hash: anchor_hash,
				target_number: anchor_target,
			},
			sign_prevote(ALICE, 0, 1, anchor_hash, anchor_target),
			grandpa_id(ALICE),
		));
		let rec2 = StallPrevotes::<Test>::get(2, ALICE).unwrap();
		assert_eq!((rec2.set_id, rec2.round, rec2.target_number, rec2.is_canonical), (1, 0, anchor_target, true));
		System::assert_last_event(
			Event::StallPrevoteRecorded {
				who: ALICE,
				session_index: 2,
				round: 0,
				target_number: anchor_target,
				target_hash: anchor_hash,
				is_canonical: true,
			}
			.into(),
		);

		let t3 = t2 + cd;
		run_to_block(t3);
		let high_old_target = period;
		let high_old_hash = block_hash_for(high_old_target);
		assert_noop!(
			Validator::submit_stall_prevote(
				RuntimeOrigin::none(),
				StallPrevoteInput {
					session_index: 2,
					set_id: 0,
					round: 99,
					target_hash: high_old_hash,
					target_number: high_old_target,
				},
				sign_prevote(ALICE, 99, 0, high_old_hash, high_old_target),
				grandpa_id(ALICE),
			),
			Error::<Test>::StallPrevoteAlreadyRecorded
		);
		let rec_final = StallPrevotes::<Test>::get(2, ALICE).unwrap();
		assert_eq!((rec_final.set_id, rec_final.round, rec_final.target_number), (1, 0, anchor_target));
		assert_ok!(Validator::do_try_state());
	});
}
