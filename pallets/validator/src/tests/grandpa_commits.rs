use super::*;

#[test]
fn anchor_grandpa_commit_enforces_strict_two_thirds_weighted_supermajority() {
	let bond = min_bond();
	let unit = weight_unit();
	let period = session_period();
	new_test_ext(vec![(ALICE, bond * 4), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond * 2));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);

		run_to_block(12);
		let target_num = 10u64;
		let set_id = CurrentSetId::get();

		let (underweight_commit, ancestries) = build_commit(&[ALICE], set_id, target_num, 1);
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				set_id,
				1,
				underweight_commit,
				ancestries,
			),
			Error::<Test>::InsufficientVotingWeight
		);

		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), unit));
		anchor_commit(&[ALICE, BOB], target_num, 1);
		run_to_block(period);
		let mut queued = vec![ALICE, BOB];
		rotate_session(0, &mut queued);
		run_to_block(period + 2);
		anchor_commit(&[ALICE], period + 1, 2);
		assert_eq!(last_anchored_block(), period + 1);
		assert!(VotedThisSession::<Test>::contains_key(ALICE));
		assert!(!VotedThisSession::<Test>::contains_key(BOB));
	});
}

#[test]
fn anchor_grandpa_commit_supports_previous_authority_set_across_boundary() {
	let bond = min_bond();
	let weight = expected_weight(bond);
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);

		Validator::note_grandpa_set_change(
			0,
			1,
			10,
			vec![(BOB, grandpa_id(BOB), weight)],
		);
		CurrentSetId::set(1);

		run_to_block(13);
		let mut remaining = crate::MAX_EQUIVOCATION_RETIRES_PER_SESSION;
		assert!(!Validator::evict_grandpa_set(0, &mut remaining));
		let (past_commit, past_anc) = build_commit(&[ALICE], 0, 11, 1);
		assert_noop!(
			Validator::anchor_grandpa_commit(RuntimeOrigin::none(), 0, 1, past_commit, past_anc),
			Error::<Test>::InvalidVoteTarget
		);
		assert_eq!(last_anchored_block(), 0);
		let target_num = 10u64;
		let target_hash = block_hash_for(target_num);
		let (boundary_commit, boundary_anc) = build_commit(&[ALICE], 0, target_num, 1);
		System::reset_events();
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			0,
			1,
			boundary_commit,
			boundary_anc,
		));
		assert_eq!(
			AnchoredFinality::<Test>::get(),
			AnchoredFinalityState {
				block_number: target_num,
				block_hash: target_hash,
				set_id: 1,
				round: 0,
			},
		);
		System::assert_last_event(
			Event::FinalityAnchored {
				set_id: 0,
				round: 1,
				target_number: target_num,
				target_hash,
				voter_count: 1,
			}
			.into(),
		);
		assert!(!VotedThisSession::<Test>::contains_key(ALICE));

		assert!(Validator::evict_grandpa_set(0, &mut remaining));
		assert!(GrandpaAuthoritySets::<Test>::get(0).is_none());
		run_to_block(12 + anchor_interval());
		let stale_target = target_num + anchor_interval();
		let (stale_commit, stale_anc) = build_commit(&[ALICE], 0, stale_target, 2);
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				0,
				2,
				stale_commit,
				stale_anc,
			),
			Error::<Test>::CommitNotAdvancing
		);
		assert_eq!(last_anchored_block(), target_num);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn pending_grandpa_change_blocks_unactivated_set_id_and_keeps_active_set_valid() {
	let bond = min_bond();
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);

		Validator::note_grandpa_set_change(
			0,
			1,
			10,
			vec![(ALICE, grandpa_id(ALICE), expected_weight(bond))],
		);
		CurrentSetId::set(1);
		set_has_pending_grandpa_change(true);
		assert_eq!(Validator::active_grandpa_set_id(), 0);

		run_to_block(12);
		let target = 10u64;
		let target_hash = block_hash_for(target);

		let bad_commit = make_single_commit(
			ALICE,
			target_hash,
			target,
			target_hash,
			target,
			sign_precommit(ALICE, 1, 1, target_hash, target),
		);
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				1,
				1,
				bad_commit,
				BoundedVec::default(),
			),
			Error::<Test>::InvalidAuthoritySet
		);
		assert_eq!(last_anchored_block(), 0);

		let (past_commit, past_anc) = build_commit(&[ALICE], 0, 11, 1);
		assert_noop!(
			Validator::anchor_grandpa_commit(RuntimeOrigin::none(), 0, 1, past_commit, past_anc),
			Error::<Test>::InvalidVoteTarget
		);
		assert_eq!(last_anchored_block(), 0);

		let (ok_commit, ok_anc) = build_commit(&[ALICE], 0, target, 1);
		System::reset_events();
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			0,
			1,
			ok_commit,
			ok_anc,
		));
		assert_eq!(
			AnchoredFinality::<Test>::get(),
			AnchoredFinalityState {
				block_number: target,
				block_hash: target_hash,
				set_id: 0,
				round: 1,
			},
		);
		System::assert_last_event(
			Event::FinalityAnchored {
				set_id: 0,
				round: 1,
				target_number: target,
				target_hash,
				voter_count: 1,
			}
			.into(),
		);
		assert!(!VotedThisSession::<Test>::contains_key(ALICE));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn anchor_grandpa_commit_checks_weight_before_signatures_and_limits_one_inherent_per_block() {
	let bond = min_bond();
	let interval = anchor_interval();
	new_test_ext(vec![(ALICE, bond * 3), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond * 2));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);

		let second_target = 10 + interval;
		run_to_block(second_target + 1);
		let h10 = block_hash_for(10);

		let bogus_sig = sp_consensus_grandpa::AuthoritySignature::from(
			sp_core::ed25519::Signature::from_raw([0u8; 64]),
		);
		let underweight = make_single_commit(ALICE, h10, 10, h10, 10, bogus_sig);
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				0,
				1,
				underweight,
				BoundedVec::default(),
			),
			Error::<Test>::InsufficientVotingWeight
		);
		assert_eq!(last_anchored_block(), 0);

		let mk_call = |target_number: u64, round: u64| {
			let (commit, votes_ancestries) = build_commit(&[ALICE, BOB], 0, target_number, round);
			(
				crate::Call::anchor_grandpa_commit {
					set_id: 0,
					round,
					commit: commit.clone(),
					votes_ancestries: votes_ancestries.clone(),
				},
				crate::ValidatorInherentPayload::<AccountId, MockHeader>::AnchorCommit {
					set_id: 0,
					round,
					commit,
					votes_ancestries: votes_ancestries.into_inner(),
				},
			)
		};
		let (call10, payload10) = mk_call(10, 2);
		let (call_second, _) = mk_call(second_target, 3);
		assert!(<Validator as frame_support::inherent::ProvideInherent>::is_inherent(&call10));
		let mut inh_data = frame_support::inherent::InherentData::new();
		inh_data.put_data(crate::INHERENT_IDENTIFIER, &payload10).unwrap();
		assert_eq!(
			<Validator as frame_support::inherent::ProvideInherent>::create_inherent(&inh_data),
			Some(call10.clone()),
		);
		#[allow(deprecated)]
		{
			assert_eq!(
				Validator::validate_unsigned(TransactionSource::Local, &call10),
				Err(UnknownTransaction::NoUnsignedValidator.into()),
			);
			assert_ok!(Validator::pre_dispatch(&call10));
			assert!(crate::InherentIncluded::<Test>::get());
			assert!(crate::VerifiedAnchorCommitCache::<Test>::exists());
			assert_eq!(
				Validator::pre_dispatch(&call_second),
				Err(InvalidTransaction::Stale.into()),
			);

			frame_system::BlockHash::<Test>::remove(10);
			let crate::Call::anchor_grandpa_commit {
				set_id,
				round,
				commit,
				votes_ancestries,
			} = call10
			else {
				unreachable!();
			};
			assert_ok!(Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				set_id,
				round,
				commit,
				votes_ancestries,
			));
			assert!(!crate::VerifiedAnchorCommitCache::<Test>::exists());
			assert!(crate::InherentIncluded::<Test>::get());
			assert_eq!(
				AnchoredFinality::<Test>::get(),
				AnchoredFinalityState {
					block_number: 10,
					block_hash: h10,
					set_id: 0,
					round: 2,
				},
			);
			System::assert_last_event(
				Event::FinalityAnchored {
					set_id: 0,
					round: 2,
					target_number: 10,
					target_hash: h10,
					voter_count: 2,
				}
				.into(),
			);
			assert_eq!(
				Validator::pre_dispatch(&call_second),
				Err(InvalidTransaction::Stale.into()),
			);
			<Validator as frame_support::traits::Hooks<u64>>::on_finalize(System::block_number());
			assert!(!crate::InherentIncluded::<Test>::get());
			assert!(!crate::VerifiedAnchorCommitCache::<Test>::exists());

			run_to_block(second_target + 2);
			assert_ok!(Validator::pre_dispatch(&call_second));
			assert!(crate::InherentIncluded::<Test>::get());
			assert!(crate::VerifiedAnchorCommitCache::<Test>::exists());
			<Validator as frame_support::traits::Hooks<u64>>::on_finalize(System::block_number());
			assert!(!crate::InherentIncluded::<Test>::get());
			assert!(!crate::VerifiedAnchorCommitCache::<Test>::exists());
		}
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn anchor_grandpa_commit_verifies_ghost_ancestry_and_rejects_invalid_target_or_extra_headers() {
	let bond = min_bond();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);

		run_to_block(18);
		let h11 = block_hash_for(11);
		let header12 = MockHeader::new(
			12,
			H256::zero(),
			H256::repeat_byte(0x12),
			h11,
			Default::default(),
		);
		let h12 = header12.hash();
		frame_system::BlockHash::<Test>::insert(12, h12);
		let header13 = MockHeader::new(13, H256::zero(), H256::zero(), h12, Default::default());
		let h13 = header13.hash();
		let header14 = MockHeader::new(14, H256::zero(), H256::zero(), h13, Default::default());
		let h14 = header14.hash();
		let header15 = MockHeader::new(15, H256::zero(), H256::zero(), h14, Default::default());
		let h15 = header15.hash();
		let extra_header =
			MockHeader::new(16, H256::zero(), H256::zero(), h15, Default::default());

		let precommits = vec![
			SignedPrecommit {
				precommit: Precommit::<MockHeader> {
					target_hash: h12,
					target_number: 12,
				},
				signature: sign_precommit(ALICE, 1, 0, h12, 12),
				id: grandpa_id(ALICE),
			},
			SignedPrecommit {
				precommit: Precommit::<MockHeader> {
					target_hash: h15,
					target_number: 15,
				},
				signature: sign_precommit(BOB, 1, 0, h15, 15),
				id: grandpa_id(BOB),
			},
		];
		let ancestries =
			BoundedVec::try_from(vec![header13.clone(), header14.clone(), header15.clone()])
				.unwrap();

		// Full ancestry from h11 reaches h12 and h15 so GHOST validation rejects under-reported (h11, 11).
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				0,
				1,
				Commit::<MockHeader> {
					target_hash: h11,
					target_number: 11,
					precommits: precommits.clone(),
				}
				.into(),
				BoundedVec::try_from(vec![
					header12,
					header13.clone(),
					header14.clone(),
					header15.clone(),
				])
				.unwrap(),
			),
			Error::<Test>::InvalidVoteTarget
		);
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				0,
				1,
				Commit::<MockHeader> {
					target_hash: h12,
					target_number: 12,
					precommits: precommits.clone(),
				}
				.into(),
				BoundedVec::try_from(vec![header13.clone(), header15.clone()]).unwrap(),
			),
			Error::<Test>::InvalidVoteTarget
		);
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				0,
				1,
				Commit::<MockHeader> {
					target_hash: h12,
					target_number: 12,
					precommits: precommits.clone(),
				}
				.into(),
				BoundedVec::try_from(vec![header13, header14, header15, extra_header]).unwrap(),
			),
			Error::<Test>::InvalidVoteTarget
		);
		assert_eq!(last_anchored_block(), 0);
		assert_eq!(session_anchor_count(), 0);

		System::reset_events();
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			0,
			1,
			Commit::<MockHeader> {
				target_hash: h12,
				target_number: 12,
				precommits,
			}
			.into(),
			ancestries,
		));
		assert_eq!(
			AnchoredFinality::<Test>::get(),
			AnchoredFinalityState {
				block_number: 12,
				block_hash: h12,
				set_id: 0,
				round: 1,
			},
		);
		assert_eq!(session_anchor_count(), 1);
		assert!(VotedThisSession::<Test>::contains_key(ALICE));
		assert!(VotedThisSession::<Test>::contains_key(BOB));
		System::assert_last_event(
			Event::FinalityAnchored {
				set_id: 0,
				round: 1,
				target_number: 12,
				target_hash: h12,
				voter_count: 2,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn anchor_grandpa_commit_for_prior_session_preserves_stall_state() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);
		let mut queued = vec![ALICE, BOB];

		run_to_block(period);
		anchor_commit(&[ALICE, BOB], period / 2, 1);
		rotate_session(0, &mut queued);

		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);
		assert!(!finality_advanced_this_session());

		run_to_block(period * 2 + 2);
		let prior_block = period * 2 - 1;
		let h_prior = block_hash_for(prior_block);
		let (prior_commit, prior_anc) = build_commit(&[ALICE, BOB], 0, prior_block, 2);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			0,
			2,
			prior_commit,
			prior_anc,
		));

		assert_eq!(last_anchored_block(), prior_block);
		assert_eq!(StalledSessions::<Test>::get(), 1);
		assert!(!finality_advanced_this_session());
		assert!(!VotedThisSession::<Test>::contains_key(ALICE));

		let pv_sig = sign_prevote(ALICE, 3, 0, h_prior, prior_block);
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 2,
				set_id: 0,
				round: 3,
				target_hash: h_prior,
				target_number: prior_block,
			},
			pv_sig,
			grandpa_id(ALICE),
		));

		let cur_block = period * 2;
		assert!(cur_block - prior_block < anchor_interval());
		let (cur_commit, cur_anc) = build_commit(&[ALICE, BOB], 0, cur_block, 4);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			0,
			4,
			cur_commit,
			cur_anc,
		));
		assert_eq!(last_anchored_block(), cur_block);
		assert_eq!(StalledSessions::<Test>::get(), 0);
		assert!(finality_advanced_this_session());
		assert!(VotedThisSession::<Test>::contains_key(ALICE));
		assert!(VotedThisSession::<Test>::contains_key(BOB));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn anchor_grandpa_commit_allows_first_current_session_after_max_catchup_anchors() {
	let bond = min_bond();
	let period = session_period();
	let interval = anchor_interval();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);
		let mut queued = vec![ALICE, BOB];

		run_to_block(period);
		anchor_commit(&[ALICE, BOB], 5, 1);
		rotate_session(0, &mut queued);
		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		run_to_block(period * 3);
		rotate_session(2, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 2);

		let cur_start = period * 3;
		run_to_block(cur_start + interval + 1);

		for i in 0..MAX_ANCHORS_PER_SESSION {
			let target = 5 + u64::from(i + 1) * interval;
			anchor_commit(&[ALICE, BOB], target, 2 + u64::from(i));
		}
		assert_eq!(session_anchor_count(), MAX_ANCHORS_PER_SESSION);
		assert!(!finality_advanced_this_session());
		assert_eq!(StalledSessions::<Test>::get(), 2);

		let fifth_target = 5 + u64::from(MAX_ANCHORS_PER_SESSION + 1) * interval;
		assert!(fifth_target < period * 3);
		let fifth_round = 2 + u64::from(MAX_ANCHORS_PER_SESSION);
		let (fifth_commit, fifth_anc) = build_commit(&[ALICE, BOB], 0, fifth_target, fifth_round);
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				0,
				fifth_round,
				fifth_commit,
				fifth_anc,
			),
			Error::<Test>::CommitNotAdvancing
		);

		assert_eq!(last_anchored_block(), fifth_target - interval);
		assert_eq!(session_anchor_count(), MAX_ANCHORS_PER_SESSION);
		assert!(!finality_advanced_this_session());
		let cur_round = fifth_round + 1;
		anchor_commit(&[ALICE, BOB], cur_start, cur_round);
		assert_eq!(last_anchored_block(), cur_start);
		assert_eq!(session_anchor_count(), MAX_ANCHORS_PER_SESSION + 1);
		assert!(finality_advanced_this_session());
		assert_eq!(StalledSessions::<Test>::get(), 0);
		assert!(VotedThisSession::<Test>::contains_key(ALICE));
		assert!(VotedThisSession::<Test>::contains_key(BOB));

		let anchored = AnchoredFinality::<Test>::get();
		assert_eq!(
			anchored,
			AnchoredFinalityState {
				block_number: cur_start,
				block_hash: block_hash_for(cur_start),
				set_id: 0,
				round: cur_round,
			}
		);
		System::assert_has_event(
			Event::FinalityAnchored {
				set_id: 0,
				round: cur_round,
				target_number: cur_start,
				target_hash: block_hash_for(cur_start),
				voter_count: 2,
			}
			.into(),
		);
		let extra_target = cur_start + interval;
		let extra_round = cur_round + 1;
		let (extra_commit, extra_anc) = build_commit(&[ALICE, BOB], 0, extra_target, extra_round);
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				0,
				extra_round,
				extra_commit,
				extra_anc,
			),
			Error::<Test>::CommitNotAdvancing
		);
		assert_eq!(AnchoredFinality::<Test>::get(), anchored);
		assert_eq!(session_anchor_count(), MAX_ANCHORS_PER_SESSION + 1);
		assert!(finality_advanced_this_session());
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn anchor_grandpa_commit_resets_anchored_round_when_set_id_advances() {
	let bond = min_bond();
	let period = session_period();
	let interval = anchor_interval();
	let weight = expected_weight(bond);
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);
		let mut queued = vec![ALICE];

		run_to_block(12);
		anchor_commit(&[ALICE], 10, 100);
		assert_eq!(AnchoredFinality::<Test>::get().set_id, 0);
		assert_eq!(AnchoredFinality::<Test>::get().round, 100);

		run_to_block(period);
		rotate_session(0, &mut queued);
		Validator::note_grandpa_set_change(
			0,
			1,
			period,
			vec![(ALICE, grandpa_id(ALICE), weight)],
		);
		CurrentSetId::set(1);
		run_to_block(period + 3);
		anchor_commit(&[ALICE], period + 1, 2);
		assert_eq!(AnchoredFinality::<Test>::get().set_id, 1);
		assert_eq!(AnchoredFinality::<Test>::get().round, 2);

		let prev_set_target = period + 1 + interval;
		run_to_block(prev_set_target + 1);
		let (prev_commit, prev_anc) = build_commit(&[ALICE], 0, prev_set_target, 999);
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				0,
				999,
				prev_commit,
				prev_anc,
			),
			Error::<Test>::CommitNotAdvancing
		);
		assert_eq!(AnchoredFinality::<Test>::get().set_id, 1);
		assert_eq!(AnchoredFinality::<Test>::get().round, 2);

		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		run_to_block(period * 3);
		rotate_session(2, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);

		run_to_block(period * 3 + 2);
		let floor = period + 1;
		let floor_hash = block_hash_for(floor);
		assert_noop!(
			Validator::submit_stall_prevote(
				RuntimeOrigin::none(),
				StallPrevoteInput {
					session_index: 3,
					set_id: 1,
					round: 2,
					target_hash: floor_hash,
					target_number: floor,
				},
				sign_prevote(ALICE, 2, 1, floor_hash, floor),
				grandpa_id(ALICE),
			),
			Error::<Test>::InvalidVoteTarget
		);
		assert_ok!(Validator::submit_stall_prevote(
			RuntimeOrigin::none(),
			StallPrevoteInput {
				session_index: 3,
				set_id: 1,
				round: 3,
				target_hash: floor_hash,
				target_number: floor,
			},
			sign_prevote(ALICE, 3, 1, floor_hash, floor),
			grandpa_id(ALICE),
		));

		anchor_commit(&[ALICE], floor + interval, 5);
		assert_eq!(AnchoredFinality::<Test>::get().round, 5);
		anchor_commit(&[ALICE], floor + interval * 2, 4);
		assert_eq!(AnchoredFinality::<Test>::get().round, 5);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn anchor_grandpa_commit_accepts_any_precommit_order_and_rejects_duplicate_voter() {
	let bond = min_bond();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);

		run_to_block(12);
		let target_num = 10u64;
		let target_hash = block_hash_for(target_num);
		let (dup_commit, dup_anc) = build_commit(&[ALICE, ALICE], 0, target_num, 1);
		assert_noop!(
			Validator::anchor_grandpa_commit(RuntimeOrigin::none(), 0, 1, dup_commit, dup_anc),
			Error::<Test>::DuplicateVoter
		);
		assert_eq!(last_anchored_block(), 0);
		assert_eq!(session_anchor_count(), 0);
		assert!(!VotedThisSession::<Test>::contains_key(ALICE));

		let (mut reversed_commit, rev_anc) = build_commit(&[ALICE, BOB], 0, target_num, 1);
		reversed_commit.precommits.reverse();
		System::reset_events();
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			0,
			1,
			reversed_commit,
			rev_anc,
		));
		assert_eq!(
			AnchoredFinality::<Test>::get(),
			AnchoredFinalityState {
				block_number: target_num,
				block_hash: target_hash,
				set_id: 0,
				round: 1,
			},
		);
		assert!(VotedThisSession::<Test>::contains_key(ALICE));
		assert!(VotedThisSession::<Test>::contains_key(BOB));
		assert_eq!(session_anchor_count(), 1);
		assert!(finality_advanced_this_session());
		System::assert_last_event(
			Event::FinalityAnchored {
				set_id: 0,
				round: 1,
				target_number: target_num,
				target_hash,
				voter_count: 2,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn boundary_commit_enacts_next_set_without_marking_stalled_new_set_advanced() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE]);

		let pre_anchor = period - 3;
		run_to_block(period - 2);
		anchor_commit(&[ALICE], pre_anchor, 4);

		let mut queued = vec![BOB];
		QueuedGrandpaKeys::set(vec![(BOB, grandpa_id(BOB))]);
		run_to_block(period);
		rotate_session(0, &mut queued);
		assert_eq!(CurrentSetId::get(), 1);
		assert!(!Validator::has_unanchored_set_transition(0, period - 1));
		assert!(Validator::has_unanchored_set_transition(0, period));

		run_to_block(period + 2);
		assert!(period - pre_anchor < anchor_interval());
		let (boundary_commit, boundary_anc) = build_commit(&[ALICE], 0, period, 9);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			0,
			9,
			boundary_commit,
			boundary_anc,
		));

		let anchored = AnchoredFinality::<Test>::get();
		assert_eq!((anchored.block_number, anchored.set_id, anchored.round), (period, 1, 0));
		assert!(!Validator::has_unanchored_set_transition(1, period));
		assert!(!finality_advanced_this_session());

		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn paused_grandpa_rotation_credits_live_voters_and_exempts_unseated_entrant() {
	let bond = min_bond();
	let period = session_period();
	let ed = existential_deposit();
	new_test_ext(vec![
		(ALICE, bond * 3),
		(BOB, bond * 3),
		(REWARD_POT, 10_000 + ed),
		(TREASURY, ed),
	])
	.execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);

		let new_alice_pair = rotated_grandpa_pair(ALICE, 1);
		let new_alice_key = rotated_grandpa_id(ALICE, 1);
		NextGrandpaKeys::mutate(|m| {
			m.insert(ALICE, new_alice_key.clone());
		});
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		let mut queued = vec![ALICE];

		run_to_block(period);
		rotate_session(0, &mut queued);
		assert_eq!(StalledSessions::<Test>::get(), 1);

		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		assert_eq!(SittingValidators::get(), vec![ALICE, BOB]);
		assert_eq!(CurrentSetId::get(), 0);

		for &who in &[ALICE, BOB] {
			let (s, b0, b1) = Validator::challenge_blocks_for(&who).unwrap();
			for (slot, blk) in [(0u8, b0), (1u8, b1)] {
				if System::block_number() <= blk {
					run_to_block(blk + 1);
				}
				let bh = block_hash_for(blk);
				let digest = H256::repeat_byte((who as u8) ^ slot ^ 0x33);
				let (sig, key) = if who == ALICE {
					(
						sign_state_proof_with(&new_alice_pair, s, slot, blk as u32, bh, digest),
						new_alice_key.clone(),
					)
				} else {
					(
						sign_state_proof(BOB, s, slot, blk as u32, bh, digest),
						grandpa_id(BOB),
					)
				};
				assert_ok!(Validator::submit_state_proof(
					RuntimeOrigin::none(),
					StateProofInput {
						session_index: s,
						slot,
						challenge_block: blk,
						block_hash: bh,
						digest,
					},
					sig,
					key,
				));
			}
		}

		let commit_target = System::block_number() - 1;
		anchor_commit(&[ALICE], commit_target, 2);
		assert!(VotedThisSession::<Test>::contains_key(ALICE));
		assert!(!VotedThisSession::<Test>::contains_key(BOB));

		let alice_before = Balances::free_balance(ALICE);
		let bob_before = Balances::free_balance(BOB);
		let _ = Balances::make_free_balance_be(&REWARD_POT, 10_000 + ed);
		run_to_block(period * 3);
		rotate_session(2, &mut queued);

		assert_eq!(Balances::free_balance(ALICE), alice_before + 5_000);
		assert_eq!(Balances::free_balance(BOB), bob_before + 5_000);
		assert_eq!(OfflineSessionCount::<Test>::get(ALICE), 0);
		assert_eq!(OfflineSessionCount::<Test>::get(BOB), 0);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn commit_with_descendant_precommits_past_set_end_block_anchors_transition() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2), (CHARLIE, bond * 2)]).execute_with(
		|| {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
			assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
			assert_ok!(Validator::lock(RuntimeOrigin::signed(CHARLIE), bond));
			seat_initial_validators(&[ALICE, CHARLIE]);

			let mut queued = vec![BOB];
			QueuedGrandpaKeys::set(vec![(BOB, grandpa_id(BOB))]);
			run_to_block(period);
			anchor_commit(&[ALICE, CHARLIE], period - 5, 1);
			rotate_session(0, &mut queued);
			assert_eq!(GrandpaAuthoritySets::<Test>::get(0).unwrap().end_block, Some(period));

			run_to_block(period + 3);
			let h_boundary = block_hash_for(period);
			let hdr_a1 = MockHeader::new(
				period + 1,
				H256::zero(),
				H256::repeat_byte(0xA1),
				h_boundary,
				Default::default(),
			);
			let h_a1 = hdr_a1.hash();
			let hdr_a2 = MockHeader::new(
				period + 2,
				H256::zero(),
				H256::repeat_byte(0xA2),
				h_a1,
				Default::default(),
			);
			let h_a2 = hdr_a2.hash();

			let commit = crate::GrandpaCommit(Commit::<MockHeader> {
				target_hash: h_boundary,
				target_number: period,
				precommits: vec![
					SignedPrecommit {
						precommit: Precommit::<MockHeader> {
							target_hash: h_a2,
							target_number: period + 2,
						},
						signature: sign_precommit(ALICE, 2, 0, h_a2, period + 2),
						id: grandpa_id(ALICE),
					},
					SignedPrecommit {
						precommit: Precommit::<MockHeader> {
							target_hash: h_boundary,
							target_number: period,
						},
						signature: sign_precommit(CHARLIE, 2, 0, h_boundary, period),
						id: grandpa_id(CHARLIE),
					},
				],
			});
			let ancestries = BoundedVec::try_from(vec![hdr_a1, hdr_a2]).unwrap();
			assert_noop!(
				Validator::anchor_grandpa_commit(
					RuntimeOrigin::none(),
					0,
					2,
					commit.clone(),
					BoundedVec::default(),
				),
				Error::<Test>::InvalidVoteTarget
			);
			assert_ok!(Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				0,
				2,
				commit,
				ancestries,
			));
			let anchored = AnchoredFinality::<Test>::get();
			assert_eq!((anchored.block_number, anchored.set_id), (period, 1));
		},
	);
}

#[test]
fn anchor_grandpa_commit_supports_equivocator_pair_without_vote_credit_and_rejects_third_vote() {
	let bond = min_bond();
	new_test_ext(vec![
		(ALICE, bond * 2),
		(BOB, bond * 2),
		(CHARLIE, bond * 2),
	])
	.execute_with(|| {
		for who in [ALICE, BOB, CHARLIE] {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		seat_initial_validators(&[ALICE, BOB, CHARLIE]);

		run_to_block(14);
		let h10 = block_hash_for(10);
		let hdr11_a = MockHeader::new(
			11,
			H256::zero(),
			H256::repeat_byte(0xA1),
			h10,
			Default::default(),
		);
		let h11_a = hdr11_a.hash();
		let hdr11_b = MockHeader::new(
			11,
			H256::zero(),
			H256::repeat_byte(0xB2),
			h10,
			Default::default(),
		);
		let h11_b = hdr11_b.hash();

		let pc = |who: AccountId, hash: H256, num: u64| SignedPrecommit {
			precommit: Precommit::<MockHeader> {
				target_hash: hash,
				target_number: num,
			},
			signature: sign_precommit(who, 1, 0, hash, num),
			id: grandpa_id(who),
		};
		let both_ancestries =
			BoundedVec::try_from(vec![hdr11_a.clone(), hdr11_b.clone()]).unwrap();

		// Third distinct precommit from CHARLIE is rejected.
		let third_vote = Commit::<MockHeader> {
			target_hash: h10,
			target_number: 10,
			precommits: vec![
				pc(ALICE, h11_a, 11),
				pc(BOB, h10, 10),
				pc(CHARLIE, h11_a, 11),
				pc(CHARLIE, h11_b, 11),
				pc(CHARLIE, h10, 10),
			],
		};
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				0,
				1,
				third_vote.into(),
				both_ancestries.clone(),
			),
			Error::<Test>::DuplicateVoter
		);
		assert_eq!(last_anchored_block(), 0);

		// Equivocator weight is counted once (BOB + CHARLIE == 2/3, not > 2/3).
		let double_counted_attempt = Commit::<MockHeader> {
			target_hash: h10,
			target_number: 10,
			precommits: vec![
				pc(BOB, h10, 10),
				pc(CHARLIE, h11_a, 11),
				pc(CHARLIE, h11_b, 11),
			],
		};
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				0,
				1,
				double_counted_attempt.into(),
				both_ancestries.clone(),
			),
			Error::<Test>::InsufficientVotingWeight
		);
		assert_eq!(last_anchored_block(), 0);

		let valid_equiv_commit: crate::GrandpaCommit<MockHeader> = Commit::<MockHeader> {
			target_hash: h10,
			target_number: 10,
			precommits: vec![
				pc(ALICE, h11_a, 11),
				pc(BOB, h10, 10),
				pc(CHARLIE, h11_a, 11),
				pc(CHARLIE, h11_b, 11),
			],
		}
		.into();
		assert_eq!(
			Validator::classify_anchor_inherent(0, 1, &valid_equiv_commit.0, &both_ancestries),
			CommitInherentStatus::Urgent,
		);
		System::reset_events();
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			0,
			1,
			valid_equiv_commit,
			both_ancestries,
		));
		assert_eq!(last_anchored_block(), 10);
		assert!(VotedThisSession::<Test>::contains_key(ALICE));
		assert!(VotedThisSession::<Test>::contains_key(BOB));
		assert!(!VotedThisSession::<Test>::contains_key(CHARLIE));
		System::assert_last_event(
			Event::FinalityAnchored {
				set_id: 0,
				round: 1,
				target_number: 10,
				target_hash: h10,
				voter_count: 3,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn verify_grandpa_commit_accepts_stake_weighted_equivocations_up_to_two_max_validators() {
	let bond = min_bond();
	let max_val = max_validators();
	let mut balances = vec![(ALICE, bond * 25)];
	for who in 2..=u64::from(max_val) {
		balances.push((who, bond * 2));
	}

	new_test_ext(balances).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond * 20));
		for who in 2..=u64::from(max_val) {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
		}
		let all: Vec<AccountId> = (1..=u64::from(max_val)).collect();
		seat_initial_validators(&all);

		run_to_block(14);
		let h10 = block_hash_for(10);
		let hdr11_a = MockHeader::new(
			11,
			H256::zero(),
			H256::repeat_byte(0xC1),
			h10,
			Default::default(),
		);
		let h11_a = hdr11_a.hash();
		let hdr11_b = MockHeader::new(
			11,
			H256::zero(),
			H256::repeat_byte(0xD2),
			h10,
			Default::default(),
		);
		let h11_b = hdr11_b.hash();

		let pc = |who: AccountId, hash: H256, num: u64| SignedPrecommit {
			precommit: Precommit::<MockHeader> {
				target_hash: hash,
				target_number: num,
			},
			signature: sign_precommit(who, 1, 0, hash, num),
			id: grandpa_id(who),
		};

		let full_cap_ancestries = vec![hdr11_a.clone()];
		let ancestries = BoundedVec::try_from(vec![hdr11_a, hdr11_b]).unwrap();

		let empty_commit = Commit::<MockHeader> {
			target_hash: h10,
			target_number: 10,
			precommits: Vec::new(),
		};
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				0,
				1,
				empty_commit.into(),
				BoundedVec::default(),
			),
			Error::<Test>::InvalidVoteTarget
		);

		let mut precommits = vec![pc(ALICE, h10, 10)];
		for who in 2..=u64::from(max_val) {
			precommits.push(pc(who, h11_a, 11));
			precommits.push(pc(who, h11_b, 11));
		}
		assert!(precommits.len() > (max_val + max_val / 3) as usize);
		assert_eq!(precommits.len(), (max_val * 2 - 1) as usize);

		let mut full_cap_precommits = Vec::with_capacity((max_val * 2) as usize);
		for who in 1..=u64::from(max_val) {
			full_cap_precommits.push(pc(who, h10, 10));
			full_cap_precommits.push(pc(who, h11_a, 11));
		}
		assert_eq!(full_cap_precommits.len(), (max_val * 2) as usize);
		let full_cap_commit = Commit::<MockHeader> {
			target_hash: h10,
			target_number: 10,
			precommits: full_cap_precommits,
		};
		let verified_cap =
			Validator::verify_grandpa_commit(0, 1, &full_cap_commit, &full_cap_ancestries).unwrap();
		assert_eq!(verified_cap.voter_count, max_val);
		assert!(verified_cap.voters.is_empty());

		let mut over_cap_precommits = precommits.clone();
		over_cap_precommits.push(pc(ALICE, h10, 10));
		over_cap_precommits.push(pc(ALICE, h11_a, 11));
		assert_eq!(over_cap_precommits.len(), (max_val * 2 + 1) as usize);
		let over_cap_commit = Commit::<MockHeader> {
			target_hash: h10,
			target_number: 10,
			precommits: over_cap_precommits,
		};
		assert!(matches!(
			Validator::verify_grandpa_commit(0, 1, &over_cap_commit, &ancestries),
			Err(Error::<Test>::InvalidVoteTarget)
		));
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				0,
				1,
				over_cap_commit.into(),
				ancestries.clone(),
			),
			Error::<Test>::InvalidVoteTarget
		);

		let valid_commit = Commit::<MockHeader> {
			target_hash: h10,
			target_number: 10,
			precommits,
		};
		let verified =
			Validator::verify_grandpa_commit(0, 1, &valid_commit, &ancestries).unwrap();
		assert_eq!(verified.voter_count, max_val);
		assert_eq!(verified.voters, vec![ALICE]);

		System::reset_events();
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			0,
			1,
			valid_commit.into(),
			ancestries,
		));
		assert_eq!(last_anchored_block(), 10);
		assert!(VotedThisSession::<Test>::contains_key(ALICE));
		for who in 2..=u64::from(max_val) {
			assert!(!VotedThisSession::<Test>::contains_key(who));
		}
		System::assert_last_event(
			Event::FinalityAnchored {
				set_id: 0,
				round: 1,
				target_number: 10,
				target_hash: h10,
				voter_count: max_val,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn anchor_grandpa_commit_accepts_all_descendant_sibling_fork_ghost_commit() {
	let bond = min_bond();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);

		run_to_block(18);
		let h11 = block_hash_for(11);
		let hdr12 =
			MockHeader::new(12, H256::zero(), H256::repeat_byte(0x12), h11, Default::default());
		let h12 = hdr12.hash();
		frame_system::BlockHash::<Test>::insert(12, h12);
		let hdr13_a =
			MockHeader::new(13, H256::zero(), H256::repeat_byte(0xA1), h12, Default::default());
		let h13_a = hdr13_a.hash();
		frame_system::BlockHash::<Test>::insert(13, h13_a);
		let hdr13_b =
			MockHeader::new(13, H256::zero(), H256::repeat_byte(0xB1), h12, Default::default());
		let h13_b = hdr13_b.hash();
		let extra_hdr =
			MockHeader::new(14, H256::zero(), H256::repeat_byte(0xC1), h13_a, Default::default());

		let precommits = vec![
			SignedPrecommit {
				precommit: Precommit::<MockHeader> {
					target_hash: h13_a,
					target_number: 13,
				},
				signature: sign_precommit(ALICE, 1, 0, h13_a, 13),
				id: grandpa_id(ALICE),
			},
			SignedPrecommit {
				precommit: Precommit::<MockHeader> {
					target_hash: h13_b,
					target_number: 13,
				},
				signature: sign_precommit(BOB, 1, 0, h13_b, 13),
				id: grandpa_id(BOB),
			},
		];
		let ancestries =
			BoundedVec::try_from(vec![hdr13_a.clone(), hdr13_b.clone()]).unwrap();

		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				0,
				1,
				Commit::<MockHeader> {
					target_hash: h11,
					target_number: 11,
					precommits: precommits.clone(),
				}
				.into(),
				BoundedVec::try_from(vec![hdr12, hdr13_a.clone(), hdr13_b.clone()]).unwrap(),
			),
			Error::<Test>::InvalidVoteTarget
		);
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				0,
				1,
				Commit::<MockHeader> {
					target_hash: h13_a,
					target_number: 13,
					precommits: precommits.clone(),
				}
				.into(),
				ancestries.clone(),
			),
			Error::<Test>::InvalidVoteTarget
		);
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				0,
				1,
				Commit::<MockHeader> {
					target_hash: h12,
					target_number: 12,
					precommits: precommits.clone(),
				}
				.into(),
				BoundedVec::try_from(vec![hdr13_a.clone()]).unwrap(),
			),
			Error::<Test>::InvalidVoteTarget
		);
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				0,
				1,
				Commit::<MockHeader> {
					target_hash: h12,
					target_number: 12,
					precommits: precommits.clone(),
				}
				.into(),
				BoundedVec::try_from(vec![hdr13_a, hdr13_b, extra_hdr]).unwrap(),
			),
			Error::<Test>::InvalidVoteTarget
		);
		assert_eq!(last_anchored_block(), 0);
		assert_eq!(session_anchor_count(), 0);

		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			0,
			1,
			Commit::<MockHeader> {
				target_hash: h12,
				target_number: 12,
				precommits,
			}
			.into(),
			ancestries,
		));
		assert_eq!(last_anchored_block(), 12);
		assert_eq!(session_anchor_count(), 1);
		assert!(VotedThisSession::<Test>::contains_key(ALICE));
		assert!(VotedThisSession::<Test>::contains_key(BOB));
	});
}

#[test]
fn classify_anchor_inherent_skips_signatures_when_rate_limited_and_rejects_bad_target_hash() {
	let bond = min_bond();
	let interval = anchor_interval();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE]);

		run_to_block(5);
		anchor_commit(&[ALICE], 3, 1);
		assert!(finality_advanced_this_session());
		assert_eq!(last_anchored_block(), 3);

		let rate_limited_target = 3 + interval - 1;
		run_to_block(rate_limited_target + 1);
		let canonical_hash = block_hash_for(rate_limited_target);
		let forged_sig = sign_precommit(BOB, 2, 0, canonical_hash, rate_limited_target);
		let forged_rate_limited = make_single_commit(
			ALICE,
			canonical_hash,
			rate_limited_target,
			canonical_hash,
			rate_limited_target,
			forged_sig,
		);
		assert_eq!(
			Validator::classify_anchor_inherent(0, 2, &forged_rate_limited.0, &[]),
			CommitInherentStatus::NotYet,
		);

		let non_canonical_hash = H256::repeat_byte(0xEE);
		let bad_hash_commit = make_single_commit(
			ALICE,
			non_canonical_hash,
			rate_limited_target,
			non_canonical_hash,
			rate_limited_target,
			sign_precommit(ALICE, 2, 0, non_canonical_hash, rate_limited_target),
		);
		assert_eq!(
			Validator::classify_anchor_inherent(0, 2, &bad_hash_commit.0, &[]),
			CommitInherentStatus::Invalid,
		);

		let open_target = 3 + interval;
		run_to_block(open_target + 1);
		let open_hash = block_hash_for(open_target);
		let forged_open = make_single_commit(
			ALICE,
			open_hash,
			open_target,
			open_hash,
			open_target,
			sign_precommit(BOB, 2, 0, open_hash, open_target),
		);
		assert_eq!(
			Validator::classify_anchor_inherent(0, 2, &forged_open.0, &[]),
			CommitInherentStatus::Invalid,
		);

		let (valid_open, valid_anc) = build_commit(&[ALICE], 0, open_target, 2);
		assert_eq!(
			Validator::classify_anchor_inherent(0, 2, &valid_open.0, &valid_anc),
			CommitInherentStatus::Periodic,
		);
	});
}

#[test]
fn classify_anchor_inherent_multi_candidate_skips_signatures_when_rate_limited() {
	let bond = min_bond();
	let period = session_period();
	let interval = anchor_interval();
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
		seat_initial_validators(&[ALICE, BOB, CHARLIE, DAVE]);
		run_to_block(12);
		anchor_commit(&[ALICE, BOB, CHARLIE], 10, 1);

		let std1 = vec![ALICE, BOB, CHARLIE, EVE];
		DesiredValidators::<Test>::put(BoundedVec::try_from(std1.clone()).unwrap());
		PendingValidators::<Test>::kill();
		let mut queued = std1;
		QueuedValidators::set(queued.clone());
		QueuedGrandpaKeys::set(queued.iter().map(|&who| (who, grandpa_id(who))).collect());

		run_to_block(period);
		rotate_session(0, &mut queued);
		run_to_block(period * 2);
		rotate_session(1, &mut queued);

		let identical_forced = vec![ALICE, BOB, CHARLIE, DAVE];
		DesiredValidators::<Test>::put(BoundedVec::try_from(identical_forced.clone()).unwrap());
		queued = identical_forced;
		QueuedValidators::set(queued.clone());
		QueuedGrandpaKeys::set(queued.iter().map(|&who| (who, grandpa_id(who))).collect());

		run_to_block(period * 3);
		assert_eq!(forced_rotate(2, &mut queued, 15, 2), 1);

		run_to_block(period * 4);
		let delay_2 = interval + 5;
		let enact_2 = period * 4 + delay_2;
		assert_eq!(forced_rotate(3, &mut queued, 15, delay_2), 2);

		run_to_block(enact_2 + 2);
		let first_target = period * 4 + 1;
		let (first_commit, first_anc) =
			build_commit(&[ALICE, BOB, DAVE], 2, first_target, 1);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			2,
			1,
			first_commit,
			first_anc,
		));
		assert!(finality_advanced_this_session());
		assert_eq!(last_anchored_block(), first_target);

		let build_forged_multi = |signers: &[AccountId], target: u64, round: u64| {
			let hash = block_hash_for(target);
			let forged_sig = sign_precommit(EVE, round, 2, hash, target);
			Commit::<MockHeader> {
				target_hash: hash,
				target_number: target,
				precommits: signers
					.iter()
					.map(|&who| SignedPrecommit {
						precommit: Precommit::<MockHeader> {
							target_hash: hash,
							target_number: target,
						},
						signature: forged_sig.clone(),
						id: grandpa_id(who),
					})
					.collect(),
			}
		};

		let rate_limited_target = first_target + interval - 1;
		assert!(rate_limited_target < enact_2);
		assert_eq!(Validator::grandpa_set_authorities(2, rate_limited_target).len(), 2);
		let forged_rate_limited = build_forged_multi(&[ALICE, BOB, DAVE], rate_limited_target, 2);
		assert_eq!(
			Validator::classify_anchor_inherent(2, 2, &forged_rate_limited, &[]),
			CommitInherentStatus::NotYet,
		);

		let underweight_rate_limited = build_forged_multi(&[ALICE, BOB], rate_limited_target, 2);
		assert_eq!(
			Validator::classify_anchor_inherent(2, 2, &underweight_rate_limited, &[]),
			CommitInherentStatus::Invalid,
		);

		let open_target = first_target + interval;
		assert!(open_target < enact_2);
		assert_eq!(Validator::grandpa_set_authorities(2, open_target).len(), 2);
		let forged_open = build_forged_multi(&[ALICE, BOB, DAVE], open_target, 2);
		assert_eq!(
			Validator::classify_anchor_inherent(2, 2, &forged_open, &[]),
			CommitInherentStatus::Invalid,
		);

		let (valid_open, valid_anc) = build_commit(&[ALICE, BOB, DAVE], 2, open_target, 2);
		assert_eq!(
			Validator::classify_anchor_inherent(2, 2, &valid_open.0, &valid_anc),
			CommitInherentStatus::Periodic,
		);
	});
}

#[test]
fn anchor_grandpa_commit_counts_equivocator_weight_on_competing_ghost_branch() {
	let bond = min_bond();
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

		run_to_block(14);
		let h10 = block_hash_for(10);
		let hdr11_a =
			MockHeader::new(11, H256::zero(), H256::repeat_byte(0xA1), h10, Default::default());
		let h11_a = hdr11_a.hash();
		frame_system::BlockHash::<Test>::insert(11, h11_a);
		let hdr11_b =
			MockHeader::new(11, H256::zero(), H256::repeat_byte(0xB2), h10, Default::default());
		let h11_b = hdr11_b.hash();

		let pc = |who: AccountId, hash: H256, num: u64| SignedPrecommit {
			precommit: Precommit::<MockHeader> {
				target_hash: hash,
				target_number: num,
			},
			signature: sign_precommit(who, 1, 0, hash, num),
			id: grandpa_id(who),
		};
		let precommits = vec![
			pc(ALICE, h11_a, 11),
			pc(BOB, h11_a, 11),
			pc(CHARLIE, h10, 10),
			pc(DAVE, h11_b, 11),
			pc(DAVE, h11_a, 11),
		];
		let ancestries = BoundedVec::try_from(vec![hdr11_a, hdr11_b]).unwrap();

		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				0,
				1,
				Commit::<MockHeader> {
					target_hash: h10,
					target_number: 10,
					precommits: precommits.clone(),
				}
				.into(),
				ancestries.clone(),
			),
			Error::<Test>::InvalidVoteTarget
		);
		assert_eq!(last_anchored_block(), 0);

		System::reset_events();
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			0,
			1,
			Commit::<MockHeader> {
				target_hash: h11_a,
				target_number: 11,
				precommits,
			}
			.into(),
			ancestries,
		));
		assert_eq!(
			AnchoredFinality::<Test>::get(),
			AnchoredFinalityState {
				block_number: 11,
				block_hash: h11_a,
				set_id: 0,
				round: 1,
			},
		);
		assert!(VotedThisSession::<Test>::contains_key(ALICE));
		assert!(VotedThisSession::<Test>::contains_key(BOB));
		assert!(VotedThisSession::<Test>::contains_key(CHARLIE));
		assert!(!VotedThisSession::<Test>::contains_key(DAVE));
		System::assert_last_event(
			Event::FinalityAnchored {
				set_id: 0,
				round: 1,
				target_number: 11,
				target_hash: h11_a,
				voter_count: 4,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn anchor_grandpa_commit_enforces_strict_effective_block_lower_bound() {
	let bond = min_bond();
	let weight = expected_weight(bond);
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE]);

		let effective = 10u64;
		Validator::note_grandpa_set_change(0, 1, effective, vec![(BOB, grandpa_id(BOB), weight)]);
		CurrentSetId::set(1);
		run_to_block(effective + 2);

		let (at_eff_commit, at_eff_anc) = build_commit(&[BOB], 1, effective, 1);
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				1,
				1,
				at_eff_commit,
				at_eff_anc,
			),
			Error::<Test>::InvalidVoteTarget
		);
		assert_eq!(last_anchored_block(), 0);
		assert_eq!(AnchoredFinality::<Test>::get().set_id, 0);

		let valid_target = effective + 1;
		let valid_hash = block_hash_for(valid_target);
		let (valid_commit, valid_anc) = build_commit(&[BOB], 1, valid_target, 1);
		System::reset_events();
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			1,
			1,
			valid_commit,
			valid_anc,
		));
		assert_eq!(
			AnchoredFinality::<Test>::get(),
			AnchoredFinalityState {
				block_number: valid_target,
				block_hash: valid_hash,
				set_id: 1,
				round: 1,
			},
		);
		System::assert_last_event(
			Event::FinalityAnchored {
				set_id: 1,
				round: 1,
				target_number: valid_target,
				target_hash: valid_hash,
				voter_count: 1,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

fn two_voter_commit(
	target: u64,
	hash: H256,
	other: u64,
	other_hash: H256,
) -> crate::GrandpaCommit<MockHeader> {
	let mut commit = make_single_commit(
		ALICE,
		hash,
		target,
		hash,
		target,
		sign_precommit(ALICE, 1, 0, hash, target),
	);
	commit.0.precommits.push(SignedPrecommit {
		precommit: Precommit::<MockHeader> {
			target_number: other,
			target_hash: other_hash,
		},
		signature: sign_precommit(BOB, 1, 0, other_hash, other),
		id: grandpa_id(BOB),
	});
	commit
}

fn with_weighted_voters(test: impl FnOnce()) {
	let bond = min_bond();
	new_test_ext(vec![(ALICE, bond * 4), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond * 3));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);
		test();
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn precommit_heights_exclude_genesis_and_the_importing_block() {
	use frame_support::traits::Hooks;
	for lower in [true, false] {
		with_weighted_voters(|| {
			// Give block one a real parent link so a vote at genesis has a valid route.
			let first = MockHeader::new(
				1,
				H256::zero(),
				H256::zero(),
				block_hash_for(0),
				Default::default(),
			);
			Validator::on_finalize(1);
			System::on_finalize(1);
			System::initialize(&2, &first.hash(), &Default::default());
			Validator::on_initialize(2);
			let now = anchor_interval();
			run_to_block(now);
			let (target, hash, invalid, other_hash, header) = if lower {
				(1, first.hash(), 0, block_hash_for(0), first)
			} else {
				let hash = block_hash_for(now - 1);
				let head =
					MockHeader::new(now, H256::zero(), H256::zero(), hash, Default::default());
				(now - 1, hash, now, head.hash(), head)
			};
			let out_of_range = two_voter_commit(target, hash, invalid, other_hash);
			assert_noop!(
				Validator::anchor_grandpa_commit(
					RuntimeOrigin::none(),
					0,
					1,
					out_of_range,
					vec![header].try_into().unwrap()
				),
				Error::<Test>::InvalidVoteTarget
			);
			assert_eq!(last_anchored_block(), 0);
			let valid = two_voter_commit(target, hash, target, hash);
			assert_ok!(Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				0,
				1,
				valid,
				BoundedVec::default()
			));
			assert_eq!(last_anchored_block(), target);
			System::assert_last_event(
				Event::FinalityAnchored {
					set_id: 0,
					round: 1,
					target_number: target,
					target_hash: hash,
					voter_count: 2,
				}
				.into(),
			);
		});
	}
}

#[test]
fn anchor_requires_a_known_canonical_target_hash() {
	let bond = min_bond();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE]);

		let now = 8u64;
		run_to_block(now);
		let zero_hash_commit = make_single_commit(
			ALICE,
			H256::zero(),
			5,
			H256::zero(),
			5,
			sign_precommit(ALICE, 1, 0, H256::zero(), 5),
		);
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				0,
				1,
				zero_hash_commit,
				BoundedVec::default(),
			),
			Error::<Test>::UnknownBlockHash
		);
		assert_eq!(last_anchored_block(), 0);

		let non_canonical = H256::repeat_byte(0xEE);
		let bad_hash_commit = make_single_commit(
			ALICE,
			non_canonical,
			5,
			non_canonical,
			5,
			sign_precommit(ALICE, 1, 0, non_canonical, 5),
		);
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				0,
				1,
				bad_hash_commit,
				BoundedVec::default(),
			),
			Error::<Test>::UnknownBlockHash
		);
		assert_eq!(last_anchored_block(), 0);

		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn anchor_requires_a_signature_from_the_claimed_authority() {
	let bond = min_bond();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE]);

		let now = 8u64;
		run_to_block(now);
		let h5 = block_hash_for(5);
		let bad_sig_commit =
			make_single_commit(ALICE, h5, 5, h5, 5, sign_precommit(BOB, 1, 0, h5, 5));
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				0,
				1,
				bad_sig_commit,
				BoundedVec::default(),
			),
			Error::<Test>::InvalidSignature
		);
		assert_eq!(last_anchored_block(), 0);

		anchor_commit(&[ALICE], 5, 1);
		assert_eq!(last_anchored_block(), 5);

		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn anchor_target_must_advance_below_the_importing_height() {
	let bond = min_bond();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE]);

		let now = 8u64;
		run_to_block(now);
		let (zero_target, zero_anc) = build_commit(&[ALICE], 0, 0, 1);
		assert_noop!(
			Validator::anchor_grandpa_commit(RuntimeOrigin::none(), 0, 1, zero_target, zero_anc),
			Error::<Test>::CommitNotAdvancing
		);
		assert_eq!(last_anchored_block(), 0);

		let (head_target, head_anc) = build_commit(&[ALICE], 0, now, 1);
		assert_noop!(
			Validator::anchor_grandpa_commit(RuntimeOrigin::none(), 0, 1, head_target, head_anc),
			Error::<Test>::CommitNotAdvancing
		);
		assert_eq!(last_anchored_block(), 0);

		anchor_commit(&[ALICE], 5, 1);
		assert_eq!(last_anchored_block(), 5);

		let (same_height, same_anc) = build_commit(&[ALICE], 0, 5, 2);
		assert_noop!(
			Validator::anchor_grandpa_commit(RuntimeOrigin::none(), 0, 2, same_height, same_anc),
			Error::<Test>::CommitNotAdvancing
		);
		assert_eq!(AnchoredFinality::<Test>::get().round, 1);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn classification_bounds_connected_ancestry_before_deferring_future_targets() {
	with_weighted_voters(|| {
		let limit = <<Test as crate::Config>::MaxVotesAncestries as Get<u32>>::get() as usize;
		let base = 1;
		let tip = base + limit as u64 + 1;
		let now = tip + 1;
		run_to_block(now);
		let mut headers = Vec::new();
		let mut parent = block_hash_for(base);
		for height in (base + 1)..=tip {
			let header = MockHeader::new(
				height,
				H256::zero(),
				H256::zero(),
				parent,
				Default::default(),
			);
			parent = header.hash();
			headers.push(header);
		}
		for (len, expected) in [
			(limit, CommitInherentStatus::Urgent),
			(limit + 1, CommitInherentStatus::Invalid),
		] {
			let head = &headers[len - 1];
			let commit = two_voter_commit(base, block_hash_for(base), *head.number(), head.hash());
			assert_eq!(
				Validator::classify_anchor_inherent(0, 1, &commit.0, &headers[..len]),
				expected
			);
		}
		let (future, _) = build_commit(&[ALICE, BOB], 0, now, 1);
		assert_eq!(
			Validator::classify_anchor_inherent(0, 1, &future.0, &headers),
			CommitInherentStatus::Invalid
		);
	});
}

#[test]
fn anchor_classification_defers_votes_at_the_importing_height() {
	with_weighted_voters(|| {
		let now = anchor_interval();
		run_to_block(now);
		let hash = block_hash_for(now - 1);
		let head = MockHeader::new(now, H256::zero(), H256::zero(), hash, Default::default());
		let pc_head = two_voter_commit(now - 1, hash, now, head.hash());
		assert_eq!(
			Validator::classify_anchor_inherent(0, 1, &pc_head.0, &[head]),
			CommitInherentStatus::NotYet,
		);
		let (head_commit, anc) = build_commit(&[ALICE, BOB], 0, now, 1);
		assert_eq!(
			Validator::classify_anchor_inherent(0, 1, &head_commit.0, &anc),
			CommitInherentStatus::NotYet,
		);
		let (ready, anc) = build_commit(&[ALICE, BOB], 0, now - 1, 1);
		assert_eq!(
			Validator::classify_anchor_inherent(0, 1, &ready.0, &anc),
			CommitInherentStatus::Urgent
		);
	});
}

#[test]
fn anchor_classification_defers_the_pending_set_until_enactment() {
	with_weighted_voters(|| {
		let period = session_period();
		let mut queued = vec![ALICE, BOB];
		run_to_block(period);
		let set = forced_rotate(0, &mut queued, 0, 1);
		assert_eq!(set, 1);
		run_to_block(period + 1);
		assert!(HasPendingGrandpaChange::get());
		let (commit, anc) = build_commit(&[ALICE, BOB], set, period, 1);
		assert_eq!(
			Validator::classify_anchor_inherent(set, 1, &commit.0, &anc),
			CommitInherentStatus::NotYet
		);
		run_to_block(period + 2);
		assert!(!HasPendingGrandpaChange::get());
		assert_eq!(
			Validator::classify_anchor_inherent(set, 1, &commit.0, &anc),
			CommitInherentStatus::Urgent
		);
	});
}

fn with_anchor_candidates(test: impl FnOnce()) {
	let bond = min_bond();
	new_test_ext(vec![(ALICE, bond * 3), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond * 2));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);

		let now = 12u64;
		run_to_block(now);

		test();
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn pre_dispatch_rejects_invalid_anchors_without_populating_the_cache() {
	with_anchor_candidates(|| {
		let (commit10, _) = build_commit(&[ALICE, BOB], 0, 10, 1);
		let mut forged_commit = commit10;
		forged_commit.0.precommits[0].signature = sign_precommit(BOB, 1, 0, block_hash_for(10), 10);
		let forged_call = crate::Call::anchor_grandpa_commit {
			set_id: 0,
			round: 1,
			commit: forged_commit,
			votes_ancestries: BoundedVec::default(),
		};
		let (underweight_commit, underweight_anc) = build_commit(&[ALICE], 0, 10, 1);
		let underweight_call = crate::Call::anchor_grandpa_commit {
			set_id: 0,
			round: 1,
			commit: underweight_commit,
			votes_ancestries: underweight_anc,
		};
		#[allow(deprecated)]
		{
			assert_eq!(
				Validator::pre_dispatch(&forged_call),
				Err(InvalidTransaction::BadProof.into()),
			);
			assert!(!crate::InherentIncluded::<Test>::get());
			assert!(!crate::VerifiedAnchorCommitCache::<Test>::exists());

			assert_eq!(
				Validator::pre_dispatch(&underweight_call),
				Err(InvalidTransaction::Custom(1).into()),
			);
			assert!(!crate::InherentIncluded::<Test>::get());
			assert!(!crate::VerifiedAnchorCommitCache::<Test>::exists());
		}
	});
}

#[test]
fn anchor_dispatch_rechecks_mismatched_cached_evidence() {
	with_anchor_candidates(|| {
		let (commit10, anc10) = build_commit(&[ALICE, BOB], 0, 10, 1);
		let call10 = crate::Call::anchor_grandpa_commit {
			set_id: 0,
			round: 1,
			commit: commit10,
			votes_ancestries: anc10,
		};
		let (commit11, anc11) = build_commit(&[ALICE, BOB], 0, 11, 2);

		#[allow(deprecated)]
		{
			assert_ok!(Validator::pre_dispatch(&call10));
		}
		assert!(crate::InherentIncluded::<Test>::get());
		assert!(crate::VerifiedAnchorCommitCache::<Test>::exists());
		assert_eq!(
			Validator::classify_anchor_inherent(0, 2, &commit11.0, &anc11),
			CommitInherentStatus::Invalid,
		);

		let mut bad_commit11 = commit11.clone();
		bad_commit11.0.precommits[0].signature = sign_precommit(BOB, 2, 0, block_hash_for(11), 11);
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				0,
				2,
				bad_commit11,
				BoundedVec::default(),
			),
			Error::<Test>::InvalidSignature
		);
		assert_eq!(last_anchored_block(), 0);
		assert!(crate::VerifiedAnchorCommitCache::<Test>::exists());

		System::reset_events();
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			0,
			2,
			commit11,
			anc11,
		));
		assert!(!crate::VerifiedAnchorCommitCache::<Test>::exists());
		assert_eq!(
			AnchoredFinality::<Test>::get(),
			AnchoredFinalityState {
				block_number: 11,
				block_hash: block_hash_for(11),
				set_id: 0,
				round: 2,
			},
		);
		System::assert_last_event(
			Event::FinalityAnchored {
				set_id: 0,
				round: 2,
				target_number: 11,
				target_hash: block_hash_for(11),
				voter_count: 2,
			}
			.into(),
		);
	});
}

#[test]
fn anchor_grandpa_commit_enforces_strict_ancestry_headers_and_low_base_clamp() {
	let bond = min_bond();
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

		run_to_block(18);
		let h11 = block_hash_for(11);
		let hdr12 =
			MockHeader::new(12, H256::zero(), H256::repeat_byte(0x12), h11, Default::default());
		let h12 = hdr12.hash();
		frame_system::BlockHash::<Test>::insert(12, h12);
		let hdr13 =
			MockHeader::new(13, H256::zero(), H256::repeat_byte(0x13), h12, Default::default());
		let h13 = hdr13.hash();
		let wrong_num_hdr =
			MockHeader::new(99, H256::zero(), H256::repeat_byte(0x99), h12, Default::default());
		let h_wrong = wrong_num_hdr.hash();

		let pc = |who: AccountId, hash: H256, num: u64| SignedPrecommit {
			precommit: Precommit::<MockHeader> {
				target_hash: hash,
				target_number: num,
			},
			signature: sign_precommit(who, 1, 0, hash, num),
			id: grandpa_id(who),
		};

		let dup_hdr_commit: crate::GrandpaCommit<MockHeader> = Commit::<MockHeader> {
			target_hash: h12,
			target_number: 12,
			precommits: vec![
				pc(ALICE, h12, 12),
				pc(BOB, h12, 12),
				pc(CHARLIE, h12, 12),
				pc(DAVE, h13, 13),
			],
		}
		.into();
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				0,
				1,
				dup_hdr_commit,
				BoundedVec::try_from(vec![hdr13.clone(), hdr13]).unwrap(),
			),
			Error::<Test>::InvalidVoteTarget
		);
		assert_eq!(last_anchored_block(), 0);

		let wrong_num_commit: crate::GrandpaCommit<MockHeader> = Commit::<MockHeader> {
			target_hash: h12,
			target_number: 12,
			precommits: vec![
				pc(ALICE, h12, 12),
				pc(BOB, h12, 12),
				pc(CHARLIE, h12, 12),
				pc(DAVE, h_wrong, 13),
			],
		}
		.into();
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				0,
				1,
				wrong_num_commit,
				BoundedVec::try_from(vec![wrong_num_hdr]).unwrap(),
			),
			Error::<Test>::InvalidVoteTarget
		);
		assert_eq!(last_anchored_block(), 0);

		let low_base_commit: crate::GrandpaCommit<MockHeader> = Commit::<MockHeader> {
			target_hash: h12,
			target_number: 12,
			precommits: vec![
				pc(ALICE, h12, 12),
				pc(BOB, h12, 12),
				pc(CHARLIE, h12, 12),
				pc(DAVE, h11, 11),
			],
		}
		.into();
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				0,
				1,
				low_base_commit.clone(),
				BoundedVec::default(),
			),
			Error::<Test>::InvalidVoteTarget
		);
		assert_eq!(last_anchored_block(), 0);

		System::reset_events();
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			0,
			1,
			low_base_commit,
			BoundedVec::try_from(vec![hdr12]).unwrap(),
		));
		assert_eq!(
			AnchoredFinality::<Test>::get(),
			AnchoredFinalityState {
				block_number: 12,
				block_hash: h12,
				set_id: 0,
				round: 1,
			},
		);
		for who in [ALICE, BOB, CHARLIE, DAVE] {
			assert!(VotedThisSession::<Test>::contains_key(who));
		}
		System::assert_last_event(
			Event::FinalityAnchored {
				set_id: 0,
				round: 1,
				target_number: 12,
				target_hash: h12,
				voter_count: 4,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}
