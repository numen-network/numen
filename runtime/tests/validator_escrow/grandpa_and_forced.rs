use crate::*;

fn validate_tx(
	source: TransactionSource,
	xt: UncheckedExtrinsic,
	parent_hash: H256,
) -> sp_runtime::transaction_validity::TransactionValidity {
	frame_support::storage::with_transaction(|| {
		sp_runtime::TransactionOutcome::Rollback(Ok::<_, sp_runtime::DispatchError>(
			Executive::validate_transaction(source, xt, parent_hash),
		))
	})
	.expect("rollback closure returns Ok")
}

fn apply_block_with_bare_extrinsic(xt: UncheckedExtrinsic) -> sp_runtime::ApplyExtrinsicResult {
	let next = System::block_number() + 1;
	let parent = System::block_hash(next - 1);
	let header = Header::new(next, Default::default(), Default::default(), parent, Default::default());
	let _ = Executive::initialize_block(&header);
	let ts_ms = pallet_timestamp::Now::<Runtime>::get()
		.saturating_add(10_000)
		.max(u64::from(next) * 10_000);
	let ts_xt: UncheckedExtrinsic = sp_runtime::generic::UncheckedExtrinsic::new_bare(
		RuntimeCall::Timestamp(pallet_timestamp::Call::set { now: ts_ms }),
	)
	.into();
	assert!(Executive::apply_extrinsic(ts_xt).unwrap().is_ok());
	let res = Executive::apply_extrinsic(xt);
	let _ = Executive::finalize_block();
	res
}

fn setup_unsettled_offset_forced_window() -> (
	AccountId,
	AccountId,
	AccountId,
	AccountId,
	AccountId,
	Balance,
	BlockNumber,
) {
	let alice = Sr25519Keyring::Alice.to_account_id();
	let bob = Sr25519Keyring::Bob.to_account_id();
	let charlie = Sr25519Keyring::Charlie.to_account_id();
	let dave = Sr25519Keyring::Dave.to_account_id();
	let reporter = Sr25519Keyring::Eve.to_account_id();
	let bond = min_bond();
	let period = session_period();

	for who in [&alice, &bob, &charlie, &dave, &reporter] {
		Balances::set_balance(who, bond * 10);
	}
	for (who, kr) in [
		(&bob, Ed25519Keyring::Bob),
		(&charlie, Ed25519Keyring::Charlie),
		(&dave, Ed25519Keyring::Dave),
	] {
		grant_qualified_identity(who);
		set_grandpa_keys(who, kr);
	}
	assert_ok!(Validator::lock(RuntimeOrigin::signed(dave.clone()), bond));

	anchor_online_session(1, &[Ed25519Keyring::Alice]);
	rotate_to_next_session();
	Grandpa::on_finalize(System::block_number());
	assert_ok!(Validator::lock(
		RuntimeOrigin::signed(alice.clone()),
		bond * 3
	));
	assert_ok!(Validator::request_exit(RuntimeOrigin::signed(dave.clone())));
	assert_ok!(Validator::lock(RuntimeOrigin::signed(bob.clone()), bond));

	anchor_online_session(2, &[Ed25519Keyring::Alice]);
	rotate_to_next_session();
	Grandpa::on_finalize(System::block_number());
	assert_eq!(Session::current_index(), 2);
	assert_eq!(Grandpa::current_set_id(), 1);
	assert_eq!(pallet_grandpa::SetIdSession::<Runtime>::get(1), Some(2));
	let parent = produce_block_with_inherents(System::block_hash(period * 2), None, None, vec![]);
	produce_block_with_inherents(parent.hash(), None, None, vec![]);

	assert_ok!(Validator::lock(
		RuntimeOrigin::signed(charlie.clone()),
		bond
	));
	let median = pallet_validator::AnchoredFinality::<Runtime>::get().block_number;
	assert_ok!(Grandpa::note_stalled(RuntimeOrigin::root(), 0, median));
	rotate_to_next_session();
	Grandpa::on_finalize(System::block_number());
	assert_eq!(Session::current_index(), 3);
	assert_eq!(Grandpa::current_set_id(), 1);
	assert!(pallet_grandpa::Stalled::<Runtime>::get().is_none());
	assert!(Validator::has_unsettled_forced_set());
	assert_eq!(Validator::max_active_grandpa_set_id(), 2);
	assert_eq!(pallet_grandpa::SetIdSession::<Runtime>::get(1), Some(3));

	rotate_to_next_session();
	Grandpa::on_finalize(System::block_number());
	assert_eq!(Session::current_index(), 4);
	assert_eq!(pallet_session::Validators::<Runtime>::get().len(), 3);
	assert!(Validator::has_unsettled_forced_set());
	assert_eq!(Grandpa::current_set_id(), 1);
	assert!(!pallet_validator::GrandpaAuthoritySets::<Runtime>::contains_key(2));
	assert_eq!(pallet_grandpa::SetIdSession::<Runtime>::get(1), Some(4));

	(alice, bob, charlie, dave, reporter, bond, period)
}

#[test]
fn genesis_session_grandpa_authorities_use_bond_weights() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let expected_weight = Validator::grandpa_weight(&alice);
		let authorities = Grandpa::grandpa_authorities();
		let alice_key = GrandpaId::from(Ed25519Keyring::Alice.public());

		assert_eq!(expected_weight, min_weight());
		assert_eq!(authorities, vec![(alice_key, expected_weight)]);
		assert_eq!(pallet_grandpa::SetIdSession::<Runtime>::get(0), Some(0));
	});
}

#[test]
fn weighted_grandpa_schedules_bond_proportional_authority_weights() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let bond = min_bond();

		Balances::set_balance(&alice, bond * 4);
		Balances::set_balance(&bob, bond * 5);
		grant_qualified_identity(&bob);

		// Alice tops up by `min_bond`; Bob joins with `3 * min_bond`.
		assert_ok!(Validator::lock(RuntimeOrigin::signed(alice.clone()), bond));
		set_grandpa_keys(&bob, Ed25519Keyring::Bob);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(bob.clone()), bond * 3));

		// Rotate twice so Bob moves Pending -> Queued -> Sitting, and finalize
		// GRANDPA on the rotation block to apply the zero-delay scheduled change.
		rotate_to_next_session_with_finality();
		rotate_to_next_session_with_finality();

		let authorities = Grandpa::grandpa_authorities();
		let alice_key = GrandpaId::from(Ed25519Keyring::Alice.public());
		let bob_key = GrandpaId::from(Ed25519Keyring::Bob.public());
		let unit_weight = min_weight();
		assert_eq!(authorities.len(), 2);
		assert!(authorities.contains(&(alice_key, unit_weight)));
		assert!(authorities.contains(&(bob_key, unit_weight * 3)));
		assert_eq!(Grandpa::current_set_id(), 1);
		assert_eq!(
			pallet_grandpa::SetIdSession::<Runtime>::get(1),
			Some(Session::current_index()),
		);
		assert_eq!(
			pallet_validator::GrandpaAuthoritySets::<Runtime>::get(1)
				.expect("set 1 recorded")
				.total_weight,
			unit_weight * 4,
		);
	});
}

#[test]
fn weighted_grandpa_pauses_standard_changes_during_stall_and_clamps_forced_change() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let alice_key = GrandpaId::from(Ed25519Keyring::Alice.public());
		let bob_key = GrandpaId::from(Ed25519Keyring::Bob.public());
		let period = numen_runtime::configs::SessionPeriod::get();
		let bond = min_bond();
		let anchored_block: BlockNumber = 5;

		Balances::set_balance(&alice, bond * 10);
		Balances::set_balance(&bob, bond * 10);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(alice.clone()), bond));
		pallet_validator::AnchoredFinality::<Runtime>::put(pallet_validator::AnchoredFinalityState {
			block_number: anchored_block,
			block_hash: H256::repeat_byte(0x05),
			set_id: 0,
			round: 0,
		});

		assert_noop!(
			Grandpa::note_stalled(RuntimeOrigin::signed(alice.clone()), period, anchored_block - 1),
			sp_runtime::DispatchError::BadOrigin,
		);
		assert!(pallet_grandpa::Stalled::<Runtime>::get().is_none());

		// Two unfinalized standard changes raise CurrentSetId 0 -> 1 (@ period) -> 2 (@ 2*period).
		System::set_block_number(period);
		WeightedGrandpaSessionHandler::on_new_session(
			true,
			vec![(&alice, alice_key.clone()), (&bob, bob_key.clone())].into_iter(),
			Vec::new().into_iter(),
		);
		Grandpa::on_finalize(period);
		assert_eq!(pallet_grandpa::CurrentSetId::<Runtime>::get(), 1);

		System::set_block_number(period * 2);
		WeightedGrandpaSessionHandler::on_new_session(
			true,
			vec![(&alice, alice_key.clone())].into_iter(),
			Vec::new().into_iter(),
		);
		Grandpa::on_finalize(period * 2);
		assert_eq!(pallet_grandpa::CurrentSetId::<Runtime>::get(), 2);

		// Once stalled without `Grandpa::Stalled`, standard changes are paused.
		pallet_validator::StalledSessions::<Runtime>::put(1);
		System::set_block_number(period * 3);
		WeightedGrandpaSessionHandler::on_new_session(
			true,
			vec![(&alice, alice_key.clone()), (&bob, bob_key)].into_iter(),
			Vec::new().into_iter(),
		);
		assert!(!pallet_grandpa::PendingChange::<Runtime>::exists());
		assert_eq!(pallet_grandpa::CurrentSetId::<Runtime>::get(), 2);

		// Delay at `period` clamps down to `period - 1`, and median below anchored clamps up.
		assert_ok!(Grandpa::note_stalled(
			RuntimeOrigin::root(),
			period,
			anchored_block - 1,
		));
		System::set_block_number(period * 4);
		WeightedGrandpaSessionHandler::on_new_session(
			true,
			vec![(&alice, alice_key)].into_iter(),
			Vec::new().into_iter(),
		);
		let pending =
			pallet_grandpa::PendingChange::<Runtime>::get().expect("forced change scheduled");
		assert_eq!(pending.delay, period - 1);
		assert_eq!(pending.forced, Some(anchored_block));
		assert!(pallet_grandpa::Stalled::<Runtime>::get().is_none());
		assert_eq!(pallet_grandpa::CurrentSetId::<Runtime>::get(), 1);
		assert!(!pallet_grandpa::SetIdSession::<Runtime>::contains_key(2));
		assert_eq!(
			pallet_grandpa::SetIdSession::<Runtime>::get(1),
			Some(Session::current_index()),
		);
		#[cfg(feature = "try-runtime")]
		assert_ok!(pallet_grandpa::Pallet::<Runtime>::do_try_state());
	});
}

#[test]
fn forced_change_clamps_upper_median_and_preserves_in_range_delay() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let alice_key = GrandpaId::from(Ed25519Keyring::Alice.public());
		let period = session_period();
		let bond = min_bond();

		Balances::set_balance(&alice, bond * 4);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(alice.clone()), bond));
		pallet_validator::AnchoredFinality::<Runtime>::put(pallet_validator::AnchoredFinalityState {
			block_number: 5,
			block_hash: H256::repeat_byte(0x05),
			set_id: 0,
			round: 0,
		});

		// `median == now` clamps down to `now - 1`; `delay == period - 1` stays unclamped.
		let first_now = period * 2;
		assert_ok!(Grandpa::note_stalled(RuntimeOrigin::root(), period - 1, first_now));
		System::set_block_number(first_now);
		WeightedGrandpaSessionHandler::on_new_session(
			true,
			core::iter::once((&alice, alice_key.clone())),
			core::iter::once((&alice, alice_key.clone())),
		);
		let pending_1 =
			pallet_grandpa::PendingChange::<Runtime>::get().expect("first forced change scheduled");
		assert_eq!(pending_1.delay, period - 1);
		assert_eq!(pending_1.forced, Some(first_now - 1));
		assert!(pallet_grandpa::Stalled::<Runtime>::get().is_none());

		let enact_1 = first_now + period - 1;
		System::set_block_number(enact_1);
		Grandpa::on_finalize(enact_1);
		assert!(!pallet_grandpa::PendingChange::<Runtime>::exists());

		// `delay == period - 2` stays below `period - 1`, and `median == now - 1` stays unclamped.
		// Schedule at `period * 4` to clear `pallet-grandpa`'s `2 * delay` `NextForced` cooldown.
		let second_now = period * 4;
		assert_ok!(Grandpa::note_stalled(RuntimeOrigin::root(), period - 2, second_now - 1));
		System::set_block_number(second_now);
		WeightedGrandpaSessionHandler::on_new_session(
			true,
			core::iter::once((&alice, alice_key.clone())),
			core::iter::once((&alice, alice_key)),
		);
		let pending_2 =
			pallet_grandpa::PendingChange::<Runtime>::get().expect("second forced change scheduled");
		assert_eq!(pending_2.delay, period - 2);
		assert_eq!(pending_2.forced, Some(second_now - 1));
		assert!(pallet_grandpa::Stalled::<Runtime>::get().is_none());
		#[cfg(feature = "try-runtime")]
		assert_ok!(pallet_grandpa::Pallet::<Runtime>::do_try_state());
	});
}

#[test]
fn paused_and_rolled_back_grandpa_sets_preserve_set_proofs_and_purge_discarded_sessions() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let reporter = Sr25519Keyring::Eve.to_account_id();
		let bond = min_bond();

		Balances::set_balance(&alice, bond * 10);
		Balances::set_balance(&bob, bond * 10);
		Balances::set_balance(&reporter, bond);
		grant_qualified_identity(&bob);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(alice.clone()), bond));

		// Perform two unanchored standard GRANDPA rotations (`CurrentSetId` 0 -> 1 -> 2)
		// while `AnchoredFinality.set_id == 0` so forced rollback discards set 2.
		set_grandpa_keys(&alice, Ed25519Keyring::Dave);
		rotate_to_next_session_with_finality();
		rotate_to_next_session_with_finality();
		assert_eq!(Grandpa::current_set_id(), 1);

		set_grandpa_keys(&alice, Ed25519Keyring::Charlie);
		rotate_to_next_session_with_finality();
		rotate_to_next_session_with_finality();

		let paused_set_id = Grandpa::current_set_id();
		assert_eq!(paused_set_id, 2);
		let paused_set_session = pallet_grandpa::SetIdSession::<Runtime>::get(paused_set_id).unwrap();
		let charlie_key = GrandpaId::from(Ed25519Keyring::Charlie.public());

		set_grandpa_keys(&alice, Ed25519Keyring::Ferdie);
		set_grandpa_keys(&bob, Ed25519Keyring::Bob);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(bob.clone()), bond));

		rotate_to_next_session();
		assert_eq!(pallet_validator::StalledSessions::<Runtime>::get(), 1);
		rotate_to_next_session();
		assert_eq!(Grandpa::current_set_id(), paused_set_id);
		assert_eq!(
			pallet_validator::GrandpaAuthoritySets::<Runtime>::get(paused_set_id)
				.unwrap()
				.session_index,
			paused_set_session,
		);
		assert_eq!(
			pallet_grandpa::SetIdSession::<Runtime>::get(paused_set_id),
			Some(Session::current_index()),
		);

		let proof_for_paused_set =
			GrandpaSetEquivocationSystem::prove_for_set(paused_set_id, &charlie_key)
				.expect("live paused set key generates proof");
		assert_eq!(proof_for_paused_set.session, paused_set_session);
		assert!(GrandpaSetEquivocationSystem::prove_for_set(
			paused_set_id,
			&GrandpaId::from(Ed25519Keyring::Bob.public()),
		)
		.is_none());

		System::reset_events();
		let treasury_before = Balances::free_balance(TreasuryAccount::get());
		let escrow_before = pallet_validator::TotalBondedEscrow::<Runtime>::get();
		let eq_paused = build_prevote_equivocation_proof(
			paused_set_id,
			3,
			Ed25519Keyring::Charlie,
			System::block_number(),
		);
		assert_ok!(Grandpa::report_equivocation(
			RuntimeOrigin::signed(reporter.clone()),
			Box::new(eq_paused),
			proof_for_paused_set,
		));
		assert_eq!(Balances::free_balance(TreasuryAccount::get()), treasury_before + bond);
		assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), escrow_before - bond);
		let alice_bond = ValidatorBonds::<Runtime>::get(&alice).expect("sitting kicked bond kept");
		assert_eq!((alice_bond.amount, alice_bond.status), (0, ValidatorStatus::Kicked));
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::EquivocationReported { who: alice.clone() },
		));
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::ValidatorSlashed {
				who: alice.clone(),
				amount: bond,
				reason: pallet_validator::KickReason::Equivocation,
			},
		));
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::ValidatorKicked {
				who: alice,
				reason: pallet_validator::KickReason::Equivocation,
			},
		));

		pallet_validator::AnchoredFinality::<Runtime>::put(pallet_validator::AnchoredFinalityState {
			block_number: 5,
			block_hash: H256::repeat_byte(0x05),
			set_id: 0,
			round: 0,
		});
		assert_ok!(Grandpa::note_stalled(RuntimeOrigin::root(), 0, 5));
		rotate_to_next_session();
		Grandpa::on_finalize(System::block_number());

		assert!(pallet_grandpa::Stalled::<Runtime>::get().is_none());
		assert_eq!(Grandpa::current_set_id(), 1);
		assert!(pallet_grandpa::SetIdSession::<Runtime>::get(2).is_none());
		assert_eq!(
			pallet_grandpa::SetIdSession::<Runtime>::get(1),
			Some(Session::current_index()),
		);
		assert!(pallet_validator::GrandpaAuthoritySets::<Runtime>::get(2).is_none());
		assert!(pallet_validator::GrandpaAuthoritySets::<Runtime>::contains_key(0));
		assert!(pallet_validator::GrandpaAuthoritySets::<Runtime>::contains_key(1));

		System::reset_events();
		let treasury_before_bob = Balances::free_balance(TreasuryAccount::get());
		let escrow_before_bob = pallet_validator::TotalBondedEscrow::<Runtime>::get();
		let bob_key = GrandpaId::from(Ed25519Keyring::Bob.public());
		let bob_forced_proof = GrandpaSetEquivocationSystem::prove_for_set(1, &bob_key)
			.expect("new forced set 1 proves Bob");
		let eq_forced = build_prevote_equivocation_proof(
			1,
			5,
			Ed25519Keyring::Bob,
			System::block_number(),
		);
		assert_ok!(Grandpa::report_equivocation(
			RuntimeOrigin::signed(reporter),
			Box::new(eq_forced),
			bob_forced_proof,
		));
		assert_eq!(Balances::free_balance(TreasuryAccount::get()), treasury_before_bob + bond);
		assert_eq!(
			pallet_validator::TotalBondedEscrow::<Runtime>::get(),
			escrow_before_bob - bond,
		);
		let bob_bond = ValidatorBonds::<Runtime>::get(&bob).expect("sitting kicked bond kept");
		assert_eq!((bob_bond.amount, bob_bond.status), (0, ValidatorStatus::Kicked));
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::EquivocationReported { who: bob.clone() },
		));
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::ValidatorSlashed {
				who: bob.clone(),
				amount: bond,
				reason: pallet_validator::KickReason::Equivocation,
			},
		));
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::ValidatorKicked {
				who: bob,
				reason: pallet_validator::KickReason::Equivocation,
			},
		));
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
		#[cfg(feature = "try-runtime")]
		assert_ok!(pallet_grandpa::Pallet::<Runtime>::do_try_state());
	});
}

#[test]
fn same_grandpa_key_account_swap_across_stall_rotates_authority_set_and_slashes_new_owner() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let reporter = Sr25519Keyring::Eve.to_account_id();
		let bond = min_bond();

		Balances::set_balance(&alice, bond * 5);
		Balances::set_balance(&bob, bond * 5);
		Balances::set_balance(&reporter, bond);
		grant_qualified_identity(&bob);

		assert_ok!(Validator::lock(RuntimeOrigin::signed(alice.clone()), bond));
		set_grandpa_keys(&alice, Ed25519Keyring::Dave);
		rotate_to_next_session_with_finality();
		rotate_to_next_session_with_finality();

		let set_alice = Grandpa::current_set_id();
		let shared_key = GrandpaId::from(Ed25519Keyring::Dave.public());
		assert_eq!(
			pallet_validator::GrandpaAuthoritySets::<Runtime>::get(set_alice)
				.unwrap()
				.members[0]
				.owner,
			Some(alice.clone()),
		);

		// Stall freezes GRANDPA set while Alice purges keys + exits and Bob takes over the exact
		// same `Dave` GRANDPA public key with identical bond weight.
		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(alice.clone())));
		assert_ok!(Session::purge_keys(RuntimeOrigin::signed(alice.clone())));
		set_grandpa_keys(&bob, Ed25519Keyring::Dave);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(bob.clone()), bond));

		rotate_to_next_session();
		Grandpa::on_finalize(System::block_number());
		assert_eq!(pallet_validator::StalledSessions::<Runtime>::get(), 1);
		rotate_to_next_session();
		Grandpa::on_finalize(System::block_number());
		assert_eq!(Grandpa::current_set_id(), set_alice);
		assert_eq!(pallet_session::Validators::<Runtime>::get(), vec![bob.clone()]);

		// Finality resumes (`StalledSessions` clears); next rotation must schedule a new GRANDPA set
		// recording `bob` as the owner even though `(authority_id, weight)` did not change.
		rotate_to_next_session_with_finality();
		let set_bob = Grandpa::current_set_id();
		assert_eq!(set_bob, set_alice + 1);
		assert_eq!(
			pallet_validator::GrandpaAuthoritySets::<Runtime>::get(set_bob)
				.unwrap()
				.members[0]
				.owner,
			Some(bob.clone()),
		);

		System::reset_events();
		let treasury_before = Balances::free_balance(TreasuryAccount::get());
		let escrow_before = pallet_validator::TotalBondedEscrow::<Runtime>::get();
		let alice_bond_before = ValidatorBonds::<Runtime>::get(&alice).expect("alice unbonding");
		let bob_proof = GrandpaSetEquivocationSystem::prove_for_set(set_bob, &shared_key)
			.expect("new set proves Bob for shared GrandpaId");
		let eq_bob = build_prevote_equivocation_proof(
			set_bob,
			4,
			Ed25519Keyring::Dave,
			System::block_number(),
		);
		assert_ok!(Grandpa::report_equivocation(
			RuntimeOrigin::signed(reporter),
			Box::new(eq_bob),
			bob_proof,
		));
		assert_eq!(Balances::free_balance(TreasuryAccount::get()), treasury_before + bond);
		assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), escrow_before - bond);
		let bob_bond = ValidatorBonds::<Runtime>::get(&bob).expect("sitting kicked bond kept");
		assert_eq!((bob_bond.amount, bob_bond.status), (0, ValidatorStatus::Kicked));
		assert_eq!(ValidatorBonds::<Runtime>::get(&alice), Some(alice_bond_before));
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::EquivocationReported { who: bob.clone() },
		));
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::ValidatorSlashed {
				who: bob.clone(),
				amount: bond,
				reason: pallet_validator::KickReason::Equivocation,
			},
		));
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::ValidatorKicked {
				who: bob,
				reason: pallet_validator::KickReason::Equivocation,
			},
		));
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}

fn apply_offset_anchor(parent: H256, set_id: u64, round: u64, commit: Commit<Header>) -> Header {
	let payload = pallet_validator::ValidatorInherentPayload::AnchorCommit {
		set_id,
		round,
		commit: commit.into(),
		votes_ancestries: Vec::new(),
	};
	produce_block_with_inherents(parent, None, Some(payload), vec![])
}

fn anchor_deferred_subset() -> Header {
	let (_, _, _, _, _, _, period) = setup_unsettled_offset_forced_window();
	let target = period * 2 + 1;
	let hash = System::block_hash(target);
	assert_ne!(hash, H256::zero());
	let commit = sign_test_commit(1, 99, target, hash, &[Ed25519Keyring::Alice]);
	apply_offset_anchor(System::block_hash(period * 4), 1, 99, commit)
}

#[test]
fn forced_window_rejects_the_superseded_standard_authority() {
	use numen_runtime::apis::runtime_decl_for_validator_quality_api::ValidatorQualityApiV1;

	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let (_, _, _, _, _, _, period) = setup_unsettled_offset_forced_window();
		let alice_key = GrandpaId::from(Ed25519Keyring::Alice.public());
		let bob_key = GrandpaId::from(Ed25519Keyring::Bob.public());
		let unit_w = min_weight();

		let stale_target = period * 2 + 1;
		let stale_hash = System::block_hash(stale_target);
		assert_eq!(
			<Runtime as ValidatorQualityApiV1<numen_runtime::Block>>::grandpa_set_authorities(
				1,
				stale_target,
			),
			vec![vec![
				(alice_key.clone(), unit_w * 3),
				(bob_key.clone(), unit_w)
			]],
		);

		let discarded_std_commit = sign_test_commit(
			1,
			99,
			stale_target,
			stale_hash,
			&[Ed25519Keyring::Alice, Ed25519Keyring::Dave],
		);
		let anchored_before_reject = pallet_validator::AnchoredFinality::<Runtime>::get();
		assert_noop!(
			Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				1,
				99,
				discarded_std_commit.into(),
				BoundedVec::default(),
			),
			pallet_validator::Error::<Runtime>::UnknownAuthority,
		);
		assert_eq!(
			pallet_validator::AnchoredFinality::<Runtime>::get(),
			anchored_before_reject
		);
		assert!(Validator::has_unsettled_forced_set());
		assert_eq!(
			pallet_validator::VotedThisSession::<Runtime>::iter_keys().count(),
			0
		);
	});
}

#[test]
fn deferred_subset_advances_only_the_anchored_height() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		anchor_deferred_subset();
		let stale_target = session_period() * 2 + 1;
		assert!(Validator::has_unsettled_forced_set());
		assert_eq!(Grandpa::current_set_id(), 1);
		let anchored_after_subset = pallet_validator::AnchoredFinality::<Runtime>::get();
		assert_eq!(anchored_after_subset.block_number, stale_target);
		assert_eq!(anchored_after_subset.set_id, 0);
		assert_eq!(anchored_after_subset.round, 2);
		assert_eq!(
			anchored_after_subset.block_hash,
			System::block_hash(stale_target)
		);
		assert!(
			!pallet_validator::CurrentSessionSnapshot::<Runtime>::get()
				.unwrap()
				.finality_advanced
		);
		assert_eq!(
			pallet_validator::VotedThisSession::<Runtime>::iter_keys().count(),
			0
		);
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::FinalityAnchored {
				set_id: 1,
				round: 99,
				target_number: stale_target,
				target_hash: System::block_hash(stale_target),
				voter_count: 1,
			},
		));
	});
}

fn settle_offset_window() -> Header {
	let header = anchor_deferred_subset();
	let commit = sign_test_commit(
		2,
		1,
		*header.number(),
		header.hash(),
		&[Ed25519Keyring::Alice, Ed25519Keyring::Bob],
	);
	apply_offset_anchor(header.hash(), 2, 1, commit);
	header
}

#[test]
fn offset_settlement_restores_the_superseded_set_and_credits_live_voters() {
	use numen_runtime::apis::runtime_decl_for_validator_quality_api::ValidatorQualityApiV1;
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let target = settle_offset_window();
		let forced_target = session_period() * 4 + 1;
		assert_eq!(*target.number(), forced_target);
		let alice_key = GrandpaId::from(Ed25519Keyring::Alice.public());
		let bob_key = GrandpaId::from(Ed25519Keyring::Bob.public());
		let unit_w = min_weight();
		assert!(!Validator::has_unsettled_forced_set());
		assert_eq!(pallet_validator::StalledSessions::<Runtime>::get(), 0);
		assert_eq!(Grandpa::current_set_id(), 2);
		let restored_std1 =
			pallet_validator::GrandpaAuthoritySets::<Runtime>::get(1).expect("restored set 1");
		assert!(!restored_std1.is_forced);
		assert_eq!(restored_std1.session_index, 2);
		let settled_forced2 = pallet_validator::GrandpaAuthoritySets::<Runtime>::get(2)
			.expect("settled forced set 2");
		assert!(settled_forced2.is_forced);
		assert_eq!(settled_forced2.session_index, 3);
		assert_eq!(pallet_grandpa::SetIdSession::<Runtime>::get(1), Some(2));
		assert_eq!(pallet_grandpa::SetIdSession::<Runtime>::get(2), Some(4));
		let anchored_after_settle = pallet_validator::AnchoredFinality::<Runtime>::get();
		assert_eq!(anchored_after_settle.set_id, 2);
		assert_eq!(anchored_after_settle.round, 1);
		assert_eq!(anchored_after_settle.block_number, forced_target);
		assert_eq!(
			<Runtime as ValidatorQualityApiV1<numen_runtime::Block>>::grandpa_set_authorities(
				2,
				forced_target,
			),
			vec![vec![(alice_key, unit_w * 3), (bob_key, unit_w)]],
		);
		assert_eq!(anchored_after_settle.block_hash, target.hash());
		assert!(
			pallet_validator::CurrentSessionSnapshot::<Runtime>::get()
				.unwrap()
				.finality_advanced
		);
		assert!(
			pallet_validator::SupersededGrandpaSets::<Runtime>::iter_keys()
				.next()
				.is_none()
		);
		assert!(
			pallet_validator::DiscardedGrandpaSets::<Runtime>::iter_keys()
				.next()
				.is_none()
		);
		assert_eq!(
			pallet_validator::VotedThisSession::<Runtime>::iter_keys().count(),
			2
		);
		for who in [Sr25519Keyring::Alice, Sr25519Keyring::Bob] {
			assert!(pallet_validator::VotedThisSession::<Runtime>::contains_key(
				who.to_account_id()
			));
		}
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::FinalityAnchored {
				set_id: 2,
				round: 1,
				target_number: forced_target,
				target_hash: target.hash(),
				voter_count: 2,
			},
		));
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn settled_forced_change_permits_the_next_standard_rotation() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		settle_offset_window();
		assert!(
			pallet_validator::CurrentSessionSnapshot::<Runtime>::get()
				.unwrap()
				.finality_advanced
		);
		rotate_to_next_session();
		Grandpa::on_finalize(System::block_number());
		assert_eq!(pallet_validator::StalledSessions::<Runtime>::get(), 0);
		assert_eq!(Session::current_index(), 5);
		assert_eq!(Grandpa::current_set_id(), 3);
		assert_eq!(pallet_grandpa::SetIdSession::<Runtime>::get(3), Some(5));
		let header = produce_block_with_inherents(
			System::block_hash(System::block_number()),
			None,
			None,
			vec![],
		);
		let std_target = *header.number();
		let std_hash = header.hash();
		let std_commit = sign_test_commit(
			3,
			1,
			std_target,
			std_hash,
			&[
				Ed25519Keyring::Alice,
				Ed25519Keyring::Bob,
				Ed25519Keyring::Charlie,
			],
		);
		apply_offset_anchor(std_hash, 3, 1, std_commit);
		assert_eq!(
			pallet_validator::AnchoredFinality::<Runtime>::get().set_id,
			3
		);
		assert_eq!(
			pallet_validator::AnchoredFinality::<Runtime>::get().block_number,
			std_target
		);
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::FinalityAnchored {
				set_id: 3,
				round: 1,
				target_number: std_target,
				target_hash: std_hash,
				voter_count: 3,
			},
		));
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
		#[cfg(feature = "try-runtime")]
		assert_ok!(pallet_grandpa::Pallet::<Runtime>::do_try_state());
	});
}

#[test]
fn settled_offset_forced_change_restores_superseded_set_for_equivocation() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let (_, _, _, dave, _, bond, period) = setup_unsettled_offset_forced_window();
		let dave_key = GrandpaId::from(Ed25519Keyring::Dave.public());

		let forced_target = period * 4;
		let forced_hash = H256::repeat_byte(0x40);
		frame_system::BlockHash::<Runtime>::insert(forced_target, forced_hash);
		let forced_commit = sign_test_commit(
			2,
			1,
			forced_target,
			forced_hash,
			&[Ed25519Keyring::Alice, Ed25519Keyring::Bob],
		);
		let forced_xt: UncheckedExtrinsic = sp_runtime::generic::UncheckedExtrinsic::new_bare(
			RuntimeCall::Validator(pallet_validator::Call::anchor_grandpa_commit {
				set_id: 2,
				round: 1,
				commit: forced_commit.into(),
				votes_ancestries: BoundedVec::default(),
			}),
		)
		.into();
		assert!(apply_block_with_bare_extrinsic(forced_xt).unwrap().is_ok());
		assert!(!Validator::has_unsettled_forced_set());

		let dave_proof = GrandpaSetEquivocationSystem::prove_for_set(1, &dave_key)
			.expect("restored standard set 1 proves Dave");
		assert_eq!(dave_proof.session, 2);
		let eq_dave = build_prevote_equivocation_proof(1, 2, Ed25519Keyring::Dave, period * 2 + 5);
		let uxt: UncheckedExtrinsic = sp_runtime::generic::UncheckedExtrinsic::new_bare(
			RuntimeCall::Grandpa(pallet_grandpa::Call::report_equivocation_unsigned {
				equivocation_proof: Box::new(eq_dave),
				key_owner_proof: dave_proof.clone(),
			}),
		)
		.into();
		assert!(validate_tx(
			TransactionSource::Local,
			uxt.clone(),
			System::block_hash(System::block_number()),
		)
		.is_ok());

		let treasury_before = Balances::free_balance(TreasuryAccount::get());
		let escrow_before = pallet_validator::TotalBondedEscrow::<Runtime>::get();
		assert!(apply_block_with_bare_extrinsic(uxt).unwrap().is_ok());
		assert_eq!(Balances::free_balance(TreasuryAccount::get()), treasury_before + bond);
		assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), escrow_before - bond);
		assert!(ValidatorBonds::<Runtime>::get(&dave).is_none());
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::EquivocationReported { who: dave.clone() },
		));
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::ValidatorSlashed {
				who: dave.clone(),
				amount: bond,
				reason: pallet_validator::KickReason::Equivocation,
			},
		));
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::ValidatorKicked {
				who: dave,
				reason: pallet_validator::KickReason::Equivocation,
			},
		));

		let eq_dave_dup =
			build_prevote_equivocation_proof(1, 3, Ed25519Keyring::Dave, period * 2 + 5);
		let dup_xt: UncheckedExtrinsic = sp_runtime::generic::UncheckedExtrinsic::new_bare(
			RuntimeCall::Grandpa(pallet_grandpa::Call::report_equivocation_unsigned {
				equivocation_proof: Box::new(eq_dave_dup),
				key_owner_proof: dave_proof,
			}),
		)
		.into();
		assert_eq!(
			validate_tx(
				TransactionSource::Local,
				dup_xt.clone(),
				System::block_hash(System::block_number()),
			),
			Err(InvalidTransaction::Stale.into()),
		);
		assert_eq!(
			apply_block_with_bare_extrinsic(dup_xt),
			Err(InvalidTransaction::Stale.into()),
		);
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
		#[cfg(feature = "try-runtime")]
		assert_ok!(pallet_grandpa::Pallet::<Runtime>::do_try_state());
	});
}

#[test]
fn root_force_slash_and_kick_succeeds_after_anchored_commit_resets_stalled_sessions() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let bond = min_bond();

		Balances::set_balance(&alice, bond * 4);
		Balances::set_balance(&bob, bond * 5);
		grant_qualified_identity(&bob);

		assert_ok!(Validator::lock(RuntimeOrigin::signed(alice.clone()), bond));
		set_grandpa_keys(&bob, Ed25519Keyring::Bob);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(bob.clone()), bond * 2));
		rotate_to_next_session_with_finality();
		rotate_to_next_session_with_finality();

		rotate_to_next_session();
		Grandpa::on_finalize(System::block_number());
		assert_eq!(pallet_validator::StalledSessions::<Runtime>::get(), 1);

		let target_block = System::block_number();
		let target_hash = H256::repeat_byte(0x6C);
		frame_system::BlockHash::<Runtime>::insert(target_block, target_hash);
		let set_id = Grandpa::current_set_id();
		let recovery_commit = sign_test_commit(
			set_id,
			1,
			target_block,
			target_hash,
			&[Ed25519Keyring::Alice, Ed25519Keyring::Bob],
		);
		let commit_xt: UncheckedExtrinsic = sp_runtime::generic::UncheckedExtrinsic::new_bare(
			RuntimeCall::Validator(pallet_validator::Call::anchor_grandpa_commit {
				set_id,
				round: 1,
				commit: recovery_commit.into(),
				votes_ancestries: BoundedVec::default(),
			}),
		)
		.into();
		assert!(apply_block_with_bare_extrinsic(commit_xt).unwrap().is_ok());
		assert_eq!(pallet_validator::StalledSessions::<Runtime>::get(), 0);
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::FinalityAnchored {
				set_id,
				round: 1,
				target_number: target_block,
				target_hash,
				voter_count: 2,
			},
		));

		let treasury_before = Balances::free_balance(TreasuryAccount::get());
		let escrow_before = pallet_validator::TotalBondedEscrow::<Runtime>::get();
		let offenders = BoundedVec::try_from(vec![bob.clone()]).expect("single offender fits");
		assert_noop!(
			Validator::force_slash_and_kick(RuntimeOrigin::signed(alice), offenders.clone()),
			sp_runtime::DispatchError::BadOrigin,
		);
		assert_eq!(
			ValidatorBonds::<Runtime>::get(&bob).unwrap().status,
			ValidatorStatus::Active,
		);
		assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), escrow_before);
		assert_eq!(Balances::free_balance(TreasuryAccount::get()), treasury_before);

		// Sync Treasury::Deactivated before measuring active issuance conservation.
		let _ = Treasury::on_initialize(System::block_number());
		let active_before = <Balances as Inspect<AccountId>>::active_issuance();
		assert_eq!(pallet_treasury::Deactivated::<Runtime>::get(), Treasury::pot());

		System::reset_events();
		assert_ok!(Validator::force_slash_and_kick(RuntimeOrigin::root(), offenders));

		assert_eq!(
			Balances::free_balance(TreasuryAccount::get()),
			treasury_before + bond * 2,
		);
		assert_eq!(
			pallet_validator::TotalBondedEscrow::<Runtime>::get(),
			escrow_before - bond * 2,
		);
		assert_eq!(
			Balances::free_balance(ValidatorBondEscrowAccount::get()),
			pallet_validator::TotalBondedEscrow::<Runtime>::get(),
		);
		assert_eq!(pallet_treasury::Deactivated::<Runtime>::get(), Treasury::pot());
		assert_eq!(<Balances as Inspect<AccountId>>::active_issuance(), active_before);
		let bob_bond = ValidatorBonds::<Runtime>::get(&bob).expect("sitting slashed bond retained");
		assert_eq!((bob_bond.amount, bob_bond.status), (0, ValidatorStatus::Kicked));
		let cooldown: BlockNumber =
			<Runtime as pallet_validator::Config>::RejoinCooldownPeriod::get();
		assert_eq!(
			pallet_validator::RejoinCooldown::<Runtime>::get(&bob),
			Some(System::block_number() + cooldown),
		);
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::ValidatorSlashed {
				who: bob.clone(),
				amount: bond * 2,
				reason: pallet_validator::KickReason::StallSlash,
			},
		));
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::ValidatorKicked {
				who: bob,
				reason: pallet_validator::KickReason::StallSlash,
			},
		));

		let next = System::block_number() + 1;
		System::set_block_number(next);
		let _ = Treasury::on_initialize(next);
		assert_eq!(pallet_treasury::Deactivated::<Runtime>::get(), Treasury::pot());
		assert_eq!(<Balances as Inspect<AccountId>>::active_issuance(), active_before);
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn consecutive_heterogeneous_forced_changes_expose_ordered_authority_set_candidates() {
	use numen_runtime::apis::runtime_decl_for_validator_quality_api::ValidatorQualityApiV1;

	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let charlie = Sr25519Keyring::Charlie.to_account_id();
		let dave = Sr25519Keyring::Dave.to_account_id();
		let alice_key = GrandpaId::from(Ed25519Keyring::Alice.public());
		let bob_key = GrandpaId::from(Ed25519Keyring::Bob.public());
		let charlie_key = GrandpaId::from(Ed25519Keyring::Charlie.public());
		let bond = min_bond();
		let unit_w = min_weight();

		for who in [&alice, &bob, &charlie, &dave] {
			Balances::set_balance(who, bond * 10);
		}
		for (who, kr) in [
			(&bob, Ed25519Keyring::Bob),
			(&charlie, Ed25519Keyring::Charlie),
			(&dave, Ed25519Keyring::Dave),
		] {
			grant_qualified_identity(who);
			set_grandpa_keys(who, kr);
		}
		assert_ok!(Validator::lock(RuntimeOrigin::signed(dave.clone()), bond));

		let h5 = H256::repeat_byte(0x05);
		frame_system::BlockHash::<Runtime>::insert(5, h5);
		pallet_validator::AnchoredFinality::<Runtime>::put(pallet_validator::AnchoredFinalityState {
			block_number: 5,
			block_hash: h5,
			set_id: 0,
			round: 1,
		});

		rotate_to_next_session_with_finality();
		assert_ok!(Validator::lock(RuntimeOrigin::signed(alice), bond * 2));
		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(dave)));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(bob.clone()), bond));

		rotate_to_next_session_with_finality();
		assert_eq!(Grandpa::current_set_id(), 1);

		assert_ok!(Grandpa::note_stalled(RuntimeOrigin::root(), 0, 5));
		rotate_to_next_session();
		Grandpa::on_finalize(System::block_number());
		assert_eq!(Grandpa::current_set_id(), 1);

		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(bob)));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(charlie), bond));
		rotate_to_next_session();
		Grandpa::on_finalize(System::block_number());

		assert_ok!(Grandpa::note_stalled(RuntimeOrigin::root(), 0, 5));
		rotate_to_next_session();
		let enact_2 = System::block_number();
		Grandpa::on_finalize(enact_2);
		assert_eq!(Grandpa::current_set_id(), 2);
		assert!(Validator::has_unsettled_forced_set());

		let forced2_list = vec![(alice_key.clone(), unit_w * 2), (charlie_key, unit_w)];
		let forced1_list = vec![(alice_key, unit_w * 2), (bob_key, unit_w)];

		// Exact `enact_2` boundary retains both candidates and keeps set transition unresolved.
		assert_eq!(
			<Runtime as ValidatorQualityApiV1<numen_runtime::Block>>::grandpa_set_authorities(
				2,
				enact_2,
			),
			vec![forced2_list.clone(), forced1_list],
		);
		assert!(
			!<Runtime as ValidatorQualityApiV1<numen_runtime::Block>>::has_unanchored_set_transition(
				2,
				enact_2,
			)
		);
		// One block past `enact_2` narrows uniquely to `forced2` and resolves the transition.
		assert_eq!(
			<Runtime as ValidatorQualityApiV1<numen_runtime::Block>>::grandpa_set_authorities(
				2,
				enact_2 + 1,
			),
			vec![forced2_list],
		);
		assert!(
			<Runtime as ValidatorQualityApiV1<numen_runtime::Block>>::has_unanchored_set_transition(
				2,
				enact_2 + 1,
			)
		);
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn superseded_grandpa_duty_blocks_rejoining_until_delayed_enactment() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let bob = Sr25519Keyring::Bob.to_account_id();
		let bond = min_bond();
		Balances::set_balance(&bob, bond * 3);
		grant_qualified_identity(&bob);
		set_grandpa_keys(&bob, Ed25519Keyring::Bob);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(bob.clone()), bond));
		for round in 1..=2 {
			anchor_online_session(round, &[Ed25519Keyring::Alice]);
			rotate_to_next_session();
			Grandpa::on_finalize(System::block_number());
		}
		assert_eq!(Grandpa::current_set_id(), 1);
		let bob_key = GrandpaId::from(Ed25519Keyring::Bob.public());
		let on_duty = || Grandpa::grandpa_authorities().iter().any(|(key, _)| key == &bob_key);
		assert!(on_duty());
		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(bob.clone())));
		let cooldown = pallet_validator::RejoinCooldown::<Runtime>::get(&bob).unwrap();
		let wait = (cooldown - System::block_number()) / session_period() + 1;
		for _ in 0..wait.max(2) {
			rotate_to_next_session();
			Grandpa::on_finalize(System::block_number());
		}
		assert!(System::block_number() > cooldown);
		assert!(!Session::validators().contains(&bob));
		assert!(!Session::queued_keys().iter().any(|(who, _)| who == &bob));
		assert!(on_duty());
		assert_eq!(ValidatorBonds::<Runtime>::get(&bob).unwrap().unlock_block, None);

		let median = pallet_validator::AnchoredFinality::<Runtime>::get().block_number;
		assert_ok!(Grandpa::note_stalled(RuntimeOrigin::root(), 1, median));
		rotate_to_next_session();
		let scheduled = System::block_number();
		let enact = scheduled + 1;
		assert!(Validator::has_unsettled_forced_set());
		assert_eq!(Grandpa::current_set_id(), 1);
		let unlock = expected_unlock_block(enact);
		assert_ne!(unlock, expected_unlock_block(scheduled));
		assert_eq!(ValidatorBonds::<Runtime>::get(&bob).unwrap().unlock_block, Some(unlock));
		assert!(pallet_validator::UnbondingAt::<Runtime>::contains_key(unlock, &bob));
		for block in [scheduled, enact] {
			System::set_block_number(block);
			assert!(on_duty());
			assert_noop!(
				Validator::lock(RuntimeOrigin::signed(bob.clone()), 0),
				pallet_validator::Error::<Runtime>::AlreadyValidator
			);
			Grandpa::on_finalize(block);
		}
		assert!(!on_duty());
		System::set_block_number(enact + 1);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(bob.clone()), 0));
		assert_eq!(ValidatorBonds::<Runtime>::get(&bob).unwrap().status, ValidatorStatus::Active);
		assert!(!pallet_validator::UnbondingAt::<Runtime>::contains_key(unlock, &bob));
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}
