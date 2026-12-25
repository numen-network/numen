use crate::*;

#[test]
fn migration_seeds_multi_session_active_set_start_for_earlier_historical_proof() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let reporter = Sr25519Keyring::Eve.to_account_id();
		let bond = min_bond();
		let parent_height = session_period() * 4 + 7;

		Balances::set_balance(&alice, bond * 4);
		Balances::set_balance(&bob, bond * 4);
		Balances::set_balance(&reporter, bond);
		let alice_key = GrandpaId::from(Ed25519Keyring::Alice.public());
		let bob_purged_key = GrandpaId::from(Ed25519Keyring::Bob.public());

		seed_pure_v0_session_and_grandpa(
			4,
			parent_height,
			&[(alice.clone(), alice_key.clone())],
			5,
			&[(4, 1), (5, 4)],
		);
		write_raw_legacy_lock(&bob, bond, ValidatorStatus::ExitRequested);
		pallet_grandpa::Authorities::<Runtime>::put(
			frame_support::WeakBoundedVec::try_from(vec![
				(alice_key.clone(), 1u64),
				(bob_purged_key.clone(), 1u64),
			])
			.unwrap(),
		);

		let entries = vec![
			(alice.clone(), alice_key),
			(bob.clone(), bob_purged_key.clone()),
		];
		let mut previous = entries.clone();
		previous[0].1 = GrandpaId::from(Ed25519Keyring::Dave.public());
		let (root_s1, proof_s1) = build_v0_historical_session_proof(1, &previous, &bob_purged_key);
		let (root_s2, proof_s2) = build_v0_historical_session_proof(2, &entries, &bob_purged_key);
		pallet_session::historical::HistoricalSessions::<Runtime>::insert(1, (root_s1, 2));
		pallet_session::historical::HistoricalSessions::<Runtime>::insert(2, (root_s2, 2));

		System::reset_events();
		let _ = run_v0_migration();

		assert_escrow_accounting_exact(bond);
		let snap = pallet_validator::CurrentSessionSnapshot::<Runtime>::get().expect("snapshot");
		assert_eq!(snap.start_block, expected_aligned_session_start(parent_height));
		let expected_unlock = expected_unlock_block(parent_height);
		assert_unbonding_scheduled(
			&bob,
			bond,
			ValidatorStatus::ExitRequested,
			expected_unlock,
			1,
			expected_unlock,
			true,
		);
		assert_eq!(Balances::free_balance(&bob), bond * 3);

		let set5 = pallet_validator::GrandpaAuthoritySets::<Runtime>::get(5).expect("active set 5");
		assert_eq!(set5.session_index, 2);
		assert_eq!(set5.members[1].owner, None);

		let eq_bob = build_prevote_equivocation_proof(5, 3, Ed25519Keyring::Bob, parent_height);
		assert_noop!(
			Grandpa::report_equivocation(
				RuntimeOrigin::signed(reporter.clone()),
				Box::new(eq_bob.clone()),
				proof_s1,
			),
			pallet_grandpa::Error::<Runtime>::InvalidKeyOwnershipProof,
		);
		assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), bond);
		assert!(ValidatorBonds::<Runtime>::get(&bob).is_some());

		let treasury_before = Balances::free_balance(TreasuryAccount::get());
		assert_ok!(Grandpa::report_equivocation(
			RuntimeOrigin::signed(reporter),
			Box::new(eq_bob),
			proof_s2,
		));
		assert_eq!(Balances::free_balance(TreasuryAccount::get()), treasury_before + bond);
		assert_eq!(pallet_treasury::Deactivated::<Runtime>::get(), Treasury::pot());
		assert_escrow_accounting_exact(0);
		assert!(ValidatorBonds::<Runtime>::get(&bob).is_none());
		assert!(!pallet_validator::UnbondingAt::<Runtime>::contains_key(expected_unlock, &bob));
		assert_eq!(pallet_validator::TotalUnbondingCount::<Runtime>::get(), 0);
		assert_eq!(
			pallet_validator::RejoinCooldown::<Runtime>::get(&bob),
			Some(parent_height + rejoin_cooldown_period()),
		);
	});
}

#[test]
fn v0_to_v1_upgrade_batch_burns_genesis_treasury_and_passes_validator_post_upgrade() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let dave = Sr25519Keyring::Dave.to_account_id();
		let treasury = TreasuryAccount::get();
		let bond = min_bond();
		let period = session_period();

		Balances::set_balance(&alice, bond * 4);
		Balances::set_balance(&dave, bond * 4);
		let treasury_start = TREASURY_GENESIS_BURN + 10_000_000 * UNIT;
		Balances::set_balance(&treasury, treasury_start);
		StorageVersion::new(0).put::<BlockReward>();
		pallet_reward::BurnUntil::<Runtime>::kill();

		let sitting = pallet_session::Validators::<Runtime>::get();
		let _ = seed_legacy_session_and_locks(&sitting);
		write_raw_legacy_lock(&alice, bond, ValidatorStatus::Active);
		write_raw_legacy_lock(&dave, bond, ValidatorStatus::ExitRequested);

		let parent_height = period + 5;
		System::set_block_number(parent_height - 1);
		System::initialize(&parent_height, &H256::repeat_byte(0x52), &Default::default());
		let _ = Treasury::on_initialize(parent_height);
		let parent_header = System::finalize();
		frame_system::LastRuntimeUpgrade::<Runtime>::kill();
		let issuance_before = Balances::total_issuance();

		#[cfg(feature = "try-runtime")]
		{
			let _ = frame_support::storage::with_storage_layer(
				|| -> Result<(), sp_runtime::DispatchError> {
					let weight = Executive::try_runtime_upgrade(
						frame_support::traits::UpgradeCheckSelect::All,
					)
					.expect("try_runtime_upgrade succeeds");
					assert_migration_weight(weight);
					Err(sp_runtime::DispatchError::Other("rollback"))
				},
			);
		}

		let upgrade_header = Header::new(
			parent_height + 1,
			Default::default(),
			Default::default(),
			parent_header.hash(),
			Default::default(),
		);
		let _ = Executive::initialize_block(&upgrade_header);

		assert_eq!(BlockReward::on_chain_storage_version(), StorageVersion::new(1));
		assert_eq!(Validator::on_chain_storage_version(), StorageVersion::new(1));
		assert_eq!(
			pallet_reward::BurnUntil::<Runtime>::get(),
			burn_until_for_parent(parent_height),
		);
		assert_eq!(Balances::free_balance(&treasury), treasury_start - TREASURY_GENESIS_BURN);
		assert_eq!(Balances::total_issuance(), issuance_before - TREASURY_GENESIS_BURN);
		assert_eq!(pallet_treasury::Deactivated::<Runtime>::get(), Treasury::pot());
		assert_escrow_accounting_exact(bond * 2);
		assert_eq!(Balances::free_balance(&alice), bond * 3);
		assert_eq!(Balances::free_balance(&dave), bond * 3);

		let expected_unlock = expected_unlock_block(parent_height);
		assert_unbonding_scheduled(
			&dave,
			bond,
			ValidatorStatus::ExitRequested,
			expected_unlock,
			1,
			expected_unlock,
			false,
		);
		let snap = pallet_validator::CurrentSessionSnapshot::<Runtime>::get().expect("snapshot");
		assert_eq!(snap.start_block, expected_aligned_session_start(parent_height));
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn migration_ignores_sybil_and_pending_key_hijack_and_slashes_sitting_validator() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let sybil = Sr25519Keyring::Charlie.to_account_id();
		let pending_accomplice = Sr25519Keyring::Dave.to_account_id();
		let reporter = Sr25519Keyring::Eve.to_account_id();
		let bond = min_bond();
		let parent_height = session_period() * 2 + 4;

		let k_a = GrandpaId::from(Ed25519Keyring::Alice.public());
		let k_a2 = GrandpaId::from(Ed25519Keyring::Ferdie.public());
		let k_b = GrandpaId::from(Ed25519Keyring::Bob.public());
		let k_b2 = GrandpaId::from(Ed25519Keyring::Eve.public());

		for who in [&alice, &bob, &pending_accomplice] {
			Balances::set_balance(who, bond * 4);
		}
		Balances::set_balance(&sybil, EXISTENTIAL_DEPOSIT);
		Balances::set_balance(&reporter, bond);

		seed_pure_v0_session_and_grandpa(
			2,
			parent_height,
			&[(alice.clone(), k_a.clone()), (bob.clone(), k_b.clone())],
			1,
			&[(0, 1), (1, 2)],
		);
		pallet_session::KeyOwner::<Runtime>::remove((GRANDPA_KEY_TYPE, k_a.encode()));
		pallet_session::KeyOwner::<Runtime>::remove((GRANDPA_KEY_TYPE, k_b.encode()));
		write_raw_legacy_next_keys(&alice, &k_a2, 0xA1);
		write_raw_legacy_next_keys(&bob, &k_b2, 0xB1);
		write_raw_legacy_next_keys(&sybil, &k_a, 0xC1);
		write_raw_legacy_next_keys(&pending_accomplice, &k_b, 0xD1);
		write_raw_legacy_queued_keys(&[
			(alice.clone(), k_a2, 0xA1),
			(bob.clone(), k_b2, 0xB1),
		]);
		write_raw_legacy_lock(&alice, bond, ValidatorStatus::Active);
		write_raw_legacy_lock(&bob, bond, ValidatorStatus::Active);
		write_raw_legacy_lock(&pending_accomplice, bond, ValidatorStatus::Active);
		pallet_validator::PendingValidators::<Runtime>::put(
			BoundedVec::try_from(vec![pending_accomplice.clone()]).expect("pending fits"),
		);

		let _ = run_v0_migration();

		assert_escrow_accounting_exact(bond * 3);
		let snap = pallet_validator::CurrentSessionSnapshot::<Runtime>::get().expect("snapshot");
		assert_eq!(snap.start_block, expected_aligned_session_start(parent_height));
		let active_set = Validator::active_grandpa_set_id();
		let active_rec =
			pallet_validator::GrandpaAuthoritySets::<Runtime>::get(active_set).expect("active set");
		assert_eq!(active_rec.members[0].authority_id, k_a);
		assert_eq!(active_rec.members[0].owner, Some(alice.clone()));
		assert_eq!(active_rec.members[1].authority_id, k_b);
		assert_eq!(active_rec.members[1].owner, Some(bob));
		assert!(ValidatorBonds::<Runtime>::get(&sybil).is_none());

		let alice_proof = GrandpaSetEquivocationSystem::prove_for_set(active_set, &k_a)
			.expect("positional backfill attributes k_a back to Alice");
		let eq_alice = build_prevote_equivocation_proof(
			active_set,
			3,
			Ed25519Keyring::Alice,
			parent_height,
		);
		let treasury_before = Balances::free_balance(TreasuryAccount::get());
		assert_ok!(Grandpa::report_equivocation(
			RuntimeOrigin::signed(reporter),
			Box::new(eq_alice),
			alice_proof,
		));
		assert_eq!(Balances::free_balance(TreasuryAccount::get()), treasury_before + bond);
		assert_eq!(pallet_treasury::Deactivated::<Runtime>::get(), Treasury::pot());
		assert_escrow_accounting_exact(bond * 2);
		assert_eq!(
			ValidatorBonds::<Runtime>::get(&alice),
			Some(BondInfo {
				amount: 0,
				unlock_block: None,
				status: ValidatorStatus::Kicked,
			}),
		);
		assert_eq!(
			pallet_validator::RejoinCooldown::<Runtime>::get(&alice),
			Some(parent_height + rejoin_cooldown_period()),
		);
		assert_eq!(ValidatorBonds::<Runtime>::get(&pending_accomplice).unwrap().amount, bond);
	});
}

#[test]
fn migration_ignores_exiting_and_queued_key_hijack_and_slashes_sitting_validators() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let exit_accomplice = Sr25519Keyring::Charlie.to_account_id();
		let queued_hijacker = Sr25519Keyring::Dave.to_account_id();
		let reporter = Sr25519Keyring::Eve.to_account_id();
		let bond = min_bond();
		let parent_height = session_period() * 2 + 4;

		let k_a = GrandpaId::from(Ed25519Keyring::Alice.public());
		let k_a2 = GrandpaId::from(Ed25519Keyring::Ferdie.public());
		let k_b = GrandpaId::from(Ed25519Keyring::Bob.public());
		let k_b2 = GrandpaId::from(Ed25519Keyring::Eve.public());

		for who in [&alice, &bob, &queued_hijacker] {
			Balances::set_balance(who, bond * 4);
		}
		Balances::set_balance(&exit_accomplice, bond + 1);
		Balances::set_balance(&reporter, bond);

		seed_pure_v0_session_and_grandpa(
			2,
			parent_height,
			&[(alice.clone(), k_a.clone()), (bob.clone(), k_b.clone())],
			1,
			&[(0, 1), (1, 2)],
		);
		pallet_session::KeyOwner::<Runtime>::remove((GRANDPA_KEY_TYPE, k_a.encode()));
		pallet_session::KeyOwner::<Runtime>::remove((GRANDPA_KEY_TYPE, k_b.encode()));
		write_raw_legacy_next_keys(&alice, &k_a2, 0xA1);
		write_raw_legacy_next_keys(&bob, &k_b2, 0xB1);
		write_raw_legacy_next_keys(&exit_accomplice, &k_a, 0xC1);
		write_raw_legacy_next_keys(&queued_hijacker, &k_b, 0xD1);
		write_raw_legacy_queued_keys(&[
			(alice.clone(), k_a2, 0xA1),
			(bob.clone(), k_b2, 0xB1),
			(queued_hijacker.clone(), k_b.clone(), 0xD1),
		]);
		write_raw_legacy_lock(&alice, bond, ValidatorStatus::Active);
		write_raw_legacy_lock(&bob, bond, ValidatorStatus::Active);
		write_raw_legacy_lock(&queued_hijacker, bond, ValidatorStatus::Active);
		<Balances as LockableCurrency<AccountId>>::set_lock(
			*b"pyconvot",
			&exit_accomplice,
			bond,
			WithdrawReasons::all(),
		);
		write_raw_legacy_lock(&exit_accomplice, bond, ValidatorStatus::ExitRequested);
		pallet_validator::DesiredValidators::<Runtime>::mutate(|list| {
			assert_ok!(list.try_push(queued_hijacker.clone()));
		});

		System::reset_events();
		let _ = run_v0_migration();

		assert_escrow_accounting_exact(bond * 3 + 1);
		let expected_unlock = expected_unlock_block(parent_height);
		assert_unbonding_scheduled(
			&exit_accomplice,
			1,
			ValidatorStatus::ExitRequested,
			expected_unlock,
			1,
			expected_unlock,
			true,
		);
		assert_eq!(Balances::free_balance(&exit_accomplice), bond);

		let active_set = Validator::active_grandpa_set_id();
		let active_rec =
			pallet_validator::GrandpaAuthoritySets::<Runtime>::get(active_set).expect("active set");
		assert_eq!(active_rec.members[0].authority_id, k_a);
		assert_eq!(active_rec.members[0].owner, Some(alice.clone()));
		assert_eq!(active_rec.members[1].authority_id, k_b);
		assert_eq!(active_rec.members[1].owner, Some(bob.clone()));

		let treasury_before = Balances::free_balance(TreasuryAccount::get());
		let alice_proof = GrandpaSetEquivocationSystem::prove_for_set(active_set, &k_a)
			.expect("k_a stays attributed to Alice");
		let eq_alice = build_prevote_equivocation_proof(
			active_set,
			5,
			Ed25519Keyring::Alice,
			parent_height,
		);
		assert_ok!(Grandpa::report_equivocation(
			RuntimeOrigin::signed(reporter.clone()),
			Box::new(eq_alice),
			alice_proof,
		));
		let bob_proof = GrandpaSetEquivocationSystem::prove_for_set(active_set, &k_b)
			.expect("k_b stays attributed to Bob");
		let eq_bob = build_prevote_equivocation_proof(
			active_set,
			6,
			Ed25519Keyring::Bob,
			parent_height,
		);
		assert_ok!(Grandpa::report_equivocation(
			RuntimeOrigin::signed(reporter),
			Box::new(eq_bob),
			bob_proof,
		));
		assert_eq!(
			Balances::free_balance(TreasuryAccount::get()),
			treasury_before + bond * 2,
		);
		assert_eq!(pallet_treasury::Deactivated::<Runtime>::get(), Treasury::pot());
		assert_escrow_accounting_exact(bond + 1);
		assert_eq!(ValidatorBonds::<Runtime>::get(&alice).unwrap().status, ValidatorStatus::Kicked);
		assert_eq!(ValidatorBonds::<Runtime>::get(&bob).unwrap().status, ValidatorStatus::Kicked);
		assert_eq!(ValidatorBonds::<Runtime>::get(&queued_hijacker).unwrap().amount, bond);
		assert_eq!(ValidatorBonds::<Runtime>::get(&exit_accomplice).unwrap().amount, 1);
	});
}

#[test]
fn migration_excludes_min_bonded_exiting_validator_from_key_owner_lookup() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let exit_min_bond_accomplice = Sr25519Keyring::Charlie.to_account_id();
		let reporter = Sr25519Keyring::Eve.to_account_id();
		let bond = min_bond();
		let whale_bond = bond * 10;
		let parent_height = session_period() * 2 + 4;

		let k_a = GrandpaId::from(Ed25519Keyring::Alice.public());
		let k_a2 = GrandpaId::from(Ed25519Keyring::Ferdie.public());

		Balances::set_balance(&alice, whale_bond * 4);
		Balances::set_balance(&exit_min_bond_accomplice, bond * 2);
		Balances::set_balance(&reporter, bond);

		seed_pure_v0_session_and_grandpa(
			2,
			parent_height,
			&[(alice.clone(), k_a.clone())],
			3,
			&[(2, 0), (3, 2)],
		);
		pallet_session::KeyOwner::<Runtime>::remove((GRANDPA_KEY_TYPE, k_a.encode()));
		write_raw_legacy_next_keys(&alice, &k_a2, 0xA1);
		write_raw_legacy_next_keys(&exit_min_bond_accomplice, &k_a, 0xC1);
		write_raw_legacy_queued_keys(&[(alice.clone(), k_a2, 0xA1)]);

		let (root_s1, alice_hist_proof) =
			build_v0_historical_session_proof(1, &[(alice.clone(), k_a.clone())], &k_a);
		equivocation::seed_legacy_predecessor(&alice_hist_proof);
		pallet_session::historical::HistoricalSessions::<Runtime>::insert(1, (root_s1, 1));

		write_raw_legacy_lock(&alice, whale_bond, ValidatorStatus::Active);
		write_raw_legacy_lock(&exit_min_bond_accomplice, bond, ValidatorStatus::ExitRequested);

		System::reset_events();
		let _ = run_v0_migration();

		assert_escrow_accounting_exact(whale_bond + bond);
		let expected_unlock = expected_unlock_block(parent_height);
		assert_unbonding_scheduled(
			&exit_min_bond_accomplice,
			bond,
			ValidatorStatus::ExitRequested,
			expected_unlock,
			1,
			expected_unlock,
			true,
		);
		let snap = pallet_validator::CurrentSessionSnapshot::<Runtime>::get().expect("snapshot");
		assert_eq!(snap.start_block, expected_aligned_session_start(parent_height));

		let set3 = pallet_validator::GrandpaAuthoritySets::<Runtime>::get(3).expect("active set 3");
		assert_eq!(set3.members.len(), 1);
		assert_eq!(set3.members[0].authority_id, k_a);
		assert_eq!(set3.members[0].owner, None);

		let eq_alice =
			build_prevote_equivocation_proof(3, 7, Ed25519Keyring::Alice, parent_height);
		let treasury_before = Balances::free_balance(TreasuryAccount::get());
		assert_ok!(Grandpa::report_equivocation(
			RuntimeOrigin::signed(reporter),
			Box::new(eq_alice),
			alice_hist_proof,
		));
		assert_eq!(
			Balances::free_balance(TreasuryAccount::get()),
			treasury_before + whale_bond,
		);
		assert_eq!(pallet_treasury::Deactivated::<Runtime>::get(), Treasury::pot());
		assert_escrow_accounting_exact(bond);
		assert_eq!(
			ValidatorBonds::<Runtime>::get(&alice),
			Some(BondInfo {
				amount: 0,
				unlock_block: None,
				status: ValidatorStatus::Kicked,
			}),
		);
		assert_eq!(
			ValidatorBonds::<Runtime>::get(&exit_min_bond_accomplice)
				.unwrap()
				.amount,
			bond,
		);
	});
}

#[test]
fn migration_isolates_cross_sitting_key_reuse_and_slashes_historical_owner() {
	for queued_already_rotated in [false, true] {
		preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
			let alice = Sr25519Keyring::Alice.to_account_id();
			let bob = Sr25519Keyring::Bob.to_account_id();
			let reporter = Sr25519Keyring::Eve.to_account_id();
			let bond = min_bond();
			let parent_height = session_period() * 3 + 4;

			let k_a = GrandpaId::from(Ed25519Keyring::Alice.public());
			let k_a2 = GrandpaId::from(Ed25519Keyring::Charlie.public());
			let k_b = GrandpaId::from(Ed25519Keyring::Bob.public());

			Balances::set_balance(&alice, bond * 4);
			Balances::set_balance(&bob, bond * 4);
			Balances::set_balance(&reporter, bond);

			// Set 1 spans sessions 2..=3 with matching historical roots so `live_same_lineage`
			// stays true and the `!ambiguous` gate must block positional backfill on reuse.
			seed_pure_v0_session_and_grandpa(
				3,
				parent_height,
				&[(alice.clone(), k_a.clone()), (bob.clone(), k_b.clone())],
				1,
				&[(0, 1), (1, 3)],
			);
			let (root_s2, alice_hist_proof) = build_v0_historical_session_proof(
				2,
				&[(alice.clone(), k_a.clone()), (bob.clone(), k_b.clone())],
				&k_a,
			);
			equivocation::seed_legacy_predecessor(&alice_hist_proof);
			pallet_session::historical::HistoricalSessions::<Runtime>::insert(2, (root_s2, 2));
			pallet_session::historical::HistoricalSessions::<Runtime>::insert(3, (root_s2, 2));

			pallet_session::KeyOwner::<Runtime>::remove((GRANDPA_KEY_TYPE, k_a.encode()));
			pallet_session::KeyOwner::<Runtime>::remove((GRANDPA_KEY_TYPE, k_b.encode()));
			write_raw_legacy_next_keys(&alice, &k_a2, 0xA2);
			write_raw_legacy_next_keys(&bob, &k_a, 0xB2);
			if queued_already_rotated {
				write_raw_legacy_queued_keys(&[
					(alice.clone(), k_a2.clone(), 0xA2),
					(bob.clone(), k_a.clone(), 0xB2),
				]);
			} else {
				write_raw_legacy_queued_keys(&[
					(alice.clone(), k_a.clone(), 0xA1),
					(bob.clone(), k_b.clone(), 0xB1),
				]);
			}
			write_raw_legacy_lock(&alice, bond, ValidatorStatus::Active);
			write_raw_legacy_lock(&bob, bond, ValidatorStatus::Active);

			let _ = run_v0_migration();

			assert_escrow_accounting_exact(bond * 2);
			let snap = pallet_validator::CurrentSessionSnapshot::<Runtime>::get().expect("snapshot");
			assert_eq!(snap.start_block, expected_aligned_session_start(parent_height));
			assert!(pallet_validator::SessionValidators::<Runtime>::contains_key(&alice));
			assert!(pallet_validator::SessionValidators::<Runtime>::contains_key(&bob));
			assert_eq!(pallet_validator::SessionGrandpaOwner::<Runtime>::iter().count(), 2);

			let active_set = Validator::active_grandpa_set_id();
			assert_eq!(active_set, 1);
			let active_rec = pallet_validator::GrandpaAuthoritySets::<Runtime>::get(active_set)
				.expect("active set");
			let bob_assigned_count = active_rec
				.members
				.iter()
				.filter(|m| m.owner.as_ref() == Some(&bob))
				.count();
			assert!(bob_assigned_count <= 1);
			if queued_already_rotated {
				assert_eq!(active_rec.members[0].owner, None);
				assert_eq!(active_rec.members[1].owner, None);
				assert_eq!(
					pallet_validator::SessionGrandpaOwner::<Runtime>::get(&k_a2),
					Some(alice.clone()),
				);
			} else {
				assert_eq!(active_rec.members[0].owner, Some(alice.clone()));
				assert_eq!(active_rec.members[1].owner, Some(bob.clone()));
				assert_eq!(
					pallet_validator::SessionGrandpaOwner::<Runtime>::get(&k_a),
					Some(alice.clone()),
				);
			}

			let eq_alice = build_prevote_equivocation_proof(
				active_set,
				4,
				Ed25519Keyring::Alice,
				parent_height,
			);
			let treasury_before = Balances::free_balance(TreasuryAccount::get());
			assert_ok!(Grandpa::report_equivocation(
				RuntimeOrigin::signed(reporter),
				Box::new(eq_alice),
				alice_hist_proof,
			));
			assert_eq!(Balances::free_balance(TreasuryAccount::get()), treasury_before + bond);
			assert_eq!(pallet_treasury::Deactivated::<Runtime>::get(), Treasury::pot());
			assert_escrow_accounting_exact(bond);
			assert_eq!(
				ValidatorBonds::<Runtime>::get(&alice),
				Some(BondInfo {
					amount: 0,
					unlock_block: None,
					status: ValidatorStatus::Kicked,
				}),
			);
			assert_eq!(
				pallet_validator::RejoinCooldown::<Runtime>::get(&alice),
				Some(parent_height + rejoin_cooldown_period()),
			);
			assert_eq!(
				ValidatorBonds::<Runtime>::get(&bob),
				Some(BondInfo {
					amount: bond,
					unlock_block: None,
					status: ValidatorStatus::Active,
				}),
			);
		});
	}
}

#[test]
fn migration_with_pending_change_retains_active_sitting_key_before_enactment() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let bond = min_bond();
		let period = session_period();
		let parent_height = period * 2 + 2;

		let k_a = GrandpaId::from(Ed25519Keyring::Alice.public());
		let k_a2 = GrandpaId::from(Ed25519Keyring::Charlie.public());
		let k_b = GrandpaId::from(Ed25519Keyring::Bob.public());

		Balances::set_balance(&alice, bond * 4);
		Balances::set_balance(&bob, bond * 4);

		seed_pure_v0_session_and_grandpa(
			2,
			parent_height,
			&[(alice.clone(), k_a.clone()), (bob.clone(), k_b.clone())],
			2,
			&[(1, 1), (2, 2)],
		);
		pallet_session::KeyOwner::<Runtime>::remove((GRANDPA_KEY_TYPE, k_a.encode()));
		write_raw_legacy_next_keys(&alice, &k_a2, 0xA2);
		write_raw_legacy_queued_keys(&[
			(alice.clone(), k_a.clone(), 0xA1),
			(bob.clone(), k_b.clone(), 0xB1),
		]);
		write_raw_legacy_lock(&alice, bond, ValidatorStatus::Active);
		write_raw_legacy_lock(&bob, bond, ValidatorStatus::Active);

		pallet_grandpa::PendingChange::<Runtime>::put(pallet_grandpa::StoredPendingChange {
			scheduled_at: period * 2,
			delay: 5,
			next_authorities: frame_support::WeakBoundedVec::try_from(vec![
				(k_a2.clone(), 1u64),
				(k_b.clone(), 1u64),
			])
			.expect("pending authorities fit"),
			forced: Some(period),
		});

		let weight = MigrateValidatorEscrowAndRemoveImOnline::on_runtime_upgrade();
		assert_migration_weight(weight);
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());

		assert_escrow_accounting_exact(bond * 2);
		assert_eq!(Balances::free_balance(&alice), bond * 3);
		assert_eq!(Balances::free_balance(&bob), bond * 3);
		let snap = pallet_validator::CurrentSessionSnapshot::<Runtime>::get().expect("snapshot");
		assert_eq!(snap.start_block, expected_aligned_session_start(parent_height));

		let set1 = pallet_validator::GrandpaAuthoritySets::<Runtime>::get(1).expect("active set 1");
		assert_eq!(set1.end_block, Some(period * 2 + 5));
		assert_eq!(set1.members[0].authority_id, k_a);
		assert_eq!(set1.members[0].owner, Some(alice.clone()));
		let set2 =
			pallet_validator::GrandpaAuthoritySets::<Runtime>::get(2).expect("pending set 2");
		assert!(set2.is_forced);
		assert_eq!(set2.effective_block, period);
		assert_eq!(set2.enact_block, period * 2 + 5);
		assert_eq!(pallet_validator::ActiveSetEnactedBlock::<Runtime>::get(), period * 2 + 5);
		assert_eq!(set2.members[0].authority_id, k_a2);
		assert_eq!(set2.members[0].owner, Some(alice.clone()));

		assert_eq!(
			pallet_validator::SessionValidators::<Runtime>::get(&alice)
				.expect("alice snapshot present")
				.grandpa_id,
			k_a,
		);
		assert_eq!(
			pallet_validator::SessionGrandpaOwner::<Runtime>::get(&k_a),
			Some(alice),
		);
		assert!(pallet_validator::SessionGrandpaOwner::<Runtime>::get(&k_a2).is_none());
	});
}

#[test]
fn migration_with_pending_change_blocks_rotated_key_hijack_and_slashes_historical_owner() {
	for third_queued_hijacker in [false, true] {
		preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
			let alice = Sr25519Keyring::Alice.to_account_id();
			let bob = Sr25519Keyring::Bob.to_account_id();
			let dave = Sr25519Keyring::Dave.to_account_id();
			let reporter = Sr25519Keyring::Eve.to_account_id();
			let bond = min_bond();
			let period = session_period();
			let parent_height = period * 3 + 2;

			let k_a = GrandpaId::from(Ed25519Keyring::Alice.public());
			let k_a2 = GrandpaId::from(Ed25519Keyring::Charlie.public());
			let k_b = GrandpaId::from(Ed25519Keyring::Bob.public());
			let k_old = GrandpaId::from(Ed25519Keyring::Ferdie.public());

			for who in [&alice, &bob, &dave] {
				Balances::set_balance(who, bond * 4);
			}
			Balances::set_balance(&reporter, bond);

			seed_pure_v0_session_and_grandpa(
				3,
				parent_height,
				&[(alice.clone(), k_a.clone()), (bob.clone(), k_b.clone())],
				2,
				&[(0, 0), (1, 1), (2, 3)],
			);
			let (root_s2, alice_hist_proof) = build_v0_historical_session_proof(
				2,
				&[(alice.clone(), k_a.clone()), (bob.clone(), k_b.clone())],
				&k_a,
			);
			equivocation::seed_legacy_predecessor(&alice_hist_proof);
			pallet_session::historical::HistoricalSessions::<Runtime>::insert(2, (root_s2, 2));

			pallet_session::KeyOwner::<Runtime>::remove((GRANDPA_KEY_TYPE, k_a.encode()));
			pallet_session::KeyOwner::<Runtime>::remove((GRANDPA_KEY_TYPE, k_b.encode()));
			write_raw_legacy_lock(&alice, bond, ValidatorStatus::Active);
			write_raw_legacy_lock(&bob, bond, ValidatorStatus::Active);

			if third_queued_hijacker {
				write_raw_legacy_next_keys(&alice, &k_a2, 0xA2);
				write_raw_legacy_next_keys(&bob, &k_b, 0xB1);
				write_raw_legacy_next_keys(&dave, &k_a, 0xD1);
				write_raw_legacy_queued_keys(&[
					(alice.clone(), k_a2, 0xA2),
					(bob.clone(), k_b.clone(), 0xB1),
					(dave.clone(), k_a.clone(), 0xD1),
				]);
				write_raw_legacy_lock(&dave, bond, ValidatorStatus::Active);
				pallet_validator::DesiredValidators::<Runtime>::mutate(|list| {
					assert_ok!(list.try_push(dave.clone()));
				});
			} else {
				write_raw_legacy_next_keys(&alice, &k_a2, 0xA2);
				write_raw_legacy_next_keys(&bob, &k_a, 0xB2);
				write_raw_legacy_queued_keys(&[
					(alice.clone(), k_a2, 0xA2),
					(bob.clone(), k_a.clone(), 0xB2),
				]);
			}

			pallet_grandpa::Authorities::<Runtime>::put(
				frame_support::WeakBoundedVec::try_from(vec![(k_old, 1u64)])
					.expect("active authorities fit"),
			);
			pallet_grandpa::PendingChange::<Runtime>::put(pallet_grandpa::StoredPendingChange {
				scheduled_at: period * 3,
				delay: 5,
				next_authorities: frame_support::WeakBoundedVec::try_from(vec![
					(k_a.clone(), 1u64),
					(k_b, 1u64),
				])
				.expect("pending authorities fit"),
				forced: Some(period * 2),
			});

			let weight = MigrateValidatorEscrowAndRemoveImOnline::on_runtime_upgrade();
			assert_migration_weight(weight);
			#[cfg(feature = "try-runtime")]
			assert_ok!(Validator::do_try_state());

			let expected_escrow = if third_queued_hijacker { bond * 3 } else { bond * 2 };
			assert_escrow_accounting_exact(expected_escrow);
			let snap = pallet_validator::CurrentSessionSnapshot::<Runtime>::get().expect("snapshot");
			assert_eq!(snap.start_block, expected_aligned_session_start(parent_height));

			let set2 =
				pallet_validator::GrandpaAuthoritySets::<Runtime>::get(2).expect("pending set 2");
			assert_eq!(set2.session_index, 2);
			assert_eq!(set2.members[0].authority_id, k_a);
			assert_eq!(set2.members[0].owner, None);
			if third_queued_hijacker {
				assert_eq!(set2.members[1].owner, Some(bob.clone()));
			} else {
				assert_eq!(set2.members[1].owner, None);
			}

			let enact_block = period * 3 + 5;
			System::set_block_number(enact_block);
			Grandpa::on_finalize(enact_block);
			assert!(!pallet_grandpa::PendingChange::<Runtime>::exists());

			let eq_alice = build_prevote_equivocation_proof(
				2,
				4,
				Ed25519Keyring::Alice,
				enact_block,
			);
			let treasury_before = Balances::free_balance(TreasuryAccount::get());
			assert_ok!(Grandpa::report_equivocation(
				RuntimeOrigin::signed(reporter),
				Box::new(eq_alice),
				alice_hist_proof,
			));
			assert_eq!(Balances::free_balance(TreasuryAccount::get()), treasury_before + bond);
			assert_eq!(pallet_treasury::Deactivated::<Runtime>::get(), Treasury::pot());
			assert_escrow_accounting_exact(expected_escrow - bond);
			assert_eq!(
				ValidatorBonds::<Runtime>::get(&alice),
				Some(BondInfo {
					amount: 0,
					unlock_block: None,
					status: ValidatorStatus::Kicked,
				}),
			);
			assert_eq!(
				pallet_validator::RejoinCooldown::<Runtime>::get(&alice),
				Some(enact_block + rejoin_cooldown_period()),
			);
			assert_eq!(ValidatorBonds::<Runtime>::get(&bob).unwrap().amount, bond);
			if third_queued_hijacker {
				assert_eq!(ValidatorBonds::<Runtime>::get(&dave).unwrap().amount, bond);
			}
		});
	}
}

#[test]
fn migration_clears_diverged_cross_session_lagging_owner_and_slashes_historical_member() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let charlie = Sr25519Keyring::Charlie.to_account_id();
		let reporter = Sr25519Keyring::Eve.to_account_id();
		let bond = min_bond();
		let parent_height = session_period() * 2 + 3;

		let k_a = GrandpaId::from(Ed25519Keyring::Alice.public());
		let k_b = GrandpaId::from(Ed25519Keyring::Bob.public());
		let k_c = GrandpaId::from(Ed25519Keyring::Charlie.public());

		for who in [&alice, &bob, &charlie] {
			Balances::set_balance(who, bond * 4);
		}
		Balances::set_balance(&reporter, bond);

		seed_pure_v0_session_and_grandpa(
			2,
			parent_height,
			&[(alice.clone(), k_a.clone()), (charlie.clone(), k_c.clone())],
			1,
			&[(0, 0), (1, 2)],
		);
		let (root_s1, bob_hist_proof) = build_v0_historical_session_proof(
			1,
			&[(alice.clone(), k_a.clone()), (bob.clone(), k_b.clone())],
			&k_b,
		);
		let (root_s2, _) = build_v0_historical_session_proof(
			2,
			&[(alice.clone(), k_a.clone()), (charlie.clone(), k_c.clone())],
			&k_a,
		);
		assert_ne!(root_s1, root_s2);
		equivocation::seed_legacy_predecessor(&bob_hist_proof);
		pallet_session::historical::HistoricalSessions::<Runtime>::insert(1, (root_s1, 2));
		pallet_session::historical::HistoricalSessions::<Runtime>::insert(2, (root_s2, 2));

		pallet_grandpa::Authorities::<Runtime>::put(
			frame_support::WeakBoundedVec::try_from(vec![
				(k_a.clone(), 1u64),
				(k_b.clone(), 1u64),
			])
			.expect("two authorities fit"),
		);
		write_raw_legacy_lock(&alice, bond, ValidatorStatus::Active);
		write_raw_legacy_lock(&bob, bond, ValidatorStatus::ExitRequested);
		write_raw_legacy_lock(&charlie, bond, ValidatorStatus::Active);

		System::reset_events();
		let _ = run_v0_migration();

		assert_escrow_accounting_exact(bond * 3);
		let expected_unlock = expected_unlock_block(parent_height);
		assert_unbonding_scheduled(
			&bob,
			bond,
			ValidatorStatus::ExitRequested,
			expected_unlock,
			1,
			expected_unlock,
			true,
		);
		let snap = pallet_validator::CurrentSessionSnapshot::<Runtime>::get().expect("snapshot");
		assert_eq!(snap.start_block, expected_aligned_session_start(parent_height));

		let set1 = pallet_validator::GrandpaAuthoritySets::<Runtime>::get(1).expect("active set 1");
		assert_eq!(set1.session_index, 1);
		assert_eq!(set1.members[0].authority_id, k_a);
		assert_eq!(set1.members[0].owner, None);
		assert_eq!(set1.members[1].authority_id, k_b);
		assert_eq!(set1.members[1].owner, None);
		assert_eq!(
			pallet_validator::SessionGrandpaOwner::<Runtime>::get(&k_c),
			Some(charlie.clone()),
		);

		let eq_bob = build_prevote_equivocation_proof(1, 3, Ed25519Keyring::Bob, parent_height);
		let treasury_before = Balances::free_balance(TreasuryAccount::get());
		assert_ok!(Grandpa::report_equivocation(
			RuntimeOrigin::signed(reporter),
			Box::new(eq_bob),
			bob_hist_proof,
		));
		assert_eq!(Balances::free_balance(TreasuryAccount::get()), treasury_before + bond);
		assert_eq!(pallet_treasury::Deactivated::<Runtime>::get(), Treasury::pot());
		assert_escrow_accounting_exact(bond * 2);
		assert!(ValidatorBonds::<Runtime>::get(&bob).is_none());
		assert_eq!(pallet_validator::TotalUnbondingCount::<Runtime>::get(), 0);
		assert_eq!(
			pallet_validator::RejoinCooldown::<Runtime>::get(&bob),
			Some(parent_height + rejoin_cooldown_period()),
		);
		assert_eq!(
			ValidatorBonds::<Runtime>::get(&charlie),
			Some(BondInfo {
				amount: bond,
				unlock_block: None,
				status: ValidatorStatus::Active,
			}),
		);
	});
}

fn migrate_reassigned_bob_key() -> (sp_session::MembershipProof, sp_session::MembershipProof) {
	let alice = Sr25519Keyring::Alice.to_account_id();
	let bob = Sr25519Keyring::Bob.to_account_id();
	let charlie = Sr25519Keyring::Charlie.to_account_id();
	let dave = Sr25519Keyring::Dave.to_account_id();
	let reporter = Sr25519Keyring::Eve.to_account_id();
	let bond = min_bond();
	let whale_bond = bond * 10;
	let parent_height = session_period() * 2 + 3;

	let k_a = GrandpaId::from(Ed25519Keyring::Alice.public());
	let k_b = GrandpaId::from(Ed25519Keyring::Bob.public());
	let k_b2 = GrandpaId::from(Ed25519Keyring::Ferdie.public());
	let k_c = GrandpaId::from(Ed25519Keyring::Charlie.public());
	let k_d = GrandpaId::from(Ed25519Keyring::Dave.public());

	Balances::set_balance(&alice, bond * 4);
	Balances::set_balance(&bob, whale_bond * 2);
	Balances::set_balance(&charlie, bond * 2);
	Balances::set_balance(&dave, bond * 4);
	Balances::set_balance(&reporter, bond);

	seed_pure_v0_session_and_grandpa(
		2,
		parent_height,
		&[
			(bob.clone(), k_b2.clone()),
			(charlie.clone(), k_b.clone()),
			(dave.clone(), k_d.clone()),
		],
		1,
		&[(0, 0), (1, 2)],
	);
	let (root_s1, bob_hist_proof) = build_v0_historical_session_proof(
		1,
		&[
			(alice.clone(), k_a.clone()),
			(bob.clone(), k_b.clone()),
			(charlie.clone(), k_c.clone()),
		],
		&k_b,
	);
	let (root_s2, charlie_hist_proof) = build_v0_historical_session_proof(
		2,
		&[
			(bob.clone(), k_b2.clone()),
			(charlie.clone(), k_b.clone()),
			(dave.clone(), k_d),
		],
		&k_b,
	);
	assert_ne!(root_s1, root_s2);
	equivocation::seed_legacy_predecessor(&bob_hist_proof);
	pallet_session::historical::HistoricalSessions::<Runtime>::insert(1, (root_s1, 3));
	pallet_session::historical::HistoricalSessions::<Runtime>::insert(2, (root_s2, 3));

	pallet_grandpa::Authorities::<Runtime>::put(
		frame_support::WeakBoundedVec::try_from(vec![
			(k_a, 1u64),
			(k_b.clone(), 1u64),
			(k_c, 1u64),
		])
		.expect("three authorities fit"),
	);
	write_raw_legacy_lock(&alice, bond, ValidatorStatus::ExitRequested);
	write_raw_legacy_lock(&bob, whale_bond, ValidatorStatus::Active);
	write_raw_legacy_lock(&charlie, bond, ValidatorStatus::Active);
	write_raw_legacy_lock(&dave, bond, ValidatorStatus::Active);

	System::reset_events();
	let _ = run_v0_migration();

	assert_escrow_accounting_exact(whale_bond + bond * 3);
	let expected_unlock = expected_unlock_block(parent_height);
	assert_unbonding_scheduled(
		&alice,
		bond,
		ValidatorStatus::ExitRequested,
		expected_unlock,
		1,
		expected_unlock,
		true,
	);
	let snap = pallet_validator::CurrentSessionSnapshot::<Runtime>::get().expect("snapshot");
	assert_eq!(snap.start_block, expected_aligned_session_start(parent_height));

	let set1 = pallet_validator::GrandpaAuthoritySets::<Runtime>::get(1).expect("active set 1");
	assert_eq!(set1.members[1].authority_id, k_b);
	assert_eq!(set1.members[1].owner, None);
	assert_eq!(set1.session_index, 1);
	assert_ne!(pallet_session::historical::HistoricalSessions::<Runtime>::get(0).unwrap().0, root_s1);
	(bob_hist_proof, charlie_hist_proof)
}

#[test]
fn migration_blocks_diverged_cross_session_key_theft_by_sitting_validator() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let (bob_proof, charlie_proof) = migrate_reassigned_bob_key();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let charlie = Sr25519Keyring::Charlie.to_account_id();
		let reporter = Sr25519Keyring::Eve.to_account_id();
		let whale_bond = min_bond() * 10;
		let eq = build_prevote_equivocation_proof(1, 4, Ed25519Keyring::Bob, System::block_number());

		rotate_to_next_session();
		Grandpa::on_finalize(System::block_number());
		assert_eq!(Session::current_index(), 3);
		assert_eq!(pallet_grandpa::SetIdSession::<Runtime>::get(0), Some(0));
		assert!(pallet_grandpa::SetIdSession::<Runtime>::get(1).unwrap() >= charlie_proof.session);
		let reject_reassignment = || {
			assert_noop!(
				Grandpa::report_equivocation(
					RuntimeOrigin::signed(reporter.clone()),
					Box::new(eq.clone()),
					charlie_proof.clone(),
				),
				pallet_grandpa::Error::<Runtime>::InvalidKeyOwnershipProof,
			);
			assert_eq!(ValidatorBonds::<Runtime>::get(&charlie).unwrap().amount, min_bond());
		};
		reject_reassignment();
		let treasury_before = Balances::free_balance(TreasuryAccount::get());
		assert_ok!(Grandpa::report_equivocation(
			RuntimeOrigin::signed(reporter.clone()),
			Box::new(eq.clone()),
			bob_proof,
		));
		assert_eq!(Balances::free_balance(TreasuryAccount::get()), treasury_before + whale_bond);
		assert_eq!(pallet_treasury::Deactivated::<Runtime>::get(), Treasury::pot());
		assert_escrow_accounting_exact(min_bond() * 3);
		assert_eq!(
			ValidatorBonds::<Runtime>::get(&bob),
			Some(BondInfo {
				amount: 0,
				unlock_block: None,
				status: ValidatorStatus::Kicked,
			}),
		);
		reject_reassignment();
		for who in [Sr25519Keyring::Alice, Sr25519Keyring::Dave] {
			assert_eq!(ValidatorBonds::<Runtime>::get(who.to_account_id()).unwrap().amount, min_bond());
		}
	});
}

#[test]
fn migration_prioritizes_queued_keys_over_sitting_next_keys_and_defers_seated_unbonding() {
	for index_zero_status in [ValidatorStatus::Kicked, ValidatorStatus::ExitRequested] {
		preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
			let alice = Sr25519Keyring::Alice.to_account_id();
			let bob = Sr25519Keyring::Bob.to_account_id();
			let bond = min_bond();
			let parent_height = session_period() + 3;

			let k_a1 = GrandpaId::from(Ed25519Keyring::Alice.public());
			let k_old_0 = GrandpaId::from(Ed25519Keyring::Charlie.public());
			let k_old_1 = GrandpaId::from(Ed25519Keyring::Dave.public());

			Balances::set_balance(&alice, bond * 4);
			Balances::set_balance(&bob, bond * 4);

			seed_pure_v0_session_and_grandpa(
				1,
				parent_height,
				&[(bob.clone(), k_a1.clone()), (alice.clone(), k_old_1.clone())],
				1,
				&[(1, 1)],
			);
			pallet_validator::DesiredValidators::<Runtime>::kill();
			pallet_validator::PendingValidators::<Runtime>::kill();
			let next_alice = [
				&sp_io::hashing::twox_128(b"Session")[..],
				&sp_io::hashing::twox_128(b"NextKeys")[..],
				&Twox64Concat::hash(&alice.encode())[..],
			]
			.concat();
			sp_io::storage::clear(&next_alice);
			pallet_session::KeyOwner::<Runtime>::remove((GRANDPA_KEY_TYPE, k_old_1.encode()));
			write_raw_legacy_queued_keys(&[(alice.clone(), k_a1.clone(), 0xA1)]);

			pallet_grandpa::Authorities::<Runtime>::put(
				frame_support::WeakBoundedVec::try_from(vec![
					(k_old_0.clone(), 1u64),
					(k_old_1.clone(), 1u64),
				])
				.expect("two authorities fit"),
			);
			write_raw_legacy_lock(&bob, bond, index_zero_status);
			write_raw_legacy_lock(&alice, bond, ValidatorStatus::ExitRequested);

			let _ = run_v0_migration();

			assert_escrow_accounting_exact(bond * 2);
			assert_eq!(Balances::free_balance(&bob), bond * 3);
			assert_eq!(Balances::free_balance(&alice), bond * 3);
			let snap = pallet_validator::CurrentSessionSnapshot::<Runtime>::get().expect("snapshot");
			assert_eq!(snap.start_block, expected_aligned_session_start(parent_height));

			// Both non-Active accounts remain seated in `Session::Validators`, so unbonding is deferred.
			assert_eq!(
				ValidatorBonds::<Runtime>::get(&bob),
				Some(BondInfo {
					amount: bond,
					unlock_block: None,
					status: index_zero_status,
				}),
			);
			assert_eq!(
				ValidatorBonds::<Runtime>::get(&alice),
				Some(BondInfo {
					amount: bond,
					unlock_block: None,
					status: ValidatorStatus::ExitRequested,
				}),
			);
			assert_eq!(pallet_validator::TotalUnbondingCount::<Runtime>::get(), 0);
			assert_eq!(pallet_validator::UnbondingAt::<Runtime>::iter().count(), 0);
			let set1 =
				pallet_validator::GrandpaAuthoritySets::<Runtime>::get(1).expect("active set 1");
			assert_eq!(set1.members[0].authority_id, k_old_0);
			assert_eq!(set1.members[0].owner, None);
			assert_eq!(set1.members[1].authority_id, k_old_1);
			assert_eq!(set1.members[1].owner, None);

			assert_eq!(
				pallet_validator::SessionGrandpaOwner::<Runtime>::get(&k_a1),
				Some(alice.clone()),
			);
			assert_eq!(
				pallet_validator::SessionValidators::<Runtime>::get(&alice)
					.expect("alice retained in snapshot")
					.grandpa_id,
				k_a1,
			);
			assert!(!pallet_validator::SessionValidators::<Runtime>::contains_key(&bob));
		});
	}
}

#[test]
fn migration_blocks_sitting_key_theft_from_lagging_pending_whale() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let reporter = Sr25519Keyring::Eve.to_account_id();
		let bond = min_bond();
		let whale_bond = bond * 10;
		let parent_height = session_period() * 2 + 3;

		let k_a = GrandpaId::from(Ed25519Keyring::Alice.public());
		let k_b = GrandpaId::from(Ed25519Keyring::Bob.public());
		let k_b2 = GrandpaId::from(Ed25519Keyring::Ferdie.public());

		Balances::set_balance(&alice, bond * 4);
		Balances::set_balance(&bob, whale_bond * 4);
		Balances::set_balance(&reporter, bond);

		seed_pure_v0_session_and_grandpa(
			2,
			parent_height,
			&[(alice.clone(), k_b.clone())],
			1,
			&[(0, 0), (1, 2)],
		);
		let (root_s1, bob_hist_proof) = build_v0_historical_session_proof(
			1,
			&[(alice.clone(), k_a.clone()), (bob.clone(), k_b.clone())],
			&k_b,
		);
		equivocation::seed_legacy_predecessor(&bob_hist_proof);
		pallet_session::historical::HistoricalSessions::<Runtime>::insert(1, (root_s1, 2));

		pallet_validator::PendingValidators::<Runtime>::put(
			BoundedVec::try_from(vec![bob.clone()]).expect("one pending fits"),
		);
		write_raw_legacy_next_keys(&bob, &k_b2, 0xB2);

		pallet_grandpa::Authorities::<Runtime>::put(
			frame_support::WeakBoundedVec::try_from(vec![
				(k_a.clone(), 1u64),
				(k_b.clone(), 1u64),
			])
			.expect("two authorities fit"),
		);
		write_raw_legacy_lock(&alice, 0, ValidatorStatus::Active);
		write_raw_legacy_lock(&bob, whale_bond, ValidatorStatus::Active);

		let _ = run_v0_migration();

		assert_escrow_accounting_exact(whale_bond);
		assert_eq!(Balances::free_balance(&bob), whale_bond * 3);
		let snap = pallet_validator::CurrentSessionSnapshot::<Runtime>::get().expect("snapshot");
		assert_eq!(snap.start_block, expected_aligned_session_start(parent_height));

		let set1 = pallet_validator::GrandpaAuthoritySets::<Runtime>::get(1).expect("active set 1");
		assert_eq!(set1.members[1].authority_id, k_b);
		assert_eq!(set1.members[1].owner, None);

		let eq_bob = build_prevote_equivocation_proof(1, 5, Ed25519Keyring::Bob, parent_height);
		let treasury_before = Balances::free_balance(TreasuryAccount::get());
		assert_ok!(Grandpa::report_equivocation(
			RuntimeOrigin::signed(reporter),
			Box::new(eq_bob),
			bob_hist_proof,
		));
		assert_eq!(
			Balances::free_balance(TreasuryAccount::get()),
			treasury_before + whale_bond,
		);
		assert_eq!(pallet_treasury::Deactivated::<Runtime>::get(), Treasury::pot());
		assert_escrow_accounting_exact(0);
		assert!(ValidatorBonds::<Runtime>::get(&bob).is_none());
		assert!(!pallet_validator::PendingValidators::<Runtime>::get().contains(&bob));
		assert_eq!(
			pallet_validator::RejoinCooldown::<Runtime>::get(&bob),
			Some(parent_height + rejoin_cooldown_period()),
		);
	});
}

fn seed_key_reuse_after_legacy_purge() {
	let alice = Sr25519Keyring::Alice.to_account_id();
	let bob = Sr25519Keyring::Bob.to_account_id();
	let former_validator = Sr25519Keyring::Charlie.to_account_id();
	let reporter = Sr25519Keyring::Eve.to_account_id();
	let bond = min_bond();
	let parent_height = session_period() * 2 + 4;

	let k_a = GrandpaId::from(Ed25519Keyring::Alice.public());
	let k_a2 = GrandpaId::from(Ed25519Keyring::Ferdie.public());
	let k_b = GrandpaId::from(Ed25519Keyring::Bob.public());

	for who in [&alice, &bob, &former_validator] {
		Balances::set_balance(who, bond * 4);
	}
	Balances::set_balance(&reporter, bond);

	seed_pure_v0_session_and_grandpa(
		2,
		parent_height,
		&[(alice.clone(), k_a.clone()), (bob.clone(), k_b.clone())],
		1,
		&[(0, 1), (1, 2)],
	);
	pallet_session::KeyOwner::<Runtime>::remove((GRANDPA_KEY_TYPE, k_a.encode()));
	write_raw_legacy_next_keys(&alice, &k_a2, 0xA2);
	// Before purge cleanup, a validator could register keys again while still
	// desired but already absent from both sitting and queued validators.
	pallet_validator::DesiredValidators::<Runtime>::mutate(|desired| {
		desired.try_push(former_validator.clone()).unwrap();
	});
	write_raw_legacy_next_keys(&former_validator, &k_a, 0xC1);
	write_raw_legacy_queued_keys(&[
		(alice.clone(), k_a2, 0xA2),
		(bob.clone(), k_b.clone(), 0x02),
	]);
	write_raw_legacy_lock(&alice, bond, ValidatorStatus::Active);
	write_raw_legacy_lock(&bob, bond, ValidatorStatus::Active);
	write_raw_legacy_lock(&former_validator, bond, ValidatorStatus::Active);
}

#[test]
fn migration_rejects_key_reuse_by_a_legacy_desired_validator_after_purge() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		seed_key_reuse_after_legacy_purge();
		let parent_height = System::block_number();
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let former_validator = Sr25519Keyring::Charlie.to_account_id();
		let reporter = Sr25519Keyring::Eve.to_account_id();
		let bond = min_bond();
		let k_a = GrandpaId::from(Ed25519Keyring::Alice.public());
		let k_b = GrandpaId::from(Ed25519Keyring::Bob.public());
		let _ = run_v0_migration();

		assert_escrow_accounting_exact(bond * 3);
		let active_set = Validator::active_grandpa_set_id();
		let active_rec =
			pallet_validator::GrandpaAuthoritySets::<Runtime>::get(active_set).expect("active set");
		assert_eq!(active_rec.members[0].authority_id, k_a);
		assert_eq!(active_rec.members[0].owner, Some(alice.clone()));
		assert_eq!(active_rec.members[1].authority_id, k_b);
		assert_eq!(active_rec.members[1].owner, Some(bob));

		let alice_proof = GrandpaSetEquivocationSystem::prove_for_set(active_set, &k_a)
			.expect("positional backfill attributes k_a back to Alice");
		let eq_alice =
			build_prevote_equivocation_proof(active_set, 3, Ed25519Keyring::Alice, parent_height);
		let treasury_before = Balances::free_balance(TreasuryAccount::get());
		assert_ok!(Grandpa::report_equivocation(
			RuntimeOrigin::signed(reporter),
			Box::new(eq_alice),
			alice_proof,
		));
		assert_eq!(
			Balances::free_balance(TreasuryAccount::get()),
			treasury_before + bond
		);
		assert_eq!(
			pallet_treasury::Deactivated::<Runtime>::get(),
			Treasury::pot()
		);
		assert_escrow_accounting_exact(bond * 2);
		assert_equivocation_events(&alice, bond);
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
		assert_eq!(
			ValidatorBonds::<Runtime>::get(&alice),
			Some(BondInfo {
				amount: 0,
				unlock_block: None,
				status: ValidatorStatus::Kicked,
			}),
		);
		assert_eq!(
			pallet_validator::RejoinCooldown::<Runtime>::get(&alice),
			Some(parent_height + rejoin_cooldown_period()),
		);
		assert_eq!(
			ValidatorBonds::<Runtime>::get(&former_validator),
			Some(BondInfo {
				amount: bond,
				unlock_block: None,
				status: ValidatorStatus::Active,
			}),
		);
	});
}

#[test]
fn migration_blocks_positional_backfill_when_previous_set_session_is_missing() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let reporter = Sr25519Keyring::Eve.to_account_id();
		let bond = min_bond();
		let parent_height = session_period() * 3 + 4;

		let k_a = GrandpaId::from(Ed25519Keyring::Alice.public());
		let k_a2 = GrandpaId::from(Ed25519Keyring::Charlie.public());
		let k_b = GrandpaId::from(Ed25519Keyring::Bob.public());
		let k_b2 = GrandpaId::from(Ed25519Keyring::Dave.public());

		Balances::set_balance(&alice, bond * 4);
		Balances::set_balance(&bob, bond * 4);
		Balances::set_balance(&reporter, bond);

		seed_pure_v0_session_and_grandpa(
			3,
			parent_height,
			&[(alice.clone(), k_a.clone()), (bob.clone(), k_b.clone())],
			2,
			&[(2, 2)],
		);
		let (root_s2, alice_hist_proof) = build_v0_historical_session_proof(
			2,
			&[(alice.clone(), k_a.clone()), (bob.clone(), k_b.clone())],
			&k_a,
		);
		pallet_session::historical::HistoricalSessions::<Runtime>::insert(2, (root_s2, 2));
		pallet_session::historical::HistoricalSessions::<Runtime>::insert(3, (root_s2, 2));

		pallet_session::KeyOwner::<Runtime>::remove((GRANDPA_KEY_TYPE, k_a.encode()));
		pallet_session::KeyOwner::<Runtime>::remove((GRANDPA_KEY_TYPE, k_b.encode()));
		write_raw_legacy_next_keys(&alice, &k_a2, 0xA2);
		write_raw_legacy_next_keys(&bob, &k_b2, 0xB2);
		write_raw_legacy_queued_keys(&[
			(alice.clone(), k_a2, 0xA2),
			(bob.clone(), k_b2, 0xB2),
		]);
		write_raw_legacy_lock(&alice, bond, ValidatorStatus::Active);
		write_raw_legacy_lock(&bob, bond, ValidatorStatus::Active);

		let _ = run_v0_migration();

		assert_escrow_accounting_exact(bond * 2);
		let set2 = pallet_validator::GrandpaAuthoritySets::<Runtime>::get(2).expect("active set 2");
		assert_eq!(set2.session_index, 2);
		assert_eq!(set2.members[0].authority_id, k_a);
		assert_eq!(set2.members[0].owner, None);
		assert_eq!(set2.members[1].authority_id, k_b);
		assert_eq!(set2.members[1].owner, None);

		let eq_alice = build_prevote_equivocation_proof(2, 4, Ed25519Keyring::Alice, parent_height);
		// The inferred start cannot authenticate an owner without the predecessor.
		assert_noop!(
			Grandpa::report_equivocation(
				RuntimeOrigin::signed(reporter),
				Box::new(eq_alice),
				alice_hist_proof,
			),
			pallet_grandpa::Error::<Runtime>::InvalidKeyOwnershipProof,
		);
		assert_escrow_accounting_exact(bond * 2);
		assert_eq!(ValidatorBonds::<Runtime>::get(&alice).unwrap().amount, bond);
		assert_eq!(ValidatorBonds::<Runtime>::get(&bob).unwrap().amount, bond);
	});
}

fn migrate_diverged_forced_change() -> (BlockNumber, sp_session::MembershipProof) {
	let alice = Sr25519Keyring::Alice.to_account_id();
	let bob = Sr25519Keyring::Bob.to_account_id();
	let charlie = Sr25519Keyring::Charlie.to_account_id();
	let reporter = Sr25519Keyring::Eve.to_account_id();
	let bond = min_bond();
	let period = session_period();
	let parent_height = period * 3 + 2;

	let k_a = GrandpaId::from(Ed25519Keyring::Alice.public());
	let k_b = GrandpaId::from(Ed25519Keyring::Bob.public());
	let k_b2 = GrandpaId::from(Ed25519Keyring::Ferdie.public());
	let k_old = GrandpaId::from(Ed25519Keyring::Dave.public());

	for who in [&alice, &bob, &charlie] {
		Balances::set_balance(who, bond * 4);
	}
	Balances::set_balance(&reporter, bond);

	seed_pure_v0_session_and_grandpa(
		3,
		parent_height,
		&[(bob.clone(), k_b2.clone()), (charlie.clone(), k_b.clone())],
		2,
		&[(0, 0), (1, 1), (2, 3)],
	);
	let (root_s2, bob_hist_proof) = build_v0_historical_session_proof(
		2,
		&[(alice.clone(), k_a.clone()), (bob.clone(), k_b.clone())],
		&k_b,
	);
	let (root_s3, _) = build_v0_historical_session_proof(
		3,
		&[(bob.clone(), k_b2), (charlie.clone(), k_b.clone())],
		&k_b,
	);
	assert_ne!(root_s2, root_s3);
	pallet_session::historical::HistoricalSessions::<Runtime>::insert(2, (root_s2, 2));
	pallet_session::historical::HistoricalSessions::<Runtime>::insert(3, (root_s3, 2));

	pallet_grandpa::Authorities::<Runtime>::put(
		frame_support::WeakBoundedVec::try_from(vec![(k_old, 1u64)])
			.expect("active authorities fit"),
	);
	let scheduled_at = period * 2;
	let delay = period + 5;
	pallet_grandpa::PendingChange::<Runtime>::put(pallet_grandpa::StoredPendingChange {
		scheduled_at,
		delay,
		next_authorities: frame_support::WeakBoundedVec::try_from(vec![
			(k_a.clone(), 1u64),
			(k_b.clone(), 1u64),
		])
		.expect("pending authorities fit"),
		forced: Some(period),
	});
	write_raw_legacy_lock(&alice, bond, ValidatorStatus::ExitRequested);
	write_raw_legacy_lock(&bob, bond, ValidatorStatus::Active);
	write_raw_legacy_lock(&charlie, bond, ValidatorStatus::Active);

	let weight = MigrateValidatorEscrowAndRemoveImOnline::on_runtime_upgrade();
	assert_migration_weight(weight);
	#[cfg(feature = "try-runtime")]
	assert_ok!(Validator::do_try_state());

	assert_escrow_accounting_exact(bond * 3);
	let enact_block = scheduled_at + delay;
	assert!(parent_height < enact_block);
	assert_eq!(pallet_grandpa::SetIdSession::<Runtime>::get(1), Some(1));
	assert_eq!(pallet_grandpa::SetIdSession::<Runtime>::get(2), Some(3));
	(enact_block, bob_hist_proof)
}

#[test]
fn migration_clears_reused_keys_when_a_forced_change_spans_divergent_sessions() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let (enact_block, _) = migrate_diverged_forced_change();
		let k_a = GrandpaId::from(Ed25519Keyring::Alice.public());
		let k_b = GrandpaId::from(Ed25519Keyring::Bob.public());
		let set2 =
			pallet_validator::GrandpaAuthoritySets::<Runtime>::get(2).expect("pending set 2");
		assert!(set2.is_forced);
		assert_eq!(set2.session_index, 2);
		assert_eq!(set2.enact_block, enact_block);
		assert_eq!(set2.effective_block, session_period());
		assert_eq!(
			pallet_validator::ActiveSetEnactedBlock::<Runtime>::get(),
			enact_block
		);
		assert_eq!(set2.members[0].authority_id, k_a);
		assert_eq!(set2.members[0].owner, None);
		assert_eq!(set2.members[1].authority_id, k_b);
		assert_eq!(set2.members[1].owner, None);
		assert_eq!(enact_block, session_period() * 3 + 5);
		assert!(GrandpaSetEquivocationSystem::prove_for_set(2, &k_b).is_none());
	});
}

#[test]
fn enacted_forced_change_slashes_the_historical_owner_of_a_reused_key() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let (enact_block, bob_hist_proof) = migrate_diverged_forced_change();
		equivocation::seed_legacy_predecessor(&bob_hist_proof);
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let charlie = Sr25519Keyring::Charlie.to_account_id();
		let reporter = Sr25519Keyring::Eve.to_account_id();
		let bond = min_bond();
		System::set_block_number(enact_block);
		Grandpa::on_finalize(enact_block);
		assert!(!pallet_grandpa::PendingChange::<Runtime>::exists());
		assert_eq!(Validator::active_grandpa_set_id(), 2);
		assert_eq!(
			Grandpa::grandpa_authorities(),
			vec![
				(GrandpaId::from(Ed25519Keyring::Alice.public()), 1),
				(GrandpaId::from(Ed25519Keyring::Bob.public()), 1),
			]
		);
		let eq_bob = build_prevote_equivocation_proof(2, 4, Ed25519Keyring::Bob, enact_block);
		let treasury_before = Balances::free_balance(TreasuryAccount::get());
		assert_ok!(Grandpa::report_equivocation(
			RuntimeOrigin::signed(reporter),
			Box::new(eq_bob),
			bob_hist_proof,
		));
		assert_eq!(
			Balances::free_balance(TreasuryAccount::get()),
			treasury_before + bond
		);
		assert_eq!(
			pallet_treasury::Deactivated::<Runtime>::get(),
			Treasury::pot()
		);
		assert_escrow_accounting_exact(bond * 2);
		assert_eq!(
			ValidatorBonds::<Runtime>::get(&bob),
			Some(BondInfo {
				amount: 0,
				unlock_block: None,
				status: ValidatorStatus::Kicked,
			}),
		);
		assert_eq!(
			pallet_validator::RejoinCooldown::<Runtime>::get(&bob),
			Some(enact_block + rejoin_cooldown_period()),
		);
		assert_eq!(
			ValidatorBonds::<Runtime>::get(&charlie).unwrap().amount,
			bond
		);
		assert_eq!(ValidatorBonds::<Runtime>::get(&alice).unwrap().amount, bond);
		assert_equivocation_events(&bob, bond);
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn migration_falls_back_to_next_keys_when_sitting_validator_leaves_queued_keys() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let bond = min_bond();
		let parent_height = session_period() + 3;

		let k_a = GrandpaId::from(Ed25519Keyring::Alice.public());
		let k_b = GrandpaId::from(Ed25519Keyring::Bob.public());
		let k_old_0 = GrandpaId::from(Ed25519Keyring::Charlie.public());
		let k_old_1 = GrandpaId::from(Ed25519Keyring::Dave.public());

		Balances::set_balance(&alice, bond * 4);
		Balances::set_balance(&bob, bond * 4);

		seed_pure_v0_session_and_grandpa(
			1,
			parent_height,
			&[(alice.clone(), k_a.clone()), (bob.clone(), k_b.clone())],
			1,
			&[(1, 1)],
		);
		pallet_validator::DesiredValidators::<Runtime>::put(
			BoundedVec::try_from(vec![alice.clone()]).expect("one desired fits"),
		);
		write_raw_legacy_queued_keys(&[(alice.clone(), k_a.clone(), 0x01)]);
		pallet_grandpa::Authorities::<Runtime>::put(
			frame_support::WeakBoundedVec::try_from(vec![(k_old_0, 1u64), (k_old_1, 1u64)])
				.expect("two authorities fit"),
		);
		write_raw_legacy_lock(&alice, bond, ValidatorStatus::Active);
		write_raw_legacy_lock(&bob, bond, ValidatorStatus::ExitRequested);

		let _ = run_v0_migration();

		assert_escrow_accounting_exact(bond * 2);
		assert_eq!(
			pallet_validator::SessionValidators::<Runtime>::get(&alice)
				.expect("alice snapshot")
				.grandpa_id,
			k_a,
		);
		assert_eq!(
			pallet_validator::SessionGrandpaOwner::<Runtime>::get(&k_a),
			Some(alice),
		);
		assert_eq!(
			pallet_validator::SessionValidators::<Runtime>::get(&bob)
				.expect("bob snapshot")
				.grandpa_id,
			k_b,
		);
		assert_eq!(
			pallet_validator::SessionGrandpaOwner::<Runtime>::get(&k_b),
			Some(bob),
		);
	});
}

fn migrate_former_key_matches(known_lineage: bool, full_match: bool) -> Vec<Option<AccountId>> {
	let alice = Sr25519Keyring::Alice.to_account_id();
	let bob = Sr25519Keyring::Bob.to_account_id();
	let charlie = Sr25519Keyring::Charlie.to_account_id();
	let ferdie = Sr25519Keyring::Ferdie.to_account_id();
	let old_a = GrandpaId::from(Ed25519Keyring::Alice.public());
	let old_b = GrandpaId::from(Ed25519Keyring::Bob.public());
	let new_a = GrandpaId::from(Ed25519Keyring::Dave.public());
	let new_b = GrandpaId::from(Ed25519Keyring::Eve.public());
	let sitting = [(alice.clone(), old_a.clone()), (bob.clone(), old_b.clone())];
	seed_pure_v0_session_and_grandpa(2, session_period() * 2 + 1, &sitting, 1, &[(0, 0), (1, 2)]);
	for who in [&alice, &bob, &charlie] {
		Balances::set_balance(who, min_bond() * 2);
		write_raw_legacy_lock(who, min_bond(), ValidatorStatus::Active);
	}
	let (root, _) = build_v0_historical_session_proof(1, &sitting, &old_a);
	if known_lineage {
		pallet_session::historical::HistoricalSessions::<Runtime>::insert(1, (root, 2));
	}
	pallet_session::historical::HistoricalSessions::<Runtime>::insert(2, (root, 2));
	if full_match {
		Balances::set_balance(&ferdie, min_bond() * 2);
		write_raw_legacy_lock(&ferdie, min_bond(), ValidatorStatus::Active);
		write_raw_legacy_next_keys(&ferdie, &old_b, 0xF1);
	} else {
		pallet_session::KeyOwner::<Runtime>::remove((GRANDPA_KEY_TYPE, old_b.encode()));
	}
	write_raw_legacy_next_keys(&alice, &new_a, 0xA2);
	write_raw_legacy_next_keys(&bob, &new_b, 0xB2);
	write_raw_legacy_queued_keys(&[(alice, new_a, 0xA2), (bob, new_b, 0xB2)]);
	write_raw_legacy_next_keys(&charlie, &old_a, 0xC1);

	run_v0_migration();
	assert_escrow_accounting_exact(min_bond() * if full_match { 4 } else { 3 });
	assert_eq!(
		pallet_session::KeyOwner::<Runtime>::get((GRANDPA_KEY_TYPE, old_a.encode())),
		Some(charlie),
	);
	let rec = pallet_validator::GrandpaAuthoritySets::<Runtime>::get(1).unwrap();
	assert_eq!(rec.members[0].authority_id, old_a);
	assert_eq!(rec.members[1].authority_id, old_b);
	rec.members.into_iter().map(|member| member.owner).collect()
}

#[test]
fn unchanged_lineage_recovers_sitting_owners_despite_former_key_matches() {
	for full_match in [false, true] {
		preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
			assert_eq!(migrate_former_key_matches(true, full_match), [
				Some(Sr25519Keyring::Alice.to_account_id()),
				Some(Sr25519Keyring::Bob.to_account_id()),
			]);
		});
	}
}

#[test]
fn unknown_lineage_discards_a_partial_former_key_match() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		assert_eq!(migrate_former_key_matches(false, false), [None, None]);
	});
}

#[test]
fn unknown_lineage_preserves_a_complete_disjoint_lagging_set() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		assert_eq!(migrate_former_key_matches(false, true), [
			Some(Sr25519Keyring::Charlie.to_account_id()),
			Some(Sr25519Keyring::Ferdie.to_account_id()),
		]);
	});
}
