use crate::*;

fn validate_tx(
	source: TransactionSource,
	xt: UncheckedExtrinsic,
	parent_hash: H256,
) -> sp_runtime::transaction_validity::TransactionValidity {
	let mut outcome = None;
	let _ = frame_support::storage::with_storage_layer(|| -> Result<(), sp_runtime::DispatchError> {
		outcome = Some(Executive::validate_transaction(source, xt, parent_hash));
		Err(sp_runtime::DispatchError::Other("rollback"))
	});
	outcome.expect("validate_transaction executed")
}

#[test]
fn v0_to_v1_migration_shrinks_session_keys_clears_im_online_and_migrates_bonds() {
	preset_ext(presets::MAINNET_RUNTIME_PRESET).execute_with(|| {
		let sitting = pallet_session::Validators::<Runtime>::get();
		assert!(!sitting.is_empty());

		let im_online_key_type = sp_core::crypto::KeyTypeId(*b"imon");
		let originals = seed_legacy_session_and_locks(&sitting);

		let paid_val = Sr25519Keyring::Dave.to_account_id();
		let kicked_val = Sr25519Keyring::Ferdie.to_account_id();
		let bond = min_bond();
		Balances::set_balance(&paid_val, bond * 2);
		Balances::set_balance(&kicked_val, bond * 2);
		write_raw_legacy_lock(&paid_val, bond, ValidatorStatus::Active);
		write_raw_legacy_lock(&kicked_val, bond, ValidatorStatus::Kicked);
		pallet_validator::OfflineSessionCount::<Runtime>::insert(&kicked_val, 3);

		let im_key = [
			&sp_io::hashing::twox_128(b"ImOnline")[..],
			&sp_io::hashing::twox_128(b"Keys")[..],
		]
		.concat();
		sp_io::storage::set(&im_key, &[1u8; 64]);
		let legacy_validator_key = |item: &[u8]| {
			legacy_item_key(
				item,
				&frame_support::Blake2_128Concat::hash(&sitting[0].encode()),
			)
		};
		let offline_key = legacy_validator_key(b"OfflineThisSession");
		let exempt_key = legacy_validator_key(b"StakeExemptAccounts");
		let last_kick_key = legacy_validator_key(b"LastOfflineKick");
		let granted_key = legacy_validator_key(b"ExemptGrantedSession");
		sp_io::storage::set(&offline_key, &[]);
		sp_io::storage::set(&exempt_key, &[]);
		sp_io::storage::set(&last_kick_key, &10u32.encode());
		sp_io::storage::set(&granted_key, &0u32.encode());

		StorageVersion::new(1).put::<BlockReward>();
		let parent_height = 773_500u32;
		let grandparent_hash = H256::repeat_byte(0x42);
		System::set_block_number(parent_height - 1);
		System::initialize(&parent_height, &grandparent_hash, &Default::default());
		let _ = Treasury::on_initialize(parent_height);
		let inactive_before = Balances::inactive_issuance();
		let active_before = <Balances as Inspect<AccountId>>::active_issuance();
		let paid_free_before = Balances::free_balance(&paid_val);
		let kicked_free_before = Balances::free_balance(&kicked_val);
		let parent_header = System::finalize();
		frame_system::LastRuntimeUpgrade::<Runtime>::kill();
		pallet_grandpa::CurrentSetId::<Runtime>::set(7);
		pallet_grandpa::SetIdSession::<Runtime>::insert(
			7,
			pallet_session::CurrentIndex::<Runtime>::get(),
		);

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

		#[cfg(feature = "try-runtime")]
		let pre = MigrateValidatorEscrowAndRemoveImOnline::pre_upgrade()
			.expect("pre_upgrade succeeds");

		let upgrade_header = Header::new(
			parent_height + 1,
			Default::default(),
			Default::default(),
			parent_header.hash(),
			Default::default(),
		);
		let _ = Executive::initialize_block(&upgrade_header);

		#[cfg(feature = "try-runtime")]
		MigrateValidatorEscrowAndRemoveImOnline::post_upgrade(pre)
			.expect("post_upgrade succeeds");

		let block_weight = System::block_weight().total();
		let max_block = numen_runtime::configs::RuntimeBlockWeights::get().max_block;
		assert!(block_weight.ref_time() > 0 && block_weight.ref_time() <= max_block.ref_time());
		assert_eq!(Validator::on_chain_storage_version(), StorageVersion::new(1));

		let upgraded_queued = pallet_session::QueuedKeys::<Runtime>::get();
		assert_eq!(upgraded_queued.len(), sitting.len());
		for (idx, (who, orig_grandpa)) in originals.iter().enumerate() {
			let upgraded = pallet_session::NextKeys::<Runtime>::get(who)
				.expect("32-byte SessionKeys decodes cleanly");
			assert_eq!(upgraded.encode().len(), GrandpaId::max_encoded_len());
			assert_eq!(&upgraded.grandpa, orig_grandpa);
			assert_eq!(&upgraded_queued[idx].0, who);
			assert_eq!(&upgraded_queued[idx].1.grandpa, orig_grandpa);
			assert_eq!(
				pallet_session::KeyOwner::<Runtime>::get((
					GRANDPA_KEY_TYPE,
					orig_grandpa.encode(),
				)),
				Some(who.clone()),
			);
			assert!(pallet_session::KeyOwner::<Runtime>::get((
				im_online_key_type,
				vec![idx as u8 + 1; 32],
			))
			.is_none());
			assert_eq!(
				ValidatorBonds::<Runtime>::get(who),
				Some(BondInfo {
					amount: 0,
					unlock_block: None,
					status: ValidatorStatus::Active,
				}),
			);
		}
		assert!(sp_io::storage::get(&im_key).is_none());
		for key in [&offline_key, &exempt_key, &last_kick_key, &granted_key] {
			assert!(sp_io::storage::get(key).is_none());
		}

		assert!(Balances::locks(&paid_val).is_empty());
		assert!(Balances::locks(&kicked_val).is_empty());
		assert_eq!(Balances::free_balance(&paid_val), paid_free_before - bond);
		assert_eq!(Balances::free_balance(&kicked_val), kicked_free_before - bond);
		assert_eq!(pallet_validator::OfflineSessionCount::<Runtime>::get(&kicked_val), 0);
		let expected_unlock = expected_unlock_block(parent_height);
		assert_unbonding_scheduled(
			&kicked_val,
			bond,
			ValidatorStatus::Kicked,
			expected_unlock,
			1,
			expected_unlock,
			false,
		);
		assert_eq!(
			ValidatorBonds::<Runtime>::get(&paid_val),
			Some(BondInfo {
				amount: bond,
				unlock_block: None,
				status: ValidatorStatus::Active,
			}),
		);
		assert_escrow_accounting_exact(bond * 2);
		assert_eq!(Balances::inactive_issuance(), inactive_before + bond * 2);
		assert_eq!(<Balances as Inspect<AccountId>>::active_issuance(), active_before - bond * 2);
		assert_eq!(pallet_treasury::Deactivated::<Runtime>::get(), Treasury::pot());

		let anchored = pallet_validator::AnchoredFinality::<Runtime>::get();
		assert_eq!(anchored.block_number, 0);
		assert_eq!(anchored.block_hash, H256::zero());
		assert_eq!(anchored.set_id, 7);
		assert_eq!(anchored.round, 0);
		assert_eq!(pallet_validator::OldestRetainedSetId::<Runtime>::get(), 0);
		let snap = pallet_validator::CurrentSessionSnapshot::<Runtime>::get().expect("snapshot");
		assert_eq!(snap.session_index, pallet_session::CurrentIndex::<Runtime>::get());
		assert_eq!(snap.start_block, expected_aligned_session_start(parent_height));
		assert!(snap.is_migration_grace);
		assert_eq!(snap.total_paid_weight, 0);
		assert_eq!(snap.total_effective_weight, min_weight() * sitting.len() as u64);

		assert_storage_noop!({
			let noop_weight = MigrateValidatorEscrowAndRemoveImOnline::on_runtime_upgrade();
			assert_eq!(noop_weight, <Runtime as frame_system::Config>::DbWeight::get().reads(1));
		});
	});
}

#[test]
fn v0_to_v1_migration_drops_unmigratable_validator_and_skips_stall_in_grace_session() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let sitting = pallet_session::Validators::<Runtime>::get();
		let bond = min_bond();
		let _ = seed_legacy_session_and_locks(&sitting);

		let blocked_desired = Sr25519Keyring::Eve.to_account_id();
		let blocked_pending = Sr25519Keyring::Ferdie.to_account_id();
		for who in [&blocked_desired, &blocked_pending] {
			Balances::set_balance(who, bond * 2);
			<Balances as LockableCurrency<AccountId>>::set_lock(
				*b"vesting ",
				who,
				bond + 1,
				WithdrawReasons::all(),
			);
			write_raw_legacy_lock(who, bond * 2, ValidatorStatus::Active);
			pallet_validator::OfflineSessionCount::<Runtime>::insert(who, 2);
		}
		pallet_validator::DesiredValidators::<Runtime>::mutate(|list| {
			assert_ok!(list.try_push(blocked_desired.clone()));
		});
		pallet_validator::PendingValidators::<Runtime>::mutate(|list| {
			assert_ok!(list.try_push(blocked_pending.clone()));
		});

		let upgrade_parent = session_period() - 2;
		System::set_block_number(upgrade_parent);
		let _ = run_v0_migration();

		assert_escrow_accounting_exact(0);
		let snap = pallet_validator::CurrentSessionSnapshot::<Runtime>::get().expect("snapshot");
		assert_eq!(snap.start_block, expected_aligned_session_start(upgrade_parent));
		assert!(snap.is_migration_grace);

		assert!(ValidatorBonds::<Runtime>::get(&blocked_desired).is_none());
		assert!(pallet_validator::DesiredValidators::<Runtime>::get().contains(&blocked_desired));
		assert!(ValidatorBonds::<Runtime>::get(&blocked_pending).is_none());
		assert!(!pallet_validator::PendingValidators::<Runtime>::get().contains(&blocked_pending));
		for who in [&blocked_desired, &blocked_pending] {
			let lock_ids: Vec<_> = Balances::locks(who).into_iter().map(|l| l.id).collect();
			assert_eq!(lock_ids, vec![*b"vesting "]);
			assert_eq!(Balances::free_balance(who), bond * 2);
			assert_eq!(pallet_validator::OfflineSessionCount::<Runtime>::get(who), 0);
		}

		rotate_to_next_session();
		assert!(!pallet_validator::DesiredValidators::<Runtime>::get().contains(&blocked_desired));
		assert!(!pallet_validator::CurrentSessionSnapshot::<Runtime>::get()
			.unwrap()
			.is_migration_grace);
		assert_eq!(pallet_validator::StalledSessions::<Runtime>::get(), 0);

		rotate_to_next_session();
		assert_eq!(pallet_validator::StalledSessions::<Runtime>::get(), 1);
	});
}

#[test]
fn v0_to_v1_migration_active_bond_transfer_boundaries() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let single_prov_dropped = Sr25519Keyring::Bob.to_account_id();
		let single_prov_migrated = Sr25519Keyring::Charlie.to_account_id();
		let dual_prov_migrated = Sr25519Keyring::Dave.to_account_id();
		let amount_below_min = Sr25519Keyring::Eve.to_account_id();
		let clamped_at_min = Sr25519Keyring::Ferdie.to_account_id();
		let clamped_below_min = AccountId::from([0x41; 32]);
		let bond = min_bond();

		let parent_height = session_period() + 7;
		let alice_key = GrandpaId::from(Ed25519Keyring::Alice.public());
		seed_pure_v0_session_and_grandpa(
			1,
			parent_height,
			&[(alice.clone(), alice_key)],
			0,
			&[(0, 1)],
		);

		// Single provider with `balance == MinBond` leaves `reducible == MinBond - ED` -> dropped.
		Balances::set_balance(&single_prov_dropped, bond);
		assert_eq!(System::providers(&single_prov_dropped), 1);
		write_raw_legacy_lock(&single_prov_dropped, bond, ValidatorStatus::Active);
		pallet_validator::OfflineSessionCount::<Runtime>::insert(&single_prov_dropped, 2);

		// Single provider with `balance == MinBond + ED` leaves `reducible == MinBond` -> migrated.
		Balances::set_balance(&single_prov_migrated, bond + EXISTENTIAL_DEPOSIT);
		assert_eq!(System::providers(&single_prov_migrated), 1);
		write_raw_legacy_lock(&single_prov_migrated, bond, ValidatorStatus::Active);

		// Extra provider with `balance == MinBond` lets `Preservation::Protect` transfer 100%.
		Balances::set_balance(&dual_prov_migrated, bond);
		System::inc_providers(&dual_prov_migrated);
		assert_eq!(System::providers(&dual_prov_migrated), 2);
		write_raw_legacy_lock(&dual_prov_migrated, bond, ValidatorStatus::Active);

		// Legacy `old.amount == MinBond - 1` fails the `MinBond` floor despite ample balance.
		Balances::set_balance(&amount_below_min, bond * 2);
		write_raw_legacy_lock(&amount_below_min, bond - 1, ValidatorStatus::Active);
		pallet_validator::OfflineSessionCount::<Runtime>::insert(&amount_below_min, 1);

		// Overlapping lock clamping `reducible == MinBond` migrates exact `MinBond`.
		Balances::set_balance(&clamped_at_min, bond * 2);
		<Balances as LockableCurrency<AccountId>>::set_lock(
			*b"pyconvot",
			&clamped_at_min,
			bond,
			WithdrawReasons::all(),
		);
		write_raw_legacy_lock(&clamped_at_min, bond * 2, ValidatorStatus::Active);

		// Overlapping lock clamping `reducible == MinBond - 1` drops the active lock.
		Balances::set_balance(&clamped_below_min, bond * 2);
		<Balances as LockableCurrency<AccountId>>::set_lock(
			*b"pyconvot",
			&clamped_below_min,
			bond + 1,
			WithdrawReasons::all(),
		);
		write_raw_legacy_lock(&clamped_below_min, bond * 2, ValidatorStatus::Active);
		pallet_validator::OfflineSessionCount::<Runtime>::insert(&clamped_below_min, 4);

		let _ = run_v0_migration();

		assert!(ValidatorBonds::<Runtime>::get(&single_prov_dropped).is_none());
		assert_eq!(Balances::free_balance(&single_prov_dropped), bond);
		assert!(Balances::locks(&single_prov_dropped).is_empty());
		assert_eq!(pallet_validator::OfflineSessionCount::<Runtime>::get(&single_prov_dropped), 0);

		assert_eq!(
			ValidatorBonds::<Runtime>::get(&single_prov_migrated),
			Some(BondInfo {
				amount: bond,
				unlock_block: None,
				status: ValidatorStatus::Active,
			}),
		);
		assert_eq!(Balances::free_balance(&single_prov_migrated), EXISTENTIAL_DEPOSIT);
		assert!(Balances::locks(&single_prov_migrated).is_empty());

		assert_eq!(
			ValidatorBonds::<Runtime>::get(&dual_prov_migrated),
			Some(BondInfo {
				amount: bond,
				unlock_block: None,
				status: ValidatorStatus::Active,
			}),
		);
		assert_eq!(Balances::free_balance(&dual_prov_migrated), 0);
		assert!(System::account_exists(&dual_prov_migrated));
		assert_eq!(System::providers(&dual_prov_migrated), 1);

		assert!(ValidatorBonds::<Runtime>::get(&amount_below_min).is_none());
		assert_eq!(Balances::free_balance(&amount_below_min), bond * 2);
		assert!(Balances::locks(&amount_below_min).is_empty());
		assert_eq!(pallet_validator::OfflineSessionCount::<Runtime>::get(&amount_below_min), 0);

		assert_eq!(
			ValidatorBonds::<Runtime>::get(&clamped_at_min),
			Some(BondInfo {
				amount: bond,
				unlock_block: None,
				status: ValidatorStatus::Active,
			}),
		);
		assert_eq!(Balances::free_balance(&clamped_at_min), bond);
		let clamped_ok_locks: Vec<_> =
			Balances::locks(&clamped_at_min).into_iter().map(|l| l.id).collect();
		assert_eq!(clamped_ok_locks, vec![*b"pyconvot"]);

		assert!(ValidatorBonds::<Runtime>::get(&clamped_below_min).is_none());
		assert_eq!(Balances::free_balance(&clamped_below_min), bond * 2);
		let clamped_drop_locks: Vec<_> =
			Balances::locks(&clamped_below_min).into_iter().map(|l| l.id).collect();
		assert_eq!(clamped_drop_locks, vec![*b"pyconvot"]);
		assert_eq!(pallet_validator::OfflineSessionCount::<Runtime>::get(&clamped_below_min), 0);

		assert_escrow_accounting_exact(bond * 3);
		let snap = pallet_validator::CurrentSessionSnapshot::<Runtime>::get().expect("snapshot");
		assert_eq!(snap.start_block, expected_aligned_session_start(parent_height));
		assert!(snap.is_migration_grace);
	});
}

#[test]
fn v0_to_v1_migration_non_active_bond_transfer_boundaries() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let sitting_unfunded = Sr25519Keyring::Bob.to_account_id();
		let departed_unfunded = Sr25519Keyring::Charlie.to_account_id();
		let departed_one_plank = Sr25519Keyring::Dave.to_account_id();
		let sitting_one_plank = Sr25519Keyring::Eve.to_account_id();
		let bond = min_bond();

		let parent_height = session_period() + 9;
		let alice_key = GrandpaId::from(Ed25519Keyring::Alice.public());
		let bob_key = GrandpaId::from(Ed25519Keyring::Bob.public());
		let eve_key = GrandpaId::from(Ed25519Keyring::Eve.public());
		seed_pure_v0_session_and_grandpa(
			1,
			parent_height,
			&[
				(alice.clone(), alice_key),
				(sitting_unfunded.clone(), bob_key),
				(sitting_one_plank.clone(), eve_key),
			],
			0,
			&[(0, 1)],
		);

		// `reducible == 0` for non-active locks lands in `unfunded_non_active`:
		// sitting keeps a zero-bond record while departed is removed.
		for who in [&sitting_unfunded, &departed_unfunded] {
			Balances::set_balance(who, bond);
			<Balances as LockableCurrency<AccountId>>::set_lock(
				*b"pyconvot",
				who,
				bond,
				WithdrawReasons::all(),
			);
			write_raw_legacy_lock(who, bond, ValidatorStatus::ExitRequested);
			pallet_validator::OfflineSessionCount::<Runtime>::insert(who, 3);
		}

		// `reducible == 1` meets the 1-plank non-active floor: departed enters unbonding
		// while sitting defers unbonding (`unlock_block == None`).
		Balances::set_balance(&departed_one_plank, bond + 1);
		<Balances as LockableCurrency<AccountId>>::set_lock(
			*b"pyconvot",
			&departed_one_plank,
			bond,
			WithdrawReasons::all(),
		);
		write_raw_legacy_lock(&departed_one_plank, bond, ValidatorStatus::ExitRequested);
		pallet_validator::OfflineSessionCount::<Runtime>::insert(&departed_one_plank, 2);

		Balances::set_balance(&sitting_one_plank, bond + 1);
		<Balances as LockableCurrency<AccountId>>::set_lock(
			*b"pyconvot",
			&sitting_one_plank,
			bond,
			WithdrawReasons::all(),
		);
		write_raw_legacy_lock(&sitting_one_plank, bond, ValidatorStatus::Kicked);
		pallet_validator::OfflineSessionCount::<Runtime>::insert(&sitting_one_plank, 5);

		System::reset_events();
		let _ = run_v0_migration();

		assert_eq!(
			ValidatorBonds::<Runtime>::get(&sitting_unfunded),
			Some(BondInfo {
				amount: 0,
				unlock_block: None,
				status: ValidatorStatus::ExitRequested,
			}),
		);
		assert_eq!(Balances::free_balance(&sitting_unfunded), bond);
		assert_eq!(pallet_validator::OfflineSessionCount::<Runtime>::get(&sitting_unfunded), 0);

		assert!(ValidatorBonds::<Runtime>::get(&departed_unfunded).is_none());
		assert_eq!(Balances::free_balance(&departed_unfunded), bond);
		assert_eq!(pallet_validator::OfflineSessionCount::<Runtime>::get(&departed_unfunded), 0);

		let expected_unlock = expected_unlock_block(parent_height);
		assert_unbonding_scheduled(
			&departed_one_plank,
			1,
			ValidatorStatus::ExitRequested,
			expected_unlock,
			1,
			expected_unlock,
			true,
		);
		assert_eq!(Balances::free_balance(&departed_one_plank), bond);
		assert_eq!(pallet_validator::OfflineSessionCount::<Runtime>::get(&departed_one_plank), 0);

		assert_eq!(
			ValidatorBonds::<Runtime>::get(&sitting_one_plank),
			Some(BondInfo {
				amount: 1,
				unlock_block: None,
				status: ValidatorStatus::Kicked,
			}),
		);
		assert_eq!(Balances::free_balance(&sitting_one_plank), bond);
		assert_eq!(pallet_validator::OfflineSessionCount::<Runtime>::get(&sitting_one_plank), 0);

		assert_escrow_accounting_exact(2);
		let snap = pallet_validator::CurrentSessionSnapshot::<Runtime>::get().expect("snapshot");
		assert_eq!(snap.start_block, expected_aligned_session_start(parent_height));
	});
}

#[cfg(not(feature = "zombienet-runtime"))]
#[test]
fn migration_grace_session_suppresses_offline_counting_without_breaker() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let members = [
			(Sr25519Keyring::Alice, Ed25519Keyring::Alice),
			(Sr25519Keyring::Bob, Ed25519Keyring::Bob),
			(Sr25519Keyring::Charlie, Ed25519Keyring::Charlie),
			(Sr25519Keyring::Dave, Ed25519Keyring::Dave),
			(Sr25519Keyring::Eve, Ed25519Keyring::Eve),
		];
		let min_active: u32 =
			<Runtime as pallet_validator::Config>::MinActiveValidatorsForOfflineKick::get();
		assert!(members.len() as u32 > min_active);

		let bond = min_bond();
		let period = session_period();
		let sitting: Vec<(AccountId, GrandpaId)> = members
			.iter()
			.map(|(sr, ed)| (sr.to_account_id(), GrandpaId::from(ed.public())))
			.collect();
		for (sr, _) in &members[1..] {
			let who = sr.to_account_id();
			grant_qualified_identity(&who);
			Balances::set_balance(&who, bond * 2);
		}
		seed_pure_v0_session_and_grandpa(2, period * 2, &sitting, 1, &[(0, 0), (1, 2)]);
		for (sr, _) in &members[1..] {
			write_raw_legacy_lock(&sr.to_account_id(), bond, ValidatorStatus::Active);
		}

		let _ = run_v0_migration();
		assert_escrow_accounting_exact(bond * 4);
		let snap = pallet_validator::CurrentSessionSnapshot::<Runtime>::get().expect("snapshot");
		assert_eq!(snap.start_block, period * 2);
		assert!(snap.is_migration_grace);

		let qualify_first_four = |round: u64| {
			let mut schedule = Vec::new();
			for (sr, ed) in &members[..4] {
				let who = sr.to_account_id();
				let (s, b0, b1) = Validator::challenge_blocks_for(&who).expect("scheduled");
				schedule.push((b0, s, 0u8, *ed));
				schedule.push((b1, s, 1u8, *ed));
			}
			schedule.sort_by_key(|(b, _, _, _)| *b);
			for (b, s, slot, ed) in schedule {
				let bh = H256::from(sp_io::hashing::blake2_256(&b.to_le_bytes()));
				frame_system::BlockHash::<Runtime>::insert(b, bh);
				if System::block_number() <= b {
					System::set_block_number(b + 1);
				}
				let digest = H256::repeat_byte(slot ^ 0x5A);
				let payload = pallet_validator::state_challenge_payload(s, slot, b, bh, digest);
				let sig = GrandpaSig::from(ed.pair().sign(&payload));
				assert_ok!(Validator::submit_state_proof(
					RuntimeOrigin::none(),
					pallet_validator::StateProofInput {
						session_index: s,
						slot,
						challenge_block: b,
						block_hash: bh,
						digest,
					},
					sig,
					GrandpaId::from(ed.public()),
				));
			}
			let commit_block = System::block_number();
			let commit_hash = H256::from(sp_io::hashing::blake2_256(&commit_block.to_le_bytes()));
			frame_system::BlockHash::<Runtime>::insert(commit_block, commit_hash);
			System::set_block_number(commit_block + 1);
			let set_id = Validator::active_grandpa_set_id();
			let commit = sign_test_commit(
				set_id,
				round,
				commit_block,
				commit_hash,
				&[
					Ed25519Keyring::Alice,
					Ed25519Keyring::Bob,
					Ed25519Keyring::Charlie,
					Ed25519Keyring::Dave,
				],
			);
			assert_ok!(Validator::anchor_grandpa_commit(
				RuntimeOrigin::none(),
				set_id,
				round,
				commit.into(),
				BoundedVec::default(),
			));
		};

		let eve = Sr25519Keyring::Eve.to_account_id();

		qualify_first_four(1);
		System::reset_events();
		rotate_to_next_session();
		Grandpa::on_finalize(System::block_number());
		assert!(!pallet_validator::CurrentSessionSnapshot::<Runtime>::get()
			.unwrap()
			.is_migration_grace);
		assert_eq!(pallet_validator::OfflineSessionCount::<Runtime>::get(&eve), 0);
		assert!(!System::events().iter().any(|r| matches!(
			r.event,
			RuntimeEvent::Validator(pallet_validator::Event::OfflineKickCircuitBreakerTriggered { .. })
		)));

		qualify_first_four(2);
		rotate_to_next_session();
		Grandpa::on_finalize(System::block_number());
		assert_eq!(pallet_validator::OfflineSessionCount::<Runtime>::get(&eve), 1);
	});
}

#[test]
fn v0_to_v1_migration_seeds_authority_sets_escrows_equivocator_bonds_and_protects_accounts() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let charlie = Sr25519Keyring::Charlie.to_account_id();
		let dave = Sr25519Keyring::Dave.to_account_id();
		let eve = Sr25519Keyring::Eve.to_account_id();
		let ferdie = Sr25519Keyring::Ferdie.to_account_id();
		let bond = min_bond();
		let period = session_period();
		let parent_height = period * 2 + 5;

		let alice_live_key = GrandpaId::from(Ed25519Keyring::Alice.public());
		let alice_rotated_key = GrandpaId::from(Ed25519Keyring::Ferdie.public());
		let bob_live_key = GrandpaId::from(Ed25519Keyring::Bob.public());

		seed_pure_v0_session_and_grandpa(
			2,
			parent_height,
			&[
				(alice.clone(), alice_live_key.clone()),
				(bob.clone(), bob_live_key.clone()),
			],
			12,
			&[(10, 0), (11, 1), (12, 2)],
		);

		// Alice rotated `NextKeys`/`QueuedKeys` mid-session while `Grandpa::Authorities` keeps `alice_live_key`.
		pallet_session::KeyOwner::<Runtime>::remove((GRANDPA_KEY_TYPE, alice_live_key.encode()));
		write_raw_legacy_next_keys(&alice, &alice_rotated_key, 0xA2);
		write_raw_legacy_queued_keys(&[
			(alice.clone(), alice_rotated_key, 0xA2),
			(bob.clone(), bob_live_key.clone(), 0x02),
		]);

		// Charlie holds exact `bond` with an extra provider (`Preservation::Protect` transfers 100%).
		Balances::set_balance(&charlie, bond);
		System::inc_providers(&charlie);
		write_raw_legacy_lock(&charlie, bond, ValidatorStatus::Active);

		// Dave is non-sitting ExitRequested with non-zero lock -> moves to escrow & schedules unbonding.
		Balances::set_balance(&dave, bond * 2);
		write_raw_legacy_lock(&dave, bond, ValidatorStatus::ExitRequested);

		// Ferdie is non-sitting Active with `EquivocationThisSession` -> Kicked + unbonding + cooldown.
		Balances::set_balance(&ferdie, bond * 2);
		write_raw_legacy_lock(&ferdie, bond, ValidatorStatus::Active);
		let eq_ferdie_key = legacy_item_key(
			b"EquivocationThisSession",
			&frame_support::Blake2_128Concat::hash(&ferdie.encode()),
		);
		sp_io::storage::set(&eq_ferdie_key, &[]);

		let eq_this_sess_key = legacy_item_key(
			b"EquivocationThisSession",
			&frame_support::Blake2_128Concat::hash(&bob.encode()),
		);
		sp_io::storage::set(&eq_this_sess_key, &[]);
		pallet_validator::OfflineSessionCount::<Runtime>::insert(&bob, 3);
		write_raw_legacy_lock(&eve, 0, ValidatorStatus::Kicked);
		pallet_validator::OfflineSessionCount::<Runtime>::insert(&eve, 2);

		let eq_sessions_key = legacy_item_key(
			b"EquivocatedSessions",
			&frame_support::Blake2_128Concat::hash(&(1u32, &eve).encode()),
		);
		sp_io::storage::set(&eq_sessions_key, &[]);

		let state_fraud_key = legacy_item_key(
			b"StateFraudThisSession",
			&frame_support::Blake2_128Concat::hash(&bob.encode()),
		);
		let reported_eq_key = legacy_item_key(
			b"ReportedEquivocations",
			&frame_support::Identity::hash(&H256::repeat_byte(0x11).encode()),
		);
		sp_io::storage::set(&state_fraud_key, &[]);
		sp_io::storage::set(&reported_eq_key, &[]);

		System::reset_events();
		let _ = run_v0_migration();

		let active_set = Validator::active_grandpa_set_id();
		assert_eq!(active_set, 12);
		let alice_proof = GrandpaSetEquivocationSystem::prove_for_set(active_set, &alice_live_key)
			.expect("migrated active set proves Alice live key");
		let bob_proof = GrandpaSetEquivocationSystem::prove_for_set(active_set, &bob_live_key)
			.expect("migrated active set proves Bob live key");
		assert_eq!(alice_proof.validator_count, 2);
		assert_eq!(bob_proof.validator_count, 2);
		let active_rec = pallet_validator::GrandpaAuthoritySets::<Runtime>::get(active_set).unwrap();
		assert!(active_rec
			.members
			.iter()
			.any(|m| m.owner == Some(alice.clone()) && m.authority_id == alice_live_key));
		assert!(active_rec
			.members
			.iter()
			.any(|m| m.owner == Some(bob.clone()) && m.authority_id == bob_live_key));

		assert_eq!(ValidatorBonds::<Runtime>::get(&charlie).unwrap().amount, bond);
		assert_eq!(Balances::free_balance(&charlie), 0);
		assert!(System::account_exists(&charlie));
		assert_eq!(System::providers(&charlie), 1);

		let expected_unlock = expected_unlock_block(parent_height);
		assert_unbonding_scheduled(
			&dave,
			bond,
			ValidatorStatus::ExitRequested,
			expected_unlock,
			2,
			expected_unlock,
			true,
		);
		assert_eq!(Balances::free_balance(&dave), bond);

		assert_unbonding_scheduled(
			&ferdie,
			bond,
			ValidatorStatus::Kicked,
			expected_unlock,
			2,
			expected_unlock,
			true,
		);
		assert_eq!(Balances::free_balance(&ferdie), bond);
		assert!(Balances::locks(&ferdie).is_empty());
		let expected_cooldown = parent_height + rejoin_cooldown_period();
		assert_eq!(pallet_validator::RejoinCooldown::<Runtime>::get(&ferdie), Some(expected_cooldown));

		for key in [&eq_this_sess_key, &eq_ferdie_key, &eq_sessions_key, &state_fraud_key, &reported_eq_key] {
			assert!(sp_io::storage::get(key).is_none());
		}
		assert_eq!(
			ValidatorBonds::<Runtime>::get(&bob),
			Some(BondInfo {
				amount: 0,
				unlock_block: None,
				status: ValidatorStatus::Kicked,
			}),
		);
		assert_eq!(pallet_validator::RejoinCooldown::<Runtime>::get(&bob), Some(expected_cooldown));
		assert_eq!(pallet_validator::OfflineSessionCount::<Runtime>::get(&bob), 0);
		assert!(!pallet_validator::SessionValidators::<Runtime>::contains_key(&bob));
		assert!(pallet_validator::SessionGrandpaOwner::<Runtime>::get(&bob_live_key).is_none());
		assert!(ValidatorBonds::<Runtime>::get(&eve).is_none());
		assert_eq!(pallet_validator::OfflineSessionCount::<Runtime>::get(&eve), 0);
		assert!(!pallet_validator::EquivocatedSetIds::<Runtime>::contains_key(10, &eve));
		assert!(pallet_validator::EquivocatedSetIds::<Runtime>::contains_key(11, &eve));
		assert!(!pallet_validator::EquivocatedSetIds::<Runtime>::contains_key(12, &eve));

		assert_escrow_accounting_exact(bond * 3);
		let snap = pallet_validator::CurrentSessionSnapshot::<Runtime>::get().expect("snapshot");
		assert_eq!(snap.start_block, expected_aligned_session_start(parent_height));
	});
}

#[test]
fn migration_clears_ambiguous_reordered_grandpa_owners_and_keeps_sitting_zero_exit() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let period = session_period();
		let parent_height = period * 2 + 3;

		let alice_live = GrandpaId::from(Ed25519Keyring::Alice.public());
		let bob_live = GrandpaId::from(Ed25519Keyring::Bob.public());
		let reordered = vec![
			(bob.clone(), bob_live.clone()),
			(alice.clone(), alice_live.clone()),
		];

		// Contiguous `SetIdSession` keeps `live_same_lineage == true` so the test
		// exercises `scrub_partial_sitting_matches` clearing misordered slots to `None`.
		seed_pure_v0_session_and_grandpa(
			2,
			parent_height,
			&reordered,
			12,
			&[(11, 1), (12, 2)],
		);
		pallet_grandpa::Authorities::<Runtime>::put(
			frame_support::WeakBoundedVec::try_from(vec![
				(alice_live.clone(), 1u64),
				(bob_live.clone(), 1u64),
			])
			.expect("two authorities fit"),
		);
		write_raw_legacy_lock(&bob, 0, ValidatorStatus::ExitRequested);
		pallet_validator::OfflineSessionCount::<Runtime>::insert(&bob, 4);

		let _ = run_v0_migration();

		assert_escrow_accounting_exact(0);
		assert_eq!(
			pallet_validator::SessionGrandpaOwner::<Runtime>::get(&alice_live),
			Some(alice.clone()),
		);
		assert_eq!(
			pallet_validator::SessionGrandpaOwner::<Runtime>::get(&bob_live),
			Some(bob.clone()),
		);
		let set12 = pallet_validator::GrandpaAuthoritySets::<Runtime>::get(12).expect("active set 12");
		assert_eq!(set12.members[0].authority_id, alice_live);
		assert_eq!(set12.members[0].owner, None);
		assert_eq!(set12.members[1].authority_id, bob_live);
		assert_eq!(set12.members[1].owner, None);
		assert_eq!(
			ValidatorBonds::<Runtime>::get(&bob),
			Some(BondInfo {
				amount: 0,
				unlock_block: None,
				status: ValidatorStatus::ExitRequested,
			}),
		);
		assert_eq!(pallet_validator::OfflineSessionCount::<Runtime>::get(&bob), 0);
		let snap = pallet_validator::CurrentSessionSnapshot::<Runtime>::get().expect("snapshot");
		assert_eq!(snap.start_block, expected_aligned_session_start(parent_height));
	});
}

#[test]
fn migration_equivocated_sessions_backfill_requires_contiguous_set_ids() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let charlie = Sr25519Keyring::Charlie.to_account_id();
		let dave = Sr25519Keyring::Dave.to_account_id();
		let eve = Sr25519Keyring::Eve.to_account_id();
		let period = session_period();
		let parent_height = period * 4 + 4;

		let alice_key = GrandpaId::from(Ed25519Keyring::Alice.public());
		seed_pure_v0_session_and_grandpa(
			4,
			parent_height,
			&[(alice.clone(), alice_key)],
			3,
			&[(0, 0), (1, 3), (3, 4)],
		);

		let eq_keys: Vec<Vec<u8>> = [
			(0u32, &alice),
			(2u32, &bob),
			(3u32, &eve),
			(4u32, &charlie),
			(5u32, &dave),
		]
		.into_iter()
		.map(|(sess, who)| {
			let key = legacy_item_key(
				b"EquivocatedSessions",
				&frame_support::Blake2_128Concat::hash(&(sess, who).encode()),
			);
			sp_io::storage::set(&key, &[]);
			key
		})
		.collect();

		let _ = run_v0_migration();

		assert_escrow_accounting_exact(0);
		for key in &eq_keys {
			assert!(sp_io::storage::get(key).is_none());
		}
		assert_eq!(pallet_validator::OldestRetainedSetId::<Runtime>::get(), 0);
		assert_eq!(pallet_validator::EquivocatedSetIds::<Runtime>::iter().count(), 3);
		assert!(pallet_validator::EquivocatedSetIds::<Runtime>::contains_key(0, &alice));
		assert!(pallet_validator::EquivocatedSetIds::<Runtime>::contains_key(1, &bob));
		assert!(pallet_validator::EquivocatedSetIds::<Runtime>::contains_key(1, &eve));
		assert!(!pallet_validator::EquivocatedSetIds::<Runtime>::contains_key(3, &charlie));
		assert!(!pallet_validator::EquivocatedSetIds::<Runtime>::contains_key(3, &dave));
	});

	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let period = session_period();
		let parent_height = period * 7 + 4;

		let alice_key = GrandpaId::from(Ed25519Keyring::Alice.public());
		seed_pure_v0_session_and_grandpa(
			7,
			parent_height,
			&[(alice.clone(), alice_key)],
			11,
			&[(10, 5), (11, 7)],
		);

		let eq_keys: Vec<Vec<u8>> = [(5u32, &alice), (6u32, &bob)]
			.into_iter()
			.map(|(sess, who)| {
				let key = legacy_item_key(
					b"EquivocatedSessions",
					&frame_support::Blake2_128Concat::hash(&(sess, who).encode()),
				);
				sp_io::storage::set(&key, &[]);
				key
			})
			.collect();

		let _ = run_v0_migration();

		assert_escrow_accounting_exact(0);
		for key in &eq_keys {
			assert!(sp_io::storage::get(key).is_none());
		}
		assert_eq!(pallet_validator::OldestRetainedSetId::<Runtime>::get(), 10);
		assert_eq!(pallet_validator::EquivocatedSetIds::<Runtime>::iter().count(), 1);
		assert!(!pallet_validator::EquivocatedSetIds::<Runtime>::contains_key(10, &alice));
		assert!(pallet_validator::EquivocatedSetIds::<Runtime>::contains_key(11, &bob));
	});
}

fn seed_departed_grandpa_authorities() -> sp_session::MembershipProof {
	let alice = Sr25519Keyring::Alice.to_account_id();
	let bob = Sr25519Keyring::Bob.to_account_id();
	let charlie = Sr25519Keyring::Charlie.to_account_id();
	let dave = Sr25519Keyring::Dave.to_account_id();
	let bond = min_bond();
	let period = session_period();
	let parent_height = period * 2 + 6;

	for who in [&alice, &bob, &charlie, &dave] {
		Balances::set_balance(who, bond * 4);
	}
	let alice_live = GrandpaId::from(Ed25519Keyring::Alice.public());
	let bob_live = GrandpaId::from(Ed25519Keyring::Bob.public());
	let charlie_key = GrandpaId::from(Ed25519Keyring::Charlie.public());
	let dave_key = GrandpaId::from(Ed25519Keyring::Dave.public());

	// `Session::Validators` and `QueuedKeys` rotated to `[Charlie, Dave]` while
	// `Grandpa::Authorities` still holds `[alice_live, bob_live]`.
	seed_pure_v0_session_and_grandpa(
		2,
		parent_height,
		&[
			(charlie.clone(), charlie_key.clone()),
			(dave.clone(), dave_key.clone()),
		],
		1,
		&[(0, 0), (1, 2)],
	);
	write_raw_legacy_next_keys(&alice, &alice_live, 0xA1);
	write_raw_legacy_next_keys(&bob, &bob_live, 0xB1);
	write_raw_legacy_lock(&alice, bond, ValidatorStatus::ExitRequested);
	write_raw_legacy_lock(&bob, bond, ValidatorStatus::Kicked);
	let (root, proof) = build_v0_historical_session_proof(
		1,
		&[
			(alice.clone(), alice_live.clone()),
			(bob.clone(), bob_live.clone()),
		],
		&alice_live,
	);
	let (current, _) = build_v0_historical_session_proof(
		2,
		&[
			(charlie.clone(), charlie_key.clone()),
			(dave.clone(), dave_key.clone()),
		],
		&charlie_key,
	);
	assert_ne!(root, current);
	pallet_session::historical::HistoricalSessions::<Runtime>::insert(1, (root, 2));
	pallet_session::historical::HistoricalSessions::<Runtime>::insert(2, (current, 2));
	pallet_grandpa::Authorities::<Runtime>::put(
		frame_support::WeakBoundedVec::try_from(vec![
			(alice_live.clone(), 1u64),
			(bob_live.clone(), 1u64),
		])
		.expect("two authorities fit"),
	);
	proof
}

#[test]
fn migration_keeps_departed_grandpa_authorities_slashable_by_historical_proof() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let proof = seed_departed_grandpa_authorities();
		equivocation::seed_legacy_predecessor(&proof);
		let parent_height = System::block_number();
		let period = session_period();
		let bond = min_bond();
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let charlie = Sr25519Keyring::Charlie.to_account_id();
		let dave = Sr25519Keyring::Dave.to_account_id();
		let alice_live = GrandpaId::from(Ed25519Keyring::Alice.public());
		let bob_live = GrandpaId::from(Ed25519Keyring::Bob.public());
		let charlie_key = GrandpaId::from(Ed25519Keyring::Charlie.public());
		let dave_key = GrandpaId::from(Ed25519Keyring::Dave.public());
		let _ = run_v0_migration();

		assert_escrow_accounting_exact(bond * 2);
		assert_eq!(Balances::free_balance(&alice), bond * 3);
		assert_eq!(Balances::free_balance(&bob), bond * 3);
		let active_set = Validator::active_grandpa_set_id();
		let active_rec =
			pallet_validator::GrandpaAuthoritySets::<Runtime>::get(active_set).expect("active set");
		assert_eq!(active_rec.members[0].authority_id, alice_live);
		assert_eq!(active_rec.members[0].owner, None);
		assert_eq!(active_rec.members[1].authority_id, bob_live);
		assert_eq!(active_rec.members[1].owner, None);
		assert_eq!(
			pallet_validator::SessionGrandpaOwner::<Runtime>::get(&charlie_key),
			Some(charlie),
		);
		assert_eq!(
			pallet_validator::SessionGrandpaOwner::<Runtime>::get(&dave_key),
			Some(dave),
		);
		assert!(pallet_validator::SessionGrandpaOwner::<Runtime>::get(&alice_live).is_none());
		assert!(pallet_validator::SessionGrandpaOwner::<Runtime>::get(&bob_live).is_none());
		let snap = pallet_validator::CurrentSessionSnapshot::<Runtime>::get().expect("snapshot");
		assert_eq!(
			snap.start_block,
			expected_aligned_session_start(parent_height)
		);
		assert!(GrandpaSetEquivocationSystem::prove_for_set(active_set, &alice_live).is_none());
		let unlock = expected_unlock_block(parent_height);
		assert_unbonding_scheduled(
			&alice,
			bond,
			ValidatorStatus::ExitRequested,
			unlock,
			2,
			unlock,
			true,
		);
		assert_unbonding_scheduled(&bob, bond, ValidatorStatus::Kicked, unlock, 2, unlock, true);

		let eq = build_prevote_equivocation_proof(active_set, 1, Ed25519Keyring::Alice, period);
		let treasury = Balances::free_balance(TreasuryAccount::get());
		assert_ok!(Grandpa::report_equivocation(
			RuntimeOrigin::signed(Sr25519Keyring::Eve.to_account_id()),
			Box::new(eq),
			proof,
		));
		assert_eq!(
			Balances::free_balance(TreasuryAccount::get()),
			treasury + bond
		);
		assert_escrow_accounting_exact(bond);
		assert!(!ValidatorBonds::<Runtime>::contains_key(&alice));
		assert!(!pallet_validator::UnbondingAt::<Runtime>::contains_key(
			unlock, &alice
		));
		assert_unbonding_scheduled(
			&bob,
			bond,
			ValidatorStatus::Kicked,
			unlock,
			1,
			unlock,
			false,
		);
		assert_equivocation_events(&alice, bond);
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn boundary_upgrade_pays_grace_rewards_clamps_overlapping_locks_and_preserves_v0_proof() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let dave = Sr25519Keyring::Dave.to_account_id();
		let reporter = Sr25519Keyring::Eve.to_account_id();
		let bond = min_bond();
		let period = session_period();

		let alice_gran = GrandpaId::from(Ed25519Keyring::Alice.public());
		let dave_gran = GrandpaId::from(Ed25519Keyring::Dave.public());
		Balances::set_balance(&alice, bond * 5);
		Balances::set_balance(&reporter, bond);

		let upgrade_block = period * 3;
		let parent_height = upgrade_block - 1;
		seed_pure_v0_session_and_grandpa(
			2,
			parent_height - 1,
			&[
				(alice.clone(), alice_gran.clone()),
				(dave.clone(), dave_gran.clone()),
			],
			1,
			&[(0, 0), (1, 2)],
		);
		StorageVersion::new(1).put::<BlockReward>();

		let desired_dave = bond + bond / 2;
		let overlap_gov_lock = bond / 4;
		let expected_dave_escrow = desired_dave - overlap_gov_lock;
		assert!(expected_dave_escrow >= bond);
		Balances::set_balance(&dave, desired_dave);
		<Balances as LockableCurrency<AccountId>>::set_lock(
			*b"pyconvot",
			&dave,
			overlap_gov_lock,
			WithdrawReasons::all(),
		);
		write_raw_legacy_lock(&dave, desired_dave, ValidatorStatus::Active);

		let reward_pot = ValidatorPotAccount::get();
		let grace_reward = 60 * UNIT;
		Balances::set_balance(&reward_pot, EXISTENTIAL_DEPOSIT + grace_reward);

		let grandparent_hash = H256::repeat_byte(0x31);
		System::initialize(&parent_height, &grandparent_hash, &Default::default());
		let _ = Treasury::on_initialize(parent_height);

		let (v0_root, v0_proof) = build_v0_historical_session_proof(
			0,
			&[(alice.clone(), alice_gran.clone()), (dave.clone(), dave_gran)],
			&alice_gran,
		);
		assert!(!v0_proof.trie_nodes.is_empty());
		pallet_session::historical::HistoricalSessions::<Runtime>::insert(0, (v0_root, 2));

		let parent_header = System::finalize();
		frame_system::LastRuntimeUpgrade::<Runtime>::kill();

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

		let dave_free_before = Balances::free_balance(&dave);
		let upgrade_header = Header::new(
			upgrade_block,
			Default::default(),
			Default::default(),
			parent_header.hash(),
			Default::default(),
		);
		let _ = Executive::initialize_block(&upgrade_header);

		let block_weight = System::block_weight().total();
		assert!(block_weight.ref_time() > 0);
		assert_eq!(
			ValidatorBonds::<Runtime>::get(&dave),
			Some(BondInfo {
				amount: expected_dave_escrow,
				unlock_block: None,
				status: ValidatorStatus::Active,
			}),
		);
		assert_eq!(
			Balances::free_balance(&dave),
			dave_free_before - expected_dave_escrow + grace_reward,
		);
		assert_eq!(Balances::free_balance(&reward_pot), EXISTENTIAL_DEPOSIT);
		assert_escrow_accounting_exact(expected_dave_escrow);
		assert_eq!(pallet_treasury::Deactivated::<Runtime>::get(), Treasury::pot());
		assert_eq!(pallet_validator::StalledSessions::<Runtime>::get(), 0);

		let post_snap = pallet_validator::CurrentSessionSnapshot::<Runtime>::get().unwrap();
		assert_eq!(post_snap.start_block, upgrade_block);
		assert!(!post_snap.is_migration_grace);

		assert!(!pallet_validator::GrandpaAuthoritySets::<Runtime>::contains_key(0));
		assert!(GrandpaSetEquivocationSystem::prove_for_set(0, &alice_gran).is_none());

		let eq_alice = build_prevote_equivocation_proof(
			0,
			9,
			Ed25519Keyring::Alice,
			upgrade_block,
		);
		assert_ok!(Grandpa::report_equivocation(
			RuntimeOrigin::signed(reporter),
			Box::new(eq_alice),
			v0_proof,
		));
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
			Some(upgrade_block + rejoin_cooldown_period()),
		);
		assert_escrow_accounting_exact(expected_dave_escrow);
	});
}

fn legacy_heartbeat_key() -> Vec<u8> {
	[
		&sp_io::hashing::twox_128(b"ImOnline")[..],
		&sp_io::hashing::twox_128(b"ReceivedHeartbeats")[..],
	]
	.concat()
}

fn seed_forced_upgrade_parent() -> (Header, sp_session::MembershipProof) {
	let alice = Sr25519Keyring::Alice.to_account_id();
	let bob = Sr25519Keyring::Bob.to_account_id();
	let charlie = Sr25519Keyring::Charlie.to_account_id();
	let dave = Sr25519Keyring::Dave.to_account_id();
	let reporter = Sr25519Keyring::Eve.to_account_id();
	let bond = min_bond();
	let period = session_period();

	for who in [&alice, &bob, &charlie, &dave] {
		Balances::set_balance(who, bond * 4);
	}
	Balances::set_balance(&reporter, bond);
	Balances::set_balance(
		&TreasuryAccount::get(),
		TREASURY_GENESIS_BURN + 10_000_000 * UNIT,
	);

	let alice_active_key = GrandpaId::from(Ed25519Keyring::Alice.public());
	let bob_purged_active_key = GrandpaId::from(Ed25519Keyring::Bob.public());
	let alice_pending_key = GrandpaId::from(Ed25519Keyring::Charlie.public());
	let charlie_purged_pending_key = GrandpaId::from(Ed25519Keyring::Ferdie.public());
	let dave_queued_key = GrandpaId::from(Ed25519Keyring::Dave.public());

	let parent_height = period * 2 + 3;
	seed_pure_v0_session_and_grandpa(
		2,
		parent_height - 1,
		&[
			(alice.clone(), alice_pending_key.clone()),
			(charlie.clone(), charlie_purged_pending_key.clone()),
		],
		5,
		&[(3, 0), (4, 1), (5, 2)],
	);
	// Charlie purged after entering the sitting set. Dave is already queued to replace him.
	pallet_session::NextKeys::<Runtime>::remove(&charlie);
	pallet_session::KeyOwner::<Runtime>::remove((
		GRANDPA_KEY_TYPE,
		charlie_purged_pending_key.encode(),
	));
	pallet_session::KeyOwner::<Runtime>::remove((
		sp_core::crypto::KeyTypeId(*b"imon"),
		vec![2u8; 32],
	));
	pallet_validator::DesiredValidators::<Runtime>::put(
		BoundedVec::try_from(vec![alice.clone(), dave.clone()]).unwrap(),
	);
	StorageVersion::new(0).put::<BlockReward>();
	pallet_reward::BurnUntil::<Runtime>::kill();

	write_raw_legacy_next_keys(&dave, &dave_queued_key, 0xD1);
	assert!(
		pallet_session::KeyOwner::<Runtime>::get((
			GRANDPA_KEY_TYPE,
			bob_purged_active_key.encode(),
		))
		.is_none()
	);
	assert!(
		pallet_session::KeyOwner::<Runtime>::get((
			GRANDPA_KEY_TYPE,
			charlie_purged_pending_key.encode(),
		))
		.is_none()
	);

	write_raw_legacy_queued_keys(&[
		(alice.clone(), alice_pending_key.clone(), 1),
		(dave.clone(), dave_queued_key, 0xD1),
	]);

	sp_io::storage::set(&legacy_heartbeat_key(), &[0xEEu8; 32]);

	for (who, status) in [
		(&alice, ValidatorStatus::Active),
		(&bob, ValidatorStatus::ExitRequested),
		(&charlie, ValidatorStatus::ExitRequested),
		(&dave, ValidatorStatus::Active),
	] {
		write_raw_legacy_lock(who, bond, status);
	}

	pallet_grandpa::Authorities::<Runtime>::put(
		frame_support::WeakBoundedVec::try_from(vec![
			(alice_active_key.clone(), 1u64),
			(bob_purged_active_key.clone(), 1u64),
		])
		.unwrap(),
	);
	let scheduled_at = period * 2;
	let forced_median = period;
	pallet_grandpa::PendingChange::<Runtime>::put(pallet_grandpa::StoredPendingChange {
		scheduled_at,
		delay: 5,
		next_authorities: frame_support::WeakBoundedVec::try_from(vec![
			(alice_pending_key.clone(), 1u64),
			(charlie_purged_pending_key.clone(), 1u64),
		])
		.unwrap(),
		forced: Some(forced_median),
	});

	let (v0_root, bob_v0_proof) = build_v0_historical_session_proof(
		1,
		&[
			(alice.clone(), alice_active_key.clone()),
			(bob.clone(), bob_purged_active_key.clone()),
		],
		&bob_purged_active_key,
	);
	pallet_session::historical::HistoricalSessions::<Runtime>::insert(1, (v0_root, 2));

	let grandparent_hash = H256::repeat_byte(0x41);
	System::initialize(&parent_height, &grandparent_hash, &Default::default());
	let _ = Treasury::on_initialize(parent_height);
	let parent_header = System::finalize();
	frame_system::LastRuntimeUpgrade::<Runtime>::kill();
	(parent_header, bob_v0_proof)
}

fn initialize_forced_upgrade(parent_header: &Header) {
	let parent_height = *parent_header.number();
	let upgrade_block = parent_height + 1;
	let upgrade_header = Header::new(
		upgrade_block,
		Default::default(),
		Default::default(),
		parent_header.hash(),
		Default::default(),
	);
	let _ = Executive::initialize_block(&upgrade_header);
	assert!(pallet_grandpa::PendingChange::<Runtime>::exists());
	assert_eq!(Validator::active_grandpa_set_id(), 4);
	#[cfg(feature = "try-runtime")]
	assert_ok!(Validator::do_try_state());
}

#[cfg(feature = "try-runtime")]
#[test]
fn pre_upgrade_rejects_a_pending_forced_change() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		seed_forced_upgrade_parent();
		assert_eq!(
			MigrateValidatorEscrowAndRemoveImOnline::pre_upgrade(),
			Err(
				"cannot run validator escrow migration while Grandpa::PendingChange is active"
					.into(),
			),
		);
		let _ = frame_support::storage::with_storage_layer(
			|| -> Result<(), sp_runtime::DispatchError> {
				assert!(
					Executive::try_runtime_upgrade(frame_support::traits::UpgradeCheckSelect::All,)
						.is_err()
				);
				assert_eq!(
					BlockReward::on_chain_storage_version(),
					StorageVersion::new(1)
				);
				assert_eq!(
					Validator::on_chain_storage_version(),
					StorageVersion::new(0)
				);
				Err(sp_runtime::DispatchError::Other("rollback"))
			},
		);
	});
}

#[test]
fn forced_upgrade_executes_the_burn_and_escrow_migrations() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let (parent, _) = seed_forced_upgrade_parent();
		let issuance_before = Balances::total_issuance();
		let parent_height = *parent.number();
		let bond = min_bond();
		assert!(sp_io::storage::exists(&legacy_heartbeat_key()));
		initialize_forced_upgrade(&parent);
		assert_eq!(
			BlockReward::on_chain_storage_version(),
			StorageVersion::new(1)
		);
		assert_eq!(
			Validator::on_chain_storage_version(),
			StorageVersion::new(1)
		);
		assert_eq!(
			pallet_reward::BurnUntil::<Runtime>::get(),
			burn_until_for_parent(parent_height),
		);
		assert_eq!(
			Balances::total_issuance(),
			issuance_before - TREASURY_GENESIS_BURN
		);
		assert_eq!(
			pallet_treasury::Deactivated::<Runtime>::get(),
			Treasury::pot()
		);
		assert_escrow_accounting_exact(bond * 4);
		assert!(!sp_io::storage::exists(&legacy_heartbeat_key()));
		let snap = pallet_validator::CurrentSessionSnapshot::<Runtime>::get().expect("snapshot");
		assert_eq!(
			snap.start_block,
			expected_aligned_session_start(parent_height)
		);
		let anchored = pallet_validator::AnchoredFinality::<Runtime>::get();
		assert_eq!(anchored.block_number, 0);
		assert_eq!(anchored.set_id, 4);
		assert_eq!(pallet_validator::OldestRetainedSetId::<Runtime>::get(), 3);
	});
}

#[test]
fn migrated_forced_authorities_enact_on_the_scheduled_block() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let (parent, _) = seed_forced_upgrade_parent();
		initialize_forced_upgrade(&parent);
		let scheduled_at = session_period() * 2;
		let forced_median = session_period();
		let alice = Sr25519Keyring::Alice.to_account_id();
		let alice_active_key = GrandpaId::from(Ed25519Keyring::Alice.public());
		let bob_purged_active_key = GrandpaId::from(Ed25519Keyring::Bob.public());
		let alice_pending_key = GrandpaId::from(Ed25519Keyring::Charlie.public());
		let charlie_purged_pending_key = GrandpaId::from(Ed25519Keyring::Ferdie.public());
		let set4 = pallet_validator::GrandpaAuthoritySets::<Runtime>::get(4).expect("active set 4");
		assert_eq!(set4.end_block, Some(scheduled_at + 5));
		assert_eq!(
			pallet_validator::ActiveSetEnactedBlock::<Runtime>::get(),
			scheduled_at + 5
		);
		assert_eq!(set4.members[0].authority_id, alice_active_key);
		assert_eq!(set4.members[0].owner, None);
		assert_eq!(set4.members[1].authority_id, bob_purged_active_key);
		assert_eq!(set4.members[1].owner, None);

		let set5 =
			pallet_validator::GrandpaAuthoritySets::<Runtime>::get(5).expect("pending set 5");
		assert!(set5.is_forced);
		assert_eq!(set5.effective_block, forced_median);
		assert_eq!(set5.enact_block, scheduled_at + 5);
		assert_eq!(set5.members[0].authority_id, alice_pending_key);
		assert_eq!(set4.session_index, 1);
		assert_eq!(set5.session_index, 2);
		assert_eq!(set5.members[0].owner, Some(alice.clone()));
		assert_eq!(set5.members[1].authority_id, charlie_purged_pending_key);
		assert_eq!(set5.members[1].owner, None);
		assert_eq!(
			pallet_validator::SessionGrandpaOwner::<Runtime>::get(&alice_pending_key),
			Some(alice)
		);
		assert!(pallet_validator::SessionGrandpaOwner::<Runtime>::get(&alice_active_key).is_none());
		assert_eq!(System::block_number(), set5.enact_block - 1);
		Grandpa::on_finalize(System::block_number());
		assert!(pallet_grandpa::PendingChange::<Runtime>::exists());
		assert_eq!(
			Grandpa::grandpa_authorities(),
			vec![(alice_active_key, 1), (bob_purged_active_key, 1)]
		);
		System::set_block_number(set5.enact_block);
		Grandpa::on_finalize(set5.enact_block);
		assert!(!pallet_grandpa::PendingChange::<Runtime>::exists());
		assert_eq!(Validator::active_grandpa_set_id(), 5);
		let authorities = vec![(alice_pending_key, 1), (charlie_purged_pending_key, 1)];
		assert_eq!(Grandpa::grandpa_authorities(), authorities);
		System::assert_has_event(RuntimeEvent::Grandpa(
			pallet_grandpa::Event::NewAuthorities {
				authority_set: authorities,
			},
		));
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn forced_upgrade_schedules_only_the_departed_purged_validator() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let (parent, _) = seed_forced_upgrade_parent();
		initialize_forced_upgrade(&parent);
		let bob = Sr25519Keyring::Bob.to_account_id();
		let charlie = Sr25519Keyring::Charlie.to_account_id();
		let unlock = expected_unlock_block(*parent.number());
		assert_unbonding_scheduled(
			&bob,
			min_bond(),
			ValidatorStatus::ExitRequested,
			unlock,
			1,
			unlock,
			true,
		);
		let held = ValidatorBonds::<Runtime>::get(&charlie).unwrap();
		assert_eq!(held.status, ValidatorStatus::ExitRequested);
		assert_eq!(held.amount, min_bond());
		assert_eq!(held.unlock_block, None);
		assert!(!pallet_validator::UnbondingAt::<Runtime>::contains_key(
			unlock, &charlie
		));
	});
}

#[test]
fn forced_upgrade_retains_historical_slashing_for_a_purged_authority() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let (parent_header, bob_v0_proof) = seed_forced_upgrade_parent();
		equivocation::seed_legacy_predecessor(&bob_v0_proof);
		initialize_forced_upgrade(&parent_header);
		let upgrade_block = System::block_number();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let reporter = Sr25519Keyring::Eve.to_account_id();
		let bob_purged_active_key = GrandpaId::from(Ed25519Keyring::Bob.public());
		let bond = min_bond();
		let expected_unlock = expected_unlock_block(*parent_header.number());
		assert!(GrandpaSetEquivocationSystem::prove_for_set(4, &bob_purged_active_key).is_none());

		let treasury_before = Balances::free_balance(TreasuryAccount::get());
		let eq_bob = build_prevote_equivocation_proof(4, 6, Ed25519Keyring::Bob, upgrade_block);
		let unsigned_xt: UncheckedExtrinsic = sp_runtime::generic::UncheckedExtrinsic::new_bare(
			RuntimeCall::Grandpa(pallet_grandpa::Call::report_equivocation_unsigned {
				equivocation_proof: Box::new(eq_bob.clone()),
				key_owner_proof: bob_v0_proof.clone(),
			}),
		)
		.into();
		assert!(validate_tx(TransactionSource::Local, unsigned_xt, parent_header.hash()).is_ok());
		assert!(pallet_validator::VerifiedEquivocationCache::<Runtime>::get().is_none());
		assert_ok!(Grandpa::report_equivocation(
			RuntimeOrigin::signed(reporter.clone()),
			Box::new(eq_bob),
			bob_v0_proof.clone(),
		));
		assert_eq!(
			Balances::free_balance(TreasuryAccount::get()),
			treasury_before + bond
		);
		assert_eq!(
			pallet_treasury::Deactivated::<Runtime>::get(),
			Treasury::pot()
		);
		assert_escrow_accounting_exact(bond * 3);
		assert!(ValidatorBonds::<Runtime>::get(&bob).is_none());
		assert!(!pallet_validator::UnbondingAt::<Runtime>::contains_key(
			expected_unlock,
			&bob
		));
		assert_eq!(pallet_validator::TotalUnbondingCount::<Runtime>::get(), 0);
		assert_equivocation_events(&bob, bond);
		assert_eq!(
			pallet_validator::RejoinCooldown::<Runtime>::get(&bob),
			Some(upgrade_block + rejoin_cooldown_period()),
		);

		let eq_bob_replay =
			build_prevote_equivocation_proof(4, 7, Ed25519Keyring::Bob, upgrade_block);
		assert_noop!(
			Grandpa::report_equivocation(
				RuntimeOrigin::signed(reporter),
				Box::new(eq_bob_replay),
				bob_v0_proof,
			),
			pallet_grandpa::Error::<Runtime>::DuplicateOffenceReport,
		);
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn v0_to_v1_migration_excludes_bond_escrow_account_from_grandpa_and_session_owners() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let escrow = ValidatorBondEscrowAccount::get();
		let alice_key = GrandpaId::from(Ed25519Keyring::Alice.public());
		let escrow_key = GrandpaId::from(Ed25519Keyring::Bob.public());
		let parent_height = session_period() + 4;

		seed_pure_v0_session_and_grandpa(
			1,
			parent_height,
			&[
				(alice.clone(), alice_key.clone()),
				(escrow.clone(), escrow_key.clone()),
			],
			1,
			&[(0, 0), (1, 1)],
		);

		let _ = run_v0_migration();

		assert_escrow_accounting_exact(0);
		let set1 = pallet_validator::GrandpaAuthoritySets::<Runtime>::get(1).expect("active set 1");
		assert_eq!(set1.members[0].authority_id, alice_key);
		assert_eq!(set1.members[0].owner, Some(alice.clone()));
		assert_eq!(set1.members[1].authority_id, escrow_key);
		assert_eq!(set1.members[1].owner, None);

		assert!(pallet_validator::SessionValidators::<Runtime>::contains_key(&alice));
		assert!(!pallet_validator::SessionValidators::<Runtime>::contains_key(&escrow));
		assert_eq!(
			pallet_validator::SessionGrandpaOwner::<Runtime>::get(&alice_key),
			Some(alice),
		);
		assert!(pallet_validator::SessionGrandpaOwner::<Runtime>::get(&escrow_key).is_none());
		let snap = pallet_validator::CurrentSessionSnapshot::<Runtime>::get().expect("snapshot");
		assert_eq!(snap.start_block, expected_aligned_session_start(parent_height));
	});
}

#[test]
fn migration_defers_unbonding_and_keeps_zero_bond_for_queued_only_non_active_validators() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let queued_funded = Sr25519Keyring::Bob.to_account_id();
		let queued_unfunded = Sr25519Keyring::Charlie.to_account_id();
		let bond = min_bond();
		let parent_height = session_period() + 5;

		let k_a = GrandpaId::from(Ed25519Keyring::Alice.public());
		let k_b = GrandpaId::from(Ed25519Keyring::Bob.public());
		let k_c = GrandpaId::from(Ed25519Keyring::Charlie.public());

		Balances::set_balance(&queued_funded, bond * 2);
		seed_pure_v0_session_and_grandpa(
			1,
			parent_height,
			&[(alice.clone(), k_a.clone())],
			0,
			&[(0, 1)],
		);
		write_raw_legacy_next_keys(&queued_funded, &k_b, 0xB1);
		write_raw_legacy_next_keys(&queued_unfunded, &k_c, 0xC1);
		write_raw_legacy_queued_keys(&[
			(alice, k_a, 0x01),
			(queued_funded.clone(), k_b, 0xB1),
			(queued_unfunded.clone(), k_c, 0xC1),
		]);
		write_raw_legacy_lock(&queued_funded, bond, ValidatorStatus::ExitRequested);
		write_raw_legacy_lock(&queued_unfunded, 0, ValidatorStatus::Kicked);
		pallet_validator::OfflineSessionCount::<Runtime>::insert(&queued_funded, 2);
		pallet_validator::OfflineSessionCount::<Runtime>::insert(&queued_unfunded, 3);

		let _ = run_v0_migration();

		assert_escrow_accounting_exact(bond);
		assert_eq!(Balances::free_balance(&queued_funded), bond);
		assert_eq!(
			ValidatorBonds::<Runtime>::get(&queued_funded),
			Some(BondInfo {
				amount: bond,
				unlock_block: None,
				status: ValidatorStatus::ExitRequested,
			}),
		);
		assert_eq!(
			ValidatorBonds::<Runtime>::get(&queued_unfunded),
			Some(BondInfo {
				amount: 0,
				unlock_block: None,
				status: ValidatorStatus::Kicked,
			}),
		);
		assert_eq!(pallet_validator::TotalUnbondingCount::<Runtime>::get(), 0);
		assert_eq!(pallet_validator::UnbondingAt::<Runtime>::iter().count(), 0);
		assert_eq!(pallet_validator::OfflineSessionCount::<Runtime>::get(&queued_funded), 0);
		assert_eq!(pallet_validator::OfflineSessionCount::<Runtime>::get(&queued_unfunded), 0);
	});
}

fn seed_pending_equivocators() -> (AccountId, AccountId, AccountId) {
	let alice = Sr25519Keyring::Alice.to_account_id();
	let pending_eq = Sr25519Keyring::Bob.to_account_id();
	let lockless_eq = Sr25519Keyring::Charlie.to_account_id();
	let valid_pending = Sr25519Keyring::Dave.to_account_id();
	let bond = min_bond();
	let parent_height = session_period() + 6;
	let alice_key = GrandpaId::from(Ed25519Keyring::Alice.public());

	Balances::set_balance(&pending_eq, bond * 2);
	Balances::set_balance(&valid_pending, bond * 2);
	seed_pure_v0_session_and_grandpa(1, parent_height, &[(alice, alice_key)], 0, &[(0, 1)]);
	write_raw_legacy_lock(&pending_eq, bond, ValidatorStatus::Active);
	write_raw_legacy_lock(&valid_pending, bond, ValidatorStatus::Active);
	pallet_validator::PendingValidators::<Runtime>::put(
		BoundedVec::try_from(vec![
			pending_eq.clone(),
			lockless_eq.clone(),
			valid_pending.clone(),
		])
		.expect("pending fits"),
	);

	let cooldown_deadline = parent_height + rejoin_cooldown_period();
	let longer_deadline = cooldown_deadline + 1;
	pallet_validator::RejoinCooldown::<Runtime>::insert(&pending_eq, longer_deadline);
	pallet_validator::RejoinCooldown::<Runtime>::insert(&lockless_eq, cooldown_deadline - 1);
	pallet_validator::OfflineSessionCount::<Runtime>::insert(&pending_eq, 2);
	pallet_validator::OfflineSessionCount::<Runtime>::insert(&lockless_eq, 3);

	for who in [&pending_eq, &lockless_eq] {
		let key = legacy_item_key(
			b"EquivocationThisSession",
			&frame_support::Blake2_128Concat::hash(&who.encode()),
		);
		sp_io::storage::set(&key, &[]);
	}
	(pending_eq, lockless_eq, valid_pending)
}

#[test]
fn migration_removes_equivocators_from_pending_and_cleans_legacy_locks() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let (pending_eq, lockless_eq, valid_pending) = seed_pending_equivocators();
		let bond = min_bond();
		let lockless_balance = Balances::free_balance(&lockless_eq);
		System::reset_events();
		let _ = run_v0_migration();

		assert_escrow_accounting_exact(bond * 2);
		assert_eq!(
			pallet_validator::PendingValidators::<Runtime>::get().as_slice(),
			core::slice::from_ref(&valid_pending),
		);
		assert_eq!(
			ValidatorBonds::<Runtime>::get(&valid_pending),
			Some(BondInfo {
				amount: bond,
				unlock_block: None,
				status: ValidatorStatus::Active,
			}),
		);
		assert_eq!(Balances::free_balance(&pending_eq), bond);
		assert_eq!(Balances::free_balance(&valid_pending), bond);
		assert_eq!(Balances::free_balance(&lockless_eq), lockless_balance);
		for who in [&pending_eq, &valid_pending, &lockless_eq] {
			assert!(Balances::locks(who).is_empty());
			let suffix = frame_support::Blake2_128Concat::hash(&who.encode());
			assert!(!sp_io::storage::exists(&legacy_item_key(
				b"ValidatorLocks",
				&suffix
			)));
			assert!(!sp_io::storage::exists(&legacy_item_key(
				b"EquivocationThisSession",
				&suffix
			)));
		}
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn migration_preserves_the_longer_of_the_existing_and_equivocation_cooldowns() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let (pending_eq, lockless_eq, _) = seed_pending_equivocators();
		let bond = min_bond();
		let parent_height = System::block_number();
		let cooldown_deadline = parent_height + rejoin_cooldown_period();
		let longer_deadline = cooldown_deadline + 1;
		System::reset_events();
		let _ = run_v0_migration();
		let expected_unlock = expected_unlock_block(parent_height);
		assert_unbonding_scheduled(
			&pending_eq,
			bond,
			ValidatorStatus::Kicked,
			expected_unlock,
			1,
			expected_unlock,
			true,
		);
		assert_eq!(
			pallet_validator::RejoinCooldown::<Runtime>::get(&pending_eq),
			Some(longer_deadline),
		);
		assert_eq!(
			pallet_validator::OfflineSessionCount::<Runtime>::get(&pending_eq),
			0
		);

		assert!(ValidatorBonds::<Runtime>::get(&lockless_eq).is_none());
		assert_eq!(
			pallet_validator::RejoinCooldown::<Runtime>::get(&lockless_eq),
			Some(cooldown_deadline),
		);
		assert_eq!(
			pallet_validator::OfflineSessionCount::<Runtime>::get(&lockless_eq),
			0
		);
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}

#[cfg(feature = "try-runtime")]
#[test]
fn v0_to_v1_pre_upgrade_rejects_stalled_grandpa() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let alice_key = GrandpaId::from(Ed25519Keyring::Alice.public());
		seed_pure_v0_session_and_grandpa(
			1,
			session_period() + 3,
			&[(alice, alice_key)],
			0,
			&[(0, 1)],
		);
		pallet_grandpa::Stalled::<Runtime>::put((1u32, 2u32));

		assert_storage_noop!({
			assert_eq!(
				MigrateValidatorEscrowAndRemoveImOnline::pre_upgrade(),
				Err("cannot run validator escrow migration while Grandpa::Stalled is active".into()),
			);
		});
		assert_eq!(Validator::on_chain_storage_version(), StorageVersion::new(0));
	});
}

#[cfg(feature = "try-runtime")]
#[test]
fn v0_to_v1_pre_upgrade_rejects_non_legacy_next_keys() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let alice_key = GrandpaId::from(Ed25519Keyring::Alice.public());
		seed_pure_v0_session_and_grandpa(
			1,
			session_period() + 3,
			&[(alice.clone(), alice_key.clone())],
			0,
			&[(0, 1)],
		);
		pallet_session::NextKeys::<Runtime>::insert(&alice, SessionKeys { grandpa: alice_key });

		assert_storage_noop!({
			assert_eq!(
				MigrateValidatorEscrowAndRemoveImOnline::pre_upgrade(),
				Err("pre-upgrade Session::NextKeys entry is not 64-byte LegacySessionKeys".into()),
			);
		});
		assert_eq!(Validator::on_chain_storage_version(), StorageVersion::new(0));
	});
}

#[cfg(feature = "try-runtime")]
#[test]
fn v0_to_v1_pre_upgrade_rejects_corrupt_queued_keys() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let alice_key = GrandpaId::from(Ed25519Keyring::Alice.public());
		seed_pure_v0_session_and_grandpa(
			1,
			session_period() + 3,
			&[(alice.clone(), alice_key.clone())],
			0,
			&[(0, 1)],
		);
		pallet_session::QueuedKeys::<Runtime>::put(vec![(
			alice,
			SessionKeys { grandpa: alice_key },
		)]);

		assert_storage_noop!({
			assert_eq!(
				MigrateValidatorEscrowAndRemoveImOnline::pre_upgrade(),
				Err(
					"pre-upgrade Session::QueuedKeys failed to decode as LegacySessionKeys".into(),
				),
			);
		});
		assert_eq!(Validator::on_chain_storage_version(), StorageVersion::new(0));
	});
}
