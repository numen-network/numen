use crate::*;

fn build_synthetic_state_challenge_block(
	block_num: BlockNumber,
	parent_hash: H256,
	session_index: u32,
	slot: u8,
	who: &AccountId,
) -> (Header, H256, H256, Vec<Vec<u8>>) {
	use sp_runtime::traits::BlakeTwo256;
	use sp_trie::{LayoutV1, MemoryDB, TrieDBMutBuilder, TrieMut};

	let mut db = MemoryDB::<BlakeTwo256>::default();
	let mut root = H256::zero();
	{
		let mut trie = TrieDBMutBuilder::<LayoutV1<BlakeTwo256>>::new(&mut db, &mut root).build();
		for i in 0..8u32 {
			trie.insert(
				&sp_io::hashing::blake2_256(&("exec_k", i).encode()),
				&sp_io::hashing::blake2_256(&("exec_v", i).encode()),
			)
			.unwrap();
		}
	}
	let hdr = Header::new(block_num, H256::zero(), root, parent_hash, Default::default());
	let (expected, raw_nodes) = pallet_validator::compute_state_challenge_digest_with_proof(
		&db,
		root,
		hdr.hash(),
		session_index,
		slot,
		&who.encode(),
	)
	.unwrap();
	let forged = H256::from_slice(&expected.as_bytes().iter().map(|b| !b).collect::<Vec<_>>());
	(hdr, expected, forged, raw_nodes)
}

fn build_state_proof_xt(
	session_index: u32,
	slot: u8,
	challenge_block: BlockNumber,
	block_hash: H256,
	digest: H256,
	signer: Ed25519Keyring,
	id: GrandpaId,
) -> UncheckedExtrinsic {
	let sig = GrandpaSig::from(signer.pair().sign(&pallet_validator::state_challenge_payload(
		session_index,
		slot,
		challenge_block,
		block_hash,
		digest,
	)));
	sp_runtime::generic::UncheckedExtrinsic::new_bare(RuntimeCall::Validator(
		pallet_validator::Call::submit_state_proof {
			proof: pallet_validator::StateProofInput {
				session_index,
				slot,
				challenge_block,
				block_hash,
				digest,
			},
			signature: sig,
			id,
		},
	))
	.into()
}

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

fn apply_block_with_extrinsic(xt: UncheckedExtrinsic) -> sp_runtime::ApplyExtrinsicResult {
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

fn submit_both_state_proofs_for_validator(who: &AccountId, keyring: Ed25519Keyring) {
	submit_state_proofs_chronologically(
		&[(who.clone(), keyring)],
		System::block_hash(System::block_number()),
	);
}

fn submit_state_proofs_chronologically(
	validators: &[(AccountId, Ed25519Keyring)],
	mut parent: H256,
) {
	let mut schedule = std::collections::BTreeMap::new();
	let first = System::block_number() + 1;
	for (who, key) in validators {
		let (session, b0, b1) = Validator::challenge_blocks_for(who).unwrap();
		for (slot, height) in [(0u8, b0), (1, b1)] {
			// System stores the challenge block hash when its child is initialized.
			let submit_at = first.max(height + 2);
			assert!(
				submit_at - height
					<= <Runtime as pallet_validator::Config>::StateChallengeMaxBlockDelay::get()
			);
			schedule
				.entry(submit_at)
				.or_insert_with(Vec::new)
				.push((session, slot, height, who, *key));
		}
	}
	for (submit_at, entries) in schedule {
		while System::block_number() + 1 < submit_at {
			parent = produce_block_with_inherents(parent, None, None, Vec::new()).hash();
		}
		assert_eq!(System::block_number() + 1, submit_at);
		let proofs = entries
			.into_iter()
			.map(|(session, slot, height, who, key)| {
				let hash = System::block_hash(height);
				assert_ne!(hash, H256::zero());
				let digest = H256::from(sp_io::hashing::blake2_256(
					&(session, slot, height, who).encode(),
				));
				build_state_proof_xt(
					session,
					slot,
					height,
					hash,
					digest,
					key,
					GrandpaId::from(key.public()),
				)
			})
			.collect();
		parent = produce_block_with_inherents(parent, None, None, proofs).hash();
		assert_eq!(System::block_number(), submit_at);
	}
}

#[test]
fn validator_upgrade_removes_only_the_timestamp_cache_once() {
	use frame_support::{
		storage::{storage_prefix, unhashed},
		traits::{OnRuntimeUpgrade, StorageVersion},
	};
	type Migrations = <Runtime as frame_system::Config>::SingleBlockMigrations;

	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let key = storage_prefix(b"Validator", b"RecentBlockTimestamps");
		let db = <Runtime as frame_system::Config>::DbWeight::get();
		produce_block_with_inherents(System::block_hash(0), None, None, vec![]);
		assert!(!unhashed::exists(&key));
		assert_storage_noop!({
			StorageVersion::new(1).put::<Validator>();
			unhashed::put(&key, &vec![(1u32, 10_000u64)]);
			#[cfg(feature = "try-runtime")]
			let state = Migrations::pre_upgrade().unwrap();
			assert_eq!(Migrations::on_runtime_upgrade(), db.reads_writes(1, 2));
			#[cfg(feature = "try-runtime")]
			assert_ok!(Migrations::post_upgrade(state));
			assert_eq!(StorageVersion::get::<Validator>(), StorageVersion::new(2));
			assert!(!unhashed::exists(&key));
		});
		assert_storage_noop!(assert_eq!(Migrations::on_runtime_upgrade(), db.reads(1)));
	});
}

#[test]
fn executive_accepts_state_proofs_after_a_long_block_interval() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let key = Ed25519Keyring::Alice;
		let mut parent = produce_block_with_inherents(System::block_hash(0), None, None, vec![]).hash();
		assert_ok!(Validator::lock(RuntimeOrigin::signed(alice.clone()), min_bond()));
		while System::block_number() < session_period() {
			parent = produce_block_with_inherents(parent, None, None, vec![]).hash();
		}
		let (session, challenge, _) = Validator::challenge_blocks_for(&alice).unwrap();
		while System::block_number() <= challenge {
			parent = produce_block_with_inherents(parent, None, None, vec![]).hash();
		}
		let proof = build_state_proof_xt(
			session,
			0,
			challenge,
			System::block_hash(challenge),
			H256::repeat_byte(0x42),
			key,
			GrandpaId::from(key.public()),
		);
		assert_ok!(validate_tx(TransactionSource::External, proof.clone(), parent));

		let height = System::block_number() + 1;
		let header = Header::new(height, Default::default(), Default::default(), parent, Default::default());
		let _ = Executive::initialize_block(&header);
		let now = pallet_timestamp::Now::<Runtime>::get() + 95_139;
		let timestamp = sp_runtime::generic::UncheckedExtrinsic::new_bare(
			RuntimeCall::Timestamp(pallet_timestamp::Call::set { now }),
		);
		assert_ok!(Executive::apply_extrinsic(timestamp.into()).unwrap());
		assert_ok!(Executive::apply_extrinsic(proof).unwrap());
		let _ = Executive::finalize_block();
		let record = pallet_validator::StateProofs::<Runtime>::get(session, (0, alice)).unwrap();
		assert_eq!(record.submitted_at, challenge + 2);
	});
}

#[test]
fn bond_escrow_and_slash_keep_active_issuance_and_treasury_deactivated_exact() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let bob = Sr25519Keyring::Bob.to_account_id();
		let reporter = Sr25519Keyring::Eve.to_account_id();
		let bond = min_bond();
		Balances::set_balance(&bob, bond * 2);
		Balances::set_balance(&reporter, bond);
		grant_qualified_identity(&bob);
		set_grandpa_keys(&bob, Ed25519Keyring::Bob);

		// Sync Treasury::Deactivated before measuring baseline.
		System::set_block_number(1);
		let _ = Treasury::on_initialize(1);
		let active_before = <Balances as Inspect<AccountId>>::active_issuance();
		let treasury_before = Balances::free_balance(TreasuryAccount::get());
		let bob_before = Balances::free_balance(&bob);

		// Bonding removes `bond` from OpenGov active issuance and records pending validator.
		System::reset_events();
		assert_ok!(Validator::lock(RuntimeOrigin::signed(bob.clone()), bond));
		assert_eq!(Balances::free_balance(&bob), bob_before - bond);
		assert_eq!(
			<Balances as Inspect<AccountId>>::active_issuance(),
			active_before - bond,
		);
		assert_eq!(Balances::free_balance(ValidatorBondEscrowAccount::get()), bond);
		assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), bond);
		assert!(pallet_validator::PendingValidators::<Runtime>::get().contains(&bob));
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::ValidatorBonded {
				who: bob.clone(),
				added: bond,
				total_bond: bond,
			},
		));

		// Rotate twice so Bob sits in GRANDPA set 1, then slash through `Grandpa::report_equivocation`.
		rotate_to_next_session_with_finality();
		rotate_to_next_session_with_finality();
		let set_id = Grandpa::current_set_id();
		let bob_key = GrandpaId::from(Ed25519Keyring::Bob.public());
		let key_owner_proof = GrandpaSetEquivocationSystem::prove_for_set(set_id, &bob_key)
			.expect("sitting Bob proves key ownership");
		let eq_proof = build_prevote_equivocation_proof(
			set_id,
			1,
			Ed25519Keyring::Bob,
			System::block_number(),
		);
		System::reset_events();
		assert_ok!(Grandpa::report_equivocation(
			RuntimeOrigin::signed(reporter),
			Box::new(eq_proof),
			key_owner_proof,
		));
		assert_eq!(Balances::free_balance(TreasuryAccount::get()), treasury_before + bond);
		assert_eq!(Balances::free_balance(ValidatorBondEscrowAccount::get()), 0);
		assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), 0);
		assert_eq!(pallet_treasury::Deactivated::<Runtime>::get(), Treasury::pot());
		assert_eq!(
			<Balances as Inspect<AccountId>>::active_issuance(),
			active_before - bond,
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

		let next = System::block_number() + 1;
		System::set_block_number(next);
		let _ = Treasury::on_initialize(next);
		assert_eq!(pallet_treasury::Deactivated::<Runtime>::get(), Treasury::pot());
		assert_eq!(
			<Balances as Inspect<AccountId>>::active_issuance(),
			active_before - bond,
		);
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn unvested_grant_cannot_bond_until_vested() {
	new_test_ext().execute_with(|| {
		let source = Sr25519Keyring::Alice.to_account_id();
		let recipient = Sr25519Keyring::Bob.to_account_id();
		let bond = min_bond();

		Balances::set_balance(&source, bond * 2);
		grant_qualified_identity(&recipient);

		// Give recipient a vesting grant of `bond` releasing over 10 blocks plus ED for account preservation.
		assert_ok!(Vesting::vested_transfer(
			RuntimeOrigin::signed(source.clone()),
			<Runtime as frame_system::Config>::Lookup::unlookup(recipient.clone()),
			VestingInfo::new(bond, bond / 10, 1),
		));
		Balances::set_balance(&recipient, Balances::free_balance(&recipient) + EXISTENTIAL_DEPOSIT);
		set_grandpa_keys(&recipient, Ed25519Keyring::Bob);

		// At block 1 the entire grant is unvested -> cannot transfer into BondEscrow.
		assert_noop!(
			Validator::lock(RuntimeOrigin::signed(recipient.clone()), bond),
			pallet_validator::Error::<Runtime>::InsufficientBalance
		);
		assert!(ValidatorBonds::<Runtime>::get(&recipient).is_none());
		assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), 0);
		assert!(pallet_validator::PendingValidators::<Runtime>::get().is_empty());

		// At block 10, one tranche remains locked -> still rejected.
		System::set_block_number(10);
		assert_ok!(Vesting::vest(RuntimeOrigin::signed(recipient.clone())));
		assert_noop!(
			Validator::lock(RuntimeOrigin::signed(recipient.clone()), bond),
			pallet_validator::Error::<Runtime>::InsufficientBalance
		);
		assert!(ValidatorBonds::<Runtime>::get(&recipient).is_none());
		assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), 0);

		// At block 11, after calling `vest()`, the full grant is transferable and bonds cleanly.
		System::set_block_number(11);
		assert_ok!(Vesting::vest(RuntimeOrigin::signed(recipient.clone())));
		System::reset_events();
		assert_ok!(Validator::lock(RuntimeOrigin::signed(recipient.clone()), bond));
		let info = ValidatorBonds::<Runtime>::get(&recipient).expect("bond recorded");
		assert_eq!((info.amount, info.status), (bond, ValidatorStatus::Active));
		assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), bond);
		assert_eq!(Balances::free_balance(ValidatorBondEscrowAccount::get()), bond);
		assert_eq!(Balances::free_balance(&recipient), EXISTENTIAL_DEPOSIT);
		assert!(pallet_validator::PendingValidators::<Runtime>::get().contains(&recipient));
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::ValidatorBonded {
				who: recipient,
				added: bond,
				total_bond: bond,
			},
		));
	});
}

#[test]
fn vested_transfer_to_escrow_does_not_block_unbonding_refund() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let bob = Sr25519Keyring::Bob.to_account_id();
		let attacker = Sr25519Keyring::Charlie.to_account_id();
		let escrow = ValidatorBondEscrowAccount::get();
		let bond = min_bond();

		Balances::set_balance(&bob, bond * 4);
		Balances::set_balance(&attacker, bond * 5);
		grant_qualified_identity(&bob);
		set_grandpa_keys(&bob, Ed25519Keyring::Bob);

		assert_ok!(Vesting::vested_transfer(
			RuntimeOrigin::signed(attacker),
			<Runtime as frame_system::Config>::Lookup::unlookup(escrow.clone()),
			VestingInfo::new(bond, 1, u32::MAX),
		));
		assert!(System::account(&escrow).consumers >= 1);
		assert_eq!(Balances::locks(&escrow).iter().map(|l| l.amount).max(), Some(bond));

		let bob_free_before = Balances::free_balance(&bob);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(bob.clone()), bond * 2));
		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(bob.clone())));
		let unlock_block = ValidatorBonds::<Runtime>::get(&bob)
			.expect("unbonding bond present")
			.unlock_block
			.expect("unlock_block scheduled");

		let session_start = unlock_block + session_period();
		System::set_block_number(session_start);
		let _ = Session::on_initialize(session_start);
		Grandpa::on_finalize(session_start);

		let commit_block = session_start + 1;
		let commit_hash = H256::repeat_byte(0x55);
		frame_system::BlockHash::<Runtime>::insert(commit_block, commit_hash);
		System::set_block_number(commit_block + 1);
		let set_id = Grandpa::current_set_id();
		let commit = sign_test_commit(set_id, 1, commit_block, commit_hash, &[Ed25519Keyring::Alice]);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			set_id,
			1,
			commit.into(),
			BoundedVec::default(),
		));

		System::reset_events();
		rotate_to_next_session();
		Grandpa::on_finalize(System::block_number());

		assert!(ValidatorBonds::<Runtime>::get(&bob).is_none());
		assert_eq!(Balances::free_balance(&bob), bob_free_before);
		assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), 0);
		assert_eq!(pallet_validator::TotalUnbondingCount::<Runtime>::get(), 0);
		assert_eq!(Balances::free_balance(&escrow), bond);
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::BondRefunded {
				who: bob,
				amount: bond * 2,
			},
		));

		let next_block = System::block_number() + 1;
		System::set_block_number(next_block);
		let _ = Treasury::on_initialize(next_block);
		assert_eq!(
			Balances::inactive_issuance(),
			pallet_treasury::Deactivated::<Runtime>::get(),
		);
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn vested_transfer_to_reward_pot_does_not_block_session_payout() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let attacker = Sr25519Keyring::Charlie.to_account_id();
		let reward_pot = ValidatorPotAccount::get();
		let bond = min_bond();

		Balances::set_balance(&alice, bond * 4);
		Balances::set_balance(&attacker, bond * 5);

		assert_ok!(Vesting::vested_transfer(
			RuntimeOrigin::signed(attacker),
			<Runtime as frame_system::Config>::Lookup::unlookup(reward_pot.clone()),
			VestingInfo::new(bond, 1, u32::MAX),
		));
		assert!(System::account(&reward_pot).consumers >= 1);
		assert_eq!(Balances::locks(&reward_pot).iter().map(|l| l.amount).max(), Some(bond));

		assert_ok!(Validator::lock(RuntimeOrigin::signed(alice.clone()), bond));
		rotate_to_next_session_with_finality();
		let session_start = System::block_number();
		let active_session = Session::current_index();

		let reward_amount = 100 * UNIT;
		Balances::set_balance(&reward_pot, Balances::free_balance(&reward_pot) + reward_amount);

		let commit_block = session_start + 1;
		let commit_hash = H256::repeat_byte(0x55);
		frame_system::BlockHash::<Runtime>::insert(commit_block, commit_hash);
		System::set_block_number(commit_block + 1);
		let set_id = Grandpa::current_set_id();
		let commit = sign_test_commit(set_id, 1, commit_block, commit_hash, &[Ed25519Keyring::Alice]);
		assert_ok!(Validator::anchor_grandpa_commit(
			RuntimeOrigin::none(),
			set_id,
			1,
			commit.into(),
			BoundedVec::default(),
		));
		submit_both_state_proofs_for_validator(&alice, Ed25519Keyring::Alice);

		let alice_before_payout = Balances::free_balance(&alice);
		System::reset_events();
		rotate_to_next_session();
		Grandpa::on_finalize(System::block_number());

		assert_eq!(Balances::free_balance(&alice), alice_before_payout + reward_amount);
		assert_eq!(Balances::free_balance(&reward_pot), bond);
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::SessionRewardsDistributed {
				session_index: active_session,
				total_paid: reward_amount,
				to_treasury: 0,
			},
		));

		let next_block = System::block_number() + 1;
		System::set_block_number(next_block);
		let _ = Treasury::on_initialize(next_block);
		assert_eq!(
			Balances::inactive_issuance(),
			pallet_treasury::Deactivated::<Runtime>::get() + bond,
		);
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn signed_priority_caps_stay_strictly_below_validator_unsigned_extrinsics() {
	use numen_runtime::{
		charge_payment::{
			ChargeTransactionPaymentCapped, MAX_SIGNED_NORMAL_PRIORITY,
			MAX_SIGNED_OPERATIONAL_PRIORITY,
		},
		SignedPayload,
	};

	assert_eq!(
		ChargeTransactionPaymentCapped::<Runtime>::from(42).encode(),
		pallet_transaction_payment::ChargeTransactionPayment::<Runtime>::from(42).encode(),
	);
	const { assert!(MAX_SIGNED_NORMAL_PRIORITY < MAX_SIGNED_OPERATIONAL_PRIORITY) };

	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice;
		let alice_id = alice.to_account_id();
		let alice_gran = GrandpaId::from(Ed25519Keyring::Alice.public());
		let bond = min_bond();
		Balances::set_balance(&alice_id, bond * 10 + 10_000 * UNIT);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(alice_id.clone()), bond));

		// Rotate once without finality so session 1 starts with `StalledSessions == 1`.
		let h0 = System::block_hash(0);
		let _ = produce_block_with_inherents(h0, None, None, Vec::new());
		rotate_to_next_session();
		Grandpa::on_finalize(System::block_number());
		assert_eq!(pallet_validator::StalledSessions::<Runtime>::get(), 1);
		let sess = Session::current_index();

		// Leave parent height at `b0` so `Executive::validate_transaction` initializes `now = b0 + 1`.
		let (_, b0, _) = Validator::challenge_blocks_for(&alice_id).expect("challenge scheduled");
		let b0_hash = H256::repeat_byte(0xB0);
		let now = b0 + 1;
		System::set_block_number(b0);
		let parent_hash = b0_hash;

		let sign_with_tip = |call: RuntimeCall, tip: Balance| -> UncheckedExtrinsic {
			let mut ext = common::immortal_extension(0);
			ext.8 = ChargeTransactionPaymentCapped::<Runtime>::from(tip);
			let payload = SignedPayload::new(call, ext).expect("payload");
			let sig = payload.using_encoded(|b| alice.pair().sign(b));
			let (call, ext, _) = payload.deconstruct();
			sp_runtime::generic::UncheckedExtrinsic::new_signed(
				call,
				sp_runtime::MultiAddress::Id(alice_id.clone()),
				sig.into(),
				ext,
			)
			.into()
		};

		let normal_call =
			RuntimeCall::System(frame_system::Call::remark { remark: vec![0u8; 64] });
		let op_call = RuntimeCall::Validator(pallet_validator::Call::challenge_state_proof {
			session_index: 0,
			slot: 0,
			offender: alice_id.clone(),
			header: Header::new(0, H256::zero(), H256::zero(), H256::zero(), Default::default()),
			proof_nodes: Default::default(),
		});

		// Small tips remain uncapped and strictly increasing for Normal class.
		let validate_signed = |call: &RuntimeCall, tip: Balance| -> u64 {
			validate_tx(
				TransactionSource::External,
				sign_with_tip(call.clone(), tip),
				parent_hash,
			)
			.expect("signed tx valid")
			.priority
		};
		let normal_tip_0 = validate_signed(&normal_call, 0);
		let normal_tip_low = validate_signed(&normal_call, 1_000_000);
		let normal_tip_mid = validate_signed(&normal_call, 10_000_000);
		let normal_tip_huge = validate_signed(&normal_call, 100 * UNIT);
		assert!(normal_tip_0 < normal_tip_low);
		assert!(normal_tip_low < normal_tip_mid);
		assert!(normal_tip_mid < MAX_SIGNED_NORMAL_PRIORITY);
		assert_eq!(normal_tip_huge, MAX_SIGNED_NORMAL_PRIORITY);

		// For paid `Operational` calls on an 18-decimal runtime, upstream virtual-tip priority
		// already exceeds the operational ceiling at `tip = 0` and caps cleanly at both ends.
		let op_tip_0 = validate_signed(&op_call, 0);
		let op_tip_huge = validate_signed(&op_call, 100 * UNIT);
		assert_eq!(op_tip_0, MAX_SIGNED_OPERATIONAL_PRIORITY);
		assert_eq!(op_tip_huge, MAX_SIGNED_OPERATIONAL_PRIORITY);

		// For fee-exempt `Operational` calls (`Pays::No`), `ChargeTransactionPaymentCapped`
		// preserves strict tip ordering below `MAX_SIGNED_OPERATIONAL_PRIORITY` and caps above it.
		let validate_op_no_fee = |tip: Balance| -> u64 {
			use frame_support::{
				dispatch::{DispatchClass, DispatchInfo},
				weights::Weight,
			};
			use sp_runtime::traits::{TransactionExtension, TxBaseImplication};

			let info = DispatchInfo {
				call_weight: Weight::from_parts(1_000_000_000, 0),
				extension_weight: Weight::zero(),
				class: DispatchClass::Operational,
				pays_fee: Pays::No,
			};
			let implication = TxBaseImplication(());
			frame_support::storage::with_transaction(|| {
				let res = ChargeTransactionPaymentCapped::<Runtime>::from(tip).validate(
					RuntimeOrigin::signed(alice_id.clone()),
					&op_call,
					&info,
					128,
					(),
					&implication,
					TransactionSource::External,
				);
				sp_runtime::TransactionOutcome::Rollback(Ok::<_, sp_runtime::DispatchError>(
					res.expect("operational Pays::No validates").0.priority,
				))
			})
			.expect("rollback closure returns Ok")
		};
		let op_nofee_0 = validate_op_no_fee(0);
		let op_nofee_low = validate_op_no_fee(1_000_000);
		let op_nofee_mid = validate_op_no_fee(10_000_000);
		let op_nofee_huge = validate_op_no_fee(100 * UNIT);
		assert!(op_nofee_0 < op_nofee_low);
		assert!(op_nofee_low < op_nofee_mid);
		assert!(op_nofee_mid < MAX_SIGNED_OPERATIONAL_PRIORITY);
		assert_eq!(op_nofee_huge, MAX_SIGNED_OPERATIONAL_PRIORITY);

		// Measure real validator unsigned priorities through `Executive::validate_transaction`.
		// 1. Lowest possible `submit_stall_prevote` (`set_id = 0`, `round = anchored.round + 1`
		//    matching `existing.round` so `delta = 0`, `is_canonical = false` at `target == now`).
		let anchored = pallet_validator::AnchoredFinality::<Runtime>::get();
		pallet_validator::StallPrevotes::<Runtime>::insert(
			sess,
			&alice_id,
			pallet_validator::StallPrevoteRecord {
				set_id: anchored.set_id,
				round: anchored.round + 1,
				target_number: anchored.block_number,
				target_hash: H256::repeat_byte(0xAA),
				is_canonical: false,
				recorded_at: 0,
			},
		);
		let stall_input = pallet_validator::StallPrevoteInput {
			session_index: sess,
			set_id: anchored.set_id,
			round: anchored.round + 1,
			target_hash: H256::repeat_byte(0xBB),
			target_number: now,
		};
		let stall_sig = GrandpaSig::from(Ed25519Keyring::Alice.pair().sign(&localized_payload(
			stall_input.round,
			stall_input.set_id,
			&Message::<Header>::Prevote(Prevote::<Header> {
				target_hash: stall_input.target_hash,
				target_number: stall_input.target_number,
			}),
		)));
		let stall_xt: UncheckedExtrinsic = sp_runtime::generic::UncheckedExtrinsic::new_bare(
			RuntimeCall::Validator(pallet_validator::Call::submit_stall_prevote {
				prevote: stall_input,
				signature: stall_sig,
				id: alice_gran.clone(),
			}),
		)
		.into();
		let stall_min_priority = validate_tx(
			TransactionSource::External,
			stall_xt,
			parent_hash,
		)
		.expect("lowest-priority stall prevote valid")
		.priority;

		// 2. `submit_grandpa_vote` (non-canonical `target_number == now` -> `priority - 1`).
		let vote_input = pallet_validator::GrandpaVoteInput {
			set_id: Grandpa::current_set_id(),
			round: 1,
			target_hash: H256::repeat_byte(0xCC),
			target_number: now,
		};
		let vote_sig = GrandpaSig::from(Ed25519Keyring::Alice.pair().sign(&localized_payload(
			vote_input.round,
			vote_input.set_id,
			&Message::<Header>::Precommit(Precommit::<Header> {
				target_hash: vote_input.target_hash,
				target_number: vote_input.target_number,
			}),
		)));
		let vote_xt: UncheckedExtrinsic = sp_runtime::generic::UncheckedExtrinsic::new_bare(
			RuntimeCall::Validator(pallet_validator::Call::submit_grandpa_vote {
				vote: vote_input,
				signature: vote_sig,
				id: alice_gran.clone(),
			}),
		)
		.into();
		let vote_priority = validate_tx(
			TransactionSource::External,
			vote_xt,
			parent_hash,
		)
		.expect("grandpa vote valid")
		.priority;

		// 3. `submit_state_proof` (canonical `b0_hash` -> `priority + 6`).
		let proof_xt = build_state_proof_xt(
			sess,
			0,
			b0,
			b0_hash,
			H256::repeat_byte(0xDD),
			Ed25519Keyring::Alice,
			alice_gran,
		);
		let state_proof_priority = validate_tx(
			TransactionSource::External,
			proof_xt,
			parent_hash,
		)
		.expect("state proof valid")
		.priority;

		assert!(normal_tip_huge < op_tip_huge);
		assert!(op_tip_huge < stall_min_priority);
		assert!(stall_min_priority < vote_priority);
		assert!(vote_priority < state_proof_priority);
	});
}

#[test]
fn anchor_grandpa_commit_operational_weight_fits_runtime_block_limits() {
	use frame_support::dispatch::{DispatchClass, GetDispatchInfo};

	let limits = <Runtime as frame_system::Config>::BlockWeights::get();
	let op = limits.get(DispatchClass::Operational);
	let op_reserved = op.reserved.expect("operational reserved configured");
	let op_max_extrinsic = op.max_extrinsic.expect("operational max_extrinsic configured");
	let op_max_total = op.max_total.expect("operational max_total configured");
	let max_v = <<Runtime as pallet_validator::Config>::MaxValidators as Get<u32>>::get() as usize;
	let max_ancestries =
		<<Runtime as pallet_validator::Config>::MaxVotesAncestries as Get<u32>>::get() as usize;

	let dummy_precommit = SignedPrecommit {
		precommit: Precommit::<Header> {
			target_hash: H256::zero(),
			target_number: 1,
		},
		signature: GrandpaSig::from(sp_core::ed25519::Signature::from_raw([0u8; 64])),
		id: GrandpaId::from(Ed25519Keyring::Alice.public()),
	};
	let dummy_header = Header::new(
		1,
		H256::zero(),
		H256::zero(),
		H256::zero(),
		Default::default(),
	);
	let full_ancestries: BoundedVec<Header, <Runtime as pallet_validator::Config>::MaxVotesAncestries> =
		vec![dummy_header; max_ancestries].try_into().unwrap();

	let normal_call = RuntimeCall::Validator(pallet_validator::Call::anchor_grandpa_commit {
		set_id: 0,
		round: 1,
		commit: Commit::<Header> {
			target_hash: H256::zero(),
			target_number: 1,
			precommits: vec![dummy_precommit.clone(); max_v],
		}
		.into(),
		votes_ancestries: full_ancestries.clone(),
	});
	let normal_info = normal_call.get_dispatch_info();
	assert_eq!(normal_info.class, DispatchClass::Operational);
	let normal_total = normal_info.call_weight.saturating_add(op.base_extrinsic);
	assert!(normal_total.ref_time() < op_reserved.ref_time());
	assert!(normal_total.proof_size() < op_reserved.proof_size());

	// Worst-case accepted commit carries `2 * MaxValidators` precommits plus `MaxVotesAncestries`.
	let max_eq_v = max_v.saturating_mul(2);
	let max_eq_call = RuntimeCall::Validator(pallet_validator::Call::anchor_grandpa_commit {
		set_id: 0,
		round: 1,
		commit: Commit::<Header> {
			target_hash: H256::zero(),
			target_number: 1,
			precommits: vec![dummy_precommit; max_eq_v],
		}
		.into(),
		votes_ancestries: full_ancestries,
	});
	let max_eq_info = max_eq_call.get_dispatch_info();
	assert_eq!(max_eq_info.class, DispatchClass::Operational);
	let max_eq_total = max_eq_info.call_weight.saturating_add(op.base_extrinsic);
	assert!(max_eq_total.ref_time() < op_max_extrinsic.ref_time());
	assert!(max_eq_total.ref_time() < op_max_total.ref_time());
	assert!(max_eq_total.proof_size() < op_max_extrinsic.proof_size());
	assert!(max_eq_total.proof_size() < op_max_total.proof_size());

	let max_eq_xt: UncheckedExtrinsic =
		sp_runtime::generic::UncheckedExtrinsic::new_bare(max_eq_call).into();
	let op_max_len =
		*<Runtime as frame_system::Config>::BlockLength::get().max.get(DispatchClass::Operational);
	assert!((max_eq_xt.encoded_size() as u32) < op_max_len);
}

#[test]
fn challenge_state_proof_operational_weight_and_length_fit_runtime_block_limits() {
	use frame_support::dispatch::{DispatchClass, GetDispatchInfo};

	new_test_ext().execute_with(|| {
		let limits = <Runtime as frame_system::Config>::BlockWeights::get();
		let op = limits.get(DispatchClass::Operational);
		let op_reserved = op.reserved.expect("operational reserved configured");
		let op_max_extrinsic = op.max_extrinsic.expect("operational max_extrinsic configured");
		let op_max_total = op.max_total.expect("operational max_total configured");
		let op_max_len =
			*<Runtime as frame_system::Config>::BlockLength::get().max.get(DispatchClass::Operational);

		let max_nodes =
			<<Runtime as pallet_validator::Config>::MaxStateProofNodes as Get<u32>>::get() as usize;
		let max_node_size =
			<<Runtime as pallet_validator::Config>::MaxStateProofNodeSize as Get<u32>>::get() as usize;
		let full_node: pallet_validator::ProofNodeOf<Runtime> =
			vec![0xAA; max_node_size].try_into().unwrap();
		let full_proof: pallet_validator::ProofNodesOf<Runtime> =
			vec![full_node; max_nodes].try_into().unwrap();
		let header = Header::new(1, H256::zero(), H256::zero(), H256::zero(), Default::default());
		let offender = Sr25519Keyring::Bob.to_account_id();

		let unsigned_call =
			RuntimeCall::Validator(pallet_validator::Call::challenge_state_proof_unsigned {
				session_index: 0,
				slot: 0,
				offender: offender.clone(),
				header: header.clone(),
				proof_nodes: full_proof.clone(),
			});
		let unsigned_xt: UncheckedExtrinsic =
			sp_runtime::generic::UncheckedExtrinsic::new_bare(unsigned_call).into();
		let unsigned_info = unsigned_xt.get_dispatch_info();
		assert_eq!(unsigned_info.class, DispatchClass::Operational);
		let unsigned_total = unsigned_info.total_weight().saturating_add(op.base_extrinsic);
		assert!(unsigned_total.ref_time() < op_reserved.ref_time());
		assert!(unsigned_total.ref_time() < op_max_extrinsic.ref_time());
		assert!(unsigned_total.ref_time() < op_max_total.ref_time());
		assert!(unsigned_total.proof_size() < op_reserved.proof_size());
		assert!(unsigned_total.proof_size() < op_max_extrinsic.proof_size());
		assert!(unsigned_total.proof_size() < op_max_total.proof_size());
		assert!((unsigned_xt.encoded_size() as u32) < op_max_len);

		let signed_call = RuntimeCall::Validator(pallet_validator::Call::challenge_state_proof {
			session_index: 0,
			slot: 0,
			offender,
			header,
			proof_nodes: full_proof,
		});
		let signed_xt = common::signed_immortal(Sr25519Keyring::Charlie, 0, signed_call);
		let signed_info = signed_xt.get_dispatch_info();
		assert_eq!(signed_info.class, DispatchClass::Operational);
		let signed_total = signed_info.total_weight().saturating_add(op.base_extrinsic);
		assert!(signed_total.ref_time() < op_reserved.ref_time());
		assert!(signed_total.ref_time() < op_max_extrinsic.ref_time());
		assert!(signed_total.ref_time() < op_max_total.ref_time());
		assert!(signed_total.proof_size() < op_reserved.proof_size());
		assert!(signed_total.proof_size() < op_max_extrinsic.proof_size());
		assert!(signed_total.proof_size() < op_max_total.proof_size());
		assert!((signed_xt.encoded_size() as u32) < op_max_len);
	});
}

fn build_large_state_challenge_block(
	block_num: BlockNumber,
	parent_hash: H256,
	session_index: u32,
	slot: u8,
	who: &AccountId,
) -> (Header, H256, H256, Vec<Vec<u8>>) {
	use sp_runtime::traits::BlakeTwo256;
	use sp_trie::{LayoutV1, MemoryDB, TrieDBMutBuilder, TrieMut};

	let mut db = MemoryDB::<BlakeTwo256>::default();
	let mut root = H256::zero();
	{
		let mut trie = TrieDBMutBuilder::<LayoutV1<BlakeTwo256>>::new(&mut db, &mut root).build();
		for i in 0..1_024u32 {
			let mut key = [0u8; 10];
			for (bit, byte) in key.iter_mut().enumerate() {
				*byte = (((i >> bit) & 1) as u8) << 4;
			}
			trie.insert(&key, &sp_io::hashing::blake2_256(&("large_v", i).encode()))
				.unwrap();
		}
	}
	let hdr = Header::new(block_num, H256::zero(), root, parent_hash, Default::default());
	let (expected, raw_nodes) = pallet_validator::compute_state_challenge_digest_with_proof(
		&db,
		root,
		hdr.hash(),
		session_index,
		slot,
		&who.encode(),
	)
	.unwrap();
	assert!(
		raw_nodes.len() >= 494,
		"expected at least 494 unique trie nodes, got {}",
		raw_nodes.len(),
	);
	let forged = H256::from_slice(&expected.as_bytes().iter().map(|b| !b).collect::<Vec<_>>());
	(hdr, expected, forged, raw_nodes)
}

fn setup_forged_large_state_proof() -> (u32, BlockNumber, H256, Header, H256, H256, Vec<Vec<u8>>) {
	let alice = Sr25519Keyring::Alice.to_account_id();
	let bob = Sr25519Keyring::Bob.to_account_id();
	let challenger = Sr25519Keyring::Charlie.to_account_id();
	let bob_gran = GrandpaId::from(Ed25519Keyring::Bob.public());
	let bond = min_bond();
	let period = session_period();

	Balances::set_balance(&alice, bond * 5);
	Balances::set_balance(&bob, bond * 5);
	Balances::set_balance(&challenger, bond * 2 + 100 * UNIT);
	grant_qualified_identity(&bob);

	let mut parent_hash =
		produce_block_with_inherents(System::block_hash(0), None, None, Vec::new()).hash();
	assert_ok!(Validator::lock(RuntimeOrigin::signed(alice), bond));
	set_grandpa_keys(&bob, Ed25519Keyring::Bob);
	assert_ok!(Validator::lock(RuntimeOrigin::signed(bob.clone()), bond));
	while System::block_number() < period * 2 {
		parent_hash = produce_block_with_inherents(parent_hash, None, None, Vec::new()).hash();
	}

	let (bob_sess, b0, _) = Validator::challenge_blocks_for(&bob).expect("bob challenge scheduled");
	while System::block_number() + 1 < b0 {
		parent_hash = produce_block_with_inherents(parent_hash, None, None, Vec::new()).hash();
	}
	let (hdr, expected, forged, raw_nodes) =
		build_large_state_challenge_block(b0, parent_hash, bob_sess, 0, &bob);
	let _ = produce_block_with_inherents(parent_hash, None, None, Vec::new());
	let b0_hash = hdr.hash();
	frame_system::BlockHash::<Runtime>::insert(b0, b0_hash);
	let forged_xt = build_state_proof_xt(bob_sess, 0, b0, b0_hash, forged, Ed25519Keyring::Bob, bob_gran);
	let next_parent = produce_block_with_inherents(b0_hash, None, None, vec![forged_xt]).hash();
	(bob_sess, b0, next_parent, hdr, expected, forged, raw_nodes)
}

#[test]
#[allow(deprecated)]
fn executive_unsigned_challenge_state_proof_slashes_large_proof_with_single_pass_cache() {
	use pallet_validator::ValidatorInherentPayload;
	use sp_runtime::traits::ValidateUnsigned;

	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let bob = Sr25519Keyring::Bob.to_account_id();
		let bond = min_bond();
		let (bob_sess, b0, parent_hash, hdr, expected, forged, raw_nodes) =
			setup_forged_large_state_proof();

		// Confirm single-pass pre_dispatch populates the verification cache for this exact payload.
		let bounded: pallet_validator::ProofNodesOf<Runtime> = raw_nodes
			.iter()
			.map(|n| pallet_validator::ProofNodeOf::<Runtime>::try_from(n.clone()).unwrap())
			.collect::<Vec<_>>()
			.try_into()
			.unwrap();
		let check_call = pallet_validator::Call::<Runtime>::challenge_state_proof_unsigned {
			session_index: bob_sess,
			slot: 0,
			offender: bob.clone(),
			header: hdr.clone(),
			proof_nodes: bounded,
		};
		assert!(!pallet_validator::VerifiedFraudChallengeCache::<Runtime>::exists());
		assert_ok!(Validator::pre_dispatch(&check_call));
		assert!(pallet_validator::VerifiedFraudChallengeCache::<Runtime>::exists());
		pallet_validator::VerifiedFraudChallengeCache::<Runtime>::kill();

		let treasury_before = Balances::free_balance(TreasuryAccount::get());
		let escrow_before = pallet_validator::TotalBondedEscrow::<Runtime>::get();
		let _ = produce_block_with_inherents(
			parent_hash,
			None,
			Some(ValidatorInherentPayload::ChallengeStateProof {
				session_index: bob_sess,
				slot: 0,
				offender: bob.clone(),
				header: hdr,
				proof_nodes: raw_nodes,
			}),
			Vec::new(),
		);
		assert!(!pallet_validator::VerifiedFraudChallengeCache::<Runtime>::exists());
		assert_eq!(Balances::free_balance(TreasuryAccount::get()), treasury_before + bond);
		assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), escrow_before - bond);
		let bob_bond = ValidatorBonds::<Runtime>::get(&bob).expect("sitting kicked bond kept");
		assert_eq!((bob_bond.amount, bob_bond.status), (0, ValidatorStatus::Kicked));
		assert!(pallet_validator::StateProofs::<Runtime>::get(bob_sess, (0, &bob))
			.unwrap()
			.challenged);
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::StateProofFraudSlashed {
				who: bob,
				session_index: bob_sess,
				slot: 0,
				challenge_block: b0,
				submitted: forged,
				expected,
			},
		));
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn executive_signed_challenge_state_proof_slashes_large_proof_and_refunds_fee() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let bob = Sr25519Keyring::Bob.to_account_id();
		let challenger = Sr25519Keyring::Charlie.to_account_id();
		let bond = min_bond();
		let (bob_sess, b0, parent_hash, hdr, expected, forged, raw_nodes) =
			setup_forged_large_state_proof();

		let bounded: pallet_validator::ProofNodesOf<Runtime> = raw_nodes
			.into_iter()
			.map(|n| pallet_validator::ProofNodeOf::<Runtime>::try_from(n).unwrap())
			.collect::<Vec<_>>()
			.try_into()
			.unwrap();
		let call = RuntimeCall::Validator(pallet_validator::Call::challenge_state_proof {
			session_index: bob_sess,
			slot: 0,
			offender: bob.clone(),
			header: hdr,
			proof_nodes: bounded,
		});
		let xt = common::signed_immortal(Sr25519Keyring::Charlie, 0, call);
		assert!(validate_tx(TransactionSource::External, xt.clone(), parent_hash).is_ok());

		let challenger_before = Balances::free_balance(&challenger);
		let treasury_before = Balances::free_balance(TreasuryAccount::get());
		let escrow_before = pallet_validator::TotalBondedEscrow::<Runtime>::get();
		let _ = produce_block_with_inherents(parent_hash, None, None, vec![xt]);

		assert_eq!(Balances::free_balance(&challenger), challenger_before);
		assert_eq!(Balances::free_balance(TreasuryAccount::get()), treasury_before + bond);
		assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), escrow_before - bond);
		let bob_bond = ValidatorBonds::<Runtime>::get(&bob).expect("sitting kicked bond kept");
		assert_eq!((bob_bond.amount, bob_bond.status), (0, ValidatorStatus::Kicked));
		assert!(pallet_validator::StateProofs::<Runtime>::get(bob_sess, (0, &bob))
			.unwrap()
			.challenged);
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::StateProofFraudSlashed {
				who: bob,
				session_index: bob_sess,
				slot: 0,
				challenge_block: b0,
				submitted: forged,
				expected,
			},
		));
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn block_builder_and_executive_apply_validator_commit_inherent_once_per_block() {
	use pallet_validator::{ValidatorInherentPayload, INHERENT_IDENTIFIER};
	use sp_block_builder::runtime_decl_for_block_builder::BlockBuilderV6;
	use sp_runtime::{traits::Block as BlockT, transaction_validity::TransactionValidityError};

	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let interval = <Runtime as pallet_validator::Config>::CommitAnchorInterval::get();
		let h1 = produce_block_with_inherents(System::block_hash(0), None, None, Vec::new()).hash();
		let second_target = 1 + interval;
		let mut parent_hash = h1;
		while System::block_number() < second_target {
			parent_hash = produce_block_with_inherents(parent_hash, None, None, Vec::new()).hash();
		}
		let second_hash = parent_hash;
		let next_block = second_target + 1;
		let c1 = sign_test_commit(0, 1, 1, h1, &[Ed25519Keyring::Alice]);

		let header_next = Header::new(
			next_block,
			Default::default(),
			Default::default(),
			second_hash,
			Default::default(),
		);
		let ts_ms = pallet_timestamp::Now::<Runtime>::get().saturating_add(10_000);
		let mut inh_next = sp_inherents::InherentData::new();
		inh_next.put_data(sp_timestamp::INHERENT_IDENTIFIER, &ts_ms).unwrap();
		inh_next
			.put_data(
				INHERENT_IDENTIFIER,
				&ValidatorInherentPayload::<AccountId, Header>::AnchorCommit {
					set_id: 0,
					round: 1,
					commit: c1.into(),
					votes_ancestries: Vec::new(),
				},
			)
			.unwrap();

		let inherents =
			<Runtime as BlockBuilderV6<numen_runtime::Block>>::inherent_extrinsics(inh_next.clone());
		assert_eq!(inherents.len(), 2);
		let check = <Runtime as BlockBuilderV6<numen_runtime::Block>>::check_inherents(
			numen_runtime::Block::new(header_next.clone(), inherents.clone()).into(),
			inh_next,
		);
		assert!(check.ok(), "check_inherents failed");

		let _ = Executive::initialize_block(&header_next);
		for xt in inherents {
			assert!(Executive::apply_extrinsic(xt).unwrap().is_ok());
		}

		// Second commit clears `CommitAnchorInterval` so only `InherentIncluded` blocks it here.
		let c2_advancing =
			sign_test_commit(0, 2, second_target, second_hash, &[Ed25519Keyring::Alice]);
		let second_inh: UncheckedExtrinsic = sp_runtime::generic::UncheckedExtrinsic::new_bare(
			RuntimeCall::Validator(pallet_validator::Call::anchor_grandpa_commit {
				set_id: 0,
				round: 2,
				commit: c2_advancing.into(),
				votes_ancestries: BoundedVec::default(),
			}),
		)
		.into();
		assert_eq!(
			Executive::apply_extrinsic(second_inh.clone()),
			Err(TransactionValidityError::Invalid(InvalidTransaction::Stale)),
		);

		let h_next = Executive::finalize_block().hash();
		let anchored = pallet_validator::AnchoredFinality::<Runtime>::get();
		assert_eq!(anchored.block_number, 1);
		assert_eq!(anchored.block_hash, h1);
		assert_eq!(anchored.set_id, 0);
		assert_eq!(anchored.round, 1);
		assert!(!pallet_validator::InherentIncluded::<Runtime>::get());
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::FinalityAnchored {
				set_id: 0,
				round: 1,
				target_number: 1,
				target_hash: h1,
				voter_count: 1,
			},
		));

		let header_after = Header::new(
			next_block + 1,
			Default::default(),
			Default::default(),
			h_next,
			Default::default(),
		);
		let _ = Executive::initialize_block(&header_after);
		let ts_after = pallet_timestamp::Now::<Runtime>::get().saturating_add(10_000);
		let ts_after_xt: UncheckedExtrinsic = sp_runtime::generic::UncheckedExtrinsic::new_bare(
			RuntimeCall::Timestamp(pallet_timestamp::Call::set { now: ts_after }),
		)
		.into();
		assert!(Executive::apply_extrinsic(ts_after_xt).unwrap().is_ok());
		assert!(Executive::apply_extrinsic(second_inh).unwrap().is_ok());
		let _ = Executive::finalize_block();
		let anchored_after = pallet_validator::AnchoredFinality::<Runtime>::get();
		assert_eq!(anchored_after.block_number, second_target);
		assert_eq!(anchored_after.block_hash, second_hash);
		assert_eq!(anchored_after.set_id, 0);
		assert_eq!(anchored_after.round, 2);
		assert!(!pallet_validator::InherentIncluded::<Runtime>::get());
	});
}

#[test]
fn classify_commit_inherent_enforces_anchor_interval_session_boundary_and_rollback() {
	use numen_runtime::apis::runtime_decl_for_validator_quality_api::ValidatorQualityApiV1;
	use pallet_validator::{CommitInherentStatus, ValidatorInherentPayload};

	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let period = session_period();
		let interval = <Runtime as pallet_validator::Config>::CommitAnchorInterval::get();

		let mut parent_hash =
			produce_block_with_inherents(System::block_hash(0), None, None, Vec::new()).hash();

		// First commit in session 0 is `Urgent`; forged signature is `Invalid`; neither mutates storage.
		let c1 = sign_test_commit(0, 1, 1, parent_hash, &[Ed25519Keyring::Alice]);
		let mut c1_bad_sig = c1.clone();
		c1_bad_sig.precommits[0].signature =
			GrandpaSig::from(sp_core::ed25519::Signature::from_raw([0u8; 64]));
		assert_storage_noop!({
			assert_eq!(
				<Runtime as ValidatorQualityApiV1<numen_runtime::Block>>::classify_commit_inherent(
					parent_hash,
					0,
					1,
					c1.clone().into(),
					Vec::new(),
				),
				CommitInherentStatus::Urgent,
			);
			assert_eq!(
				<Runtime as ValidatorQualityApiV1<numen_runtime::Block>>::classify_commit_inherent(
					parent_hash,
					0,
					1,
					c1_bad_sig.into(),
					Vec::new(),
				),
				CommitInherentStatus::Invalid,
			);
		});

		parent_hash = produce_block_with_inherents(
			parent_hash,
			None,
			Some(ValidatorInherentPayload::AnchorCommit {
				set_id: 0,
				round: 1,
				commit: c1.into(),
				votes_ancestries: Vec::new(),
			}),
			Vec::new(),
		)
		.hash();
		assert_eq!(pallet_validator::AnchoredFinality::<Runtime>::get().block_number, 1);

		// Exact `CommitAnchorInterval - 1` boundary returns `NotYet`, and `CommitAnchorInterval` returns `Periodic`.
		while System::block_number() < interval {
			parent_hash = produce_block_with_inherents(parent_hash, None, None, Vec::new()).hash();
		}
		assert_eq!(System::block_number() - 1, interval - 1);
		let c_before_interval =
			sign_test_commit(0, 2, System::block_number(), parent_hash, &[Ed25519Keyring::Alice]);
		assert_storage_noop!({
			assert_eq!(
				<Runtime as ValidatorQualityApiV1<numen_runtime::Block>>::classify_commit_inherent(
					parent_hash,
					0,
					2,
					c_before_interval.into(),
					Vec::new(),
				),
				CommitInherentStatus::NotYet,
			);
		});

		parent_hash = produce_block_with_inherents(parent_hash, None, None, Vec::new()).hash();
		assert_eq!(System::block_number() - 1, interval);
		let c_at_interval =
			sign_test_commit(0, 3, System::block_number(), parent_hash, &[Ed25519Keyring::Alice]);
		assert_storage_noop!({
			assert_eq!(
				<Runtime as ValidatorQualityApiV1<numen_runtime::Block>>::classify_commit_inherent(
					parent_hash,
					0,
					3,
					c_at_interval.into(),
					Vec::new(),
				),
				CommitInherentStatus::Periodic,
			);
		});

		// Advance to `period - 2` and saturate `anchor_count` at 4 (`MAX_ANCHORS_PER_SESSION`):
		// at `period - 2` (`next = period - 1`, not a session boundary) classification is `NotYet`,
		// whereas at `period - 1` (`next = period`, `ShouldEndSession` runs `Session::on_initialize`)
		// the fresh session resets `anchor_count` and classification becomes `Periodic` without committing storage.
		while System::block_number() < period - 2 {
			parent_hash = produce_block_with_inherents(parent_hash, None, None, Vec::new()).hash();
		}
		pallet_validator::CurrentSessionSnapshot::<Runtime>::mutate(|maybe_snap| {
			maybe_snap.as_mut().expect("session 0 snapshot").anchor_count = 4;
		});
		let c_pre_boundary =
			sign_test_commit(0, 4, period - 2, parent_hash, &[Ed25519Keyring::Alice]);
		assert_storage_noop!({
			assert_eq!(
				<Runtime as ValidatorQualityApiV1<numen_runtime::Block>>::classify_commit_inherent(
					parent_hash,
					0,
					4,
					c_pre_boundary.into(),
					Vec::new(),
				),
				CommitInherentStatus::NotYet,
			);
		});

		parent_hash = produce_block_with_inherents(parent_hash, None, None, Vec::new()).hash();
		assert_eq!(System::block_number(), period - 1);
		let c_at_boundary =
			sign_test_commit(0, 5, period - 1, parent_hash, &[Ed25519Keyring::Alice]);
		assert_storage_noop!({
			assert_eq!(
				<Runtime as ValidatorQualityApiV1<numen_runtime::Block>>::classify_commit_inherent(
					parent_hash,
					0,
					5,
					c_at_boundary.clone().into(),
					Vec::new(),
				),
				CommitInherentStatus::Periodic,
			);
		});
		assert_eq!(Session::current_index(), 0);

		// Overflow at `u32::MAX` safely returns `Invalid` without mutating state.
		System::set_block_number(u32::MAX);
		assert_storage_noop!({
			assert_eq!(
				<Runtime as ValidatorQualityApiV1<numen_runtime::Block>>::classify_commit_inherent(
					parent_hash,
					0,
					5,
					c_at_boundary.into(),
					Vec::new(),
				),
				CommitInherentStatus::Invalid,
			);
		});
	});
}

#[test]
fn classify_commit_inherent_tracks_standard_set_transition_and_forced_recovery() {
	use numen_runtime::apis::runtime_decl_for_validator_quality_api::ValidatorQualityApiV1;
	use pallet_validator::{CommitInherentStatus, ValidatorInherentPayload};

	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let bond = min_bond();
		let period = session_period();

		Balances::set_balance(&alice, bond * 5);
		Balances::set_balance(&bob, bond * 5);
		grant_qualified_identity(&bob);

		let mut parent_hash =
			produce_block_with_inherents(System::block_hash(0), None, None, Vec::new()).hash();
		assert_ok!(Validator::lock(RuntimeOrigin::signed(alice.clone()), bond));
		set_grandpa_keys(&bob, Ed25519Keyring::Bob);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(bob.clone()), bond));

		// Advance across session 0 -> 1 -> 2, anchoring once in session 0 and once in session 1.
		let c_s0 = sign_test_commit(0, 1, 1, parent_hash, &[Ed25519Keyring::Alice]);
		parent_hash = produce_block_with_inherents(
			parent_hash,
			None,
			Some(ValidatorInherentPayload::AnchorCommit {
				set_id: 0,
				round: 1,
				commit: c_s0.into(),
				votes_ancestries: Vec::new(),
			}),
			Vec::new(),
		)
		.hash();
		while System::block_number() < period * 2 {
			let now = System::block_number();
			let payload = if now == period {
				let c_s1 = sign_test_commit(0, 2, period, parent_hash, &[Ed25519Keyring::Alice]);
				Some(ValidatorInherentPayload::AnchorCommit {
					set_id: 0,
					round: 2,
					commit: c_s1.into(),
					votes_ancestries: Vec::new(),
				})
			} else {
				None
			};
			parent_hash = produce_block_with_inherents(parent_hash, None, payload, Vec::new()).hash();
		}
		assert_eq!(Grandpa::current_set_id(), 1);

		// At enactment boundary `period * 2`, set 0 finalizes the handoff (`Urgent`) while set 1
		// cannot vote on its own `effective_block` (`Invalid`).
		let c_set0_boundary =
			sign_test_commit(0, 3, period * 2, parent_hash, &[Ed25519Keyring::Alice]);
		let c_set1_on_effective = sign_test_commit(
			1,
			1,
			period * 2,
			parent_hash,
			&[Ed25519Keyring::Alice, Ed25519Keyring::Bob],
		);
		assert_storage_noop!({
			assert_eq!(
				<Runtime as ValidatorQualityApiV1<numen_runtime::Block>>::classify_commit_inherent(
					parent_hash,
					0,
					3,
					c_set0_boundary.into(),
					Vec::new(),
				),
				CommitInherentStatus::Urgent,
			);
			assert_eq!(
				<Runtime as ValidatorQualityApiV1<numen_runtime::Block>>::classify_commit_inherent(
					parent_hash,
					1,
					1,
					c_set1_on_effective.into(),
					Vec::new(),
				),
				CommitInherentStatus::Invalid,
			);
		});

		// One block past `period * 2`, set 1 is `Urgent` and anchors via `Executive`.
		parent_hash = produce_block_with_inherents(parent_hash, None, None, Vec::new()).hash();
		let c_set1_target = System::block_number();
		let c_set1 = sign_test_commit(
			1,
			1,
			c_set1_target,
			parent_hash,
			&[Ed25519Keyring::Alice, Ed25519Keyring::Bob],
		);
		assert_storage_noop!({
			assert_eq!(
				<Runtime as ValidatorQualityApiV1<numen_runtime::Block>>::classify_commit_inherent(
					parent_hash,
					1,
					1,
					c_set1.clone().into(),
					Vec::new(),
				),
				CommitInherentStatus::Urgent,
			);
		});
		parent_hash = produce_block_with_inherents(
			parent_hash,
			None,
			Some(ValidatorInherentPayload::AnchorCommit {
				set_id: 1,
				round: 1,
				commit: c_set1.into(),
				votes_ancestries: Vec::new(),
			}),
			Vec::new(),
		)
		.hash();
		assert_eq!(pallet_validator::AnchoredFinality::<Runtime>::get().set_id, 1);

		// Bob exits and session 3 stalls; `Grandpa::note_stalled` enacts forced set 2 (`[Alice]`)
		// at `period * 4`, which classifies `Urgent` and clears `StalledSessions`.
		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(bob)));
		while System::block_number() + 1 < period * 4 {
			parent_hash = produce_block_with_inherents(parent_hash, None, None, Vec::new()).hash();
		}
		let anchored_before_force = pallet_validator::AnchoredFinality::<Runtime>::get().block_number;
		assert_ok!(Grandpa::note_stalled(RuntimeOrigin::root(), 0, anchored_before_force));
		parent_hash = produce_block_with_inherents(parent_hash, None, None, Vec::new()).hash();
		let forced_set_id = Grandpa::current_set_id();
		assert_eq!(forced_set_id, 2);
		let forced_rec =
			pallet_validator::GrandpaAuthoritySets::<Runtime>::get(forced_set_id).unwrap();
		assert!(forced_rec.is_forced);
		assert_eq!(forced_rec.members.len(), 1);

		let c_forced =
			sign_test_commit(forced_set_id, 1, period * 4, parent_hash, &[Ed25519Keyring::Alice]);
		assert_storage_noop!({
			assert_eq!(
				<Runtime as ValidatorQualityApiV1<numen_runtime::Block>>::classify_commit_inherent(
					parent_hash,
					forced_set_id,
					1,
					c_forced.clone().into(),
					Vec::new(),
				),
				CommitInherentStatus::Urgent,
			);
		});
		let _ = produce_block_with_inherents(
			parent_hash,
			None,
			Some(ValidatorInherentPayload::AnchorCommit {
				set_id: forced_set_id,
				round: 1,
				commit: c_forced.into(),
				votes_ancestries: Vec::new(),
			}),
			Vec::new(),
		);
		assert_eq!(pallet_validator::AnchoredFinality::<Runtime>::get().set_id, forced_set_id);
		assert_eq!(pallet_validator::StalledSessions::<Runtime>::get(), 0);
	});
}

#[test]
fn executive_slashes_forged_state_proof_via_inherent_and_rejects_bad_signature() {
	use pallet_validator::ValidatorInherentPayload;

	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let bob_gran = GrandpaId::from(Ed25519Keyring::Bob.public());
		let bond = min_bond();
		let period = session_period();

		Balances::set_balance(&alice, bond * 5);
		Balances::set_balance(&bob, bond * 5);
		grant_qualified_identity(&bob);

		let mut parent_hash =
			produce_block_with_inherents(System::block_hash(0), None, None, Vec::new()).hash();
		assert_ok!(Validator::lock(RuntimeOrigin::signed(alice.clone()), bond));
		set_grandpa_keys(&bob, Ed25519Keyring::Bob);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(bob.clone()), bond));
		while System::block_number() < period * 2 {
			parent_hash = produce_block_with_inherents(parent_hash, None, None, Vec::new()).hash();
		}

		let (bob_sess, b0, _) = Validator::challenge_blocks_for(&bob).expect("bob challenge scheduled");
		assert_eq!(bob_sess, 2);
		while System::block_number() + 1 < b0 {
			parent_hash = produce_block_with_inherents(parent_hash, None, None, Vec::new()).hash();
		}

		let (synthetic_b0_header, expected_digest, forged_digest, proof_nodes) =
			build_synthetic_state_challenge_block(b0, parent_hash, bob_sess, 0, &bob);
		let _ = produce_block_with_inherents(parent_hash, None, None, Vec::new());
		assert_eq!(System::block_number(), b0);
		let b0_hash = synthetic_b0_header.hash();
		frame_system::BlockHash::<Runtime>::insert(b0, b0_hash);
		parent_hash = b0_hash;

		// Forged signature on `submit_state_proof` is rejected by both `validate_transaction` and `apply_extrinsic`.
		let bad_sig_xt = build_state_proof_xt(
			bob_sess,
			0,
			b0,
			b0_hash,
			forged_digest,
			Ed25519Keyring::Alice,
			bob_gran.clone(),
		);
		let forged_proof_xt = build_state_proof_xt(
			bob_sess,
			0,
			b0,
			b0_hash,
			forged_digest,
			Ed25519Keyring::Bob,
			bob_gran,
		);
		assert_eq!(
			validate_tx(TransactionSource::External, bad_sig_xt.clone(), parent_hash),
			Err(InvalidTransaction::BadProof.into()),
		);
		assert!(validate_tx(TransactionSource::External, forged_proof_xt.clone(), parent_hash).is_ok());

		let probe_header = Header::new(
			b0 + 1,
			Default::default(),
			Default::default(),
			parent_hash,
			Default::default(),
		);
		let _ = Executive::initialize_block(&probe_header);
		let ts_ms = pallet_timestamp::Now::<Runtime>::get().saturating_add(10_000);
		let ts_xt: UncheckedExtrinsic = sp_runtime::generic::UncheckedExtrinsic::new_bare(
			RuntimeCall::Timestamp(pallet_timestamp::Call::set { now: ts_ms }),
		)
		.into();
		assert!(Executive::apply_extrinsic(ts_xt).unwrap().is_ok());
		assert_eq!(
			Executive::apply_extrinsic(bad_sig_xt),
			Err(InvalidTransaction::BadProof.into()),
		);
		assert!(Validator::unchallenged_state_proofs().is_empty());

		assert!(Executive::apply_extrinsic(forged_proof_xt).unwrap().is_ok());
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::StateProofSubmitted {
				who: bob.clone(),
				session_index: bob_sess,
				slot: 0,
				challenge_block: b0,
				digest: forged_digest,
			},
		));
		parent_hash = Executive::finalize_block().hash();
		assert_eq!(Validator::unchallenged_state_proofs().len(), 1);

		let treasury_before = Balances::free_balance(TreasuryAccount::get());
		let escrow_before = pallet_validator::TotalBondedEscrow::<Runtime>::get();
		let _ = produce_block_with_inherents(
			parent_hash,
			None,
			Some(ValidatorInherentPayload::ChallengeStateProof {
				session_index: bob_sess,
				slot: 0,
				offender: bob.clone(),
				header: synthetic_b0_header,
				proof_nodes,
			}),
			Vec::new(),
		);
		assert_eq!(Balances::free_balance(TreasuryAccount::get()), treasury_before + bond);
		assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), escrow_before - bond);
		assert_eq!(pallet_treasury::Deactivated::<Runtime>::get(), Treasury::pot());
		let bob_bond = ValidatorBonds::<Runtime>::get(&bob).expect("sitting kicked bond kept");
		assert_eq!((bob_bond.amount, bob_bond.status), (0, ValidatorStatus::Kicked));
		assert!(
			pallet_validator::StateProofs::<Runtime>::get(bob_sess, (0, &bob))
				.expect("state proof retained")
				.challenged,
		);
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::StateProofFraudSlashed {
				who: bob.clone(),
				session_index: bob_sess,
				slot: 0,
				challenge_block: b0,
				submitted: forged_digest,
				expected: expected_digest,
			},
		));
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::ValidatorSlashed {
				who: bob.clone(),
				amount: bond,
				reason: pallet_validator::KickReason::StateFraud,
			},
		));
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::ValidatorKicked {
				who: bob,
				reason: pallet_validator::KickReason::StateFraud,
			},
		));
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn executive_signed_challenge_state_proof_refunds_fee_on_fraud_and_charges_on_invalid() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let challenger = Sr25519Keyring::Charlie.to_account_id();
		let bob_gran = GrandpaId::from(Ed25519Keyring::Bob.public());
		let bond = min_bond();
		let period = session_period();

		Balances::set_balance(&alice, bond * 5);
		Balances::set_balance(&bob, bond * 5);
		Balances::set_balance(&challenger, bond * 2 + 100 * UNIT);
		grant_qualified_identity(&bob);

		let mut parent_hash =
			produce_block_with_inherents(System::block_hash(0), None, None, Vec::new()).hash();
		assert_ok!(Validator::lock(RuntimeOrigin::signed(alice.clone()), bond));
		set_grandpa_keys(&bob, Ed25519Keyring::Bob);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(bob.clone()), bond));
		while System::block_number() < period * 2 {
			parent_hash = produce_block_with_inherents(parent_hash, None, None, Vec::new()).hash();
		}

		let (bob_sess, b0, _) = Validator::challenge_blocks_for(&bob).expect("bob challenge scheduled");
		while System::block_number() + 1 < b0 {
			parent_hash = produce_block_with_inherents(parent_hash, None, None, Vec::new()).hash();
		}
		let (synthetic_b0_header, expected_digest, forged_digest, raw_nodes) =
			build_synthetic_state_challenge_block(b0, parent_hash, bob_sess, 0, &bob);
		let _ = produce_block_with_inherents(parent_hash, None, None, Vec::new());
		let b0_hash = synthetic_b0_header.hash();
		frame_system::BlockHash::<Runtime>::insert(b0, b0_hash);
		parent_hash = b0_hash;

		let forged_proof_xt = build_state_proof_xt(
			bob_sess,
			0,
			b0,
			b0_hash,
			forged_digest,
			Ed25519Keyring::Bob,
			bob_gran,
		);
		parent_hash = produce_block_with_inherents(parent_hash, None, None, vec![forged_proof_xt]).hash();

		// Invalid signed challenge (empty proof nodes) fails dispatch and charges transaction fee.
		let invalid_call = RuntimeCall::Validator(pallet_validator::Call::challenge_state_proof {
			session_index: bob_sess,
			slot: 0,
			offender: bob.clone(),
			header: synthetic_b0_header.clone(),
			proof_nodes: Default::default(),
		});
		let invalid_xt = common::signed_immortal(Sr25519Keyring::Charlie, 0, invalid_call);
		assert!(validate_tx(
			TransactionSource::External,
			invalid_xt.clone(),
			parent_hash,
		)
		.is_ok());

		let challenger_before_invalid = Balances::free_balance(&challenger);
		assert_eq!(
			apply_block_with_extrinsic(invalid_xt),
			Ok(Err(pallet_validator::Error::<Runtime>::InvalidStateProof.into())),
		);
		parent_hash = System::block_hash(System::block_number());
		assert!(Balances::free_balance(&challenger) < challenger_before_invalid);
		assert_eq!(ValidatorBonds::<Runtime>::get(&bob).unwrap().status, ValidatorStatus::Active);
		assert!(!pallet_validator::StateProofs::<Runtime>::get(bob_sess, (0, &bob))
			.unwrap()
			.challenged);

		// Valid signed fraud challenge refunds full fee (`Pays::No`) and slashes Bob.
		let bounded_nodes: pallet_validator::ProofNodesOf<Runtime> = raw_nodes
			.into_iter()
			.map(|n| pallet_validator::ProofNodeOf::<Runtime>::try_from(n).unwrap())
			.collect::<Vec<_>>()
			.try_into()
			.unwrap();
		let valid_call = RuntimeCall::Validator(pallet_validator::Call::challenge_state_proof {
			session_index: bob_sess,
			slot: 0,
			offender: bob.clone(),
			header: synthetic_b0_header,
			proof_nodes: bounded_nodes,
		});
		let valid_xt = common::signed_immortal(Sr25519Keyring::Charlie, 1, valid_call);
		assert!(validate_tx(
			TransactionSource::External,
			valid_xt.clone(),
			parent_hash,
		)
		.is_ok());

		let challenger_before_valid = Balances::free_balance(&challenger);
		let treasury_before = Balances::free_balance(TreasuryAccount::get());
		let escrow_before = pallet_validator::TotalBondedEscrow::<Runtime>::get();
		let _ = produce_block_with_inherents(parent_hash, None, None, vec![valid_xt]);
		assert_eq!(Balances::free_balance(&challenger), challenger_before_valid);
		assert_eq!(Balances::free_balance(TreasuryAccount::get()), treasury_before + bond);
		assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), escrow_before - bond);
		let bob_bond = ValidatorBonds::<Runtime>::get(&bob).expect("sitting kicked bond kept");
		assert_eq!((bob_bond.amount, bob_bond.status), (0, ValidatorStatus::Kicked));
		assert!(pallet_validator::StateProofs::<Runtime>::get(bob_sess, (0, &bob))
			.unwrap()
			.challenged);
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::StateProofFraudSlashed {
				who: bob,
				session_index: bob_sess,
				slot: 0,
				challenge_block: b0,
				submitted: forged_digest,
				expected: expected_digest,
			},
		));
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn executive_validates_and_applies_grandpa_vote_and_stall_prevote() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let alice_gran = GrandpaId::from(Ed25519Keyring::Alice.public());
		let bond = min_bond();
		Balances::set_balance(&alice, bond * 4);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(alice.clone()), bond));

		let h1 = produce_block_with_inherents(System::block_hash(0), None, None, Vec::new()).hash();
		let vote_input = pallet_validator::GrandpaVoteInput {
			set_id: Grandpa::current_set_id(),
			round: 1,
			target_hash: h1,
			target_number: 1,
		};
		let payload = localized_payload(
			vote_input.round,
			vote_input.set_id,
			&Message::<Header>::Precommit(Precommit::<Header> {
				target_hash: vote_input.target_hash,
				target_number: vote_input.target_number,
			}),
		);
		let forged_vote_xt: UncheckedExtrinsic = sp_runtime::generic::UncheckedExtrinsic::new_bare(
			RuntimeCall::Validator(pallet_validator::Call::submit_grandpa_vote {
				vote: vote_input,
				signature: GrandpaSig::from(Ed25519Keyring::Bob.pair().sign(&payload)),
				id: alice_gran.clone(),
			}),
		)
		.into();
		let valid_vote_xt: UncheckedExtrinsic = sp_runtime::generic::UncheckedExtrinsic::new_bare(
			RuntimeCall::Validator(pallet_validator::Call::submit_grandpa_vote {
				vote: vote_input,
				signature: GrandpaSig::from(Ed25519Keyring::Alice.pair().sign(&payload)),
				id: alice_gran.clone(),
			}),
		)
		.into();
		assert_eq!(
			validate_tx(TransactionSource::External, forged_vote_xt.clone(), h1),
			Err(InvalidTransaction::BadProof.into()),
		);
		assert!(validate_tx(TransactionSource::External, valid_vote_xt.clone(), h1).is_ok());

		let hdr2 = Header::new(2, Default::default(), Default::default(), h1, Default::default());
		let _ = Executive::initialize_block(&hdr2);
		let ts2 = pallet_timestamp::Now::<Runtime>::get().saturating_add(10_000);
		let ts2_xt: UncheckedExtrinsic = sp_runtime::generic::UncheckedExtrinsic::new_bare(
			RuntimeCall::Timestamp(pallet_timestamp::Call::set { now: ts2 }),
		)
		.into();
		assert!(Executive::apply_extrinsic(ts2_xt).unwrap().is_ok());
		assert_eq!(
			Executive::apply_extrinsic(forged_vote_xt),
			Err(InvalidTransaction::BadProof.into()),
		);
		assert!(!Validator::has_voted_this_session(&alice));

		assert!(Executive::apply_extrinsic(valid_vote_xt.clone()).unwrap().is_ok());
		assert!(Validator::has_voted_this_session(&alice));
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::GrandpaVoteRecorded {
				who: alice.clone(),
				session_index: 0,
				round: 1,
				target_number: 1,
			},
		));
		let h2 = Executive::finalize_block().hash();

		// Duplicate vote in the same session is rejected as `Stale` in both entrypoints.
		assert_eq!(
			validate_tx(TransactionSource::External, valid_vote_xt.clone(), h2),
			Err(InvalidTransaction::Stale.into()),
		);
		assert_eq!(
			apply_block_with_extrinsic(valid_vote_xt),
			Err(InvalidTransaction::Stale.into()),
		);

		// Rotate without finality so `StalledSessions == 1`, then test `submit_stall_prevote`.
		rotate_to_next_session();
		Grandpa::on_finalize(System::block_number());
		assert_eq!(pallet_validator::StalledSessions::<Runtime>::get(), 1);
		let sess = Session::current_index();
		let stall_target = System::block_number();
		let stall_hash = H256::repeat_byte(0x77);
		frame_system::BlockHash::<Runtime>::insert(stall_target, stall_hash);

		let prevote_input = pallet_validator::StallPrevoteInput {
			session_index: sess,
			set_id: Grandpa::current_set_id(),
			round: 2,
			target_hash: stall_hash,
			target_number: stall_target,
		};
		let prevote_payload = localized_payload(
			prevote_input.round,
			prevote_input.set_id,
			&Message::<Header>::Prevote(Prevote::<Header> {
				target_hash: prevote_input.target_hash,
				target_number: prevote_input.target_number,
			}),
		);
		let forged_prevote_xt: UncheckedExtrinsic =
			sp_runtime::generic::UncheckedExtrinsic::new_bare(RuntimeCall::Validator(
				pallet_validator::Call::submit_stall_prevote {
					prevote: prevote_input,
					signature: GrandpaSig::from(Ed25519Keyring::Bob.pair().sign(&prevote_payload)),
					id: alice_gran.clone(),
				},
			))
			.into();
		let valid_prevote_xt: UncheckedExtrinsic =
			sp_runtime::generic::UncheckedExtrinsic::new_bare(RuntimeCall::Validator(
				pallet_validator::Call::submit_stall_prevote {
					prevote: prevote_input,
					signature: GrandpaSig::from(Ed25519Keyring::Alice.pair().sign(&prevote_payload)),
					id: alice_gran,
				},
			))
			.into();
		assert_eq!(
			validate_tx(TransactionSource::External, forged_prevote_xt.clone(), stall_hash),
			Err(InvalidTransaction::BadProof.into()),
		);
		assert!(validate_tx(TransactionSource::External, valid_prevote_xt.clone(), stall_hash).is_ok());

		let next_hdr = Header::new(
			stall_target + 1,
			Default::default(),
			Default::default(),
			stall_hash,
			Default::default(),
		);
		let _ = Executive::initialize_block(&next_hdr);
		let ts_next = pallet_timestamp::Now::<Runtime>::get().saturating_add(10_000);
		let ts_next_xt: UncheckedExtrinsic = sp_runtime::generic::UncheckedExtrinsic::new_bare(
			RuntimeCall::Timestamp(pallet_timestamp::Call::set { now: ts_next }),
		)
		.into();
		assert!(Executive::apply_extrinsic(ts_next_xt).unwrap().is_ok());
		assert_eq!(
			Executive::apply_extrinsic(forged_prevote_xt),
			Err(InvalidTransaction::BadProof.into()),
		);
		assert!(pallet_validator::StallPrevotes::<Runtime>::get(sess, &alice).is_none());

		assert!(Executive::apply_extrinsic(valid_prevote_xt.clone())
			.unwrap()
			.is_ok());
		let recorded = pallet_validator::StallPrevotes::<Runtime>::get(sess, &alice)
			.expect("stall prevote recorded");
		assert_eq!(
			(recorded.round, recorded.target_number, recorded.is_canonical),
			(2, stall_target, true),
		);
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::StallPrevoteRecorded {
				who: alice,
				session_index: sess,
				round: 2,
				target_number: stall_target,
				target_hash: stall_hash,
				is_canonical: true,
			},
		));
		let h_next = Executive::finalize_block().hash();

		// Replaying the same stall prevote fails with `Stale` in both `validate_transaction` and `apply_extrinsic`.
		assert_eq!(
			validate_tx(TransactionSource::External, valid_prevote_xt.clone(), h_next),
			Err(InvalidTransaction::Stale.into()),
		);
		assert_eq!(
			apply_block_with_extrinsic(valid_prevote_xt),
			Err(InvalidTransaction::Stale.into()),
		);
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}

fn fund_session_with_one_qualified_validator() {
	let alice = Sr25519Keyring::Alice.to_account_id();
	let bob = Sr25519Keyring::Bob.to_account_id();
	let miner = Sr25519Keyring::Ferdie.to_account_id();
	let reward_pot = ValidatorPotAccount::get();
	let bond = min_bond();

	Balances::set_balance(&alice, bond * 5);
	Balances::set_balance(&bob, bond * 5);
	grant_qualified_identity(&bob);
	assert_ok!(Validator::lock(
		RuntimeOrigin::signed(alice.clone()),
		bond * 2
	));
	set_grandpa_keys(&bob, Ed25519Keyring::Bob);
	assert_ok!(Validator::lock(RuntimeOrigin::signed(bob.clone()), bond));

	// Rotate twice so Alice (weight 2) and Bob (weight 1) both sit in session 2 / GRANDPA set 2
	// (set 1 updated Alice's weight at session 1 and set 2 added Bob at session 2).
	rotate_to_next_session_with_finality();
	rotate_to_next_session_with_finality();
	assert_eq!(Session::current_index(), 2);
	let set_id = Grandpa::current_set_id();
	assert_eq!(set_id, 2);

	// Produce 3 authored blocks so `BlockReward` mints validator share directly into `ValidatorPotAccount`.
	let pot_before = Balances::free_balance(&reward_pot);
	let mut parent_hash = System::block_hash(System::block_number());
	for _ in 0..3 {
		parent_hash =
			produce_block_with_inherents(parent_hash, Some(&miner), None, Vec::new()).hash();
	}
	let pot_after_mining = Balances::free_balance(&reward_pot);
	let per_block_pot = <Runtime as pallet_reward::Config>::InitialReward::get() / 2;
	assert_eq!(pot_after_mining - pot_before, per_block_pot * 3);

	// Anchor a commit signed by both validators to satisfy the >2/3 supermajority threshold.
	// Alice submits both state proofs and qualifies; Bob omits them so his 1/3 share goes to Treasury.
	let target_block = System::block_number();
	let commit = sign_test_commit(
		set_id,
		1,
		target_block,
		parent_hash,
		&[Ed25519Keyring::Alice, Ed25519Keyring::Bob],
	);
	let anchored = produce_block_with_inherents(
		parent_hash,
		None,
		Some(pallet_validator::ValidatorInherentPayload::AnchorCommit {
			set_id,
			round: 1,
			commit: commit.into(),
			votes_ancestries: Vec::new(),
		}),
		Vec::new(),
	);
	submit_state_proofs_chronologically(&[(alice.clone(), Ed25519Keyring::Alice)], anchored.hash());
}

#[test]
fn session_rotation_distributes_block_rewards_to_paid_qualified_validators() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		fund_session_with_one_qualified_validator();
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let bond = min_bond();
		let period = session_period();
		let reward_pot = ValidatorPotAccount::get();
		let distributable = Balances::free_balance(&reward_pot).saturating_sub(EXISTENTIAL_DEPOSIT);
		let expected_alice_share = distributable * 2 / 3;
		let expected_treasury_share = distributable - expected_alice_share;
		let alice_before = Balances::free_balance(&alice);
		let bob_before = Balances::free_balance(&bob);
		let treasury_before = Balances::free_balance(TreasuryAccount::get());

		let next_session_block = period * 3;
		assert!(System::block_number() < next_session_block);
		System::set_block_number(next_session_block);
		System::reset_events();
		let _ = Session::on_initialize(next_session_block);
		Grandpa::on_finalize(next_session_block);

		assert_eq!(
			Balances::free_balance(&alice),
			alice_before + expected_alice_share
		);
		assert_eq!(Balances::free_balance(&bob), bob_before);
		assert_eq!(
			Balances::free_balance(TreasuryAccount::get()),
			treasury_before + expected_treasury_share,
		);
		assert_eq!(Balances::free_balance(&reward_pot), EXISTENTIAL_DEPOSIT);
		assert_eq!(
			pallet_treasury::Deactivated::<Runtime>::get(),
			Treasury::pot()
		);
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::SessionRewardsDistributed {
				session_index: 2,
				total_paid: expected_alice_share,
				to_treasury: expected_treasury_share,
			},
		));
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::UnallocatedRewardsToTreasury {
				session_index: 2,
				amount: expected_treasury_share,
			},
		));
		assert_escrow_accounting_exact(bond * 3);
		let active = <Balances as Inspect<AccountId>>::active_issuance();
		let next = next_session_block + 1;
		System::set_block_number(next);
		Treasury::on_initialize(next);
		assert_eq!(<Balances as Inspect<AccountId>>::active_issuance(), active);
		assert_eq!(
			pallet_treasury::Deactivated::<Runtime>::get(),
			Treasury::pot()
		);
		assert_escrow_accounting_exact(bond * 3);
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}

fn seat_offline_cohort() -> (Vec<(AccountId, Ed25519Keyring)>, AccountId, GrandpaId) {
	let min_active =
		<Runtime as pallet_validator::Config>::MinActiveValidatorsForOfflineKick::get();
	let max_validators = <Runtime as pallet_validator::Config>::MaxValidators::get();
	let bond = min_bond();

	// Select `min_active + 1` validators (capped at `max_validators` on zombienet) and give Alice
	// `2 * bond` so the single offline validator holds `< 25%` of total active weight.
	let active_count = (min_active + 1).max(4).min(max_validators) as usize;
	let all_pairs = [
		(Sr25519Keyring::Alice, Ed25519Keyring::Alice),
		(Sr25519Keyring::Bob, Ed25519Keyring::Bob),
		(Sr25519Keyring::Charlie, Ed25519Keyring::Charlie),
		(Sr25519Keyring::Dave, Ed25519Keyring::Dave),
		(Sr25519Keyring::Eve, Ed25519Keyring::Eve),
	];
	let chosen = &all_pairs[..active_count];
	let qualified = &chosen[..active_count - 1];
	let (offline_sr, offline_ed) = chosen[active_count - 1];
	let offline_id = offline_sr.to_account_id();

	for (idx, &(sr, ed)) in chosen.iter().enumerate() {
		let who = sr.to_account_id();
		Balances::set_balance(&who, bond * 5);
		if idx > 0 {
			grant_qualified_identity(&who);
			set_grandpa_keys(&who, ed);
		}
		let amount = if idx == 0 { bond * 2 } else { bond };
		assert_ok!(Validator::lock(RuntimeOrigin::signed(who), amount));
	}

	rotate_to_next_session_with_finality();
	rotate_to_next_session_with_finality();
	assert_eq!(
		pallet_session::Validators::<Runtime>::get().len(),
		active_count
	);
	let set_id = Grandpa::current_set_id();
	assert_eq!(set_id, 2);

	let online = qualified
		.iter()
		.map(|(sr, ed)| (sr.to_account_id(), *ed))
		.collect();
	(online, offline_id, GrandpaId::from(offline_ed.public()))
}

fn assert_offline_kick(offline_id: &AccountId, total: Balance, treasury_before: Balance) {
	let bond = min_bond();
	let cooldown = rejoin_cooldown_period();
	assert_eq!(
		pallet_validator::OfflineSessionCount::<Runtime>::get(offline_id),
		0
	);
	let offline_bond = ValidatorBonds::<Runtime>::get(offline_id).expect("offline bond preserved");
	assert!(offline_bond.unlock_block.is_none());
	assert_escrow_accounting_exact(total);
	let history = pallet_validator::RecentOfflineKickWeights::<Runtime>::get();
	assert_eq!(history.len(), 1);
	assert_eq!(
		(history[0].block, history[0].weight),
		(System::block_number(), min_weight())
	);
	assert_eq!(
		(offline_bond.amount, offline_bond.status),
		(bond, ValidatorStatus::Kicked)
	);
	assert_eq!(
		pallet_validator::RejoinCooldown::<Runtime>::get(offline_id),
		Some(System::block_number() + cooldown),
	);
	assert_eq!(
		Balances::free_balance(TreasuryAccount::get()),
		treasury_before
	);
	System::assert_has_event(RuntimeEvent::Validator(
		pallet_validator::Event::ValidatorKicked {
			who: offline_id.clone(),
			reason: pallet_validator::KickReason::Offline,
		},
	));
}

#[test]
fn session_rotation_kicks_validator_at_offline_threshold() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let threshold = <Runtime as pallet_validator::Config>::OfflineThreshold::get();
		let bond = min_bond();
		let (online, offline_id, old_key) = seat_offline_cohort();
		let active_count = online.len() + 1;
		let qualified_eds: Vec<_> = online.iter().map(|(_, ed)| *ed).collect();
		let treasury_before = Balances::free_balance(TreasuryAccount::get());
		let total = bond * (active_count as Balance + 1);
		for step in 1..=threshold {
			let parent = anchor_online_session(u64::from(step), &qualified_eds);
			submit_state_proofs_chronologically(&online, parent);
			System::reset_events();
			rotate_to_next_session();
			Grandpa::on_finalize(System::block_number());

			if step < threshold {
				assert_eq!(
					pallet_validator::OfflineSessionCount::<Runtime>::get(&offline_id),
					step
				);
				assert_eq!(
					ValidatorBonds::<Runtime>::get(&offline_id).unwrap().status,
					ValidatorStatus::Active,
				);
			} else {
				assert_offline_kick(&offline_id, total, treasury_before);
			}
			for (who, _) in &online {
				assert_eq!(
					pallet_validator::OfflineSessionCount::<Runtime>::get(who),
					0
				);
				assert_eq!(
					ValidatorBonds::<Runtime>::get(who).unwrap().status,
					ValidatorStatus::Active,
				);
			}
		}
		assert!(pallet_session::Validators::<Runtime>::get().contains(&offline_id));
		assert!(
			Grandpa::grandpa_authorities()
				.iter()
				.any(|(id, _)| *id == old_key)
		);
		let parent = anchor_online_session(u64::from(threshold) + 1, &qualified_eds);
		submit_state_proofs_chronologically(&online, parent);
		rotate_to_next_session();
		Grandpa::on_finalize(System::block_number());
		assert!(!pallet_session::Validators::<Runtime>::get().contains(&offline_id));
		assert!(
			!Grandpa::grandpa_authorities()
				.iter()
				.any(|(id, _)| *id == old_key)
		);
		let unlock = expected_unlock_block(System::block_number());
		assert_unbonding_scheduled(
			&offline_id,
			bond,
			ValidatorStatus::Kicked,
			unlock,
			1,
			unlock,
			true,
		);
		assert_escrow_accounting_exact(total);
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}
