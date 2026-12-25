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

fn initialize_timestamped_block() {
	let next = System::block_number() + 1;
	let parent = System::block_hash(next - 1);
	let header = Header::new(
		next,
		Default::default(),
		Default::default(),
		parent,
		Default::default(),
	);
	let _ = Executive::initialize_block(&header);
	let ts_ms = pallet_timestamp::Now::<Runtime>::get()
		.saturating_add(10_000)
		.max(u64::from(next) * 10_000);
	let ts_xt: UncheckedExtrinsic = sp_runtime::generic::UncheckedExtrinsic::new_bare(
		RuntimeCall::Timestamp(pallet_timestamp::Call::set { now: ts_ms }),
	)
	.into();
	assert!(Executive::apply_extrinsic(ts_xt).unwrap().is_ok());
}

fn apply_block_with_extrinsic(xt: UncheckedExtrinsic) -> sp_runtime::ApplyExtrinsicResult {
	initialize_timestamped_block();
	let res = Executive::apply_extrinsic(xt);
	let _ = Executive::finalize_block();
	res
}

fn build_forged_sig_equivocation_proof(
	set_id: sp_consensus_grandpa::SetId,
	round: u64,
	offender_key: GrandpaId,
	wrong_signer: Ed25519Keyring,
	target_number: BlockNumber,
) -> EquivocationProof<H256, BlockNumber> {
	let first_vote = Prevote::<Header> {
		target_hash: H256::repeat_byte(0x31),
		target_number,
	};
	let second_vote = Prevote::<Header> {
		target_hash: H256::repeat_byte(0x32),
		target_number,
	};
	let wrong_pair = wrong_signer.pair();
	let first_sig = GrandpaSig::from(wrong_pair.sign(&localized_payload(
		round,
		set_id,
		&Message::<Header>::Prevote(first_vote.clone()),
	)));
	let second_sig = GrandpaSig::from(wrong_pair.sign(&localized_payload(
		round,
		set_id,
		&Message::<Header>::Prevote(second_vote.clone()),
	)));
	let encoded = (
		set_id,
		0u8,
		round,
		offender_key,
		(first_vote, first_sig),
		(second_vote, second_sig),
	)
		.encode();
	EquivocationProof::<H256, BlockNumber>::decode(&mut &encoded[..])
		.expect("forged equivocation proof decodes")
}

#[test]
fn grandpa_equivocation_window_covers_unbonding_duration_and_waits_for_anchor() {
	let entries = <<Runtime as pallet_grandpa::Config>::MaxSetIdSessionEntries as Get<u64>>::get();
	let unbonding = u64::from(<Runtime as pallet_validator::Config>::UnbondingDuration::get());
	let period = u64::from(session_period());
	assert!(entries.saturating_sub(1).saturating_mul(period) >= unbonding);
	assert_eq!(
		<<Runtime as pallet_grandpa::Config>::MaxAuthorities as Get<u32>>::get(),
		<<Runtime as pallet_validator::Config>::MaxValidators as Get<u32>>::get(),
	);

	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let alice_key = GrandpaId::from(Ed25519Keyring::Alice.public());

		// Seed set 1 alongside genesis set 0 so eviction boundaries at 0 vs 1 are distinct.
		let set0 = pallet_validator::GrandpaAuthoritySets::<Runtime>::get(0).expect("genesis set 0");
		pallet_validator::GrandpaAuthoritySets::<Runtime>::insert(1, set0);
		pallet_grandpa::SetIdSession::<Runtime>::insert(0, 0);
		pallet_grandpa::SetIdSession::<Runtime>::insert(1, 1);

		// At `CurrentSetId == entries - 1`, even an anchored set 0 stays retained.
		pallet_validator::AnchoredFinality::<Runtime>::put(pallet_validator::AnchoredFinalityState {
			block_number: 1,
			block_hash: H256::repeat_byte(0x01),
			set_id: 1,
			round: 1,
		});
		pallet_grandpa::CurrentSetId::<Runtime>::set(entries - 2);
		System::set_block_number(1);
		WeightedGrandpaSessionHandler::on_new_session(
			true,
			core::iter::once((&alice, alice_key.clone())),
			core::iter::once((&alice, alice_key.clone())),
		);
		Grandpa::on_finalize(1);
		assert_eq!(Grandpa::current_set_id(), entries - 1);
		assert_eq!(pallet_grandpa::SetIdSession::<Runtime>::get(0), Some(0));
		assert!(pallet_validator::GrandpaAuthoritySets::<Runtime>::get(0).is_some());
		assert_eq!(pallet_validator::OldestRetainedSetId::<Runtime>::get(), 0);

		// At `CurrentSetId == entries`, unanchored set 0 (`AnchoredFinality.set_id == 0`) stays retained.
		pallet_validator::AnchoredFinality::<Runtime>::put(pallet_validator::AnchoredFinalityState {
			block_number: 1,
			block_hash: H256::repeat_byte(0x01),
			set_id: 0,
			round: 1,
		});
		System::set_block_number(2);
		WeightedGrandpaSessionHandler::on_new_session(
			true,
			core::iter::once((&alice, alice_key.clone())),
			core::iter::once((&alice, alice_key.clone())),
		);
		Grandpa::on_finalize(2);
		assert_eq!(Grandpa::current_set_id(), entries);
		assert_eq!(pallet_grandpa::SetIdSession::<Runtime>::get(0), Some(0));
		assert!(pallet_validator::GrandpaAuthoritySets::<Runtime>::get(0).is_some());
		assert_eq!(pallet_validator::OldestRetainedSetId::<Runtime>::get(), 0);

		// Evict set 0 but keep its last session to determine when set 1 was installed.
		pallet_validator::AnchoredFinality::<Runtime>::put(pallet_validator::AnchoredFinalityState {
			block_number: 2,
			block_hash: H256::repeat_byte(0x02),
			set_id: 1,
			round: 1,
		});
		System::set_block_number(3);
		WeightedGrandpaSessionHandler::on_new_session(
			true,
			core::iter::once((&alice, alice_key.clone())),
			core::iter::once((&alice, alice_key)),
		);
		Grandpa::on_finalize(3);
		assert_eq!(Grandpa::current_set_id(), entries + 1);
		assert_eq!(pallet_grandpa::SetIdSession::<Runtime>::get(0), Some(0));
		assert!(pallet_validator::GrandpaAuthoritySets::<Runtime>::get(0).is_none());
		assert_eq!(pallet_grandpa::SetIdSession::<Runtime>::get(1), Some(1));
		assert!(pallet_validator::GrandpaAuthoritySets::<Runtime>::get(1).is_some());
		assert_eq!(pallet_validator::OldestRetainedSetId::<Runtime>::get(), 1);
		assert!(pallet_grandpa::SetIdSession::<Runtime>::get(entries + 1).is_some());
	});
}

#[test]
fn grandpa_report_equivocation_slashes_exiting_validator_and_rejects_repeat_rounds() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let reporter = Sr25519Keyring::Eve.to_account_id();
		let bond = min_bond();

		Balances::set_balance(&alice, bond * 4);
		Balances::set_balance(&bob, bond * 5);
		Balances::set_balance(&reporter, bond * 2 + 100 * UNIT);
		grant_qualified_identity(&bob);

		assert_ok!(Validator::lock(RuntimeOrigin::signed(alice.clone()), bond));
		set_grandpa_keys(&bob, Ed25519Keyring::Bob);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(bob.clone()), bond * 2));

		// Rotate twice so Bob sits in `Session::Validators` and `GrandpaAuthoritySets`
		// while `WeightedGrandpaSessionHandler` records `SetIdSession`.
		rotate_to_next_session_with_finality();
		rotate_to_next_session_with_finality();

		let set_id = Grandpa::current_set_id();
		let bob_gran = GrandpaId::from(Ed25519Keyring::Bob.public());
		let key_owner_proof = GrandpaSetEquivocationSystem::prove_for_set(set_id, &bob_gran)
			.expect("authority-set membership proof for sitting GrandpaId");

		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(bob.clone())));
		assert_eq!(
			ValidatorBonds::<Runtime>::get(&bob).unwrap().status,
			ValidatorStatus::ExitRequested,
		);

		let treasury_before = Balances::free_balance(TreasuryAccount::get());
		let escrow_before = pallet_validator::TotalBondedEscrow::<Runtime>::get();
		let reporter_before = Balances::free_balance(&reporter);
		let target_block = System::block_number();

		// First valid signed report through `Executive` slashes 100% to treasury and waives fee.
		let proof_r1 = build_prevote_equivocation_proof(set_id, 10, Ed25519Keyring::Bob, target_block);
		let signed_r1 = common::signed_immortal(
			Sr25519Keyring::Eve,
			0,
			RuntimeCall::Grandpa(pallet_grandpa::Call::report_equivocation {
				equivocation_proof: Box::new(proof_r1),
				key_owner_proof: key_owner_proof.clone(),
			}),
		);
		assert!(validate_tx(
			TransactionSource::External,
			signed_r1.clone(),
			System::block_hash(target_block),
		)
		.is_ok());
		assert!(apply_block_with_extrinsic(signed_r1).unwrap().is_ok());
		assert_eq!(Balances::free_balance(&reporter), reporter_before);
		assert_eq!(
			Balances::free_balance(TreasuryAccount::get()),
			treasury_before + bond * 2,
		);
		assert_eq!(
			pallet_validator::TotalBondedEscrow::<Runtime>::get(),
			escrow_before - bond * 2,
		);
		let bob_bond = ValidatorBonds::<Runtime>::get(&bob).expect("sitting kicked bond kept at zero");
		assert_eq!((bob_bond.amount, bob_bond.status), (0, ValidatorStatus::Kicked));
		let cooldown: BlockNumber =
			<Runtime as pallet_validator::Config>::RejoinCooldownPeriod::get();
		assert_eq!(
			pallet_validator::RejoinCooldown::<Runtime>::get(&bob),
			Some(System::block_number() + cooldown),
		);
		assert!(pallet_validator::EquivocatedAccountKeys::<Runtime>::contains_key(&(
			bob.clone(),
			bob_gran.clone(),
		)));
		assert_eq!(pallet_validator::EquivocatedAccountKeys::<Runtime>::iter().count(), 1);
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::EquivocationReported { who: bob.clone() },
		));
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::ValidatorSlashed {
				who: bob.clone(),
				amount: bond * 2,
				reason: pallet_validator::KickReason::Equivocation,
			},
		));
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::ValidatorKicked {
				who: bob,
				reason: pallet_validator::KickReason::Equivocation,
			},
		));

		// Repeat round unsigned replay is rejected by both `validate_transaction` and `apply_extrinsic`.
		let proof_r2 = build_prevote_equivocation_proof(set_id, 11, Ed25519Keyring::Bob, target_block);
		let unsigned_r2: UncheckedExtrinsic = sp_runtime::generic::UncheckedExtrinsic::new_bare(
			RuntimeCall::Grandpa(pallet_grandpa::Call::report_equivocation_unsigned {
				equivocation_proof: Box::new(proof_r2.clone()),
				key_owner_proof: key_owner_proof.clone(),
			}),
		)
		.into();
		assert_eq!(
			validate_tx(
				TransactionSource::Local,
				unsigned_r2.clone(),
				System::block_hash(System::block_number()),
			),
			Err(InvalidTransaction::Stale.into()),
		);
		assert_eq!(
			apply_block_with_extrinsic(unsigned_r2),
			Err(InvalidTransaction::Stale.into()),
		);

		// Repeat round signed replay fails dispatch with `DuplicateOffenceReport` and charges fee.
		let signed_r2 = common::signed_immortal(
			Sr25519Keyring::Eve,
			1,
			RuntimeCall::Grandpa(pallet_grandpa::Call::report_equivocation {
				equivocation_proof: Box::new(proof_r2),
				key_owner_proof,
			}),
		);
		assert!(validate_tx(
			TransactionSource::External,
			signed_r2.clone(),
			System::block_hash(System::block_number()),
		)
		.is_ok());
		assert_eq!(
			apply_block_with_extrinsic(signed_r2),
			Ok(Err(pallet_grandpa::Error::<Runtime>::DuplicateOffenceReport.into())),
		);
		assert!(Balances::free_balance(&reporter) < reporter_before);
		assert_eq!(pallet_validator::EquivocatedAccountKeys::<Runtime>::iter().count(), 1);
		assert_eq!(
			Balances::free_balance(TreasuryAccount::get()),
			treasury_before + bond * 2,
		);
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}

fn rotate_with_finalized_single_authority(signer: Ed25519Keyring) {
	for round in 1..=2 {
		anchor_online_session(round, &[signer]);
		rotate_to_next_session();
		Grandpa::on_finalize(System::block_number());
	}
	assert_eq!(pallet_validator::StalledSessions::<Runtime>::get(), 0);
}

#[test]
fn frozen_historical_slashes_equivocation_after_key_rotation_and_blocks_cross_session_replay() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bond = min_bond();
		Balances::set_balance(&alice, bond * 10);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(alice.clone()), bond));

		set_grandpa_keys(&alice, Ed25519Keyring::Bob);
		rotate_with_finalized_single_authority(Ed25519Keyring::Alice);
		let set_a2 = Grandpa::current_set_id();
		assert_eq!(set_a2, 1);
		let key_a2 = GrandpaId::from(Ed25519Keyring::Bob.public());
		assert_eq!(
			Grandpa::grandpa_authorities(),
			vec![(key_a2.clone(), min_weight())]
		);

		set_grandpa_keys(&alice, Ed25519Keyring::Charlie);
		let proof = GrandpaSetEquivocationSystem::prove_for_set(set_a2, &key_a2)
			.expect("the sitting key remains provable after rotating NextKeys");
		let height = System::block_number();
		let report = |round| -> UncheckedExtrinsic {
			let eq = build_prevote_equivocation_proof(set_a2, round, Ed25519Keyring::Bob, height);
			let call = RuntimeCall::Grandpa(pallet_grandpa::Call::report_equivocation_unsigned {
				equivocation_proof: Box::new(eq),
				key_owner_proof: proof.clone(),
			});
			sp_runtime::generic::UncheckedExtrinsic::new_bare(call).into()
		};
		assert_ok!(validate_tx(
			TransactionSource::Local,
			report(7),
			System::block_hash(height)
		));

		rotate_with_finalized_single_authority(Ed25519Keyring::Bob);
		assert_eq!(Grandpa::current_set_id(), set_a2 + 1);
		let key_a3 = GrandpaId::from(Ed25519Keyring::Charlie.public());
		assert_eq!(Grandpa::grandpa_authorities(), vec![(key_a3, min_weight())]);
		assert_sitting_slash(alice, bond, || {
			assert!(apply_block_with_extrinsic(report(7)).unwrap().is_ok());
		});
		let treasury = Balances::free_balance(TreasuryAccount::get());
		let escrow = pallet_validator::TotalBondedEscrow::<Runtime>::get();
		let slashed_in = Session::current_index();
		rotate_to_next_session();
		Grandpa::on_finalize(System::block_number());
		assert_eq!(Session::current_index(), slashed_in + 1);
		assert_eq!(
			validate_tx(
				TransactionSource::Local,
				report(8),
				System::block_hash(System::block_number())
			),
			Err(InvalidTransaction::Stale.into()),
		);
		assert_eq!(
			apply_block_with_extrinsic(report(8)),
			Err(InvalidTransaction::Stale.into())
		);
		assert_eq!(Balances::free_balance(TreasuryAccount::get()), treasury);
		assert_eq!(
			pallet_validator::TotalBondedEscrow::<Runtime>::get(),
			escrow
		);
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}

#[derive(Clone, Copy)]
enum HistoricalProof {
	Previous,
	Current,
	Empty,
	MissingRoot,
}

fn with_historical_report(test: impl FnOnce(u64, u32)) {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let bond = min_bond();

		Balances::set_balance(&alice, bond * 4);
		Balances::set_balance(&bob, bond * 4);
		grant_qualified_identity(&bob);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(alice.clone()), bond));
		set_grandpa_keys(&bob, Ed25519Keyring::Bob);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(bob.clone()), bond));
		rotate_to_next_session_with_finality();
		rotate_to_next_session_with_finality();
		assert_eq!(Grandpa::current_set_id(), 1);

		// Rotate Alice's key to Dave so active set becomes 2 (`session 4`), leaving set 1 `< active`.
		set_grandpa_keys(&alice, Ed25519Keyring::Dave);
		rotate_to_next_session_with_finality();
		rotate_to_next_session_with_finality();
		assert_eq!(Grandpa::current_set_id(), 2);
		let cur_session = Session::current_index();
		assert_eq!(cur_session, 4);
		let active = Validator::active_grandpa_set_id();
		assert_eq!(active, 2);
		// Each legacy snapshot is disposable, including intentionally missing records.
		frame_support::storage::with_transaction(|| {
			test(active, cur_session);
			sp_runtime::TransactionOutcome::Rollback(Ok::<_, sp_runtime::DispatchError>(()))
		})
		.unwrap();
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}

pub(crate) fn seed_legacy_predecessor(proof: &sp_session::MembershipProof) {
	let previous = proof.session - 1;
	let key = GrandpaId::from(Ed25519Keyring::Charlie.public());
	let entries = [(Sr25519Keyring::Charlie.to_account_id(), key.clone())];
	let (root, _) = build_v0_historical_session_proof(previous, &entries, &key);
	pallet_session::historical::HistoricalSessions::<Runtime>::insert(previous, (root, 1));
}

fn legacy_proof(
	set: u64,
	current: u32,
	case: HistoricalProof,
	recorded: bool,
) -> sp_session::MembershipProof {
	let session = if matches!(case, HistoricalProof::Current) {
		current
	} else if recorded {
		pallet_validator::GrandpaAuthoritySets::<Runtime>::get(set).unwrap().session_index
	} else {
		current - 1
	};
	let alice = if session == current {
		Ed25519Keyring::Dave
	} else {
		Ed25519Keyring::Alice
	};
	let bob_key = GrandpaId::from(Ed25519Keyring::Bob.public());
	let entries = [
		(
			Sr25519Keyring::Alice.to_account_id(),
			GrandpaId::from(alice.public()),
		),
		(Sr25519Keyring::Bob.to_account_id(), bob_key.clone()),
	];
	let (root, mut proof) = build_v0_historical_session_proof(session, &entries, &bob_key);
	assert!(!proof.trie_nodes.is_empty());
	seed_legacy_predecessor(&proof);
	if recorded {
		pallet_validator::GrandpaAuthoritySets::<Runtime>::mutate(set, |record| {
			let record = record.as_mut().unwrap();
			assert!(record.session_index <= session);
			record
				.members
				.iter_mut()
				.find(|m| m.authority_id == bob_key)
				.unwrap()
				.owner = None;
		});
	} else {
		// Even the two nonhistorical IDs must pass the independent session-range check.
		pallet_validator::GrandpaAuthoritySets::<Runtime>::remove(set);
		pallet_grandpa::SetIdSession::<Runtime>::insert(set - 1, session - 1);
		pallet_grandpa::SetIdSession::<Runtime>::insert(set, session);
	}
	if matches!(case, HistoricalProof::MissingRoot) {
		pallet_session::historical::HistoricalSessions::<Runtime>::remove(session);
	} else {
		pallet_session::historical::HistoricalSessions::<Runtime>::insert(session, (root, 2));
	}
	if matches!(case, HistoricalProof::Empty) {
		proof.trie_nodes.clear();
	}
	proof
}

fn check_historical_report(set: u64, proof: sp_session::MembershipProof, accepted: bool) {
	let bob = Sr25519Keyring::Bob.to_account_id();
	let eq = Box::new(build_prevote_equivocation_proof(
		set,
		1,
		Ed25519Keyring::Bob,
		System::block_number(),
	));
	let call = pallet_grandpa::Call::report_equivocation_unsigned {
		equivocation_proof: eq.clone(),
		key_owner_proof: proof.clone(),
	};
	let reporter = RuntimeOrigin::signed(Sr25519Keyring::Eve.to_account_id());
	System::reset_events();
	let escrow = pallet_validator::TotalBondedEscrow::<Runtime>::get();
	let treasury = Balances::free_balance(TreasuryAccount::get());
	let xt = sp_runtime::generic::UncheckedExtrinsic::new_bare(RuntimeCall::Grandpa(call));
	let validity = validate_tx(
		TransactionSource::Local,
		xt.into(),
		System::block_hash(System::block_number()),
	);
	assert!(!pallet_validator::VerifiedEquivocationCache::<Runtime>::exists());
	if accepted {
		assert_ok!(validity);
		assert_sitting_slash(bob, min_bond(), || {
			assert_ok!(Grandpa::report_equivocation(reporter, eq, proof));
		});
	} else {
		assert_eq!(validity, Err(InvalidTransaction::BadProof.into()));
		assert_noop!(
			Grandpa::report_equivocation(reporter, eq, proof),
			pallet_grandpa::Error::<Runtime>::InvalidKeyOwnershipProof
		);
		let bond = ValidatorBonds::<Runtime>::get(&bob).unwrap();
		assert_eq!(
			(bond.amount, bond.status),
			(min_bond(), ValidatorStatus::Active)
		);
		assert_eq!(
			pallet_validator::TotalBondedEscrow::<Runtime>::get(),
			escrow
		);
		assert_eq!(Balances::free_balance(TreasuryAccount::get()), treasury);
		assert!(System::events().is_empty());
	}
}

#[test]
fn unrecorded_historical_fallback_requires_a_set_strictly_before_active() {
	for offset in [-1i64, 0, 1] {
		with_historical_report(|active, current| {
			let set = active.checked_add_signed(offset).unwrap();
			let proof = legacy_proof(set, current, HistoricalProof::Previous, false);
			check_historical_report(set, proof, offset == -1);
		});
	}
}

#[test]
fn unrecorded_historical_fallback_requires_a_complete_past_session_proof() {
	use HistoricalProof::*;
	for case in [Current, Empty, MissingRoot, Previous] {
		with_historical_report(|active, current| {
			let set = active - 1;
			let proof = legacy_proof(set, current, case, false);
			check_historical_report(set, proof, matches!(case, Previous));
		});
	}
}

#[test]
fn recorded_ownerless_member_requires_a_complete_past_session_proof() {
	use HistoricalProof::*;
	for case in [Current, Empty, MissingRoot, Previous] {
		with_historical_report(|active, current| {
			let set = if matches!(case, Current) {
				active
			} else {
				active - 1
			};
			let proof = legacy_proof(set, current, case, true);
			check_historical_report(set, proof, matches!(case, Previous));
		});
	}
}

#[test]
fn equivocation_key_owner_proof_enforces_max_nodes_and_bytes_before_signature_check() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let reporter = Sr25519Keyring::Eve.to_account_id();
		let bond = min_bond();

		Balances::set_balance(&alice, bond * 4);
		Balances::set_balance(&bob, bond * 4);
		Balances::set_balance(&reporter, bond);
		grant_qualified_identity(&bob);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(alice.clone()), bond));
		set_grandpa_keys(&bob, Ed25519Keyring::Bob);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(bob.clone()), bond));
		rotate_to_next_session_with_finality();
		rotate_to_next_session_with_finality();

		let set_id = Grandpa::current_set_id();
		let cur_session = Session::current_index();
		let bob_key = GrandpaId::from(Ed25519Keyring::Bob.public());
		let forged_eq = build_forged_sig_equivocation_proof(
			set_id,
			1,
			bob_key,
			Ed25519Keyring::Charlie,
			System::block_number(),
		);
		let max_nodes = pallet_validator::MAX_KEY_OWNER_PROOF_NODES;
		let max_bytes = pallet_validator::MAX_KEY_OWNER_PROOF_BYTES;
		let escrow_before = pallet_validator::TotalBondedEscrow::<Runtime>::get();

		// At `MAX_KEY_OWNER_PROOF_NODES`, DoS guard passes and forged signature fails at `InvalidEquivocationProof`.
		let at_max_nodes = sp_session::MembershipProof {
			session: cur_session,
			trie_nodes: vec![vec![0u8; 8]; max_nodes],
			validator_count: 2,
		};
		assert_noop!(
			Grandpa::report_equivocation(
				RuntimeOrigin::signed(reporter.clone()),
				Box::new(forged_eq.clone()),
				at_max_nodes,
			),
			pallet_grandpa::Error::<Runtime>::InvalidEquivocationProof,
		);

		// At `MAX_KEY_OWNER_PROOF_NODES + 1`, DoS guard short-circuits before signature check with `InvalidKeyOwnershipProof`.
		let over_max_nodes = sp_session::MembershipProof {
			session: cur_session,
			trie_nodes: vec![vec![0u8; 8]; max_nodes + 1],
			validator_count: 2,
		};
		assert_eq!(
			Grandpa::validate_unsigned(
				TransactionSource::Local,
				&pallet_grandpa::Call::report_equivocation_unsigned {
					equivocation_proof: Box::new(forged_eq.clone()),
					key_owner_proof: over_max_nodes.clone(),
				},
			),
			Err(InvalidTransaction::BadProof.into()),
		);
		assert_noop!(
			Grandpa::report_equivocation(
				RuntimeOrigin::signed(reporter.clone()),
				Box::new(forged_eq.clone()),
				over_max_nodes,
			),
			pallet_grandpa::Error::<Runtime>::InvalidKeyOwnershipProof,
		);

		// At exact `MAX_KEY_OWNER_PROOF_BYTES` (single and split across nodes), check reaches `InvalidEquivocationProof`.
		for at_max_bytes in [
			sp_session::MembershipProof {
				session: cur_session,
				trie_nodes: vec![vec![0u8; max_bytes]],
				validator_count: 2,
			},
			sp_session::MembershipProof {
				session: cur_session,
				trie_nodes: vec![vec![0u8; max_bytes / 2], vec![0u8; max_bytes - max_bytes / 2]],
				validator_count: 2,
			},
		] {
			assert_noop!(
				Grandpa::report_equivocation(
					RuntimeOrigin::signed(reporter.clone()),
					Box::new(forged_eq.clone()),
					at_max_bytes,
				),
				pallet_grandpa::Error::<Runtime>::InvalidEquivocationProof,
			);
		}

		// At `MAX_KEY_OWNER_PROOF_BYTES + 1` (single and split across nodes), DoS guard fires `InvalidKeyOwnershipProof`.
		for over_max_bytes in [
			sp_session::MembershipProof {
				session: cur_session,
				trie_nodes: vec![vec![0u8; max_bytes + 1]],
				validator_count: 2,
			},
			sp_session::MembershipProof {
				session: cur_session,
				trie_nodes: vec![
					vec![0u8; max_bytes / 2],
					vec![0u8; max_bytes - max_bytes / 2 + 1],
				],
				validator_count: 2,
			},
		] {
			assert_eq!(
				Grandpa::validate_unsigned(
					TransactionSource::Local,
					&pallet_grandpa::Call::report_equivocation_unsigned {
						equivocation_proof: Box::new(forged_eq.clone()),
						key_owner_proof: over_max_bytes.clone(),
					},
				),
				Err(InvalidTransaction::BadProof.into()),
			);
			assert_noop!(
				Grandpa::report_equivocation(
					RuntimeOrigin::signed(reporter.clone()),
					Box::new(forged_eq.clone()),
					over_max_bytes,
				),
				pallet_grandpa::Error::<Runtime>::InvalidKeyOwnershipProof,
			);
		}

		assert_eq!(ValidatorBonds::<Runtime>::get(&bob).unwrap().status, ValidatorStatus::Active);
		assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), escrow_before);
	});
}

#[test]
fn equivocation_report_supports_oldest_retained_set_and_rejects_evicted_predecessor() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let reporter = Sr25519Keyring::Eve.to_account_id();
		let bond = min_bond();

		Balances::set_balance(&alice, bond * 4);
		Balances::set_balance(&bob, bond * 4);
		Balances::set_balance(&reporter, bond);
		grant_qualified_identity(&bob);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(alice.clone()), bond));
		set_grandpa_keys(&bob, Ed25519Keyring::Bob);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(bob.clone()), bond));
		rotate_to_next_session_with_finality();
		rotate_to_next_session_with_finality();

		let oldest_set = Grandpa::current_set_id();
		assert_eq!(oldest_set, 1);
		let target_block = System::block_number();
		let alice_key = GrandpaId::from(Ed25519Keyring::Alice.public());
		let stale_proof = GrandpaSetEquivocationSystem::prove_for_set(oldest_set - 1, &alice_key)
			.expect("proof before pruning predecessor set");

		pallet_grandpa::SetIdSession::<Runtime>::remove(oldest_set - 1);
		pallet_validator::OldestRetainedSetId::<Runtime>::put(oldest_set);
		pallet_validator::AnchoredFinality::<Runtime>::mutate(|s| s.set_id = oldest_set);

		assert!(GrandpaSetEquivocationSystem::prove_for_set(oldest_set - 1, &alice_key).is_none());
		let eq_stale = build_prevote_equivocation_proof(
			oldest_set - 1,
			4,
			Ed25519Keyring::Alice,
			target_block,
		);
		let escrow_before = pallet_validator::TotalBondedEscrow::<Runtime>::get();
		assert_noop!(
			Grandpa::validate_unsigned(
				TransactionSource::Local,
				&pallet_grandpa::Call::report_equivocation_unsigned {
					equivocation_proof: Box::new(eq_stale.clone()),
					key_owner_proof: stale_proof.clone(),
				},
			),
			InvalidTransaction::BadProof,
		);
		assert_noop!(
			Grandpa::report_equivocation(
				RuntimeOrigin::signed(reporter.clone()),
				Box::new(eq_stale),
				stale_proof,
			),
			pallet_grandpa::Error::<Runtime>::InvalidKeyOwnershipProof,
		);
		assert_eq!(ValidatorBonds::<Runtime>::get(&alice).unwrap().status, ValidatorStatus::Active);
		assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), escrow_before);

		System::reset_events();
		let treasury_before = Balances::free_balance(TreasuryAccount::get());
		let bob_key = GrandpaId::from(Ed25519Keyring::Bob.public());
		let oldest_proof = GrandpaSetEquivocationSystem::prove_for_set(oldest_set, &bob_key)
			.expect("OldestRetainedSetId generates proof without SetIdSession[oldest - 1]");
		let eq_oldest =
			build_prevote_equivocation_proof(oldest_set, 5, Ed25519Keyring::Bob, target_block);
		assert_ok!(Grandpa::report_equivocation(
			RuntimeOrigin::signed(reporter),
			Box::new(eq_oldest),
			oldest_proof,
		));
		assert_eq!(Balances::free_balance(TreasuryAccount::get()), treasury_before + bond);
		assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), escrow_before - bond);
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
	});
}

#[test]
fn historical_sessions_pruning_respects_stall_ownerless_floor_and_64_session_batch_cap() {
	let max_entries =
		<<Runtime as pallet_grandpa::Config>::MaxSetIdSessionEntries as Get<u64>>::get();

	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let alice_key = GrandpaId::from(Ed25519Keyring::Alice.public());
		let oldest_set = Grandpa::current_set_id();

		// Reaching the target from session 4 takes two pruning batches.
		let target_floor: u32 = 80;
		let stable_session = (max_entries as u32) + target_floor;
		for sess in [0u32, 3, 4, 5, 67, 68, 79, target_floor, stable_session - 1] {
			pallet_session::historical::HistoricalSessions::<Runtime>::insert(
				sess,
				(H256::repeat_byte((sess % 250 + 1) as u8), 1),
			);
		}
		pallet_session::historical::StoredRange::<Runtime>::put((0, stable_session));
		pallet_session::CurrentIndex::<Runtime>::put(stable_session);
		pallet_grandpa::SetIdSession::<Runtime>::insert(oldest_set, stable_session);

		// While stalled, historical pruning is paused.
		pallet_validator::StalledSessions::<Runtime>::put(1);
		WeightedGrandpaSessionHandler::on_new_session(
			false,
			core::iter::once((&alice, alice_key.clone())),
			core::iter::once((&alice, alice_key.clone())),
		);
		assert_eq!(
			pallet_session::historical::StoredRange::<Runtime>::get(),
			Some((0, stable_session)),
		);
		assert!(pallet_session::historical::HistoricalSessions::<Runtime>::get(0).is_some());

		// An ownerless member needs the root preceding the installation session.
		pallet_validator::StalledSessions::<Runtime>::put(0);
		let mut ownerless_oldest =
			pallet_validator::GrandpaAuthoritySets::<Runtime>::get(oldest_set).unwrap();
		let orig_session_index = ownerless_oldest.session_index;
		let orig_first_owner = ownerless_oldest.members[0].owner.clone();
		ownerless_oldest.session_index = 5;
		ownerless_oldest.members[0].owner = None;
		pallet_validator::GrandpaAuthoritySets::<Runtime>::insert(oldest_set, ownerless_oldest);
		WeightedGrandpaSessionHandler::on_new_session(
			false,
			core::iter::once((&alice, alice_key.clone())),
			core::iter::once((&alice, alice_key.clone())),
		);
		assert_eq!(
			pallet_session::historical::StoredRange::<Runtime>::get(),
			Some((4, stable_session)),
		);
		assert!(pallet_session::historical::HistoricalSessions::<Runtime>::get(0).is_none());
		assert!(pallet_session::historical::HistoricalSessions::<Runtime>::get(3).is_none());
		assert!(pallet_session::historical::HistoricalSessions::<Runtime>::get(4).is_some());
		assert!(pallet_session::historical::HistoricalSessions::<Runtime>::get(5).is_some());

		// Once owners are known, pruning advances in batches of at most 64 sessions.
		pallet_validator::GrandpaAuthoritySets::<Runtime>::mutate(oldest_set, |maybe_rec| {
			if let Some(rec) = maybe_rec {
				rec.session_index = orig_session_index;
				rec.members[0].owner = orig_first_owner;
			}
		});
		WeightedGrandpaSessionHandler::on_new_session(
			false,
			core::iter::once((&alice, alice_key.clone())),
			core::iter::once((&alice, alice_key.clone())),
		);
		assert_eq!(
			pallet_session::historical::StoredRange::<Runtime>::get(),
			Some((68, stable_session)),
		);
		assert!(pallet_session::historical::HistoricalSessions::<Runtime>::get(4).is_none());
		assert!(pallet_session::historical::HistoricalSessions::<Runtime>::get(5).is_none());
		assert!(pallet_session::historical::HistoricalSessions::<Runtime>::get(67).is_none());
		assert!(pallet_session::historical::HistoricalSessions::<Runtime>::get(68).is_some());

		WeightedGrandpaSessionHandler::on_new_session(
			false,
			core::iter::once((&alice, alice_key.clone())),
			core::iter::once((&alice, alice_key)),
		);
		assert_eq!(
			pallet_session::historical::StoredRange::<Runtime>::get(),
			Some((target_floor, stable_session)),
		);
		assert!(pallet_session::historical::HistoricalSessions::<Runtime>::get(68).is_none());
		assert!(pallet_session::historical::HistoricalSessions::<Runtime>::get(79).is_none());
		assert!(pallet_session::historical::HistoricalSessions::<Runtime>::get(target_floor).is_some());
		assert!(
			pallet_session::historical::HistoricalSessions::<Runtime>::get(stable_session - 1)
				.is_some()
		);
	});
}

#[test]
fn consecutive_unsettled_forced_changes_resolve_equivocations_by_proof_session() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let charlie = Sr25519Keyring::Charlie.to_account_id();
		let dave = Sr25519Keyring::Dave.to_account_id();
		let ferdie = Sr25519Keyring::Ferdie.to_account_id();
		let reporter = Sr25519Keyring::Eve.to_account_id();
		let alice_key = GrandpaId::from(Ed25519Keyring::Alice.public());
		let bob_key = GrandpaId::from(Ed25519Keyring::Bob.public());
		let charlie_key = GrandpaId::from(Ed25519Keyring::Charlie.public());
		let bond = min_bond();

		for who in [&alice, &bob, &charlie, &dave, &ferdie, &reporter] {
			Balances::set_balance(who, bond * 5);
		}
		for (who, kr) in [
			(&bob, Ed25519Keyring::Bob),
			(&charlie, Ed25519Keyring::Charlie),
			(&dave, Ed25519Keyring::Dave),
			(&ferdie, Ed25519Keyring::Ferdie),
		] {
			grant_qualified_identity(who);
			set_grandpa_keys(who, kr);
		}
		assert_ok!(Validator::lock(RuntimeOrigin::signed(alice.clone()), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(dave.clone()), bond));

		let h5 = H256::repeat_byte(0x05);
		frame_system::BlockHash::<Runtime>::insert(5, h5);
		pallet_validator::AnchoredFinality::<Runtime>::put(pallet_validator::AnchoredFinalityState {
			block_number: 5,
			block_hash: h5,
			set_id: 0,
			round: 1,
		});

		// Session 2 enacts unanchored standard set 1 (`[Alice, Dave]`); Bob is queued for session 3.
		rotate_to_next_session_with_finality();
		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(dave.clone())));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(bob.clone()), bond));
		rotate_to_next_session_with_finality();
		assert_eq!(Grandpa::current_set_id(), 1);

		// Request Bob's exit after session 2 queued him for session 3, and bond Charlie and Ferdie
		// for session 4 so `M_forced1` holds `[Alice, Bob]` (2 members, session 3) while `M_forced2`
		// holds `[Alice, Charlie, Ferdie]` (3 members, session 4).
		assert_ok!(Validator::request_exit(RuntimeOrigin::signed(bob.clone())));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(charlie.clone()), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ferdie.clone()), bond));

		// Trigger `M_forced1` at session 3 (`tentative_id = 1`, shifted `set_id = 2`).
		assert_ok!(Grandpa::note_stalled(RuntimeOrigin::root(), 0, 5));
		rotate_to_next_session();
		Grandpa::on_finalize(System::block_number());
		assert_eq!(Session::current_index(), 3);
		assert_eq!(Grandpa::current_set_id(), 1);
		let alice_proof_m1 = GrandpaSetEquivocationSystem::prove_for_set(2, &alice_key)
			.expect("M_forced1 proves Alice under shifted set 2");
		assert_eq!(alice_proof_m1.session, 3);
		assert_eq!(alice_proof_m1.validator_count, 2);

		// Trigger `M_forced2` at session 4 before `M_forced1` settles (`tentative_id = 2`).
		// Now `raw_set_id = 2` means shifted `M_forced1` in session 3 and unshifted `M_forced2` in session 4.
		assert_ok!(Grandpa::note_stalled(RuntimeOrigin::root(), 0, 6));
		rotate_to_next_session();
		Grandpa::on_finalize(System::block_number());
		assert_eq!(Session::current_index(), 4);
		assert_eq!(Grandpa::current_set_id(), 2);

		let bob_proof_m1 = GrandpaSetEquivocationSystem::prove_for_set(2, &bob_key)
			.expect("fallback proves Bob for M_forced1 during session 4");
		assert_eq!(bob_proof_m1.session, 3);
		assert_eq!(bob_proof_m1.validator_count, 2);

		let charlie_proof_m2 = GrandpaSetEquivocationSystem::prove_for_set(2, &charlie_key)
			.expect("M_forced2 proves Charlie under unshifted set 2");
		assert_eq!(charlie_proof_m2.session, 4);
		assert_eq!(charlie_proof_m2.validator_count, 3);

		let target_block = System::block_number();
		let escrow_before = pallet_validator::TotalBondedEscrow::<Runtime>::get();

		// Cross-session proof mixing `M_forced1` session 3 with `M_forced2` validator count 3 is rejected.
		let mut forged_cross_proof = alice_proof_m1.clone();
		forged_cross_proof.validator_count = 3;
		let eq_alice_set2 =
			build_prevote_equivocation_proof(2, 2, Ed25519Keyring::Alice, target_block);
		assert_noop!(
			Grandpa::report_equivocation(
				RuntimeOrigin::signed(reporter.clone()),
				Box::new(eq_alice_set2.clone()),
				forged_cross_proof,
			),
			pallet_grandpa::Error::<Runtime>::InvalidKeyOwnershipProof,
		);

		// `M_forced1` cannot reach `set_id = 3` (`1 + 1 = 2`), so session 3 proof on set 3 is rejected.
		let eq_alice_set3 =
			build_prevote_equivocation_proof(3, 2, Ed25519Keyring::Alice, target_block);
		assert_noop!(
			Grandpa::report_equivocation(
				RuntimeOrigin::signed(reporter.clone()),
				Box::new(eq_alice_set3),
				alice_proof_m1.clone(),
			),
			pallet_grandpa::Error::<Runtime>::InvalidKeyOwnershipProof,
		);

		// Charlie was absent from `M_forced1`, so a session 3 proof on `set_id = 2` is rejected.
		let eq_charlie_set2 =
			build_prevote_equivocation_proof(2, 2, Ed25519Keyring::Charlie, target_block);
		assert_noop!(
			Grandpa::report_equivocation(
				RuntimeOrigin::signed(reporter.clone()),
				Box::new(eq_charlie_set2.clone()),
				bob_proof_m1.clone(),
			),
			pallet_grandpa::Error::<Runtime>::InvalidKeyOwnershipProof,
		);
		assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), escrow_before);

		// `alice_proof_m1` (`session = 3, validator_count = 2`) resolves `set_id = 2` to `M_forced1`
		// instead of misattributing to `M_forced2` (`validator_count = 3`) and slashes Alice.
		System::reset_events();
		let treasury_before = Balances::free_balance(TreasuryAccount::get());
		assert_ok!(Grandpa::report_equivocation(
			RuntimeOrigin::signed(reporter.clone()),
			Box::new(eq_alice_set2),
			alice_proof_m1,
		));
		assert_eq!(Balances::free_balance(TreasuryAccount::get()), treasury_before + bond);
		assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), escrow_before - bond);
		let alice_bond = ValidatorBonds::<Runtime>::get(&alice).expect("sitting kicked bond kept");
		assert_eq!((alice_bond.amount, alice_bond.status), (0, ValidatorStatus::Kicked));
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::EquivocationReported { who: alice },
		));

		// `bob_proof_m1` (`session = 3`) slashes Bob's unbonding bond from `M_forced1`, and
		// `charlie_proof_m2` (`session = 4`) slashes Charlie's active bond from `M_forced2`.
		let eq_bob_set2 =
			build_prevote_equivocation_proof(2, 3, Ed25519Keyring::Bob, target_block);
		assert_ok!(Grandpa::report_equivocation(
			RuntimeOrigin::signed(reporter.clone()),
			Box::new(eq_bob_set2),
			bob_proof_m1,
		));
		assert!(ValidatorBonds::<Runtime>::get(&bob).is_none());
		assert_eq!(Balances::free_balance(TreasuryAccount::get()), treasury_before + bond * 2);
		assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), escrow_before - bond * 2);
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::EquivocationReported { who: bob },
		));

		assert_ok!(Grandpa::report_equivocation(
			RuntimeOrigin::signed(reporter),
			Box::new(eq_charlie_set2),
			charlie_proof_m2,
		));
		let charlie_bond =
			ValidatorBonds::<Runtime>::get(&charlie).expect("sitting kicked bond kept");
		assert_eq!((charlie_bond.amount, charlie_bond.status), (0, ValidatorStatus::Kicked));
		assert_eq!(Balances::free_balance(TreasuryAccount::get()), treasury_before + bond * 3);
		assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), escrow_before - bond * 3);
		System::assert_has_event(RuntimeEvent::Validator(
			pallet_validator::Event::EquivocationReported { who: charlie },
		));
	});
}

#[test]
fn equivocation_report_accepts_matching_historical_proof_for_known_owner_and_rejects_mismatch() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let charlie = Sr25519Keyring::Charlie.to_account_id();
		let reporter = Sr25519Keyring::Eve.to_account_id();
		let bond = min_bond();

		Balances::set_balance(&alice, bond * 4);
		Balances::set_balance(&bob, bond * 4);
		Balances::set_balance(&reporter, bond);
		grant_qualified_identity(&bob);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(alice.clone()), bond));
		set_grandpa_keys(&bob, Ed25519Keyring::Bob);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(bob.clone()), bond));
		// Rotate twice so `[Alice, Bob]` sit in set 1 at session 2, then once more into session 3
		// so session 2 becomes a historical session inside active set 1.
		rotate_to_next_session_with_finality();
		rotate_to_next_session_with_finality();
		rotate_to_next_session_with_finality();

		let active_set = Grandpa::current_set_id();
		assert_eq!(active_set, 1);
		assert_eq!(Session::current_index(), 3);
		let alice_key = GrandpaId::from(Ed25519Keyring::Alice.public());
		let bob_key = GrandpaId::from(Ed25519Keyring::Bob.public());
		let rec = pallet_validator::GrandpaAuthoritySets::<Runtime>::get(active_set).unwrap();
		assert_eq!(rec.session_index, 2);
		assert!(rec
			.members
			.iter()
			.any(|m| m.authority_id == bob_key && m.owner == Some(bob.clone())));

		let target_block = System::block_number();
		let eq_bob =
			build_prevote_equivocation_proof(active_set, 4, Ed25519Keyring::Bob, target_block);

		// Non-empty `trie_nodes` proof attributing `bob_key` to `charlie` conflicts with
		// `member.owner == Some(bob)` and must be rejected.
		let (bad_root, mismatched_proof) = build_v0_historical_session_proof(
			2,
			&[(alice.clone(), alice_key.clone()), (charlie.clone(), bob_key.clone())],
			&bob_key,
		);
		assert!(!mismatched_proof.trie_nodes.is_empty());
		pallet_session::historical::HistoricalSessions::<Runtime>::insert(2, (bad_root, 2));
		assert_eq!(
			Grandpa::validate_unsigned(
				TransactionSource::Local,
				&pallet_grandpa::Call::report_equivocation_unsigned {
					equivocation_proof: Box::new(eq_bob.clone()),
					key_owner_proof: mismatched_proof.clone(),
				},
			),
			Err(InvalidTransaction::BadProof.into()),
		);
		assert_noop!(
			Grandpa::report_equivocation(
				RuntimeOrigin::signed(reporter.clone()),
				Box::new(eq_bob.clone()),
				mismatched_proof,
			),
			pallet_grandpa::Error::<Runtime>::InvalidKeyOwnershipProof,
		);
		assert_eq!(ValidatorBonds::<Runtime>::get(&bob).unwrap().status, ValidatorStatus::Active);

		// Matching non-empty `trie_nodes` proof attributing `bob_key` to `bob` is accepted.
		let (good_root, matching_proof) = build_v0_historical_session_proof(
			2,
			&[(alice, alice_key), (bob.clone(), bob_key.clone())],
			&bob_key,
		);
		assert!(!matching_proof.trie_nodes.is_empty());
		pallet_session::historical::HistoricalSessions::<Runtime>::insert(2, (good_root, 2));
		let uxt_bob: UncheckedExtrinsic = sp_runtime::generic::UncheckedExtrinsic::new_bare(
			RuntimeCall::Grandpa(pallet_grandpa::Call::report_equivocation_unsigned {
				equivocation_proof: Box::new(eq_bob.clone()),
				key_owner_proof: matching_proof.clone(),
			}),
		)
		.into();
		assert!(validate_tx(
			TransactionSource::Local,
			uxt_bob,
			System::block_hash(System::block_number()),
		)
		.is_ok());
		assert!(pallet_validator::VerifiedEquivocationCache::<Runtime>::get().is_none());
		System::reset_events();
		let treasury_before = Balances::free_balance(TreasuryAccount::get());
		let escrow_before = pallet_validator::TotalBondedEscrow::<Runtime>::get();
		assert_ok!(Grandpa::report_equivocation(
			RuntimeOrigin::signed(reporter),
			Box::new(eq_bob),
			matching_proof,
		));
		assert_eq!(Balances::free_balance(TreasuryAccount::get()), treasury_before + bond);
		assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), escrow_before - bond);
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
	});
}

#[test]
fn equivocation_report_rejects_unrecorded_oldest_set_when_predecessor_session_was_evicted() {
	with_historical_report(|active, current| {
		let set = active - 1;
		let proof = legacy_proof(set, current, HistoricalProof::Previous, false);
		pallet_validator::OldestRetainedSetId::<Runtime>::put(set);
		pallet_grandpa::SetIdSession::<Runtime>::remove(set - 1);
		check_historical_report(set, proof, false);
	});
}

#[test]
fn unrecorded_set_accepts_only_its_installation_session() {
	for session in 1..=3 {
		with_historical_report(|active, _| {
			let set = active - 1;
			assert_eq!(pallet_grandpa::SetIdSession::<Runtime>::get(set - 1), Some(1));
			assert_eq!(pallet_grandpa::SetIdSession::<Runtime>::get(set), Some(3));
			pallet_validator::GrandpaAuthoritySets::<Runtime>::remove(set);
			let bob = GrandpaId::from(Ed25519Keyring::Bob.public());
			let entries = [
				(Sr25519Keyring::Alice.to_account_id(), GrandpaId::from(Ed25519Keyring::Alice.public())),
				(Sr25519Keyring::Bob.to_account_id(), bob.clone()),
			];
			let (root, proof) = build_v0_historical_session_proof(session, &entries, &bob);
			seed_legacy_predecessor(&proof);
			pallet_session::historical::HistoricalSessions::<Runtime>::insert(session, (root, 2));
			check_historical_report(set, proof, session == 2);
		});
	}
}

#[test]
fn unrecorded_genesis_set_accepts_only_session_zero_without_a_predecessor() {
	for session in [0, 1] {
		with_historical_report(|_, _| {
			assert_eq!(pallet_grandpa::SetIdSession::<Runtime>::get(0), Some(1));
			pallet_validator::GrandpaAuthoritySets::<Runtime>::remove(0);
			let bob = GrandpaId::from(Ed25519Keyring::Bob.public());
			let entries = [(Sr25519Keyring::Bob.to_account_id(), bob.clone())];
			let (root, proof) = build_v0_historical_session_proof(session, &entries, &bob);
			pallet_session::historical::HistoricalSessions::<Runtime>::insert(session, (root, 1));
			check_historical_report(0, proof, session == 0);
		});
	}
}

#[test]
fn copied_installation_roots_cannot_establish_a_legacy_owner() {
	use pallet_session::historical::HistoricalSessions;

	for recorded in [false, true] {
		with_historical_report(|active, current| {
			let set = active - 1;
			let proof = legacy_proof(set, current, HistoricalProof::Previous, recorded);
			let previous = proof.session - 1;
			assert_eq!(pallet_grandpa::SetIdSession::<Runtime>::get(set - 1), Some(previous));
			let predecessor = HistoricalSessions::<Runtime>::get(previous).unwrap();
			let copied = HistoricalSessions::<Runtime>::get(proof.session).unwrap();
			assert_ne!(predecessor.0, copied.0);

			// A legacy key-only rotation reused the preceding trie at installation.
			HistoricalSessions::<Runtime>::insert(previous, copied);
			check_historical_report(set, proof.clone(), false);
			HistoricalSessions::<Runtime>::remove(previous);
			check_historical_report(set, proof.clone(), false);
			HistoricalSessions::<Runtime>::insert(previous, predecessor);
			check_historical_report(set, proof, true);
		});
	}
}

#[test]
fn recorded_owner_can_use_identical_historical_roots() {
	use pallet_session::historical::HistoricalSessions;

	with_historical_report(|active, current| {
		let set = active - 1;
		let bob = Sr25519Keyring::Bob.to_account_id();
		let bob_key = GrandpaId::from(Ed25519Keyring::Bob.public());
		let record = pallet_validator::GrandpaAuthoritySets::<Runtime>::get(set).unwrap();
		let member = record.members.iter().find(|m| m.authority_id == bob_key).unwrap();
		assert_eq!(member.owner, Some(bob.clone()));

		let entries = [
			(Sr25519Keyring::Alice.to_account_id(), GrandpaId::from(Ed25519Keyring::Alice.public())),
			(bob, bob_key.clone()),
		];
		let (root, proof) = build_v0_historical_session_proof(current - 1, &entries, &bob_key);
		assert!(!proof.trie_nodes.is_empty());
		assert!(proof.session > 0);
		assert_eq!(proof.session - 1, record.session_index);
		for session in [proof.session - 1, proof.session] {
			HistoricalSessions::<Runtime>::insert(session, (root, proof.validator_count));
		}
		assert_eq!(
			HistoricalSessions::<Runtime>::get(proof.session).unwrap(),
			HistoricalSessions::<Runtime>::get(proof.session - 1).unwrap(),
		);
		check_historical_report(set, proof, true);
	});
}

#[test]
fn superseded_and_discarded_standard_sets_prove_and_slash_across_zero_shift_settlement() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let dave = Sr25519Keyring::Dave.to_account_id();
		let reporter = Sr25519Keyring::Eve.to_account_id();
		let dave_old_key = GrandpaId::from(Ed25519Keyring::Dave.public());
		let bond = min_bond();
		let period = session_period();

		for who in [&alice, &dave, &reporter] {
			Balances::set_balance(who, bond * 5);
		}
		grant_qualified_identity(&dave);
		set_grandpa_keys(&dave, Ed25519Keyring::Dave);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(alice.clone()), bond));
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
		set_grandpa_keys(&dave, Ed25519Keyring::Ferdie);

		rotate_to_next_session_with_finality();
		assert_eq!(Session::current_index(), 2);
		assert_eq!(Grandpa::current_set_id(), 1);

		assert_ok!(Grandpa::note_stalled(RuntimeOrigin::root(), 0, 5));
		rotate_to_next_session();
		Grandpa::on_finalize(System::block_number());
		assert_eq!(Session::current_index(), 3);
		assert_eq!(Grandpa::current_set_id(), 1);
		assert!(Validator::has_unsettled_forced_set());

		let proof_while_unsettled = GrandpaSetEquivocationSystem::prove_for_set(1, &dave_old_key)
			.expect("superseded set 1 proves Dave while forced window is open");
		assert_eq!(proof_while_unsettled.session, 2);
		assert_eq!(proof_while_unsettled.validator_count, 2);

		let settle_target = period * 3;
		let settle_hash = H256::repeat_byte(0x7E);
		frame_system::BlockHash::<Runtime>::insert(settle_target, settle_hash);
		let zero_shift_commit = sign_test_commit(
			1,
			1,
			settle_target,
			settle_hash,
			&[Ed25519Keyring::Alice, Ed25519Keyring::Ferdie],
		);
		let commit_xt: UncheckedExtrinsic = sp_runtime::generic::UncheckedExtrinsic::new_bare(
			RuntimeCall::Validator(pallet_validator::Call::anchor_grandpa_commit {
				set_id: 1,
				round: 1,
				commit: zero_shift_commit.into(),
				votes_ancestries: BoundedVec::default(),
			}),
		)
		.into();
		assert!(apply_block_with_extrinsic(commit_xt).unwrap().is_ok());

		assert!(!Validator::has_unsettled_forced_set());
		assert_eq!(Grandpa::current_set_id(), 1);
		assert!(
			pallet_validator::GrandpaAuthoritySets::<Runtime>::get(1)
				.expect("settled forced set 1")
				.is_forced
		);

		let discarded_proof = GrandpaSetEquivocationSystem::prove_for_set(1, &dave_old_key)
			.expect("discarded standard set 1 proves Dave after zero-shift settlement");
		assert_eq!(discarded_proof.session, 2);
		assert_eq!(discarded_proof.validator_count, 2);

		let offence_target = period * 2 + 1;
		let eq_dave =
			build_prevote_equivocation_proof(1, 4, Ed25519Keyring::Dave, offence_target);
		let uxt: UncheckedExtrinsic = sp_runtime::generic::UncheckedExtrinsic::new_bare(
			RuntimeCall::Grandpa(pallet_grandpa::Call::report_equivocation_unsigned {
				equivocation_proof: Box::new(eq_dave),
				key_owner_proof: discarded_proof.clone(),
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
		assert!(apply_block_with_extrinsic(uxt).unwrap().is_ok());
		assert_eq!(Balances::free_balance(TreasuryAccount::get()), treasury_before + bond);
		assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), escrow_before - bond);
		let dave_bond = ValidatorBonds::<Runtime>::get(&dave).expect("sitting kicked bond kept");
		assert_eq!((dave_bond.amount, dave_bond.status), (0, ValidatorStatus::Kicked));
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
				who: dave.clone(),
				reason: pallet_validator::KickReason::Equivocation,
			},
		));

		let eq_dave_dup =
			build_prevote_equivocation_proof(1, 5, Ed25519Keyring::Dave, offence_target);
		let dup_xt: UncheckedExtrinsic = sp_runtime::generic::UncheckedExtrinsic::new_bare(
			RuntimeCall::Grandpa(pallet_grandpa::Call::report_equivocation_unsigned {
				equivocation_proof: Box::new(eq_dave_dup),
				key_owner_proof: discarded_proof,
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
			apply_block_with_extrinsic(dup_xt),
			Err(InvalidTransaction::Stale.into()),
		);
		assert_eq!(Balances::free_balance(TreasuryAccount::get()), treasury_before + bond);
		assert_eq!(ValidatorBonds::<Runtime>::get(&dave).unwrap().status, ValidatorStatus::Kicked);
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
		#[cfg(feature = "try-runtime")]
		assert_ok!(pallet_grandpa::Pallet::<Runtime>::do_try_state());
	});
}

#[test]
fn grandpa_equivocation_weight_ignores_untrusted_validator_count_and_fits_normal_budget() {
	use frame_support::dispatch::{DispatchClass, GetDispatchInfo};
	use pallet_grandpa::WeightInfo as _;
	use pallet_validator::WeightInfo as _;

	let w_zero = GrandpaWeightInfo::report_equivocation(0, 0);
	let w_max = GrandpaWeightInfo::report_equivocation(ValidatorMaxCount::get(), 0);
	let w_u32_max = GrandpaWeightInfo::report_equivocation(u32::MAX, 0);
	assert_eq!(w_zero, w_max);
	assert_eq!(w_u32_max, w_max);

	let eq_proof = build_prevote_equivocation_proof(0, 1, Ed25519Keyring::Alice, 1);
	for untrusted_count in [0u32, ValidatorMaxCount::get(), u32::MAX] {
		let proof = sp_session::MembershipProof {
			session: 0,
			trie_nodes: Vec::new(),
			validator_count: untrusted_count,
		};
		let signed_info = RuntimeCall::Grandpa(pallet_grandpa::Call::report_equivocation {
			equivocation_proof: Box::new(eq_proof.clone()),
			key_owner_proof: proof.clone(),
		})
		.get_dispatch_info();
		let unsigned_info =
			RuntimeCall::Grandpa(pallet_grandpa::Call::report_equivocation_unsigned {
				equivocation_proof: Box::new(eq_proof.clone()),
				key_owner_proof: proof,
			})
			.get_dispatch_info();
		assert_eq!(signed_info.class, DispatchClass::Normal);
		assert_eq!(unsigned_info.class, DispatchClass::Normal);
		assert_eq!(signed_info.call_weight, w_max);
		assert_eq!(unsigned_info.call_weight, w_max);
	}

	let record_pov = pallet_validator::GrandpaSetRecordOf::<Runtime>::max_encoded_len() as u64;
	let max_records = u64::from(pallet_validator::MAX_UNSETTLED_FORCED_SETS)
		+ 1
		+ u64::from(pallet_validator::MAX_DISCARDED_SETS_PER_ID);
	assert!(w_zero.proof_size() >= record_pov.saturating_mul(max_records));

	let slash_one =
		<<Runtime as pallet_validator::Config>::WeightInfo>::force_slash_and_kick(1);
	assert!(w_zero.ref_time() > slash_one.ref_time());
	assert!(w_zero.proof_size() > slash_one.proof_size());

	let limits = <Runtime as frame_system::Config>::BlockWeights::get();
	let normal = limits.get(DispatchClass::Normal);
	let normal_max_extrinsic = normal.max_extrinsic.expect("normal max_extrinsic configured");
	let normal_max_total = normal.max_total.expect("normal max_total configured");
	let normal_total = w_zero.saturating_add(normal.base_extrinsic);
	assert!(normal_total.ref_time() < normal_max_extrinsic.ref_time());
	assert!(normal_total.ref_time() < normal_max_total.ref_time());
	assert!(normal_total.proof_size() < normal_max_extrinsic.proof_size());
	assert!(normal_total.proof_size() < normal_max_total.proof_size());
}

#[test]
fn equivocation_report_prioritizes_retention_check_over_signature_and_count() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let reporter = Sr25519Keyring::Eve.to_account_id();
		let bond = min_bond();

		Balances::set_balance(&alice, bond * 4);
		Balances::set_balance(&bob, bond * 5);
		Balances::set_balance(&reporter, bond);
		grant_qualified_identity(&bob);

		assert_ok!(Validator::lock(RuntimeOrigin::signed(alice.clone()), bond));
		set_grandpa_keys(&bob, Ed25519Keyring::Bob);
		assert_ok!(Validator::lock(RuntimeOrigin::signed(bob.clone()), bond * 2));
		rotate_to_next_session_with_finality();
		rotate_to_next_session_with_finality();

		let set_id = Grandpa::current_set_id();
		assert_eq!(set_id, 1);
		let bob_gran = GrandpaId::from(Ed25519Keyring::Bob.public());
		let key_owner_proof = GrandpaSetEquivocationSystem::prove_for_set(set_id, &bob_gran)
			.expect("sitting authority produces key ownership proof");
		let target_block = System::block_number();
		let escrow_before = pallet_validator::TotalBondedEscrow::<Runtime>::get();

		// For a retained set, invalid signature fails before mismatched `validator_count`.
		let mut wrong_count_proof = key_owner_proof.clone();
		wrong_count_proof.validator_count = key_owner_proof.validator_count.saturating_add(1);
		assert_noop!(
			Grandpa::report_equivocation(
				RuntimeOrigin::signed(reporter.clone()),
				Box::new(build_forged_sig_equivocation_proof(
					set_id,
					9,
					bob_gran.clone(),
					Ed25519Keyring::Charlie,
					target_block,
				)),
				wrong_count_proof.clone(),
			),
			pallet_grandpa::Error::<Runtime>::InvalidEquivocationProof,
		);
		assert_eq!(ValidatorBonds::<Runtime>::get(&bob).unwrap().status, ValidatorStatus::Active);
		assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), escrow_before);

		// Below `OldestRetainedSetId`, retention check short-circuits before signature check.
		pallet_validator::OldestRetainedSetId::<Runtime>::put(set_id);
		pallet_validator::AnchoredFinality::<Runtime>::mutate(|s| s.set_id = set_id);
		assert_noop!(
			Grandpa::report_equivocation(
				RuntimeOrigin::signed(reporter),
				Box::new(build_forged_sig_equivocation_proof(
					set_id - 1,
					9,
					bob_gran,
					Ed25519Keyring::Charlie,
					target_block,
				)),
				wrong_count_proof,
			),
			pallet_grandpa::Error::<Runtime>::InvalidKeyOwnershipProof,
		);
		assert_eq!(ValidatorBonds::<Runtime>::get(&bob).unwrap().status, ValidatorStatus::Active);
		assert_eq!(pallet_validator::TotalBondedEscrow::<Runtime>::get(), escrow_before);
	});
}

fn with_unsigned_reporters(test: impl FnOnce()) {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let alice = Sr25519Keyring::Alice.to_account_id();
		let bob = Sr25519Keyring::Bob.to_account_id();
		let charlie = Sr25519Keyring::Charlie.to_account_id();
		let bond = min_bond();

		Balances::set_balance(&alice, bond * 4);
		Balances::set_balance(&bob, bond * 5);
		Balances::set_balance(&charlie, bond * 5);
		grant_qualified_identity(&bob);
		grant_qualified_identity(&charlie);

		assert_ok!(Validator::lock(RuntimeOrigin::signed(alice.clone()), bond));
		set_grandpa_keys(&bob, Ed25519Keyring::Bob);
		assert_ok!(Validator::lock(
			RuntimeOrigin::signed(bob.clone()),
			bond * 2
		));
		set_grandpa_keys(&charlie, Ed25519Keyring::Charlie);
		assert_ok!(Validator::lock(
			RuntimeOrigin::signed(charlie.clone()),
			bond * 3
		));
		rotate_to_next_session_with_finality();
		rotate_to_next_session_with_finality();

		let set_id = Grandpa::current_set_id();
		assert_eq!(set_id, 1);
		test();
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}

fn unsigned_report(signer: Ed25519Keyring) -> pallet_grandpa::Call<Runtime> {
	let set_id = Grandpa::current_set_id();
	let key = GrandpaId::from(signer.public());
	pallet_grandpa::Call::report_equivocation_unsigned {
		equivocation_proof: Box::new(build_prevote_equivocation_proof(
			set_id,
			1,
			signer,
			System::block_number(),
		)),
		key_owner_proof: GrandpaSetEquivocationSystem::prove_for_set(set_id, &key).unwrap(),
	}
}

#[allow(deprecated)]
fn cache_alice_report() -> pallet_grandpa::Call<Runtime> {
	use sp_runtime::traits::ValidateUnsigned;
	let call = unsigned_report(Ed25519Keyring::Alice);
	assert!(!pallet_validator::VerifiedEquivocationCache::<Runtime>::exists());
	assert_ok!(<Grandpa as ValidateUnsigned>::pre_dispatch(&call));
	let (_, set_id, offender, key) = pallet_validator::VerifiedEquivocationCache::<Runtime>::get()
		.expect("pre_dispatch cached a verified report");
	assert_eq!(set_id, Grandpa::current_set_id());
	assert_eq!(offender, Sr25519Keyring::Alice.to_account_id());
	assert_eq!(key, GrandpaId::from(Ed25519Keyring::Alice.public()));
	call
}

fn dispatch_unsigned_report(call: pallet_grandpa::Call<Runtime>) {
	let pallet_grandpa::Call::report_equivocation_unsigned {
		equivocation_proof,
		key_owner_proof,
	} = call
	else {
		unreachable!()
	};
	let post = Grandpa::report_equivocation_unsigned(
		RuntimeOrigin::none(),
		equivocation_proof,
		key_owner_proof,
	)
	.expect("valid unsigned equivocation report");
	assert_eq!(post.pays_fee, Pays::No);
}

fn assert_sitting_slash(who: AccountId, amount: Balance, dispatch: impl FnOnce()) {
	let treasury = Balances::free_balance(TreasuryAccount::get());
	let escrow = pallet_validator::TotalBondedEscrow::<Runtime>::get();
	System::reset_events();
	dispatch();
	assert!(!pallet_validator::VerifiedEquivocationCache::<Runtime>::exists());
	assert_eq!(
		Balances::free_balance(TreasuryAccount::get()),
		treasury + amount
	);
	assert_eq!(
		pallet_validator::TotalBondedEscrow::<Runtime>::get(),
		escrow - amount
	);
	let bond = ValidatorBonds::<Runtime>::get(&who).expect("sitting tombstone retained");
	assert_eq!((bond.amount, bond.status), (0, ValidatorStatus::Kicked));
	assert_equivocation_events(&who, amount);
}

#[test]
fn unsigned_report_mismatched_cache_slashes_only_the_verified_offender() {
	with_unsigned_reporters(|| {
		cache_alice_report();
		let bob = unsigned_report(Ed25519Keyring::Bob);
		assert_sitting_slash(Sr25519Keyring::Bob.to_account_id(), min_bond() * 2, || {
			dispatch_unsigned_report(bob);
		});
		for signer in [Sr25519Keyring::Alice, Sr25519Keyring::Charlie] {
			assert_eq!(
				ValidatorBonds::<Runtime>::get(signer.to_account_id())
					.unwrap()
					.status,
				ValidatorStatus::Active
			);
		}
	});
}

#[test]
#[allow(deprecated)]
fn unsigned_report_cache_hit_survives_loss_of_the_verification_record() {
	use pallet_validator::GrandpaAuthoritySets;
	use sp_runtime::traits::ValidateUnsigned;
	with_unsigned_reporters(|| {
		let call = cache_alice_report();
		let set_id = Grandpa::current_set_id();
		// Temporarily deny the full verifier its only source of key ownership.
		let record = GrandpaAuthoritySets::<Runtime>::take(set_id).unwrap();
		assert_eq!(
			Grandpa::validate_unsigned(TransactionSource::Local, &call),
			Err(InvalidTransaction::BadProof.into())
		);
		assert_sitting_slash(Sr25519Keyring::Alice.to_account_id(), min_bond(), || {
			dispatch_unsigned_report(call.clone());
		});
		GrandpaAuthoritySets::<Runtime>::insert(set_id, record);
		assert_eq!(
			<Grandpa as ValidateUnsigned>::pre_dispatch(&call),
			Err(InvalidTransaction::Stale.into())
		);
		assert!(!pallet_validator::VerifiedEquivocationCache::<Runtime>::exists());
	});
}

#[test]
fn finalize_block_discards_unconsumed_equivocation_verification() {
	with_unsigned_reporters(|| {
		initialize_timestamped_block();
		cache_alice_report();
		Executive::finalize_block();
		assert!(!pallet_validator::VerifiedEquivocationCache::<Runtime>::exists());
	});
}

#[test]
fn initialize_block_discards_stale_equivocation_verification() {
	with_unsigned_reporters(|| {
		cache_alice_report();
		let n = System::block_number();
		let header = Header::new(
			n + 1,
			Default::default(),
			Default::default(),
			System::block_hash(n),
			Default::default(),
		);
		Executive::initialize_block(&header);
		assert!(!pallet_validator::VerifiedEquivocationCache::<Runtime>::exists());
	});
}

#[test]
fn executive_slashes_an_unsigned_report_once() {
	with_unsigned_reporters(|| {
		let call = RuntimeCall::Grandpa(unsigned_report(Ed25519Keyring::Charlie));
		let uxt: UncheckedExtrinsic =
			sp_runtime::generic::UncheckedExtrinsic::new_bare(call).into();
		assert_sitting_slash(
			Sr25519Keyring::Charlie.to_account_id(),
			min_bond() * 3,
			|| {
				assert!(apply_block_with_extrinsic(uxt.clone()).unwrap().is_ok());
			},
		);
		let treasury = Balances::free_balance(TreasuryAccount::get());
		let escrow = pallet_validator::TotalBondedEscrow::<Runtime>::get();
		assert_eq!(
			validate_tx(
				TransactionSource::Local,
				uxt.clone(),
				System::block_hash(System::block_number()),
			),
			Err(InvalidTransaction::Stale.into()),
		);
		assert_eq!(
			apply_block_with_extrinsic(uxt),
			Err(InvalidTransaction::Stale.into()),
		);
		assert_eq!(Balances::free_balance(TreasuryAccount::get()), treasury);
		assert_eq!(
			pallet_validator::TotalBondedEscrow::<Runtime>::get(),
			escrow
		);
		assert!(!pallet_validator::VerifiedEquivocationCache::<Runtime>::exists());
	});
}
