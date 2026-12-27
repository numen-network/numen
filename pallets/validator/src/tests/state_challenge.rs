use super::*;

#[test]
fn fraud_challenge_dispatch_weights_stay_within_benchmarked_ranges() {
	use crate::WeightInfo;
	use frame_support::dispatch::GetDispatchInfo;

	let header = MockHeader::new(1, H256::zero(), H256::zero(), H256::zero(), Default::default());
	let max = <<Test as crate::Config>::MaxStateProofNodes as Get<u32>>::get() as usize;
	for len in [0, 1, 128, 129, 511, 512, 513, max - 1, max] {
		let proof_nodes: crate::ProofNodesOf<Test> =
			vec![crate::ProofNodeOf::<Test>::default(); len].try_into().unwrap();
		let signed = crate::Call::<Test>::challenge_state_proof {
			session_index: 0,
			slot: 0,
			offender: ALICE,
			header: header.clone(),
			proof_nodes: proof_nodes.clone(),
		};
		let unsigned = crate::Call::<Test>::challenge_state_proof_unsigned {
			session_index: 0,
			slot: 0,
			offender: ALICE,
			header: header.clone(),
			proof_nodes,
		};
		let expected = <Test as crate::Config>::WeightInfo::challenge_state_proof()
			.saturating_add(<Test as crate::Config>::WeightInfo::challenge_state_proof_input(len as u32));
		assert_eq!(signed.get_dispatch_info().call_weight, expected, "signed, n = {len}");
		assert_eq!(unsigned.get_dispatch_info().call_weight, expected, "unsigned, n = {len}");
	}
}

#[test]
fn state_challenge_proof_omits_external_value_and_rejects_corrupt_proof() {
	let block_hash = block_hash_for(7);
	let (root, expected, nodes) = build_test_trie_and_proof(4, block_hash, 0, 0, ALICE);

	let external_hash = blake2_256(&vec![TEST_EXTERNAL_VALUE_BYTE; TEST_EXTERNAL_VALUE_LEN]);
	assert!(
		contains_bytes(&nodes, &external_hash),
		"external value leaf was never visited by the 128-step walk",
	);
	for node in nodes.iter() {
		assert!(node.len() < 1024, "external blob leaked into storage proof");
	}

	let proof = sp_trie::StorageProof::new(nodes.iter().map(|n| n.to_vec()));
	let recomputed = crate::verify_state_challenge_proof(
		root,
		proof,
		block_hash,
		0,
		0,
		&ALICE.encode(),
	)
	.expect("proof must verify cleanly");
	assert_eq!(recomputed, expected);

	let truncated = sp_trie::StorageProof::new(nodes.iter().skip(1).map(|n| n.to_vec()));
	assert_eq!(
		crate::verify_state_challenge_proof(root, truncated, block_hash, 0, 0, &ALICE.encode()),
		Err(StateChallengeError::TrieError),
	);

	let mut bad_root = root;
	bad_root.as_bytes_mut()[0] ^= 0xFF;
	let proof_for_bad_root = sp_trie::StorageProof::new(nodes.iter().map(|n| n.to_vec()));
	assert_eq!(
		crate::verify_state_challenge_proof(
			bad_root,
			proof_for_bad_root,
			block_hash,
			0,
			0,
			&ALICE.encode(),
		),
		Err(StateChallengeError::TrieError),
	);
}

#[test]
#[allow(deprecated)]
fn submit_state_proof_enforces_h_plus_1_and_wall_clock_deadline_boundaries() {
	let bond = min_bond();
	let period = session_period();
	let deadline_ms = state_challenge_deadline_ms();
	let max_delay = state_challenge_max_block_delay();
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);
		let mut queued = vec![ALICE];

		let (s0, b0, b1) = Validator::challenge_blocks_for(&ALICE).unwrap();
		run_to_block(b0);
		let h0 = block_hash_for(b0);
		let d0 = H256::repeat_byte(0x11);
		let sig0 = sign_state_proof(ALICE, s0, 0, b0 as u32, h0, d0);
		let proof0 = StateProofInput {
			session_index: s0,
			slot: 0,
			challenge_block: b0,
			block_hash: h0,
			digest: d0,
		};
		let call0 = build_state_proof_call(ALICE, s0, 0, b0, h0, d0);
		assert_ok!(Validator::validate_unsigned(TransactionSource::Local, &call0));
		assert_noop!(
			Validator::submit_state_proof(RuntimeOrigin::none(), proof0.clone(), sig0.clone(), grandpa_id(ALICE)),
			Error::<Test>::InvalidStateChallenge,
		);
		assert!(!StateProofs::<Test>::contains_key(s0, (0, ALICE)));

		run_to_block_with_step(b0 + 1, deadline_ms + 25_000);
		System::reset_events();
		assert_ok!(Validator::submit_state_proof(RuntimeOrigin::none(), proof0, sig0, grandpa_id(ALICE)));
		assert_eq!(
			StateProofs::<Test>::get(s0, (0, ALICE)),
			Some(crate::StateChallengeRecord {
				challenge_block: b0,
				block_hash: h0,
				digest: d0,
				submitted_at: b0 + 1,
				challenged: false,
			}),
		);
		System::assert_last_event(
			Event::StateProofSubmitted {
				who: ALICE,
				session_index: s0,
				slot: 0,
				challenge_block: b0,
				digest: d0,
			}
			.into(),
		);

		// Even when H+1 jumps by 2 * deadline_ms past backdated H, H+2 measures against ts(H+1).
		run_to_block_with_step(b1, 10_000);
		run_to_block_with_step(b1 + 1, deadline_ms * 2);
		run_to_block_with_step(b1 + 2, deadline_ms);
		let h1 = block_hash_for(b1);
		let d1 = H256::repeat_byte(0x22);
		System::reset_events();
		assert_ok!(Validator::submit_state_proof(
			RuntimeOrigin::none(),
			StateProofInput { session_index: s0, slot: 1, challenge_block: b1, block_hash: h1, digest: d1 },
			sign_state_proof(ALICE, s0, 1, b1 as u32, h1, d1),
			grandpa_id(ALICE),
		));
		assert_eq!(StateProofs::<Test>::get(s0, (1, ALICE)).map(|r| r.digest), Some(d1));
		System::assert_last_event(
			Event::StateProofSubmitted {
				who: ALICE,
				session_index: s0,
				slot: 1,
				challenge_block: b1,
				digest: d1,
			}
			.into(),
		);

		run_to_block(period);
		rotate_session(0, &mut queued);
		let (s1, s1_b0, _) = Validator::challenge_blocks_for(&ALICE).unwrap();
		run_to_block_with_step(s1_b0, 10_000);
		run_to_block_with_step(s1_b0 + 1, deadline_ms * 2);
		run_to_block_with_step(s1_b0 + 2, deadline_ms + 1);
		let s1_h0 = block_hash_for(s1_b0);
		let s1_d0 = H256::repeat_byte(0x33);
		assert_noop!(
			Validator::submit_state_proof(
				RuntimeOrigin::none(),
				StateProofInput { session_index: s1, slot: 0, challenge_block: s1_b0, block_hash: s1_h0, digest: s1_d0 },
				sign_state_proof(ALICE, s1, 0, s1_b0 as u32, s1_h0, s1_d0),
				grandpa_id(ALICE),
			),
			Error::<Test>::StateChallengeExpired,
		);
		assert!(!StateProofs::<Test>::contains_key(s1, (0, ALICE)));

		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		let (s2, s2_b0, _) = Validator::challenge_blocks_for(&ALICE).unwrap();
		run_to_block_with_step(s2_b0, 1_000);
		run_to_block_with_step(s2_b0 + max_delay, 1_000);
		let s2_h0 = block_hash_for(s2_b0);
		let s2_d0 = H256::repeat_byte(0x44);
		assert_ok!(Validator::submit_state_proof(
			RuntimeOrigin::none(),
			StateProofInput { session_index: s2, slot: 0, challenge_block: s2_b0, block_hash: s2_h0, digest: s2_d0 },
			sign_state_proof(ALICE, s2, 0, s2_b0 as u32, s2_h0, s2_d0),
			grandpa_id(ALICE),
		));
		assert!(StateProofs::<Test>::contains_key(s2, (0, ALICE)));

		run_to_block(period * 3);
		rotate_session(2, &mut queued);
		let (s3, s3_b0, _) = Validator::challenge_blocks_for(&ALICE).unwrap();
		run_to_block_with_step(s3_b0, 1_000);
		run_to_block_with_step(s3_b0 + max_delay + 1, 1_000);
		let s3_h0 = block_hash_for(s3_b0);
		let s3_d0 = H256::repeat_byte(0x55);
		assert_noop!(
			Validator::submit_state_proof(
				RuntimeOrigin::none(),
				StateProofInput { session_index: s3, slot: 0, challenge_block: s3_b0, block_hash: s3_h0, digest: s3_d0 },
				sign_state_proof(ALICE, s3, 0, s3_b0 as u32, s3_h0, s3_d0),
				grandpa_id(ALICE),
			),
			Error::<Test>::StateChallengeExpired,
		);
		assert!(!StateProofs::<Test>::contains_key(s3, (0, ALICE)));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn state_challenge_fraud_proof_slashes_100_percent_and_valid_proof_rejected() {
	let bond = min_bond();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);

		let (session_index, b0, _) = Validator::challenge_blocks_for(&ALICE).unwrap();
		let (_, b_bob, _) = Validator::challenge_blocks_for(&BOB).unwrap();

		// Build real trie and matching header for ALICE (fraud) and BOB (honest).
		let (root_tmp, _, _) = build_test_trie_and_proof(32, H256::zero(), session_index, 0, ALICE);
		let header_a = <Block as sp_runtime::traits::Block>::Header::new(
			b0,
			H256::zero(),
			root_tmp,
			H256::zero(),
			Default::default(),
		);
		let hash_a = header_a.hash();
		let (root_a, expected_a, proof_a) =
			build_test_trie_and_proof(32, hash_a, session_index, 0, ALICE);
		assert_eq!(root_a, root_tmp);

		let (root_b_tmp, _, _) = build_test_trie_and_proof(32, H256::zero(), session_index, 0, BOB);
		let header_b = <Block as sp_runtime::traits::Block>::Header::new(
			b_bob,
			H256::zero(),
			root_b_tmp,
			H256::zero(),
			Default::default(),
		);
		let hash_b = header_b.hash();
		let (_, expected_b, proof_b) =
			build_test_trie_and_proof(32, hash_b, session_index, 0, BOB);

		// Submit both proofs in chronological order right at their respective `H + 1`.
		let mut bogus_a = expected_a;
		bogus_a.as_bytes_mut()[0] ^= 0xFF;
		let sig_a = sign_state_proof(ALICE, session_index, 0, b0 as u32, hash_a, bogus_a);
		let sig_b = sign_state_proof(BOB, session_index, 0, b_bob as u32, hash_b, expected_b);

		let proof_input_a = StateProofInput {
			session_index,
			slot: 0,
			challenge_block: b0,
			block_hash: hash_a,
			digest: bogus_a,
		};
		let proof_input_b = StateProofInput {
			session_index,
			slot: 0,
			challenge_block: b_bob,
			block_hash: hash_b,
			digest: expected_b,
		};

		if b0 <= b_bob {
			run_to_block(b0 + 1);
			frame_system::BlockHash::<Test>::insert(b0, hash_a);
			assert_ok!(Validator::submit_state_proof(
				RuntimeOrigin::none(),
				proof_input_a,
				sig_a,
				grandpa_id(ALICE),
			));
			if System::block_number() <= b_bob {
				run_to_block(b_bob + 1);
			}
			frame_system::BlockHash::<Test>::insert(b_bob, hash_b);
			assert_ok!(Validator::submit_state_proof(
				RuntimeOrigin::none(),
				proof_input_b,
				sig_b,
				grandpa_id(BOB),
			));
		} else {
			run_to_block(b_bob + 1);
			frame_system::BlockHash::<Test>::insert(b_bob, hash_b);
			assert_ok!(Validator::submit_state_proof(
				RuntimeOrigin::none(),
				proof_input_b,
				sig_b,
				grandpa_id(BOB),
			));
			run_to_block(b0 + 1);
			frame_system::BlockHash::<Test>::insert(b0, hash_a);
			assert_ok!(Validator::submit_state_proof(
				RuntimeOrigin::none(),
				proof_input_a,
				sig_a,
				grandpa_id(ALICE),
			));
		}

		let unsigned_call = crate::Call::challenge_state_proof_unsigned {
			session_index,
			slot: 0,
			offender: ALICE,
			header: header_a.clone(),
			proof_nodes: proof_a.clone(),
		};
		assert!(<Validator as frame_support::inherent::ProvideInherent>::is_inherent(&unsigned_call));
		let mut inherent_data = frame_support::inherent::InherentData::new();
		inherent_data
			.put_data(
				crate::INHERENT_IDENTIFIER,
				&crate::ValidatorInherentPayload::<AccountId, MockHeader>::ChallengeStateProof {
					session_index,
					slot: 0,
					offender: ALICE,
					header: header_a.clone(),
					proof_nodes: proof_a.iter().map(|n| n.to_vec()).collect(),
				},
			)
			.unwrap();
		assert_eq!(
			<Validator as frame_support::inherent::ProvideInherent>::create_inherent(&inherent_data),
			Some(unsigned_call.clone()),
		);
		#[allow(deprecated)]
		{
			for src in [
				TransactionSource::External,
				TransactionSource::Local,
				TransactionSource::InBlock,
			] {
				assert_eq!(
					Validator::validate_unsigned(src, &unsigned_call),
					Err(UnknownTransaction::NoUnsignedValidator.into()),
				);
			}
			assert_ok!(Validator::pre_dispatch(&unsigned_call));
			assert!(crate::VerifiedFraudChallengeCache::<Test>::exists());
			assert_eq!(
				Validator::pre_dispatch(&unsigned_call),
				Err(InvalidTransaction::Stale.into()),
			);
		}

		let treasury_before = Balances::free_balance(TREASURY);
		let deposits_before = TreasuryDepositCount::get();
		let inactive_before = Balances::inactive_issuance();
		System::reset_events();
		let post_info = Validator::challenge_state_proof_unsigned(
			RuntimeOrigin::none(),
			session_index,
			0,
			ALICE,
			header_a.clone(),
			proof_a.clone(),
		)
		.expect("cached unsigned fraud slash succeeds");
		assert_eq!(post_info.pays_fee, frame_support::dispatch::Pays::No);
		assert!(!crate::VerifiedFraudChallengeCache::<Test>::exists());
		<Validator as frame_support::traits::Hooks<u64>>::on_finalize(System::block_number());
		assert!(!crate::InherentIncluded::<Test>::get());
		assert_eq!(Balances::free_balance(TREASURY), treasury_before + bond);
		assert_eq!(TreasuryDepositCount::get(), deposits_before + 1);
		assert_eq!(Balances::inactive_issuance(), inactive_before - bond);
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond);
		assert_eq!(ValidatorBonds::<Test>::get(ALICE).unwrap().status, ValidatorStatus::Kicked);
		assert_eq!(ValidatorBonds::<Test>::get(ALICE).unwrap().amount, 0);
		assert!(StateProofs::<Test>::get(session_index, (0, ALICE)).unwrap().challenged);
		assert_eq!(
			RejoinCooldown::<Test>::get(ALICE),
			Some(System::block_number() + cooldown_period()),
		);
		System::assert_has_event(
			Event::ValidatorSlashed {
				who: ALICE,
				amount: bond,
				reason: KickReason::StateFraud,
			}
			.into(),
		);
		System::assert_has_event(
			Event::ValidatorKicked {
				who: ALICE,
				reason: KickReason::StateFraud,
			}
			.into(),
		);
		System::assert_has_event(
			Event::StateProofFraudSlashed {
				who: ALICE,
				session_index,
				slot: 0,
				challenge_block: b0,
				submitted: bogus_a,
				expected: expected_a,
			}
			.into(),
		);

		// Duplicate challenge fails AlreadyChallenged.
		assert_noop!(
			Validator::challenge_state_proof(
				RuntimeOrigin::signed(BOB),
				session_index,
				0,
				ALICE,
				header_a,
				proof_a,
			),
			Error::<Test>::AlreadyChallenged
		);

		// Honest submission for BOB cannot be slashed.
		assert_noop!(
			Validator::challenge_state_proof(
				RuntimeOrigin::signed(ALICE),
				session_index,
				0,
				BOB,
				header_b,
				proof_b,
			),
			Error::<Test>::StateProofValid
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn state_challenge_dispute_window_enforces_exact_boundary() {
	let bond = min_bond();
	let window = state_dispute_window();
	new_test_ext(vec![
		(ALICE, bond * 2),
		(BOB, bond * 2),
		(CHARLIE, bond),
		(TREASURY, existential_deposit()),
	])
	.execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);

		let (session_index, b_alice, _) = Validator::challenge_blocks_for(&ALICE).unwrap();
		let (_, b_bob, _) = Validator::challenge_blocks_for(&BOB).unwrap();
		let mut ordered = [(ALICE, b_alice), (BOB, b_bob)];
		ordered.sort_by_key(|(_, b)| *b);

		let mut submitted = Vec::new();
		for (who, b) in ordered {
			let (root, _, _) = build_test_trie_and_proof(16, H256::zero(), session_index, 0, who);
			let header = <Block as sp_runtime::traits::Block>::Header::new(
				b,
				H256::zero(),
				root,
				H256::zero(),
				Default::default(),
			);
			let hash = header.hash();
			let (_, expected, proof) = build_test_trie_and_proof(16, hash, session_index, 0, who);
			let mut bogus = expected;
			bogus.as_bytes_mut()[0] ^= 0xFF;
			if System::block_number() <= b {
				run_to_block(b + 1);
			}
			frame_system::BlockHash::<Test>::insert(b, hash);
			assert_ok!(Validator::submit_state_proof(
				RuntimeOrigin::none(),
				StateProofInput { session_index, slot: 0, challenge_block: b, block_hash: hash, digest: bogus },
				sign_state_proof(who, session_index, 0, b as u32, hash, bogus),
				grandpa_id(who),
			));
			submitted.push((who, System::block_number(), header, proof));
		}

		let (earlier, sub_earlier, header_earlier, proof_earlier) = submitted[0].clone();
		let (later, sub_later, header_later, proof_later) = submitted[1].clone();

		run_to_block(sub_earlier + window - 1);
		assert!(Validator::unchallenged_state_proofs()
			.iter()
			.any(|p| p.validator == earlier && p.session_index == session_index && p.slot == 0));

		run_to_block(sub_earlier + window);
		assert!(!Validator::unchallenged_state_proofs()
			.iter()
			.any(|p| p.validator == earlier));
		let post = Validator::challenge_state_proof(
			RuntimeOrigin::signed(CHARLIE),
			session_index,
			0,
			earlier,
			header_earlier,
			proof_earlier,
		)
		.expect("boundary dispute succeeds");
		assert_eq!(post.pays_fee, frame_support::dispatch::Pays::No);
		assert_eq!(ValidatorBonds::<Test>::get(earlier).unwrap().status, ValidatorStatus::Kicked);

		if System::block_number() < sub_later + window {
			run_to_block(sub_later + window - 1);
			assert!(Validator::unchallenged_state_proofs()
				.iter()
				.any(|p| p.validator == later && p.session_index == session_index && p.slot == 0));
			run_to_block(sub_later + window);
		}
		assert!(!Validator::unchallenged_state_proofs()
			.iter()
			.any(|p| p.validator == later));

		run_to_block(sub_later + window + 1);
		assert_noop!(
			Validator::challenge_state_proof(
				RuntimeOrigin::signed(CHARLIE),
				session_index,
				0,
				later,
				header_later,
				proof_later,
			),
			Error::<Test>::DisputeWindowExpired,
		);
		assert_eq!(ValidatorBonds::<Test>::get(later).unwrap().status, ValidatorStatus::Active);
		assert_eq!(ValidatorBonds::<Test>::get(later).unwrap().amount, bond);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn state_challenge_domain_prefix_is_disjoint_from_grandpa_votes() {
	type Header = <Block as sp_runtime::traits::Block>::Header;

	let hash = block_hash_for(10);
	let payload = state_challenge_payload(1, 0, 10, hash, H256::repeat_byte(0xAA));
	for msg in [
		Message::<Header>::Prevote(Prevote::<Header> { target_hash: hash, target_number: 10 }),
		Message::<Header>::Precommit(Precommit::<Header> { target_hash: hash, target_number: 10 }),
		Message::<Header>::PrimaryPropose(PrimaryPropose::<Header> { target_hash: hash, target_number: 10 }),
	] {
		let vote_payload = localized_payload(1, 0, &msg);
		assert_ne!(payload[0], vote_payload[0]);
	}
	assert!(<(Message<Header>, u64, SetId)>::decode_all(&mut &payload[..]).is_err());
}

#[test]
fn state_challenge_trie_walk_samples_interior_storage_map_keys() {
	use sp_trie::{LayoutV1, MemoryDB, TrieDBMutBuilder, TrieMut};

	let prefix = [0xABu8; 32];
	let build = |mutate_interior: bool| {
		let mut db = MemoryDB::<BlakeTwo256>::default();
		let mut root = H256::zero();
		{
			let mut trie = TrieDBMutBuilder::<LayoutV1<BlakeTwo256>>::new(&mut db, &mut root).build();
			// Single pallet+item StorageMap prefix with 512 hashed keys (mirrors System::Account).
			for i in 0u32..512 {
				let mut key = Vec::with_capacity(64);
				key.extend_from_slice(&prefix);
				key.extend_from_slice(&sp_crypto_hashing::blake2_256(&i.to_le_bytes()));
				let mut val = i.to_le_bytes().to_vec();
				if mutate_interior && (128..384).contains(&i) {
					val.push(0xFF);
				}
				trie.insert(&key, &val).unwrap();
			}
			trie.insert(b":code", &vec![0xCDu8; 4096]).unwrap();
		}
		(db, root)
	};

	let bh = block_hash_for(42);
	let (db_base, root_base) = build(false);
	let (digest_base, proof_nodes) = crate::compute_state_challenge_digest_with_proof(
		&db_base,
		root_base,
		bh,
		1,
		0,
		&ALICE.encode(),
	)
	.expect("base walk succeeds");

	// Proof must cover many distinct trie nodes across interior branches without external blobs.
	assert!(
		proof_nodes.len() >= 40,
		"expected broad trie-branch coverage, got only {} proof nodes",
		proof_nodes.len()
	);
	let code_hash = blake2_256(&vec![0xCDu8; 4096]);
	assert!(
		proof_nodes.iter().any(|n| n.windows(32).any(|w| w == code_hash)),
		"expected :code external leaf hash to appear in proof nodes",
	);
	for node in &proof_nodes {
		assert!(node.len() < 1024, "external :code value leaked into proof");
	}

	// Mutating only interior StorageMap keys must change the challenge digest.
	let (db_mut, root_mut) = build(true);
	let digest_mut = crate::compute_state_challenge_digest(
		&db_mut,
		root_mut,
		bh,
		1,
		0,
		&ALICE.encode(),
	)
	.expect("mutated walk succeeds");
	assert_ne!(digest_base, digest_mut);
}

#[test]
fn state_challenge_fraud_proof_rejects_duplicate_and_unused_padding_nodes() {
	let bond = min_bond();
	let ed = existential_deposit();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2), (TREASURY, ed)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);

		let (s, b0, _) = Validator::challenge_blocks_for(&ALICE).unwrap();
		let (header, expected, nodes) = build_header_and_state_proof(b0, s, 0, ALICE);
		let h = header.hash();
		let wrong_digest = H256::from_low_u64_be(expected.to_low_u64_be() ^ 1);
		run_to_block(b0 + 1);
		frame_system::BlockHash::<Test>::insert(b0, h);
		assert_ok!(Validator::submit_state_proof(
			RuntimeOrigin::none(),
			StateProofInput {
				session_index: s,
				slot: 0,
				challenge_block: b0,
				block_hash: h,
				digest: wrong_digest,
			},
			sign_state_proof(ALICE, s, 0, b0 as u32, h, wrong_digest),
			grandpa_id(ALICE),
		));

		let mut dup_vec = nodes.clone().into_inner();
		dup_vec.push(dup_vec[0].clone());
		assert_noop!(
			Validator::challenge_state_proof(
				RuntimeOrigin::signed(BOB),
				s,
				0,
				ALICE,
				header.clone(),
				BoundedVec::try_from(dup_vec).unwrap(),
			),
			Error::<Test>::InvalidStateProof
		);
		assert!(!StateProofs::<Test>::get(s, (0, ALICE)).unwrap().challenged);

		let mut pad_vec = nodes.clone().into_inner();
		pad_vec.push(crate::ProofNodeOf::<Test>::try_from(vec![0xAAu8; 16]).unwrap());
		assert_noop!(
			Validator::challenge_state_proof(
				RuntimeOrigin::signed(BOB),
				s,
				0,
				ALICE,
				header.clone(),
				BoundedVec::try_from(pad_vec).unwrap(),
			),
			Error::<Test>::InvalidStateProof
		);
		assert!(!StateProofs::<Test>::get(s, (0, ALICE)).unwrap().challenged);

		let treasury_before = Balances::free_balance(TREASURY);
		let deposits_before = TreasuryDepositCount::get();
		System::reset_events();
		let post_info = Validator::challenge_state_proof(
			RuntimeOrigin::signed(BOB),
			s,
			0,
			ALICE,
			header,
			nodes,
		)
		.expect("minimal fraud proof must succeed");
		assert_eq!(post_info.pays_fee, frame_support::dispatch::Pays::No);
		assert_eq!(Balances::free_balance(TREASURY), treasury_before + bond);
		assert_eq!(TreasuryDepositCount::get(), deposits_before + 1);
		assert_eq!(TotalBondedEscrow::<Test>::get(), bond);
		let alice_bond = ValidatorBonds::<Test>::get(ALICE).expect("sitting tombstone retained");
		assert_eq!(alice_bond.status, ValidatorStatus::Kicked);
		assert_eq!(alice_bond.amount, 0);
		assert!(StateProofs::<Test>::get(s, (0, ALICE)).unwrap().challenged);
		System::assert_has_event(
			Event::StateProofFraudSlashed {
				who: ALICE,
				session_index: s,
				slot: 0,
				challenge_block: b0,
				submitted: wrong_digest,
				expected,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
#[allow(deprecated)]
fn slashed_sitting_validator_stops_receiving_or_submitting_state_challenges() {
	let bond = min_bond();
	let ed = existential_deposit();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2), (TREASURY, ed)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);

		let (s, b0, b1) = Validator::challenge_blocks_for(&ALICE).unwrap();
		let (_, bob_b0, bob_b1) = Validator::challenge_blocks_for(&BOB).unwrap();
		let expected_alice_slot0 = crate::StateChallengeSlot {
			session_index: s,
			slot: 0,
			validator: ALICE,
			grandpa_id: grandpa_id(ALICE),
		};
		let expected_alice_slot1 = crate::StateChallengeSlot {
			session_index: s,
			slot: 1,
			validator: ALICE,
			grandpa_id: grandpa_id(ALICE),
		};
		assert!(Validator::challenges_at_block(b0).contains(&expected_alice_slot0));
		assert!(Validator::challenges_at_block(b1).contains(&expected_alice_slot1));
		let empty_block = (2..session_period())
			.find(|&blk| blk != b0 && blk != b1 && blk != bob_b0 && blk != bob_b1)
			.expect("session has non-challenge block");
		assert!(Validator::challenges_at_block(empty_block).is_empty());
		let (header0, expected0, proof0) = build_header_and_state_proof(b0, s, 0, ALICE);
		let mut forged0 = expected0;
		forged0.as_bytes_mut()[0] ^= 0xFF;

		run_to_block(b0 + 1);
		frame_system::BlockHash::<Test>::insert(b0, header0.hash());
		assert_ok!(Validator::submit_state_proof(
			RuntimeOrigin::none(),
			StateProofInput {
				session_index: s,
				slot: 0,
				challenge_block: b0,
				block_hash: header0.hash(),
				digest: forged0,
			},
			sign_state_proof(ALICE, s, 0, b0 as u32, header0.hash(), forged0),
			grandpa_id(ALICE),
		));
		assert_eq!(Validator::unchallenged_state_proofs().len(), 1);

		assert_ok!(Validator::challenge_state_proof_unsigned(
			RuntimeOrigin::none(),
			s,
			0,
			ALICE,
			header0,
			proof0,
		));
		assert!(Validator::unchallenged_state_proofs().is_empty());
		assert_eq!(Validator::challenge_blocks_for(&ALICE), None);
		assert!(Validator::challenges_at_block(b0)
			.iter()
			.all(|slot| slot.validator != ALICE));
		assert!(Validator::challenges_at_block(b1)
			.iter()
			.all(|slot| slot.validator != ALICE));
		assert_eq!(
			Validator::challenges_at_block(bob_b0),
			vec![crate::StateChallengeSlot {
				session_index: s,
				slot: 0,
				validator: BOB,
				grandpa_id: grandpa_id(BOB),
			}],
		);
		assert_eq!(
			Validator::challenges_at_block(bob_b1),
			vec![crate::StateChallengeSlot {
				session_index: s,
				slot: 1,
				validator: BOB,
				grandpa_id: grandpa_id(BOB),
			}],
		);
		assert_eq!(SessionGrandpaOwner::<Test>::get(grandpa_id(ALICE)), None);

		if System::block_number() <= b1 {
			run_to_block(b1 + 1);
		}
		let slot1_call =
			build_state_proof_call(ALICE, s, 1, b1, block_hash_for(b1), H256::repeat_byte(0x77));
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::External, &slot1_call),
			Err(TransactionValidityError::Invalid(InvalidTransaction::Custom(1))),
		);
		let crate::Call::submit_state_proof { proof, signature, id } = slot1_call else {
			unreachable!();
		};
		assert_noop!(
			Validator::submit_state_proof(RuntimeOrigin::none(), proof, signature, id),
			Error::<Test>::UnknownAuthority
		);
		assert!(!StateProofs::<Test>::contains_key(s, (1, ALICE)));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
#[allow(deprecated)]
fn session_boundary_pool_admits_sibling_fork_state_proof_while_in_block_rejects() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);

		let mut queued = vec![ALICE];
		run_to_block(period);
		anchor_commit(&[ALICE], period - 5, 1);
		rotate_session(0, &mut queued);

		let (s, canonical_b0, _) = Validator::challenge_blocks_for(&ALICE).unwrap();
		let sibling_challenge_block = if canonical_b0 == period + 2 {
			period + 3
		} else {
			period + 2
		};
		run_to_block(sibling_challenge_block + 1);
		let sibling_hash = H256::repeat_byte(0xE1);
		let sibling_proof = build_state_proof_call(
			ALICE,
			s,
			0,
			sibling_challenge_block,
			sibling_hash,
			H256::repeat_byte(0xD2),
		);
		let expected_longevity = state_challenge_max_block_delay().saturating_add(2).max(3);
		let valid_pool =
			Validator::validate_unsigned(TransactionSource::External, &sibling_proof).unwrap();
		assert!(valid_pool.propagate);
		assert_eq!(valid_pool.priority, unsigned_priority() + 5);
		assert_eq!(
			valid_pool.provides,
			vec![("ValidatorStateProof", (s, 0u8, ALICE, sibling_hash.as_bytes()[0] & 0b111))
				.encode()],
		);
		assert_eq!(valid_pool.longevity, expected_longevity);
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::InBlock, &sibling_proof),
			Err(InvalidTransaction::Stale.into()),
		);
		assert_eq!(
			Validator::pre_dispatch(&sibling_proof),
			Err(InvalidTransaction::Stale.into()),
		);
	});
}

#[test]
fn challenge_block_for_validator_enforces_min_period_and_offset_bounds() {
	use crate::challenge_block_for_validator;

	let seed = H256::repeat_byte(0x55);
	assert_eq!(
		challenge_block_for_validator(0, 4, seed, &ALICE.encode(), 0),
		None
	);
	assert_eq!(
		challenge_block_for_validator(
			100,
			session_period() as u32,
			seed,
			&ALICE.encode(),
			crate::CHALLENGES_PER_SESSION
		),
		None,
	);
	for period in [5, 7, 8, 9, session_period() as u32] {
		let mut latest_first = 0;
		let mut earliest_second = 100 + period;
		for who in 0..64u64 {
			let b0 = challenge_block_for_validator(100, period, seed, &who.encode(), 0)
				.expect("valid period produces slot 0 challenge block");
			let b1 = challenge_block_for_validator(100, period, seed, &who.encode(), 1)
				.expect("valid period produces slot 1 challenge block");
			latest_first = latest_first.max(b0);
			earliest_second = earliest_second.min(b1);
			for blk in [b0, b1] {
				assert!(blk >= 102 && blk < 100 + period);
				if period >= 8 {
					assert!(blk <= 100 + period - 5);
				}
			}
		}
		assert!(latest_first < earliest_second);
	}
}

#[test]
fn submit_state_proof_falls_back_to_h_timestamp_when_h_plus_1_regresses_and_expires_if_missing() {
	let bond = min_bond();
	let period = session_period();
	let deadline_ms = state_challenge_deadline_ms();
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);
		let mut queued = vec![ALICE];

		// Slot 0 tests ts(H+1) < ts(H) falling back to ts(H) at exact deadline_ms.
		let (s0, b0, b1) = Validator::challenge_blocks_for(&ALICE).unwrap();
		run_to_block_with_step(b0, 10_000);
		let ts_h0 = CurrentTimestampMs::get();
		run_to_block_with_step(b0 + 1, 0);
		CurrentTimestampMs::set(ts_h0 - 5_000);
		run_to_block_with_step(b0 + 2, 0);
		CurrentTimestampMs::set(ts_h0 + deadline_ms);
		let h0 = block_hash_for(b0);
		let d0 = H256::repeat_byte(0x7A);
		System::reset_events();
		assert_ok!(Validator::submit_state_proof(
			RuntimeOrigin::none(),
			StateProofInput {
				session_index: s0,
				slot: 0,
				challenge_block: b0,
				block_hash: h0,
				digest: d0,
			},
			sign_state_proof(ALICE, s0, 0, b0 as u32, h0, d0),
			grandpa_id(ALICE),
		));
		assert_eq!(StateProofs::<Test>::get(s0, (0, ALICE)).map(|r| r.digest), Some(d0));
		System::assert_last_event(
			Event::StateProofSubmitted {
				who: ALICE,
				session_index: s0,
				slot: 0,
				challenge_block: b0,
				digest: d0,
			}
			.into(),
		);

		// Slot 1 tests ts(H+1) < ts(H) exceeding ts(H) + deadline_ms by 1 ms.
		run_to_block_with_step(b1, 10_000);
		let ts_h1 = CurrentTimestampMs::get();
		run_to_block_with_step(b1 + 1, 0);
		CurrentTimestampMs::set(ts_h1 - 5_000);
		run_to_block_with_step(b1 + 2, 0);
		CurrentTimestampMs::set(ts_h1 + deadline_ms + 1);
		let h1 = block_hash_for(b1);
		let d1 = H256::repeat_byte(0x7B);
		assert_noop!(
			Validator::submit_state_proof(
				RuntimeOrigin::none(),
				StateProofInput {
					session_index: s0,
					slot: 1,
					challenge_block: b1,
					block_hash: h1,
					digest: d1,
				},
				sign_state_proof(ALICE, s0, 1, b1 as u32, h1, d1),
				grandpa_id(ALICE),
			),
			Error::<Test>::StateChallengeExpired
		);
		assert!(!StateProofs::<Test>::contains_key(s0, (1, ALICE)));

		// Missing RecentBlockTimestamps for both H and H+1 expires at H+2.
		run_to_block(period);
		rotate_session(0, &mut queued);
		let (s1, s1_b0, _) = Validator::challenge_blocks_for(&ALICE).unwrap();
		run_to_block_with_step(s1_b0 + 2, 1_000);
		crate::RecentBlockTimestamps::<Test>::kill();
		let s1_h0 = block_hash_for(s1_b0);
		let s1_d0 = H256::repeat_byte(0x7C);
		assert_noop!(
			Validator::submit_state_proof(
				RuntimeOrigin::none(),
				StateProofInput {
					session_index: s1,
					slot: 0,
					challenge_block: s1_b0,
					block_hash: s1_h0,
					digest: s1_d0,
				},
				sign_state_proof(ALICE, s1, 0, s1_b0 as u32, s1_h0, s1_d0),
				grandpa_id(ALICE),
			),
			Error::<Test>::StateChallengeExpired
		);
		assert!(!StateProofs::<Test>::contains_key(s1, (0, ALICE)));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
#[allow(deprecated)]
fn pool_state_proof_validation_rejects_wrong_height_and_fork_hash_once_finalized() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);
		let mut queued = vec![ALICE];

		run_to_block(period);
		anchor_commit(&[ALICE], period - 1, 1);
		rotate_session(0, &mut queued);

		let (s1, b0, _) = Validator::challenge_blocks_for(&ALICE).unwrap();
		let wrong_height = if b0 == period + 2 { period + 3 } else { period + 2 };
		run_to_block(wrong_height + 1);

		let wrong_height_call = build_state_proof_call(
			ALICE,
			s1,
			0,
			wrong_height,
			H256::repeat_byte(0x91),
			H256::repeat_byte(0x92),
		);

		let valid_wrong =
			Validator::validate_unsigned(TransactionSource::External, &wrong_height_call).unwrap();
		assert!(valid_wrong.propagate);
		assert_eq!(valid_wrong.priority, unsigned_priority() + 5);
		anchor_commit(&[ALICE], period, 2);
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::External, &wrong_height_call),
			Err(TransactionValidityError::Invalid(InvalidTransaction::Custom(1))),
		);

		run_to_block(b0 + 1);
		let fork_hash_call = build_state_proof_call(
			ALICE,
			s1,
			0,
			b0,
			H256::repeat_byte(0x93),
			H256::repeat_byte(0x94),
		);
		let valid_fork =
			Validator::validate_unsigned(TransactionSource::External, &fork_hash_call).unwrap();
		assert!(valid_fork.propagate);
		assert_eq!(valid_fork.priority, unsigned_priority() + 5);

		run_to_block(period * 2);
		rotate_session(1, &mut queued);
		let (s2, s2_b0, _) = Validator::challenge_blocks_for(&ALICE).unwrap();
		run_to_block(s2_b0 + 1);
		anchor_commit(&[ALICE], s2_b0, 3);
		let finalized_fork_call = build_state_proof_call(
			ALICE,
			s2,
			0,
			s2_b0,
			H256::repeat_byte(0x95),
			H256::repeat_byte(0x96),
		);
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::External, &finalized_fork_call),
			Err(TransactionValidityError::Invalid(InvalidTransaction::Custom(1))),
		);
	});
}

#[test]
fn vote_exemption_starts_one_block_after_the_session_boundary() {
	for delay in [0, 1] {
		let bond = min_bond();
		let ed = existential_deposit();
		let period = session_period();
		let all = [ALICE, BOB, CHARLIE, DAVE, EVE];
		new_test_ext(vec![
			(ALICE, bond * 5),
			(BOB, bond * 3),
			(CHARLIE, bond * 3),
			(DAVE, bond * 3),
			(EVE, bond * 3),
			(REWARD_POT, ed),
			(TREASURY, ed),
		])
		.execute_with(|| {
			assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond * 3));
			for &who in &all[1..] {
				assert_ok!(Validator::lock(RuntimeOrigin::signed(who), bond));
			}
			seat_initial_validators(&all);
			let mut queued = all.to_vec();

			// A single missed challenge produces one real offline mark.
			satisfy_state_challenges(&[ALICE, BOB, CHARLIE, EVE]);
			run_to_block(period);
			anchor_commit(&all, period - 1, 1);
			rotate_session(0, &mut queued);
			assert_eq!(OfflineSessionCount::<Test>::get(DAVE), 1);
			run_to_block(period * 2);
			rotate_session(1, &mut queued);
			assert_eq!(StalledSessions::<Test>::get(), 1);
			run_to_block(period * 3);
			forced_rotate(2, &mut queued, last_anchored_block(), delay);
			let snap = CurrentSessionSnapshot::<Test>::get().unwrap();
			assert_eq!(snap.start_block, period * 3);
			assert_eq!(
				crate::ActiveSetEnactedBlock::<Test>::get(),
				snap.start_block + delay
			);
			satisfy_state_challenges(&[ALICE, BOB, CHARLIE, DAVE]);
			run_to_block(period * 4);
			assert!(!HasPendingGrandpaChange::get());
			anchor_commit(&[ALICE, BOB, CHARLIE, EVE], period * 4 - 1, 2);
			assert!(!VotedThisSession::<Test>::contains_key(DAVE));
			let _ = Balances::deposit_creating(&REWARD_POT, 7_000);
			let dave_before = Balances::free_balance(DAVE);
			let eve_before = Balances::free_balance(EVE);
			let treasury_before = Balances::free_balance(TREASURY);
			rotate_session(3, &mut queued);
			let (dave_share, treasury, dave_missed, eve_missed) = if delay == 1 {
				(1_000, 1_000, 0, 1)
			} else {
				(0, 2_000, 3, 2)
			};
			assert_eq!(Balances::free_balance(DAVE), dave_before + dave_share);
			assert_eq!(Balances::free_balance(EVE), eve_before);
			assert_eq!(Balances::free_balance(TREASURY), treasury_before + treasury);
			assert_eq!(OfflineSessionCount::<Test>::get(DAVE), dave_missed);
			assert_eq!(OfflineSessionCount::<Test>::get(EVE), eve_missed);
			System::assert_has_event(
				Event::SessionRewardsDistributed {
					session_index: 3,
					total_paid: 7_000 - treasury,
					to_treasury: treasury,
				}
				.into(),
			);
			System::assert_has_event(
				Event::UnallocatedRewardsToTreasury {
					session_index: 3,
					amount: treasury,
				}
				.into(),
			);
			assert_ok!(Validator::do_try_state());
		});
	}
}

#[test]
#[allow(deprecated)]
fn pool_admits_cross_fork_state_proofs_across_full_session_until_per_proof_age_limit() {
	let bond = min_bond();
	let period = session_period();
	let max_delay = state_challenge_max_block_delay();
	let lag = u64::from(MAX_FORK_HASH_LAG_BLOCKS);
	let max_age = max_delay + lag;
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);
		let mut queued = vec![ALICE];

		run_to_block(period);
		anchor_commit(&[ALICE], period - 4, 1);
		rotate_session(0, &mut queued);

		let (s1, canonical_b0, canonical_b1) = Validator::challenge_blocks_for(&ALICE).unwrap();
		let fork_b0_boundary = if canonical_b0 == period + 6 {
			period + 7
		} else {
			period + 6
		};
		let boundary_call = build_state_proof_call(
			ALICE,
			s1,
			0,
			fork_b0_boundary,
			H256::repeat_byte(0xA1),
			H256::repeat_byte(0xA2),
		);
		run_to_block(fork_b0_boundary + max_age);
		assert!(System::block_number() > period + max_age);
		let valid_boundary =
			Validator::validate_unsigned(TransactionSource::External, &boundary_call).unwrap();
		assert_eq!(valid_boundary.priority, unsigned_priority() + 5);
		assert_eq!(
			valid_boundary.provides,
			vec![("ValidatorStateProof", (s1, 0u8, ALICE, 0xA1u8 & 0b111)).encode()],
		);

		run_to_block(fork_b0_boundary + max_age + 1);
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::External, &boundary_call),
			Err(TransactionValidityError::Invalid(InvalidTransaction::Custom(1))),
		);

		let late_fork_b0 = period + max_age + 2;
		assert_ne!(late_fork_b0, canonical_b0);
		let late_slot0_call = build_state_proof_call(
			ALICE,
			s1,
			0,
			late_fork_b0,
			H256::repeat_byte(0xB1),
			H256::repeat_byte(0xB2),
		);
		let valid_late_slot0 =
			Validator::validate_unsigned(TransactionSource::External, &late_slot0_call).unwrap();
		assert_eq!(valid_late_slot0.priority, unsigned_priority() + 5);
		assert_eq!(
			valid_late_slot0.provides,
			vec![("ValidatorStateProof", (s1, 0u8, ALICE, 0xB1u8 & 0b111)).encode()],
		);

		let late_fork_b1 = if canonical_b1 == period + period - 2 {
			period + period - 3
		} else {
			period + period - 2
		};
		run_to_block(period + period - 1);
		let late_slot1_call = build_state_proof_call(
			ALICE,
			s1,
			1,
			late_fork_b1,
			H256::repeat_byte(0xC1),
			H256::repeat_byte(0xC2),
		);
		let valid_late_slot1 =
			Validator::validate_unsigned(TransactionSource::External, &late_slot1_call).unwrap();
		assert_eq!(valid_late_slot1.priority, unsigned_priority() + 5);
		assert_eq!(
			valid_late_slot1.provides,
			vec![("ValidatorStateProof", (s1, 1u8, ALICE, 0xC1u8 & 0b111)).encode()],
		);
	});
}

#[test]
#[allow(deprecated)]
fn next_session_pool_state_proof_rejects_equivocated_key_and_unbonded_account() {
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
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(CHARLIE), bond));
		seat_initial_validators(&[ALICE, BOB, CHARLIE]);

		let bob_key = grandpa_id(BOB);
		assert!(Validator::report_equivocation(0, &BOB, &bob_key));
		assert!(Validator::is_equivocated_authority(&bob_key));

		QueuedValidators::set(vec![ALICE, CHARLIE, DAVE]);
		QueuedGrandpaKeys::set(vec![
			(ALICE, grandpa_id(ALICE)),
			(CHARLIE, bob_key.clone()),
			(DAVE, grandpa_id(DAVE)),
		]);

		run_to_block(period - 1);
		let next_block = period + 2;
		let block_hash = H256::repeat_byte(0xD1);
		let digest = H256::repeat_byte(0xD2);
		let proof_input = StateProofInput {
			session_index: 1,
			slot: 0,
			challenge_block: next_block,
			block_hash,
			digest,
		};

		let equiv_sig = sign_state_proof(BOB, 1, 0, next_block as u32, block_hash, digest);
		assert!(matches!(
			Validator::verify_state_proof_submission(
				&proof_input,
				&equiv_sig,
				&bob_key,
				crate::ValidationMode::Pool,
			),
			Err(Error::<Test>::UnknownAuthority),
		));
		let equiv_call = crate::Call::submit_state_proof {
			proof: proof_input.clone(),
			signature: equiv_sig,
			id: bob_key,
		};
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::External, &equiv_call),
			Err(TransactionValidityError::Invalid(InvalidTransaction::Custom(1))),
		);

		let unbonded_sig = sign_state_proof(DAVE, 1, 0, next_block as u32, block_hash, digest);
		assert!(matches!(
			Validator::verify_state_proof_submission(
				&proof_input,
				&unbonded_sig,
				&grandpa_id(DAVE),
				crate::ValidationMode::Pool,
			),
			Err(Error::<Test>::InvalidStatus),
		));
		let unbonded_call = build_state_proof_call(DAVE, 1, 0, next_block, block_hash, digest);
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::External, &unbonded_call),
			Err(TransactionValidityError::Invalid(InvalidTransaction::Custom(1))),
		);

		let valid_next = build_state_proof_call(ALICE, 1, 0, next_block, block_hash, digest);
		let valid = Validator::validate_unsigned(TransactionSource::External, &valid_next).unwrap();
		assert_eq!(valid.priority, unsigned_priority() + 5);
		assert_eq!(
			valid.provides,
			vec![("ValidatorStateProof", (1u32, 0u8, ALICE, block_hash.as_bytes()[0] & 0b111))
				.encode()],
		);
	});
}

#[test]
fn state_proofs_retain_through_dispute_window_and_prune_at_exact_session_boundary() {
	let bond = min_bond();
	let period = session_period();
	let window = state_dispute_window();
	let retain_sessions = (window as u32).div_ceil(period as u32) + 1;

	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);
		let mut queued = vec![ALICE];

		satisfy_state_challenges(&[ALICE]);
		assert!(StateProofs::<Test>::contains_key(0, (0, ALICE)));
		assert!(StateProofs::<Test>::contains_key(0, (1, ALICE)));
		run_to_block(period);
		rotate_session(0, &mut queued);

		satisfy_state_challenges(&[ALICE]);
		assert!(StateProofs::<Test>::contains_key(1, (0, ALICE)));
		assert!(StateProofs::<Test>::contains_key(1, (1, ALICE)));
		run_to_block(period * 2);
		rotate_session(1, &mut queued);

		for s in 2..retain_sessions {
			run_to_block(u64::from(s + 1) * period);
			rotate_session(s, &mut queued);
		}
		assert!(StateProofs::<Test>::contains_key(0, (0, ALICE)));
		assert!(StateProofs::<Test>::contains_key(0, (1, ALICE)));
		assert!(StateProofs::<Test>::contains_key(1, (0, ALICE)));
		assert!(StateProofs::<Test>::contains_key(1, (1, ALICE)));

		run_to_block(u64::from(retain_sessions + 1) * period);
		rotate_session(retain_sessions, &mut queued);

		assert_eq!(StateProofs::<Test>::iter_prefix(0).count(), 0);
		assert!(StateProofs::<Test>::contains_key(1, (0, ALICE)));
		assert!(StateProofs::<Test>::contains_key(1, (1, ALICE)));
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn state_challenge_digest_matches_independent_128_step_reference_and_binds_all_inputs() {
	use sp_trie::{LayoutV1, MemoryDB, StorageProof, TrieDBMutBuilder, TrieMut};

	assert_eq!(crate::STATE_CHALLENGE_STEPS, 128);
	let key: &[u8] = b"single-leaf-key";
	let val: &[u8] = b"single-leaf-val";
	let build_single = |k: &[u8], v: &[u8]| {
		let mut db = MemoryDB::<BlakeTwo256>::default();
		let mut root = H256::zero();
		{
			let mut trie = TrieDBMutBuilder::<LayoutV1<BlakeTwo256>>::new(&mut db, &mut root).build();
			trie.insert(k, v).unwrap();
		}
		(db, root)
	};

	let bh = block_hash_for(17);
	let session_index = 3u32;
	let slot = 0u8;
	let alice_encoded = ALICE.encode();
	let alice_bytes: &[u8] = &alice_encoded;

	let mut expected = H256::from(blake2_256(
		&(crate::STATE_CHALLENGE_DOMAIN, bh, session_index, slot, alice_bytes).encode(),
	));
	let v_hash = H256::from(blake2_256(val));
	let nibble_len = (key.len() * 2) as u32;
	for _ in 0..128 {
		expected = H256::from(blake2_256(&(expected, key, nibble_len, v_hash).encode()));
	}

	let (db, root) = build_single(key, val);
	let digest = crate::compute_state_challenge_digest(&db, root, bh, session_index, slot, alice_bytes)
		.expect("single-leaf walk succeeds");
	assert_eq!(digest, expected);

	let (digest_with_proof, raw_nodes) = crate::compute_state_challenge_digest_with_proof(
		&db,
		root,
		bh,
		session_index,
		slot,
		alice_bytes,
	)
	.expect("single-leaf proof succeeds");
	assert_eq!(digest_with_proof, expected);
	assert_eq!(
		crate::verify_state_challenge_proof(
			root,
			StorageProof::new(raw_nodes),
			bh,
			session_index,
			slot,
			alice_bytes,
		),
		Ok(expected),
	);

	assert_ne!(
		crate::compute_state_challenge_digest(
			&db,
			root,
			block_hash_for(18),
			session_index,
			slot,
			alice_bytes,
		)
		.unwrap(),
		expected,
	);
	assert_ne!(
		crate::compute_state_challenge_digest(&db, root, bh, session_index + 1, slot, alice_bytes)
			.unwrap(),
		expected,
	);
	assert_ne!(
		crate::compute_state_challenge_digest(&db, root, bh, session_index, 1, alice_bytes).unwrap(),
		expected,
	);
	assert_ne!(
		crate::compute_state_challenge_digest(&db, root, bh, session_index, slot, &BOB.encode())
			.unwrap(),
		expected,
	);

	let (db_diff_path, root_diff_path) = build_single(b"single-leaf-kez", val);
	assert_ne!(
		crate::compute_state_challenge_digest(
			&db_diff_path,
			root_diff_path,
			bh,
			session_index,
			slot,
			alice_bytes,
		)
		.unwrap(),
		expected,
	);
	let (db_diff_len, root_diff_len) = build_single(b"single-leaf-ke", val);
	assert_ne!(
		crate::compute_state_challenge_digest(
			&db_diff_len,
			root_diff_len,
			bh,
			session_index,
			slot,
			alice_bytes,
		)
		.unwrap(),
		expected,
	);
}

#[test]
fn state_challenge_walk_covers_branch_values_and_rejects_empty_trie() {
	use sp_trie::{LayoutV1, MemoryDB, StorageProof, TrieDBMutBuilder, TrieMut};

	let build_prefix_trie = |branch_val: &[u8], leaf_val: &[u8]| {
		let mut db = MemoryDB::<BlakeTwo256>::default();
		let mut root = H256::zero();
		{
			let mut trie = TrieDBMutBuilder::<LayoutV1<BlakeTwo256>>::new(&mut db, &mut root).build();
			trie.insert(b"ab", branch_val).unwrap();
			trie.insert(b"abcd", leaf_val).unwrap();
		}
		(db, root)
	};

	let bh = block_hash_for(23);
	let (db_base, root_base) = build_prefix_trie(b"branch-v1", b"leaf-v1");
	let (digest_base, proof_nodes) = crate::compute_state_challenge_digest_with_proof(
		&db_base,
		root_base,
		bh,
		1,
		0,
		&ALICE.encode(),
	)
	.expect("prefix trie walk succeeds");
	assert_eq!(
		crate::verify_state_challenge_proof(
			root_base,
			StorageProof::new(proof_nodes),
			bh,
			1,
			0,
			&ALICE.encode(),
		),
		Ok(digest_base),
	);

	let (db_branch_mut, root_branch_mut) = build_prefix_trie(b"branch-v2", b"leaf-v1");
	let digest_branch_mut = crate::compute_state_challenge_digest(
		&db_branch_mut,
		root_branch_mut,
		bh,
		1,
		0,
		&ALICE.encode(),
	)
	.expect("mutated branch value walk succeeds");
	assert_ne!(digest_base, digest_branch_mut);

	let (db_leaf_mut, root_leaf_mut) = build_prefix_trie(b"branch-v1", b"leaf-v2");
	let digest_leaf_mut = crate::compute_state_challenge_digest(
		&db_leaf_mut,
		root_leaf_mut,
		bh,
		1,
		0,
		&ALICE.encode(),
	)
	.expect("mutated child leaf walk succeeds");
	assert_ne!(digest_base, digest_leaf_mut);

	let mut empty_db = MemoryDB::<BlakeTwo256>::default();
	let mut empty_root = H256::zero();
	{
		let _trie =
			TrieDBMutBuilder::<LayoutV1<BlakeTwo256>>::new(&mut empty_db, &mut empty_root).build();
	}
	assert_eq!(
		crate::compute_state_challenge_digest(&empty_db, empty_root, bh, 1, 0, &ALICE.encode()),
		Err(StateChallengeError::EmptyTrie),
	);
	assert_eq!(
		crate::verify_state_challenge_proof(
			empty_root,
			StorageProof::new(vec![vec![0u8]]),
			bh,
			1,
			0,
			&ALICE.encode(),
		),
		Err(StateChallengeError::EmptyTrie),
	);
	assert_eq!(
		crate::verify_state_challenge_proof(
			empty_root,
			StorageProof::empty(),
			bh,
			1,
			0,
			&ALICE.encode(),
		),
		Err(StateChallengeError::TrieError),
	);
}

#[test]
#[allow(deprecated)]
fn verified_fraud_challenge_cache_serves_matching_call_and_rejects_mismatched_key() {
	let bond = min_bond();
	let ed = existential_deposit();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2), (TREASURY, ed)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);

		let (s, b_alice, _) = Validator::challenge_blocks_for(&ALICE).unwrap();
		let (_, b_bob, _) = Validator::challenge_blocks_for(&BOB).unwrap();
		let (header_a, expected_a, proof_a) = build_header_and_state_proof(b_alice, s, 0, ALICE);
		let (header_b, expected_b, proof_b) = build_header_and_state_proof(b_bob, s, 0, BOB);
		let mut bogus_a = expected_a;
		bogus_a.as_bytes_mut()[0] ^= 0xFF;

		let submit_pair = |who: AccountId, blk: u64, hash: H256, digest: H256| {
			if System::block_number() <= blk {
				run_to_block(blk + 1);
			}
			frame_system::BlockHash::<Test>::insert(blk, hash);
			assert_ok!(Validator::submit_state_proof(
				RuntimeOrigin::none(),
				StateProofInput {
					session_index: s,
					slot: 0,
					challenge_block: blk,
					block_hash: hash,
					digest,
				},
				sign_state_proof(who, s, 0, blk as u32, hash, digest),
				grandpa_id(who),
			));
		};
		if b_alice <= b_bob {
			submit_pair(ALICE, b_alice, header_a.hash(), bogus_a);
			submit_pair(BOB, b_bob, header_b.hash(), expected_b);
		} else {
			submit_pair(BOB, b_bob, header_b.hash(), expected_b);
			submit_pair(ALICE, b_alice, header_a.hash(), bogus_a);
		}

		let valid_unsigned = crate::Call::challenge_state_proof_unsigned {
			session_index: s,
			slot: 0,
			offender: ALICE,
			header: header_a.clone(),
			proof_nodes: proof_a,
		};
		assert_ok!(Validator::pre_dispatch(&valid_unsigned));
		assert!(crate::VerifiedFraudChallengeCache::<Test>::exists());

		let empty_nodes: crate::ProofNodesOf<Test> = BoundedVec::default();
		assert_noop!(
			Validator::challenge_state_proof_unsigned(
				RuntimeOrigin::none(),
				s,
				0,
				ALICE,
				header_a.clone(),
				empty_nodes.clone(),
			),
			Error::<Test>::InvalidStateProof
		);
		assert_eq!(ValidatorBonds::<Test>::get(ALICE).unwrap().status, ValidatorStatus::Active);
		assert!(!StateProofs::<Test>::get(s, (0, ALICE)).unwrap().challenged);

		assert_noop!(
			Validator::challenge_state_proof_unsigned(
				RuntimeOrigin::none(),
				s,
				0,
				BOB,
				header_b,
				proof_b,
			),
			Error::<Test>::StateProofValid
		);
		assert_eq!(ValidatorBonds::<Test>::get(BOB).unwrap().status, ValidatorStatus::Active);
		assert!(!StateProofs::<Test>::get(s, (0, BOB)).unwrap().challenged);

		let record_a = StateProofs::<Test>::get(s, (0, ALICE)).unwrap();
		// The borrowed challenge must preserve the original tuple's cache key.
		let empty_key = H256::from(blake2_256(
			&(s, 0u8, &ALICE, &header_a, &empty_nodes).encode(),
		));
		crate::VerifiedFraudChallengeCache::<Test>::put((empty_key, record_a, expected_a));

		let treasury_before = Balances::free_balance(TREASURY);
		System::reset_events();
		let post_info = Validator::challenge_state_proof_unsigned(
			RuntimeOrigin::none(),
			s,
			0,
			ALICE,
			header_a,
			empty_nodes,
		)
		.expect("matching cache key bypasses trie proof re-verification");
		assert_eq!(post_info.pays_fee, frame_support::dispatch::Pays::No);
		assert!(!crate::VerifiedFraudChallengeCache::<Test>::exists());
		assert_eq!(Balances::free_balance(TREASURY), treasury_before + bond);
		assert_eq!(ValidatorBonds::<Test>::get(ALICE).unwrap().status, ValidatorStatus::Kicked);
		assert!(StateProofs::<Test>::get(s, (0, ALICE)).unwrap().challenged);
		System::assert_has_event(
			Event::StateProofFraudSlashed {
				who: ALICE,
				session_index: s,
				slot: 0,
				challenge_block: b_alice,
				submitted: bogus_a,
				expected: expected_a,
			}
			.into(),
		);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn state_proof_status_tracks_missing_submitted_and_challenged_states() {
	let bond = min_bond();
	let ed = existential_deposit();
	new_test_ext(vec![(ALICE, bond * 2), (BOB, bond * 2), (TREASURY, ed)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		assert_ok!(Validator::lock(RuntimeOrigin::signed(BOB), bond));
		seat_initial_validators(&[ALICE, BOB]);

		let (s, b0, _) = Validator::challenge_blocks_for(&ALICE).unwrap();
		assert_eq!(Validator::state_proof_status(s, 0, &ALICE), None);
		assert_eq!(Validator::state_proof_status(s, 1, &ALICE), None);

		let (header, expected, nodes) = build_header_and_state_proof(b0, s, 0, ALICE);
		let mut forged = expected;
		forged.as_bytes_mut()[0] ^= 0xFF;
		run_to_block(b0 + 1);
		frame_system::BlockHash::<Test>::insert(b0, header.hash());
		assert_ok!(Validator::submit_state_proof(
			RuntimeOrigin::none(),
			StateProofInput {
				session_index: s,
				slot: 0,
				challenge_block: b0,
				block_hash: header.hash(),
				digest: forged,
			},
			sign_state_proof(ALICE, s, 0, b0 as u32, header.hash(), forged),
			grandpa_id(ALICE),
		));
		assert_eq!(Validator::state_proof_status(s, 0, &ALICE), Some(false));
		assert_eq!(Validator::state_proof_status(s, 1, &ALICE), None);

		assert_ok!(Validator::challenge_state_proof(
			RuntimeOrigin::signed(BOB),
			s,
			0,
			ALICE,
			header,
			nodes,
		));
		assert_eq!(Validator::state_proof_status(s, 0, &ALICE), Some(true));
		assert_eq!(Validator::state_proof_status(s, 1, &ALICE), None);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
#[allow(deprecated)]
fn submit_state_proof_rejects_invalid_slot_session_and_block_hash() {
	let bond = min_bond();
	let period = session_period();
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);
		let mut queued = vec![ALICE];

		run_to_block(period);
		anchor_commit(&[ALICE], period - 1, 1);
		rotate_session(0, &mut queued);

		let (s1, b0, _) = Validator::challenge_blocks_for(&ALICE).unwrap();
		assert_eq!(s1, 1);
		run_to_block(b0 + 1);
		let bh = block_hash_for(b0);
		let digest = H256::repeat_byte(0x41);

		let bad_slot = crate::CHALLENGES_PER_SESSION;
		assert_noop!(
			Validator::submit_state_proof(
				RuntimeOrigin::none(),
				StateProofInput {
					session_index: s1,
					slot: bad_slot,
					challenge_block: b0,
					block_hash: bh,
					digest,
				},
				sign_state_proof(ALICE, s1, bad_slot, b0 as u32, bh, digest),
				grandpa_id(ALICE),
			),
			Error::<Test>::InvalidStateChallenge
		);
		assert!(!StateProofs::<Test>::contains_key(s1, (bad_slot, ALICE)));

		let zero_hash_call = build_state_proof_call(ALICE, s1, 0, b0, H256::zero(), digest);
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::External, &zero_hash_call),
			Err(TransactionValidityError::Invalid(InvalidTransaction::Custom(1))),
		);
		let crate::Call::submit_state_proof {
			proof: zero_proof,
			signature: zero_sig,
			id: zero_id,
		} = zero_hash_call
		else {
			unreachable!();
		};
		assert_noop!(
			Validator::submit_state_proof(RuntimeOrigin::none(), zero_proof, zero_sig, zero_id),
			Error::<Test>::UnknownBlockHash
		);
		assert!(!StateProofs::<Test>::contains_key(s1, (0, ALICE)));

		let non_canonical = H256::repeat_byte(0xEE);
		assert_ne!(non_canonical, bh);
		assert_noop!(
			Validator::submit_state_proof(
				RuntimeOrigin::none(),
				StateProofInput {
					session_index: s1,
					slot: 0,
					challenge_block: b0,
					block_hash: non_canonical,
					digest,
				},
				sign_state_proof(ALICE, s1, 0, b0 as u32, non_canonical, digest),
				grandpa_id(ALICE),
			),
			Error::<Test>::UnknownBlockHash
		);
		assert!(!StateProofs::<Test>::contains_key(s1, (0, ALICE)));

		for wrong_session in [s1 - 1, s1 + 1] {
			assert_noop!(
				Validator::submit_state_proof(
					RuntimeOrigin::none(),
					StateProofInput {
						session_index: wrong_session,
						slot: 0,
						challenge_block: b0,
						block_hash: bh,
						digest,
					},
					sign_state_proof(ALICE, wrong_session, 0, b0 as u32, bh, digest),
					grandpa_id(ALICE),
				),
				Error::<Test>::InvalidStateChallenge
			);
			assert!(!StateProofs::<Test>::contains_key(wrong_session, (0, ALICE)));
		}

		let far_future_call = build_state_proof_call(ALICE, s1 + 2, 0, b0, bh, digest);
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::External, &far_future_call),
			Err(TransactionValidityError::Invalid(InvalidTransaction::Custom(1))),
		);

		assert_ok!(Validator::submit_state_proof(
			RuntimeOrigin::none(),
			StateProofInput {
				session_index: s1,
				slot: 0,
				challenge_block: b0,
				block_hash: bh,
				digest,
			},
			sign_state_proof(ALICE, s1, 0, b0 as u32, bh, digest),
			grandpa_id(ALICE),
		));
		assert_eq!(Validator::state_proof_status(s1, 0, &ALICE), Some(false));
		assert_ok!(Validator::do_try_state());
	});
}

fn with_pool_session(test: impl FnOnce(u32, u64, u64, u64)) {
	let bond = min_bond();
	let period = session_period();
	let lag = u64::from(MAX_FORK_HASH_LAG_BLOCKS);
	new_test_ext(vec![(ALICE, bond * 2)]).execute_with(|| {
		assert_ok!(Validator::lock(RuntimeOrigin::signed(ALICE), bond));
		seat_initial_validators(&[ALICE]);
		let mut queued = vec![ALICE];

		run_to_block(period);
		anchor_commit(&[ALICE], period - 1, 1);
		rotate_session(0, &mut queued);

		let (s1, canonical_b0, _) = Validator::challenge_blocks_for(&ALICE).unwrap();
		let start = period;
		test(s1, start, canonical_b0, lag);
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
#[allow(deprecated)]
fn pool_state_proofs_start_at_the_first_challenge_height_and_respect_future_lag() {
	with_pool_session(|s1, start, canonical_b0, lag| {
		let lower_slot = if canonical_b0 == start + 2 { 1u8 } else { 0u8 };
		run_to_block(start + 2);
		let now = System::block_number();

		let below_start_call = build_state_proof_call(
			ALICE,
			s1,
			lower_slot,
			start + 1,
			H256::repeat_byte(0x11),
			H256::repeat_byte(0x12),
		);
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::External, &below_start_call),
			Err(TransactionValidityError::Invalid(
				InvalidTransaction::Custom(1)
			)),
		);

		let at_start_plus_2 = build_state_proof_call(
			ALICE,
			s1,
			lower_slot,
			start + 2,
			H256::repeat_byte(0x13),
			H256::repeat_byte(0x14),
		);
		let valid_lower =
			Validator::validate_unsigned(TransactionSource::External, &at_start_plus_2).unwrap();
		assert_eq!(valid_lower.priority, unsigned_priority() + 5);

		assert_ne!(canonical_b0, now + lag);
		assert_ne!(canonical_b0, now + lag + 1);
		let at_future_lag = build_state_proof_call(
			ALICE,
			s1,
			0,
			now + lag,
			H256::repeat_byte(0x15),
			H256::repeat_byte(0x16),
		);
		let valid_lag =
			Validator::validate_unsigned(TransactionSource::External, &at_future_lag).unwrap();
		assert_eq!(valid_lag.priority, unsigned_priority() + 5);

		let past_future_lag = build_state_proof_call(
			ALICE,
			s1,
			0,
			now + lag + 1,
			H256::repeat_byte(0x17),
			H256::repeat_byte(0x18),
		);
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::External, &past_future_lag),
			Err(TransactionValidityError::Invalid(
				InvalidTransaction::Custom(1)
			)),
		);
	});
}

#[test]
#[allow(deprecated)]
fn pool_state_proofs_switch_windows_at_the_next_session_boundary() {
	let period = session_period();
	with_pool_session(|s1, start, canonical_b0, _| {
		run_to_block(start + period - 1);
		assert_ne!(canonical_b0, start + period - 1);
		assert_ne!(canonical_b0, start + period);
		let at_session_last = build_state_proof_call(
			ALICE,
			s1,
			0,
			start + period - 1,
			H256::repeat_byte(0x19),
			H256::repeat_byte(0x1A),
		);
		let valid_last =
			Validator::validate_unsigned(TransactionSource::External, &at_session_last).unwrap();
		assert_eq!(valid_last.priority, unsigned_priority() + 5);

		let at_session_end = build_state_proof_call(
			ALICE,
			s1,
			0,
			start + period,
			H256::repeat_byte(0x1B),
			H256::repeat_byte(0x1C),
		);
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::External, &at_session_end),
			Err(TransactionValidityError::Invalid(
				InvalidTransaction::Custom(1)
			)),
		);

		let next_start = start + period;
		let next_below = build_state_proof_call(
			ALICE,
			s1 + 1,
			0,
			next_start + 1,
			H256::repeat_byte(0x21),
			H256::repeat_byte(0x22),
		);
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::External, &next_below),
			Err(TransactionValidityError::Invalid(
				InvalidTransaction::Custom(1)
			)),
		);

		let next_lower = build_state_proof_call(
			ALICE,
			s1 + 1,
			0,
			next_start + 2,
			H256::repeat_byte(0x23),
			H256::repeat_byte(0x24),
		);
		let valid_next_lower =
			Validator::validate_unsigned(TransactionSource::External, &next_lower).unwrap();
		assert_eq!(valid_next_lower.priority, unsigned_priority() + 5);
	});
}

#[test]
#[allow(deprecated)]
fn next_session_pool_proofs_stop_at_the_future_lag_limit() {
	with_pool_session(|s1, start, _, lag| {
		run_to_block(start + session_period() - 1);
		let now_end = System::block_number();
		let next_at_lag = build_state_proof_call(
			ALICE,
			s1 + 1,
			0,
			now_end + lag,
			H256::repeat_byte(0x25),
			H256::repeat_byte(0x26),
		);
		let valid_next_lag =
			Validator::validate_unsigned(TransactionSource::External, &next_at_lag).unwrap();
		assert_eq!(valid_next_lag.priority, unsigned_priority() + 5);

		let next_past_lag = build_state_proof_call(
			ALICE,
			s1 + 1,
			0,
			now_end + lag + 1,
			H256::repeat_byte(0x27),
			H256::repeat_byte(0x28),
		);
		assert_eq!(
			Validator::validate_unsigned(TransactionSource::External, &next_past_lag),
			Err(TransactionValidityError::Invalid(
				InvalidTransaction::Custom(1)
			)),
		);
	});
}

fn reference_walk_trie(
	db: &dyn hash_db::HashDBRef<BlakeTwo256, sp_trie::DBValue>,
	root: H256,
	block_hash: H256,
	session_index: u32,
	slot: u8,
	validator_encoded: &[u8],
) -> H256 {
	use sp_trie::{LayoutV1, TrieLayout};
	use trie_db::{
		node::{Node, NodeHandle, Value},
		NibbleVec, NodeCodec,
	};

	let mut acc = H256::from(blake2_256(
		&(
			crate::STATE_CHALLENGE_DOMAIN,
			block_hash,
			session_index,
			slot,
			validator_encoded,
		)
			.encode(),
	));
	for _ in 0..crate::STATE_CHALLENGE_STEPS {
		let mut rng = acc;
		let mut path = NibbleVec::new();
		let mut data = db.get(&root, path.as_prefix()).expect("root exists");
		loop {
			let plan = <LayoutV1<BlakeTwo256> as TrieLayout>::Codec::decode_plan(&data).unwrap();
			let next = match plan.build(&data) {
				Node::Leaf(partial, value) => {
					path.append_partial(partial.right());
					let vh = match value {
						Value::Inline(b) => H256::from(blake2_256(b)),
						Value::Node(h) => H256::from_slice(h),
					};
					acc = H256::from(blake2_256(&(acc, path.inner(), path.len() as u32, vh).encode()));
					None
				},
				Node::NibbledBranch(partial, children, maybe_value) => {
					path.append_partial(partial.right());
					let present: Vec<(u8, NodeHandle<'_>)> = children
						.into_iter()
						.enumerate()
						.filter_map(|(i, c)| c.map(|h| (i as u8, h)))
						.collect();
					let choices = present.len() + usize::from(maybe_value.is_some());
					let draw = u32::from_le_bytes([rng[0], rng[1], rng[2], rng[3]]) as usize;
					rng = H256::from(blake2_256(rng.as_bytes()));
					let choice = draw % choices;
					if choice == present.len() {
						let vh = match maybe_value.unwrap() {
							Value::Inline(b) => H256::from(blake2_256(b)),
							Value::Node(h) => H256::from_slice(h),
						};
						acc = H256::from(blake2_256(
							&(acc, path.inner(), path.len() as u32, vh).encode(),
						));
						None
					} else {
						let (nibble, handle) = present[choice];
						path.push(nibble);
						Some(match handle {
							NodeHandle::Hash(h) => {
								db.get(&H256::from_slice(h), path.as_prefix()).expect("child exists")
							},
							NodeHandle::Inline(b) => b.to_vec(),
						})
					}
				},
				other => panic!("unexpected node: {other:?}"),
			};
			match next {
				Some(bytes) => data = bytes,
				None => break,
			}
		}
	}
	acc
}

#[test]
fn state_challenge_key_length_boundary_accepts_512_bytes_and_rejects_513_bytes() {
	use hash_db::{HashDB, EMPTY_PREFIX};
	use sp_trie::{LayoutV1, MemoryDB, StorageProof, TrieLayout};
	use trie_db::{node::Value, NodeCodec};

	type Codec = <LayoutV1<BlakeTwo256> as TrieLayout>::Codec;
	let bh = block_hash_for(11);
	let who = ALICE.encode();

	let exact_key = vec![0x5A; crate::MAX_TRIE_WALK_KEY_BYTES];
	let exact_leaf = Codec::leaf_node(exact_key.iter().copied(), exact_key.len() * 2, Value::Inline(&[7; 32]));
	let mut exact_db = MemoryDB::<BlakeTwo256>::default();
	let exact_root = exact_db.insert(EMPTY_PREFIX, &exact_leaf);
	let (digest, raw_nodes) =
		crate::compute_state_challenge_digest_with_proof(&exact_db, exact_root, bh, 1, 0, &who)
			.expect("512-byte key path must succeed");
	let verified = crate::verify_state_challenge_proof(
		exact_root,
		StorageProof::new(raw_nodes),
		bh,
		1,
		0,
		&who,
	)
	.expect("512-byte proof must verify");
	assert_eq!(digest, verified);
	assert_eq!(digest, reference_walk_trie(&exact_db, exact_root, bh, 1, 0, &who));

	let over_key = vec![0x5A; crate::MAX_TRIE_WALK_KEY_BYTES + 1];
	let over_leaf = Codec::leaf_node(over_key.iter().copied(), over_key.len() * 2, Value::Inline(&[7; 32]));
	let mut over_db = MemoryDB::<BlakeTwo256>::default();
	let over_root = over_db.insert(EMPTY_PREFIX, &over_leaf);
	assert_eq!(
		crate::compute_state_challenge_digest_with_proof(&over_db, over_root, bh, 1, 0, &who),
		Err(StateChallengeError::TrieError),
	);
	assert_eq!(
		crate::verify_state_challenge_proof(over_root, StorageProof::new([over_leaf]), bh, 1, 0, &who),
		Err(StateChallengeError::TrieError),
	);
}

#[test]
fn state_challenge_branch_nibble_past_key_length_limit_is_rejected() {
	use hash_db::{HashDB, EMPTY_PREFIX};
	use sp_trie::{LayoutV1, MemoryDB, StorageProof, TrieLayout};
	use trie_db::{node::Value, ChildReference, NodeCodec};

	type Codec = <LayoutV1<BlakeTwo256> as TrieLayout>::Codec;
	let bh = block_hash_for(12);
	let who = ALICE.encode();
	let empty_leaf = Codec::leaf_node(core::iter::empty::<u8>(), 0, Value::Inline(&[9; 32]));

	// 1,023 partial nibbles + 1 branch nibble + 0 leaf nibbles = exact 1,024-nibble (512 B) limit.
	let mut fit_db = MemoryDB::<BlakeTwo256>::default();
	let fit_leaf_hash = fit_db.insert(EMPTY_PREFIX, &empty_leaf);
	let mut fit_partial = vec![0x3C; crate::MAX_TRIE_WALK_KEY_BYTES];
	fit_partial[0] = 0x0C;
	let fit_children = [Some(ChildReference::Hash(fit_leaf_hash)); 16];
	let fit_branch = Codec::branch_node_nibbled(
		fit_partial.iter().copied(),
		crate::MAX_TRIE_WALK_KEY_BYTES * 2 - 1,
		fit_children.iter(),
		None,
	);
	let fit_root = fit_db.insert(EMPTY_PREFIX, &fit_branch);
	let (digest, raw_nodes) =
		crate::compute_state_challenge_digest_with_proof(&fit_db, fit_root, bh, 2, 1, &who)
			.expect("1,024-nibble branch+leaf path must succeed");
	assert_eq!(
		crate::verify_state_challenge_proof(fit_root, StorageProof::new(raw_nodes), bh, 2, 1, &who)
			.unwrap(),
		digest,
	);

	// 1,024 partial nibbles + 1 branch nibble = 1,025 nibbles: rejected by branch-nibble guard.
	let mut over_db = MemoryDB::<BlakeTwo256>::default();
	let over_leaf_hash = over_db.insert(EMPTY_PREFIX, &empty_leaf);
	let over_partial = vec![0x3C; crate::MAX_TRIE_WALK_KEY_BYTES];
	let over_children = [Some(ChildReference::Hash(over_leaf_hash)); 16];
	let over_branch = Codec::branch_node_nibbled(
		over_partial.iter().copied(),
		crate::MAX_TRIE_WALK_KEY_BYTES * 2,
		over_children.iter(),
		None,
	);
	let over_root = over_db.insert(EMPTY_PREFIX, &over_branch);
	assert_eq!(
		crate::compute_state_challenge_digest_with_proof(&over_db, over_root, bh, 2, 1, &who),
		Err(StateChallengeError::TrieError),
	);
	assert_eq!(
		crate::verify_state_challenge_proof(
			over_root,
			StorageProof::new([over_branch, empty_leaf]),
			bh,
			2,
			1,
			&who,
		),
		Err(StateChallengeError::TrieError),
	);
}

#[test]
fn state_challenge_verifier_matches_reference_walker_with_inline_nodes_and_odd_nibbles() {
	use hash_db::{HashDB, EMPTY_PREFIX};
	use sp_trie::{LayoutV1, MemoryDB, StorageProof, TrieLayout};
	use trie_db::{node::Value, ChildReference, NodeCodec};

	type Codec = <LayoutV1<BlakeTwo256> as TrieLayout>::Codec;
	let bh = block_hash_for(13);
	let who = BOB.encode();
	let mut db = MemoryDB::<BlakeTwo256>::default();

	// External-value leaf under odd partial (3 nibbles).
	let ext_hash = blake2_256(&[0xEE; 128]);
	let ext_leaf = Codec::leaf_node([0x01, 0x23].into_iter(), 3, Value::Node(&ext_hash));
	let ext_leaf_hash = db.insert(EMPTY_PREFIX, &ext_leaf);

	let inline_ref = |bytes: &[u8]| -> ChildReference<H256> {
		let mut buf = [0u8; 32];
		buf[..bytes.len()].copy_from_slice(bytes);
		ChildReference::Inline(H256::from(buf), bytes.len())
	};

	// Inline leaf (< 32 bytes) under odd partial (1 nibble).
	let inline_leaf = Codec::leaf_node([0x0A].into_iter(), 1, Value::Inline(&[0x11, 0x22]));
	assert!(inline_leaf.len() < 32);

	// Inline nested branch holding an inline leaf and a hashed external-value leaf plus a branch value.
	let mut inner_children: [Option<ChildReference<H256>>; 16] = [None; 16];
	inner_children[2] = Some(inline_ref(&inline_leaf));
	inner_children[9] = Some(ChildReference::Hash(ext_leaf_hash));
	let mid_branch = Codec::branch_node_nibbled(
		[0x05].into_iter(),
		1,
		inner_children.iter(),
		Some(Value::Inline(&[0x33, 0x44, 0x55])),
	);
	let mid_branch_hash = db.insert(EMPTY_PREFIX, &mid_branch);

	// Second inline child (odd partial leaf) directly under root, which has even partial (2 nibbles).
	let direct_inline_leaf = Codec::leaf_node([0x0F].into_iter(), 1, Value::Inline(&[0x77]));
	assert!(direct_inline_leaf.len() < 32);

	let mut root_children: [Option<ChildReference<H256>>; 16] = [None; 16];
	root_children[0] = Some(inline_ref(&direct_inline_leaf));
	root_children[7] = Some(ChildReference::Hash(mid_branch_hash));
	let root_branch = Codec::branch_node_nibbled(
		[0xAB].into_iter(),
		2,
		root_children.iter(),
		Some(Value::Node(&ext_hash)),
	);
	let root = db.insert(EMPTY_PREFIX, &root_branch);

	let (digest, raw_nodes) =
		crate::compute_state_challenge_digest_with_proof(&db, root, bh, 3, 0, &who)
			.expect("mixed inline and odd-nibble trie must walk cleanly");
	let verified =
		crate::verify_state_challenge_proof(root, StorageProof::new(raw_nodes), bh, 3, 0, &who)
			.expect("proof must verify cleanly");
	let reference = reference_walk_trie(&db, root, bh, 3, 0, &who);
	assert_eq!(digest, reference);
	assert_eq!(verified, reference);
}

#[test]
fn state_challenge_proof_rejects_decodable_unused_and_missing_child_nodes() {
	use sp_trie::{LayoutV1, StorageProof, TrieLayout};
	use trie_db::{node::Value, NodeCodec};

	type Codec = <LayoutV1<BlakeTwo256> as TrieLayout>::Codec;
	let bh = block_hash_for(15);
	let (root, _, valid_nodes) = build_test_trie_and_proof(4, bh, 0, 0, ALICE);
	assert!(valid_nodes.len() >= 2, "need multi-node trie for missing-child check");

	// Valid decodable trie node that is never visited must be rejected after walk completion.
	let unused_leaf = Codec::leaf_node([0x99; 4].into_iter(), 8, Value::Inline(&[0x42; 16]));
	let mut with_unused: Vec<Vec<u8>> = valid_nodes.iter().map(|n| n.to_vec()).collect();
	with_unused.push(unused_leaf);
	assert_eq!(
		crate::verify_state_challenge_proof(
			root,
			StorageProof::new(with_unused),
			bh,
			0,
			0,
			&ALICE.encode(),
		),
		Err(StateChallengeError::TrieError),
	);

	// Missing interior child (keep root intact, drop a non-root node) must be rejected.
	let non_root_pos = valid_nodes
		.iter()
		.position(|n| H256::from(blake2_256(n)) != root)
		.expect("proof contains child node");
	let mut missing_child: Vec<Vec<u8>> = valid_nodes.iter().map(|n| n.to_vec()).collect();
	missing_child.remove(non_root_pos);
	assert_eq!(
		crate::verify_state_challenge_proof(
			root,
			StorageProof::new(missing_child),
			bh,
			0,
			0,
			&ALICE.encode(),
		),
		Err(StateChallengeError::TrieError),
	);
}

#[test]
fn canonical_layout_v1_trie_round_trips_through_state_challenge_verifier() {
	use sp_trie::{LayoutV1, MemoryDB, StorageProof, TrieDBMutBuilder, TrieMut};

	let mut db = MemoryDB::<BlakeTwo256>::default();
	let mut root = H256::zero();
	{
		let mut trie = TrieDBMutBuilder::<LayoutV1<BlakeTwo256>>::new(&mut db, &mut root).build();
		for i in 0..64u32 {
			let mut key = blake2_256(&("canonical-key", i).encode()).to_vec();
			if i % 3 == 0 {
				key.extend_from_slice(&[i as u8; 17]);
			} else if i % 5 == 0 {
				key.truncate(15);
			}
			let val = if i % 2 == 0 {
				vec![(i & 0xFF) as u8; 16]
			} else {
				vec![(i & 0xFF) as u8; 256]
			};
			trie.insert(&key, &val).unwrap();
		}
	}
	let bh = block_hash_for(14);
	let who = CHARLIE.encode();
	let (digest, raw_nodes) =
		crate::compute_state_challenge_digest_with_proof(&db, root, bh, 4, 1, &who)
			.expect("canonical LayoutV1 trie walk must succeed");
	assert!(!raw_nodes.is_empty());
	let verified =
		crate::verify_state_challenge_proof(root, StorageProof::new(raw_nodes), bh, 4, 1, &who)
			.expect("canonical LayoutV1 proof must verify");
	assert_eq!(digest, verified);
	assert_eq!(digest, reference_walk_trie(&db, root, bh, 4, 1, &who));
}
