use super::*;
use codec::Encode;
use pallet_validator::GrandpaCommit;
use sp_consensus_grandpa::Commit;
use sp_inherents::InherentDataProvider as _;
use sp_keyring::Sr25519Keyring;

#[test]
fn inherent_priority_orders_urgent_commit_then_fraud_then_periodic_commit() {
	let pick = |commit, proof| {
		let result = select_inherent_payload(commit, || Evaluation::Complete(Arc::new(proof)));
		let Evaluation::Complete(payload) = result else { panic!("expected complete selection") };
		Arc::unwrap_or_clone(payload)
	};
	let urgent = pick(Some(anchor(9, true)), Some(fraud_proof()));
	assert!(matches!(urgent, Some(InherentPayload::AnchorCommit { round: 9, .. })));
	assert_eq!(pick(Some(anchor(9, false)), Some(fraud_proof())), Some(fraud_proof()));
	let periodic = pick(Some(anchor(9, false)), None);
	assert!(matches!(periodic, Some(InherentPayload::AnchorCommit { round: 9, .. })));
	assert_eq!(pick(None, Some(fraud_proof())), Some(fraud_proof()));
	assert_eq!(pick(None, None), None);
}

#[tokio::test]
async fn validator_inherent_data_provider_encodes_payload_and_decodes_inherent_errors() {
	let fraud = fraud_proof();
	let empty_idp = ValidatorInherentDataProvider(None);
	let empty_data = empty_idp.create_inherent_data().await.unwrap();
	assert_eq!(
		empty_data
			.get_data::<InherentPayload>(&INHERENT_IDENTIFIER)
			.unwrap(),
		None,
	);

	let fraud_idp = ValidatorInherentDataProvider(Some(fraud.clone()));
	let data = fraud_idp.create_inherent_data().await.unwrap();
	assert_eq!(
		data.get_data::<InherentPayload>(&INHERENT_IDENTIFIER).unwrap(),
		Some(fraud),
	);
	assert!(fraud_idp
		.try_handle_error(b"otherid0", &[])
		.await
		.is_none());

	let decoded_err = fraud_idp
		.try_handle_error(&INHERENT_IDENTIFIER, &InherentError::InvalidInherent.encode())
		.await
		.expect("matching identifier handles error")
		.expect_err("decoded inherent error must fail");
	assert!(decoded_err.to_string().contains("InvalidInherent"));

	let malformed_err = fraud_idp
		.try_handle_error(&INHERENT_IDENTIFIER, &[0xFF, 0xFF])
		.await
		.expect("matching identifier handles malformed error bytes")
		.expect_err("malformed inherent error bytes must fail");
	assert!(malformed_err
		.to_string()
		.contains("undecodable validator inherent error"));
}

fn anchor(round: u64, is_urgent: bool) -> PreparedCommitInherent {
	PreparedCommitInherent {
		set_id: 1,
		round,
		commit: GrandpaCommit(Commit::<Header> {
			target_hash: H256::repeat_byte(20),
			target_number: 20,
			precommits: vec![],
		}),
		votes_ancestries: vec![],
		is_urgent,
	}
}

fn fraud_proof() -> InherentPayload {
	ValidatorInherentPayload::ChallengeStateProof {
		session_index: 1, slot: 0, offender: Sr25519Keyring::Alice.to_account_id(),
		header: Header::new(1, H256::zero(), H256::zero(), H256::zero(), Default::default()),
		proof_nodes: vec![vec![1]],
	}
}

#[test]
fn an_update_during_scan_reselects_the_urgent_commit_without_holding_the_lock() {
	let state = Mutex::new(AuthoringState::default());
	let parent = H256::repeat_byte(21);
	let mut selections = 0;
	let provider = propose(&state, parent, || 1, || {
		selections += 1;
		let seq = state.try_lock().unwrap().staged_commits.seq();
		Ok((seq, 1, Evaluation::Complete((seq > 0).then(|| anchor(seq, true)))))
	}, || {
		std::thread::scope(|scope| {
			scope.spawn(|| state.try_lock().unwrap().staged_commits.stage_round(1));
		});
		Evaluation::Complete(Some(fraud_proof()))
	}).unwrap();
	assert_eq!(selections, 2);
	assert!(matches!(provider.0, Some(InherentPayload::AnchorCommit { round: 1, .. })));
	assert_eq!(*state.lock().unwrap().cached(parent, 1).unwrap(), provider.0);
}

#[test]
fn a_generation_change_cannot_replenish_an_exhausted_scan_budget() {
	let state = Mutex::new(AuthoringState::default());
	let parent = H256::repeat_byte(21);
	let mut scans = 0;
	let mut selections = 0;
	let provider = propose(&state, parent, || 1, || {
		selections += 1;
		let seq = state.try_lock().unwrap().staged_commits.seq();
		Ok((seq, 1, Evaluation::Complete((seq > 0).then(|| anchor(seq, false)))))
	}, || {
		scans += 1;
		state.try_lock().unwrap().staged_commits.stage_round(1);
		Evaluation::Incomplete(None)
	}).unwrap();
	assert_eq!((selections, scans), (2, 1));
	assert!(matches!(provider.0, Some(InherentPayload::AnchorCommit { round: 1, .. })));
	assert!(state.lock().unwrap().cached(parent, 1).is_none());
}

#[test]
fn a_second_update_returns_the_last_selection_without_publishing_it() {
	let state = Mutex::new(AuthoringState::default());
	let parent = H256::repeat_byte(21);
	let mut scans = 0;
	let provider = propose(&state, parent, || 1, || {
		let mut guard = state.try_lock().unwrap();
		let seq = guard.staged_commits.seq();
		guard.staged_commits.stage_round(seq + 1);
		Ok((seq, 1, Evaluation::Complete(None)))
	}, || {
		scans += 1;
		Evaluation::Complete(Some(fraud_proof()))
	}).unwrap();
	assert_eq!(provider.0, Some(fraud_proof()));
	assert_eq!(scans, 1);
	let guard = state.lock().unwrap();
	assert_eq!(guard.staged_commits.seq(), 2);
	assert!(guard.memoized.is_none());
}

#[test]
fn a_stable_urgent_commit_never_scans_for_fraud() {
	let state = Mutex::new(AuthoringState::default());
	let parent = H256::repeat_byte(21);
	let provider = propose(&state, parent, || 1,
		|| Ok((0, 1, Evaluation::Complete(Some(anchor(1, true))))),
		|| panic!("urgent anchor already occupies the inherent slot"),
	).unwrap();
	assert!(matches!(provider.0, Some(InherentPayload::AnchorCommit { round: 1, .. })));
}

#[test]
fn memoized_absence_is_scoped_to_the_parent_and_generation() {
	let state = Mutex::new(AuthoringState::default());
	let parent = H256::repeat_byte(21);
	propose(&state, parent, || 1,
		|| Ok((0, 1, Evaluation::Complete(None))),
		|| Evaluation::Complete(None),
	).unwrap();
	let mut guard = state.lock().unwrap();
	assert!(guard.cached(parent, 1).unwrap().is_none());
	assert!(guard.cached(H256::repeat_byte(22), 1).is_none());
	guard.staged_commits.stage_round(1);
	assert!(guard.cached(parent, 1).is_none());
}

#[test]
fn incomplete_commit_selection_prevents_caching_a_complete_scan() {
	let state = Mutex::new(AuthoringState::default());
	let parent = H256::repeat_byte(21);
	let proposal = propose(&state, parent, || 1,
		|| Ok((0, 1, Evaluation::Incomplete(None))),
		|| Evaluation::Complete(Some(fraud_proof())),
	).unwrap();
	assert_eq!(proposal.0, Some(fraud_proof()));
	assert!(state.lock().unwrap().cached(parent, 1).is_none());
}

#[test]
fn a_reselection_that_loses_urgency_runs_the_previously_skipped_scan() {
	let state = Mutex::new(AuthoringState::default());
	let parent = H256::repeat_byte(21);
	let mut scans = 0;
	let provider = propose(&state, parent, || 1, || {
		let mut guard = state.try_lock().unwrap();
		let seq = guard.staged_commits.seq();
		if seq == 0 {
			guard.staged_commits.stage_round(1);
		}
		Ok((seq, 1, Evaluation::Complete(Some(anchor(seq, seq == 0)))))
	}, || {
		scans += 1;
		Evaluation::Complete(Some(fraud_proof()))
	}).unwrap();
	assert_eq!(scans, 1);
	assert_eq!(provider.0, Some(fraud_proof()));
	assert_eq!(*state.lock().unwrap().cached(parent, 1).unwrap(), provider.0);
}

#[test]
fn a_local_handoff_reselects_the_new_set_even_without_a_collector_update() {
	use crate::validator::authority_history::AuthorityHistory;
	use sc_consensus_grandpa::AuthoritySetChanges;
	use std::cell::Cell;

	for stage_during_scan in [false, true] {
		let state = Mutex::new(AuthoringState::default());
		let parent = H256::repeat_byte(21);
		let local = Cell::new(0);
		let capture = || AuthorityHistory::from_changes(
			local.get(), &AuthoritySetChanges::from(Vec::new()),
		);
		let mut history = capture();
		let mut captures = Vec::new();
		let mut scans = 0;
		let provider = propose(&state, parent, || local.get(), || {
			let set_id = history.refresh(local.get(), capture);
			let guard = state.try_lock().unwrap();
			assert!(guard.memoized.is_none());
			let seq = guard.staged_commits.seq();
			captures.push((seq, set_id));
			let commit = anchor(1, false);
			let eligible = history.accepts(commit.set_id, commit.commit.0.target_number);
			Ok((seq, set_id, Evaluation::Complete(eligible.then_some(commit))))
		}, || {
			scans += 1;
			local.set(1);
			if stage_during_scan {
				state.try_lock().unwrap().staged_commits.stage_round(1);
			}
			Evaluation::Complete(None)
		}).unwrap();
		assert_eq!(captures, [(0, 0), (u64::from(stage_during_scan), 1)]);
		assert_eq!(scans, 1);
		assert!(matches!(provider.0, Some(InherentPayload::AnchorCommit { set_id: 1, .. })));
		let guard = state.lock().unwrap();
		assert_eq!(*guard.cached(parent, 1).unwrap(), provider.0);
		assert!(guard.cached(parent, 0).is_none());
		assert!(guard.cached(parent, 2).is_none());
	}
}
