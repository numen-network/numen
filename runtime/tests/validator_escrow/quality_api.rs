use super::*;
use numen_runtime::apis::runtime_decl_for_validator_quality_api::ValidatorQualityApiV1;
use pallet_validator::{
	GrandpaVoteEligibility, GrandpaVoteInput, ProtocolLimits, StallPrevoteEligibility,
	StallPrevoteInput, STALL_PREVOTE_UPDATE_COOLDOWN,
};

#[test]
fn protocol_limits_match_runtime_report_bounds() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		assert_eq!(
			<Runtime as ValidatorQualityApiV1<numen_runtime::Block>>::protocol_limits(),
			ProtocolLimits {
				block_hash_count: <Runtime as frame_system::Config>::BlockHashCount::get(),
				max_votes_ancestries:
					<Runtime as pallet_validator::Config>::MaxVotesAncestries::get(),
				max_state_proof_nodes:
					<Runtime as pallet_validator::Config>::MaxStateProofNodes::get(),
				max_state_proof_node_size:
					<Runtime as pallet_validator::Config>::MaxStateProofNodeSize::get(),
			},
		);
	});
}

#[test]
fn finalized_vote_credit_is_visible_for_a_precommit_above_the_queried_block() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let id = GrandpaId::from(Ed25519Keyring::Alice.public());
		let h1 = produce_block_with_inherents(System::block_hash(0), None, None, vec![]).hash();
		let vote = GrandpaVoteInput {
			set_id: Grandpa::current_set_id(),
			round: 1,
			target_number: 1,
			target_hash: h1,
		};
		let classify = |vote| {
			<Runtime as ValidatorQualityApiV1<numen_runtime::Block>>::classify_grandpa_vote(
				vote,
				id.clone(),
			)
		};
		assert_eq!(System::block_number(), vote.target_number);
		assert_eq!(classify(vote), GrandpaVoteEligibility::Eligible);
		assert_eq!(
			classify(GrandpaVoteInput { target_number: vote.target_number + 1, ..vote }),
			GrandpaVoteEligibility::NotYet
		);

		let signed = sign_test_commit(vote.set_id, vote.round, 1, h1, &[Ed25519Keyring::Alice])
			.precommits
			.pop()
			.unwrap();
		let xt = sp_runtime::generic::UncheckedExtrinsic::new_bare(RuntimeCall::Validator(
			pallet_validator::Call::submit_grandpa_vote {
				vote,
				signature: signed.signature,
				id: signed.id,
			},
		))
		.into();
		produce_block_with_inherents(h1, None, None, vec![xt]);
		assert_eq!(System::block_number(), vote.target_number + 1);
		assert!(pallet_validator::VotedThisSession::<Runtime>::contains_key(
			Sr25519Keyring::Alice.to_account_id()
		));
		let newer = GrandpaVoteInput {
			target_number: System::block_number() + 1,
			target_hash: H256::repeat_byte(4),
			round: 2,
			..vote
		};
		assert_storage_noop!({
			assert_eq!(
				classify(newer),
				GrandpaVoteEligibility::AlreadyVoted {
					session_index: Session::current_index(),
				}
			);
		});
		#[cfg(feature = "try-runtime")]
		assert_ok!(Validator::do_try_state());
	});
}

#[test]
fn stall_prevote_api_predicts_child_inclusion_and_cooldown_without_writes() {
	preset_ext(DEV_RUNTIME_PRESET).execute_with(|| {
		let id = GrandpaId::from(Ed25519Keyring::Alice.public());
		let mut parent = System::block_hash(0);
		for _ in 0..session_period() {
			parent = produce_block_with_inherents(parent, None, None, vec![]).hash();
		}
		let prevote = StallPrevoteInput {
			session_index: Session::current_index(),
			set_id: Grandpa::current_set_id(),
			round: 1,
			target_number: System::block_number(),
			target_hash: parent,
		};
		let classify = |hash, vote| {
			<Runtime as ValidatorQualityApiV1<numen_runtime::Block>>::classify_stall_prevote(
				hash,
				vote,
				id.clone(),
			)
		};
		assert_eq!(classify(parent, prevote), StallPrevoteEligibility::Eligible);
		let payload = localized_payload(
			prevote.round,
			prevote.set_id,
			&Message::<Header>::Prevote(Prevote::<Header> {
				target_hash: parent,
				target_number: prevote.target_number,
			}),
		);
		let xt = sp_runtime::generic::UncheckedExtrinsic::new_bare(RuntimeCall::Validator(
			pallet_validator::Call::submit_stall_prevote {
				prevote,
				signature: GrandpaSig::from(Ed25519Keyring::Alice.pair().sign(&payload)),
				id: id.clone(),
			},
		))
		.into();
		let child = produce_block_with_inherents(parent, None, None, vec![xt]).hash();
		assert_storage_noop!({
			assert_eq!(classify(child, prevote), StallPrevoteEligibility::NotNewer);
			let newer = StallPrevoteInput {
				round: 2,
				..prevote
			};
			assert_eq!(
				classify(child, newer),
				StallPrevoteEligibility::InCooldown {
					remaining: STALL_PREVOTE_UPDATE_COOLDOWN - 1,
				}
			);
		});
	});
}
