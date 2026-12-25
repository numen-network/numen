use super::*;
use pallet_validator::state_challenge_payload;
use sp_consensus_grandpa::{localized_payload, Precommit, Prevote, PrimaryPropose};
use sp_core::{Pair, H256};
use sp_keystore::testing::MemoryKeystore;
use tokio::sync::mpsc::error::TryRecvError;

#[test]
fn decode_localized_vote_roundtrips_grandpa_messages_and_rejects_non_votes() {
	let pair = ed25519::Pair::from_seed(&[7u8; 32]);
	let id = AuthorityId::from(pair.public());
	let hash = H256::repeat_byte(0xAA);

	for msg in [
		Message::<Header>::Prevote(Prevote::<Header> {
			target_hash: hash,
			target_number: 42,
		}),
		Message::<Header>::Precommit(Precommit::<Header> {
			target_hash: hash,
			target_number: 43,
		}),
		Message::<Header>::PrimaryPropose(PrimaryPropose::<Header> {
			target_hash: hash,
			target_number: 44,
		}),
	] {
		let payload = localized_payload(9, 3, &msg);
		let sig = AuthoritySignature::from(pair.sign(&payload));
		let decoded = decode_localized_vote(&payload, id.clone(), sig.clone())
			.expect("localized GRANDPA payload decodes");
		assert_eq!(decoded.round, 9);
		assert_eq!(decoded.set_id, 3);
		assert_eq!(decoded.signed.id, id);
		assert_eq!(decoded.signed.signature, sig);
		assert_eq!(decoded.signed.message, msg);

		let mut with_trailing = payload.clone();
		with_trailing.push(0x00);
		assert!(decode_localized_vote(&with_trailing, id.clone(), sig.clone()).is_none());
		assert!(decode_localized_vote(&payload[..payload.len() - 1], id.clone(), sig).is_none());
	}

	let challenge = state_challenge_payload(1, 0, 42, hash, H256::repeat_byte(0xBB));
	let sig = AuthoritySignature::from(pair.sign(&challenge));
	assert!(decode_localized_vote(&challenge, id, sig).is_none());
}

#[test]
fn tap_keystore_captures_local_grandpa_votes_and_ignores_unrelated_signatures() {
	let mem = Arc::new(MemoryKeystore::new());
	let pub_key = mem
		.ed25519_generate_new(GRANDPA_KEY_TYPE, Some("//Alice"))
		.expect("generate gran key");
	let other_type = KeyTypeId(*b"test");
	let other_pub = mem
		.ed25519_generate_new(other_type, Some("//Bob"))
		.expect("generate unrelated key");
	let (tapped, mut rx) = TapKeystore::wrap(mem);

	let hash = H256::repeat_byte(0x11);
	let prevote = Message::<Header>::Prevote(Prevote::<Header> {
		target_hash: hash,
		target_number: 98,
	});
	let signed_pv = sp_consensus_grandpa::sign_message(
		tapped.clone(),
		prevote.clone(),
		AuthorityId::from(pub_key),
		12,
		2,
	)
	.expect("prevote signs");

	let captured_pv = rx.try_recv().expect("prevote mirrored immediately");
	assert_eq!(captured_pv.set_id, 2);
	assert_eq!(captured_pv.round, 12);
	assert_eq!(captured_pv.signed, signed_pv);

	let precommit = Message::<Header>::Precommit(Precommit::<Header> {
		target_hash: hash,
		target_number: 99,
	});
	let signed_pc = sp_consensus_grandpa::sign_message(
		tapped.clone(),
		precommit,
		AuthorityId::from(pub_key),
		12,
		2,
	)
	.expect("precommit signs");
	let captured_pc = rx.try_recv().expect("precommit mirrored immediately");
	assert_eq!(captured_pc.signed, signed_pc);

	let challenge = state_challenge_payload(2, 0, 99, hash, H256::repeat_byte(0x22));
	assert!(tapped
		.ed25519_sign(GRANDPA_KEY_TYPE, &pub_key, &challenge)
		.expect("challenge signs")
		.is_some());
	assert!(tapped
		.ed25519_sign(other_type, &other_pub, &localized_payload(13, 2, &prevote))
		.expect("unrelated key type signs")
		.is_some());
	let unknown_pub = ed25519::Pair::from_seed(&[99u8; 32]).public();
	assert!(tapped
		.ed25519_sign(GRANDPA_KEY_TYPE, &unknown_pub, &localized_payload(14, 2, &prevote))
		.expect("unknown key returns None")
		.is_none());
	assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
}

#[test]
fn tap_keystore_signing_stays_non_blocking_when_vote_channel_is_full_or_closed() {
	let mem = Arc::new(MemoryKeystore::new());
	let pub_key = mem
		.ed25519_generate_new(GRANDPA_KEY_TYPE, Some("//Alice"))
		.expect("generate gran key");
	let (tapped, mut rx) = TapKeystore::wrap(mem);
	let capacity = rx.max_capacity();
	let prevote = Message::<Header>::Prevote(Prevote::<Header> {
		target_hash: H256::repeat_byte(0x33),
		target_number: 50,
	});

	for round in 0..=(capacity as u64) {
		let payload = localized_payload(round, 1, &prevote);
		assert!(tapped
			.ed25519_sign(GRANDPA_KEY_TYPE, &pub_key, &payload)
			.expect("signing succeeds even when vote channel overflows")
			.is_some());
	}
	for expected_round in 0..(capacity as u64) {
		let vote = rx.try_recv().expect("buffered vote available");
		assert_eq!(vote.round, expected_round);
	}
	assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));

	drop(rx);
	let payload = localized_payload(capacity as u64 + 1, 1, &prevote);
	assert!(tapped
		.ed25519_sign(GRANDPA_KEY_TYPE, &pub_key, &payload)
		.expect("signing succeeds after vote receiver closes")
		.is_some());
}
