//! Pass-through `Keystore` wrapper mirroring locally signed GRANDPA round votes.

use codec::DecodeAll;
use numen_runtime::opaque::Header;
use sp_consensus_grandpa::{
	AuthorityId, AuthoritySignature, Message, SetId, SignedMessage,
	KEY_TYPE as GRANDPA_KEY_TYPE,
};
use sp_core::{crypto::KeyTypeId, ecdsa, ed25519, sr25519};
use sp_keystore::{Error as KeystoreError, Keystore, KeystorePtr};
use std::sync::Arc;
use tokio::sync::mpsc;

const LOG_TARGET: &str = "grandpa-reporter";
const VOTE_CHANNEL_CAPACITY: usize = 512;

/// Locally signed GRANDPA round vote captured at signing time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalGrandpaVote {
	/// GRANDPA authority set ID encoded in the localized payload.
	pub set_id: SetId,
	/// GRANDPA round number encoded in the localized payload.
	pub round: u64,
	/// Decoded signed GRANDPA round message.
	pub signed: SignedMessage<Header>,
}

/// Decode a `sp_consensus_grandpa::localized_payload` buffer into a [`LocalGrandpaVote`].
pub fn decode_localized_vote(
	payload: &[u8],
	id: AuthorityId,
	signature: AuthoritySignature,
) -> Option<LocalGrandpaVote> {
	let (message, round, set_id) =
		<(Message<Header>, u64, SetId)>::decode_all(&mut &payload[..]).ok()?;
	Some(LocalGrandpaVote {
		set_id,
		round,
		signed: SignedMessage::<Header> { message, signature, id },
	})
}

/// Pass-through `Keystore` wrapper passed exclusively to the GRANDPA voter so
/// every locally signed vote is mirrored immediately regardless of peer topology.
pub struct TapKeystore {
	inner: KeystorePtr,
	tx: mpsc::Sender<LocalGrandpaVote>,
}

impl TapKeystore {
	/// Wrap `inner` and return the wrapped keystore together with the local vote stream.
	pub fn wrap(inner: KeystorePtr) -> (KeystorePtr, mpsc::Receiver<LocalGrandpaVote>) {
		let (tx, rx) = mpsc::channel(VOTE_CHANNEL_CAPACITY);
		(Arc::new(Self { inner, tx }), rx)
	}
}

impl Keystore for TapKeystore {
	fn sr25519_public_keys(&self, key_type: KeyTypeId) -> Vec<sr25519::Public> {
		self.inner.sr25519_public_keys(key_type)
	}

	fn sr25519_generate_new(
		&self,
		key_type: KeyTypeId,
		seed: Option<&str>,
	) -> Result<sr25519::Public, KeystoreError> {
		self.inner.sr25519_generate_new(key_type, seed)
	}

	fn sr25519_sign(
		&self,
		key_type: KeyTypeId,
		public: &sr25519::Public,
		msg: &[u8],
	) -> Result<Option<sr25519::Signature>, KeystoreError> {
		self.inner.sr25519_sign(key_type, public, msg)
	}

	fn sr25519_vrf_sign(
		&self,
		key_type: KeyTypeId,
		public: &sr25519::Public,
		data: &sr25519::vrf::VrfSignData,
	) -> Result<Option<sr25519::vrf::VrfSignature>, KeystoreError> {
		self.inner.sr25519_vrf_sign(key_type, public, data)
	}

	fn sr25519_vrf_pre_output(
		&self,
		key_type: KeyTypeId,
		public: &sr25519::Public,
		input: &sr25519::vrf::VrfInput,
	) -> Result<Option<sr25519::vrf::VrfPreOutput>, KeystoreError> {
		self.inner.sr25519_vrf_pre_output(key_type, public, input)
	}

	fn ed25519_public_keys(&self, key_type: KeyTypeId) -> Vec<ed25519::Public> {
		self.inner.ed25519_public_keys(key_type)
	}

	fn ed25519_generate_new(
		&self,
		key_type: KeyTypeId,
		seed: Option<&str>,
	) -> Result<ed25519::Public, KeystoreError> {
		self.inner.ed25519_generate_new(key_type, seed)
	}

	fn ed25519_sign(
		&self,
		key_type: KeyTypeId,
		public: &ed25519::Public,
		msg: &[u8],
	) -> Result<Option<ed25519::Signature>, KeystoreError> {
		let res = self.inner.ed25519_sign(key_type, public, msg)?;
		if key_type == GRANDPA_KEY_TYPE
			&& let Some(sig) = res
			&& let Some(vote) =
				decode_localized_vote(msg, AuthorityId::from(*public), AuthoritySignature::from(sig))
			&& let Err(err) = self.tx.try_send(vote)
		{
			log::warn!(target: LOG_TARGET, "dropped locally signed GRANDPA vote event {}", err);
		}
		Ok(res)
	}

	fn ecdsa_public_keys(&self, key_type: KeyTypeId) -> Vec<ecdsa::Public> {
		self.inner.ecdsa_public_keys(key_type)
	}

	fn ecdsa_generate_new(
		&self,
		key_type: KeyTypeId,
		seed: Option<&str>,
	) -> Result<ecdsa::Public, KeystoreError> {
		self.inner.ecdsa_generate_new(key_type, seed)
	}

	fn ecdsa_sign(
		&self,
		key_type: KeyTypeId,
		public: &ecdsa::Public,
		msg: &[u8],
	) -> Result<Option<ecdsa::Signature>, KeystoreError> {
		self.inner.ecdsa_sign(key_type, public, msg)
	}

	fn ecdsa_sign_prehashed(
		&self,
		key_type: KeyTypeId,
		public: &ecdsa::Public,
		msg: &[u8; 32],
	) -> Result<Option<ecdsa::Signature>, KeystoreError> {
		self.inner.ecdsa_sign_prehashed(key_type, public, msg)
	}

	fn insert(&self, key_type: KeyTypeId, suri: &str, public: &[u8]) -> Result<(), ()> {
		self.inner.insert(key_type, suri, public)
	}

	fn keys(&self, key_type: KeyTypeId) -> Result<Vec<Vec<u8>>, KeystoreError> {
		self.inner.keys(key_type)
	}

	fn has_keys(&self, public_keys: &[(Vec<u8>, KeyTypeId)]) -> bool {
		self.inner.has_keys(public_keys)
	}
}

#[cfg(test)]
#[path = "tests/tap_keystore.rs"]
mod tests;
