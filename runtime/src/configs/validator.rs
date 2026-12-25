//! GRANDPA, session, equivocation, and validator escrow configuration.

#[cfg(feature = "runtime-benchmarks")]
use codec::Decode;
use frame_support::{
	parameter_types,
	traits::{ConstU128, ConstU32, ConstU64, Get},
	weights::Weight,
	PalletId,
};
use pallet_session::PeriodicSessions;
use sp_runtime::traits::{AccountIdConversion, ConvertInto};

use super::{governance, TreasuryAccount, ValidatorPotAccount};
use crate::{
	AccountId, Balance, Balances, BlockNumber, Grandpa, Hash, Runtime, RuntimeEvent, Session,
	SessionKeys, Timestamp, Treasury, Validator, DAYS, MINUTES, UNIT,
};

parameter_types! {
	/// Maximum number of blocks a GRANDPA equivocation report transaction is
	/// considered valid for inclusion before expiring from the pool.
	pub const GrandpaReportLongevity: u64 = 25;
	/// Retained `SetIdSession` entries covering the full 28-day unbonding
	/// window plus departing session-tail margin.
	pub const MaxGrandpaSetIdSessionEntries: u64 =
		(28 * DAYS / (10 * MINUTES)) as u64 + 4;
}

const _: () = assert!(
	MaxGrandpaSetIdSessionEntries::get()
		>= (ValidatorUnbondingDuration::get() / SessionPeriod::get()) as u64 + 4
);

/// Worst case weight schedule for `pallet_grandpa` extrinsics.
///
/// Prices equivocation reports at [`ValidatorMaxCount`] regardless of the
/// caller supplied `validator_count` field in [`sp_session::MembershipProof`],
/// budgets up to nine [`pallet_validator::GrandpaSetRecord`] lookups across an
/// open forced change window plus discarded sets, adds the full slash footprint,
/// and accounts for bounded historical trie proof verification.
pub struct GrandpaWeightInfo;

impl pallet_grandpa::WeightInfo for GrandpaWeightInfo {
	fn report_equivocation(_validator_count: u32, max_nominators_per_validator: u32) -> Weight {
		let base = <() as pallet_grandpa::WeightInfo>::report_equivocation(
			ValidatorMaxCount::get(),
			max_nominators_per_validator,
		);
		base.saturating_add(Validator::equivocation_report_weight())
	}

	fn note_stalled() -> Weight {
		<() as pallet_grandpa::WeightInfo>::note_stalled()
	}
}

impl pallet_grandpa::Config for Runtime {
	type RuntimeEvent = RuntimeEvent;
	type WeightInfo = GrandpaWeightInfo;
	type MaxAuthorities = ValidatorMaxCount;
	type MaxNominators = ConstU32<0>;
	type MaxSetIdSessionEntries = MaxGrandpaSetIdSessionEntries;
	type KeyOwnerProof = sp_session::MembershipProof;
	type EquivocationReportSystem = GrandpaSetEquivocationSystem;
}

/// Weighted GRANDPA session handler forwarding session lifecycle hooks into
/// `pallet-validator` for bond-weighted authority rotation and window pruning.
pub struct WeightedGrandpaSessionHandler;

impl sp_runtime::BoundToRuntimeAppPublic for WeightedGrandpaSessionHandler {
	type Public = sp_consensus_grandpa::AuthorityId;
}

impl frame_support::traits::OneSessionHandler<AccountId> for WeightedGrandpaSessionHandler {
	type Key = sp_consensus_grandpa::AuthorityId;

	fn on_genesis_session<'a, I>(validators: I)
	where
		I: 'a + Iterator<Item = (&'a AccountId, Self::Key)>,
	{
		Validator::on_genesis_grandpa_session(validators);
	}

	fn on_new_session<'a, I>(changed: bool, validators: I, _queued_validators: I)
	where
		I: 'a + Iterator<Item = (&'a AccountId, Self::Key)>,
	{
		Validator::on_new_grandpa_session(changed, validators);
	}

	fn on_disabled(i: u32) {
		<Grandpa as frame_support::traits::OneSessionHandler<AccountId>>::on_disabled(i);
	}
}

/// `pallet-session/historical` configuration.
///
/// Full identification is unit because this chain does not maintain exposures
/// or nominator stakes. The historical trie is required to validate GRANDPA
/// equivocation key-ownership proofs against the session in which the offence
/// occurred.
impl pallet_session::historical::Config for Runtime {
	type RuntimeEvent = RuntimeEvent;
	type FullIdentification = ();
	type FullIdentificationOf = UnitIdentification;
}

impl pallet_session::Config for Runtime {
	type RuntimeEvent = RuntimeEvent;
	type ValidatorId = AccountId;
	type ValidatorIdOf = ConvertInto;
	type ShouldEndSession = PeriodicSessions<SessionPeriod, SessionOffset>;
	type NextSessionRotation = PeriodicSessions<SessionPeriod, SessionOffset>;
	type SessionManager = Validator;
	type SessionHandler = <SessionKeys as sp_runtime::traits::OpaqueKeys>::KeyTypeIdProviders;
	type Keys = SessionKeys;
	type DisablingStrategy = ();
	type WeightInfo = pallet_session::weights::SubstrateWeight<Runtime>;
	type Currency = Balances;
	type KeyDeposit = ConstU128<0>;
}

parameter_types! {
	pub const ValidatorBondPalletId: PalletId = PalletId(*b"py/vlbnd");
	pub ValidatorBondEscrowAccount: AccountId =
		ValidatorBondPalletId::get().into_account_truncating();
	pub const ValidatorUnsignedPriority: sp_runtime::transaction_validity::TransactionPriority =
		sp_runtime::transaction_validity::TransactionPriority::MAX / 2;
}

#[cfg(not(feature = "zombienet-runtime"))]
parameter_types! {
	pub const SessionPeriod: BlockNumber = 10 * MINUTES;
	pub const SessionOffset: BlockNumber = 0;
	pub const ValidatorMinBond: Balance = 200_000 * UNIT;
	pub const ValidatorUnbondingDuration: BlockNumber = 28 * DAYS;
	pub const ValidatorMaxCount: u32 = 1_000;
	pub const ValidatorCommitAnchorInterval: BlockNumber = 30;
	pub const ValidatorStateDisputeWindow: BlockNumber = 180;
	pub const ValidatorOfflineThreshold: u32 = 6;
	pub const ValidatorOfflineKickWindow: BlockNumber = DAYS;
	pub const ValidatorMinActiveForOfflineKick: u32 = 4;
	pub const ValidatorRejoinCooldownPeriod: BlockNumber = DAYS;
}

#[cfg(feature = "zombienet-runtime")]
parameter_types! {
	pub const SessionPeriod: BlockNumber = 5 * MINUTES;
	pub const SessionOffset: BlockNumber = 0;
	pub const ValidatorMinBond: Balance = UNIT;
	pub const ValidatorUnbondingDuration: BlockNumber = SessionPeriod::get();
	pub const ValidatorMaxCount: u32 = 4;
	pub const ValidatorCommitAnchorInterval: BlockNumber = 10;
	pub const ValidatorStateDisputeWindow: BlockNumber = 60;
	pub const ValidatorOfflineThreshold: u32 = 2;
	pub const ValidatorOfflineKickWindow: BlockNumber = SessionPeriod::get() * 6;
	pub const ValidatorMinActiveForOfflineKick: u32 = 2;
	pub const ValidatorRejoinCooldownPeriod: BlockNumber = SessionPeriod::get();
}

impl pallet_validator::Config for Runtime {
	type Currency = Balances;
	type SessionInterface = ValidatorSessionAdapter;
	type OnTreasuryDeposit = TreasuryDepositResync;
	type TimeProvider = Timestamp;
	type SessionPeriod = SessionPeriod;
	type SessionOffset = SessionOffset;
	type BondEscrow = ValidatorBondEscrowAccount;
	type RewardPot = ValidatorPotAccount;
	type TreasuryAccount = TreasuryAccount;
	type MinBond = ValidatorMinBond;
	type WeightUnit = ConstU128<UNIT>;
	type IdentityGate = governance::QualifiedIdentity;
	type UnbondingDuration = ValidatorUnbondingDuration;
	type MaxUnbondingPayoutsPerSession = ConstU32<50>;
	type MaxValidators = ValidatorMaxCount;
	type MaxVotesAncestries = ConstU32<64>;
	type CommitAnchorInterval = ValidatorCommitAnchorInterval;
	type StateChallengeDeadlineMs = ConstU64<60_000>;
	type StateChallengeMaxBlockDelay = ConstU32<3>;
	type StateDisputeWindow = ValidatorStateDisputeWindow;
	type MaxStateProofNodes = ConstU32<2_048>;
	type MaxStateProofNodeSize = ConstU32<2_048>;
	type OfflineThreshold = ValidatorOfflineThreshold;
	type OfflineKickWindow = ValidatorOfflineKickWindow;
	type MinActiveValidatorsForOfflineKick = ValidatorMinActiveForOfflineKick;
	type RejoinCooldownPeriod = ValidatorRejoinCooldownPeriod;
	type UnsignedPriority = ValidatorUnsignedPriority;
	type WeightInfo = pallet_validator::weights::SubstrateWeight<Runtime>;
	#[cfg(feature = "runtime-benchmarks")]
	type BenchmarkHelper = ValidatorBenchmarkHelper;
}

/// Adapter providing session membership and GRANDPA state to the validator pallet.
pub struct ValidatorSessionAdapter;

impl pallet_validator::SessionInterface<AccountId> for ValidatorSessionAdapter {
	fn next_grandpa_key(who: &AccountId) -> Option<sp_consensus_grandpa::AuthorityId> {
		pallet_session::NextKeys::<Runtime>::get(who).map(|keys| keys.grandpa)
	}

	fn keys_match_queued(validators: &[AccountId]) -> bool {
		let queued = pallet_session::QueuedKeys::<Runtime>::get();
		if queued.len() != validators.len() {
			return false;
		}
		queued.iter().zip(validators.iter()).all(|((q_who, q_keys), who)| {
			q_who == who && pallet_session::NextKeys::<Runtime>::get(who).as_ref() == Some(q_keys)
		})
	}

	fn validators() -> alloc::vec::Vec<AccountId> {
		pallet_session::Validators::<Runtime>::get()
	}

	fn queued_validators() -> alloc::vec::Vec<AccountId> {
		pallet_session::QueuedKeys::<Runtime>::get()
			.into_iter()
			.map(|(who, _)| who)
			.collect()
	}

	fn queued_grandpa_keys() -> alloc::vec::Vec<(AccountId, sp_consensus_grandpa::AuthorityId)> {
		pallet_session::QueuedKeys::<Runtime>::get()
			.into_iter()
			.map(|(who, keys)| (who, keys.grandpa))
			.collect()
	}

	fn current_index() -> u32 {
		pallet_session::CurrentIndex::<Runtime>::get()
	}
}

impl pallet_validator::GrandpaInterface<BlockNumber> for ValidatorSessionAdapter {
	fn current_grandpa_set_id() -> sp_consensus_grandpa::SetId {
		Grandpa::current_set_id()
	}

	fn has_pending_grandpa_change() -> bool {
		pallet_grandpa::PendingChange::<Runtime>::exists()
	}

	fn max_grandpa_set_id_session_entries() -> u64 {
		<<Runtime as pallet_grandpa::Config>::MaxSetIdSessionEntries as Get<u64>>::get()
	}

	fn grandpa_stalled() -> Option<(BlockNumber, BlockNumber)> {
		pallet_grandpa::Stalled::<Runtime>::get()
	}

	fn init_grandpa_genesis_authorities(authorities: sp_consensus_grandpa::AuthorityList) {
		assert!(
			Grandpa::grandpa_authorities().is_empty(),
			"Authorities are already initialized!"
		);
		pallet_grandpa::Authorities::<Runtime>::put(
			pallet_grandpa::BoundedAuthorityList::try_from(authorities)
				.expect("Grandpa MaxAuthorities is smaller than genesis authorities"),
		);
	}

	fn schedule_grandpa_change(
		next_authorities: sp_consensus_grandpa::AuthorityList,
		delay: BlockNumber,
		forced_median: Option<BlockNumber>,
	) -> bool {
		Grandpa::schedule_change(next_authorities, delay, forced_median).is_ok()
	}

	fn finish_grandpa_change(
		new_set_id: sp_consensus_grandpa::SetId,
		discard_set_ids: Option<core::ops::RangeInclusive<sp_consensus_grandpa::SetId>>,
	) {
		if let Some(range) = discard_set_ids {
			for discarded in range {
				pallet_grandpa::SetIdSession::<Runtime>::remove(discarded);
			}
		}
		pallet_grandpa::Stalled::<Runtime>::kill();
		pallet_grandpa::CurrentSetId::<Runtime>::set(new_set_id);
	}

	fn set_grandpa_set_session(set_id: sp_consensus_grandpa::SetId, session_index: u32) {
		pallet_grandpa::SetIdSession::<Runtime>::insert(set_id, session_index);
	}

	fn remove_grandpa_set_session(set_id: sp_consensus_grandpa::SetId) {
		pallet_grandpa::SetIdSession::<Runtime>::remove(set_id);
	}

	fn grandpa_set_last_session(set_id: sp_consensus_grandpa::SetId) -> Option<u32> {
		pallet_grandpa::SetIdSession::<Runtime>::get(set_id)
	}

	fn historical_stored_range() -> Option<(u32, u32)> {
		pallet_session::historical::StoredRange::<Runtime>::get()
	}

	fn prune_historical_sessions_up_to(up_to: u32) {
		pallet_session::historical::Pallet::<Runtime>::prune_up_to(up_to);
	}

	fn restore_and_shift_grandpa_sets(
		shift: pallet_validator::SetIdShift,
		restored_sessions: &[(sp_consensus_grandpa::SetId, u32)],
	) {
		if shift.is_empty() {
			return;
		}
		for (old_id, new_id) in shift.descending_moves() {
			if let Some(sess) = pallet_grandpa::SetIdSession::<Runtime>::take(old_id) {
				pallet_grandpa::SetIdSession::<Runtime>::insert(new_id, sess);
			}
		}
		for &(restored_id, sess) in restored_sessions {
			pallet_grandpa::SetIdSession::<Runtime>::insert(restored_id, sess);
		}
		pallet_grandpa::CurrentSetId::<Runtime>::set(shift.shifted_top());
	}
}

/// Resyncs `pallet-treasury` inactive issuance immediately after direct validator transfers.
pub struct TreasuryDepositResync;

impl pallet_validator::OnTreasuryDeposit for TreasuryDepositResync {
	fn on_treasury_deposit() {
		let deactivated = pallet_treasury::Deactivated::<Runtime>::get();
		let pot = Treasury::pot();
		if pot != deactivated {
			<Balances as frame_support::traits::Currency<AccountId>>::reactivate(deactivated);
			<Balances as frame_support::traits::Currency<AccountId>>::deactivate(pot);
			pallet_treasury::Deactivated::<Runtime>::put(pot);
		}
	}
}

/// Walks a benchmark account past validator entry gates and installs synthetic
/// GRANDPA authority lists for commit-anchoring benchmarks.
#[cfg(feature = "runtime-benchmarks")]
pub struct ValidatorBenchmarkHelper;

#[cfg(feature = "runtime-benchmarks")]
impl pallet_validator::BenchmarkHelper<AccountId> for ValidatorBenchmarkHelper {
	fn make_eligible(who: &AccountId) {
		governance::qualify_identity(who);
		let keys = SessionKeys::decode(&mut sp_runtime::traits::TrailingZeroInput::zeroes())
			.expect("session keys decode from zero bytes");
		pallet_session::NextKeys::<Runtime>::insert(who, keys);
	}

	fn set_grandpa_authorities(authorities: sp_consensus_grandpa::AuthorityList) {
		use frame_support::traits::Hooks;
		use sp_runtime::traits::Zero;

		pallet_grandpa::PendingChange::<Runtime>::kill();
		let _ = Grandpa::schedule_change(authorities, Zero::zero(), None);
		let next_set_id = pallet_grandpa::CurrentSetId::<Runtime>::get().saturating_add(1);
		pallet_grandpa::CurrentSetId::<Runtime>::set(next_set_id);
		pallet_grandpa::SetIdSession::<Runtime>::insert(next_set_id, Session::current_index());
		<Grandpa as Hooks<BlockNumber>>::on_finalize(crate::System::block_number());
	}

	fn set_session_validators(validators: &[AccountId]) {
		let keys = SessionKeys::decode(&mut sp_runtime::traits::TrailingZeroInput::zeroes())
			.expect("session keys decode from zero bytes");
		pallet_session::Validators::<Runtime>::put(validators.to_vec());
		let queued: alloc::vec::Vec<(AccountId, SessionKeys)> = validators
			.iter()
			.map(|who| (who.clone(), keys.clone()))
			.collect();
		pallet_session::QueuedKeys::<Runtime>::put(queued);
	}
}

pub struct UnitIdentification;

impl sp_runtime::traits::Convert<AccountId, Option<()>> for UnitIdentification {
	fn convert(_: AccountId) -> Option<()> {
		Some(())
	}
}

fn map_equivocation_validity_err(
	err: pallet_validator::EquivocationVerifyError,
) -> sp_runtime::transaction_validity::TransactionValidityError {
	use pallet_validator::EquivocationVerifyError;
	use sp_runtime::transaction_validity::InvalidTransaction;

	match err {
		EquivocationVerifyError::InvalidKeyOwnershipProof
		| EquivocationVerifyError::InvalidEquivocationProof => InvalidTransaction::BadProof.into(),
		EquivocationVerifyError::DuplicateReport => InvalidTransaction::Stale.into(),
	}
}

fn map_equivocation_dispatch_err(
	err: pallet_validator::EquivocationVerifyError,
) -> sp_runtime::DispatchError {
	use pallet_validator::EquivocationVerifyError;

	match err {
		EquivocationVerifyError::InvalidKeyOwnershipProof => {
			pallet_grandpa::Error::<Runtime>::InvalidKeyOwnershipProof.into()
		},
		EquivocationVerifyError::InvalidEquivocationProof => {
			pallet_grandpa::Error::<Runtime>::InvalidEquivocationProof.into()
		},
		EquivocationVerifyError::DuplicateReport => {
			pallet_grandpa::Error::<Runtime>::DuplicateOffenceReport.into()
		},
	}
}

/// GRANDPA equivocation report system delegating authority-set resolution, proof
/// verification, caching, and slashing to `pallet-validator`, with bounded
/// `pallet_session::historical` fallback for unattributed pre-upgrade entries.
pub struct GrandpaSetEquivocationSystem;

impl GrandpaSetEquivocationSystem {
	/// Build a GRANDPA key-ownership [`sp_session::MembershipProof`] for
	/// `authority_id` under `set_id`.
	pub fn prove_for_set(
		set_id: sp_consensus_grandpa::SetId,
		authority_id: &sp_consensus_grandpa::AuthorityId,
	) -> Option<sp_session::MembershipProof> {
		pallet_validator::Pallet::<Runtime>::prove_equivocation_for_set(set_id, authority_id)
	}

	fn check_historical_proof(
		authority_id: &sp_consensus_grandpa::AuthorityId,
		proof: &sp_session::MembershipProof,
		require_fresh_root: bool,
	) -> Option<AccountId> {
		use frame_support::traits::KeyOwnerProofSystem as _;
		use sp_session::GetSessionNumber as _;

		let proof_session = proof.session();
		if proof.trie_nodes.is_empty() || proof_session >= Session::current_index() {
			return None;
		}
		// Legacy key-only rotations could copy the preceding session's root.
		// Recorded owners can safely reuse a root after a weight-only change.
		if require_fresh_root && let Some(previous) = proof_session.checked_sub(1) {
			use pallet_session::historical::HistoricalSessions;
			let root = HistoricalSessions::<Runtime>::get(proof_session)?;
			if HistoricalSessions::<Runtime>::get(previous).is_none_or(|prev| prev == root) {
				return None;
			}
		}
		pallet_session::historical::Pallet::<Runtime>::check_proof(
			(sp_consensus_grandpa::KEY_TYPE, authority_id.clone()),
			proof.clone(),
		)
		.map(|(account, ())| account)
	}
}

type GrandpaEvidence = (
	sp_consensus_grandpa::EquivocationProof<Hash, BlockNumber>,
	sp_session::MembershipProof,
);

impl sp_staking::offence::OffenceReportSystem<Option<AccountId>, GrandpaEvidence>
	for GrandpaSetEquivocationSystem
{
	type Longevity = GrandpaReportLongevity;

	fn publish_evidence(evidence: GrandpaEvidence) -> Result<(), ()> {
		use frame_system::offchain::{CreateBare, SubmitTransaction};

		let (equivocation_proof, key_owner_proof) = evidence;
		let call = pallet_grandpa::Call::<Runtime>::report_equivocation_unsigned {
			equivocation_proof: alloc::boxed::Box::new(equivocation_proof),
			key_owner_proof,
		};
		let xt = <Runtime as CreateBare<pallet_grandpa::Call<Runtime>>>::create_bare(call.into());
		SubmitTransaction::<Runtime, pallet_grandpa::Call<Runtime>>::submit_transaction(xt)
	}

	fn check_evidence(
		evidence: GrandpaEvidence,
	) -> Result<(), sp_runtime::transaction_validity::TransactionValidityError> {
		let (equivocation_proof, key_owner_proof) = evidence;
		pallet_validator::Pallet::<Runtime>::check_equivocation_evidence(
			equivocation_proof,
			&key_owner_proof,
			Self::check_historical_proof,
		)
		.map_err(map_equivocation_validity_err)
	}

	fn process_evidence(
		_reporter: Option<AccountId>,
		evidence: GrandpaEvidence,
	) -> Result<(), sp_runtime::DispatchError> {
		let (equivocation_proof, key_owner_proof) = evidence;
		pallet_validator::Pallet::<Runtime>::process_equivocation_evidence(
			equivocation_proof,
			&key_owner_proof,
			Self::check_historical_proof,
		)
		.map_err(map_equivocation_dispatch_err)
	}
}

