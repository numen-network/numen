//! # Pallet Validator
//!
//! Manages validator escrow staking, bond-weighted GRANDPA authority sets,
//! on-chain GRANDPA vote and commit verification, staggered 128-step state-tree
//! challenges, finality-gated unbonding, proportional session rewards,
//! correlation-aware offline kicks with circuit breakers, and full slashing for
//! proven consensus offenses.

#![cfg_attr(not(feature = "std"), no_std)]

pub use finality_grandpa::SignedPrecommit;
pub use grandpa::{
	CommitAncestryChain, EquivocationVerifyError, MAX_KEY_OWNER_PROOF_BYTES,
	MAX_KEY_OWNER_PROOF_NODES,
};
pub use pallet::*;
pub use state_challenge::{
	challenge_block_for_validator, compute_state_challenge_digest,
	compute_state_challenge_digest_with_proof, state_challenge_payload,
	verify_state_challenge_proof, StateChallengeError, CHALLENGES_PER_SESSION, MAX_TRIE_WALK_KEY_BYTES,
	STATE_CHALLENGE_DOMAIN, STATE_CHALLENGE_STEPS, STATE_SLOT_DOMAIN,
};
pub use types::*;
pub use weights::*;

mod benchmarking;
mod escrow;
mod grandpa;
#[cfg(test)]
mod mock;
mod rewards;
mod session;
pub mod state_challenge;
#[cfg(test)]
mod tests;
#[cfg(any(feature = "try-runtime", test))]
mod try_state;
pub mod types;
mod unsigned;
pub mod weights;

extern crate alloc;

use alloc::vec::Vec;
use frame_support::{
	pallet_prelude::*,
	traits::{
		fungible::{Inspect as FungibleInspect, Mutate as FungibleMutate},
		Contains, Currency, Get, Time,
	},
	BoundedVec,
};
use frame_system::pallet_prelude::{
	ensure_none, ensure_root, ensure_signed, BlockNumberFor, HeaderFor, OriginFor,
};
use sp_consensus_grandpa::{AuthorityId, AuthorityList, AuthoritySignature, SetId};
use sp_core::H256;
use sp_runtime::{
	traits::Zero,
	transaction_validity::{TransactionPriority, TransactionSource, TransactionValidity},
};

fn fraud_challenge_weight<T: Config>(proof_nodes: &ProofNodesOf<T>) -> Weight {
	T::WeightInfo::challenge_state_proof()
		.saturating_add(T::WeightInfo::challenge_state_proof_input(proof_nodes.len() as u32))
}

pub(crate) const LOG_TARGET: &str = "runtime::validator";

/// Whether unsigned validation runs for txpool admission or strict in-block execution.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ValidationMode {
	Pool,
	InBlock,
}

impl ValidationMode {
	pub(crate) fn is_pool(self) -> bool {
		matches!(self, Self::Pool)
	}
}

/// Maximum GRANDPA commit anchors accepted per session after initial session progress.
pub(crate) const MAX_ANCHORS_PER_SESSION: u32 = 4;

/// Minimum blocks between monotonic stall-prevote upgrades from the same validator.
pub const STALL_PREVOTE_UPDATE_COOLDOWN: u32 = 10;

/// Priority headroom reserved below [`Config::UnsignedPriority`] for stall-mode
/// GRANDPA prevotes, keeping signed transactions strictly lower in pool priority.
pub const UNSIGNED_STALL_PRIORITY_HEADROOM: TransactionPriority = 1u64 << 62;

/// Lowest priority reserved for unsigned stall prevotes.
pub const fn stall_prevote_priority_floor(priority: TransactionPriority) -> TransactionPriority {
	let headroom = if priority < UNSIGNED_STALL_PRIORITY_HEADROOM {
		priority
	} else {
		UNSIGNED_STALL_PRIORITY_HEADROOM
	};
	priority.saturating_sub(headroom)
}

pub(crate) const MAX_UNBONDING_BUCKETS_SCANNED: u32 = 64;
pub(crate) const RECENT_TIMESTAMP_WINDOW: u32 = 8;
pub(crate) const STALL_PREVOTE_RETENTION_SESSIONS: u32 = 6;
pub(crate) const MAX_STALL_ROUND_LINEAR_DELTA: u64 = 32_700;
pub(crate) const MAX_FORK_HASH_LAG_BLOCKS: u32 = 8;
pub(crate) const MAX_STALL_PREVOTES_PRUNED_PER_END: u32 = 256;
pub(crate) const MAX_EQUIVOCATION_RETIRES_PER_SESSION: u32 = 256;
pub(crate) const MAX_OFFLINE_KICK_HISTORY: u32 = 1_000;

/// Session membership and registered or queued validator keys.
pub trait SessionInterface<AccountId> {
	/// Return the GRANDPA key registered for `who` in `pallet_session::NextKeys`, if any.
	fn next_grandpa_key(who: &AccountId) -> Option<AuthorityId>;

	/// Whether `validators` and their `NextKeys` match `pallet_session::QueuedKeys`.
	fn keys_match_queued(validators: &[AccountId]) -> bool;

	/// Validators sitting in the current session (`pallet_session::Validators`).
	fn validators() -> Vec<AccountId>;

	/// Validators queued in `pallet_session::QueuedKeys`.
	fn queued_validators() -> Vec<AccountId>;

	/// `(AccountId, AuthorityId)` pairs currently stored in `pallet_session::QueuedKeys`.
	fn queued_grandpa_keys() -> Vec<(AccountId, AuthorityId)>;

	/// Resolve the validator account owning `id` in `pallet_session::QueuedKeys`.
	fn queued_grandpa_owner(id: &AuthorityId) -> Option<AccountId> {
		Self::queued_grandpa_keys()
			.into_iter()
			.find(|(_, k)| k == id)
			.map(|(who, _)| who)
	}

	/// Current session index (`pallet_session::CurrentIndex`).
	fn current_index() -> u32;
}

/// GRANDPA authority changes, set-to-session mappings and historical retention.
pub trait GrandpaInterface<BlockNumber> {
	/// On-chain `pallet_grandpa::CurrentSetId`.
	fn current_grandpa_set_id() -> SetId;

	/// Whether `pallet-grandpa` currently holds an unenacted `PendingChange`.
	fn has_pending_grandpa_change() -> bool;

	/// Maximum `SetIdSession` entries retained before eviction (`MaxSetIdSessionEntries`).
	fn max_grandpa_set_id_session_entries() -> u64;

	/// Pending `pallet_grandpa::Stalled` `(delay, median)` request, if any.
	fn grandpa_stalled() -> Option<(BlockNumber, BlockNumber)>;

	/// Install initial weighted GRANDPA authorities at genesis.
	fn init_grandpa_genesis_authorities(authorities: AuthorityList);

	/// Schedule a standard or forced GRANDPA authority set change, returning
	/// whether the change was accepted.
	fn schedule_grandpa_change(
		next_authorities: AuthorityList,
		delay: BlockNumber,
		forced_median: Option<BlockNumber>,
	) -> bool;

	/// Clear `Stalled`, remove superseded `SetIdSession` entries in `discard_set_ids`,
	/// and update `pallet_grandpa::CurrentSetId` to `new_set_id`.
	fn finish_grandpa_change(
		new_set_id: SetId,
		discard_set_ids: Option<core::ops::RangeInclusive<SetId>>,
	);

	/// Record `pallet_grandpa::SetIdSession` for `set_id`.
	fn set_grandpa_set_session(set_id: SetId, session_index: u32);

	/// Remove `pallet_grandpa::SetIdSession` for `set_id`.
	fn remove_grandpa_set_session(set_id: SetId);

	/// Read `pallet_grandpa::SetIdSession` for `set_id`, if recorded.
	fn grandpa_set_last_session(set_id: SetId) -> Option<u32>;

	/// Return `pallet_session::historical::StoredRange`, if populated.
	fn historical_stored_range() -> Option<(u32, u32)>;

	/// Prune `pallet_session::historical` entries strictly below `up_to`.
	fn prune_historical_sessions_up_to(up_to: u32);

	/// Move live set-to-session mappings in descending order, restore archived
	/// sessions in the resulting gap and advance the current set ID.
	fn restore_and_shift_grandpa_sets(shift: SetIdShift, restored_sessions: &[(SetId, u32)]);
}

/// Callback invoked immediately after a direct treasury transfer so the runtime
/// can resync inactive treasury issuance in the same block.
pub trait OnTreasuryDeposit {
	/// Resync inactive treasury issuance after transferring funds to the treasury.
	fn on_treasury_deposit();
}

impl OnTreasuryDeposit for () {
	fn on_treasury_deposit() {}
}

/// Benchmark setup hook preparing identity qualification, session keys, and GRANDPA sets.
#[cfg(feature = "runtime-benchmarks")]
pub trait BenchmarkHelper<AccountId> {
	/// Qualify `who` under the external identity gate and register session keys.
	fn make_eligible(who: &AccountId);
	/// Install `authorities` as the active GRANDPA authority set.
	fn set_grandpa_authorities(authorities: AuthorityList);
	/// Populate `pallet-session` sitting and queued validators for rotation benchmarks.
	fn set_session_validators(_validators: &[AccountId]) {}
}

#[cfg(feature = "runtime-benchmarks")]
impl<AccountId> BenchmarkHelper<AccountId> for () {
	fn make_eligible(_who: &AccountId) {}
	fn set_grandpa_authorities(_authorities: AuthorityList) {}
}

/// Balance type alias derived from [`Config::Currency`].
pub type BalanceOf<T> =
	<<T as Config>::Currency as Currency<<T as frame_system::Config>::AccountId>>::Balance;

/// Bounded single trie node byte payload inside a state-challenge fraud proof.
pub type ProofNodeOf<T> = BoundedVec<u8, <T as Config>::MaxStateProofNodeSize>;

/// Bounded list of trie proof nodes inside a state-challenge fraud proof.
pub type ProofNodesOf<T> = BoundedVec<ProofNodeOf<T>, <T as Config>::MaxStateProofNodes>;

/// Concrete [`GrandpaSetRecord`] bound to runtime types.
pub type GrandpaSetRecordOf<T> = GrandpaSetRecord<
	BlockNumberFor<T>,
	<T as frame_system::Config>::AccountId,
	<T as Config>::MaxValidators,
>;

/// Concrete [`SupersededStandardSet`] bound to runtime types.
pub type SupersededStandardSetOf<T> = SupersededStandardSet<
	BlockNumberFor<T>,
	<T as frame_system::Config>::AccountId,
	<T as Config>::MaxValidators,
>;

/// Concrete [`ForcedSetWindow`] bound to runtime types.
pub type ForcedSetWindowOf<T> = ForcedSetWindow<BlockNumberFor<T>>;

/// Concrete [`VerifiedCommit`] bound to runtime types.
pub type VerifiedCommitOf<T> =
	VerifiedCommit<<T as frame_system::Config>::AccountId, <T as Config>::MaxValidators>;

#[frame_support::pallet]
pub mod pallet {
	use super::*;

	const STORAGE_VERSION: StorageVersion = StorageVersion::new(1);

	#[pallet::pallet]
	#[pallet::storage_version(STORAGE_VERSION)]
	pub struct Pallet<T>(_);

	#[pallet::config]
	pub trait Config:
		frame_system::Config<RuntimeEvent: From<Event<Self>>, Hash = H256>
	{
		/// Currency used for escrow transfers, inactive issuance accounting,
		/// slashing transfers, and session reward payouts.
		type Currency: Currency<Self::AccountId>
			+ FungibleInspect<Self::AccountId, Balance = BalanceOf<Self>>
			+ FungibleMutate<Self::AccountId, Balance = BalanceOf<Self>>;

		/// Adapter bridging session key lookups, sitting validators, and GRANDPA state.
		type SessionInterface: SessionInterface<Self::AccountId>
			+ GrandpaInterface<BlockNumberFor<Self>>;

		/// Callback resyncing inactive treasury issuance immediately after direct transfers.
		type OnTreasuryDeposit: OnTreasuryDeposit;

		/// Timestamp provider returning current block timestamp in milliseconds.
		type TimeProvider: Time<Moment = u64>;

		/// Session length in blocks.
		#[pallet::constant]
		type SessionPeriod: Get<BlockNumberFor<Self>>;

		/// Initial block offset before periodic session boundaries begin.
		#[pallet::constant]
		type SessionOffset: Get<BlockNumberFor<Self>>;

		/// Dedicated escrow account holding all bonded validator funds.
		#[pallet::constant]
		type BondEscrow: Get<Self::AccountId>;

		/// Account holding block rewards and transaction fees for session payout.
		#[pallet::constant]
		type RewardPot: Get<Self::AccountId>;

		/// Treasury account receiving slashed bonds and unallocated session rewards.
		#[pallet::constant]
		type TreasuryAccount: Get<Self::AccountId>;

		/// Minimum bond required to join and earn session rewards.
		#[pallet::constant]
		type MinBond: Get<BalanceOf<Self>>;

		/// Balance divisor mapping bond amounts to integer voting and reward weights.
		#[pallet::constant]
		type WeightUnit: Get<BalanceOf<Self>>;

		/// Identity gate checked when a candidate joins via [`Pallet::lock`].
		type IdentityGate: Contains<Self::AccountId>;

		/// Unbonding period in blocks starting when a validator leaves the sitting set.
		#[pallet::constant]
		type UnbondingDuration: Get<BlockNumberFor<Self>>;

		/// Maximum unbonding payouts executed in a single `end_session` hook.
		#[pallet::constant]
		type MaxUnbondingPayoutsPerSession: Get<u32>;

		/// Upper bound on combined active and pending validators.
		#[pallet::constant]
		type MaxValidators: Get<u32>;

		/// Maximum ancestor headers accepted alongside an anchored GRANDPA commit.
		#[pallet::constant]
		type MaxVotesAncestries: Get<u32>;

		/// Target block interval between on-chain GRANDPA commit anchors.
		#[pallet::constant]
		type CommitAnchorInterval: Get<BlockNumberFor<Self>>;

		/// Maximum wall-clock delay in milliseconds for state challenge responses past `H + 1`.
		#[pallet::constant]
		type StateChallengeDeadlineMs: Get<u64>;

		/// Maximum block delay for state challenge responses.
		#[pallet::constant]
		type StateChallengeMaxBlockDelay: Get<BlockNumberFor<Self>>;

		/// Dispute window in blocks during which submitted state proofs can be challenged.
		#[pallet::constant]
		type StateDisputeWindow: Get<BlockNumberFor<Self>>;

		/// Maximum number of trie nodes accepted in a state-challenge fraud proof.
		#[pallet::constant]
		type MaxStateProofNodes: Get<u32>;

		/// Maximum byte length of a single trie node in a state-challenge fraud proof.
		#[pallet::constant]
		type MaxStateProofNodeSize: Get<u32>;

		/// Consecutive unqualified sessions required to trigger an automatic offline kick.
		#[pallet::constant]
		type OfflineThreshold: Get<u32>;

		/// Rolling block window for the 24-hour offline-kick circuit breaker.
		#[pallet::constant]
		type OfflineKickWindow: Get<BlockNumberFor<Self>>;

		/// Automatic offline kicks pause whenever `active_count` is at or below this floor.
		#[pallet::constant]
		type MinActiveValidatorsForOfflineKick: Get<u32>;

		/// Blocks a departing or kicked validator must wait before rejoining.
		#[pallet::constant]
		type RejoinCooldownPeriod: Get<BlockNumberFor<Self>>;

		/// Base priority for unsigned consensus-quality extrinsics.
		#[pallet::constant]
		type UnsignedPriority: Get<TransactionPriority>;

		/// Weight information for extrinsics and hooks in this pallet.
		type WeightInfo: WeightInfo;

		/// Setup hook for runtime benchmarks.
		#[cfg(feature = "runtime-benchmarks")]
		type BenchmarkHelper: BenchmarkHelper<Self::AccountId>;
	}

	/// Escrowed bond records keyed by validator account.
	#[pallet::storage]
	pub type ValidatorBonds<T: Config> = StorageMap<
		_,
		Blake2_128Concat,
		T::AccountId,
		BondInfo<BalanceOf<T>, BlockNumberFor<T>>,
		OptionQuery,
	>;

	/// Sum of all escrowed bond balances tracked across [`ValidatorBonds`].
	#[pallet::storage]
	pub type TotalBondedEscrow<T: Config> = StorageValue<_, BalanceOf<T>, ValueQuery>;

	/// Validators queued to enter [`DesiredValidators`] at the next session boundary.
	#[pallet::storage]
	pub type PendingValidators<T: Config> =
		StorageValue<_, BoundedVec<T::AccountId, T::MaxValidators>, ValueQuery>;

	/// Validators selected for the active set.
	#[pallet::storage]
	pub type DesiredValidators<T: Config> =
		StorageValue<_, BoundedVec<T::AccountId, T::MaxValidators>, ValueQuery>;

	/// Rejoin cooldown deadline block per account.
	#[pallet::storage]
	pub type RejoinCooldown<T: Config> =
		StorageMap<_, Blake2_128Concat, T::AccountId, BlockNumberFor<T>, OptionQuery>;

	/// Consecutive unqualified session count per account.
	#[pallet::storage]
	pub type OfflineSessionCount<T: Config> =
		StorageMap<_, Blake2_128Concat, T::AccountId, u32, ValueQuery>;

	/// Unbonding index grouped by session-aligned unlock block.
	#[pallet::storage]
	pub type UnbondingAt<T: Config> = StorageDoubleMap<
		_,
		Twox64Concat,
		BlockNumberFor<T>,
		Blake2_128Concat,
		T::AccountId,
		(),
		OptionQuery,
	>;

	/// Earliest session-aligned unlock block that may hold unbonding entries.
	#[pallet::storage]
	pub type UnbondingCursor<T: Config> = StorageValue<_, BlockNumberFor<T>, ValueQuery>;

	/// Total number of accounts currently indexed in [`UnbondingAt`].
	#[pallet::storage]
	pub type TotalUnbondingCount<T: Config> = StorageValue<_, u32, ValueQuery>;

	/// Highest finality block, hash, set ID, and round proven on-chain via GRANDPA commits.
	#[pallet::storage]
	pub type AnchoredFinality<T: Config> =
		StorageValue<_, AnchoredFinalityState<BlockNumberFor<T>>, ValueQuery>;

	/// Consecutive completed sessions with zero newly anchored finality progress.
	#[pallet::storage]
	pub type StalledSessions<T: Config> = StorageValue<_, u32, ValueQuery>;

	/// GRANDPA authority set membership, weights, and enactment bounds indexed by `SetId`.
	#[pallet::storage]
	pub type GrandpaAuthoritySets<T: Config> =
		StorageMap<_, Twox64Concat, SetId, GrandpaSetRecordOf<T>, OptionQuery>;

	/// Lowest historical GRANDPA `SetId` cursor not yet pruned after finality advancement.
	#[pallet::storage]
	pub type OldestRetainedSetId<T: Config> = StorageValue<_, SetId, ValueQuery>;

	/// Highest GRANDPA `SetId` ever recorded or shifted across live and discarded authority sets.
	#[pallet::storage]
	pub type HighestSeenGrandpaSetId<T: Config> = StorageValue<_, SetId, ValueQuery>;

	/// Frozen metadata and finality progress state for the currently sitting session.
	#[pallet::storage]
	pub type CurrentSessionSnapshot<T: Config> =
		StorageValue<_, SessionSnapshot<BlockNumberFor<T>>, OptionQuery>;

	/// Frozen per-validator keys and weights for the currently sitting session.
	#[pallet::storage]
	pub type SessionValidators<T: Config> =
		StorageMap<_, Blake2_128Concat, T::AccountId, SessionValidatorInfo, OptionQuery>;

	/// Reverse map from sitting session GRANDPA key to validator account.
	#[pallet::storage]
	pub type SessionGrandpaOwner<T: Config> =
		StorageMap<_, Blake2_128Concat, AuthorityId, T::AccountId, OptionQuery>;

	/// Sitting validators from the session that just ended, used to schedule unbonding on departure.
	#[pallet::storage]
	pub type PreviousSittingValidators<T: Config> =
		StorageValue<_, BoundedVec<T::AccountId, T::MaxValidators>, ValueQuery>;

	/// Sitting validators with a verified GRANDPA vote recorded during the current session.
	#[pallet::storage]
	pub type VotedThisSession<T: Config> =
		StorageMap<_, Blake2_128Concat, T::AccountId, (), OptionQuery>;

	/// Submitted 128-step state-tree challenge digests awaiting dispute window expiry.
	#[pallet::storage]
	pub type StateProofs<T: Config> = StorageDoubleMap<
		_,
		Twox64Concat,
		u32,
		Blake2_128Concat,
		(u8, T::AccountId),
		StateChallengeRecord<BlockNumberFor<T>>,
		OptionQuery,
	>;

	/// Verified stall-mode GRANDPA prevotes keyed by `(session_index, validator)`.
	#[pallet::storage]
	pub type StallPrevotes<T: Config> = StorageDoubleMap<
		_,
		Twox64Concat,
		u32,
		Blake2_128Concat,
		T::AccountId,
		StallPrevoteRecord<BlockNumberFor<T>>,
		OptionQuery,
	>;

	/// Inclusive `(min_session, max_session)` range currently holding [`StallPrevotes`] records.
	#[pallet::storage]
	pub type StallPrevoteRange<T: Config> = StorageValue<_, (u32, u32), OptionQuery>;

	/// Generation counter isolating active stall-mode canonical block hash caches from
	/// retired epochs awaiting bounded pruning.
	#[pallet::storage]
	pub type StallCacheEpoch<T: Config> = StorageValue<_, u32, ValueQuery>;

	/// Inclusive `(min_epoch, max_epoch)` range of stall cache generations that currently
	/// hold entries in [`StallVerifiedBlockHashes`] or [`StallValidatorTargets`].
	#[pallet::storage]
	pub type StallCachePruneRange<T: Config> = StorageValue<_, (u32, u32), OptionQuery>;

	/// Reference-counted canonical `(block_hash, refcount)` targets pinned during a stall
	/// epoch so upgrades remain marked canonical after `System::BlockHash` ages out.
	#[pallet::storage]
	pub type StallVerifiedBlockHashes<T: Config> = StorageDoubleMap<
		_,
		Twox64Concat,
		u32,
		Twox64Concat,
		BlockNumberFor<T>,
		(H256, u32),
		OptionQuery,
	>;

	/// Latest verified canonical stall-prevote target height per `(epoch, validator)`
	/// driving `O(1)` reference-counted eviction in [`StallVerifiedBlockHashes`].
	#[pallet::storage]
	pub type StallValidatorTargets<T: Config> = StorageDoubleMap<
		_,
		Twox64Concat,
		u32,
		Blake2_128Concat,
		T::AccountId,
		BlockNumberFor<T>,
		OptionQuery,
	>;

	/// Deduplication index of pre-upgrade GRANDPA equivocations keyed by `(set_id, account)`.
	#[pallet::storage]
	pub type EquivocatedSetIds<T: Config> = StorageDoubleMap<
		_,
		Twox64Concat,
		SetId,
		Blake2_128Concat,
		T::AccountId,
		(),
		OptionQuery,
	>;

	/// Compromised GRANDPA authority public keys banned until their offence set leaves retention.
	#[pallet::storage]
	pub type EquivocatedAuthorities<T: Config> =
		StorageMap<_, Blake2_128Concat, AuthorityId, SetId, OptionQuery>;

	/// Deduplicated `(account, authority_id)` equivocation pairs mapped to their retirement `SetId`.
	#[pallet::storage]
	pub type EquivocatedAccountKeys<T: Config> =
		StorageMap<_, Blake2_128Concat, (T::AccountId, AuthorityId), SetId, OptionQuery>;

	/// Reverse retirement queue indexing `(account, authority_id)` equivocation entries by `retire_set_id`.
	#[pallet::storage]
	pub type EquivocationRetireQueue<T: Config> = StorageDoubleMap<
		_,
		Twox64Concat,
		SetId,
		Blake2_128Concat,
		(T::AccountId, AuthorityId),
		(),
		ValueQuery,
	>;

	/// Superseded standard and rolled-over forced sets retained under each possible
	/// client `SetId` so equivocations remain slashable until eviction.
	#[pallet::storage]
	pub type DiscardedGrandpaSets<T: Config> = StorageMap<
		_,
		Twox64Concat,
		SetId,
		BoundedVec<SupersededStandardSetOf<T>, ConstU32<MAX_DISCARDED_SETS_PER_ID>>,
		ValueQuery,
	>;

	/// Active post-forced-change `SetId` settlement window awaiting quorum commit confirmation.
	#[pallet::storage]
	pub type UnsettledForcedSet<T: Config> =
		StorageValue<_, ForcedSetWindowOf<T>, OptionQuery>;

	/// Archived standard GRANDPA authority sets superseded by an open [`UnsettledForcedSet`] window,
	/// indexed densely across `0..win.superseded_count`.
	#[pallet::storage]
	pub type SupersededGrandpaSets<T: Config> = StorageMap<
		_,
		Twox64Concat,
		u32,
		SupersededStandardSetOf<T>,
		OptionQuery,
	>;

	/// Block height at which the latest scheduled GRANDPA authority set enacts.
	#[pallet::storage]
	pub type ActiveSetEnactedBlock<T: Config> =
		StorageValue<_, BlockNumberFor<T>, ValueQuery>;

	/// Rolling history of offline-kicked effective weights within [`Config::OfflineKickWindow`].
	#[pallet::storage]
	pub type RecentOfflineKickWeights<T: Config> = StorageValue<
		_,
		BoundedVec<OfflineKickRecord<BlockNumberFor<T>>, ConstU32<MAX_OFFLINE_KICK_HISTORY>>,
		ValueQuery,
	>;

	/// Recent `(block_number, timestamp_ms)` pairs used for state-challenge wall-clock deadlines.
	#[pallet::storage]
	pub type RecentBlockTimestamps<T: Config> = StorageValue<
		_,
		BoundedVec<(BlockNumberFor<T>, u64), ConstU32<RECENT_TIMESTAMP_WINDOW>>,
		ValueQuery,
	>;

	/// Transient per-block guard ensuring at most one validator quality inherent executes per block.
	#[pallet::storage]
	pub type InherentIncluded<T: Config> = StorageValue<_, bool, ValueQuery>;

	/// Transient single-block cache storing the pre-dispatch verified GRANDPA commit outcome.
	#[pallet::storage]
	#[pallet::whitelist_storage]
	pub type VerifiedAnchorCommitCache<T: Config> =
		StorageValue<_, (H256, VerifiedCommitOf<T>), OptionQuery>;

	/// Transient single-block cache storing the pre-dispatch verified state-challenge fraud outcome.
	#[pallet::storage]
	#[pallet::whitelist_storage]
	pub type VerifiedFraudChallengeCache<T: Config> =
		StorageValue<_, (H256, StateChallengeRecord<BlockNumberFor<T>>, H256), OptionQuery>;

	/// Transient single-block cache storing a pre-verified GRANDPA equivocation report.
	#[pallet::storage]
	#[pallet::whitelist_storage]
	pub type VerifiedEquivocationCache<T: Config> =
		StorageValue<_, (H256, SetId, T::AccountId, AuthorityId), OptionQuery>;

	/// Transient single-block cache storing a pre-dispatch verified stall-mode GRANDPA prevote.
	#[pallet::storage]
	#[pallet::whitelist_storage]
	pub type VerifiedStallPrevoteCache<T: Config> =
		StorageValue<_, (H256, T::AccountId, bool), OptionQuery>;

	#[pallet::genesis_config]
	#[derive(frame_support::DefaultNoBound)]
	pub struct GenesisConfig<T: Config> {
		/// Initial zero-bond validators seeded at genesis.
		pub initial_validators: Vec<T::AccountId>,
		#[serde(skip)]
		pub _phantom: core::marker::PhantomData<T>,
	}

	#[pallet::genesis_build]
	impl<T: Config> BuildGenesisConfig for GenesisConfig<T> {
		fn build(&self) {
			let mut active: BoundedVec<T::AccountId, T::MaxValidators> = BoundedVec::default();
			for who in &self.initial_validators {
				if ValidatorBonds::<T>::contains_key(who) {
					continue;
				}
				ValidatorBonds::<T>::insert(
					who,
					BondInfo {
						amount: BalanceOf::<T>::zero(),
						unlock_block: None,
						status: ValidatorStatus::Active,
					},
				);
				active
					.try_push(who.clone())
					.expect("Genesis validators exceed MaxValidators");
			}
			DesiredValidators::<T>::put(active);
		}
	}

	#[pallet::event]
	#[pallet::generate_deposit(pub(super) fn deposit_event)]
	pub enum Event<T: Config> {
		/// A validator bonded or re-entered with escrowed stake.
		ValidatorBonded {
			who: T::AccountId,
			added: BalanceOf<T>,
			total_bond: BalanceOf<T>,
		},
		/// An active validator increased its escrowed bond.
		ValidatorBondIncreased {
			who: T::AccountId,
			added: BalanceOf<T>,
			total_bond: BalanceOf<T>,
		},
		/// A validator requested voluntary exit.
		ValidatorExitRequested { who: T::AccountId },
		/// A validator's unbonding countdown was scheduled upon leaving the sitting set.
		UnbondingScheduled {
			who: T::AccountId,
			amount: BalanceOf<T>,
			unlock_block: BlockNumberFor<T>,
		},
		/// A validator was kicked from the active set.
		ValidatorKicked { who: T::AccountId, reason: KickReason },
		/// A validator's escrowed bond was slashed in full to the treasury.
		ValidatorSlashed {
			who: T::AccountId,
			amount: BalanceOf<T>,
			reason: KickReason,
		},
		/// An unbonded validator received its escrowed bond back after finality advanced.
		BondRefunded { who: T::AccountId, amount: BalanceOf<T> },
		/// A GRANDPA equivocation report was processed.
		EquivocationReported { who: T::AccountId },
		/// A pending candidate was dropped before promotion.
		PendingValidatorDropped { who: T::AccountId },
		/// A GRANDPA commit was verified on-chain and advanced anchored finality.
		FinalityAnchored {
			set_id: SetId,
			round: u64,
			target_number: BlockNumberFor<T>,
			target_hash: H256,
			voter_count: u32,
		},
		/// An individual GRANDPA precommit vote was recorded for the sitting session.
		GrandpaVoteRecorded {
			who: T::AccountId,
			session_index: u32,
			round: u64,
			target_number: BlockNumberFor<T>,
		},
		/// A stall-mode GRANDPA prevote was recorded for governance evidence.
		StallPrevoteRecorded {
			who: T::AccountId,
			session_index: u32,
			round: u64,
			target_number: BlockNumberFor<T>,
			target_hash: H256,
			is_canonical: bool,
		},
		/// A state-tree challenge digest was accepted on-chain.
		StateProofSubmitted {
			who: T::AccountId,
			session_index: u32,
			slot: u8,
			challenge_block: BlockNumberFor<T>,
			digest: H256,
		},
		/// A fraudulent state-tree challenge submission was proven and slashed.
		StateProofFraudSlashed {
			who: T::AccountId,
			session_index: u32,
			slot: u8,
			challenge_block: BlockNumberFor<T>,
			submitted: H256,
			expected: H256,
		},
		/// Session rewards were distributed by paid weight with remainder routed to treasury.
		SessionRewardsDistributed {
			session_index: u32,
			total_paid: BalanceOf<T>,
			to_treasury: BalanceOf<T>,
		},
		/// Unallocated session rewards were routed directly to treasury.
		UnallocatedRewardsToTreasury {
			session_index: u32,
			amount: BalanceOf<T>,
		},
		/// Automatic offline kicks paused by one of the safety circuit breakers.
		OfflineKickCircuitBreakerTriggered {
			session_index: u32,
			unqualified_weight: u64,
			total_weight: u64,
			active_count: u32,
		},
	}

	#[pallet::error]
	pub enum Error<T> {
		/// Account is already active, queued, or sitting.
		AlreadyValidator,
		/// Account has no registered validator bond record.
		NotValidator,
		/// Operation is not permitted in the current validator status.
		InvalidStatus,
		/// Account is within a rejoin cooldown.
		InCooldown,
		/// Account does not have enough transferable balance.
		InsufficientBalance,
		/// Submitted bond or top-up amount is below the required minimum.
		AmountBelowMinimum,
		/// Arithmetic overflow while computing bond totals.
		ArithmeticOverflow,
		/// Combined active and pending validators reached `MaxValidators`.
		TooManyValidators,
		/// Caller has not registered session keys.
		SessionKeysNotRegistered,
		/// Caller does not satisfy the identity gate.
		IdentityNotQualified,
		/// Submitted GRANDPA set ID is unknown or outdated.
		InvalidAuthoritySet,
		/// Commit target does not advance anchored finality or exceeds anchor rate limits.
		CommitNotAdvancing,
		/// Target block hash does not match the canonical chain in `System::BlockHash`.
		UnknownBlockHash,
		/// Vote target or ancestry chain is invalid for the referenced authority set.
		InvalidVoteTarget,
		/// Duplicate authority entry inside a GRANDPA commit.
		DuplicateVoter,
		/// Authority key is not a member of the referenced authority set or sitting session.
		UnknownAuthority,
		/// Cryptographic signature verification failed.
		InvalidSignature,
		/// Commit precommits failed to reach strictly greater than 2/3 of total set weight.
		InsufficientVotingWeight,
		/// Validator vote was already recorded for this session.
		AlreadyVoted,
		/// Finality is not stalled, so stall prevote submission is closed.
		NotStalled,
		/// Stall prevote was already recorded or remains within update cooldown.
		StallPrevoteAlreadyRecorded,
		/// State challenge slot, session, or block height does not match schedule.
		InvalidStateChallenge,
		/// State challenge response arrived outside the allowed block or time window.
		StateChallengeExpired,
		/// State challenge submission already exists for this slot and validator.
		StateProofAlreadySubmitted,
		/// Referenced state challenge submission does not exist.
		ProofNotFound,
		/// Referenced state challenge submission was already proven fraudulent.
		AlreadyChallenged,
		/// Dispute window for this state challenge submission has closed.
		DisputeWindowExpired,
		/// Supplied block header does not match the recorded challenge block hash or number.
		InvalidHeader,
		/// Supplied storage proof could not verify the 128-step state challenge.
		InvalidStateProof,
		/// Supplied storage proof confirmed the submitted digest is valid.
		StateProofValid,
		/// Offender list for `force_slash_and_kick` must not be empty.
		EmptyOffenders,
	}

	#[pallet::hooks]
	impl<T: Config> Hooks<BlockNumberFor<T>> for Pallet<T> {
		fn on_initialize(_now: BlockNumberFor<T>) -> Weight {
			Self::clear_transient_block_caches();
			T::WeightInfo::on_finalize_timestamp()
		}

		fn on_finalize(now: BlockNumberFor<T>) {
			Self::clear_transient_block_caches();
			let ts = T::TimeProvider::now();
			RecentBlockTimestamps::<T>::mutate(|entries| {
				if entries.is_full() {
					entries.remove(0);
				}
				let _ = entries.try_push((now, ts));
			});
		}

		#[cfg(feature = "try-runtime")]
		fn try_state(_now: BlockNumberFor<T>) -> Result<(), sp_runtime::TryRuntimeError> {
			Self::do_try_state()
		}
	}

	#[pallet::call]
	impl<T: Config> Pallet<T> {
		/// Bond available balance into [`Config::BondEscrow`] to join as a validator,
		/// increase an active validator's bond, or rejoin from unbonding after cooldown.
		///
		/// ## Complexity
		/// `O(V)` where `V` is `MaxValidators` for queue and sitting membership checks.
		#[pallet::call_index(0)]
		#[pallet::weight(T::WeightInfo::lock())]
		pub fn lock(origin: OriginFor<T>, amount: BalanceOf<T>) -> DispatchResult {
			let who = ensure_signed(origin)?;
			Self::do_lock(who, amount)
		}

		/// Request voluntary exit from the validator set and start rejoin cooldown.
		///
		/// Pending candidates unbond immediately, while sitting or queued validators
		/// finish their committed session before unbonding begins.
		///
		/// ## Complexity
		/// `O(V)` where `V` is `MaxValidators`.
		#[pallet::call_index(1)]
		#[pallet::weight(T::WeightInfo::request_exit())]
		pub fn request_exit(origin: OriginFor<T>) -> DispatchResult {
			let who = ensure_signed(origin)?;
			Self::do_request_exit(who)
		}

		/// Verify a `2/3+` weighted GRANDPA commit with GHOST ancestry headers and
		/// advance [`AnchoredFinality`].
		///
		/// ## Complexity
		/// `O(P + A)` where `P` is `commit.precommits.len()` and `A` is `votes_ancestries.len()`.
		#[pallet::call_index(3)]
		#[pallet::weight((
			T::WeightInfo::anchor_grandpa_commit((commit.precommits.len() as u32).max(2)),
			DispatchClass::Operational,
		))]
		pub fn anchor_grandpa_commit(
			origin: OriginFor<T>,
			set_id: SetId,
			round: u64,
			commit: GrandpaCommit<HeaderFor<T>>,
			votes_ancestries: BoundedVec<HeaderFor<T>, T::MaxVotesAncestries>,
		) -> DispatchResultWithPostInfo {
			ensure_none(origin)?;
			Self::do_anchor_grandpa_commit(set_id, round, commit.0, votes_ancestries)?;
			Ok(Pays::No.into())
		}

		/// Record a sitting validator's signed GRANDPA precommit vote for the active session.
		///
		/// ## Complexity
		/// `O(V)` where `V` is `MaxValidators`.
		#[pallet::call_index(4)]
		#[pallet::weight((
			T::WeightInfo::submit_grandpa_vote().saturating_mul(2),
			DispatchClass::Operational,
		))]
		pub fn submit_grandpa_vote(
			origin: OriginFor<T>,
			vote: GrandpaVoteInput<BlockNumberFor<T>>,
			signature: AuthoritySignature,
			id: AuthorityId,
		) -> DispatchResultWithPostInfo {
			ensure_none(origin)?;
			Self::do_submit_grandpa_vote(&vote, &signature, &id)?;
			Ok(Pays::No.into())
		}

		/// Record a validator's signed GRANDPA prevote during a finality stall.
		///
		/// ## Complexity
		/// `O(V)` where `V` is `MaxValidators`.
		#[pallet::call_index(5)]
		#[pallet::weight((
			T::WeightInfo::submit_stall_prevote(),
			DispatchClass::Operational,
		))]
		pub fn submit_stall_prevote(
			origin: OriginFor<T>,
			prevote: StallPrevoteInput<BlockNumberFor<T>>,
			signature: AuthoritySignature,
			id: AuthorityId,
		) -> DispatchResultWithPostInfo {
			ensure_none(origin)?;
			Self::do_submit_stall_prevote(&prevote, &signature, &id)?;
			Ok(Pays::No.into())
		}

		/// Submit a sitting validator's signed 128-step state-tree challenge digest.
		///
		/// ## Complexity
		/// `O(1)`.
		#[pallet::call_index(6)]
		#[pallet::weight((
			T::WeightInfo::submit_state_proof().saturating_mul(2),
			DispatchClass::Operational,
		))]
		pub fn submit_state_proof(
			origin: OriginFor<T>,
			proof: StateProofInput<BlockNumberFor<T>>,
			signature: AuthoritySignature,
			id: AuthorityId,
		) -> DispatchResultWithPostInfo {
			ensure_none(origin)?;
			Self::do_submit_state_proof(proof, signature, id)?;
			Ok(Pays::No.into())
		}

		/// Zero-bounty unsigned fraud challenge verified against `header.state_root()`
		/// whenever an invalid state-challenge digest lands on-chain.
		///
		/// ## Complexity
		/// `O(N log N)` proof indexing plus 128 bounded walks over the indexed nodes.
		#[pallet::call_index(7)]
		#[pallet::weight((
			fraud_challenge_weight::<T>(proof_nodes),
			DispatchClass::Operational,
		))]
		pub fn challenge_state_proof_unsigned(
			origin: OriginFor<T>,
			session_index: u32,
			slot: u8,
			offender: T::AccountId,
			header: HeaderFor<T>,
			proof_nodes: ProofNodesOf<T>,
		) -> DispatchResultWithPostInfo {
			ensure_none(origin)?;
			Self::do_challenge_state_proof(state_challenge::FraudChallengeRef {
				session_index,
				slot,
				offender: &offender,
				header: &header,
				proof_nodes: &proof_nodes,
			})?;
			Ok(Pays::No.into())
		}

		/// Signed fallback for submitting a state-challenge fraud proof from external
		/// watchdogs. Refunds transaction fees when fraud is proven.
		///
		/// ## Complexity
		/// `O(N log N)` proof indexing plus 128 bounded walks over the indexed nodes.
		#[pallet::call_index(8)]
		#[pallet::weight((
			fraud_challenge_weight::<T>(proof_nodes),
			DispatchClass::Operational,
		))]
		pub fn challenge_state_proof(
			origin: OriginFor<T>,
			session_index: u32,
			slot: u8,
			offender: T::AccountId,
			header: HeaderFor<T>,
			proof_nodes: ProofNodesOf<T>,
		) -> DispatchResultWithPostInfo {
			let _challenger = ensure_signed(origin)?;
			Self::do_challenge_state_proof(state_challenge::FraudChallengeRef {
				session_index,
				slot,
				offender: &offender,
				header: &header,
				proof_nodes: &proof_nodes,
			})?;
			Ok(Pays::No.into())
		}

		/// Root-only slashing and eviction of silent finality-stalling validators.
		///
		/// ## Complexity
		/// `O(K)` where `K` is `offenders.len()`.
		#[pallet::call_index(9)]
		#[pallet::weight(T::WeightInfo::force_slash_and_kick(offenders.len() as u32))]
		pub fn force_slash_and_kick(
			origin: OriginFor<T>,
			offenders: BoundedVec<T::AccountId, T::MaxValidators>,
		) -> DispatchResult {
			ensure_root(origin)?;
			Self::do_force_slash_and_kick(offenders)
		}
	}

	#[pallet::inherent]
	impl<T: Config> ProvideInherent for Pallet<T> {
		type Call = Call<T>;
		type Error = InherentError;
		const INHERENT_IDENTIFIER: InherentIdentifier = INHERENT_IDENTIFIER;

		fn create_inherent(data: &InherentData) -> Option<Self::Call> {
			let payload = data
				.get_data::<ValidatorInherentPayload<T::AccountId, HeaderFor<T>>>(
					&Self::INHERENT_IDENTIFIER,
				)
				.ok()??;
			match payload {
				ValidatorInherentPayload::AnchorCommit {
					set_id,
					round,
					commit,
					votes_ancestries,
				} => {
					let votes_ancestries = BoundedVec::try_from(votes_ancestries).ok()?;
					Some(Call::anchor_grandpa_commit {
						set_id,
						round,
						commit,
						votes_ancestries,
					})
				},
				ValidatorInherentPayload::ChallengeStateProof {
					session_index,
					slot,
					offender,
					header,
					proof_nodes,
				} => {
					let bounded_nodes: Vec<ProofNodeOf<T>> = proof_nodes
						.into_iter()
						.map(ProofNodeOf::<T>::try_from)
						.collect::<Result<Vec<_>, _>>()
						.ok()?;
					let proof_nodes = ProofNodesOf::<T>::try_from(bounded_nodes).ok()?;
					Some(Call::challenge_state_proof_unsigned {
						session_index,
						slot,
						offender,
						header,
						proof_nodes,
					})
				},
			}
		}

		fn is_inherent(call: &Self::Call) -> bool {
			matches!(
				call,
				Call::anchor_grandpa_commit { .. }
					| Call::challenge_state_proof_unsigned { .. }
			)
		}
	}

	#[allow(deprecated)]
	#[pallet::validate_unsigned]
	impl<T: Config> ValidateUnsigned for Pallet<T> {
		type Call = Call<T>;

		fn validate_unsigned(source: TransactionSource, call: &Self::Call) -> TransactionValidity {
			Self::validate_unsigned_call(source, call)
		}

		fn pre_dispatch(call: &Self::Call) -> Result<(), TransactionValidityError> {
			Self::pre_dispatch_call(call)
		}
	}
}

impl<T: Config> Pallet<T> {
	fn clear_transient_block_caches() {
		if InherentIncluded::<T>::exists() {
			InherentIncluded::<T>::kill();
		}
		if VerifiedAnchorCommitCache::<T>::exists() {
			VerifiedAnchorCommitCache::<T>::kill();
		}
		if VerifiedFraudChallengeCache::<T>::exists() {
			VerifiedFraudChallengeCache::<T>::kill();
		}
		if VerifiedEquivocationCache::<T>::exists() {
			VerifiedEquivocationCache::<T>::kill();
		}
		if VerifiedStallPrevoteCache::<T>::exists() {
			VerifiedStallPrevoteCache::<T>::kill();
		}
	}
}
