//! Data types stored and exchanged by `pallet-validator`.

use alloc::vec::Vec;
use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use frame_support::{
	inherent::{InherentIdentifier, IsFatalError},
	traits::Get,
	BoundedVec, CloneNoBound, DebugNoBound, EqNoBound, PartialEqNoBound,
};
use scale_info::TypeInfo;
use sp_consensus_grandpa::{AuthorityId, Commit, SetId};
use sp_core::H256;
use sp_runtime::traits::Header as HeaderT;

/// Inherent identifier used for optional block-author validator quality inherents.
pub const INHERENT_IDENTIFIER: InherentIdentifier = *b"valqual0";

/// Fatal inherent verification error for validator quality inherents.
#[derive(Encode, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(Decode, Debug))]
pub enum InherentError {
	/// An invalid or duplicate validator quality inherent was included in the block.
	InvalidInherent,
}

impl IsFatalError for InherentError {
	fn is_fatal_error(&self) -> bool {
		true
	}
}

/// Consolidated on-chain validator quality and GRANDPA anchoring status.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Encode, Decode, TypeInfo)]
pub struct QualityStatus<BlockNumber> {
	/// Current session index.
	pub session_index: u32,
	/// First block height of the current session.
	pub start_block: BlockNumber,
	/// Highest block height proven finalized on-chain.
	pub anchored_block: BlockNumber,
	/// Highest enacted GRANDPA authority set ID proven finalized on-chain.
	pub anchored_set_id: SetId,
	/// Highest anchored GRANDPA round within `anchored_set_id`.
	pub anchored_round: u64,
	/// Number of consecutive sessions without finality progress.
	pub stalled_sessions: u32,
	/// Currently enacted GRANDPA set ID matching `Grandpa::Authorities`.
	pub active_set_id: SetId,
	/// Inclusive upper bound on enacted GRANDPA set IDs across any unsettled forced window.
	pub max_active_set_id: SetId,
}

/// Scheduled state-tree challenge assignment for a sitting validator at a block height.
#[derive(Clone, PartialEq, Eq, Debug, Encode, Decode, TypeInfo)]
pub struct StateChallengeSlot<AccountId> {
	/// Session index that scheduled the challenge.
	pub session_index: u32,
	/// Challenge slot within the session (`0` or `1`).
	pub slot: u8,
	/// Sitting validator account assigned to answer.
	pub validator: AccountId,
	/// Validator's GRANDPA authority key used to sign the challenge response.
	pub grandpa_id: AuthorityId,
}

/// Unchallenged state-tree proof submission still inside its dispute window.
#[derive(Clone, PartialEq, Eq, Debug, Encode, Decode, TypeInfo)]
pub struct UnchallengedStateProof<AccountId, BlockNumber> {
	/// Session index of the challenge.
	pub session_index: u32,
	/// Challenge slot within the session.
	pub slot: u8,
	/// Submitting validator account.
	pub validator: AccountId,
	/// Block height whose state trie was challenged.
	pub challenge_block: BlockNumber,
	/// Canonical hash of `challenge_block`.
	pub block_hash: H256,
	/// Submitted 128-step state-tree walk digest.
	pub digest: H256,
}

/// Protocol bounds used when constructing validator reports.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Encode, Decode, TypeInfo)]
pub struct ProtocolLimits<BlockNumber> {
	/// Number of recent block hashes retained by the system pallet.
	pub block_hash_count: BlockNumber,
	/// Maximum ancestry headers accepted in a GRANDPA commit.
	pub max_votes_ancestries: u32,
	/// Maximum trie nodes accepted in a state fraud proof.
	pub max_state_proof_nodes: u32,
	/// Maximum byte length of a single trie node in a state fraud proof.
	pub max_state_proof_node_size: u32,
}

/// Eligibility of a GRANDPA precommit at the queried block.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Encode, Decode, TypeInfo)]
pub enum GrandpaVoteEligibility {
	/// The current session can accept the vote.
	Eligible,
	/// The validator already received voting credit for this session.
	AlreadyVoted {
		/// Session in which the vote was recorded.
		session_index: u32,
	},
	/// The target or a pending authority change has yet to take effect.
	NotYet,
	/// The vote does not belong to an eligible sitting validator and set.
	Ineligible,
}

/// Eligibility of a stall prevote for inclusion on top of the queried block.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Encode, Decode, TypeInfo)]
pub enum StallPrevoteEligibility<BlockNumber> {
	/// The next block can accept this prevote.
	Eligible,
	/// A newer prevote must wait for the update cooldown.
	InCooldown {
		/// Additional blocks to wait after the next block.
		remaining: BlockNumber,
	},
	/// The recorded prevote ranks at least as high as this one.
	NotNewer,
	/// A stall, target block or authority change is still pending.
	NotYet,
	/// The prevote fails a session, finality, target or ownership check.
	Ineligible,
}

/// Upward renumbering of live GRANDPA sets after a forced change.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SetIdShift {
	/// First live set to move.
	pub from: SetId,
	/// Current set ID before settlement.
	pub through: SetId,
	/// Confirmed client offset applied to all live sets.
	pub delta: SetId,
}

impl SetIdShift {
	/// Whether settlement leaves the live set IDs unchanged.
	pub fn is_empty(self) -> bool {
		self.delta == 0
	}

	/// Current set ID after applying the confirmed offset.
	pub fn shifted_top(self) -> SetId {
		self.through.saturating_add(self.delta)
	}

	/// Move higher IDs first so overlapping destinations cannot overwrite sources.
	pub fn descending_moves(self) -> impl Iterator<Item = (SetId, SetId)> {
		(self.from..=self.through)
			.rev()
			.take_while(move |_| !self.is_empty())
			.map(move |old| (old, old.saturating_add(self.delta)))
	}
}

/// Parameters for recording a [`GrandpaSetRecord`] in [`GrandpaAuthoritySets`](crate::GrandpaAuthoritySets).
pub struct GrandpaSetInput<BlockNumber, AccountId> {
	/// Authority set ID to store.
	pub set_id: SetId,
	/// Session index in which this set was scheduled.
	pub session_index: u32,
	/// Block height at which this set takes effect (or forced median baseline).
	pub effective_block: BlockNumber,
	/// Block height at which this set actually enacts on-chain.
	pub enact_block: BlockNumber,
	/// Optional closing block height once replaced by a successor set.
	pub end_block: Option<BlockNumber>,
	/// Whether this set was scheduled via a forced `note_stalled` transition.
	pub is_forced: bool,
	/// Authority members `(optional_owner, authority_id, weight)`.
	pub members: Vec<(Option<AccountId>, AuthorityId, u64)>,
}

impl<BlockNumber: Copy, AccountId> GrandpaSetInput<BlockNumber, AccountId> {
	/// Construct a standard authority-set input where `enact_block == effective_block`
	/// and every member has a known validator owner.
	pub fn standard(
		set_id: SetId,
		session_index: u32,
		effective_block: BlockNumber,
		members: Vec<(AccountId, AuthorityId, u64)>,
	) -> Self {
		Self {
			set_id,
			session_index,
			effective_block,
			enact_block: effective_block,
			end_block: None,
			is_forced: false,
			members: members
				.into_iter()
				.map(|(owner, authority_id, weight)| (Some(owner), authority_id, weight))
				.collect(),
		}
	}
}

/// Optional block-author inherent payload carrying either a verified GRANDPA
/// commit anchor or an automatic state-challenge fraud proof.
#[derive(Clone, PartialEq, Eq, Encode, Decode, TypeInfo)]
#[cfg_attr(feature = "std", derive(Debug))]
pub enum ValidatorInherentPayload<AccountId, Header: HeaderT> {
	/// Anchor a weighted GRANDPA commit with GHOST ancestry headers.
	AnchorCommit {
		/// Authority set ID that signed the commit.
		set_id: SetId,
		/// GRANDPA round number of the commit.
		round: u64,
		/// Signed GRANDPA commit payload.
		commit: GrandpaCommit<Header>,
		/// Ancestor headers connecting descendant precommits back to the commit target.
		votes_ancestries: Vec<Header>,
	},
	/// Slash a validator whose submitted state-challenge digest diverges from the
	/// canonical block state root.
	ChallengeStateProof {
		/// Session index in which the challenged digest was submitted.
		session_index: u32,
		/// Challenge slot within the session.
		slot: u8,
		/// Offending validator account.
		offender: AccountId,
		/// Canonical header of the challenged block.
		header: Header,
		/// Minimal storage proof nodes visited by the 128-step trie walk.
		proof_nodes: Vec<Vec<u8>>,
	},
}

/// Wire-transparent `no_std` wrapper around [`sp_consensus_grandpa::Commit`]
/// providing `Debug` in WASM builds where `finality_grandpa::Commit` omits it.
#[derive(Clone, PartialEq, Eq, Encode, Decode, DecodeWithMemTracking, TypeInfo)]
#[cfg_attr(feature = "std", derive(Debug))]
pub struct GrandpaCommit<Header: HeaderT>(pub Commit<Header>);

#[cfg(not(feature = "std"))]
impl<Header: HeaderT> core::fmt::Debug for GrandpaCommit<Header> {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.debug_struct("GrandpaCommit")
			.field("target_hash", &self.0.target_hash)
			.field("target_number", &self.0.target_number)
			.field("precommits_len", &self.0.precommits.len())
			.finish()
	}
}

impl<Header: HeaderT> From<Commit<Header>> for GrandpaCommit<Header> {
	fn from(commit: Commit<Header>) -> Self {
		Self(commit)
	}
}

impl<Header: HeaderT> core::ops::Deref for GrandpaCommit<Header> {
	type Target = Commit<Header>;

	fn deref(&self) -> &Self::Target {
		&self.0
	}
}

impl<Header: HeaderT> core::ops::DerefMut for GrandpaCommit<Header> {
	fn deref_mut(&mut self) -> &mut Self::Target {
		&mut self.0
	}
}

/// Lifecycle state of a validator's escrowed bond.
#[derive(
	Clone,
	Copy,
	PartialEq,
	Eq,
	Debug,
	Encode,
	Decode,
	DecodeWithMemTracking,
	TypeInfo,
	MaxEncodedLen,
)]
pub enum ValidatorStatus {
	/// Active in or queued for the validator set.
	Active,
	/// Voluntarily exiting or dropped before promotion, waiting to unbond.
	ExitRequested,
	/// Removed from the active set due to offline threshold or proven offense.
	Kicked,
}

/// Escrowed bond record for a validator.
#[derive(
	Clone,
	PartialEq,
	Eq,
	Debug,
	Encode,
	Decode,
	DecodeWithMemTracking,
	TypeInfo,
	MaxEncodedLen,
)]
pub struct BondInfo<Balance, BlockNumber> {
	/// Escrowed bond balance held inside `BondEscrow`.
	pub amount: Balance,
	/// Session-aligned block height after which the bond becomes refundable once
	/// finality advances. `None` while active or still committed to sit.
	pub unlock_block: Option<BlockNumber>,
	/// Current lifecycle state.
	pub status: ValidatorStatus,
}

/// Reason a validator was kicked or slashed.
#[derive(
	Clone,
	Copy,
	PartialEq,
	Eq,
	Debug,
	Encode,
	Decode,
	DecodeWithMemTracking,
	TypeInfo,
	MaxEncodedLen,
)]
pub enum KickReason {
	/// Removed after consecutive unqualified sessions without slashing.
	Offline,
	/// Slashed and removed for GRANDPA equivocation.
	Equivocation,
	/// Slashed and removed for fraudulent state challenge submission.
	StateFraud,
	/// Slashed and removed via governance root intervention during a finality stall.
	StallSlash,
}

/// Highest finality target proven on-chain via verified GRANDPA commits.
#[derive(
	Clone,
	Copy,
	PartialEq,
	Eq,
	Debug,
	Default,
	Encode,
	Decode,
	DecodeWithMemTracking,
	TypeInfo,
	MaxEncodedLen,
)]
pub struct AnchoredFinalityState<BlockNumber> {
	/// Highest block number proven finalized on-chain.
	pub block_number: BlockNumber,
	/// Canonical block hash at `block_number`.
	pub block_hash: H256,
	/// Highest enacted GRANDPA authority set ID proven by `block_number`.
	pub set_id: SetId,
	/// Highest anchored round within `set_id`.
	pub round: u64,
}

/// Metadata and finality-progress counters for the sitting session.
#[derive(
	Clone,
	PartialEq,
	Eq,
	Debug,
	Encode,
	Decode,
	DecodeWithMemTracking,
	TypeInfo,
	MaxEncodedLen,
)]
pub struct SessionSnapshot<BlockNumber> {
	/// Session index covered by this snapshot.
	pub session_index: u32,
	/// Block number at which the session started.
	pub start_block: BlockNumber,
	/// Unpredictable session seed derived from parent hash and session index.
	pub seed: H256,
	/// Sum of paid weights of sitting active validators at session start.
	pub total_paid_weight: u64,
	/// Sum of effective GRANDPA weights of sitting active validators at session start.
	pub total_effective_weight: u64,
	/// Whether an anchored GRANDPA commit reached `start_block` during this session.
	pub finality_advanced: bool,
	/// Number of verified GRANDPA commits anchored during this session.
	pub anchor_count: u32,
	/// Whether this session was seeded mid-session by a runtime upgrade migration.
	pub is_migration_grace: bool,
}

/// Per-validator snapshot captured at session start.
#[derive(
	Clone,
	PartialEq,
	Eq,
	Debug,
	Encode,
	Decode,
	DecodeWithMemTracking,
	TypeInfo,
	MaxEncodedLen,
)]
pub struct SessionValidatorInfo {
	/// GRANDPA authority key used during this session.
	pub grandpa_id: AuthorityId,
	/// Paid stake weight used as numerator for session reward distribution.
	pub paid_weight: u64,
	/// Effective GRANDPA voting weight including zero-bond genesis transition weight.
	pub effective_weight: u64,
}

/// Readiness and urgency classification for a candidate GRANDPA commit inherent.
#[derive(
	Clone,
	Copy,
	PartialEq,
	Eq,
	Debug,
	Encode,
	Decode,
	DecodeWithMemTracking,
	TypeInfo,
	MaxEncodedLen,
)]
pub enum CommitInherentStatus {
	/// Valid commit that enacts a GRANDPA authority-set transition or records the
	/// first finality advancement of the sitting session.
	Urgent,
	/// Valid periodic commit advancing [`AnchoredFinality`](crate::AnchoredFinality)
	/// after satisfying interval and per-session rate limits.
	Periodic,
	/// Commit targets a future height or authority set, or is temporarily deferred
	/// solely by periodic anchor rate limits.
	NotYet,
	/// Commit is structurally invalid, stale, cryptographically bad, or blocked by
	/// an already-included inherent in the same block.
	Invalid,
}

/// Maximum unanchored standard GRANDPA authority-set transitions that a forced
/// `note_stalled` change may supersede before settlement.
pub const MAX_SUPERSEDED_STANDARD_SETS: u32 = 8;

/// One superseded standard set and up to nine rolled-over forced sets per client ID.
pub const MAX_DISCARDED_SETS_PER_ID: u32 = MAX_SUPERSEDED_STANDARD_SETS + 2;

/// Maximum live forced records shifted together when a window settles.
pub const MAX_UNSETTLED_FORCED_SETS: u32 = MAX_SUPERSEDED_STANDARD_SETS + 1;

/// Pre-verified GRANDPA commit outcome cached between inherent pre-dispatch and execution.
#[derive(
	CloneNoBound,
	PartialEqNoBound,
	EqNoBound,
	DebugNoBound,
	Encode,
	Decode,
	DecodeWithMemTracking,
	TypeInfo,
	MaxEncodedLen,
)]
#[scale_info(skip_type_params(MaxValidators))]
pub struct VerifiedCommit<AccountId, MaxValidators>
where
	AccountId: Clone + PartialEq + Eq + core::fmt::Debug,
	MaxValidators: Get<u32>,
{
	/// Upward `SetId` offset confirmed by this commit for an active [`ForcedSetWindow`].
	pub confirmed_delta: SetId,
	/// Whether window settlement is deferred until a commit closes [`UnsettledForcedSet`](crate::UnsettledForcedSet).
	pub defer_window_settlement: bool,
	/// Whether this commit was signed by the currently enacted live authority set.
	pub is_active_set: bool,
	/// Whether the commit target proves finality progress within the sitting session.
	pub advances_current_session: bool,
	/// Distinct authority keys that signed precommits in the commit.
	pub voter_count: u32,
	/// Non-equivocated validator accounts that signed precommits in the commit.
	pub voters: BoundedVec<AccountId, MaxValidators>,
}

/// Authority member entry inside a recorded GRANDPA authority set.
#[derive(
	Clone,
	PartialEq,
	Eq,
	Debug,
	Encode,
	Decode,
	DecodeWithMemTracking,
	TypeInfo,
	MaxEncodedLen,
)]
pub struct GrandpaSetMember<AccountId> {
	/// Ed25519 GRANDPA authority public key.
	pub authority_id: AuthorityId,
	/// Validator account owning `authority_id`, or `None` for unattributed or
	/// shared key authorities backfilled at migration and resolved via historical
	/// session proofs.
	pub owner: Option<AccountId>,
	/// Effective GRANDPA voting weight in this set.
	pub weight: u64,
}

/// Recorded GRANDPA authority set membership, weights, and enactment bounds.
#[derive(
	CloneNoBound,
	PartialEqNoBound,
	EqNoBound,
	DebugNoBound,
	Encode,
	Decode,
	DecodeWithMemTracking,
	TypeInfo,
	MaxEncodedLen,
)]
#[scale_info(skip_type_params(MaxAuthorities))]
pub struct GrandpaSetRecord<BlockNumber, AccountId, MaxAuthorities>
where
	BlockNumber: Clone + PartialEq + Eq + core::fmt::Debug,
	AccountId: Clone + PartialEq + Eq + core::fmt::Debug,
	MaxAuthorities: Get<u32>,
{
	/// Session index in which this authority set was scheduled.
	pub session_index: u32,
	/// Block height at which this set takes effect (or forced median baseline).
	pub effective_block: BlockNumber,
	/// Block height at which this authority set actually enacted on-chain.
	pub enact_block: BlockNumber,
	/// Block height at which the successor set replaces this set, if scheduled.
	pub end_block: Option<BlockNumber>,
	/// Whether this set was scheduled via a forced `note_stalled` transition.
	pub is_forced: bool,
	/// Sum of member weights in `members`.
	pub total_weight: u64,
	/// Authority members and their weights.
	pub members: BoundedVec<GrandpaSetMember<AccountId>, MaxAuthorities>,
}

/// Unanchored standard GRANDPA authority-set record archived when superseded by
/// a forced `note_stalled` change before finality settlement.
#[derive(
	CloneNoBound,
	PartialEqNoBound,
	EqNoBound,
	DebugNoBound,
	Encode,
	Decode,
	DecodeWithMemTracking,
	TypeInfo,
	MaxEncodedLen,
)]
#[scale_info(skip_type_params(MaxValidators))]
pub struct SupersededStandardSet<BlockNumber, AccountId, MaxValidators>
where
	BlockNumber: Clone + PartialEq + Eq + core::fmt::Debug,
	AccountId: Clone + PartialEq + Eq + core::fmt::Debug,
	MaxValidators: Get<u32>,
{
	/// Archived authority-set membership, weights, and enactment bounds.
	pub record: GrandpaSetRecord<BlockNumber, AccountId, MaxValidators>,
	/// Latest session index recorded in `pallet_grandpa::SetIdSession` for this set.
	pub last_session: u32,
}

/// Active post-forced-change `SetId` settlement window metadata tracking archived
/// standard authority sets in [`SupersededGrandpaSets`](crate::SupersededGrandpaSets).
#[derive(
	Clone,
	Copy,
	PartialEq,
	Eq,
	Debug,
	Encode,
	Decode,
	DecodeWithMemTracking,
	TypeInfo,
	MaxEncodedLen,
)]
pub struct ForcedSetWindow<BlockNumber> {
	/// Tentative on-chain `SetId` of the first unanchored forced change in this window.
	pub first_forced_set_id: SetId,
	/// Block height at which the latest scheduled forced change enacts.
	pub enact_block: BlockNumber,
	/// Number of archived standard authority sets currently stored in [`SupersededGrandpaSets`](crate::SupersededGrandpaSets).
	pub superseded_count: u32,
	/// Maximum possible client SetId offset, preserved across live window rollovers.
	pub max_offset: u32,
}

/// Input payload for `submit_grandpa_vote`.
#[derive(
	Clone,
	Copy,
	PartialEq,
	Eq,
	Debug,
	Encode,
	Decode,
	DecodeWithMemTracking,
	TypeInfo,
	MaxEncodedLen,
)]
pub struct GrandpaVoteInput<BlockNumber> {
	/// GRANDPA authority set ID under which the precommit was signed.
	pub set_id: SetId,
	/// GRANDPA round number of the precommit.
	pub round: u64,
	/// Target block hash of the precommit.
	pub target_hash: H256,
	/// Target block height of the precommit.
	pub target_number: BlockNumber,
}

/// Input payload for `submit_stall_prevote`.
#[derive(
	Clone,
	Copy,
	PartialEq,
	Eq,
	Debug,
	Encode,
	Decode,
	DecodeWithMemTracking,
	TypeInfo,
	MaxEncodedLen,
)]
pub struct StallPrevoteInput<BlockNumber> {
	/// Session index recording this stall-mode prevote.
	pub session_index: u32,
	/// GRANDPA authority set ID under which the prevote was signed.
	pub set_id: SetId,
	/// GRANDPA round number of the prevote.
	pub round: u64,
	/// Target block hash of the prevote.
	pub target_hash: H256,
	/// Target block height of the prevote.
	pub target_number: BlockNumber,
}

/// Input payload for `submit_state_proof`.
#[derive(
	Clone,
	PartialEq,
	Eq,
	Debug,
	Encode,
	Decode,
	DecodeWithMemTracking,
	TypeInfo,
	MaxEncodedLen,
)]
pub struct StateProofInput<BlockNumber> {
	/// Session index that scheduled this state challenge.
	pub session_index: u32,
	/// Challenge slot within the session (`0` or `1`).
	pub slot: u8,
	/// Scheduled challenge block height.
	pub challenge_block: BlockNumber,
	/// Canonical block hash at `challenge_block`.
	pub block_hash: H256,
	/// Computed 128-step state-tree random walk digest.
	pub digest: H256,
}

/// Stored state-tree challenge submission awaiting dispute expiry.
#[derive(
	Clone,
	PartialEq,
	Eq,
	Debug,
	Encode,
	Decode,
	DecodeWithMemTracking,
	TypeInfo,
	MaxEncodedLen,
)]
pub struct StateChallengeRecord<BlockNumber> {
	/// Block height whose state trie was challenged.
	pub challenge_block: BlockNumber,
	/// Canonical hash of `challenge_block`.
	pub block_hash: H256,
	/// Submitted 128-step trie-walk digest.
	pub digest: H256,
	/// Block height when the submission landed on-chain.
	pub submitted_at: BlockNumber,
	/// Set to `true` once proven fraudulent to block duplicate slashes.
	pub challenged: bool,
}

/// Recorded offline kick weight entry for the 24-hour rolling circuit breaker.
#[derive(
	Clone,
	Copy,
	PartialEq,
	Eq,
	Debug,
	Encode,
	Decode,
	DecodeWithMemTracking,
	TypeInfo,
	MaxEncodedLen,
)]
pub struct OfflineKickRecord<BlockNumber> {
	/// Block height at which the offline kick occurred.
	pub block: BlockNumber,
	/// Effective weight kicked at `block`.
	pub weight: u64,
}

/// Recorded stall prevote summary for governance inspection.
#[derive(
	Clone,
	Copy,
	PartialEq,
	Eq,
	Debug,
	Encode,
	Decode,
	DecodeWithMemTracking,
	TypeInfo,
	MaxEncodedLen,
)]
pub struct StallPrevoteRecord<BlockNumber> {
	/// GRANDPA authority set ID under which the prevote was signed.
	pub set_id: SetId,
	/// GRANDPA round number of the prevote.
	pub round: u64,
	/// Target block height of the prevote.
	pub target_number: BlockNumber,
	/// Target block hash of the prevote.
	pub target_hash: H256,
	/// Whether `target_hash` matched the canonical chain when recorded.
	pub is_canonical: bool,
	/// Block height when this prevote record was written on-chain.
	pub recorded_at: BlockNumber,
}
