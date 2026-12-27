use crate as pallet_validator;
use crate::{GrandpaInterface, SessionInterface, SetIdShift};
use codec::Encode;
use frame_support::{
	derive_impl, parameter_types,
	traits::{ConstU128, ConstU32, ConstU64, Contains, Get, Hooks, Time},
};
use finality_grandpa::SignedPrecommit;
use sp_consensus_grandpa::{
	localized_payload, AuthorityId, AuthorityList, AuthoritySignature, Commit, Message, Precommit,
	Prevote, SetId,
};
use sp_core::{ed25519, Pair, H256};
use sp_runtime::{
	traits::{BlakeTwo256, Hash as HashT},
	BuildStorage,
};
use sp_trie::{LayoutV1, MemoryDB, TrieDBMutBuilder, TrieMut};

pub type AccountId = u64;
pub type Balance = u128;
pub type Block = frame_system::mocking::MockBlock<Test>;

#[frame_support::runtime]
mod runtime {
	#[runtime::runtime]
	#[runtime::derive(
		RuntimeCall,
		RuntimeEvent,
		RuntimeError,
		RuntimeOrigin,
		RuntimeFreezeReason,
		RuntimeHoldReason,
		RuntimeSlashReason,
		RuntimeLockId,
		RuntimeTask,
		RuntimeViewFunction
	)]
	pub struct Test;

	#[runtime::pallet_index(0)]
	pub type System = frame_system::Pallet<Test>;

	#[runtime::pallet_index(1)]
	pub type Balances = pallet_balances::Pallet<Test>;

	#[runtime::pallet_index(2)]
	pub type Validator = pallet_validator::Pallet<Test>;
}

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
	type Block = Block;
	type BlockHashCount = ConstU64<2_400>;
	type DbWeight = frame_support::weights::constants::RocksDbWeight;
	type AccountId = AccountId;
	type AccountData = pallet_balances::AccountData<Balance>;
	type Lookup = sp_runtime::traits::IdentityLookup<AccountId>;
}

impl pallet_balances::Config for Test {
	type MaxLocks = ConstU32<10>;
	type MaxReserves = ();
	type ReserveIdentifier = [u8; 8];
	type Balance = Balance;
	type RuntimeEvent = RuntimeEvent;
	type DustRemoval = ();
	type ExistentialDeposit = ConstU128<1>;
	type AccountStore = System;
	type WeightInfo = ();
	type RuntimeHoldReason = RuntimeHoldReason;
	type RuntimeFreezeReason = RuntimeFreezeReason;
	type DoneSlashHandler = ();
}

parameter_types! {
	pub static MissingSessionKeys: alloc::collections::BTreeSet<AccountId> =
		alloc::collections::BTreeSet::new();
	pub static SittingValidators: alloc::vec::Vec<AccountId> = alloc::vec::Vec::new();
	pub static QueuedValidators: alloc::vec::Vec<AccountId> = alloc::vec::Vec::new();
	pub static CurrentSession: u32 = 0;
	pub static CurrentSetId: SetId = 0;
	pub static HasPendingGrandpaChange: bool = false;
	pub static PendingGrandpaEnactBlock: Option<u64> = None;
	pub static MockGrandpaStalled: Option<(u64, u64)> = None;
	pub static MockSetIdSession: alloc::collections::BTreeMap<SetId, u32> =
		alloc::collections::BTreeMap::new();
	pub static MockHistoricalRoots: alloc::collections::BTreeMap<u32, H256> =
		alloc::collections::BTreeMap::new();
	pub static NextGrandpaKeys: alloc::collections::BTreeMap<AccountId, AuthorityId> =
		alloc::collections::BTreeMap::new();
	pub static QueuedGrandpaKeys: alloc::vec::Vec<(AccountId, AuthorityId)> = alloc::vec::Vec::new();
	pub static CurrentTimestampMs: u64 = 10_000;
	pub static TreasuryDepositCount: u32 = 0;
	pub static UnqualifiedIdentities: alloc::collections::BTreeSet<AccountId> =
		alloc::collections::BTreeSet::new();
}

/// Deterministic ed25519 pair derived from a mock `AccountId`.
pub fn grandpa_pair(who: AccountId) -> ed25519::Pair {
	let mut seed = [0u8; 32];
	seed[..8].copy_from_slice(&who.to_le_bytes());
	seed[8..16].copy_from_slice(b"numenval");
	ed25519::Pair::from_seed(&seed)
}

/// Deterministic rotated ed25519 pair derived from a mock `AccountId` and rotation version.
pub fn rotated_grandpa_pair(who: AccountId, version: u64) -> ed25519::Pair {
	let mut seed = [0u8; 32];
	seed[..8].copy_from_slice(&who.to_le_bytes());
	seed[8..16].copy_from_slice(b"numenrot");
	seed[16..24].copy_from_slice(&version.to_le_bytes());
	ed25519::Pair::from_seed(&seed)
}

pub fn set_has_pending_grandpa_change(pending: bool) {
	PendingGrandpaEnactBlock::set(None);
	HasPendingGrandpaChange::set(pending);
}

pub fn grandpa_id(who: AccountId) -> AuthorityId {
	AuthorityId::from(grandpa_pair(who).public())
}

pub fn rotated_grandpa_id(who: AccountId, version: u64) -> AuthorityId {
	AuthorityId::from(rotated_grandpa_pair(who, version).public())
}

pub fn sign_precommit_with(
	pair: &ed25519::Pair,
	round: u64,
	set_id: SetId,
	target_hash: H256,
	target_number: u64,
) -> AuthoritySignature {
	let msg = Message::<<Block as sp_runtime::traits::Block>::Header>::Precommit(
		Precommit::<<Block as sp_runtime::traits::Block>::Header> {
			target_hash,
			target_number,
		},
	);
	let payload = localized_payload(round, set_id, &msg);
	AuthoritySignature::from(pair.sign(&payload))
}

pub fn sign_precommit(
	who: AccountId,
	round: u64,
	set_id: SetId,
	target_hash: H256,
	target_number: u64,
) -> AuthoritySignature {
	sign_precommit_with(&grandpa_pair(who), round, set_id, target_hash, target_number)
}

pub fn sign_prevote_with(
	pair: &ed25519::Pair,
	round: u64,
	set_id: SetId,
	target_hash: H256,
	target_number: u64,
) -> AuthoritySignature {
	let msg = Message::<<Block as sp_runtime::traits::Block>::Header>::Prevote(
		Prevote::<<Block as sp_runtime::traits::Block>::Header> {
			target_hash,
			target_number,
		},
	);
	let payload = localized_payload(round, set_id, &msg);
	AuthoritySignature::from(pair.sign(&payload))
}

pub fn sign_prevote(
	who: AccountId,
	round: u64,
	set_id: SetId,
	target_hash: H256,
	target_number: u64,
) -> AuthoritySignature {
	sign_prevote_with(&grandpa_pair(who), round, set_id, target_hash, target_number)
}

pub fn sign_state_proof_with(
	pair: &ed25519::Pair,
	session_index: u32,
	slot: u8,
	challenge_block: u32,
	block_hash: H256,
	digest: H256,
) -> AuthoritySignature {
	let payload = pallet_validator::state_challenge_payload(
		session_index,
		slot,
		challenge_block,
		block_hash,
		digest,
	);
	AuthoritySignature::from(pair.sign(&payload))
}

pub fn sign_state_proof(
	who: AccountId,
	session_index: u32,
	slot: u8,
	challenge_block: u32,
	block_hash: H256,
	digest: H256,
) -> AuthoritySignature {
	sign_state_proof_with(
		&grandpa_pair(who),
		session_index,
		slot,
		challenge_block,
		block_hash,
		digest,
	)
}

pub fn effective_next_grandpa_id(who: AccountId) -> Option<AuthorityId> {
	if MissingSessionKeys::get().contains(&who) {
		return None;
	}
	Some(NextGrandpaKeys::get().get(&who).cloned().unwrap_or_else(|| grandpa_id(who)))
}

pub struct MockSession;

impl MockSession {
	fn effective_queued_keys() -> alloc::vec::Vec<(AccountId, AuthorityId)> {
		let queued = QueuedGrandpaKeys::get();
		if !queued.is_empty() {
			return queued;
		}
		let missing = MissingSessionKeys::get();
		QueuedValidators::get()
			.into_iter()
			.filter(|who| !missing.contains(who))
			.map(|who| (who, grandpa_id(who)))
			.collect()
	}
}

impl SessionInterface<AccountId> for MockSession {
	fn next_grandpa_key(who: &AccountId) -> Option<AuthorityId> {
		effective_next_grandpa_id(*who)
	}

	fn keys_match_queued(validators: &[AccountId]) -> bool {
		let baseline = Self::effective_queued_keys();
		if baseline.len() != validators.len() {
			return false;
		}
		baseline.iter().zip(validators.iter()).all(|((q_who, q_id), who)| {
			q_who == who && effective_next_grandpa_id(*who).as_ref() == Some(q_id)
		})
	}

	fn validators() -> alloc::vec::Vec<AccountId> {
		SittingValidators::get()
	}

	fn queued_validators() -> alloc::vec::Vec<AccountId> {
		QueuedValidators::get()
	}

	fn queued_grandpa_keys() -> alloc::vec::Vec<(AccountId, AuthorityId)> {
		Self::effective_queued_keys()
	}

	fn current_index() -> u32 {
		CurrentSession::get()
	}
}

impl GrandpaInterface<u64> for MockSession {
	fn current_grandpa_set_id() -> SetId {
		CurrentSetId::get()
	}

	fn has_pending_grandpa_change() -> bool {
		HasPendingGrandpaChange::get()
	}

	fn max_grandpa_set_id_session_entries() -> u64 {
		4_036
	}

	fn grandpa_stalled() -> Option<(u64, u64)> {
		MockGrandpaStalled::get()
	}

	fn init_grandpa_genesis_authorities(_authorities: AuthorityList) {}

	fn schedule_grandpa_change(
		_next_authorities: AuthorityList,
		delay: u64,
		forced_median: Option<u64>,
	) -> bool {
		if HasPendingGrandpaChange::get() {
			return false;
		}
		HasPendingGrandpaChange::set(true);
		if forced_median.is_some() && delay > 0 {
			PendingGrandpaEnactBlock::set(Some(System::block_number().saturating_add(delay)));
		} else {
			PendingGrandpaEnactBlock::set(None);
		}
		true
	}

	fn finish_grandpa_change(
		new_set_id: SetId,
		discard_set_ids: Option<core::ops::RangeInclusive<SetId>>,
	) {
		MockGrandpaStalled::set(None);
		if let Some(range) = discard_set_ids {
			MockSetIdSession::mutate(|map| {
				for discarded in range {
					map.remove(&discarded);
				}
			});
		}
		CurrentSetId::set(new_set_id);
	}

	fn set_grandpa_set_session(set_id: SetId, session_index: u32) {
		MockSetIdSession::mutate(|map| {
			map.insert(set_id, session_index);
		});
	}

	fn remove_grandpa_set_session(set_id: SetId) {
		MockSetIdSession::mutate(|map| {
			map.remove(&set_id);
		});
	}

	fn grandpa_set_last_session(set_id: SetId) -> Option<u32> {
		MockSetIdSession::get()
			.get(&set_id)
			.copied()
			.or_else(|| crate::GrandpaAuthoritySets::<Test>::get(set_id).map(|r| r.session_index))
	}

	fn historical_stored_range() -> Option<(u32, u32)> {
		let roots = MockHistoricalRoots::get();
		Some((*roots.keys().next()?, roots.keys().next_back()?.saturating_add(1)))
	}

	fn prune_historical_sessions_up_to(up_to: u32) {
		MockHistoricalRoots::mutate(|roots| roots.retain(|session, _| *session >= up_to));
	}

	fn restore_and_shift_grandpa_sets(shift: SetIdShift, restored_sessions: &[(SetId, u32)]) {
		if shift.is_empty() {
			return;
		}
		let mut map = MockSetIdSession::get();
		for (old_id, new_id) in shift.descending_moves() {
			if let Some(sess) = map.remove(&old_id) {
				map.insert(new_id, sess);
			}
		}
		for &(restored_id, sess) in restored_sessions {
			map.insert(restored_id, sess);
		}
		MockSetIdSession::set(map);
		CurrentSetId::set(shift.shifted_top());
	}
}

pub struct MockTreasuryDeposit;
impl crate::OnTreasuryDeposit for MockTreasuryDeposit {
	fn on_treasury_deposit() {
		TreasuryDepositCount::mutate(|c| *c = c.saturating_add(1));
	}
}

pub struct MockTime;
impl Time for MockTime {
	type Moment = u64;

	fn now() -> u64 {
		CurrentTimestampMs::get()
	}
}

pub struct MockIdentityGate;
impl Contains<AccountId> for MockIdentityGate {
	fn contains(who: &AccountId) -> bool {
		!UnqualifiedIdentities::get().contains(who)
	}
}

#[cfg(feature = "runtime-benchmarks")]
pub struct MockBenchmarkHelper;
#[cfg(feature = "runtime-benchmarks")]
impl pallet_validator::BenchmarkHelper<AccountId> for MockBenchmarkHelper {
	fn make_eligible(_who: &AccountId) {}
	fn set_grandpa_authorities(_authorities: AuthorityList) {}
	fn set_session_validators(validators: &[AccountId]) {
		SittingValidators::set(validators.to_vec());
		QueuedValidators::set(validators.to_vec());
	}
}

pub const ALICE: AccountId = 1;
pub const BOB: AccountId = 2;
pub const CHARLIE: AccountId = 3;
pub const DAVE: AccountId = 4;
pub const EVE: AccountId = 5;
pub const FERDIE: AccountId = 6;
pub const HEIDI: AccountId = 7;
pub const GRACE: AccountId = 8;
pub const BOND_ESCROW: AccountId = 98;
pub const REWARD_POT: AccountId = 99;
pub const TREASURY: AccountId = 100;

pub const TEST_EXTERNAL_VALUE_BYTE: u8 = 0xEF;
pub const TEST_EXTERNAL_VALUE_LEN: usize = 4096;

impl pallet_validator::Config for Test {
	type Currency = Balances;
	type SessionInterface = MockSession;
	type OnTreasuryDeposit = MockTreasuryDeposit;
	type TimeProvider = MockTime;
	type SessionPeriod = ConstU64<20>;
	type SessionOffset = ConstU64<0>;
	type BondEscrow = ConstU64<BOND_ESCROW>;
	type RewardPot = ConstU64<REWARD_POT>;
	type TreasuryAccount = ConstU64<TREASURY>;
	type MinBond = ConstU128<200_000>;
	type WeightUnit = ConstU128<1_000>;
	type IdentityGate = MockIdentityGate;
	type UnbondingDuration = ConstU64<40>;
	type MaxUnbondingPayoutsPerSession = ConstU32<2>;
	type MaxValidators = ConstU32<8>;
	type MaxVotesAncestries = ConstU32<16>;
	type CommitAnchorInterval = ConstU64<10>;
	type StateChallengeDeadlineMs = ConstU64<60_000>;
	type StateChallengeMaxBlockDelay = ConstU64<3>;
	type StateDisputeWindow = ConstU64<60>;
	type MaxStateProofNodes = ConstU32<2_048>;
	type MaxStateProofNodeSize = ConstU32<2_048>;
	type OfflineThreshold = ConstU32<6>;
	type OfflineKickWindow = ConstU64<100>;
	type MinActiveValidatorsForOfflineKick = ConstU32<4>;
	type RejoinCooldownPeriod = ConstU64<20>;
	type UnsignedPriority = ConstU64<{ u64::MAX / 2 }>;
	type WeightInfo = ();
	#[cfg(feature = "runtime-benchmarks")]
	type BenchmarkHelper = MockBenchmarkHelper;
}

pub fn block_hash_for(n: u64) -> H256 {
	BlakeTwo256::hash_of(&(b"mock-block", n))
}

pub fn new_test_ext(balances: Vec<(AccountId, Balance)>) -> sp_io::TestExternalities {
	MissingSessionKeys::set(alloc::collections::BTreeSet::new());
	UnqualifiedIdentities::set(alloc::collections::BTreeSet::new());
	SittingValidators::set(alloc::vec::Vec::new());
	QueuedValidators::set(alloc::vec::Vec::new());
	CurrentSession::set(0);
	CurrentSetId::set(0);
	HasPendingGrandpaChange::set(false);
	PendingGrandpaEnactBlock::set(None);
	MockGrandpaStalled::set(None);
	MockSetIdSession::set(alloc::collections::BTreeMap::from([(0, 0)]));
	MockHistoricalRoots::set(alloc::collections::BTreeMap::new());
	NextGrandpaKeys::set(alloc::collections::BTreeMap::new());
	QueuedGrandpaKeys::set(alloc::vec::Vec::new());
	CurrentTimestampMs::set(10_000);
	TreasuryDepositCount::set(0);

	let mut t = frame_system::GenesisConfig::<Test>::default()
		.build_storage()
		.unwrap();
	pallet_balances::GenesisConfig::<Test> {
		balances,
		..Default::default()
	}
	.assimilate_storage(&mut t)
	.unwrap();
	let mut ext: sp_io::TestExternalities = t.into();
	ext.register_extension(sp_keystore::KeystoreExt::new(
		sp_keystore::testing::MemoryKeystore::new(),
	));
	ext.execute_with(|| {
		System::initialize(&1, &block_hash_for(0), &Default::default());
		Validator::on_initialize(1);
	});
	ext
}

/// Advance block by block using the real hook order (`on_finalize(prev)` ->
/// `System::initialize(next)` -> `on_initialize(next)` -> timestamp inherent).
pub fn run_to_block_with_step(target: u64, step_ms: u64) {
	while System::block_number() < target {
		let prev = System::block_number();
		Validator::on_finalize(prev);
		if PendingGrandpaEnactBlock::get().is_some_and(|enact| prev >= enact) {
			PendingGrandpaEnactBlock::set(None);
			HasPendingGrandpaChange::set(false);
		}
		System::on_finalize(prev);
		let hash_count: u64 = <Test as frame_system::Config>::BlockHashCount::get();
		let to_remove = prev.saturating_sub(hash_count).saturating_sub(1);
		if to_remove != 0 {
			frame_system::BlockHash::<Test>::remove(to_remove);
		}
		Validator::do_try_state().expect("validator state invariants must hold");
		let next = prev + 1;
		System::initialize(&next, &block_hash_for(prev), &Default::default());
		Validator::on_initialize(next);
		CurrentTimestampMs::set(CurrentTimestampMs::get().saturating_add(step_ms));
	}
}

pub fn run_to_block(target: u64) {
	run_to_block_with_step(target, 10_000);
}

fn rotate_session_state(
	ending_index: u32,
	queued: &mut alloc::vec::Vec<AccountId>,
) -> (
	u32,
	alloc::vec::Vec<(AccountId, AuthorityId)>,
	Option<alloc::vec::Vec<AccountId>>,
) {
	<crate::Pallet<Test> as pallet_session::SessionManager<AccountId>>::end_session(ending_index);
	let next_index = ending_index + 1;
	CurrentSession::set(next_index);
	SittingValidators::set(queued.clone());
	QueuedValidators::set(queued.clone());
	let sitting_keys = MockSession::queued_grandpa_keys();
	<crate::Pallet<Test> as pallet_session::SessionManager<AccountId>>::start_session(next_index);

	let planned =
		<crate::Pallet<Test> as pallet_session::SessionManager<AccountId>>::new_session(
			next_index + 1,
		);
	if let Some(ref next_set) = planned {
		*queued = next_set.clone();
	}
	QueuedValidators::set(queued.clone());
	let next_keys: alloc::vec::Vec<(AccountId, AuthorityId)> = queued
		.iter()
		.filter_map(|who| effective_next_grandpa_id(*who).map(|id| (*who, id)))
		.collect();
	QueuedGrandpaKeys::set(next_keys);
	(next_index, sitting_keys, planned)
}

/// Begin a session rotation up through `on_new_grandpa_session` scheduling, leaving
/// `HasPendingGrandpaChange` true when a GRANDPA change was scheduled so callers
/// can inspect or execute extrinsics before `enact_pending_grandpa_change`.
pub fn begin_session_rotation(
	ending_index: u32,
	queued: &mut alloc::vec::Vec<AccountId>,
) -> Option<alloc::vec::Vec<AccountId>> {
	let (next_index, sitting_keys, planned) = rotate_session_state(ending_index, queued);
	let cur_set = CurrentSetId::get();
	if crate::GrandpaAuthoritySets::<Test>::contains_key(cur_set) {
		Validator::on_new_grandpa_session(
			false,
			sitting_keys.iter().map(|(who, id)| (who, id.clone())),
		);
	} else if !sitting_keys.is_empty()
		&& crate::StalledSessions::<Test>::get() == 0
		&& !crate::UnsettledForcedSet::<Test>::exists()
		&& !HasPendingGrandpaChange::get()
	{
		Validator::seed_initial_grandpa_set(
			cur_set,
			next_index,
			System::block_number(),
			sitting_keys.iter().map(|(who, id)| (who, id.clone())),
		);
	} else {
		MockSession::set_grandpa_set_session(cur_set, next_index);
	}
	planned
}

/// Complete any pending GRANDPA authority change scheduled during `begin_session_rotation`.
pub fn enact_pending_grandpa_change() {
	PendingGrandpaEnactBlock::set(None);
	HasPendingGrandpaChange::set(false);
}

/// Simulates `pallet_session::rotate_session` followed by `Grandpa::on_finalize` zero-delay enactment.
pub fn rotate_session(
	ending_index: u32,
	queued: &mut alloc::vec::Vec<AccountId>,
) -> Option<alloc::vec::Vec<AccountId>> {
	let planned = begin_session_rotation(ending_index, queued);
	enact_pending_grandpa_change();
	planned
}

/// Simulate a session boundary with a forced GRANDPA authority change.
pub fn forced_rotate(
	ending_index: u32,
	queued: &mut alloc::vec::Vec<AccountId>,
	median: u64,
	delay: u64,
) -> SetId {
	let (_next_index, sitting_keys, _) = rotate_session_state(ending_index, queued);
	MockGrandpaStalled::set(Some((delay, median)));
	Validator::on_new_grandpa_session(
		false,
		sitting_keys.iter().map(|(who, id)| (who, id.clone())),
	);
	if PendingGrandpaEnactBlock::get().is_none() {
		enact_pending_grandpa_change();
	}
	CurrentSetId::get()
}

pub type MockHeader = <Block as sp_runtime::traits::Block>::Header;

pub fn build_commit(
	voters: &[AccountId],
	set_id: SetId,
	target_number: u64,
	round: u64,
) -> (
	crate::GrandpaCommit<MockHeader>,
	frame_support::BoundedVec<MockHeader, <Test as pallet_validator::Config>::MaxVotesAncestries>,
) {
	let target_hash = block_hash_for(target_number);
	let precommits = voters
		.iter()
		.map(|&who| SignedPrecommit {
			precommit: Precommit::<MockHeader> {
				target_hash,
				target_number,
			},
			signature: sign_precommit(who, round, set_id, target_hash, target_number),
			id: grandpa_id(who),
		})
		.collect();
	(
		crate::GrandpaCommit(Commit::<MockHeader> {
			target_hash,
			target_number,
			precommits,
		}),
		frame_support::BoundedVec::default(),
	)
}

/// Build an in-memory LayoutV1 trie with `count` keys and return `(state_root, expected_digest, proof_nodes)`.
pub fn build_test_trie_and_proof(
	count: u32,
	block_hash: H256,
	session_index: u32,
	slot: u8,
	who: AccountId,
) -> (H256, H256, crate::ProofNodesOf<Test>) {
	let mut db = MemoryDB::<BlakeTwo256>::default();
	let mut root = H256::zero();
	{
		let mut trie = TrieDBMutBuilder::<LayoutV1<BlakeTwo256>>::new(&mut db, &mut root).build();
		for i in 0..count {
			let key = sp_crypto_hashing::blake2_256(&("k", i).encode());
			let val = if i == 0 {
				alloc::vec![TEST_EXTERNAL_VALUE_BYTE; TEST_EXTERNAL_VALUE_LEN]
			} else {
				sp_crypto_hashing::blake2_256(&("v", i).encode()).to_vec()
			};
			trie.insert(&key, &val).unwrap();
		}
	}

	let (expected, raw_nodes) = pallet_validator::compute_state_challenge_digest_with_proof(
		&db,
		root,
		block_hash,
		session_index,
		slot,
		&who.encode(),
	)
	.unwrap();

	let nodes: crate::ProofNodesOf<Test> = raw_nodes
		.into_iter()
		.map(|n| crate::ProofNodeOf::<Test>::try_from(n).unwrap())
		.collect::<alloc::vec::Vec<_>>()
		.try_into()
		.unwrap();

	(root, expected, nodes)
}
