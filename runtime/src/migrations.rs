//! Runtime upgrade migrations burning unallocated genesis treasury supply and
//! migrating validator staking to escrowed v1 storage.

use alloc::{
	collections::{BTreeMap, BTreeSet},
	vec::Vec,
};
use frame_support::{
	__private::log,
	migrations::VersionedMigration,
	traits::{
		fungible::{Inspect, Mutate},
		tokens::{Fortitude, Precision, Preservation},
		Currency, Defensive, LockableCurrency, UncheckedOnRuntimeUpgrade,
	},
	weights::Weight,
};
use sp_runtime::traits::Zero;

use crate::{
	configs::{HalvingInterval, InitialReward, TreasuryAccount},
	AccountId, Balance, Balances, BlockNumber, BlockReward, Runtime, System, Treasury, UNIT,
};

const LOG_TARGET: &str = "runtime::migration";

/// Unallocated genesis treasury endowment burned on upgrade.
pub const TREASURY_GENESIS_BURN: Balance = 538_000_000 * UNIT;

/// Non-burned genesis supply retained across airdrop and disbursed treasury spends.
pub const RETAINED_GENESIS_SUPPLY: Balance = 62_000_000 * UNIT;

/// Gross block reward paid before the tokenomics upgrade.
pub const LEGACY_BLOCK_REWARD: Balance = 16 * UNIT;

/// Lifetime supply ceiling across retained genesis coins and mined rewards.
pub const MAX_SUPPLY: Balance = 1_000_000_000 * UNIT;

const NEW_BLOCK_REWARD: Balance = 40 * UNIT;
const BURN_PER_BLOCK: Balance = 10 * UNIT;

const fn unburned_emission_from_one() -> Balance {
	let interval = HalvingInterval::get() as u128;
	let initial = InitialReward::get();
	let mut total = (interval - 1) * initial;
	let mut reward = initial / 2;
	while reward > 0 {
		total += interval * reward;
		reward /= 2;
	}
	total
}

const TOTAL_FROM_BLOCK_1: Balance = unburned_emission_from_one();

const _: () = assert!(NEW_BLOCK_REWARD == InitialReward::get());
const _: () = assert!(TOTAL_FROM_BLOCK_1 == 999_999_959_999_999_999_762_500_000);

/// Cutoff block height `BurnUntil` when upgrading after `parent_height` blocks
/// mined under `LEGACY_BLOCK_REWARD`.
pub fn burn_until_for_parent(parent_height: BlockNumber) -> BlockNumber {
	let h = u128::from(parent_height);
	let remaining_schedule = TOTAL_FROM_BLOCK_1.saturating_sub(h.saturating_mul(NEW_BLOCK_REWARD));
	let unburned_lifetime = RETAINED_GENESIS_SUPPLY
		.saturating_add(h.saturating_mul(LEGACY_BLOCK_REWARD))
		.saturating_add(remaining_schedule);
	let excess = unburned_lifetime.saturating_sub(MAX_SUPPLY);
	let burn_blocks = u32::try_from(excess.div_ceil(BURN_PER_BLOCK)).unwrap_or(u32::MAX);
	parent_height.saturating_add(1).saturating_add(burn_blocks)
}

/// Inner v0 to v1 migration logic wrapped by [`BurnGenesisTreasuryAndSetBurnUntil`].
pub struct InnerBurnGenesisTreasury;

impl UncheckedOnRuntimeUpgrade for InnerBurnGenesisTreasury {
	fn on_runtime_upgrade() -> Weight {
		let db = <Runtime as frame_system::Config>::DbWeight::get();
		if !pallet_reward::BurnUntil::<Runtime>::get().is_zero() {
			log::info!(target: LOG_TARGET, "BurnUntil already set, skipping treasury burn");
			return db.reads(1);
		}

		let parent_height = System::block_number();
		if parent_height >= HalvingInterval::get() {
			frame_support::defensive!("upgrade height reached first halving interval");
			log::error!(
				target: LOG_TARGET,
				"skipping genesis treasury burn at height {} past first halving",
				parent_height,
			);
			return db.reads(2);
		}

		let treasury = TreasuryAccount::get();
		let reducible = <Balances as Inspect<AccountId>>::reducible_balance(
			&treasury,
			Preservation::Preserve,
			Fortitude::Polite,
		);
		if reducible < TREASURY_GENESIS_BURN {
			log::error!(
				target: LOG_TARGET,
				"treasury reducible balance {} below 538M burn floor",
				reducible,
			);
			return db.reads(3);
		}

		if <Balances as Mutate<AccountId>>::burn_from(
			&treasury,
			TREASURY_GENESIS_BURN,
			Preservation::Preserve,
			Precision::Exact,
			Fortitude::Polite,
		)
		.defensive()
		.is_err()
		{
			log::error!(target: LOG_TARGET, "failed to burn 538M NUMN from treasury");
			return db.reads(3);
		}

		// Executive runs custom migrations before Treasury::on_initialize, so
		// resync Deactivated immediately to keep active_issuance accurate.
		let deactivated = pallet_treasury::Deactivated::<Runtime>::get();
		let pot = Treasury::pot();
		if pot != deactivated {
			<Balances as Currency<AccountId>>::reactivate(deactivated);
			<Balances as Currency<AccountId>>::deactivate(pot);
			pallet_treasury::Deactivated::<Runtime>::put(pot);
		}

		let burn_until = burn_until_for_parent(parent_height);
		pallet_reward::BurnUntil::<Runtime>::put(burn_until);
		log::info!(
			target: LOG_TARGET,
			"burned 538M genesis treasury at parent {} and set BurnUntil to {}",
			parent_height,
			burn_until,
		);
		db.reads_writes(6, 5)
	}

	#[cfg(feature = "try-runtime")]
	fn pre_upgrade() -> Result<alloc::vec::Vec<u8>, sp_runtime::TryRuntimeError> {
		let prior_burn_until = pallet_reward::BurnUntil::<Runtime>::get();
		let treasury = TreasuryAccount::get();
		let reducible = <Balances as Inspect<AccountId>>::reducible_balance(
			&treasury,
			Preservation::Preserve,
			Fortitude::Polite,
		);
		let parent = System::block_number();

		frame_support::ensure!(
			prior_burn_until.is_zero(),
			"BurnUntil must be zero before v0 to v1 migration"
		);
		frame_support::ensure!(
			parent < HalvingInterval::get(),
			"upgrade height must precede first halving interval"
		);
		frame_support::ensure!(
			reducible >= TREASURY_GENESIS_BURN,
			"treasury reducible balance fell below 538M NUMN"
		);

		let state = PreUpgradeState {
			free: Balances::free_balance(&treasury),
			issuance: Balances::total_issuance(),
			parent,
		};
		Ok(codec::Encode::encode(&state))
	}

	#[cfg(feature = "try-runtime")]
	fn post_upgrade(state: alloc::vec::Vec<u8>) -> Result<(), sp_runtime::TryRuntimeError> {
		let pre = <PreUpgradeState as codec::Decode>::decode(&mut &state[..])
			.map_err(|_| "pre_upgrade state failed to decode")?;

		let treasury = TreasuryAccount::get();
		frame_support::ensure!(
			Some(Balances::free_balance(&treasury)) == pre.free.checked_sub(TREASURY_GENESIS_BURN),
			"treasury free balance did not drop by 538M NUMN"
		);
		frame_support::ensure!(
			Some(Balances::total_issuance()) == pre.issuance.checked_sub(TREASURY_GENESIS_BURN),
			"total issuance did not drop by 538M NUMN"
		);
		frame_support::ensure!(
			pallet_treasury::Deactivated::<Runtime>::get() == Treasury::pot(),
			"treasury Deactivated out of sync with pot"
		);
		frame_support::ensure!(
			pallet_reward::BurnUntil::<Runtime>::get() == burn_until_for_parent(pre.parent),
			"BurnUntil does not match parent block height"
		);
		Ok(())
	}
}

/// Versioned v0 to v1 migration on `BlockReward`.
pub type BurnGenesisTreasuryAndSetBurnUntil = VersionedMigration<
	0,
	1,
	InnerBurnGenesisTreasury,
	BlockReward,
	<Runtime as frame_system::Config>::DbWeight,
>;

#[cfg(feature = "try-runtime")]
fn raw_next_keys_lengths() -> Vec<usize> {
	let prefix = frame_support::storage::storage_prefix(b"Session", b"NextKeys").to_vec();
	frame_support::storage::PrefixIterator::<usize>::new(
		prefix.clone(),
		prefix,
		|_key, raw_val| Ok(raw_val.len()),
	)
	.collect()
}

#[cfg(feature = "try-runtime")]
#[derive(codec::Encode, codec::Decode)]
struct ValidatorMigrationPreState {
	total_locks: u32,
	active_locks: u32,
	prior_next_keys_count: u32,
	prior_queued_keys_count: u32,
	prior_burn_until: BlockNumber,
	total_issuance_before: Balance,
	inactive_before: Balance,
	treasury_deactivated_before: Balance,
	escrow_before: Balance,
	prior_lock_accounts: Vec<AccountId>,
}

#[cfg(feature = "try-runtime")]
#[derive(codec::Encode, codec::Decode)]
struct PreUpgradeState {
	free: Balance,
	issuance: Balance,
	parent: BlockNumber,
}

/// Legacy 64-byte `SessionKeys` layout (`grandpa` plus `im_online`) used for
/// one-shot key shrinking via `pallet_session::Pallet::upgrade_keys`.
#[derive(Clone, PartialEq, Eq, Debug, codec::Encode, codec::Decode)]
pub struct LegacySessionKeys {
	/// Ed25519 GRANDPA authority public key.
	pub grandpa: sp_consensus_grandpa::AuthorityId,
	/// Retired 32-byte `ImOnline` public key discarded during upgrade.
	pub im_online: [u8; 32],
}

const LEGACY_IM_ONLINE_KEY_TYPE: sp_core::crypto::KeyTypeId =
	sp_core::crypto::KeyTypeId(*b"imon");

impl sp_runtime::traits::OpaqueKeys for LegacySessionKeys {
	type KeyTypeIdProviders = ();

	fn key_ids() -> &'static [sp_core::crypto::KeyTypeId] {
		&[sp_consensus_grandpa::KEY_TYPE, LEGACY_IM_ONLINE_KEY_TYPE]
	}

	fn get_raw(&self, i: sp_core::crypto::KeyTypeId) -> &[u8] {
		match i {
			sp_consensus_grandpa::KEY_TYPE => self.grandpa.as_ref(),
			LEGACY_IM_ONLINE_KEY_TYPE => &self.im_online[..],
			_ => &[],
		}
	}

	fn ownership_proof_is_valid(&self, _: &[u8], _: &[u8]) -> bool {
		false
	}
}

const LEGACY_VALIDATOR_LOCK_ID: frame_support::traits::LockIdentifier = *b"validatr";

mod v0 {
	use super::*;
	use frame_support::{pallet_prelude::OptionQuery, Blake2_128Concat};

	#[derive(Clone, PartialEq, Eq, Debug, codec::Encode, codec::Decode)]
	pub struct LegacyLockInfo {
		pub amount: Balance,
		pub lock_block: BlockNumber,
		pub expiry_block: BlockNumber,
		pub status: pallet_validator::ValidatorStatus,
	}

	#[frame_support::storage_alias]
	pub type ValidatorLocks<T: pallet_validator::Config> = StorageMap<
		pallet_validator::Pallet<T>,
		Blake2_128Concat,
		<T as frame_system::Config>::AccountId,
		LegacyLockInfo,
		OptionQuery,
	>;

	#[frame_support::storage_alias]
	pub type EquivocationThisSession<T: pallet_validator::Config> = StorageMap<
		pallet_validator::Pallet<T>,
		Blake2_128Concat,
		<T as frame_system::Config>::AccountId,
		(),
		OptionQuery,
	>;

	#[frame_support::storage_alias]
	pub type EquivocatedSessions<T: pallet_validator::Config> = StorageMap<
		pallet_validator::Pallet<T>,
		Blake2_128Concat,
		(u32, <T as frame_system::Config>::AccountId),
		(),
		OptionQuery,
	>;
}

const LEGACY_VALIDATOR_STORAGE_ITEMS: &[&[u8]] = &[
	b"OfflineThisSession",
	b"StakeExemptAccounts",
	b"LastOfflineKick",
	b"ExemptGrantedSession",
	b"EquivocationThisSession",
	b"StateFraudThisSession",
	b"ReportedEquivocations",
	b"EquivocatedSessions",
];

struct WeightCounter {
	reads: u64,
	writes: u64,
}

impl WeightCounter {
	fn new() -> Self {
		Self { reads: 0, writes: 0 }
	}

	fn add(&mut self, r: u64, w: u64) {
		self.reads = self.reads.saturating_add(r);
		self.writes = self.writes.saturating_add(w);
	}
}

fn backfill_equivocated_set_ids(
	counter: &mut WeightCounter,
) -> Option<sp_consensus_grandpa::SetId> {
	let mut set_id_sessions: Vec<(sp_consensus_grandpa::SetId, u32)> =
		pallet_grandpa::SetIdSession::<Runtime>::iter().collect();
	counter.add(u64::try_from(set_id_sessions.len()).unwrap_or(0).saturating_add(1), 0);
	set_id_sessions.sort_by_key(|(set_id, _)| *set_id);
	let min_set_id = set_id_sessions.first().map(|(set_id, _)| *set_id);

	for ((eq_session, who), ()) in v0::EquivocatedSessions::<Runtime>::drain() {
		counter.add(1, 1);
		let Some((pos, &(set_id, _))) = set_id_sessions
			.iter()
			.enumerate()
			.find(|(_, (_, last_sess))| *last_sess >= eq_session)
		else {
			continue;
		};
		let contiguous = set_id == 0
			|| pos
				.checked_sub(1)
				.and_then(|prev| set_id_sessions.get(prev))
				.is_some_and(|&(prev_id, prev_sess)| {
					prev_id.saturating_add(1) == set_id && prev_sess < eq_session
				});
		if !contiguous {
			continue;
		}
		counter.add(1, 0);
		if pallet_validator::Pallet::<Runtime>::record_legacy_equivocation(set_id, &who) {
			counter.add(0, 1);
		}
	}

	min_set_id
}

fn clear_legacy_prefixes(counter: &mut WeightCounter) {
	let im_prefix = <frame_support::Twox128 as frame_support::StorageHasher>::hash(b"ImOnline");
	let im_res = frame_support::storage::unhashed::clear_prefix(&im_prefix, None, None);
	counter.add(u64::from(im_res.backend).saturating_add(1), u64::from(im_res.backend));

	for item in LEGACY_VALIDATOR_STORAGE_ITEMS {
		let prefix = frame_support::storage::storage_prefix(b"Validator", item);
		let res = frame_support::storage::unhashed::clear_prefix(&prefix, None, None);
		counter.add(u64::from(res.backend).saturating_add(1), u64::from(res.backend));
	}
}

fn try_escrow_transfer(
	who: &AccountId,
	escrow: &AccountId,
	desired_amount: Balance,
	min_required: Balance,
	counter: &mut WeightCounter,
) -> Option<Balance> {
	let reducible = <Balances as Inspect<AccountId>>::reducible_balance(
		who,
		Preservation::Protect,
		Fortitude::Polite,
	);
	let escrow_amount = desired_amount.min(reducible);
	if escrow_amount.is_zero() || escrow_amount < min_required {
		counter.add(1, 0);
		return None;
	}
	if <Balances as Mutate<AccountId>>::transfer(
		who,
		escrow,
		escrow_amount,
		Preservation::Expendable,
	)
	.is_err()
	{
		counter.add(2, 0);
		return None;
	}
	<Balances as Currency<AccountId>>::deactivate(escrow_amount);
	counter.add(3, 2);
	Some(escrow_amount)
}

struct LockDrainConfig<'a> {
	escrow: &'a AccountId,
	min_bond: Balance,
}

struct PhaseOneLocks {
	funded_min_bonds: BTreeSet<AccountId>,
	non_kicked_locks: BTreeSet<AccountId>,
	funded_non_active: Vec<AccountId>,
	unfunded_non_active: Vec<(AccountId, pallet_validator::ValidatorStatus)>,
	drop_from_pending: BTreeSet<AccountId>,
	total_escrowed: Balance,
	migrated_bonds: u64,
}

impl PhaseOneLocks {
	fn new() -> Self {
		Self {
			funded_min_bonds: BTreeSet::new(),
			non_kicked_locks: BTreeSet::new(),
			funded_non_active: Vec::new(),
			unfunded_non_active: Vec::new(),
			drop_from_pending: BTreeSet::new(),
			total_escrowed: 0,
			migrated_bonds: 0,
		}
	}
}

fn insert_migrated_bond(
	who: &AccountId,
	amount: Balance,
	status: pallet_validator::ValidatorStatus,
	counter: &mut WeightCounter,
) {
	pallet_validator::ValidatorBonds::<Runtime>::insert(
		who,
		pallet_validator::BondInfo {
			amount,
			unlock_block: None,
			status,
		},
	);
	counter.add(0, 1);
}

fn migrate_active_lock(
	who: AccountId,
	amount: Balance,
	cfg: &LockDrainConfig<'_>,
	out: &mut PhaseOneLocks,
	counter: &mut WeightCounter,
) {
	let funded = if amount.is_zero() {
		0
	} else if let Some(funded) =
		try_escrow_transfer(&who, cfg.escrow, amount, cfg.min_bond, counter)
	{
		out.total_escrowed = out.total_escrowed.saturating_add(funded);
		funded
	} else {
		log::warn!(
			target: LOG_TARGET,
			"dropping legacy active validator {:?} unable to fund escrow",
			who,
		);
		pallet_validator::OfflineSessionCount::<Runtime>::remove(&who);
		counter.add(0, 1);
		out.drop_from_pending.insert(who);
		return;
	};

	insert_migrated_bond(&who, funded, pallet_validator::ValidatorStatus::Active, counter);
	if &who != cfg.escrow {
		if !funded.is_zero() {
			out.funded_min_bonds.insert(who.clone());
		}
		out.non_kicked_locks.insert(who);
	}
	out.migrated_bonds = out.migrated_bonds.saturating_add(1);
}

fn stage_non_active_lock(
	who: AccountId,
	amount: Balance,
	status: pallet_validator::ValidatorStatus,
	cfg: &LockDrainConfig<'_>,
	out: &mut PhaseOneLocks,
	counter: &mut WeightCounter,
) {
	pallet_validator::OfflineSessionCount::<Runtime>::remove(&who);
	counter.add(0, 1);
	out.drop_from_pending.insert(who.clone());
	if status != pallet_validator::ValidatorStatus::Kicked && &who != cfg.escrow {
		out.non_kicked_locks.insert(who.clone());
	}

	if !amount.is_zero()
		&& let Some(funded) = try_escrow_transfer(&who, cfg.escrow, amount, 1, counter)
	{
		out.total_escrowed = out.total_escrowed.saturating_add(funded);
		insert_migrated_bond(&who, funded, status, counter);
		out.funded_non_active.push(who);
		out.migrated_bonds = out.migrated_bonds.saturating_add(1);
		return;
	}

	out.unfunded_non_active.push((who, status));
}

fn drain_legacy_validator_locks(
	escrow: &AccountId,
	min_bond: Balance,
	cooldown_deadline: BlockNumber,
	equivocated_this_session: &BTreeSet<AccountId>,
	counter: &mut WeightCounter,
) -> PhaseOneLocks {
	let cfg = LockDrainConfig { escrow, min_bond };
	let mut out = PhaseOneLocks::new();
	counter.add(1, 0);

	for (who, old) in v0::ValidatorLocks::<Runtime>::drain() {
		counter.add(4, 3);
		<Balances as LockableCurrency<AccountId>>::remove_lock(LEGACY_VALIDATOR_LOCK_ID, &who);
		let status = if equivocated_this_session.contains(&who) {
			pallet_validator::ValidatorStatus::Kicked
		} else {
			old.status
		};
		if status == pallet_validator::ValidatorStatus::Active {
			migrate_active_lock(who, old.amount, &cfg, &mut out, counter);
		} else {
			stage_non_active_lock(who, old.amount, status, &cfg, &mut out, counter);
		}
	}

	for who in equivocated_this_session {
		pallet_validator::RejoinCooldown::<Runtime>::mutate(who, |existing| {
			*existing = Some(existing.map_or(cooldown_deadline, |prev| prev.max(cooldown_deadline)));
		});
		pallet_validator::OfflineSessionCount::<Runtime>::remove(who);
		counter.add(1, 2);
		out.drop_from_pending.insert(who.clone());
	}

	if !out.drop_from_pending.is_empty() {
		pallet_validator::PendingValidators::<Runtime>::mutate(|list| {
			list.retain(|a| !out.drop_from_pending.contains(a));
		});
		counter.add(1, 1);
	}
	if out.total_escrowed > 0 {
		pallet_validator::TotalBondedEscrow::<Runtime>::mutate(|t| {
			*t = t.saturating_add(out.total_escrowed);
		});
		counter.add(1, 1);
	}

	out
}

fn finalize_non_active_locks(
	phase_one: &PhaseOneLocks,
	in_session_set: &BTreeSet<AccountId>,
	parent_height: BlockNumber,
	counter: &mut WeightCounter,
) -> u64 {
	let mut zero_duty_bonds = 0u64;
	for who in &phase_one.funded_non_active {
		if !in_session_set.contains(who) {
			pallet_validator::Pallet::<Runtime>::schedule_unbonding(who, parent_height);
			counter.add(4, 4);
		}
	}
	for (who, status) in &phase_one.unfunded_non_active {
		if in_session_set.contains(who) {
			insert_migrated_bond(who, 0, *status, counter);
			zero_duty_bonds = zero_duty_bonds.saturating_add(1);
		}
	}
	zero_duty_bonds
}

/// Compute the periodic session start block preceding or equal to `parent_height`.
fn aligned_session_start(parent_height: BlockNumber) -> BlockNumber {
	let period = <Runtime as pallet_validator::Config>::SessionPeriod::get().max(1);
	let offset = <Runtime as pallet_validator::Config>::SessionOffset::get();
	if parent_height <= offset {
		return 0;
	}
	let elapsed = parent_height.saturating_sub(offset);
	parent_height.saturating_sub(elapsed % period)
}

type GrandpaMemberTuple = (Option<AccountId>, sp_consensus_grandpa::AuthorityId, u64);
type GrandpaChange =
	pallet_grandpa::StoredPendingChange<BlockNumber, crate::configs::ValidatorMaxCount>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SetLineage {
	Same,
	Diverged,
	Unknown,
}

struct AuthorityLookupContext<'a> {
	escrow: &'a AccountId,
	sitting_accounts: &'a [AccountId],
	sitting_set: BTreeSet<&'a AccountId>,
	queued_by_owner: BTreeMap<&'a AccountId, sp_consensus_grandpa::AuthorityId>,
	queued_by_key: BTreeMap<sp_consensus_grandpa::AuthorityId, AccountId>,
	key_owner_eligible: BTreeSet<AccountId>,
	phase_one: &'a PhaseOneLocks,
}

impl<'a> AuthorityLookupContext<'a> {
	fn new(
		escrow: &'a AccountId,
		sitting_accounts: &'a [AccountId],
		queued_keys: &'a [(AccountId, crate::SessionKeys)],
		phase_one: &'a PhaseOneLocks,
		pending_set: &BTreeSet<AccountId>,
	) -> Self {
		let sitting_set: BTreeSet<&'a AccountId> =
			sitting_accounts.iter().filter(|w| *w != escrow).collect();
		let mut queued_by_owner = BTreeMap::new();
		let mut queued_by_key = BTreeMap::new();
		for (who, keys) in queued_keys {
			if who == escrow {
				continue;
			}
			queued_by_owner
				.entry(who)
				.or_insert_with(|| keys.grandpa.clone());
			queued_by_key
				.entry(keys.grandpa.clone())
				.or_insert_with(|| who.clone());
		}
		let key_owner_eligible = phase_one
			.funded_min_bonds
			.iter()
			.filter(|who| {
				*who != escrow
					&& (sitting_set.contains(who)
						|| (!queued_by_owner.contains_key(who) && !pending_set.contains(*who)))
			})
			.cloned()
			.collect();
		Self {
			escrow,
			sitting_accounts,
			sitting_set,
			queued_by_owner,
			queued_by_key,
			key_owner_eligible,
			phase_one,
		}
	}

	fn allows_authority_owner(&self, who: &AccountId) -> bool {
		self.sitting_set.contains(who) || !self.queued_by_owner.contains_key(who)
	}

	fn is_sitting_eligible(&self, who: &AccountId) -> bool {
		who != self.escrow && self.phase_one.non_kicked_locks.contains(who)
	}
}

struct ResolvedAuthorityOwners {
	owners: Vec<Option<AccountId>>,
	used_owners: BTreeSet<AccountId>,
}

struct DisambiguatedOwners {
	owners: ResolvedAuthorityOwners,
	allow_sitting_reuse: bool,
}

struct ActiveSetContext {
	authorities: sp_consensus_grandpa::AuthorityList,
	set_id: sp_consensus_grandpa::SetId,
	start_session: u32,
	last_session: u32,
	current_history: Option<(crate::Hash, u32)>,
	owners: ResolvedAuthorityOwners,
	allow_sitting_reuse: bool,
}

struct ResolvedPendingSet {
	change: GrandpaChange,
	set_id: sp_consensus_grandpa::SetId,
	start_session: u32,
	owners: ResolvedAuthorityOwners,
	allow_sitting_reuse: bool,
}

struct SeededGrandpaSets {
	sitting_keys: Vec<(AccountId, sp_consensus_grandpa::AuthorityId)>,
	current_grandpa_owners: BTreeSet<AccountId>,
}

/// Look up an eligible `pallet-session` owner registered for GRANDPA `id`.
fn query_eligible_grandpa_key_owner(
	id: &sp_consensus_grandpa::AuthorityId,
	key_owner_eligible: &BTreeSet<AccountId>,
	counter: &mut WeightCounter,
) -> Option<AccountId> {
	use codec::Encode;

	counter.add(1, 0);
	pallet_session::KeyOwner::<Runtime>::get((sp_consensus_grandpa::KEY_TYPE, id.encode()))
		.filter(|who| key_owner_eligible.contains(who))
}

fn resolve_direct_authority_owners(
	authorities: &[(sp_consensus_grandpa::AuthorityId, u64)],
	ctx: &AuthorityLookupContext<'_>,
	counter: &mut WeightCounter,
) -> ResolvedAuthorityOwners {
	let mut used_owners = BTreeSet::new();
	let mut owners = Vec::with_capacity(authorities.len());
	for (id, _) in authorities {
		let candidate = ctx
			.queued_by_key
			.get(id)
			.filter(|who| ctx.allows_authority_owner(who))
			.cloned()
			.or_else(|| {
				query_eligible_grandpa_key_owner(id, &ctx.key_owner_eligible, counter)
					.filter(|who| ctx.allows_authority_owner(who))
			});
		let assigned = candidate.filter(|who| !used_owners.contains(who));
		if let Some(ref who) = assigned {
			used_owners.insert(who.clone());
		}
		owners.push(assigned);
	}
	ResolvedAuthorityOwners { owners, used_owners }
}

fn scrub_partial_sitting_matches(
	ctx: &AuthorityLookupContext<'_>,
	result: &mut DisambiguatedOwners,
) {
	let ResolvedAuthorityOwners { owners, used_owners } = &mut result.owners;
	for (slot, sitting_who) in owners.iter_mut().zip(ctx.sitting_accounts) {
		let Some(who) = slot.as_ref() else {
			continue;
		};
		if ctx.sitting_set.contains(who) {
			if who == sitting_who {
				continue;
			}
			// A sitting owner in the wrong slot makes reuse ambiguous for the whole set.
			result.allow_sitting_reuse = false;
		}
		used_owners.remove(who);
		*slot = None;
	}
}

fn backfill_live_owners_by_position(
	ctx: &AuthorityLookupContext<'_>,
	resolved: &mut ResolvedAuthorityOwners,
) {
	let ResolvedAuthorityOwners { owners, used_owners } = resolved;
	for (slot, candidate) in owners.iter_mut().zip(ctx.sitting_accounts) {
		if slot.is_none() && candidate != ctx.escrow && !used_owners.contains(candidate) {
			used_owners.insert(candidate.clone());
			*slot = Some(candidate.clone());
		}
	}
}

fn clear_sitting_matches(
	ctx: &AuthorityLookupContext<'_>,
	resolved: &mut ResolvedAuthorityOwners,
) {
	for slot in &mut resolved.owners {
		let is_sitting = slot
			.as_ref()
			.is_some_and(|who| ctx.sitting_set.contains(who));
		if is_sitting && let Some(who) = slot.take() {
			resolved.used_owners.remove(&who);
		}
	}
}

fn disambiguate_authority_owners(
	ctx: &AuthorityLookupContext<'_>,
	authorities: &[(sp_consensus_grandpa::AuthorityId, u64)],
	lineage: SetLineage,
	allow_positional_backfill: bool,
	counter: &mut WeightCounter,
) -> DisambiguatedOwners {
	let mut result = DisambiguatedOwners {
		owners: resolve_direct_authority_owners(authorities, ctx, counter),
		allow_sitting_reuse: true,
	};
	let resolved = &mut result.owners;
	if lineage == SetLineage::Diverged || ctx.sitting_accounts.len() != authorities.len() {
		clear_sitting_matches(ctx, resolved);
		result.allow_sitting_reuse = false;
		return result;
	}
	let all_sitting_aligned = ctx
		.sitting_accounts
		.iter()
		.zip(resolved.owners.iter())
		.all(|(who, slot)| slot.as_ref() == Some(who));
	if all_sitting_aligned {
		return result;
	}
	// With incomplete lineage only a fully resolved, disjoint set is
	// evidence of lagging authorities rather than reuse of a rotated key.
	if lineage == SetLineage::Unknown && resolved.owners.iter().all(|slot| {
		slot.as_ref().is_some_and(|who| !ctx.sitting_set.contains(who))
	}) {
		return result;
	}
	scrub_partial_sitting_matches(ctx, &mut result);
	if allow_positional_backfill && result.allow_sitting_reuse {
		backfill_live_owners_by_position(ctx, &mut result.owners);
	}
	result
}

fn record_known_owners(
	authorities: &[(sp_consensus_grandpa::AuthorityId, u64)],
	resolved: &ResolvedAuthorityOwners,
	known_by_owner: &mut BTreeMap<AccountId, sp_consensus_grandpa::AuthorityId>,
) {
	for ((id, _), maybe_owner) in authorities.iter().zip(&resolved.owners) {
		if let Some(owner) = maybe_owner {
			known_by_owner
				.entry(owner.clone())
				.or_insert_with(|| id.clone());
		}
	}
}

type CachedGrandpaKey = Option<Option<sp_consensus_grandpa::AuthorityId>>;

struct SittingKeyAssignment {
	assigned: Vec<Option<sp_consensus_grandpa::AuthorityId>>,
	emitted_keys: BTreeSet<sp_consensus_grandpa::AuthorityId>,
	next_cache: Vec<CachedGrandpaKey>,
}

impl SittingKeyAssignment {
	fn new(len: usize) -> Self {
		Self {
			assigned: alloc::vec![None; len],
			emitted_keys: BTreeSet::new(),
			next_cache: alloc::vec![None; len],
		}
	}

	fn load_next_key(
		&mut self,
		idx: usize,
		who: &AccountId,
		counter: &mut WeightCounter,
	) -> Option<sp_consensus_grandpa::AuthorityId> {
		if let Some(ref cached) = self.next_cache[idx] {
			return cached.clone();
		}
		counter.add(1, 0);
		let loaded = pallet_session::NextKeys::<Runtime>::get(who).map(|k| k.grandpa);
		self.next_cache[idx] = Some(loaded.clone());
		loaded
	}

	fn assign_from_lookup<'a>(
		&mut self,
		eligible_sitting: &[&AccountId],
		lookup: impl Fn(&AccountId) -> Option<&'a sp_consensus_grandpa::AuthorityId>,
	) {
		for (slot, who) in self.assigned.iter_mut().zip(eligible_sitting.iter()) {
			if slot.is_some() {
				continue;
			}
			if let Some(id) = lookup(who).filter(|k| !self.emitted_keys.contains(*k)) {
				self.emitted_keys.insert(id.clone());
				*slot = Some(id.clone());
			}
		}
	}

	fn assign_from_live_next_keys(
		&mut self,
		ctx: &AuthorityLookupContext<'_>,
		eligible_sitting: &[&AccountId],
		live_authorities: &[(sp_consensus_grandpa::AuthorityId, u64)],
		counter: &mut WeightCounter,
	) {
		let live_keys: BTreeSet<&sp_consensus_grandpa::AuthorityId> =
			live_authorities.iter().map(|(id, _)| id).collect();
		for (idx, who) in eligible_sitting.iter().enumerate() {
			if self.assigned[idx].is_some() {
				continue;
			}
			let maybe_id = self.load_next_key(idx, who, counter).filter(|id| {
				live_keys.contains(id)
					&& !self.emitted_keys.contains(id)
					&& ctx.queued_by_key.get(id).is_none_or(|q| q == *who)
			});
			if let Some(id) = maybe_id {
				self.emitted_keys.insert(id.clone());
				self.assigned[idx] = Some(id);
			}
		}
	}

	fn assign_from_next_keys(
		&mut self,
		eligible_sitting: &[&AccountId],
		counter: &mut WeightCounter,
	) {
		for (idx, who) in eligible_sitting.iter().enumerate() {
			if self.assigned[idx].is_some() {
				continue;
			}
			let maybe_id = self
				.load_next_key(idx, who, counter)
				.filter(|k| !self.emitted_keys.contains(k));
			if let Some(id) = maybe_id {
				self.emitted_keys.insert(id.clone());
				self.assigned[idx] = Some(id);
			}
		}
	}
}

/// Resolve eligible sitting validator GRANDPA keys in global trust passes from
/// disambiguated live and pending authorities first, active live `NextKeys` while a
/// pending change is un-enacted, then `QueuedKeys`, and finally `NextKeys` while
/// preventing duplicate authority keys across sitting accounts.
fn resolve_v0_sitting_grandpa_keys(
	ctx: &AuthorityLookupContext<'_>,
	active: &ActiveSetContext,
	pending: Option<&ResolvedPendingSet>,
	counter: &mut WeightCounter,
) -> Vec<(AccountId, sp_consensus_grandpa::AuthorityId)> {
	let eligible_sitting: Vec<&AccountId> = ctx
		.sitting_accounts
		.iter()
		.filter(|who| ctx.is_sitting_eligible(who))
		.collect();
	let mut known_by_owner = BTreeMap::new();
	record_known_owners(&active.authorities, &active.owners, &mut known_by_owner);
	if let Some(pending) = pending {
		record_known_owners(&pending.change.next_authorities, &pending.owners, &mut known_by_owner);
	}

	let mut state = SittingKeyAssignment::new(eligible_sitting.len());
	state.assign_from_lookup(&eligible_sitting, |who| known_by_owner.get(who));
	if pending.is_some() {
		state.assign_from_live_next_keys(ctx, &eligible_sitting, &active.authorities, counter);
	}
	state.assign_from_lookup(&eligible_sitting, |who| ctx.queued_by_owner.get(who));
	state.assign_from_next_keys(&eligible_sitting, counter);

	eligible_sitting
		.into_iter()
		.zip(state.assigned)
		.filter_map(|(who, maybe_id)| maybe_id.map(|id| (who.clone(), id)))
		.collect()
}

fn finalize_authority_members(
	authorities: &[(sp_consensus_grandpa::AuthorityId, u64)],
	resolved: ResolvedAuthorityOwners,
	sitting_by_key: Option<&BTreeMap<sp_consensus_grandpa::AuthorityId, AccountId>>,
) -> Vec<GrandpaMemberTuple> {
	let mut used_owners = resolved.used_owners;
	let mut members = Vec::with_capacity(authorities.len());
	for ((id, weight), maybe_owner) in authorities.iter().zip(resolved.owners) {
		let owner = match maybe_owner {
			Some(who) => Some(who),
			None => {
				let candidate = sitting_by_key
					.and_then(|map| map.get(id))
					.filter(|who| !used_owners.contains(*who))
					.cloned();
				if let Some(ref who) = candidate {
					used_owners.insert(who.clone());
				}
				candidate
			},
		};
		members.push((owner, id.clone(), *weight));
	}
	members
}

fn inspect_set_lineage(
	set_id: sp_consensus_grandpa::SetId,
	set_start_session: u32,
	prev_session_known: bool,
	session_index: u32,
	current_history: Option<(crate::Hash, u32)>,
	counter: &mut WeightCounter,
) -> SetLineage {
	let start_known = set_id == 0 || prev_session_known;
	if set_start_session > session_index {
		return SetLineage::Unknown;
	}
	if set_start_session == session_index {
		return if start_known {
			SetLineage::Same
		} else {
			SetLineage::Unknown
		};
	}

	counter.add(1, 0);
	let start_history =
		pallet_session::historical::HistoricalSessions::<Runtime>::get(set_start_session);
	match (start_history, current_history) {
		(Some(start), Some(current)) if start != current => SetLineage::Diverged,
		(Some(_), Some(_)) if start_known => SetLineage::Same,
		_ => SetLineage::Unknown,
	}
}

fn load_active_set_context(
	session_index: u32,
	ctx: &AuthorityLookupContext<'_>,
	counter: &mut WeightCounter,
) -> (ActiveSetContext, Option<GrandpaChange>) {
	let authorities = crate::Grandpa::grandpa_authorities();
	let change = pallet_grandpa::PendingChange::<Runtime>::get();
	let set_id = pallet_validator::Pallet::<Runtime>::active_grandpa_set_id();
	let last_session = pallet_grandpa::SetIdSession::<Runtime>::get(set_id).unwrap_or(session_index);
	counter.add(5, 0);

	let prev_set_session = (set_id > 0)
		.then(|| {
			counter.add(1, 0);
			pallet_grandpa::SetIdSession::<Runtime>::get(set_id - 1)
		})
		.flatten();
	let start_session = if set_id == 0 {
		0
	} else {
		prev_set_session
			.map(|prev| prev.saturating_add(1))
			.unwrap_or(last_session)
			.min(last_session)
	};
	counter.add(1, 0);
	let current_history =
		pallet_session::historical::HistoricalSessions::<Runtime>::get(session_index);
	let lineage = inspect_set_lineage(
		set_id,
		start_session,
		prev_set_session.is_some(),
		session_index,
		current_history,
		counter,
	);

	// Only an unchanged live set with proven lineage can inherit owners by position.
	let allow_positional_backfill = change.is_none() && lineage == SetLineage::Same;
	let resolved = disambiguate_authority_owners(
		ctx,
		&authorities,
		lineage,
		allow_positional_backfill,
		counter,
	);
	let active = ActiveSetContext {
		authorities,
		set_id,
		start_session,
		last_session,
		current_history,
		owners: resolved.owners,
		allow_sitting_reuse: resolved.allow_sitting_reuse,
	};
	(active, change)
}

fn resolve_pending_set(
	change: GrandpaChange,
	active: &ActiveSetContext,
	session_index: u32,
	ctx: &AuthorityLookupContext<'_>,
	counter: &mut WeightCounter,
) -> ResolvedPendingSet {
	let set_id = active.set_id.saturating_add(1);
	counter.add(1, 0);
	let last_session = pallet_grandpa::SetIdSession::<Runtime>::get(set_id).unwrap_or(session_index);
	let start_session = active.last_session.saturating_add(1).min(last_session);
	let lineage = inspect_set_lineage(
		set_id,
		start_session,
		true,
		session_index,
		active.current_history,
		counter,
	);

	// Pending authorities can reuse sitting keys, but never inherit owners by position.
	let resolved =
		disambiguate_authority_owners(ctx, &change.next_authorities, lineage, false, counter);
	ResolvedPendingSet {
		change,
		set_id,
		start_session,
		owners: resolved.owners,
		allow_sitting_reuse: resolved.allow_sitting_reuse,
	}
}

fn record_active_set(
	active: ActiveSetContext,
	pending: Option<&ResolvedPendingSet>,
	sitting_by_key: &BTreeMap<sp_consensus_grandpa::AuthorityId, AccountId>,
	counter: &mut WeightCounter,
) {
	let members = finalize_authority_members(
		&active.authorities,
		active.owners,
		active.allow_sitting_reuse.then_some(sitting_by_key),
	);
	let end_block = pending.map(|p| p.change.scheduled_at.saturating_add(p.change.delay));
	pallet_validator::Pallet::<Runtime>::record_grandpa_set(pallet_validator::GrandpaSetInput {
		set_id: active.set_id,
		session_index: active.start_session,
		effective_block: 0,
		enact_block: 0,
		end_block,
		is_forced: false,
		members,
	});
	counter.add(1, 2);
}

fn record_pending_set(
	pending: ResolvedPendingSet,
	sitting_by_key: &BTreeMap<sp_consensus_grandpa::AuthorityId, AccountId>,
	counter: &mut WeightCounter,
) {
	let change = pending.change;
	let members = finalize_authority_members(
		&change.next_authorities,
		pending.owners,
		pending.allow_sitting_reuse.then_some(sitting_by_key),
	);
	counter.add(1, 3);
	let enact_block = change.scheduled_at.saturating_add(change.delay);
	pallet_validator::Pallet::<Runtime>::record_grandpa_set(pallet_validator::GrandpaSetInput {
		set_id: pending.set_id,
		session_index: pending.start_session,
		effective_block: change.forced.unwrap_or(enact_block),
		enact_block,
		end_block: None,
		is_forced: change.forced.is_some(),
		members,
	});
	pallet_validator::ActiveSetEnactedBlock::<Runtime>::put(enact_block);
}

/// Seed `GrandpaAuthoritySets` for the active GRANDPA authority set and any pending change,
/// returning the resolved sitting validator key pairs and current GRANDPA set owners.
fn seed_grandpa_sets(
	session_index: u32,
	ctx: &AuthorityLookupContext<'_>,
	counter: &mut WeightCounter,
) -> SeededGrandpaSets {
	let (active, change) = load_active_set_context(session_index, ctx, counter);
	let pending =
		change.map(|change| resolve_pending_set(change, &active, session_index, ctx, counter));
	let sitting_keys = resolve_v0_sitting_grandpa_keys(ctx, &active, pending.as_ref(), counter);
	let sitting_by_key = sitting_keys
		.iter()
		.map(|(who, id)| (id.clone(), who.clone()))
		.collect();

	record_active_set(active, pending.as_ref(), &sitting_by_key, counter);
	if let Some(pending) = pending {
		record_pending_set(pending, &sitting_by_key, counter);
	}

	let current_set_id = crate::Grandpa::current_set_id();
	counter.add(2, 0);
	let current_grandpa_owners =
		pallet_validator::GrandpaAuthoritySets::<Runtime>::get(current_set_id)
			.map(|rec| rec.members.into_iter().filter_map(|m| m.owner).collect())
			.unwrap_or_default();

	SeededGrandpaSets {
		sitting_keys,
		current_grandpa_owners,
	}
}

fn upgrade_session_keys(counter: &mut WeightCounter) -> u64 {
	let upgraded_keys = crate::Session::upgrade_keys::<LegacySessionKeys, _>(|_, old| {
		crate::SessionKeys { grandpa: old.grandpa }
	});
	counter.add(
		upgraded_keys.saturating_mul(2).saturating_add(2),
		upgraded_keys.saturating_mul(3).saturating_add(2),
	);
	upgraded_keys
}

fn retire_legacy_evidence(
	counter: &mut WeightCounter,
) -> (BTreeSet<AccountId>, Option<sp_consensus_grandpa::SetId>) {
	let equivocated_this_session: BTreeSet<AccountId> =
		v0::EquivocationThisSession::<Runtime>::drain()
			.map(|(who, _)| who)
			.collect();
	let count = u64::try_from(equivocated_this_session.len()).unwrap_or(0);
	counter.add(count.saturating_add(1), count);
	let maybe_min_set_id = backfill_equivocated_set_ids(counter);
	clear_legacy_prefixes(counter);
	(equivocated_this_session, maybe_min_set_id)
}

fn initialize_finality_tracking(
	maybe_min_set_id: Option<sp_consensus_grandpa::SetId>,
	counter: &mut WeightCounter,
) {
	let active_set_id = pallet_validator::Pallet::<Runtime>::active_grandpa_set_id();
	let oldest_set_id = maybe_min_set_id.unwrap_or(0).min(active_set_id);
	pallet_validator::OldestRetainedSetId::<Runtime>::put(oldest_set_id);
	pallet_validator::AnchoredFinality::<Runtime>::put(
		pallet_validator::AnchoredFinalityState {
			block_number: 0,
			block_hash: sp_core::H256::zero(),
			set_id: active_set_id,
			round: 0,
		},
	);
	counter.add(2, 2);
}

fn record_grace_snapshot(
	session_index: u32,
	parent_height: BlockNumber,
	sitting_keys: Vec<(AccountId, sp_consensus_grandpa::AuthorityId)>,
	counter: &mut WeightCounter,
) {
	let sitting_len = u64::try_from(sitting_keys.len()).unwrap_or(0);
	let start_block = aligned_session_start(parent_height);
	pallet_validator::Pallet::<Runtime>::record_session_snapshot_with(
		session_index,
		start_block,
		true,
		sitting_keys,
	);
	counter.add(
		sitting_len.saturating_mul(2).saturating_add(2),
		sitting_len.saturating_mul(2).saturating_add(3),
	);
}

#[cfg(feature = "try-runtime")]
fn verify_total_issuance(
	pre: &ValidatorMigrationPreState,
) -> Result<(), sp_runtime::TryRuntimeError> {
	let expected_issuance = if pre.prior_burn_until.is_zero()
		&& !pallet_reward::BurnUntil::<Runtime>::get().is_zero()
	{
		pre.total_issuance_before.checked_sub(TREASURY_GENESIS_BURN)
	} else {
		Some(pre.total_issuance_before)
	};
	frame_support::ensure!(
		Some(Balances::total_issuance()) == expected_issuance,
		"total_issuance changed during validator escrow migration"
	);
	Ok(())
}

#[cfg(feature = "try-runtime")]
fn verify_migrated_bonds(
	pre: &ValidatorMigrationPreState,
	min_bond: Balance,
) -> Result<(), sp_runtime::TryRuntimeError> {
	let mut migrated_total = 0u32;
	let mut migrated_active = 0u32;
	for (_, info) in pallet_validator::ValidatorBonds::<Runtime>::iter() {
		migrated_total = migrated_total.saturating_add(1);
		if info.status == pallet_validator::ValidatorStatus::Active {
			migrated_active = migrated_active.saturating_add(1);
			frame_support::ensure!(
				info.amount.is_zero() || info.amount >= min_bond,
				"migrated Active ValidatorBonds amount below MinBond"
			);
		}
	}
	frame_support::ensure!(
		migrated_total <= pre.total_locks && migrated_active <= pre.active_locks,
		"validator bond count increased during escrow migration"
	);
	Ok(())
}

#[cfg(feature = "try-runtime")]
fn verify_session_keys(
	pre: &ValidatorMigrationPreState,
) -> Result<BTreeSet<AccountId>, sp_runtime::TryRuntimeError> {
	use codec::Encode;

	let post_next_lengths = raw_next_keys_lengths();
	frame_support::ensure!(
		u32::try_from(post_next_lengths.len()).unwrap_or(u32::MAX) == pre.prior_next_keys_count,
		"Session::NextKeys entry count changed during upgrade_keys"
	);
	for len in post_next_lengths {
		frame_support::ensure!(
			len == 32,
			"post-upgrade Session::NextKeys raw value is not 32 bytes"
		);
	}

	let queued_keys = pallet_session::QueuedKeys::<Runtime>::get();
	frame_support::ensure!(
		u32::try_from(queued_keys.len()).unwrap_or(u32::MAX) == pre.prior_queued_keys_count,
		"Session::QueuedKeys count changed during upgrade_keys"
	);
	let queued_prefix = frame_support::storage::storage_prefix(b"Session", b"QueuedKeys");
	if let Some(raw_queued) = frame_support::storage::unhashed::get_raw(&queued_prefix) {
		frame_support::ensure!(
			raw_queued == queued_keys.encode(),
			"Session::QueuedKeys raw storage contains trailing unshrunk bytes"
		);
	}
	Ok(queued_keys.into_iter().map(|(who, _)| who).collect())
}

#[cfg(feature = "try-runtime")]
fn verify_legacy_locks_removed(accounts: &[AccountId]) -> Result<(), sp_runtime::TryRuntimeError> {
	for who in accounts {
		let has_legacy_lock = pallet_balances::Locks::<Runtime>::get(who)
			.iter()
			.any(|lock| lock.id == LEGACY_VALIDATOR_LOCK_ID);
		frame_support::ensure!(
			!has_legacy_lock,
			"residual legacy validatr balance lock remained after migration"
		);
	}
	Ok(())
}

#[cfg(feature = "try-runtime")]
fn verify_issuance_and_escrow(
	pre: &ValidatorMigrationPreState,
) -> Result<(), sp_runtime::TryRuntimeError> {
	let escrow_delta = pallet_validator::TotalBondedEscrow::<Runtime>::get()
		.saturating_sub(pre.escrow_before);
	let non_treasury_inactive_before = pre
		.inactive_before
		.saturating_sub(pre.treasury_deactivated_before);
	let non_treasury_inactive_after = Balances::inactive_issuance()
		.saturating_sub(pallet_treasury::Deactivated::<Runtime>::get());
	frame_support::ensure!(
		non_treasury_inactive_after.checked_sub(non_treasury_inactive_before)
			== Some(escrow_delta),
		"InactiveIssuance delta diverges from migrated TotalBondedEscrow"
	);
	Ok(())
}

#[cfg(feature = "try-runtime")]
fn verify_migrated_grandpa_record(
	record: &pallet_validator::GrandpaSetRecordOf<Runtime>,
	escrow_account: &AccountId,
	eligible_owners: &BTreeSet<AccountId>,
) -> Result<(), sp_runtime::TryRuntimeError> {
	let mut seen_owners = BTreeSet::new();
	for member in &record.members {
		let Some(ref owner) = member.owner else {
			continue;
		};
		frame_support::ensure!(
			owner != escrow_account,
			"GrandpaAuthoritySets member must not use BondEscrow as sentinel owner"
		);
		frame_support::ensure!(
			eligible_owners.contains(owner),
			"GrandpaAuthoritySets member owner is not an eligible validator"
		);
		frame_support::ensure!(
			seen_owners.insert(owner),
			"GrandpaAuthoritySets record contains duplicate member owner"
		);
	}
	Ok(())
}

#[cfg(feature = "try-runtime")]
fn verify_grandpa_ownership(
	queued_owners: &BTreeSet<AccountId>,
	min_bond: Balance,
) -> Result<(), sp_runtime::TryRuntimeError> {
	let live_authorities = crate::Grandpa::grandpa_authorities();
	let active_set_id = pallet_validator::Pallet::<Runtime>::active_grandpa_set_id();
	let active_record = pallet_validator::GrandpaAuthoritySets::<Runtime>::get(active_set_id)
		.ok_or("active GrandpaAuthoritySets record missing after migration")?;
	let seeded_active: Vec<(sp_consensus_grandpa::AuthorityId, u64)> = active_record
		.members
		.iter()
		.map(|m| (m.authority_id.clone(), m.weight))
		.collect();
	frame_support::ensure!(
		seeded_active == live_authorities,
		"active GrandpaAuthoritySets authorities or weights diverge from Grandpa::Authorities"
	);

	frame_support::ensure!(
		!pallet_grandpa::PendingChange::<Runtime>::exists(),
		"unexpected Grandpa::PendingChange after validator escrow migration"
	);

	let escrow_account = crate::configs::ValidatorBondEscrowAccount::get();
	let pending_set: BTreeSet<AccountId> = pallet_validator::PendingValidators::<Runtime>::get()
		.into_iter()
		.collect();
	let mut eligible_owners: BTreeSet<AccountId> = pallet_session::Validators::<Runtime>::get()
		.into_iter()
		.collect();
	for (who, bond) in pallet_validator::ValidatorBonds::<Runtime>::iter() {
		if bond.status == pallet_validator::ValidatorStatus::Active
			&& bond.amount >= min_bond
			&& !pending_set.contains(&who)
			&& !queued_owners.contains(&who)
		{
			eligible_owners.insert(who);
		}
	}
	eligible_owners.remove(&escrow_account);
	for (_, record) in pallet_validator::GrandpaAuthoritySets::<Runtime>::iter() {
		verify_migrated_grandpa_record(&record, &escrow_account, &eligible_owners)?;
	}

	let owner_count = pallet_validator::SessionGrandpaOwner::<Runtime>::iter().count();
	frame_support::ensure!(
		owner_count == pallet_validator::SessionValidators::<Runtime>::iter().count(),
		"SessionGrandpaOwner count diverges from SessionValidators"
	);
	Ok(())
}

#[cfg(feature = "try-runtime")]
fn verify_legacy_storage_removed() -> Result<(), sp_runtime::TryRuntimeError> {
	frame_support::ensure!(
		v0::ValidatorLocks::<Runtime>::iter().next().is_none(),
		"legacy ValidatorLocks not drained"
	);
	let im_prefix = <frame_support::Twox128 as frame_support::StorageHasher>::hash(b"ImOnline");
	frame_support::ensure!(
		!frame_support::storage::unhashed::contains_prefixed_key(&im_prefix),
		"legacy ImOnline storage prefix not cleared"
	);
	for item in LEGACY_VALIDATOR_STORAGE_ITEMS {
		let prefix = frame_support::storage::storage_prefix(b"Validator", item);
		frame_support::ensure!(
			!frame_support::storage::unhashed::contains_prefixed_key(&prefix),
			"legacy Validator storage prefix not cleared"
		);
	}
	Ok(())
}

/// Inner v0 to v1 migration for `pallet-validator`, shrinking `SessionKeys` from
/// 64 bytes to 32 bytes, removing `ImOnline` state and retired validator maps,
/// migrating `ValidatorLocks` into `ValidatorBonds`, and seeding anchored
/// finality, authority sets, and the grace session snapshot.
pub struct InnerMigrateValidatorEscrow;

impl UncheckedOnRuntimeUpgrade for InnerMigrateValidatorEscrow {
	fn on_runtime_upgrade() -> Weight {
		let db = <Runtime as frame_system::Config>::DbWeight::get();
		let mut counter = WeightCounter::new();

		let upgraded_keys = upgrade_session_keys(&mut counter);
		let (equivocated_this_session, maybe_min_set_id) = retire_legacy_evidence(&mut counter);

		let parent_height = System::block_number();
		let escrow = crate::configs::ValidatorBondEscrowAccount::get();
		let min_bond = <Runtime as pallet_validator::Config>::MinBond::get();
		let cooldown_deadline = parent_height.saturating_add(
			<Runtime as pallet_validator::Config>::RejoinCooldownPeriod::get(),
		);
		let sitting_accounts = pallet_session::Validators::<Runtime>::get();
		let queued_keys = pallet_session::QueuedKeys::<Runtime>::get();
		let session_index = pallet_session::CurrentIndex::<Runtime>::get();
		counter.add(3, 0);
		initialize_finality_tracking(maybe_min_set_id, &mut counter);

		let phase_one = drain_legacy_validator_locks(
			&escrow,
			min_bond,
			cooldown_deadline,
			&equivocated_this_session,
			&mut counter,
		);
		let pending_set: BTreeSet<AccountId> = pallet_validator::PendingValidators::<Runtime>::get()
			.into_iter()
			.collect();
		counter.add(1, 0);

		let lookup_ctx = AuthorityLookupContext::new(
			&escrow,
			&sitting_accounts,
			&queued_keys,
			&phase_one,
			&pending_set,
		);
		let seeded = seed_grandpa_sets(session_index, &lookup_ctx, &mut counter);

		// Defer non-active exits until the current GRANDPA owners are known.
		let in_session_set: BTreeSet<AccountId> = sitting_accounts
			.iter()
			.cloned()
			.chain(queued_keys.iter().map(|(who, _)| who.clone()))
			.chain(seeded.current_grandpa_owners)
			.collect();
		let zero_duty_bonds =
			finalize_non_active_locks(&phase_one, &in_session_set, parent_height, &mut counter);
		let migrated_bonds = phase_one.migrated_bonds.saturating_add(zero_duty_bonds);

		record_grace_snapshot(session_index, parent_height, seeded.sitting_keys, &mut counter);

		log::info!(
			target: LOG_TARGET,
			"migrated {} session keys and {} validator bonds",
			upgraded_keys,
			migrated_bonds,
		);

		db.reads_writes(counter.reads, counter.writes)
	}

	#[cfg(feature = "try-runtime")]
	fn pre_upgrade() -> Result<Vec<u8>, sp_runtime::TryRuntimeError> {
		use codec::Decode;

		frame_support::ensure!(
			!pallet_grandpa::Stalled::<Runtime>::exists(),
			"cannot run validator escrow migration while Grandpa::Stalled is active"
		);
		frame_support::ensure!(
			!pallet_grandpa::PendingChange::<Runtime>::exists(),
			"cannot run validator escrow migration while Grandpa::PendingChange is active"
		);

		let next_key_lengths = raw_next_keys_lengths();
		for len in &next_key_lengths {
			frame_support::ensure!(
				*len == 64,
				"pre-upgrade Session::NextKeys entry is not 64-byte LegacySessionKeys"
			);
		}
		let prior_next_keys_count = u32::try_from(next_key_lengths.len()).unwrap_or(u32::MAX);

		let queued_prefix = frame_support::storage::storage_prefix(b"Session", b"QueuedKeys");
		let prior_queued_keys_count = match frame_support::storage::unhashed::get_raw(&queued_prefix) {
			Some(raw) => {
				let decoded: Vec<(AccountId, LegacySessionKeys)> =
					Decode::decode(&mut &raw[..])
						.map_err(|_| "pre-upgrade Session::QueuedKeys failed to decode as LegacySessionKeys")?;
				u32::try_from(decoded.len()).unwrap_or(u32::MAX)
			},
			None => 0,
		};

		let mut total_locks = 0u32;
		let mut active_locks = 0u32;
		let mut prior_lock_accounts = Vec::new();
		for (who, info) in v0::ValidatorLocks::<Runtime>::iter() {
			total_locks = total_locks.saturating_add(1);
			if info.status == pallet_validator::ValidatorStatus::Active {
				active_locks = active_locks.saturating_add(1);
			}
			prior_lock_accounts.push(who);
		}

		Ok(codec::Encode::encode(&ValidatorMigrationPreState {
			total_locks,
			active_locks,
			prior_next_keys_count,
			prior_queued_keys_count,
			prior_burn_until: pallet_reward::BurnUntil::<Runtime>::get(),
			total_issuance_before: Balances::total_issuance(),
			inactive_before: Balances::inactive_issuance(),
			treasury_deactivated_before: pallet_treasury::Deactivated::<Runtime>::get(),
			escrow_before: pallet_validator::TotalBondedEscrow::<Runtime>::get(),
			prior_lock_accounts,
		}))
	}

	#[cfg(feature = "try-runtime")]
	fn post_upgrade(state: Vec<u8>) -> Result<(), sp_runtime::TryRuntimeError> {
		let pre: ValidatorMigrationPreState = codec::Decode::decode(&mut &state[..])
			.map_err(|_| "pre_upgrade state failed to decode")?;
		verify_total_issuance(&pre)?;
		let min_bond = <Runtime as pallet_validator::Config>::MinBond::get();
		verify_migrated_bonds(&pre, min_bond)?;
		let queued_owners = verify_session_keys(&pre)?;
		verify_legacy_locks_removed(&pre.prior_lock_accounts)?;
		verify_issuance_and_escrow(&pre)?;
		verify_grandpa_ownership(&queued_owners, min_bond)?;
		verify_legacy_storage_removed()?;

		let snap = pallet_validator::CurrentSessionSnapshot::<Runtime>::get()
			.ok_or("CurrentSessionSnapshot missing after migration")?;
		frame_support::ensure!(
			snap.is_migration_grace,
			"CurrentSessionSnapshot grace flag missing after migration"
		);
		pallet_validator::Pallet::<Runtime>::do_try_state()
	}
}

/// Versioned v0 to v1 migration on `Validator`.
pub type MigrateValidatorEscrowAndRemoveImOnline = VersionedMigration<
	0,
	1,
	InnerMigrateValidatorEscrow,
	crate::Validator,
	<Runtime as frame_system::Config>::DbWeight,
>;
