// Substrate and Polkadot dependencies
use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use frame_support::{
	derive_impl,
	dispatch::DispatchClass,
	parameter_types,
	traits::{
		fungible::{Balanced, Credit, HoldConsideration},
		tokens::{PayFromAccount, UnityAssetBalanceConversion},
		ConstU128, ConstU32, ConstU64, ConstU8, EqualPrivilegeOnly, Get, Imbalance,
		InstanceFilter, LinearStoragePrice, OnUnbalanced, WithdrawReasons,
	},
	weights::{
		constants::{RocksDbWeight, WEIGHT_REF_TIME_PER_SECOND},
		Weight, WeightToFee,
	},
	PalletId,
};
use frame_system::{
	limits::{BlockLength, BlockWeights},
	EnsureRoot,
};
use pallet_transaction_payment::{FungibleAdapter, Multiplier, MultiplierUpdate};
use scale_info::TypeInfo;
use sp_runtime::{
	traits::{AccountIdConversion, BlakeTwo256, Convert, ConvertInto, IdentityLookup, Verify},
	FixedPointNumber, Perbill, Percent, Permill, Perquintill, Saturating,
};
use sp_version::RuntimeVersion;

pub mod evm;
pub mod governance;
pub mod identity;
pub mod poscan;
pub mod validator;

pub use validator::{
	GrandpaSetEquivocationSystem, GrandpaWeightInfo, SessionPeriod, ValidatorBondEscrowAccount,
	ValidatorMaxCount, ValidatorUnsignedPriority, WeightedGrandpaSessionHandler,
};

// Local module imports
use super::{
	AccountId, Balance, Balances, Block, BlockNumber, Bounties, ChildBounties, Hash,
	Nonce, OriginCaller, PalletInfo, Preimage, Runtime, RuntimeCall, RuntimeEvent,
	RuntimeFreezeReason, RuntimeHoldReason, RuntimeOrigin, RuntimeTask, Signature, System, Treasury, DAYS, EXISTENTIAL_DEPOSIT, UNIT, VERSION,
};

pub(crate) const NORMAL_DISPATCH_RATIO: Perbill = Perbill::from_percent(75);

parameter_types! {
	pub const BlockHashCount: BlockNumber = 2400;
	pub const Version: RuntimeVersion = VERSION;

	pub const TargetBlockTime: u64 = 10;

	pub RuntimeBlockWeights: BlockWeights = BlockWeights::with_sensible_defaults(
		Weight::from_parts(2u64 * WEIGHT_REF_TIME_PER_SECOND, u64::MAX),
		NORMAL_DISPATCH_RATIO,
	);
	pub RuntimeBlockLength: BlockLength = BlockLength::builder()
		.max_length(5 * 1024 * 1024)
		.modify_max_length_for_class(
			frame_support::dispatch::DispatchClass::Normal,
			|max| *max = NORMAL_DISPATCH_RATIO * (5 * 1024 * 1024),
		)
		.build();
	pub const SS58Prefix: u16 = 14240;
}

#[cfg(not(feature = "zombienet-runtime"))]
parameter_types! {
	pub const DifficultyHalflife: u64 = 1800;
	pub const DifficultyBreakThresholdSecs: u64 = 1800;
}

#[cfg(feature = "zombienet-runtime")]
parameter_types! {
	pub const DifficultyHalflife: u64 = 60;
	pub const DifficultyBreakThresholdSecs: u64 = 120;
}

/// The default types are being injected by [`derive_impl`](`frame_support::derive_impl`) from
/// [`SoloChainDefaultConfig`](`struct@frame_system::config_preludes::SolochainDefaultConfig`),
/// but overridden as needed.
#[derive_impl(frame_system::config_preludes::SolochainDefaultConfig)]
impl frame_system::Config for Runtime {
	/// The block type for the runtime.
	type Block = Block;
	/// Block & extrinsics weights: base values and limits.
	type BlockWeights = RuntimeBlockWeights;
	/// The maximum length of a block (in bytes).
	type BlockLength = RuntimeBlockLength;
	/// The identifier used to distinguish between accounts.
	type AccountId = AccountId;
	/// The type for storing how many extrinsics an account has signed.
	type Nonce = Nonce;
	/// The type for hashing blocks and tries.
	type Hash = Hash;
	/// Maximum number of block number to block hash mappings to keep (oldest pruned first).
	type BlockHashCount = BlockHashCount;
	/// The weight of database operations that the runtime can invoke.
	type DbWeight = RocksDbWeight;
	/// Drop the validator timestamp cache on the first upgrade from storage version 1.
	type SingleBlockMigrations = crate::migrations::RemoveValidatorTimestamps;
	/// Version of the runtime.
	type Version = Version;
	/// The data to be stored in an account.
	type AccountData = pallet_balances::AccountData<Balance>;
	/// Prefix 14240 pins base58 addresses to a leading "nu", echoing the
	/// Numen brand.
	type SS58Prefix = SS58Prefix;
	type MaxConsumers = frame_support::traits::ConstU32<16>;
	/// Maps every new account onto an EVM address of its own, so it can call
	/// contracts and receive funds sent to that address without a deposit.
	type OnNewAccount = pallet_revive::AutoMapper<Runtime>;
	type SystemWeightInfo = crate::weights::frame_system::WeightInfo<Runtime>;
	type ExtensionsWeightInfo = crate::weights::frame_system_extensions::WeightInfo<Runtime>;
}

impl pallet_timestamp::Config for Runtime {
	type Moment = u64;
	type OnTimestampSet = ();
	type MinimumPeriod = ConstU64<2_000>;
	type WeightInfo = crate::weights::pallet_timestamp::WeightInfo<Runtime>;
}

impl pallet_balances::Config for Runtime {
	type MaxLocks = ConstU32<50>;
	type MaxReserves = ();
	type ReserveIdentifier = [u8; 8];
	/// The type for recording an account's balance.
	type Balance = Balance;
	/// The ubiquitous event type.
	type RuntimeEvent = RuntimeEvent;
	type DustRemoval = ();
	type ExistentialDeposit = ConstU128<EXISTENTIAL_DEPOSIT>;
	type AccountStore = System;
	type WeightInfo = crate::weights::pallet_balances::WeightInfo<Runtime>;
	type RuntimeHoldReason = RuntimeHoldReason;
	type RuntimeFreezeReason = RuntimeFreezeReason;
	type DoneSlashHandler = ();
}

parameter_types! {
	/// Gross block reward for the first halving period, in smallest units.
	pub const InitialReward: Balance = 40 * super::UNIT;
	/// Blocks between reward halvings, roughly four years at a 10s block time.
	/// The geometric series caps unburned mined issuance at
	/// `2 * InitialReward * HalvingInterval` = 1,000,000,000 UNIT.
	pub const HalvingInterval: BlockNumber = 12_500_000;
	pub const ValidatorPotPalletId: PalletId = PalletId(*b"py/vlpot");
	pub ValidatorPotAccount: AccountId = ValidatorPotPalletId::get().into_account_truncating();
}

impl pallet_reward::Config for Runtime {
	type Currency = Balances;
	type FindAuthor = PowFindAuthor;
	type ValidatorPot = ValidatorPotAccount;
	type InitialReward = InitialReward;
	type HalvingInterval = HalvingInterval;
	type WeightInfo = pallet_reward::weights::SubstrateWeight<Runtime>;
}

parameter_types! {
	pub const TargetBlockFullness: Perquintill = Perquintill::from_percent(25);
	/// Upstream's 7.5e-5 assumes 6 second blocks, so the step scales with the
	/// 10 second block time to hold the same wall clock response. Sustained
	/// full blocks then reach `MaximumMultiplier` in under three days.
	pub AdjustmentVariable: Multiplier = Multiplier::saturating_from_rational(125, 1_000_000);
	/// A tenth of [`FEE_ANCHOR`], kept symmetric with `MaximumMultiplier`. The
	/// stock 1e-6 floor lets an idle chain erode the anchor by six orders of
	/// magnitude.
	pub MinimumMultiplier: Multiplier = Multiplier::saturating_from_integer(FEE_ANCHOR / 10);
	pub MaximumMultiplier: Multiplier = Multiplier::saturating_from_integer(FEE_ANCHOR * 10);
}

/// Drives the fee multiplier from whichever block dimension sits closest to its
/// own ceiling. Encoded length counts alongside ref time and proof size, so bytes
/// raise the price the way work does.
pub struct FullnessFeeUpdate<R>(core::marker::PhantomData<R>);

impl<R: frame_system::Config> FullnessFeeUpdate<R> {
	/// Usage and ceiling of the dimension nearest to full, in that dimension's unit.
	fn limiting_dimension() -> (u128, u128) {
		let weights = <R as frame_system::Config>::BlockWeights::get();
		let max_weight = weights.get(DispatchClass::Normal).max_total.unwrap_or(weights.max_block);
		let weight =
			frame_system::Pallet::<R>::block_weight().get(DispatchClass::Normal).min(max_weight);

		let lengths = <R as frame_system::Config>::BlockLength::get();
		let max_length = (*lengths.max.get(DispatchClass::Normal)).max(1);
		let length = frame_system::Pallet::<R>::block_size().min(max_length);

		let max_ref_time = max_weight.ref_time().max(1);
		let max_proof = max_weight.proof_size().max(1);
		let ref_time_share = Perbill::from_rational(weight.ref_time(), max_ref_time);
		let proof_share = Perbill::from_rational(weight.proof_size(), max_proof);
		let length_share = Perbill::from_rational(length, max_length);

		if length_share >= ref_time_share && length_share >= proof_share {
			(length.into(), max_length.into())
		} else if proof_share > ref_time_share {
			(weight.proof_size().into(), max_proof.into())
		} else {
			(weight.ref_time().into(), max_ref_time.into())
		}
	}
}

impl<R: frame_system::Config> Convert<Multiplier, Multiplier> for FullnessFeeUpdate<R> {
	fn convert(previous: Multiplier) -> Multiplier {
		let floor = MinimumMultiplier::get();
		let ceiling = MaximumMultiplier::get();
		let previous = previous.max(floor);

		let (used, limit) = Self::limiting_dimension();
		let target = TargetBlockFullness::get() * limit;

		let excess = used >= target;
		let gap = used.max(target).saturating_sub(used.min(target));
		let diff = Multiplier::saturating_from_rational(gap, limit);

		let variable = AdjustmentVariable::get();
		let half_variable_squared =
			variable.saturating_mul(variable) / Multiplier::saturating_from_integer(2);

		let first_term = variable.saturating_mul(diff);
		let second_term = half_variable_squared.saturating_mul(diff).saturating_mul(diff);

		if excess {
			let rise = first_term.saturating_add(second_term).saturating_mul(previous);
			previous.saturating_add(rise).clamp(floor, ceiling)
		} else {
			let fall = first_term.saturating_sub(second_term).saturating_mul(previous);
			previous.saturating_sub(fall).clamp(floor, ceiling)
		}
	}
}

impl<R: frame_system::Config> MultiplierUpdate for FullnessFeeUpdate<R> {
	fn min() -> Multiplier {
		MinimumMultiplier::get()
	}

	fn max() -> Multiplier {
		MaximumMultiplier::get()
	}

	fn target() -> Perquintill {
		TargetBlockFullness::get()
	}

	fn variability() -> Multiplier {
		AdjustmentVariable::get()
	}
}

/// Share of the fee the block author keeps. The remainder funds the validator
/// pot, so a miner paying itself to fill a block gets back less than it puts in.
pub const MINER_FEE_SHARE: Percent = Percent::from_percent(20);

/// Splits transaction fees between the validator pot and the block's PoW miner,
/// resolved through [`PowFindAuthor`] via `pallet-authorship`. Tips reach the
/// miner whole. Blocks without a PoW author digest, never produced by the
/// canonical chain, pay everything to the validator pot.
pub struct DealWithFees;

impl OnUnbalanced<Credit<AccountId, Balances>> for DealWithFees {
	fn on_nonzero_unbalanced(amount: Credit<AccountId, Balances>) {
		let rest = match crate::Authorship::author() {
			Some(author) => {
				let keep = MINER_FEE_SHARE * amount.peek();
				let (reward, rest) = amount.split(keep);
				let _ = <Balances as Balanced<AccountId>>::resolve(&author, reward);
				rest
			}
			None => amount,
		};
		let _ = <Balances as Balanced<AccountId>>::resolve(&ValidatorPotAccount::get(), rest);
	}

	fn on_unbalanceds(mut fees_then_tips: impl Iterator<Item = Credit<AccountId, Balances>>) {
		let Some(fee) = fees_then_tips.next() else { return };
		Self::on_unbalanced(fee);

		if let Some(tip) = fees_then_tips.next() {
			let dest = crate::Authorship::author().unwrap_or_else(ValidatorPotAccount::get);
			let _ = <Balances as Balanced<AccountId>>::resolve(&dest, tip);
		}
	}
}

/// Fee multiplier value at which [`WEIGHT_FEE`] and [`LENGTH_FEE`] are the
/// prices charged. Readers that floor the multiplier to an integer, as an EVM
/// gas price does, still see it move in steps of a ten-thousandth of the
/// anchor.
pub const FEE_ANCHOR: u128 = 10_000;

/// Price of one weight unit in smallest units at [`FEE_ANCHOR`]. A second of
/// reference compute costs 50 NUMN, so filling a block's normal class costs
/// 75 NUMN.
pub const WEIGHT_FEE: Balance = 50_000_000;

/// Price of one encoded byte at [`FEE_ANCHOR`]. Ethereum charges 16 gas per
/// non-zero calldata byte, priced here at 1000 gwei. Keeps a length-full block
/// within the same order as a weight-full one so neither dimension is the
/// cheap one to abuse.
pub const LENGTH_FEE: Balance = 16_000_000_000_000;

/// Byte price carrying the same congestion multiplier the weight price pays.
/// `compute_fee_raw` leaves the length term flat, so the multiplier has to come
/// from here.
pub struct AdjustedLengthToFee;

impl WeightToFee for AdjustedLengthToFee {
	type Balance = Balance;

	fn weight_to_fee(length: &Weight) -> Balance {
		let flat = (LENGTH_FEE / FEE_ANCHOR).saturating_mul(Balance::from(length.ref_time()));
		crate::TransactionPayment::next_fee_multiplier().saturating_mul_int(flat)
	}
}

impl pallet_transaction_payment::Config for Runtime {
	type RuntimeEvent = RuntimeEvent;
	type OnChargeTransaction = FungibleAdapter<Balances, DealWithFees>;
	type OperationalFeeMultiplier = ConstU8<5>;
	type WeightToFee = pallet_revive::evm::fees::BlockRatioFee<WEIGHT_FEE, FEE_ANCHOR, Runtime, Balance>;
	type LengthToFee = AdjustedLengthToFee;
	type FeeMultiplierUpdate = FullnessFeeUpdate<Runtime>;
	type WeightInfo = crate::weights::pallet_transaction_payment::WeightInfo<Runtime>;
}

impl pallet_prime::Config for Runtime {
	type WeightInfo = pallet_prime::weights::SubstrateWeight<Runtime>;
	type UpgradeOrigin = governance::RuntimeUpgrade;
}

parameter_types! {
	/// Deposits track the storage footprint of a pending multisig. Each
	/// signatory adds 32 bytes, priced at the same 0.01 NUMN per byte as
	/// bounty and preimage data.
	pub const MultisigDepositBase: Balance = 5 * UNIT;
	pub const MultisigDepositFactor: Balance = 32 * UNIT / 100;
}

impl pallet_multisig::Config for Runtime {
	type RuntimeEvent = RuntimeEvent;
	type RuntimeCall = RuntimeCall;
	type Currency = Balances;
	type DepositBase = MultisigDepositBase;
	type DepositFactor = MultisigDepositFactor;
	type MaxSignatories = ConstU32<100>;
	type WeightInfo = crate::weights::pallet_multisig::WeightInfo<Runtime>;
	type BlockNumberProvider = System;
}

impl pallet_utility::Config for Runtime {
	type RuntimeEvent = RuntimeEvent;
	type RuntimeCall = RuntimeCall;
	type PalletsOrigin = OriginCaller;
	type WeightInfo = crate::weights::pallet_utility::WeightInfo<Runtime>;
}

parameter_types! {
	/// Deposits track the storage footprint of proxy state, priced at the
	/// same 0.01 NUMN per byte as multisig and bounty data. A proxy entry
	/// holds 37 bytes and an announcement holds 68 bytes.
	pub const ProxyDepositBase: Balance = 5 * UNIT;
	pub const ProxyDepositFactor: Balance = 37 * UNIT / 100;
	pub const AnnouncementDepositBase: Balance = 5 * UNIT;
	pub const AnnouncementDepositFactor: Balance = 68 * UNIT / 100;
}

/// Call classes a proxy delegation may be restricted to.
#[derive(
	Copy,
	Clone,
	Eq,
	PartialEq,
	Ord,
	PartialOrd,
	Encode,
	Decode,
	DecodeWithMemTracking,
	Debug,
	MaxEncodedLen,
	TypeInfo,
	Default,
)]
pub enum ProxyType {
	#[default]
	Any,
	NonTransfer,
	Governance,
}

impl InstanceFilter<RuntimeCall> for ProxyType {
	fn filter(&self, c: &RuntimeCall) -> bool {
		match self {
			ProxyType::Any => true,
			// Contract calls carry value as well, so they are fenced off
			// together with direct transfers. Nested calls in a utility batch
			// inherit this filter through the origin. `vested_transfer` is the
			// only vesting call that moves funds, the rest only rewrite locks
			// on an account that already holds them. `Validator::lock` moves
			// funds into `BondEscrow`, so it is excluded here as well.
			// `Validator::request_exit` leaves funds untouched and remains
			// allowed, so a `NonTransfer` proxy can withdraw a validator from the set.
			ProxyType::NonTransfer => !matches!(
				c,
				RuntimeCall::Balances(..)
					| RuntimeCall::Revive(..)
					| RuntimeCall::Vesting(pallet_vesting::Call::vested_transfer { .. })
					| RuntimeCall::Validator(pallet_validator::Call::lock { .. })
			),
			ProxyType::Governance => matches!(
				c,
				RuntimeCall::Treasury(..)
					| RuntimeCall::Bounties(..)
					| RuntimeCall::ChildBounties(..)
					| RuntimeCall::ConvictionVoting(..)
					| RuntimeCall::Referenda(..)
					| RuntimeCall::Utility(..)
			),
		}
	}

	fn is_superset(&self, o: &Self) -> bool {
		match (self, o) {
			(x, y) if x == y => true,
			(ProxyType::Any, _) => true,
			(_, ProxyType::Any) => false,
			(ProxyType::NonTransfer, _) => true,
			_ => false,
		}
	}
}

impl pallet_proxy::Config for Runtime {
	type RuntimeEvent = RuntimeEvent;
	type RuntimeCall = RuntimeCall;
	type Currency = Balances;
	type ProxyType = ProxyType;
	type ProxyDepositBase = ProxyDepositBase;
	type ProxyDepositFactor = ProxyDepositFactor;
	type MaxProxies = ConstU32<32>;
	type WeightInfo = crate::weights::pallet_proxy::WeightInfo<Runtime>;
	type MaxPending = ConstU32<32>;
	type CallHasher = BlakeTwo256;
	type AnnouncementDepositBase = AnnouncementDepositBase;
	type AnnouncementDepositFactor = AnnouncementDepositFactor;
	type BlockNumberProvider = System;
}

parameter_types! {
	/// A grant small enough to fall under this is not worth the storage a
	/// schedule costs.
	pub const MinVestedTransfer: Balance = UNIT;
	/// `pallet-balances` folds every lock into one frozen figure and drops the
	/// reasons each carries, so this set buys no exemption whatever it holds.
	/// Empty spells out what actually happens, which is that unvested funds are
	/// fenced off from every use. A grant needs free balance beside it or the
	/// account cannot even afford to vest.
	pub UnvestedFundsAllowedWithdrawReasons: WithdrawReasons = WithdrawReasons::empty();
}

impl pallet_vesting::Config for Runtime {
	type RuntimeEvent = RuntimeEvent;
	type Currency = Balances;
	type BlockNumberToBalance = ConvertInto;
	type MinVestedTransfer = MinVestedTransfer;
	type UnvestedFundsAllowedWithdrawReasons = UnvestedFundsAllowedWithdrawReasons;
	type BlockNumberProvider = System;
	type WeightInfo = crate::weights::pallet_vesting::WeightInfo<Runtime>;
	const MAX_VESTING_SCHEDULES: u32 = 28;
}

impl pallet_difficulty::Config for Runtime {
	type TargetBlockTime = TargetBlockTime;
	type Halflife = DifficultyHalflife;
	type BreakThresholdSecs = DifficultyBreakThresholdSecs;
	type WeightInfo = pallet_difficulty::weights::SubstrateWeight<Runtime>;
}

/// Block-author finder shared by `pallet-authorship` and `pallet-reward`.
///
/// The internal and external miners write the block author as the payload of a
/// `PreRuntime(POW_ENGINE_ID, _)` digest. Decoding it here lets fee routing
/// ([`DealWithFees`]) credit the miner, enables block reward payouts, and lets
/// the GRANDPA equivocation report pipeline attribute a reporter.
pub struct PowFindAuthor;

impl frame_support::traits::FindAuthor<AccountId> for PowFindAuthor {
	fn find_author<'a, I>(digests: I) -> Option<AccountId>
	where
		I: 'a + IntoIterator<Item = (sp_runtime::ConsensusEngineId, &'a [u8])>,
	{
		use codec::Decode;
		use sp_consensus_pow::POW_ENGINE_ID;

		for (engine, mut data) in digests {
			if engine == POW_ENGINE_ID {
				return AccountId::decode(&mut data).ok();
			}
		}
		None
	}
}

impl pallet_authorship::Config for Runtime {
	type FindAuthor = PowFindAuthor;
	type EventHandler = ();
}

parameter_types! {
	pub const TreasuryPalletId: PalletId = PalletId(*b"py/trsry");
	pub const SpendPeriod: BlockNumber = DAYS;
	/// Treasury holds the genesis endowment with no ongoing income, so idle
	/// funds must not decay.
	pub const Burn: Permill = Permill::zero();
	pub const PayoutPeriod: BlockNumber = 30 * DAYS;
	pub const MaxApprovals: u32 = 100;
	pub TreasuryAccount: AccountId = Treasury::account_id();
}

impl pallet_treasury::Config for Runtime {
	type PalletId = TreasuryPalletId;
	type Currency = Balances;
	type RejectOrigin = EnsureRoot<AccountId>;
	type RuntimeEvent = RuntimeEvent;
	type SpendPeriod = SpendPeriod;
	type Burn = Burn;
	type BurnDestination = ();
	type SpendFunds = Bounties;
	type WeightInfo = crate::weights::pallet_treasury::WeightInfo<Runtime>;
	type MaxApprovals = MaxApprovals;
	type SpendOrigin = governance::TreasurySpender;
	type AssetKind = ();
	type Beneficiary = AccountId;
	type BeneficiaryLookup = IdentityLookup<AccountId>;
	type Paymaster = PayFromAccount<Balances, TreasuryAccount>;
	type BalanceConverter = UnityAssetBalanceConversion;
	type PayoutPeriod = PayoutPeriod;
	type BlockNumberProvider = System;
	#[cfg(feature = "runtime-benchmarks")]
	type BenchmarkHelper = ();
}

parameter_types! {
	pub const BountyDepositBase: Balance = 10 * UNIT;
	pub const BountyDepositPayoutDelay: BlockNumber = DAYS;
	pub const BountyUpdatePeriod: BlockNumber = 90 * DAYS;
	pub const CuratorDepositMultiplier: Permill = Permill::from_percent(50);
	pub const CuratorDepositMin: Option<Balance> = Some(10 * UNIT);
	pub const CuratorDepositMax: Option<Balance> = Some(1_000 * UNIT);
	pub const BountyValueMinimum: Balance = UNIT;
	pub const DataDepositPerByte: Balance = UNIT / 100;
	pub const MaximumReasonLength: u32 = 300;
}

impl pallet_bounties::Config for Runtime {
	type RuntimeEvent = RuntimeEvent;
	type BountyDepositBase = BountyDepositBase;
	type BountyDepositPayoutDelay = BountyDepositPayoutDelay;
	type BountyUpdatePeriod = BountyUpdatePeriod;
	type CuratorDepositMultiplier = CuratorDepositMultiplier;
	type CuratorDepositMin = CuratorDepositMin;
	type CuratorDepositMax = CuratorDepositMax;
	type BountyValueMinimum = BountyValueMinimum;
	type DataDepositPerByte = DataDepositPerByte;
	type MaximumReasonLength = MaximumReasonLength;
	type WeightInfo = pallet_bounties::weights::SubstrateWeight<Runtime>;
	type ChildBountyManager = ChildBounties;
	type OnSlash = Treasury;
	type TransferAllAssets = ();
}

parameter_types! {
	pub const ChildBountyValueMinimum: Balance = UNIT;
	pub const MaxActiveChildBountyCount: u32 = 1000;
}

impl pallet_child_bounties::Config for Runtime {
	type RuntimeEvent = RuntimeEvent;
	type MaxActiveChildBountyCount = MaxActiveChildBountyCount;
	type ChildBountyValueMinimum = ChildBountyValueMinimum;
	type WeightInfo = pallet_child_bounties::weights::SubstrateWeight<Runtime>;
}

parameter_types! {
	pub MaximumSchedulerWeight: Weight =
		Perbill::from_percent(80) * RuntimeBlockWeights::get().max_block;
}

impl pallet_scheduler::Config for Runtime {
	type RuntimeEvent = RuntimeEvent;
	type RuntimeOrigin = RuntimeOrigin;
	type PalletsOrigin = OriginCaller;
	type RuntimeCall = RuntimeCall;
	type MaximumWeight = MaximumSchedulerWeight;
	type ScheduleOrigin = EnsureRoot<AccountId>;
	#[cfg(feature = "runtime-benchmarks")]
	type MaxScheduledPerBlock = ConstU32<512>;
	#[cfg(not(feature = "runtime-benchmarks"))]
	type MaxScheduledPerBlock = ConstU32<50>;
	type WeightInfo = crate::weights::pallet_scheduler::WeightInfo<Runtime>;
	type OriginPrivilegeCmp = EqualPrivilegeOnly;
	type Preimages = Preimage;
	type BlockNumberProvider = System;
}

parameter_types! {
	pub const PreimageBaseDeposit: Balance = 5 * UNIT;
	pub const PreimageByteDeposit: Balance = UNIT / 100;
	pub const PreimageHoldReason: RuntimeHoldReason =
		RuntimeHoldReason::Preimage(pallet_preimage::HoldReason::Preimage);
}

impl pallet_preimage::Config for Runtime {
	type WeightInfo = crate::weights::pallet_preimage::WeightInfo<Runtime>;
	type RuntimeEvent = RuntimeEvent;
	type Currency = Balances;
	type ManagerOrigin = EnsureRoot<AccountId>;
	type Consideration = HoldConsideration<
		AccountId,
		Balances,
		PreimageHoldReason,
		LinearStoragePrice<PreimageBaseDeposit, PreimageByteDeposit, Balance>,
	>;
}

parameter_types! {
	/// Held for the fixed part of a `Registration` outside its `IdentityInfo`,
	/// 17 bytes at the 0.01 NUMN per byte storage price plus the 5 NUMN storage
	/// entry base shared with multisig and proxy.
	pub const IdentityBasicDeposit: Balance = 5 * UNIT + 17 * UNIT / 100;
	/// Priced per encoded byte of the `IdentityInfo` itself, at the same
	/// 0.01 NUMN per byte.
	pub const IdentityByteDeposit: Balance = UNIT / 100;
	/// A username adds 32 bytes of on-chain state.
	pub const UsernameDeposit: Balance = 32 * UNIT / 100;
	/// A sub-account adds 53 bytes across two trie items.
	pub const SubAccountDeposit: Balance = 5 * UNIT + 53 * UNIT / 100;
}

impl pallet_identity::Config for Runtime {
	type RuntimeEvent = RuntimeEvent;
	type Currency = Balances;
	type BasicDeposit = IdentityBasicDeposit;
	type ByteDeposit = IdentityByteDeposit;
	type UsernameDeposit = UsernameDeposit;
	type SubAccountDeposit = SubAccountDeposit;
	type MaxSubAccounts = ConstU32<100>;
	type IdentityInformation = crate::identity_info::IdentityInfo;
	type MaxRegistrars = ConstU32<1000>;
	type Slashed = Treasury;
	// Root reaches this through its own track. Killing an identity only clears
	// current state. The payload stays in the block that set it, so the power
	// removes nothing while handing prime a way to slash someone's deposit.
	type ForceOrigin = EnsureRoot<AccountId>;
	type RegistrarOrigin = governance::IdentityAdminOrigin;
	type OffchainSignature = Signature;
	type SigningPublicKey = <Signature as Verify>::Signer;
	type UsernameAuthorityOrigin = governance::IdentityAdminOrigin;
	type PendingUsernameExpiration = ConstU32<{ 7 * DAYS }>;
	type UsernameGracePeriod = ConstU32<{ 30 * DAYS }>;
	type MaxSuffixLength = ConstU32<7>;
	type MaxUsernameLength = ConstU32<32>;
	#[cfg(feature = "runtime-benchmarks")]
	type BenchmarkHelper = ();
	type WeightInfo = crate::weights::pallet_identity::WeightInfo<Runtime>;
}
