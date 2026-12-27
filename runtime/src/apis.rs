// External crates imports
use alloc::{vec, vec::Vec};
use codec::Encode;
use frame_support::{
	genesis_builder_helper::{build_state, get_preset},
	weights::Weight,
};
use sp_api::{decl_runtime_apis, impl_runtime_apis};
use sp_core::{crypto::KeyTypeId, OpaqueMetadata, U256};
use sp_runtime::{
	traits::Block as BlockT,
	transaction_validity::{TransactionSource, TransactionValidity},
	ApplyExtrinsicResult,
};
use sp_version::RuntimeVersion;

// Local module imports
use super::{
	AccountId, Balance, Block, BlockNumber, Executive, Grandpa, Header, InherentDataExt, Nonce,
	Runtime, RuntimeCall, RuntimeGenesisConfig, Session, SessionKeys, System, TransactionPayment,
	Validator, VERSION,
	inherent_checks::{check_timestamp_drift, timestamp_from_inherent},
};

#[cfg(feature = "runtime-benchmarks")]
impl pallet_transaction_payment::BenchmarkConfig for Runtime {
	fn setup_benchmark_environment() {
		let author: AccountId = frame_benchmarking::account("author", 0, 0);
		System::deposit_log(sp_runtime::DigestItem::PreRuntime(
			sp_consensus_pow::POW_ENGINE_ID,
			author.encode(),
		));
		assert_eq!(crate::Authorship::author(), Some(author.clone()));
		assert!(!System::account_exists(&author));
		assert!(!System::account_exists(&crate::configs::ValidatorPotAccount::get()));
	}
}

#[cfg(feature = "runtime-benchmarks")]
impl pallet_evm_claims::BenchmarkConfig for Runtime {
	fn setup_benchmark_environment() {
		<Self as pallet_transaction_payment::BenchmarkConfig>::setup_benchmark_environment();
	}
}

decl_runtime_apis! {
	/// Runtime API supporting node-side GRANDPA vote reporting and state-tree
	/// challenge computation and fraud verification.
	pub trait ValidatorQualityApi {
		/// Return consolidated on-chain validator quality and GRANDPA anchoring status.
		fn quality_status() -> pallet_validator::QualityStatus<BlockNumber>;

		/// Return every sitting validator state-challenge slot scheduled at `block_number`.
		fn challenges_at_block(
			block_number: BlockNumber,
		) -> Vec<pallet_validator::StateChallengeSlot<AccountId>>;

		/// Return every unchallenged state proof still inside the dispute window at the next block.
		fn unchallenged_state_proofs(
		) -> Vec<pallet_validator::UnchallengedStateProof<AccountId, BlockNumber>>;

		/// Return `Some(challenged)` when a state proof record exists for
		/// `(session_index, slot, who)`, or `None` when absent on this fork.
		fn state_proof_status(session_index: u32, slot: u8, who: AccountId) -> Option<bool>;

		/// Return the validator protocol bounds at the queried block.
		fn protocol_limits() -> pallet_validator::ProtocolLimits<BlockNumber>;

		/// Classify a precommit using the session at the queried block.
		fn classify_grandpa_vote(
			vote: pallet_validator::GrandpaVoteInput<BlockNumber>,
			id: sp_consensus_grandpa::AuthorityId,
		) -> pallet_validator::GrandpaVoteEligibility;

		/// Classify a prevote for inclusion in the child of the queried parent.
		fn classify_stall_prevote(
			parent_hash: sp_core::H256,
			prevote: pallet_validator::StallPrevoteInput<BlockNumber>,
			id: sp_consensus_grandpa::AuthorityId,
		) -> pallet_validator::StallPrevoteEligibility<BlockNumber>;

		/// Return candidate `(AuthorityId, weight)` lists for `set_id` at `target_number`
		/// in priority order across live and unsettled forced-window authority sets.
		fn grandpa_set_authorities(
			set_id: sp_consensus_grandpa::SetId,
			target_number: BlockNumber,
		) -> Vec<sp_consensus_grandpa::AuthorityList>;

		/// Whether a commit for `set_id` at `target_number` advances the enacted GRANDPA
		/// authority set ID above anchored finality.
		fn has_unanchored_set_transition(
			set_id: sp_consensus_grandpa::SetId,
			target_number: BlockNumber,
		) -> bool;

		/// Return the queried block's timestamp in milliseconds since Unix epoch.
		fn block_timestamp() -> u64;

		/// Simulate next-block initialization on top of `parent_hash` and classify
		/// whether `commit` is `Urgent`, `Periodic`, `NotYet`, or `Invalid` as an inherent.
		fn classify_commit_inherent(
			parent_hash: sp_core::H256,
			set_id: sp_consensus_grandpa::SetId,
			round: u64,
			commit: pallet_validator::GrandpaCommit<Header>,
			votes_ancestries: Vec<Header>,
		) -> pallet_validator::CommitInherentStatus;
	}
}

fn classify_commit_at_next_block(
	parent_hash: sp_core::H256,
	set_id: sp_consensus_grandpa::SetId,
	round: u64,
	commit: pallet_validator::GrandpaCommit<Header>,
	votes_ancestries: Vec<Header>,
) -> pallet_validator::CommitInherentStatus {
	use frame_support::traits::Hooks as _;
	use pallet_session::ShouldEndSession as _;
	use sp_runtime::TransactionOutcome;

	let Some(next_block) = System::block_number().checked_add(1) else {
		return pallet_validator::CommitInherentStatus::Invalid;
	};

	frame_support::storage::with_transaction(
		|| -> TransactionOutcome<
			Result<pallet_validator::CommitInherentStatus, sp_runtime::DispatchError>,
		> {
			System::initialize(&next_block, &parent_hash, &Default::default());
			let _ = Validator::on_initialize(next_block);
			if <Runtime as pallet_session::Config>::ShouldEndSession::should_end_session(
				next_block,
			) {
				let _ = Session::on_initialize(next_block);
			}
			let status = Validator::classify_anchor_inherent(
				set_id,
				round,
				&commit.0,
				&votes_ancestries,
			);
			TransactionOutcome::Rollback(Ok(status))
		},
	)
	.unwrap_or(pallet_validator::CommitInherentStatus::Invalid)
}

pallet_revive::impl_runtime_apis_plus_revive_traits!(
	Runtime,
	Revive,
	Executive,
	EthExtraImpl,

	impl sp_api::Core<Block> for Runtime {
		fn version() -> RuntimeVersion {
			VERSION
		}

		fn execute_block(block: <Block as BlockT>::LazyBlock) {
			Executive::execute_block(block);
		}

		fn initialize_block(header: &<Block as BlockT>::Header) -> sp_runtime::ExtrinsicInclusionMode {
			Executive::initialize_block(header)
		}
	}

	impl sp_api::Metadata<Block> for Runtime {
		fn metadata() -> OpaqueMetadata {
			OpaqueMetadata::new(Runtime::metadata().into())
		}

		fn metadata_at_version(version: u32) -> Option<OpaqueMetadata> {
			Runtime::metadata_at_version(version)
		}

		fn metadata_versions() -> Vec<u32> {
			Runtime::metadata_versions()
		}
	}

	impl frame_support::view_functions::runtime_api::RuntimeViewFunction<Block> for Runtime {
		fn execute_view_function(id: frame_support::view_functions::ViewFunctionId, input: Vec<u8>) -> Result<Vec<u8>, frame_support::view_functions::ViewFunctionDispatchError> {
			Runtime::execute_view_function(id, input)
		}
	}

	impl sp_block_builder::BlockBuilder<Block> for Runtime {
		fn apply_extrinsic(extrinsic: <Block as BlockT>::Extrinsic) -> ApplyExtrinsicResult {
			Executive::apply_extrinsic(extrinsic)
		}

		fn finalize_block() -> <Block as BlockT>::Header {
			Executive::finalize_block()
		}

		fn inherent_extrinsics(data: sp_inherents::InherentData) -> Vec<<Block as BlockT>::Extrinsic> {
			data.create_extrinsics()
		}

		fn check_inherents(
			block: <Block as BlockT>::LazyBlock,
			data: sp_inherents::InherentData,
		) -> sp_inherents::CheckInherentsResult {
			use sp_runtime::traits::LazyBlock as _;
			use sp_timestamp::TimestampInherentData;

			let mut result = data.check_extrinsics(&block);

			// Enforce 2-second max future timestamp drift.
			// pallet_timestamp hardcodes 30s; we tighten it to 2s to prevent
			// miners from gaming ASERT difficulty calculations.
			if let Ok(Some(node_ts)) = data.timestamp_inherent_data() {
				let node_ts_ms: u64 = *node_ts;
				let parent_ts_ms: u64 = pallet_timestamp::Now::<Runtime>::get();

				for ext_result in block.extrinsics() {
					let Ok(ext) = ext_result else { continue };
					if let RuntimeCall::Timestamp(pallet_timestamp::Call::set { now }) =
						&ext.0.function
					{
						check_timestamp_drift(
							&mut result,
							*now,
							node_ts_ms,
							parent_ts_ms,
						);
						break;
					}
				}
			}

			result
		}
	}

	impl sp_transaction_pool::runtime_api::TaggedTransactionQueue<Block> for Runtime {
		fn validate_transaction(
			source: TransactionSource,
			tx: <Block as BlockT>::Extrinsic,
			block_hash: <Block as BlockT>::Hash,
		) -> TransactionValidity {
			Executive::validate_transaction(source, tx, block_hash)
		}
	}

	impl sp_offchain::OffchainWorkerApi<Block> for Runtime {
		fn offchain_worker(header: &<Block as BlockT>::Header) {
			Executive::offchain_worker(header)
		}
	}

	impl sp_session::SessionKeys<Block> for Runtime {
		fn generate_session_keys(owner: Vec<u8>, seed: Option<Vec<u8>>) -> sp_session::OpaqueGeneratedSessionKeys {
			SessionKeys::generate(&owner, seed).into()
		}

		fn decode_session_keys(
			encoded: Vec<u8>,
		) -> Option<Vec<(Vec<u8>, KeyTypeId)>> {
			SessionKeys::decode_into_raw_public_keys(&encoded)
		}
	}

	impl frame_system_rpc_runtime_api::AccountNonceApi<Block, AccountId, Nonce> for Runtime {
		fn account_nonce(account: AccountId) -> Nonce {
			System::account_nonce(account)
		}
	}

	impl pallet_transaction_payment_rpc_runtime_api::TransactionPaymentApi<Block, Balance> for Runtime {
		fn query_info(
			uxt: <Block as BlockT>::Extrinsic,
			len: u32,
		) -> pallet_transaction_payment_rpc_runtime_api::RuntimeDispatchInfo<Balance> {
			TransactionPayment::query_info(uxt, len)
		}
		fn query_fee_details(
			uxt: <Block as BlockT>::Extrinsic,
			len: u32,
		) -> pallet_transaction_payment::FeeDetails<Balance> {
			TransactionPayment::query_fee_details(uxt, len)
		}
		fn query_weight_to_fee(weight: Weight) -> Balance {
			TransactionPayment::weight_to_fee(weight)
		}
		fn query_length_to_fee(length: u32) -> Balance {
			TransactionPayment::length_to_fee(length)
		}
	}

	impl pallet_transaction_payment_rpc_runtime_api::TransactionPaymentCallApi<Block, Balance, RuntimeCall>
		for Runtime
	{
		fn query_call_info(
			call: RuntimeCall,
			len: u32,
		) -> pallet_transaction_payment::RuntimeDispatchInfo<Balance> {
			TransactionPayment::query_call_info(call, len)
		}
		fn query_call_fee_details(
			call: RuntimeCall,
			len: u32,
		) -> pallet_transaction_payment::FeeDetails<Balance> {
			TransactionPayment::query_call_fee_details(call, len)
		}
		fn query_weight_to_fee(weight: Weight) -> Balance {
			TransactionPayment::weight_to_fee(weight)
		}
		fn query_length_to_fee(length: u32) -> Balance {
			TransactionPayment::length_to_fee(length)
		}
	}

	#[cfg(feature = "runtime-benchmarks")]
	impl frame_benchmarking::Benchmark<Block> for Runtime {
		fn benchmark_metadata(extra: bool) -> (
			Vec<frame_benchmarking::BenchmarkList>,
			Vec<frame_support::traits::StorageInfo>,
		) {
			use frame_benchmarking::{baseline, BenchmarkList};
			use frame_support::traits::StorageInfoTrait;
			use frame_system_benchmarking::Pallet as SystemBench;
			use frame_system_benchmarking::extensions::Pallet as SystemExtensionsBench;
			use baseline::Pallet as BaselineBench;
			use super::*;

			let mut list = Vec::<BenchmarkList>::new();
			list_benchmarks!(list, extra);

			let storage_info = AllPalletsWithSystem::storage_info();

			(list, storage_info)
		}

		#[allow(non_local_definitions)]
		fn dispatch_benchmark(
			config: frame_benchmarking::BenchmarkConfig
		) -> Result<Vec<frame_benchmarking::BenchmarkBatch>, alloc::string::String> {
			use frame_benchmarking::{baseline, BenchmarkBatch};
			use sp_storage::TrackedStorageKey;
			use frame_system_benchmarking::Pallet as SystemBench;
			use frame_system_benchmarking::extensions::Pallet as SystemExtensionsBench;
			use baseline::Pallet as BaselineBench;
			use super::*;

			impl frame_system_benchmarking::Config for Runtime {}
			impl baseline::Config for Runtime {}

			use frame_support::traits::WhitelistedStorageKeys;
			let whitelist: Vec<TrackedStorageKey> = AllPalletsWithSystem::whitelisted_storage_keys();

			let mut batches = Vec::<BenchmarkBatch>::new();
			let params = (&config, &whitelist);
			add_benchmarks!(params, batches);

			Ok(batches)
		}
	}

	#[cfg(feature = "try-runtime")]
	impl frame_try_runtime::TryRuntime<Block> for Runtime {
		fn on_runtime_upgrade(checks: frame_try_runtime::UpgradeCheckSelect) -> (Weight, Weight) {
			// NOTE: intentional unwrap: we don't want to propagate the error backwards, and want to
			// have a backtrace here. If any of the pre/post migration checks fail, we shall stop
			// right here and right now.
			let weight = Executive::try_runtime_upgrade(checks).unwrap();
			(weight, super::configs::RuntimeBlockWeights::get().max_block)
		}

		fn execute_block(
			block: <Block as BlockT>::LazyBlock,
			state_root_check: bool,
			signature_check: bool,
			select: frame_try_runtime::TryStateSelect
		) -> Weight {
			// NOTE: intentional unwrap: we don't want to propagate the error backwards, and want to
			// have a backtrace here.
			Executive::try_execute_block(block, state_root_check, signature_check, select).expect("execute-block failed")
		}
	}

	impl pallet_difficulty::DifficultyApi<Block> for Runtime {
		fn anchor_params() -> (U256, u64, u64, u64, u64) {
			(
				pallet_difficulty::AnchorTarget::<Runtime>::get(),
				pallet_difficulty::AnchorTimestamp::<Runtime>::get(),
				pallet_difficulty::AnchorHeight::<Runtime>::get(),
				<<Runtime as pallet_difficulty::Config>::TargetBlockTime as frame_support::traits::Get<u64>>::get(),
				<<Runtime as pallet_difficulty::Config>::Halflife as frame_support::traits::Get<u64>>::get(),
			)
		}

		fn realtime_difficulty(block_timestamp_secs: u64) -> U256 {
			pallet_difficulty::Pallet::<Runtime>::realtime_difficulty(block_timestamp_secs)
		}

		fn difficulty_for_block(timestamp_inherent: Vec<u8>) -> Option<U256> {
			let now_ms = timestamp_from_inherent(&timestamp_inherent)?;
			Some(pallet_difficulty::Pallet::<Runtime>::realtime_difficulty(now_ms / 1000))
		}
	}

	impl poscan_pow::PowVerifyApi<Block> for Runtime {
		fn verify_seal(pre_hash: sp_core::H256, seal: Vec<u8>, difficulty: U256) -> bool {
			poscan::verify_seal(pre_hash, &seal, difficulty).unwrap_or(false)
		}

		fn generate_mesh(pre_hash: sp_core::H256, nonce: U256) -> Vec<u8> {
			poscan::WireMesh::from(poscan::Compute { pre_hash, nonce }.mesh()).encode()
		}
	}

	impl sp_consensus_grandpa::GrandpaApi<Block> for Runtime {
		fn grandpa_authorities() -> sp_consensus_grandpa::AuthorityList {
			Grandpa::grandpa_authorities()
		}

		fn current_set_id() -> sp_consensus_grandpa::SetId {
			Grandpa::current_set_id()
		}

		fn submit_report_equivocation_unsigned_extrinsic(
			equivocation_proof: sp_consensus_grandpa::EquivocationProof<
				<Block as sp_runtime::traits::Block>::Hash,
				sp_runtime::traits::NumberFor<Block>,
			>,
			key_owner_proof: sp_consensus_grandpa::OpaqueKeyOwnershipProof,
		) -> Option<()> {
			let key_owner_proof = key_owner_proof.decode()?;
			Grandpa::submit_unsigned_equivocation_report(equivocation_proof, key_owner_proof)
		}

		fn generate_key_ownership_proof(
			set_id: sp_consensus_grandpa::SetId,
			authority_id: sp_consensus_grandpa::AuthorityId,
		) -> Option<sp_consensus_grandpa::OpaqueKeyOwnershipProof> {
			use codec::Encode;
			crate::configs::GrandpaSetEquivocationSystem::prove_for_set(set_id, &authority_id)
				.map(|p| p.encode())
				.map(sp_consensus_grandpa::OpaqueKeyOwnershipProof::new)
		}
	}

	impl sp_genesis_builder::GenesisBuilder<Block> for Runtime {
		fn build_state(config: Vec<u8>) -> sp_genesis_builder::Result {
			build_state::<RuntimeGenesisConfig>(config)
		}

		fn get_preset(id: &Option<sp_genesis_builder::PresetId>) -> Option<Vec<u8>> {
			get_preset::<RuntimeGenesisConfig>(id, crate::genesis_config_presets::get_preset)
		}

		fn preset_names() -> Vec<sp_genesis_builder::PresetId> {
			crate::genesis_config_presets::preset_names()
		}
	}

	impl self::ValidatorQualityApi<Block> for Runtime {
		fn quality_status() -> pallet_validator::QualityStatus<BlockNumber> {
			Validator::quality_status()
		}

		fn challenges_at_block(
			block_number: BlockNumber,
		) -> Vec<pallet_validator::StateChallengeSlot<AccountId>> {
			Validator::challenges_at_block(block_number)
		}

		fn unchallenged_state_proofs(
		) -> Vec<pallet_validator::UnchallengedStateProof<AccountId, BlockNumber>> {
			Validator::unchallenged_state_proofs()
		}

		fn state_proof_status(session_index: u32, slot: u8, who: AccountId) -> Option<bool> {
			Validator::state_proof_status(session_index, slot, &who)
		}

		fn protocol_limits() -> pallet_validator::ProtocolLimits<BlockNumber> {
			Validator::protocol_limits()
		}

		fn classify_grandpa_vote(
			vote: pallet_validator::GrandpaVoteInput<BlockNumber>,
			id: sp_consensus_grandpa::AuthorityId,
		) -> pallet_validator::GrandpaVoteEligibility {
			Validator::classify_grandpa_vote(&vote, &id)
		}

		fn classify_stall_prevote(
			parent_hash: sp_core::H256,
			prevote: pallet_validator::StallPrevoteInput<BlockNumber>,
			id: sp_consensus_grandpa::AuthorityId,
		) -> pallet_validator::StallPrevoteEligibility<BlockNumber> {
			Validator::classify_stall_prevote(parent_hash, &prevote, &id)
		}

		fn grandpa_set_authorities(
			set_id: sp_consensus_grandpa::SetId,
			target_number: BlockNumber,
		) -> Vec<sp_consensus_grandpa::AuthorityList> {
			Validator::grandpa_set_authorities(set_id, target_number)
		}

		fn has_unanchored_set_transition(
			set_id: sp_consensus_grandpa::SetId,
			target_number: BlockNumber,
		) -> bool {
			Validator::has_unanchored_set_transition(set_id, target_number)
		}

		fn block_timestamp() -> u64 {
			pallet_timestamp::Now::<Runtime>::get()
		}

		fn classify_commit_inherent(
			parent_hash: sp_core::H256,
			set_id: sp_consensus_grandpa::SetId,
			round: u64,
			commit: pallet_validator::GrandpaCommit<Header>,
			votes_ancestries: Vec<Header>,
		) -> pallet_validator::CommitInherentStatus {
			classify_commit_at_next_block(parent_hash, set_id, round, commit, votes_ancestries)
		}
	}
);
