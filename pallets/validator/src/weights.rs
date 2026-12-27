//! Conservative placeholder weights for `pallet_validator` pending calibration
//! on the reference benchmark machine via `.maintain/run-benchmarks.sh`.

#![allow(unused_parens)]
#![allow(unused_imports)]
#![allow(missing_docs)]

use core::marker::PhantomData;
use frame_support::{
	traits::Get,
	weights::{constants::RocksDbWeight, Weight},
};

/// Weight functions needed for `pallet_validator`.
pub trait WeightInfo {
	fn lock() -> Weight;
	fn request_exit() -> Weight;
	fn anchor_grandpa_commit(v: u32) -> Weight;
	fn submit_grandpa_vote() -> Weight;
	fn submit_stall_prevote() -> Weight;
	fn submit_state_proof() -> Weight;
	fn challenge_state_proof() -> Weight;
	fn challenge_state_proof_input(n: u32) -> Weight;
	fn force_slash_and_kick(v: u32) -> Weight;
	fn on_finalize_timestamp() -> Weight;
}

/// Conservative placeholder weights for `pallet_validator`.
pub struct SubstrateWeight<T>(PhantomData<T>);
impl<T: frame_system::Config> WeightInfo for SubstrateWeight<T> {
	fn lock() -> Weight {
		Weight::from_parts(250_000_000, 360_000)
			.saturating_add(T::DbWeight::get().reads(22_u64))
			.saturating_add(T::DbWeight::get().writes(10_u64))
	}

	fn request_exit() -> Weight {
		Weight::from_parts(120_000_000, 220_000)
			.saturating_add(T::DbWeight::get().reads(12_u64))
			.saturating_add(T::DbWeight::get().writes(6_u64))
	}

	fn anchor_grandpa_commit(v: u32) -> Weight {
		Weight::from_parts(60_000_000, 40_000)
			.saturating_add(Weight::from_parts(80_000_000, 3_000).saturating_mul(u64::from(v)))
			.saturating_add(T::DbWeight::get().reads(10_u64))
			.saturating_add(T::DbWeight::get().reads(2_u64.saturating_mul(u64::from(v))))
			.saturating_add(T::DbWeight::get().writes(8_u64))
			.saturating_add(T::DbWeight::get().writes(u64::from(v)))
	}

	fn submit_grandpa_vote() -> Weight {
		Weight::from_parts(100_000_000, 12_000)
			.saturating_add(T::DbWeight::get().reads(6_u64))
			.saturating_add(T::DbWeight::get().writes(1_u64))
	}

	fn submit_stall_prevote() -> Weight {
		Weight::from_parts(150_000_000, 240_000)
			.saturating_add(T::DbWeight::get().reads(16_u64))
			.saturating_add(T::DbWeight::get().writes(6_u64))
	}

	fn submit_state_proof() -> Weight {
		Weight::from_parts(120_000_000, 12_000)
			.saturating_add(T::DbWeight::get().reads(6_u64))
			.saturating_add(T::DbWeight::get().writes(1_u64))
	}

	fn challenge_state_proof() -> Weight {
		Weight::from_parts(1_500_000_000, 96_000)
			.saturating_add(Weight::from_parts(50_000_000, 0).saturating_mul(512_u64))
			.saturating_add(T::DbWeight::get().reads(16_u64))
			.saturating_add(T::DbWeight::get().writes(14_u64))
	}

	fn challenge_state_proof_input(n: u32) -> Weight {
		Weight::from_parts(8_000_000, 3_072)
			.saturating_mul(u64::from(n))
			.saturating_add(T::DbWeight::get().reads(1_u64))
	}

	fn force_slash_and_kick(v: u32) -> Weight {
		Weight::from_parts(80_000_000, 64_000)
			.saturating_add(Weight::from_parts(120_000_000, 8_000).saturating_mul(u64::from(v)))
			.saturating_add(T::DbWeight::get().reads(6_u64))
			.saturating_add(T::DbWeight::get().reads(10_u64.saturating_mul(u64::from(v))))
			.saturating_add(T::DbWeight::get().writes(4_u64))
			.saturating_add(T::DbWeight::get().writes(9_u64.saturating_mul(u64::from(v))))
	}

	fn on_finalize_timestamp() -> Weight {
		Weight::from_parts(15_000_000, 1_500)
			.saturating_add(T::DbWeight::get().reads(2_u64))
			.saturating_add(T::DbWeight::get().writes(2_u64))
	}
}

impl WeightInfo for () {
	fn lock() -> Weight {
		Weight::from_parts(250_000_000, 360_000)
			.saturating_add(RocksDbWeight::get().reads(22_u64))
			.saturating_add(RocksDbWeight::get().writes(10_u64))
	}

	fn request_exit() -> Weight {
		Weight::from_parts(120_000_000, 220_000)
			.saturating_add(RocksDbWeight::get().reads(12_u64))
			.saturating_add(RocksDbWeight::get().writes(6_u64))
	}

	fn anchor_grandpa_commit(v: u32) -> Weight {
		Weight::from_parts(60_000_000, 40_000)
			.saturating_add(Weight::from_parts(80_000_000, 3_000).saturating_mul(u64::from(v)))
			.saturating_add(RocksDbWeight::get().reads(10_u64))
			.saturating_add(RocksDbWeight::get().reads(2_u64.saturating_mul(u64::from(v))))
			.saturating_add(RocksDbWeight::get().writes(8_u64))
			.saturating_add(RocksDbWeight::get().writes(u64::from(v)))
	}

	fn submit_grandpa_vote() -> Weight {
		Weight::from_parts(100_000_000, 12_000)
			.saturating_add(RocksDbWeight::get().reads(6_u64))
			.saturating_add(RocksDbWeight::get().writes(1_u64))
	}

	fn submit_stall_prevote() -> Weight {
		Weight::from_parts(150_000_000, 240_000)
			.saturating_add(RocksDbWeight::get().reads(16_u64))
			.saturating_add(RocksDbWeight::get().writes(6_u64))
	}

	fn submit_state_proof() -> Weight {
		Weight::from_parts(120_000_000, 12_000)
			.saturating_add(RocksDbWeight::get().reads(6_u64))
			.saturating_add(RocksDbWeight::get().writes(1_u64))
	}

	fn challenge_state_proof() -> Weight {
		Weight::from_parts(1_500_000_000, 96_000)
			.saturating_add(Weight::from_parts(50_000_000, 0).saturating_mul(512_u64))
			.saturating_add(RocksDbWeight::get().reads(16_u64))
			.saturating_add(RocksDbWeight::get().writes(14_u64))
	}

	fn challenge_state_proof_input(n: u32) -> Weight {
		Weight::from_parts(8_000_000, 3_072)
			.saturating_mul(u64::from(n))
			.saturating_add(RocksDbWeight::get().reads(1_u64))
	}

	fn force_slash_and_kick(v: u32) -> Weight {
		Weight::from_parts(80_000_000, 64_000)
			.saturating_add(Weight::from_parts(120_000_000, 8_000).saturating_mul(u64::from(v)))
			.saturating_add(RocksDbWeight::get().reads(6_u64))
			.saturating_add(RocksDbWeight::get().reads(10_u64.saturating_mul(u64::from(v))))
			.saturating_add(RocksDbWeight::get().writes(4_u64))
			.saturating_add(RocksDbWeight::get().writes(9_u64.saturating_mul(u64::from(v))))
	}

	fn on_finalize_timestamp() -> Weight {
		Weight::from_parts(15_000_000, 1_500)
			.saturating_add(RocksDbWeight::get().reads(2_u64))
			.saturating_add(RocksDbWeight::get().writes(2_u64))
	}
}
