//! Session qualification checks, proportional reward distribution, and
//! correlation-aware offline kicks with circuit breakers.

use alloc::collections::BTreeSet;
use frame_support::{
	traits::{
		fungible::{Inspect as FungibleInspect, Mutate as FungibleMutate},
		tokens::{Fortitude, Preservation},
		ConstU32, Defensive, Get,
	},
	BoundedVec,
};
use frame_system::pallet_prelude::BlockNumberFor;
use sp_runtime::{
	helpers_128bit::multiply_by_rational_with_rounding,
	traits::{Saturating, Zero},
	Rounding,
};

use crate::{
	BalanceOf, Config, Event, OfflineKickRecord, OfflineSessionCount, OnTreasuryDeposit, Pallet,
	RecentOfflineKickWeights, StateProofs, VotedThisSession, CHALLENGES_PER_SESSION,
	MAX_OFFLINE_KICK_HISTORY,
};

impl<T: Config> Pallet<T> {
	pub(crate) fn is_validator_qualified(
		session_index: u32,
		who: &T::AccountId,
		active_grandpa_owners: &BTreeSet<T::AccountId>,
	) -> bool {
		if active_grandpa_owners.contains(who) && !VotedThisSession::<T>::contains_key(who) {
			return false;
		}
		for slot in 0..CHALLENGES_PER_SESSION {
			let ok = StateProofs::<T>::get(session_index, (slot, who))
				.is_some_and(|record| !record.challenged);
			if !ok {
				return false;
			}
		}
		true
	}

	pub(crate) fn distribute_session_rewards(
		session_index: u32,
		can_pay_validators: bool,
		total_paid_weight: u64,
		qualified_paid: &[(T::AccountId, u64)],
	) {
		let pot = T::RewardPot::get();
		let distributable = <T::Currency as FungibleInspect<T::AccountId>>::reducible_balance(
			&pot,
			Preservation::Preserve,
			Fortitude::Polite,
		);
		if distributable.is_zero() {
			return;
		}

		if !can_pay_validators || total_paid_weight == 0 {
			Self::route_unallocated_rewards_to_treasury(session_index, &pot, distributable);
			return;
		}

		let paid_out = Self::pay_qualified_validators(
			&pot,
			distributable,
			total_paid_weight,
			qualified_paid,
		);
		let remainder = distributable.saturating_sub(paid_out);
		let to_treasury =
			Self::route_unallocated_rewards_to_treasury(session_index, &pot, remainder);

		Self::deposit_event(Event::SessionRewardsDistributed {
			session_index,
			total_paid: paid_out,
			to_treasury,
		});
	}

	fn pay_qualified_validators(
		pot: &T::AccountId,
		distributable: BalanceOf<T>,
		total_paid_weight: u64,
		qualified_paid: &[(T::AccountId, u64)],
	) -> BalanceOf<T> {
		let distributable_u128: u128 = distributable.try_into().unwrap_or(0);
		let denom = u128::from(total_paid_weight);
		let mut paid_out = BalanceOf::<T>::zero();

		for (who, weight) in qualified_paid {
			let Some(share) = Self::compute_validator_share(distributable_u128, *weight, denom)
			else {
				continue;
			};
			if <T::Currency as FungibleMutate<T::AccountId>>::transfer(
				pot,
				who,
				share,
				Preservation::Preserve,
			)
			.defensive()
			.is_ok()
			{
				paid_out = paid_out.saturating_add(share);
			}
		}
		paid_out
	}

	fn compute_validator_share(
		distributable_u128: u128,
		weight: u64,
		denom: u128,
	) -> Option<BalanceOf<T>> {
		if weight == 0 {
			return None;
		}
		let share_u128 = multiply_by_rational_with_rounding(
			distributable_u128,
			u128::from(weight),
			denom,
			Rounding::Down,
		)?;
		let share = BalanceOf::<T>::try_from(share_u128).ok()?;
		(!share.is_zero()).then_some(share)
	}

	fn route_unallocated_rewards_to_treasury(
		session_index: u32,
		pot: &T::AccountId,
		amount: BalanceOf<T>,
	) -> BalanceOf<T> {
		if amount.is_zero() {
			return BalanceOf::<T>::zero();
		}
		let treasury = T::TreasuryAccount::get();
		if <T::Currency as FungibleMutate<T::AccountId>>::transfer(
			pot,
			&treasury,
			amount,
			Preservation::Preserve,
		)
		.defensive()
		.is_err()
		{
			return BalanceOf::<T>::zero();
		}
		T::OnTreasuryDeposit::on_treasury_deposit();
		Self::deposit_event(Event::UnallocatedRewardsToTreasury {
			session_index,
			amount,
		});
		amount
	}

	pub(crate) fn process_offline_quality(
		session_index: u32,
		qualified_active: &[T::AccountId],
		unqualified_active: &[(T::AccountId, u64)],
		total_active_weight: u64,
		active_count: u32,
	) {
		for who in qualified_active {
			if OfflineSessionCount::<T>::contains_key(who) {
				OfflineSessionCount::<T>::remove(who);
			}
		}
		if unqualified_active.is_empty() || total_active_weight == 0 {
			return;
		}

		let now = frame_system::Pallet::<T>::block_number();
		let kick_window = T::OfflineKickWindow::get();
		let mut history = RecentOfflineKickWeights::<T>::get();
		history.retain(|entry| now.saturating_sub(entry.block) <= kick_window);

		let budget = RollingKickBudget {
			min_active: T::MinActiveValidatorsForOfflineKick::get(),
			remaining_active: active_count,
			remaining_active_weight: total_active_weight,
			recently_kicked_weight: history
				.iter()
				.fold(0u64, |acc, entry| acc.saturating_add(entry.weight)),
		};
		let unqualified_weight = unqualified_active
			.iter()
			.fold(0u64, |acc, (_, w)| acc.saturating_add(*w));

		let mass_unqualified =
			u128::from(unqualified_weight).saturating_mul(3) >= u128::from(total_active_weight);
		if mass_unqualified || budget.kick_limit_reached() {
			RecentOfflineKickWeights::<T>::put(history);
			Self::emit_offline_breaker_triggered(
				session_index,
				unqualified_weight,
				total_active_weight,
				active_count,
			);
			return;
		}

		let mut step_ctx = OfflineStepCtx {
			session_index,
			step: if unqualified_active.len() >= 2 { 2 } else { 1 },
			threshold: T::OfflineThreshold::get().max(1),
			budget,
			unqualified_weight,
			total_active_weight,
			now,
			breaker_emitted: false,
			history: &mut history,
		};

		for (who, eff_weight) in unqualified_active {
			Self::apply_single_offline_step(who, *eff_weight, &mut step_ctx);
		}

		RecentOfflineKickWeights::<T>::put(history);
	}

	fn emit_offline_breaker_triggered(
		session_index: u32,
		unqualified_weight: u64,
		total_weight: u64,
		active_count: u32,
	) {
		Self::deposit_event(Event::OfflineKickCircuitBreakerTriggered {
			session_index,
			unqualified_weight,
			total_weight,
			active_count,
		});
	}

	fn apply_single_offline_step(
		who: &T::AccountId,
		eff_weight: u64,
		ctx: &mut OfflineStepCtx<'_, BlockNumberFor<T>>,
	) {
		let new_count = OfflineSessionCount::<T>::get(who).saturating_add(ctx.step);
		if new_count < ctx.threshold {
			OfflineSessionCount::<T>::insert(who, new_count);
			return;
		}

		if !ctx.budget.can_kick(eff_weight) {
			OfflineSessionCount::<T>::insert(who, ctx.threshold);
			if !ctx.breaker_emitted {
				ctx.breaker_emitted = true;
				Self::emit_offline_breaker_triggered(
					ctx.session_index,
					ctx.unqualified_weight,
					ctx.total_active_weight,
					ctx.budget.remaining_active,
				);
			}
			return;
		}

		if Self::kick_validator_offline(who) {
			ctx.budget.record_kick(eff_weight);
			Self::append_kick_history(ctx.history, ctx.now, eff_weight);
		}
	}

	fn append_kick_history(
		history: &mut BoundedVec<
			OfflineKickRecord<BlockNumberFor<T>>,
			ConstU32<MAX_OFFLINE_KICK_HISTORY>,
		>,
		now: BlockNumberFor<T>,
		eff_weight: u64,
	) {
		if let Some(last) = history.last_mut()
			&& last.block == now
		{
			last.weight = last.weight.saturating_add(eff_weight);
			return;
		}
		if history.is_full() {
			history.remove(0);
		}
		let _ = history.try_push(OfflineKickRecord {
			block: now,
			weight: eff_weight,
		});
	}
}

struct OfflineStepCtx<'a, BlockNumber> {
	session_index: u32,
	step: u32,
	threshold: u32,
	budget: RollingKickBudget,
	unqualified_weight: u64,
	total_active_weight: u64,
	now: BlockNumber,
	breaker_emitted: bool,
	history: &'a mut BoundedVec<OfflineKickRecord<BlockNumber>, ConstU32<MAX_OFFLINE_KICK_HISTORY>>,
}

struct RollingKickBudget {
	min_active: u32,
	remaining_active: u32,
	remaining_active_weight: u64,
	recently_kicked_weight: u64,
}

impl RollingKickBudget {
	fn kick_limit_reached(&self) -> bool {
		!self.can_kick(0)
	}

	fn can_kick(&self, weight: u64) -> bool {
		let cohort = self
			.remaining_active_weight
			.saturating_add(self.recently_kicked_weight);
		let projected = self.recently_kicked_weight.saturating_add(weight);
		self.remaining_active > self.min_active
			&& u128::from(projected).saturating_mul(4) < u128::from(cohort)
	}

	fn record_kick(&mut self, weight: u64) {
		self.remaining_active = self.remaining_active.saturating_sub(1);
		self.remaining_active_weight = self.remaining_active_weight.saturating_sub(weight);
		self.recently_kicked_weight = self.recently_kicked_weight.saturating_add(weight);
	}
}
