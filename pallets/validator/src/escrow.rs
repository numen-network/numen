//! Validator bond escrow lifecycle, unbonding queue, and slashing transfers.

use alloc::{collections::BTreeSet, vec::Vec};
use frame_support::{
	pallet_prelude::*,
	traits::{
		fungible::{Inspect as FungibleInspect, Mutate as FungibleMutate},
		tokens::{Fortitude, Preservation},
		Contains, Currency, Defensive, Get,
	},
};
use frame_system::pallet_prelude::BlockNumberFor;
use sp_runtime::traits::{CheckedAdd, One, Saturating, Zero};

use crate::{
	session::DutyScope, BalanceOf, BondInfo, Config, DesiredValidators, Error, Event, KickReason,
	OfflineSessionCount, OnTreasuryDeposit, Pallet, PendingValidators, RejoinCooldown,
	TotalBondedEscrow, TotalUnbondingCount, UnbondingAt, UnbondingCursor, ValidatorBonds,
	ValidatorStatus, LOG_TARGET, MAX_UNBONDING_BUCKETS_SCANNED,
};

impl<T: Config> Pallet<T> {
	pub(crate) fn bond_to_weight(amount: BalanceOf<T>) -> u64 {
		let unit = T::WeightUnit::get();
		if unit.is_zero() {
			return 0;
		}
		(amount / unit).try_into().unwrap_or(u64::MAX)
	}

	pub(crate) fn is_eligibly_seated(who: &T::AccountId) -> bool {
		ValidatorBonds::<T>::get(who).is_some_and(|b| b.status != ValidatorStatus::Kicked)
	}

	pub(crate) fn grandpa_weight_for_bond(
		bond: Option<&BondInfo<BalanceOf<T>, BlockNumberFor<T>>>,
	) -> u64 {
		let Some(bond) = bond.filter(|b| b.status != ValidatorStatus::Kicked) else {
			return 1;
		};
		let min_bond = T::MinBond::get();
		if bond.amount >= min_bond {
			Self::bond_to_weight(bond.amount).max(1)
		} else if bond.amount.is_zero() {
			Self::bond_to_weight(min_bond).max(1)
		} else {
			1
		}
	}

	/// Compute the effective GRANDPA voting weight for `who`, dropping kicked or
	/// unbonded accounts to `1` and granting unkicked zero-bond genesis seats a
	/// transitional [`Config::MinBond`] voting weight.
	pub fn grandpa_weight(who: &T::AccountId) -> u64 {
		let bond = ValidatorBonds::<T>::get(who);
		Self::grandpa_weight_for_bond(bond.as_ref())
	}

	pub(crate) fn do_lock(who: T::AccountId, amount: BalanceOf<T>) -> DispatchResult {
		let existing = ValidatorBonds::<T>::get(&who);
		if let Some(active_existing) = existing.as_ref()
			&& active_existing.status == ValidatorStatus::Active
		{
			return Self::do_increase_bond(who, active_existing.amount, amount);
		}

		let active = DesiredValidators::<T>::get();
		let pending = PendingValidators::<T>::get();
		ensure!(
			!active.contains(&who)
				&& !pending.contains(&who)
				&& (active.is_empty()
					|| !Self::has_duty(&who, DutyScope::ScheduledOrActiveGrandpa)),
			Error::<T>::AlreadyValidator,
		);

		let active_len = u32::try_from(active.len()).unwrap_or(u32::MAX);
		let pending_len = u32::try_from(pending.len()).unwrap_or(u32::MAX);
		ensure!(
			active_len.saturating_add(pending_len) < T::MaxValidators::get(),
			Error::<T>::TooManyValidators,
		);
		ensure!(Self::has_usable_keys(&who), Error::<T>::SessionKeysNotRegistered);
		ensure!(T::IdentityGate::contains(&who), Error::<T>::IdentityNotQualified);

		let now = frame_system::Pallet::<T>::block_number();
		if let Some(deadline) = RejoinCooldown::<T>::get(&who) {
			ensure!(deadline < now, Error::<T>::InCooldown);
		}

		let existing_amount = existing
			.as_ref()
			.map_or(BalanceOf::<T>::zero(), |b| b.amount);
		let total_bond = Self::fund_active_bond(&who, existing_amount, amount)?;
		RejoinCooldown::<T>::remove(&who);
		OfflineSessionCount::<T>::remove(&who);
		if let Some(unlock_block) = existing.and_then(|prev| prev.unlock_block) {
			Self::remove_from_unbonding(unlock_block, &who);
		}

		PendingValidators::<T>::mutate(|queue| {
			let _ = queue
				.try_push(who.clone())
				.defensive_proof("preflight ensures active plus pending stays below MaxValidators");
		});
		Self::deposit_event(Event::ValidatorBonded {
			who,
			added: amount,
			total_bond,
		});
		Ok(())
	}

	fn do_increase_bond(
		who: T::AccountId,
		existing_amount: BalanceOf<T>,
		amount: BalanceOf<T>,
	) -> DispatchResult {
		let unit = T::WeightUnit::get();
		ensure!(amount >= unit && !amount.is_zero(), Error::<T>::AmountBelowMinimum);

		let total_bond = Self::fund_active_bond(&who, existing_amount, amount)?;
		Self::deposit_event(Event::ValidatorBondIncreased {
			who,
			added: amount,
			total_bond,
		});
		Ok(())
	}

	fn fund_active_bond(
		who: &T::AccountId,
		existing_amount: BalanceOf<T>,
		amount: BalanceOf<T>,
	) -> Result<BalanceOf<T>, DispatchError> {
		let total_bond = existing_amount
			.checked_add(&amount)
			.ok_or(Error::<T>::ArithmeticOverflow)?;
		ensure!(
			total_bond >= T::MinBond::get(),
			Error::<T>::AmountBelowMinimum
		);
		Self::ensure_reducible_balance(who, amount)?;
		if !amount.is_zero() {
			Self::deposit_to_escrow(who, amount)?;
		}
		ValidatorBonds::<T>::insert(
			who,
			BondInfo {
				amount: total_bond,
				unlock_block: None,
				status: ValidatorStatus::Active,
			},
		);
		Ok(total_bond)
	}

	fn ensure_reducible_balance(who: &T::AccountId, amount: BalanceOf<T>) -> DispatchResult {
		if amount.is_zero() {
			return Ok(());
		}
		let reducible = <T::Currency as FungibleInspect<T::AccountId>>::reducible_balance(
			who,
			Preservation::Preserve,
			Fortitude::Polite,
		);
		ensure!(reducible >= amount, Error::<T>::InsufficientBalance);
		Ok(())
	}

	pub(crate) fn do_request_exit(who: T::AccountId) -> DispatchResult {
		let bond = ValidatorBonds::<T>::get(&who).ok_or(Error::<T>::NotValidator)?;
		ensure!(
			bond.status == ValidatorStatus::Active,
			Error::<T>::InvalidStatus
		);
		Self::remove_from_pending(&who);
		let now = frame_system::Pallet::<T>::block_number();
		Self::transition_to_exit(&who, bond, now, Self::has_duty(&who, DutyScope::Scheduled));
		Self::deposit_event(Event::ValidatorExitRequested { who });
		Ok(())
	}

	/// Start an active validator's exit and defer unbonding until scheduled duty ends.
	pub(crate) fn transition_to_exit(
		who: &T::AccountId,
		mut bond: BondInfo<BalanceOf<T>, BlockNumberFor<T>>,
		now: BlockNumberFor<T>,
		has_scheduled_duty: bool,
	) {
		bond.status = ValidatorStatus::ExitRequested;
		ValidatorBonds::<T>::insert(who, bond);
		Self::apply_rejoin_cooldown(who, now);
		if !has_scheduled_duty {
			Self::schedule_unbonding(who, now);
		}
	}

	pub(crate) fn do_force_slash_and_kick(
		offenders: BoundedVec<T::AccountId, T::MaxValidators>,
	) -> DispatchResult {
		ensure!(!offenders.is_empty(), Error::<T>::EmptyOffenders);

		let mut pending = PendingValidators::<T>::get();
		let mut pending_changed = false;
		let in_set_accounts = Self::collect_duty_accounts(DutyScope::Scheduled);
		let mut seen: BTreeSet<T::AccountId> = BTreeSet::new();

		for who in offenders {
			if !seen.insert(who.clone()) {
				continue;
			}
			if Self::remove_account_from_vec(&mut pending, &who) {
				pending_changed = true;
			}
			Self::slash_validator_inner(
				&who,
				KickReason::StallSlash,
				in_set_accounts.contains(&who),
			);
		}
		if pending_changed {
			PendingValidators::<T>::put(pending);
		}
		Ok(())
	}

	fn remove_account_from_vec(
		queue: &mut BoundedVec<T::AccountId, T::MaxValidators>,
		who: &T::AccountId,
	) -> bool {
		let Some(pos) = queue.iter().position(|a| a == who) else {
			return false;
		};
		queue.remove(pos);
		true
	}

	pub(crate) fn deposit_to_escrow(who: &T::AccountId, amount: BalanceOf<T>) -> DispatchResult {
		let escrow = T::BondEscrow::get();
		<T::Currency as FungibleMutate<T::AccountId>>::transfer(
			who,
			&escrow,
			amount,
			Preservation::Preserve,
		)?;
		<T::Currency as Currency<T::AccountId>>::deactivate(amount);
		TotalBondedEscrow::<T>::mutate(|total| *total = total.saturating_add(amount));
		Ok(())
	}

	pub(crate) fn release_from_escrow(dest: &T::AccountId, amount: BalanceOf<T>) -> bool {
		if amount.is_zero() {
			return true;
		}
		let escrow = T::BondEscrow::get();
		if let Err(err) = <T::Currency as FungibleMutate<T::AccountId>>::transfer(
			&escrow,
			dest,
			amount,
			Preservation::Expendable,
		) {
			log::error!(target: LOG_TARGET, "failed to release escrow balance {:?}", err);
			return false;
		}
		<T::Currency as Currency<T::AccountId>>::reactivate(amount);
		TotalBondedEscrow::<T>::mutate(|total| *total = total.saturating_sub(amount));
		true
	}

	pub(crate) fn remove_from_pending(who: &T::AccountId) {
		PendingValidators::<T>::mutate(|queue| {
			Self::remove_account_from_vec(queue, who);
		});
	}

	pub(crate) fn align_unlock_block(now: BlockNumberFor<T>) -> BlockNumberFor<T> {
		Self::align_session_boundary(now.saturating_add(T::UnbondingDuration::get()))
	}

	pub(crate) fn insert_unbonding(unlock_block: BlockNumberFor<T>, who: &T::AccountId) {
		if UnbondingAt::<T>::contains_key(unlock_block, who) {
			return;
		}
		let prev_count = TotalUnbondingCount::<T>::get();
		UnbondingAt::<T>::insert(unlock_block, who, ());
		TotalUnbondingCount::<T>::put(prev_count.saturating_add(1));
		if prev_count == 0 || unlock_block < UnbondingCursor::<T>::get() {
			UnbondingCursor::<T>::put(unlock_block);
		}
	}

	pub(crate) fn remove_from_unbonding(unlock_block: BlockNumberFor<T>, who: &T::AccountId) {
		if UnbondingAt::<T>::take(unlock_block, who).is_some() {
			TotalUnbondingCount::<T>::mutate(|c| *c = c.saturating_sub(1));
		}
	}

	/// Schedule a session-aligned unbonding unlock block for a departing validator,
	/// or clear its record immediately when its bond balance is zero.
	pub fn schedule_unbonding(who: &T::AccountId, now: BlockNumberFor<T>) {
		let Some(mut bond) = ValidatorBonds::<T>::get(who) else {
			return;
		};
		if bond.status == ValidatorStatus::Active || bond.unlock_block.is_some() {
			return;
		}
		if bond.amount.is_zero() {
			ValidatorBonds::<T>::remove(who);
			Self::evict_sitting_validator(who);
			OfflineSessionCount::<T>::remove(who);
			return;
		}
		let unlock_block = Self::align_unlock_block(now);
		bond.unlock_block = Some(unlock_block);
		let amount = bond.amount;
		ValidatorBonds::<T>::insert(who, bond);
		Self::insert_unbonding(unlock_block, who);
		Self::deposit_event(Event::UnbondingScheduled {
			who: who.clone(),
			amount,
			unlock_block,
		});
	}

	pub(crate) fn apply_rejoin_cooldown(who: &T::AccountId, now: BlockNumberFor<T>) {
		let deadline = now.saturating_add(T::RejoinCooldownPeriod::get());
		RejoinCooldown::<T>::mutate(who, |existing| {
			*existing = Some(existing.map_or(deadline, |prev| prev.max(deadline)));
		});
	}

	pub(crate) fn slash_validator(who: &T::AccountId, reason: KickReason) {
		Self::remove_from_pending(who);
		let in_set = Self::has_duty(who, DutyScope::Scheduled);
		Self::slash_validator_inner(who, reason, in_set);
	}

	pub(crate) fn slash_validator_inner(who: &T::AccountId, reason: KickReason, in_set: bool) {
		let slashed = Self::confiscate_bond_to_treasury(who, in_set);

		if let Some(slashed_amount) = slashed.filter(|amount| !amount.is_zero()) {
			log::warn!(target: LOG_TARGET, "validator bond slashed in full for {:?}", reason);
			Self::deposit_event(Event::ValidatorSlashed {
				who: who.clone(),
				amount: slashed_amount,
				reason,
			});
		}

		if slashed.is_some() || reason != KickReason::StallSlash {
			let now = frame_system::Pallet::<T>::block_number();
			Self::apply_rejoin_cooldown(who, now);
		}
		Self::evict_sitting_validator(who);
		OfflineSessionCount::<T>::remove(who);

		if slashed.is_some() {
			Self::deposit_event(Event::ValidatorKicked {
				who: who.clone(),
				reason,
			});
		}
	}

	fn confiscate_bond_to_treasury(who: &T::AccountId, in_set: bool) -> Option<BalanceOf<T>> {
		let mut bond = ValidatorBonds::<T>::get(who)?;
		let pending_slash = bond.amount;
		if !pending_slash.is_zero() {
			let treasury = T::TreasuryAccount::get();
			if !Self::release_from_escrow(&treasury, pending_slash) {
				bond.status = ValidatorStatus::Kicked;
				ValidatorBonds::<T>::insert(who, bond);
				if !in_set {
					Self::schedule_unbonding(who, frame_system::Pallet::<T>::block_number());
				}
				return Some(BalanceOf::<T>::zero());
			}
			T::OnTreasuryDeposit::on_treasury_deposit();
		}
		if let Some(unlock_block) = bond.unlock_block.take() {
			Self::remove_from_unbonding(unlock_block, who);
		}
		bond.amount = BalanceOf::<T>::zero();
		bond.status = ValidatorStatus::Kicked;
		if in_set {
			ValidatorBonds::<T>::insert(who, bond);
		} else {
			ValidatorBonds::<T>::remove(who);
		}
		Some(pending_slash)
	}

	pub(crate) fn kick_validator_offline(who: &T::AccountId) -> bool {
		let mut kicked = false;
		ValidatorBonds::<T>::mutate(who, |maybe_info| {
			if let Some(info) = maybe_info
				&& info.status == ValidatorStatus::Active
			{
				info.status = ValidatorStatus::Kicked;
				kicked = true;
			}
		});
		if !kicked {
			return false;
		}
		let now = frame_system::Pallet::<T>::block_number();
		Self::apply_rejoin_cooldown(who, now);
		Self::evict_sitting_validator(who);
		OfflineSessionCount::<T>::remove(who);
		Self::deposit_event(Event::ValidatorKicked {
			who: who.clone(),
			reason: KickReason::Offline,
		});
		true
	}

	pub(crate) fn process_unbonding_payouts(
		finality_advanced: bool,
		finalized: BlockNumberFor<T>,
	) {
		if !finality_advanced || TotalUnbondingCount::<T>::get() == 0 {
			return;
		}

		let period = T::SessionPeriod::get().max(One::one());
		let max_payouts = T::MaxUnbondingPayoutsPerSession::get();
		let mut cursor = UnbondingCursor::<T>::get();
		let mut payouts = 0u32;
		let mut buckets_scanned = 0u32;
		let mut live_duty: Option<BTreeSet<T::AccountId>> = None;

		while cursor <= finalized
			&& payouts < max_payouts
			&& buckets_scanned < MAX_UNBONDING_BUCKETS_SCANNED
			&& TotalUnbondingCount::<T>::get() > 0
		{
			let budget = usize::try_from(max_payouts.saturating_sub(payouts)).unwrap_or(0);
			Self::refund_unbonding_bucket(cursor, finalized, budget, &mut payouts, &mut live_duty);
			if UnbondingAt::<T>::iter_prefix(cursor).next().is_some() {
				break;
			}
			cursor = cursor.saturating_add(period).max(UnbondingCursor::<T>::get());
			buckets_scanned = buckets_scanned.saturating_add(1);
		}

		UnbondingCursor::<T>::put(cursor);
	}

	fn reschedule_unbonding_entry(
		cursor: BlockNumberFor<T>,
		finalized: BlockNumberFor<T>,
		who: &T::AccountId,
	) {
		let Some(mut bond) = ValidatorBonds::<T>::get(who) else {
			Self::remove_from_unbonding(cursor, who);
			return;
		};
		let next_bucket =
			Self::align_session_boundary(finalized.max(cursor).saturating_add(One::one()));
		Self::remove_from_unbonding(cursor, who);
		bond.unlock_block = Some(next_bucket);
		ValidatorBonds::<T>::insert(who, bond);
		Self::insert_unbonding(next_bucket, who);
	}

	fn refund_unbonding_bucket(
		cursor: BlockNumberFor<T>,
		finalized: BlockNumberFor<T>,
		budget: usize,
		payouts: &mut u32,
		live_duty: &mut Option<BTreeSet<T::AccountId>>,
	) {
		let accounts: Vec<T::AccountId> = UnbondingAt::<T>::iter_prefix(cursor)
			.take(budget)
			.map(|(who, _)| who)
			.collect();
		if accounts.is_empty() {
			return;
		}
		let live_duty = live_duty.get_or_insert_with(|| {
			Self::collect_duty_accounts(DutyScope::ScheduledOrActiveGrandpa)
		});
		let now = frame_system::Pallet::<T>::block_number();

		for who in accounts {
			*payouts = payouts.saturating_add(1);
			if live_duty.contains(&who) {
				Self::reschedule_unbonding_entry(cursor, finalized, &who);
				continue;
			}
			let Some(bond) = ValidatorBonds::<T>::get(&who) else {
				Self::remove_from_unbonding(cursor, &who);
				continue;
			};
			if !Self::release_from_escrow(&who, bond.amount) {
				Self::reschedule_unbonding_entry(cursor, finalized, &who);
				continue;
			}
			Self::remove_from_unbonding(cursor, &who);
			ValidatorBonds::<T>::remove(&who);
			OfflineSessionCount::<T>::remove(&who);
			if RejoinCooldown::<T>::get(&who).is_some_and(|deadline| deadline < now) {
				RejoinCooldown::<T>::remove(&who);
			}
			Self::deposit_event(Event::BondRefunded {
				who,
				amount: bond.amount,
			});
		}
	}
}
