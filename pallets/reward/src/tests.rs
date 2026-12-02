use crate::{mock::*, BurnUntil};
use frame_support::traits::{Currency, Get};
use sp_keyring::Sr25519Keyring;
use sp_runtime::AccountId32;

fn initial_reward() -> Balance {
    <Test as crate::Config>::InitialReward::get()
}

fn halving_interval() -> u64 {
    <Test as crate::Config>::HalvingInterval::get()
}

fn validator_pot() -> AccountId32 {
    <Test as crate::Config>::ValidatorPot::get()
}

/// Mine authorless blocks up to `height - 1`, then one PoW block authored by
/// `miner` at `height`, returning `(miner_balance, pot_balance)`.
fn reward_at(height: u64, miner: &AccountId32) -> (Balance, Balance) {
    for _ in 1..height {
        advance_block();
    }
    advance_block_with(pow_author_digest(miner));
    (
        pallet_balances::Pallet::<Test>::free_balance(miner.clone()),
        pallet_balances::Pallet::<Test>::free_balance(validator_pot()),
    )
}

#[test]
fn splits_reward_between_author_and_validator_pot() {
    new_test_ext().execute_with(|| {
        let author = Sr25519Keyring::Alice.to_account_id();
        let other = Sr25519Keyring::Bob.to_account_id();
        let gross = initial_reward();
        let miner_share = gross / 2;

        advance_block_with(pow_author_digest(&author));

        assert_eq!(
            pallet_balances::Pallet::<Test>::free_balance(author),
            miner_share,
            "Block author should receive half the gross reward"
        );
        assert_eq!(
            pallet_balances::Pallet::<Test>::free_balance(validator_pot()),
            gross - miner_share,
            "Validator pot should receive the remaining half"
        );
        assert_eq!(
            pallet_balances::Pallet::<Test>::free_balance(other),
            0,
            "Other accounts should not receive the block reward"
        );
    });
}

#[test]
fn splits_reward_only_for_pow_author_when_multiple_digests() {
    new_test_ext().execute_with(|| {
        let author = Sr25519Keyring::Alice.to_account_id();
        let other = Sr25519Keyring::Bob.to_account_id();
        let gross = initial_reward();
        let miner_share = gross / 2;

        advance_block_with_array(Some(&[
            other_pre_runtime_digest(&other),
            other_digest(),
            pow_author_digest(&author),
        ]));

        assert_eq!(
            pallet_balances::Pallet::<Test>::free_balance(author),
            miner_share,
            "Block author should receive half the gross reward"
        );
        assert_eq!(
            pallet_balances::Pallet::<Test>::free_balance(validator_pot()),
            gross - miner_share,
            "Validator pot should receive the remaining half"
        );
        assert_eq!(
            pallet_balances::Pallet::<Test>::free_balance(other),
            0,
            "Other accounts should not receive the block reward"
        );
    });
}

#[test]
fn reward_accumulates_over_blocks() {
    new_test_ext().execute_with(|| {
        let gross = initial_reward();
        let miner_share = gross / 2;
        let pot_share = gross - miner_share;

        let miner1 = Sr25519Keyring::Alice.to_account_id();
        let miner2 = Sr25519Keyring::Bob.to_account_id();

        advance_block_with(pow_author_digest(&miner1));
        advance_block_with(pow_author_digest(&miner2));
        advance_block_with(pow_author_digest(&miner1));
        advance_block_with(pow_author_digest(&miner2));

        assert_eq!(pallet_balances::Pallet::<Test>::free_balance(miner1), miner_share * 2);
        assert_eq!(pallet_balances::Pallet::<Test>::free_balance(miner2), miner_share * 2);
        assert_eq!(pallet_balances::Pallet::<Test>::free_balance(validator_pot()), pot_share * 4);
    });
}

#[test]
fn no_reward_without_digest() {
    new_test_ext().execute_with(|| {
        let miner = Sr25519Keyring::Alice.to_account_id();
        advance_block();
        assert_eq!(pallet_balances::Pallet::<Test>::free_balance(miner), 0);
        assert_eq!(pallet_balances::Pallet::<Test>::free_balance(validator_pot()), 0);
    });
}

#[test]
fn no_reward_without_pow_digest() {
    new_test_ext().execute_with(|| {
        let miner = Sr25519Keyring::Alice.to_account_id();
        advance_block_with(other_pre_runtime_digest(&miner));
        assert_eq!(pallet_balances::Pallet::<Test>::free_balance(miner), 0);
        assert_eq!(pallet_balances::Pallet::<Test>::free_balance(validator_pot()), 0);
    });
}

#[test]
fn burn_until_halves_validator_share_before_cutoff_and_restores_at_cutoff() {
    new_test_ext().execute_with(|| {
        let miner = Sr25519Keyring::Alice.to_account_id();
        let gross = initial_reward();
        let miner_share = gross / 2;
        let burned_pot_share = gross / 4;
        let full_pot_share = gross - miner_share;

        BurnUntil::<Test>::put(3);

        advance_block_with(pow_author_digest(&miner));
        advance_block_with(pow_author_digest(&miner));
        assert_eq!(pallet_balances::Pallet::<Test>::free_balance(&miner), miner_share * 2);
        assert_eq!(
            pallet_balances::Pallet::<Test>::free_balance(validator_pot()),
            burned_pot_share * 2,
        );
        assert_eq!(
            <Balances as Currency<AccountId32>>::total_issuance(),
            (miner_share + burned_pot_share) * 2,
        );

        advance_block_with(pow_author_digest(&miner));
        assert_eq!(pallet_balances::Pallet::<Test>::free_balance(&miner), miner_share * 3);
        assert_eq!(
            pallet_balances::Pallet::<Test>::free_balance(validator_pot()),
            burned_pot_share * 2 + full_pot_share,
        );
        assert_eq!(
            <Balances as Currency<AccountId32>>::total_issuance(),
            (miner_share + burned_pot_share) * 2 + gross,
        );
    });
}

#[test]
fn reward_is_full_within_first_interval() {
    new_test_ext().execute_with(|| {
        let miner = Sr25519Keyring::Alice.to_account_id();
        let gross = initial_reward();
        // Last block before the first halving still pays the initial reward.
        let (miner_bal, pot_bal) = reward_at(halving_interval() - 1, &miner);
        assert_eq!(miner_bal, gross / 2);
        assert_eq!(pot_bal, gross - gross / 2);
    });
}

#[test]
fn reward_halves_at_each_interval() {
    new_test_ext().execute_with(|| {
        let miner = Sr25519Keyring::Alice.to_account_id();
        let halved = initial_reward() / 2;
        // Height == HalvingInterval crosses the first boundary and halves the gross reward.
        let (miner_bal, pot_bal) = reward_at(halving_interval(), &miner);
        assert_eq!(miner_bal, halved / 2);
        assert_eq!(pot_bal, halved - halved / 2);
    });
}

#[test]
fn reward_shifts_down_over_many_intervals() {
    new_test_ext().execute_with(|| {
        // InitialReward is 1024 == 2^10, so after 10 halvings gross reward is 1.
        let miner = Sr25519Keyring::Alice.to_account_id();
        let (miner_bal, pot_bal) = reward_at(halving_interval() * 10, &miner);
        assert_eq!(miner_bal + pot_bal, initial_reward() >> 10);
        assert_eq!(miner_bal, 0);
        assert_eq!(pot_bal, 1);
    });
}

#[test]
fn emission_ends_once_reward_shifts_out() {
    new_test_ext().execute_with(|| {
        // After 11 halvings the 2^10 gross reward shifts down to zero.
        let miner = Sr25519Keyring::Alice.to_account_id();
        let (miner_bal, pot_bal) = reward_at(halving_interval() * 11, &miner);
        assert_eq!(miner_bal, 0, "emission must stop once the reward reaches zero");
        assert_eq!(pot_bal, 0, "validator pot emission must stop once the reward reaches zero");
    });
}

#[test]
fn total_mined_issuance_stays_under_the_geometric_cap() {
    new_test_ext().execute_with(|| {
        let miner = Sr25519Keyring::Alice.to_account_id();
        let interval = halving_interval() as Balance;

        // Mine one interval past the last paying height.
        for _ in 1..=halving_interval() * 11 {
            advance_block_with(pow_author_digest(&miner));
        }

        // Genesis pays nothing, so the first period is one block short. Each
        // later period pays `interval` blocks, and those rewards are the powers
        // of two below `InitialReward`, summing to `InitialReward - 1`.
        let minted = (interval - 1) * initial_reward() + interval * (initial_reward() - 1);

        assert_eq!(
            <Balances as Currency<AccountId32>>::total_issuance(),
            minted,
            "emission must follow the truncated halving schedule"
        );
        assert!(
            minted < 2 * initial_reward() * interval,
            "mined issuance must stay under the geometric cap"
        );
    });
}
