//! Node-side validator quality services: GRANDPA justification staging,
//! block-author quality inherents, local GRANDPA vote reporting, and
//! 128-step state-tree challenge responses.

mod authority_history;
mod commit_cleaner;
mod common;
mod fraud_scanner;
mod inherent_source;
mod staged_commits;
mod state_challenge;
mod tap_keystore;
mod vote_reporter;

#[cfg(test)]
#[path = "tests/helpers.rs"]
mod test_helpers;

/// Block-author inherent source and background justification collector.
pub use inherent_source::{run_commit_collector, ValidatorInherentSource};
/// Authority task for scheduled state challenges.
pub use state_challenge::run_state_challenge_service;
/// Local GRANDPA vote capture at the voter keystore.
pub use tap_keystore::{LocalGrandpaVote, TapKeystore};
/// Authority task for reporting local GRANDPA votes.
pub use vote_reporter::run_vote_reporter;
