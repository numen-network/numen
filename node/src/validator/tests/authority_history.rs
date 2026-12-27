use super::*;
use std::collections::BTreeSet;

#[test]
fn active_set_takes_priority_over_unsettled_forced_sets() {
	let unsettled = collect_candidate_set_ids(CandidateSetIdInputs {
		active: 9,
		max_active: 14,
		current: Some(9),
		anchored: 7,
		parent_active: Some(8),
		parent_max_active: Some(12),
		parent_current: Some(9),
	});
	assert_eq!(unsettled.first().copied(), Some(9));
	for expected_set in 7..=14 {
		assert!(
			unsettled.contains(&expected_set),
			"expected unsettled forced set {expected_set} in {unsettled:?}",
		);
	}
}

#[test]
fn recent_set_span_excludes_the_immediate_predecessor() {
	let wide_upper: SetId = 25;
	let wide_window = collect_candidate_set_ids(CandidateSetIdInputs {
		active: 5,
		max_active: wide_upper,
		current: Some(5),
		anchored: 2,
		parent_active: None,
		parent_max_active: None,
		parent_current: None,
	});
	let unique_wide: BTreeSet<SetId> = wide_window.iter().copied().collect();
	assert_eq!(unique_wide.len(), wide_window.len());
	assert!(wide_window.contains(&5));
	assert!(wide_window.contains(&4));
	assert!(wide_window.contains(&2));
	assert!(wide_window.contains(&3));
	let first_included = wide_upper - MAX_CANDIDATE_SET_ID_SPAN as SetId + 1;
	assert!(!wide_window.contains(&(first_included - 1)));
	for recent_upper in first_included..=wide_upper {
		assert!(
			wide_window.contains(&recent_upper),
			"expected top window set {recent_upper} in {wide_window:?}",
		);
	}
}

#[test]
fn parent_sets_survive_outside_the_recent_span() {
	let wide_upper: SetId = 25;
	let parent_outside_range = collect_candidate_set_ids(CandidateSetIdInputs {
		active: 5,
		max_active: wide_upper,
		current: Some(5),
		anchored: 2,
		parent_active: Some(1),
		parent_max_active: Some(8),
		parent_current: Some(9),
	});
	assert!(parent_outside_range.contains(&1));
	assert!(parent_outside_range.contains(&8));
	assert!(parent_outside_range.contains(&9));
}

#[test]
fn parent_maximum_extends_the_candidate_span() {
	let parent_sets_upper = collect_candidate_set_ids(CandidateSetIdInputs {
		active: 4,
		anchored: 4,
		parent_max_active: Some(7),
		max_active: 4,
		current: None,
		parent_active: Some(4),
		parent_current: None,
	});
	for expected_set in 4..=7 {
		assert!(parent_sets_upper.contains(&expected_set));
	}
}

#[test]
fn a_standard_handoff_preserves_the_last_target_of_the_previous_set() {
	let standard_handoff =
		AuthorityHistory::from_changes(1, &AuthoritySetChanges::from(vec![(0, 18)]));
	assert!(!standard_handoff.accepts(0, 0));
	assert!(!standard_handoff.accepts(2, 20));
	assert!(standard_handoff.accepts(1, 19));
	assert!(standard_handoff.accepts(0, 18));
	assert!(!standard_handoff.accepts(0, 19));
}

#[test]
fn a_forced_rollback_invalidates_earlier_sets_above_its_end() {
	let forced_rollback =
		AuthorityHistory::from_changes(2, &AuthoritySetChanges::from(vec![(0, 18), (1, 10)]));
	assert!(forced_rollback.accepts(2, 11));
	assert!(!forced_rollback.accepts(1, 11));
	assert!(!forced_rollback.accepts(0, 18));
	assert!(!forced_rollback.accepts(0, 11));
	assert!(forced_rollback.accepts(0, 10));
}

#[test]
fn a_zero_height_rollback_discredits_every_older_positive_target() {
	let zero_median_rollback = AuthorityHistory::from_changes(
		3,
		&AuthoritySetChanges::from(vec![(0, 30), (1, 0), (2, 60)]),
	);
	assert!(!zero_median_rollback.accepts(0, 1));
	assert!(!zero_median_rollback.accepts(0, 30));
	assert!(!zero_median_rollback.accepts(1, 1));
	assert!(zero_median_rollback.accepts(2, 60));
	assert!(!zero_median_rollback.accepts(2, 61));
	assert!(zero_median_rollback.accepts(3, 61));

	let forced_at_genesis =
		AuthorityHistory::from_changes(1, &AuthoritySetChanges::from(vec![(0, 0)]));
	assert!(!forced_at_genesis.accepts(0, 1));
	assert!(forced_at_genesis.accepts(1, 1));
}

#[test]
fn warp_sync_allows_a_missing_prefix_but_respects_later_rollbacks() {
	let warp_synced =
		AuthorityHistory::from_changes(6, &AuthoritySetChanges::from(vec![(4, 180), (5, 160)]));
	assert!(warp_synced.accepts(3, 160));
	assert!(!warp_synced.accepts(3, 161));
	assert!(warp_synced.accepts(4, 160));
	assert!(!warp_synced.accepts(4, 161));
	assert!(warp_synced.accepts(5, 160));
	assert!(!warp_synced.accepts(5, 161));
	assert!(warp_synced.accepts(6, 161));
}

#[test]
fn internal_set_gaps_do_not_count_as_a_missing_prefix() {
	let gapped_changes =
		AuthorityHistory::from_changes(5, &AuthoritySetChanges::from(vec![(2, 100), (4, 200)]));
	assert!(!gapped_changes.accepts(3, 50));
	assert!(gapped_changes.accepts(1, 100));
	assert!(!gapped_changes.accepts(1, 101));
}

#[test]
fn empty_warp_history_still_rejects_future_sets() {
	let synced_empty = AuthorityHistory::from_changes(4, &AuthoritySetChanges::from(Vec::new()));
	assert!(synced_empty.accepts(3, 50));
	assert!(!synced_empty.accepts(5, 50));
}

#[test]
fn genesis_has_no_predecessor_and_includes_the_next_transition_once() {
	let ids = collect_candidate_set_ids(CandidateSetIdInputs {
		active: 0,
		max_active: 0,
		anchored: 0,
		current: Some(0),
		parent_active: None,
		parent_max_active: None,
		parent_current: None,
	});
	assert_eq!(ids, [0, 1]);
}
