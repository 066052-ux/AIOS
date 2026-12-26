from __future__ import annotations

from dataclasses import replace
import sqlite3

import pytest

from kee.trust_chain_state import (
    SQLiteTrustChainHighWaterStore,
    TrustChainHighWater,
    TrustChainStateConflictError,
    TrustChainStateError,
)


def empty_state():
    return TrustChainHighWater.empty(
        scope_id="production",
        log_id="log-prod",
        updated_at="2026-12-26T10:00:00Z",
    )


def first_candidate(initial):
    return replace(
        initial,
        bundle_generation=1,
        bundle_sha256="11" * 32,
        root_of_roots_generation=1,
        root_of_roots_sha256="22" * 32,
        approver_root_generation=1,
        approver_root_sha256="33" * 32,
        policy_sequence=1,
        policy_sha256="44" * 32,
        arca_epoch=1,
        arca_manifest_sha256="55" * 32,
        log_tree_size=1,
        log_tree_root_sha256="66" * 32,
        consistency_verified=True,
        updated_at="2026-12-26T11:00:00Z",
        previous_state_sha256=initial.state_sha256,
    )


def second_candidate(current):
    return replace(
        current,
        bundle_generation=2,
        bundle_sha256="12" * 32,
        root_of_roots_generation=2,
        root_of_roots_sha256="23" * 32,
        approver_root_generation=2,
        approver_root_sha256="34" * 32,
        policy_sequence=2,
        policy_sha256="45" * 32,
        arca_epoch=2,
        arca_manifest_sha256="56" * 32,
        log_tree_size=2,
        log_tree_root_sha256="67" * 32,
        consistency_verified=True,
        updated_at="2026-12-26T12:00:00Z",
        previous_state_sha256=current.state_sha256,
    )


def test_initialize_commit_read_and_append_only_history(tmp_path):
    store = SQLiteTrustChainHighWaterStore(tmp_path / "high-water.sqlite")
    initial = empty_state()
    initialized = store.initialize(initial)
    assert initialized.revision == 1
    assert initialized.idempotent is False

    candidate = first_candidate(initial)
    committed = store.commit(
        candidate, expected_current_sha256=initial.state_sha256
    )
    assert committed.revision == 2
    assert committed.idempotent is False
    assert store.get("production") == candidate
    assert len(store.history("production")) == 2
    assert store.history("production")[0] == initial
    assert store.history("production")[1] == candidate


def test_exact_retry_is_idempotent_even_if_observation_time_changes(tmp_path):
    store = SQLiteTrustChainHighWaterStore(tmp_path / "high-water.sqlite")
    initial = empty_state()
    store.initialize(initial)
    candidate = first_candidate(initial)
    first = store.commit(candidate, expected_current_sha256=initial.state_sha256)
    retry = replace(candidate, updated_at="2026-12-26T12:00:00Z")

    result = store.commit(
        retry, expected_current_sha256=initial.state_sha256
    )
    assert result.idempotent is True
    assert result.revision == first.revision
    assert result.state == candidate
    assert len(store.history("production")) == 2


def test_stale_compare_and_swap_is_rejected(tmp_path):
    store = SQLiteTrustChainHighWaterStore(tmp_path / "high-water.sqlite")
    initial = empty_state()
    store.initialize(initial)
    candidate = first_candidate(initial)
    with pytest.raises(TrustChainStateConflictError, match="compare-and-swap"):
        store.commit(candidate, expected_current_sha256="ff" * 32)


def test_bundle_policy_and_arca_counters_must_advance_one_step(tmp_path):
    store = SQLiteTrustChainHighWaterStore(tmp_path / "high-water.sqlite")
    initial = empty_state()
    store.initialize(initial)
    skipped = replace(first_candidate(initial), bundle_generation=2)
    with pytest.raises(TrustChainStateConflictError, match="bundle generation"):
        store.commit(skipped, expected_current_sha256=initial.state_sha256)


def test_rollback_and_same_position_equivocation_fail_closed(tmp_path):
    store = SQLiteTrustChainHighWaterStore(tmp_path / "high-water.sqlite")
    initial = empty_state()
    store.initialize(initial)
    candidate = first_candidate(initial)
    store.commit(candidate, expected_current_sha256=initial.state_sha256)

    rollback = replace(
        candidate, bundle_generation=0, bundle_sha256=None,
        updated_at="2026-12-26T12:00:00Z",
        previous_state_sha256=candidate.state_sha256,
    )
    with pytest.raises(TrustChainStateConflictError, match="rollback"):
        store.commit(rollback, expected_current_sha256=candidate.state_sha256)

    fork = replace(
        candidate, policy_sha256="99" * 32,
        updated_at="2026-12-26T12:00:00Z",
        previous_state_sha256=candidate.state_sha256,
    )
    with pytest.raises(TrustChainStateConflictError, match="equivocation"):
        store.commit(fork, expected_current_sha256=candidate.state_sha256)


def test_transparency_tree_growth_requires_consistency_verification(tmp_path):
    store = SQLiteTrustChainHighWaterStore(tmp_path / "high-water.sqlite")
    initial = empty_state()
    store.initialize(initial)
    current = first_candidate(initial)
    store.commit(current, expected_current_sha256=initial.state_sha256)

    unproven_growth = replace(
        second_candidate(current),
        consistency_verified=False,
    )
    with pytest.raises(TrustChainStateConflictError, match="consistency proof"):
        store.commit(
            unproven_growth, expected_current_sha256=current.state_sha256
        )


def test_monotonic_verified_update_and_idempotent_second_commit(tmp_path):
    store = SQLiteTrustChainHighWaterStore(tmp_path / "high-water.sqlite")
    initial = empty_state()
    store.initialize(initial)
    current = first_candidate(initial)
    store.commit(current, expected_current_sha256=initial.state_sha256)

    candidate = second_candidate(current)
    result = store.commit(candidate, expected_current_sha256=current.state_sha256)
    assert result.revision == 3
    assert result.state == candidate
    assert store.get("production") == candidate


def test_concurrent_writers_cannot_both_advance_the_same_snapshot(tmp_path):
    path = tmp_path / "high-water.sqlite"
    first_store = SQLiteTrustChainHighWaterStore(path)
    second_store = SQLiteTrustChainHighWaterStore(path)
    initial = empty_state()
    first_store.initialize(initial)
    candidate_a = first_candidate(initial)
    candidate_b = replace(candidate_a, root_of_roots_sha256="aa" * 32)

    first_store.commit(candidate_a, expected_current_sha256=initial.state_sha256)
    with pytest.raises(TrustChainStateConflictError, match="compare-and-swap"):
        second_store.commit(candidate_b, expected_current_sha256=initial.state_sha256)


def test_corrupted_persisted_digest_is_detected(tmp_path):
    path = tmp_path / "high-water.sqlite"
    store = SQLiteTrustChainHighWaterStore(path)
    initial = empty_state()
    store.initialize(initial)
    with sqlite3.connect(path) as connection:
        connection.execute(
            "UPDATE trust_chain_high_water SET state_sha256 = ? WHERE scope_id = ?",
            ("ff" * 32, "production"),
        )
    with pytest.raises(TrustChainStateError, match="digest mismatch"):
        store.get("production")


def test_initialization_is_explicit_and_idempotent(tmp_path):
    store = SQLiteTrustChainHighWaterStore(tmp_path / "high-water.sqlite")
    initial = empty_state()
    first = store.initialize(initial)
    second = store.initialize(replace(initial, updated_at="2026-12-26T11:00:00Z"))
    assert first.revision == second.revision == 1
    assert second.idempotent is True

    different = replace(initial, log_tree_root_sha256="aa" * 32)
    with pytest.raises(TrustChainStateConflictError, match="initialized differently"):
        store.initialize(different)


def test_candidate_must_bind_to_exact_current_snapshot_even_with_matching_cas(tmp_path):
    store = SQLiteTrustChainHighWaterStore(tmp_path / "high-water.sqlite")
    initial = empty_state()
    store.initialize(initial)
    detached_candidate = replace(
        first_candidate(initial),
        previous_state_sha256="aa" * 32,
    )
    with pytest.raises(TrustChainStateConflictError, match="not verified against"):
        store.commit(
            detached_candidate,
            expected_current_sha256=initial.state_sha256,
        )
