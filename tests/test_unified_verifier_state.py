from __future__ import annotations

import pytest

from kee.anchor_protocol import canonical_json
from kee.unified_verifier_state import (
    STATE_DOMAINS,
    UnifiedVerifierStateConflict,
    UnifiedVerifierStateError,
    UnifiedVerifierStateStore,
    VerifierStateCandidate,
)


NOW = "2026-12-26T12:00:00Z"


def candidate(domain: str, *, subject="primary", sequence=1, previous=None,
              value="one", scope="kee:m052:test"):
    return VerifierStateCandidate(
        domain=domain,
        subject_id=subject,
        sequence=sequence,
        predecessor_sha256=previous,
        scope=scope,
        canonical_object=canonical_json({"domain": domain, "value": value}),
        canonical_evidence=canonical_json({"evidence": value, "valid": True}),
        verification_profile="test-verifier-v1",
    )


def allow(candidate, context):
    assert candidate.domain in STATE_DOMAINS
    assert isinstance(context.heads, object)


def validators():
    return {domain: allow for domain in STATE_DOMAINS}


def test_atomic_batch_accepts_all_six_domains(tmp_path):
    store = UnifiedVerifierStateStore(tmp_path / "state.db")
    batch = [candidate(domain) for domain in sorted(STATE_DOMAINS)]
    result = store.accept_batch(batch, validators=validators(), verification_time=NOW)
    assert len(result) == 6
    assert len(store.list_heads()) == 6
    for item in batch:
        head = store.get(item.domain, item.subject_id)
        assert head is not None
        assert head.sequence == 1
        assert head.object_sha256 == item.object_sha256
        assert len(store.history(item.domain, item.subject_id)) == 1


def test_failure_in_one_domain_rolls_back_entire_batch(tmp_path):
    store = UnifiedVerifierStateStore(tmp_path / "state.db")
    batch = [candidate(domain) for domain in sorted(STATE_DOMAINS)]
    calls = []

    def reject(candidate, context):
        calls.append(candidate.domain)
        if candidate.domain == "trust_policy":
            raise ValueError("deliberate policy verification failure")

    checks = {domain: reject for domain in STATE_DOMAINS}
    with pytest.raises(ValueError, match="deliberate"):
        store.accept_batch(batch, validators=checks, verification_time=NOW)
    assert store.list_heads() == ()
    assert all(store.history(item.domain, item.subject_id) == () for item in batch)
    assert len(calls) >= 1


def test_exact_retry_is_idempotent_and_revalidated(tmp_path):
    store = UnifiedVerifierStateStore(tmp_path / "state.db")
    item = candidate("root_of_roots")
    calls = []
    def verify(candidate, context):
        calls.append(candidate.object_sha256)
    checks = validators()
    checks["root_of_roots"] = verify
    first = store.accept_batch([item], validators=checks, verification_time=NOW)
    second = store.accept_batch([item], validators=checks, verification_time="2026-12-26T13:00:00Z")
    assert first[0].object_sha256 == second[0].object_sha256
    assert first[0].accepted_at == second[0].accepted_at
    assert calls == [item.object_sha256, item.object_sha256]
    assert len(store.history("root_of_roots", "primary")) == 1


def test_same_sequence_different_object_is_equivocation(tmp_path):
    store = UnifiedVerifierStateStore(tmp_path / "state.db")
    original = candidate("ita_authorization")
    store.accept_batch([original], validators=validators(), verification_time=NOW)
    forged = candidate("ita_authorization", value="different")
    with pytest.raises(UnifiedVerifierStateConflict, match="equivocation"):
        store.accept_batch([forged], validators=validators(), verification_time=NOW)
    assert store.get("ita_authorization", "primary").object_sha256 == original.object_sha256


@pytest.mark.parametrize("sequence,previous,error", [
    (1, None, "equivocation"),
    (3, "0" * 64, "gap"),
    (2, "0" * 64, "predecessor"),
])
def test_sequence_and_predecessor_constraints(tmp_path, sequence, previous, error):
    store = UnifiedVerifierStateStore(tmp_path / "state.db")
    first = candidate("approver_root")
    store.accept_batch([first], validators=validators(), verification_time=NOW)
    bad = candidate("approver_root", sequence=sequence, previous=previous, value="two")
    with pytest.raises(UnifiedVerifierStateConflict, match=error):
        store.accept_batch([bad], validators=validators(), verification_time=NOW)


def test_valid_successor_advances_one_head(tmp_path):
    store = UnifiedVerifierStateStore(tmp_path / "state.db")
    first = candidate("trust_policy")
    store.accept_batch([first], validators=validators(), verification_time=NOW)
    second = candidate("trust_policy", sequence=2, previous=first.object_sha256, value="two")
    result = store.accept_batch([second], validators=validators(), verification_time=NOW)
    assert result[0].sequence == 2
    assert result[0].predecessor_sha256 == first.object_sha256
    assert [row["sequence"] for row in store.history("trust_policy", "primary")] == [1, 2]


def test_duplicate_domain_subject_in_batch_is_rejected(tmp_path):
    store = UnifiedVerifierStateStore(tmp_path / "state.db")
    with pytest.raises(UnifiedVerifierStateError, match="duplicate"):
        store.accept_batch(
            [candidate("arca_epoch"), candidate("arca_epoch", value="two")],
            validators=validators(), verification_time=NOW,
        )


def test_noncanonical_object_bytes_are_rejected(tmp_path):
    store = UnifiedVerifierStateStore(tmp_path / "state.db")
    item = candidate("transparency_tree_head")
    bad = VerifierStateCandidate(
        domain=item.domain, subject_id=item.subject_id, sequence=1,
        predecessor_sha256=None, scope=item.scope,
        canonical_object=b'{ "x":1}', canonical_evidence=item.canonical_evidence,
        verification_profile=item.verification_profile,
    )
    with pytest.raises(UnifiedVerifierStateError, match="canonical"):
        store.accept_batch([bad], validators=validators(), verification_time=NOW)


def test_missing_domain_validator_fails_closed(tmp_path):
    store = UnifiedVerifierStateStore(tmp_path / "state.db")
    with pytest.raises(UnifiedVerifierStateError, match="missing verifier callback"):
        store.accept_batch(
            [candidate("arca_epoch")], validators={},
            verification_time=NOW,
        )


def test_restart_preserves_heads_and_history(tmp_path):
    path = tmp_path / "state.db"
    store = UnifiedVerifierStateStore(path)
    item = candidate("transparency_tree_head")
    store.accept_batch([item], validators=validators(), verification_time=NOW)
    reopened = UnifiedVerifierStateStore(path)
    assert reopened.get(item.domain, item.subject_id).object_sha256 == item.object_sha256
    assert len(reopened.history(item.domain, item.subject_id)) == 1



def test_mixed_retry_and_new_batch_is_rejected_before_callbacks(tmp_path):
    store = UnifiedVerifierStateStore(tmp_path / "state.db")
    first = candidate("root_of_roots")
    store.accept_batch([first], validators=validators(), verification_time=NOW)
    second = candidate("ita_authorization")
    calls = []
    checks = {domain: (lambda item, context: calls.append(item.domain)) for domain in STATE_DOMAINS}
    with pytest.raises(UnifiedVerifierStateConflict, match="mixed retry"):
        store.accept_batch([first, second], validators=checks, verification_time=NOW)
    assert calls == []
    assert store.get("root_of_roots", "primary").sequence == 1
    assert store.get("ita_authorization", "primary") is None


def test_multi_domain_retry_uses_one_coherent_predecessor_snapshot(tmp_path):
    store = UnifiedVerifierStateStore(tmp_path / "state.db")
    batch1 = [candidate(domain) for domain in sorted(STATE_DOMAINS)]
    store.accept_batch(batch1, validators=validators(), verification_time=NOW)
    batch2 = [
        candidate(item.domain, sequence=2, previous=item.object_sha256, value="two")
        for item in batch1
    ]
    store.accept_batch(batch2, validators=validators(), verification_time=NOW)
    observed = []
    checks = {
        domain: (lambda item, context: observed.append(
            (item.domain, frozenset((d, h.sequence) for (d, _s), h in context.heads.items()))
        ))
        for domain in STATE_DOMAINS
    }
    store.accept_batch(batch2, validators=checks, verification_time="2026-12-26T13:00:00Z")
    assert len(observed) == 6
    assert len({snapshot for _domain, snapshot in observed}) == 1
    assert {sequence for _domain, sequence in observed[0][1]} == {1}


def test_persisted_object_tampering_fails_closed_before_callback(tmp_path):
    import sqlite3
    path = tmp_path / "state.db"
    store = UnifiedVerifierStateStore(path)
    item = candidate("root_of_roots")
    store.accept_batch([item], validators=validators(), verification_time=NOW)
    with sqlite3.connect(path) as db:
        db.execute(
            "UPDATE verifier_state_history SET canonical_object=? WHERE domain=? AND subject_id=?",
            (canonical_json({"tampered": True}), item.domain, item.subject_id),
        )
        db.commit()
    calls = []
    checks = {domain: (lambda candidate, context: calls.append(candidate.domain)) for domain in STATE_DOMAINS}
    with pytest.raises(UnifiedVerifierStateError, match="digest mismatch"):
        store.accept_batch(
            [candidate("ita_authorization")], validators=checks, verification_time=NOW
        )
    assert calls == []


def test_persisted_head_history_mismatch_fails_closed(tmp_path):
    import sqlite3
    path = tmp_path / "state.db"
    store = UnifiedVerifierStateStore(path)
    item = candidate("root_of_roots")
    store.accept_batch([item], validators=validators(), verification_time=NOW)
    with sqlite3.connect(path) as db:
        db.execute(
            "UPDATE verifier_state_heads SET sequence=2 WHERE domain=? AND subject_id=?",
            (item.domain, item.subject_id),
        )
        db.commit()
    with pytest.raises(UnifiedVerifierStateError, match="head does not match"):
        store.accept_batch(
            [candidate("ita_authorization")], validators=validators(), verification_time=NOW
        )


def test_persisted_history_gap_fails_closed(tmp_path):
    import sqlite3
    path = tmp_path / "state.db"
    store = UnifiedVerifierStateStore(path)
    first = candidate("root_of_roots")
    store.accept_batch([first], validators=validators(), verification_time=NOW)
    second = candidate("root_of_roots", sequence=2, previous=first.object_sha256, value="two")
    store.accept_batch([second], validators=validators(), verification_time=NOW)
    with sqlite3.connect(path) as db:
        db.execute(
            "DELETE FROM verifier_state_history WHERE domain=? AND subject_id=? AND sequence=1",
            (first.domain, first.subject_id),
        )
        db.commit()
    with pytest.raises(UnifiedVerifierStateError, match="sequence is discontinuous"):
        store.accept_batch(
            [candidate("ita_authorization")], validators=validators(), verification_time=NOW
        )


def test_validation_context_exposes_current_accepted_records(tmp_path):
    store = UnifiedVerifierStateStore(tmp_path / "state.db")
    first = candidate("root_of_roots")
    store.accept_batch([first], validators=validators(), verification_time=NOW)
    observed = []
    checks = {domain: (lambda item, context: observed.append(context.records)) for domain in STATE_DOMAINS}
    store.accept_batch([candidate("ita_authorization")], validators=checks, verification_time=NOW)
    assert len(observed) == 1
    record = observed[0][("root_of_roots", "primary")]
    assert record.candidate == first
    assert record.accepted_at == NOW


def test_retry_context_exposes_previous_accepted_records(tmp_path):
    store = UnifiedVerifierStateStore(tmp_path / "state.db")
    first = [candidate(domain) for domain in sorted(STATE_DOMAINS)]
    store.accept_batch(first, validators=validators(), verification_time=NOW)
    second = [candidate(item.domain, sequence=2, previous=item.object_sha256, value="two") for item in first]
    store.accept_batch(second, validators=validators(), verification_time=NOW)
    seen = []
    checks = {domain: (lambda item, context: seen.append((context.heads, context.records))) for domain in STATE_DOMAINS}
    store.accept_batch(second, validators=checks, verification_time="2026-12-26T14:00:00Z")
    assert len(seen) == 6
    assert all(heads == seen[0][0] for heads, _records in seen)
    assert all(records == seen[0][1] for _heads, records in seen)
    assert {record.candidate.sequence for record in seen[0][1].values()} == {1}
    assert len(seen[0][1]) == 6


def test_genesis_retry_context_has_no_previous_record(tmp_path):
    store = UnifiedVerifierStateStore(tmp_path / "state.db")
    item = candidate("root_of_roots")
    store.accept_batch([item], validators=validators(), verification_time=NOW)
    seen = []
    checks = {domain: (lambda candidate, context: seen.append((dict(context.heads), dict(context.records)))) for domain in STATE_DOMAINS}
    store.accept_batch([item], validators=checks, verification_time="2026-12-26T14:00:00Z")
    assert len(seen) == 1
    assert ("root_of_roots", "primary") not in seen[0][0]
    assert ("root_of_roots", "primary") not in seen[0][1]