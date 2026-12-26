from __future__ import annotations

from hashlib import sha256

import pytest

from kee.anchor_protocol import canonical_json, strict_json_loads
from kee.unified_verifier_state import (
    STATE_DOMAINS,
    UnifiedVerifierStateError,
    UnifiedVerifierStateStore,
    VerifierStateCandidate,
)

NOW = "2026-12-27T00:00:00Z"
SNAPSHOT_DOMAIN = b"KEE:M052:F7E:C:VERIFIER_STATE_SNAPSHOT:V1\\0"


def make_candidate(domain: str, sequence: int, previous: str | None) -> VerifierStateCandidate:
    return VerifierStateCandidate(
        domain=domain,
        subject_id="production",
        sequence=sequence,
        predecessor_sha256=previous,
        scope="kee:m052:snapshot-test",
        canonical_object=canonical_json({"domain": domain, "sequence": sequence}),
        canonical_evidence=canonical_json({"signed": True, "sequence": sequence}),
        verification_profile="snapshot-test-v1",
    )


def checks():
    observed = []

    def verify(candidate, context):
        assert candidate.domain in STATE_DOMAINS
        assert {item.domain for item in context.batch} == {
            "arca_epoch", "transparency_tree_head"
        }
        assert len(context.batch) == 2
        observed.append((
            candidate.sequence,
            tuple(sorted(head.sequence for head in context.heads.values())),
            tuple(sorted(record.candidate.sequence for record in context.records.values())),
        ))

    return {"arca_epoch": verify, "transparency_tree_head": verify}, observed


def build_two_generation_store(path):
    store = UnifiedVerifierStateStore(path)
    first = [
        make_candidate("arca_epoch", 1, None),
        make_candidate("transparency_tree_head", 1, None),
    ]
    validators, _ = checks()
    store.accept_batch(first, validators=validators, verification_time=NOW)
    second = [
        make_candidate(item.domain, 2, item.object_sha256)
        for item in first
    ]
    store.accept_batch(second, validators=validators, verification_time=NOW)
    return store


def test_snapshot_replays_full_cross_domain_history_in_two_independent_verifiers(tmp_path):
    source = build_two_generation_store(tmp_path / "source.db")
    snapshot = source.export_snapshot(created_at=NOW)

    verifier_a, observed_a = checks()
    verifier_b, observed_b = checks()
    heads_a = UnifiedVerifierStateStore.verify_snapshot(snapshot, validators=verifier_a)
    heads_b = UnifiedVerifierStateStore.verify_snapshot(snapshot, validators=verifier_b)

    assert heads_a == heads_b == source.list_heads()
    assert len(observed_a) == len(observed_b) == 4
    assert {entry[0] for entry in observed_a} == {1, 2}
    assert all(entry[1] == () and entry[2] == () for entry in observed_a if entry[0] == 1)
    assert all(entry[1] == (1, 1) and entry[2] == (1, 1)
               for entry in observed_a if entry[0] == 2)


def test_snapshot_digest_tampering_fails_before_verifier_callbacks(tmp_path):
    source = build_two_generation_store(tmp_path / "source.db")
    envelope = strict_json_loads(source.export_snapshot(created_at=NOW))
    envelope["payload"]["records"][0]["scope"] = "attacker-modified"
    tampered = canonical_json(envelope)
    validators, observed = checks()

    with pytest.raises(UnifiedVerifierStateError, match="snapshot digest mismatch"):
        UnifiedVerifierStateStore.verify_snapshot(tampered, validators=validators)
    assert observed == []


def test_snapshot_recomputed_digest_still_requires_valid_record_and_head_bindings(tmp_path):
    source = build_two_generation_store(tmp_path / "source.db")
    envelope = strict_json_loads(source.export_snapshot(created_at=NOW))
    envelope["payload"]["heads"][0]["sequence"] = 99
    envelope["snapshot_sha256"] = sha256(
        SNAPSHOT_DOMAIN + canonical_json(envelope["payload"])
    ).hexdigest()
    validators, observed = checks()

    with pytest.raises(UnifiedVerifierStateError, match="heads do not match verified history"):
        UnifiedVerifierStateStore.verify_snapshot(canonical_json(envelope), validators=validators)
    assert len(observed) == 4


def test_snapshot_missing_domain_verifier_fails_closed(tmp_path):
    source = build_two_generation_store(tmp_path / "source.db")
    with pytest.raises(UnifiedVerifierStateError, match="missing verifier callback"):
        UnifiedVerifierStateStore.verify_snapshot(
            source.export_snapshot(created_at=NOW),
            validators={"arca_epoch": lambda candidate, context: None},
        )


def test_export_snapshot_rejects_corrupted_persisted_history(tmp_path):
    import sqlite3

    path = tmp_path / "corrupt.db"
    source = build_two_generation_store(path)
    with sqlite3.connect(path) as db:
        db.execute(
            "UPDATE verifier_state_history SET canonical_evidence=? "
            "WHERE domain='arca_epoch' AND subject_id='production' AND sequence=1",
            (canonical_json({"tampered": True}),),
        )
        db.commit()

    with pytest.raises(UnifiedVerifierStateError, match="persisted history digest mismatch"):
        source.export_snapshot(created_at=NOW)
