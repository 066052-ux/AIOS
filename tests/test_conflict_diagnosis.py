from __future__ import annotations

import pytest

from kee.conflict_diagnosis import ConflictDiagnosisError, diagnose_conflicts


NOW = "2026-12-26T12:00:00Z"
BASE = {
    "protocol": "kee.anchor.recovery.decision.v1",
    "classification": "recovery_consistent",
    "manifest_sha256": "a" * 64,
    "safe_to_restore": True,
    "persistent_state_mutated": False,
}
ENTRY = {
    "tenant_ref": "tenant-a", "stream_ref": "audit",
    "anchor_sequence": 5, "witness_sequence": 5, "peer_head_sequence": 5,
    "peer_head_sha256": "peer-digest-5",
}
LOCAL = dict(ENTRY)
EMPTY = dict(peer_observations=[], key_statuses={}, network_observations={"state":"healthy"}, outbox_states={})


def run(**overrides):
    args = dict(
        recovery_decision=BASE, external_entries=[ENTRY], recovered_entries=[LOCAL],
        now=NOW, **EMPTY,
    )
    args.update(overrides)
    return diagnose_conflicts(**args)


def peer(seq=5, digest="peer-digest-5", observed=NOW, peer_id="p1"):
    return {"tenant_ref":"tenant-a","stream_ref":"audit","peer_id":peer_id,
            "sequence":seq,"digest":digest,"observed_at":observed,
            "evidence_verified":True,"evidence_refs":["peer-proof"]}


def test_consistent_state_has_no_recovery_action():
    result = run()
    assert result["diagnosis"] == "none"
    assert result["recommended_action"] == "no_recovery_action"
    assert result["execution_performed"] is False


def test_lower_local_sequence_is_rollback():
    local = dict(LOCAL, anchor_sequence=4, witness_sequence=4, peer_head_sequence=4)
    result = run(recovered_entries=[local])
    assert result["diagnosis"] == "rollback"
    assert result["recommended_action"] == "restore_from_external_checkpoint"
    assert result["requires_operator_approval"] is True


def test_local_ahead_is_unanchored_not_rollback():
    local = dict(LOCAL, anchor_sequence=6, witness_sequence=6, peer_head_sequence=6)
    result = run(recovered_entries=[local])
    assert result["diagnosis"] == "unanchored_progress"
    assert result["recommended_action"] == "replay_unanchored_outbox"


def test_same_sequence_different_peer_digest_is_fork():
    result = run(peer_observations=[peer(digest="different")])
    assert result["diagnosis"] == "fork"
    assert result["recommended_action"] == "quarantine_node"


def test_stale_peer_is_not_rollback():
    result = run(peer_observations=[peer(seq=1, digest="old", observed="2026-12-26T11:00:00Z")])
    assert result["diagnosis"] == "stale_observation"
    assert result["recommended_action"] == "wait_and_reconcile"


def test_network_partition_is_wait_and_reconcile():
    result = run(network_observations={"state":"partitioned","evidence_refs":["net-proof"]})
    assert result["diagnosis"] == "network_partition"
    assert result["recommended_action"] == "wait_and_reconcile"


@pytest.mark.parametrize(("status","diagnosis","action"), [
    ("revoked","key_revoked","rotate_or_revalidate_key"),
    ("unknown","key_unknown","manual_review"),
    ("expired","key_expired","rotate_or_revalidate_key"),
])
def test_key_states_are_distinguished(status, diagnosis, action):
    result = run(key_statuses={"tenant-a":{"audit":status}})
    assert result["diagnosis"] == diagnosis
    assert result["recommended_action"] == action


def test_unanchored_outbox_is_replay_candidate():
    result = run(outbox_states={"tenant-a":{"audit":"local_committed_unanchored"}})
    assert result["diagnosis"] == "unanchored_progress"


def test_invalid_unverified_peer_observation_is_rejected():
    item = peer()
    item["evidence_verified"] = False
    with pytest.raises(ConflictDiagnosisError, match="pre-verified"):
        run(peer_observations=[item])


def test_f7f_rollback_classification_is_preserved():
    decision = dict(BASE, classification="rollback_detected", safe_to_restore=False)
    result = run(recovery_decision=decision)
    assert result["diagnosis"] == "rollback"


def test_no_path_executes_recovery():
    result = run()
    assert result["execution_performed"] is False
    assert result["requires_operator_approval"] is False


def test_fresh_peer_ahead_of_external_checkpoint_is_unanchored():
    result = run(peer_observations=[peer(seq=6, digest="peer-digest-6")])
    assert result["diagnosis"] == "unanchored_progress"
    assert result["recommended_action"] == "replay_unanchored_outbox"


def test_non_mapping_network_observation_is_rejected():
    with pytest.raises(ConflictDiagnosisError, match="network_observations"):
        run(network_observations=[])
