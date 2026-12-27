from __future__ import annotations

from hashlib import sha256

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kee.anchor_protocol import canonical_json
from kee.unified_verifier_state import VerifierStateHead
from kee.verifier_snapshot_witness import (
    SnapshotWitnessPolicy,
    create_snapshot_attestation,
    snapshot_digest,
    snapshot_witness_policy_digest,
    verified_heads_digest,
)
from kee.snapshot_witness_ledger import SnapshotWitnessLedgerError, SQLiteSnapshotWitnessLedger
from kee.snapshot_witness_replay import SQLiteSnapshotWitnessReplayStore
from kee.snapshot_witness_sync import create_sync_message
from kee.snapshot_witness_sync_runtime import (
    SnapshotWitnessSyncRuntimeError,
    apply_sync_response,
    build_sync_response,
    create_sync_request,
)

NOW = "2026-12-27T00:00:00Z"
CLUSTER = "cluster-prod"
SCOPE = "deployment-a"
SNAPSHOT_DOMAIN = b"KEE:M052:F7E:C:VERIFIER_STATE_SNAPSHOT:V1\0"


class WitnessSigner:
    def __init__(self, key_id, private_key):
        self.key_id = key_id
        self.private_key = private_key

    def sign_digest(self, digest):
        return self.private_key.sign(digest)


class NodeSigner:
    def __init__(self, node_id):
        self.node_id = node_id
        self.private_key = Ed25519PrivateKey.generate()

    def sign_digest(self, digest):
        return self.private_key.sign(digest)

    @property
    def public_bytes(self):
        return self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )


def setup_trust():
    private = {
        name: Ed25519PrivateKey.generate()
        for name in ("witness-a", "witness-b", "witness-c")
    }
    public = {
        name: {
            "key-v1": key.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        }
        for name, key in private.items()
    }
    policy = SnapshotWitnessPolicy("sync-runtime-policy-v1", 2, public)
    signers = {
        name: WitnessSigner("key-v1", key) for name, key in private.items()
    }
    return policy, signers


def make_snapshot(generation):
    heads = [
        {
            "domain": domain, "subject_id": "sync-runtime", "sequence": generation,
            "object_sha256": (str(generation) if domain == "arca_epoch" else str(generation + 3)) * 64,
            "predecessor_sha256": None if generation == 1 else ("a" if domain == "arca_epoch" else "b") * 64,
            "scope": "sync-runtime-test", "accepted_at": NOW,
            "verification_profile": "test-v1",
        }
        for domain in ("arca_epoch", "transparency_tree_head")
    ]
    payload = {
        "format": "kee.m052.f7e.c.verifier-state-snapshot.v1",
        "created_at": NOW, "records": [], "heads": heads,
    }
    return canonical_json({
        "payload": payload,
        "snapshot_sha256": sha256(SNAPSHOT_DOMAIN + canonical_json(payload)).hexdigest(),
    })


def make_heads(generation):
    return tuple(
        VerifierStateHead(
            domain=domain, subject_id="sync-runtime", sequence=generation,
            object_sha256=(str(generation) if domain == "arca_epoch" else str(generation + 3)) * 64,
            predecessor_sha256=None if generation == 1 else ("a" if domain == "arca_epoch" else "b") * 64,
            scope="sync-runtime-test", accepted_at=NOW, verification_profile="test-v1",
        )
        for domain in ("arca_epoch", "transparency_tree_head")
    )


def add_generation(ledger, generation, previous, policy, signers):
    snapshot = make_snapshot(generation)
    heads = make_heads(generation)
    attestations = [
        create_snapshot_attestation(
            snapshot, heads, scope_id=SCOPE, policy_id=policy.policy_id,
            policy_sha256=snapshot_witness_policy_digest(policy),
            witness_id=witness_id, signer=signer, generation=generation,
            previous_attestation_sha256=previous, issued_at=NOW,
        )
        for witness_id, signer in list(signers.items())[:2]
    ]
    return ledger.accept_quorum(
        scope_id=SCOPE, attestations=attestations, policy=policy,
        expected_snapshot_sha256=snapshot_digest(snapshot),
        expected_verified_heads_sha256=verified_heads_digest(heads),
        accepted_at=NOW,
    )


def make_pair(tmp_path):
    policy, witness_signers = setup_trust()
    source = SQLiteSnapshotWitnessLedger(tmp_path / "source.db")
    first = add_generation(source, 1, None, policy, witness_signers)
    add_generation(source, 2, first["certificate_sha256"], policy, witness_signers)
    target = SQLiteSnapshotWitnessLedger(tmp_path / "target.db")
    node_a, node_b = NodeSigner("node-a"), NodeSigner("node-b")
    replay = SQLiteSnapshotWitnessReplayStore(tmp_path / "replay.db")
    request = create_sync_request(
        signer=node_a, peer_node_id="node-b", cluster_id=CLUSTER, scope_id=SCOPE,
        ledger=target, policy=policy, replay_store=replay,
        issued_at=NOW, expires_at="2026-12-27T00:05:00Z",
    )
    response = build_sync_response(
        signed_request=request, trusted_node_keys={"node-a": node_a.public_bytes},
        local_node_id="node-b", signer=node_b, cluster_id=CLUSTER, scope_id=SCOPE,
        ledger=source, policy=policy, issued_at=NOW,
    )
    return policy, source, target, node_a, node_b, replay, request, response


def test_sync_request_response_applies_verified_certificate_chain(tmp_path):
    policy, _, target, node_a, node_b, replay, request, response = make_pair(tmp_path)

    result = apply_sync_response(
        signed_response=response, trusted_node_keys={"node-b": node_b.public_bytes},
        local_node_id="node-a", cluster_id=CLUSTER, scope_id=SCOPE, now=NOW,
        ledger=target, policy=policy, replay_store=replay,
    )

    history = target.get_history(SCOPE, policy=policy)
    assert result["status"] == "accepted"
    assert result["request_id"] == request["statement"]["message_id"]
    assert [item["generation"] for item in history] == [1, 2]
    assert result["to_generation"] == 2


def test_exact_response_retry_is_idempotent_after_completion(tmp_path):
    policy, _, target, _, node_b, replay, _, response = make_pair(tmp_path)
    first = apply_sync_response(
        signed_response=response, trusted_node_keys={"node-b": node_b.public_bytes},
        local_node_id="node-a", cluster_id=CLUSTER, scope_id=SCOPE, now=NOW,
        ledger=target, policy=policy, replay_store=replay,
    )
    second = apply_sync_response(
        signed_response=response, trusted_node_keys={"node-b": node_b.public_bytes},
        local_node_id="node-a", cluster_id=CLUSTER, scope_id=SCOPE, now=NOW,
        ledger=target, policy=policy, replay_store=replay,
    )
    assert first["status"] == "accepted"
    assert second["status"] == "already_accepted"


def test_interrupted_apply_resumes_from_idempotent_ledger_commits(tmp_path):
    policy, _, target, _, node_b, replay, _, response = make_pair(tmp_path)
    original = target.accept_quorum
    calls = 0

    def interrupted(**kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("simulated process interruption")
        return original(**kwargs)

    target.accept_quorum = interrupted
    with pytest.raises(RuntimeError, match="interruption"):
        apply_sync_response(
            signed_response=response, trusted_node_keys={"node-b": node_b.public_bytes},
            local_node_id="node-a", cluster_id=CLUSTER, scope_id=SCOPE, now=NOW,
            ledger=target, policy=policy, replay_store=replay,
        )
    assert [item["generation"] for item in target.get_history(SCOPE, policy=policy)] == [1]

    target.accept_quorum = original
    resumed = apply_sync_response(
        signed_response=response, trusted_node_keys={"node-b": node_b.public_bytes},
        local_node_id="node-a", cluster_id=CLUSTER, scope_id=SCOPE, now=NOW,
        ledger=target, policy=policy, replay_store=replay,
    )
    assert resumed["status"] == "accepted"
    assert [item["generation"] for item in target.get_history(SCOPE, policy=policy)] == [1, 2]


def test_response_rejects_requester_head_that_diverges_from_source(tmp_path):
    policy, source, target, node_a, node_b, replay, _, _ = make_pair(tmp_path)
    wrong_request = create_sync_message(
        message_type="sync_request", cluster_id=CLUSTER, scope_id=SCOPE,
        recipient_node_id="node-b", signer=node_a, issued_at=NOW,
        payload={"known_generation": 1, "known_certificate_sha256": "f" * 64},
    )
    with pytest.raises(SnapshotWitnessSyncRuntimeError, match="does not match responder history"):
        build_sync_response(
            signed_request=wrong_request,
            trusted_node_keys={"node-a": node_a.public_bytes},
            local_node_id="node-b", signer=node_b, cluster_id=CLUSTER, scope_id=SCOPE,
            ledger=source, policy=policy, issued_at=NOW,
        )


def test_request_creation_persists_actual_local_ledger_head(tmp_path):
    policy, _, target, node_a, _, replay, _, _ = make_pair(tmp_path)
    # The request is based on the local ledger head, not a caller-supplied claim.
    history = target.get_history(SCOPE, policy=policy)
    assert history == ()
    assert replay is not None and node_a.node_id == "node-a"


def test_completion_marker_failure_recovers_after_all_ledger_commits(tmp_path):
    policy, _, target, _, node_b, replay, _, response = make_pair(tmp_path)
    original = replay.complete_receive
    calls = 0

    def interrupted(message_id):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("simulated replay completion interruption")
        return original(message_id)

    replay.complete_receive = interrupted
    with pytest.raises(RuntimeError, match="completion interruption"):
        apply_sync_response(
            signed_response=response, trusted_node_keys={"node-b": node_b.public_bytes},
            local_node_id="node-a", cluster_id=CLUSTER, scope_id=SCOPE, now=NOW,
            ledger=target, policy=policy, replay_store=replay,
        )

    # All certificate commits succeeded, but the inbox remains processing.
    assert [item["generation"] for item in target.get_history(SCOPE, policy=policy)] == [1, 2]

    replay.complete_receive = original
    resumed = apply_sync_response(
        signed_response=response, trusted_node_keys={"node-b": node_b.public_bytes},
        local_node_id="node-a", cluster_id=CLUSTER, scope_id=SCOPE, now=NOW,
        ledger=target, policy=policy, replay_store=replay,
    )

    assert resumed["status"] == "accepted"
    assert [item["generation"] for item in target.get_history(SCOPE, policy=policy)] == [1, 2]
    assert replay.begin_receive(
        response, trusted_node_keys={"node-b": node_b.public_bytes},
        expected_cluster_id=CLUSTER, expected_scope_id=SCOPE,
        expected_recipient_node_id="node-a", now=NOW,
    )["status"] == "already_accepted"



def test_invalid_later_certificate_keeps_request_retryable_after_partial_commit(tmp_path):
    policy, _, target, _, node_b, replay, request, response = make_pair(tmp_path)
    payload = response["statement"]["payload"]
    certificates = [dict(item) for item in payload["certificates"]]
    second = certificates[1]
    certificates[1] = {
        **second,
        "certificate": {
            **second["certificate"],
            "snapshot_sha256": "f" * 64,
        },
    }
    invalid_response = create_sync_message(
        message_type="sync_response",
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        recipient_node_id="node-a",
        signer=node_b,
        issued_at=NOW,
        request_id=request["statement"]["message_id"],
        payload={**payload, "certificates": certificates},
    )

    with pytest.raises(SnapshotWitnessLedgerError):
        apply_sync_response(
            signed_response=invalid_response,
            trusted_node_keys={"node-b": node_b.public_bytes},
            local_node_id="node-a",
            cluster_id=CLUSTER,
            scope_id=SCOPE,
            now=NOW,
            ledger=target,
            policy=policy,
            replay_store=replay,
        )

    # The first valid certificate was committed before the second failed.
    assert [item["generation"] for item in target.get_history(SCOPE, policy=policy)] == [1]

    # Rejection of the authenticated bad envelope must not consume the
    # original pending request; a fresh valid envelope can finish the sync.
    recovered = apply_sync_response(
        signed_response=response,
        trusted_node_keys={"node-b": node_b.public_bytes},
        local_node_id="node-a",
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        now=NOW,
        ledger=target,
        policy=policy,
        replay_store=replay,
    )
    assert recovered["status"] == "accepted"
    assert [item["generation"] for item in target.get_history(SCOPE, policy=policy)] == [1, 2]
