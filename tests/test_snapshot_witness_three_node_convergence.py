from __future__ import annotations

# Integration coverage for independent witness-node ledgers and sync convergence.

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kee.anchor_protocol import canonical_json
from kee.snapshot_witness_ledger import (
    SnapshotWitnessLedgerConflict,
    SQLiteSnapshotWitnessLedger,
)
from kee.snapshot_witness_replay import (
    SnapshotWitnessReplayError,
    SQLiteSnapshotWitnessReplayStore,
)
from kee.snapshot_witness_sync import MAX_SYNC_CERTIFICATES, MAX_SYNC_MESSAGE_BYTES, _message_digest
from kee.snapshot_witness_sync_runtime import (
    SnapshotWitnessSyncRuntimeError,
    apply_sync_response,
    build_sync_response,
    create_sync_request,
)
from kee.unified_verifier_state import VerifierStateHead
from kee.verifier_snapshot_witness import (
    SnapshotWitnessPolicy,
    create_snapshot_attestation,
    snapshot_digest,
    snapshot_witness_policy_digest,
    verified_heads_digest,
)

NOW = "2026-12-27T00:00:00Z"
CLUSTER = "three-node-cluster"
SCOPE = "deployment-three-node"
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


def make_world(tmp_path):
    witness_private = {
        name: Ed25519PrivateKey.generate()
        for name in ("witness-a", "witness-b", "witness-c")
    }
    witness_public = {
        name: {
            "key-v1": key.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        }
        for name, key in witness_private.items()
    }
    policy = SnapshotWitnessPolicy("three-node-policy-v1", 2, witness_public)
    witness_signers = {
        name: WitnessSigner("key-v1", key)
        for name, key in witness_private.items()
    }
    nodes = {name: NodeSigner(name) for name in ("node-a", "node-b", "node-c")}
    ledgers = {
        name: SQLiteSnapshotWitnessLedger(tmp_path / f"{name}.ledger.db")
        for name in ("node-a", "node-b", "node-c")
    }
    replay = {
        name: SQLiteSnapshotWitnessReplayStore(tmp_path / f"{name}.replay.db")
        for name in ("node-a", "node-b", "node-c")
    }
    return policy, witness_signers, nodes, ledgers, replay


def make_snapshot(generation, variant):
    heads = [
        {
            "domain": domain,
            "subject_id": f"three-node-{variant}",
            "sequence": generation,
            "object_sha256": sha256(
                f"{variant}:{domain}:{generation}".encode()
            ).hexdigest(),
            "predecessor_sha256": None if generation == 1 else sha256(
                f"{variant}:{domain}:{generation - 1}".encode()
            ).hexdigest(),
            "scope": "three-node-test",
            "accepted_at": NOW,
            "verification_profile": "test-v1",
        }
        for domain in ("arca_epoch", "transparency_tree_head")
    ]
    payload = {
        "format": "kee.m052.f7e.c.verifier-state-snapshot.v1",
        "created_at": NOW,
        "records": [],
        "heads": heads,
    }
    raw = canonical_json(payload)
    return canonical_json({
        "payload": payload,
        "snapshot_sha256": sha256(SNAPSHOT_DOMAIN + raw).hexdigest(),
    })


def make_heads(generation, variant):
    return tuple(
        VerifierStateHead(
            domain=domain,
            subject_id=f"three-node-{variant}",
            sequence=generation,
            object_sha256=sha256(
                f"{variant}:{domain}:{generation}".encode()
            ).hexdigest(),
            predecessor_sha256=None if generation == 1 else sha256(
                f"{variant}:{domain}:{generation - 1}".encode()
            ).hexdigest(),
            scope="three-node-test",
            accepted_at=NOW,
            verification_profile="test-v1",
        )
        for domain in ("arca_epoch", "transparency_tree_head")
    )


def add_generation(ledger, generation, previous_hash, policy, signers, variant):
    snapshot = make_snapshot(generation, variant)
    heads = make_heads(generation, variant)
    attestations = [
        create_snapshot_attestation(
            snapshot,
            heads,
            scope_id=SCOPE,
            policy_id=policy.policy_id,
            policy_sha256=snapshot_witness_policy_digest(policy),
            witness_id=witness_id,
            signer=signer,
            generation=generation,
            previous_attestation_sha256=previous_hash,
            issued_at=NOW,
        )
        for witness_id, signer in list(signers.items())[:2]
    ]
    return ledger.accept_quorum(
        scope_id=SCOPE,
        attestations=attestations,
        policy=policy,
        expected_snapshot_sha256=snapshot_digest(snapshot),
        expected_verified_heads_sha256=verified_heads_digest(heads),
        accepted_at=NOW,
    )


def copy_history(source, target, policy):
    for item in source.get_history(SCOPE, policy=policy):
        certificate = item["certificate"]
        target.accept_quorum(
            scope_id=SCOPE,
            attestations=certificate["attestations"],
            policy=policy,
            expected_snapshot_sha256=certificate["snapshot_sha256"],
            expected_verified_heads_sha256=certificate["verified_heads_sha256"],
            accepted_at=item["accepted_at"],
        )


def exchange(source_id, target_id, *, nodes, ledgers, replay, policy):
    request = create_sync_request(
        signer=nodes[target_id],
        peer_node_id=source_id,
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        ledger=ledgers[target_id],
        policy=policy,
        replay_store=replay[target_id],
        issued_at=NOW,
        expires_at="2026-12-27T00:05:00Z",
    )
    response = build_sync_response(
        signed_request=request,
        trusted_node_keys={target_id: nodes[target_id].public_bytes},
        local_node_id=source_id,
        signer=nodes[source_id],
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        ledger=ledgers[source_id],
        policy=policy,
        issued_at=NOW,
    )
    return apply_sync_response(
        signed_response=response,
        trusted_node_keys={source_id: nodes[source_id].public_bytes},
        local_node_id=target_id,
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        now=NOW,
        ledger=ledgers[target_id],
        policy=policy,
        replay_store=replay[target_id],
    )


def chain(ledger, policy):
    return [
        (item["generation"], item["certificate_sha256"])
        for item in ledger.get_history(SCOPE, policy=policy)
    ]


def test_three_independent_nodes_converge_after_offline_node_catches_up(tmp_path):
    policy, witnesses, nodes, ledgers, replay = make_world(tmp_path)

    first = add_generation(ledgers["node-a"], 1, None, policy, witnesses, "canonical")
    add_generation(
        ledgers["node-a"], 2, first["certificate_sha256"],
        policy, witnesses, "canonical",
    )
    # Node B independently persists the same verified certificates; node C is offline.
    copy_history(ledgers["node-a"], ledgers["node-b"], policy)
    assert chain(ledgers["node-c"], policy) == []

    first_sync = exchange(
        "node-a", "node-c", nodes=nodes, ledgers=ledgers, replay=replay, policy=policy
    )
    assert first_sync["status"] == "accepted"
    assert [item[0] for item in chain(ledgers["node-c"], policy)] == [1, 2]

    # C then checks its head against B. The empty response proves B has no
    # additional history and that both independently stored chains agree.
    second_sync = exchange(
        "node-b", "node-c", nodes=nodes, ledgers=ledgers, replay=replay, policy=policy
    )
    assert second_sync["status"] == "accepted"
    assert second_sync["from_generation"] == second_sync["to_generation"] == 2

    expected = chain(ledgers["node-a"], policy)
    assert chain(ledgers["node-b"], policy) == expected
    assert chain(ledgers["node-c"], policy) == expected


def test_three_node_sync_refuses_same_generation_fork(tmp_path):
    policy, witnesses, nodes, ledgers, replay = make_world(tmp_path)

    add_generation(ledgers["node-a"], 1, None, policy, witnesses, "canonical")
    add_generation(ledgers["node-b"], 1, None, policy, witnesses, "forked")

    synced = exchange(
        "node-a", "node-c", nodes=nodes, ledgers=ledgers, replay=replay, policy=policy
    )
    assert synced["status"] == "accepted"
    assert chain(ledgers["node-c"], policy) == chain(ledgers["node-a"], policy)

    request = create_sync_request(
        signer=nodes["node-c"],
        peer_node_id="node-b",
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        ledger=ledgers["node-c"],
        policy=policy,
        replay_store=replay["node-c"],
        issued_at=NOW,
        expires_at="2026-12-27T00:05:00Z",
    )
    with pytest.raises(
        SnapshotWitnessSyncRuntimeError,
        match="requester certificate head does not match responder history",
    ):
        build_sync_response(
            signed_request=request,
            trusted_node_keys={"node-c": nodes["node-c"].public_bytes},
            local_node_id="node-b",
            signer=nodes["node-b"],
            cluster_id=CLUSTER,
            scope_id=SCOPE,
            ledger=ledgers["node-b"],
            policy=policy,
            issued_at=NOW,
        )

    assert chain(ledgers["node-c"], policy) == chain(ledgers["node-a"], policy)
    assert chain(ledgers["node-b"], policy) != chain(ledgers["node-a"], policy)


def test_node_restart_preserves_replay_protection_for_accepted_response(tmp_path):
    policy, witnesses, nodes, ledgers, replay = make_world(tmp_path)
    add_generation(ledgers["node-a"], 1, None, policy, witnesses, "canonical")

    request = create_sync_request(
        signer=nodes["node-c"],
        peer_node_id="node-a",
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        ledger=ledgers["node-c"],
        policy=policy,
        replay_store=replay["node-c"],
        issued_at=NOW,
        expires_at="2026-12-27T00:05:00Z",
    )
    response = build_sync_response(
        signed_request=request,
        trusted_node_keys={"node-c": nodes["node-c"].public_bytes},
        local_node_id="node-a",
        signer=nodes["node-a"],
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        ledger=ledgers["node-a"],
        policy=policy,
        issued_at=NOW,
    )

    first = apply_sync_response(
        signed_response=response,
        trusted_node_keys={"node-a": nodes["node-a"].public_bytes},
        local_node_id="node-c",
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        now=NOW,
        ledger=ledgers["node-c"],
        policy=policy,
        replay_store=replay["node-c"],
    )
    assert first["status"] == "accepted"
    accepted_chain = chain(ledgers["node-c"], policy)

    # Re-open the same file-backed inbox as a fresh process would after restart.
    restarted_replay_store = SQLiteSnapshotWitnessReplayStore(
        tmp_path / "node-c.replay.db"
    )
    retried = apply_sync_response(
        signed_response=response,
        trusted_node_keys={"node-a": nodes["node-a"].public_bytes},
        local_node_id="node-c",
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        now=NOW,
        ledger=ledgers["node-c"],
        policy=policy,
        replay_store=restarted_replay_store,
    )

    assert retried == {
        "status": "already_accepted",
        "message_id": response["statement"]["message_id"],
    }
    assert chain(ledgers["node-c"], policy) == accepted_chain


def test_tampered_node_response_is_rejected_without_consuming_valid_request(tmp_path):
    policy, witnesses, nodes, ledgers, replay = make_world(tmp_path)
    add_generation(ledgers["node-a"], 1, None, policy, witnesses, "canonical")

    request = create_sync_request(
        signer=nodes["node-c"],
        peer_node_id="node-a",
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        ledger=ledgers["node-c"],
        policy=policy,
        replay_store=replay["node-c"],
        issued_at=NOW,
        expires_at="2026-12-27T00:05:00Z",
    )
    response = build_sync_response(
        signed_request=request,
        trusted_node_keys={"node-c": nodes["node-c"].public_bytes},
        local_node_id="node-a",
        signer=nodes["node-a"],
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        ledger=ledgers["node-a"],
        policy=policy,
        issued_at=NOW,
    )
    tampered = dict(response)
    signature = tampered["signature_hex"]
    tampered["signature_hex"] = ("0" if signature[0] != "0" else "1") + signature[1:]

    with pytest.raises(SnapshotWitnessReplayError, match="signature verification failed"):
        apply_sync_response(
            signed_response=tampered,
            trusted_node_keys={"node-a": nodes["node-a"].public_bytes},
            local_node_id="node-c",
            cluster_id=CLUSTER,
            scope_id=SCOPE,
            now=NOW,
            ledger=ledgers["node-c"],
            policy=policy,
            replay_store=replay["node-c"],
        )

    # Authentication failure happens before inbox reservation; the legitimate
    # signed response can still satisfy the same durable pending request.
    accepted = apply_sync_response(
        signed_response=response,
        trusted_node_keys={"node-a": nodes["node-a"].public_bytes},
        local_node_id="node-c",
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        now=NOW,
        ledger=ledgers["node-c"],
        policy=policy,
        replay_store=replay["node-c"],
    )
    assert accepted["status"] == "accepted"
    assert chain(ledgers["node-c"], policy) == chain(ledgers["node-a"], policy)


def test_concurrent_duplicate_response_delivery_is_idempotent(tmp_path):
    policy, witnesses, nodes, ledgers, replay = make_world(tmp_path)
    first = add_generation(ledgers["node-a"], 1, None, policy, witnesses, "canonical")
    add_generation(
        ledgers["node-a"], 2, first["certificate_sha256"],
        policy, witnesses, "canonical",
    )

    request = create_sync_request(
        signer=nodes["node-c"],
        peer_node_id="node-a",
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        ledger=ledgers["node-c"],
        policy=policy,
        replay_store=replay["node-c"],
        issued_at=NOW,
        expires_at="2026-12-27T00:05:00Z",
    )
    response = build_sync_response(
        signed_request=request,
        trusted_node_keys={"node-c": nodes["node-c"].public_bytes},
        local_node_id="node-a",
        signer=nodes["node-a"],
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        ledger=ledgers["node-a"],
        policy=policy,
        issued_at=NOW,
    )

    def deliver_duplicate():
        # Separate store instances model two workers sharing the same durable
        # inbox database while independently opening SQLite connections.
        worker_store = SQLiteSnapshotWitnessReplayStore(
            tmp_path / "node-c.replay.db"
        )
        return apply_sync_response(
            signed_response=response,
            trusted_node_keys={"node-a": nodes["node-a"].public_bytes},
            local_node_id="node-c",
            cluster_id=CLUSTER,
            scope_id=SCOPE,
            now=NOW,
            ledger=ledgers["node-c"],
            policy=policy,
            replay_store=worker_store,
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda _: deliver_duplicate(), range(2)))

    statuses = {result["status"] for result in outcomes}
    # A racing duplicate may observe the completed inbox (already_accepted),
    # or join the in-flight reservation and help finish it (accepted).
    assert statuses <= {"accepted", "already_accepted"}
    assert "accepted" in statuses
    assert chain(ledgers["node-c"], policy) == chain(ledgers["node-a"], policy)
    assert [generation for generation, _ in chain(ledgers["node-c"], policy)] == [1, 2]

    retried = apply_sync_response(
        signed_response=response,
        trusted_node_keys={"node-a": nodes["node-a"].public_bytes},
        local_node_id="node-c",
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        now=NOW,
        ledger=ledgers["node-c"],
        policy=policy,
        replay_store=SQLiteSnapshotWitnessReplayStore(tmp_path / "node-c.replay.db"),
    )
    assert retried["status"] == "already_accepted"



def test_retry_recovers_after_ledger_commit_before_replay_completion(tmp_path):
    policy, witnesses, nodes, ledgers, replay = make_world(tmp_path)
    first = add_generation(ledgers["node-a"], 1, None, policy, witnesses, "canonical")
    add_generation(
        ledgers["node-a"], 2, first["certificate_sha256"],
        policy, witnesses, "canonical",
    )

    request = create_sync_request(
        signer=nodes["node-c"],
        peer_node_id="node-a",
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        ledger=ledgers["node-c"],
        policy=policy,
        replay_store=replay["node-c"],
        issued_at=NOW,
        expires_at="2026-12-27T00:05:00Z",
    )
    response = build_sync_response(
        signed_request=request,
        trusted_node_keys={"node-c": nodes["node-c"].public_bytes},
        local_node_id="node-a",
        signer=nodes["node-a"],
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        ledger=ledgers["node-a"],
        policy=policy,
        issued_at=NOW,
    )

    interrupted_store = SQLiteSnapshotWitnessReplayStore(
        tmp_path / "node-c.replay.db"
    )

    def crash_before_replay_completion(message_id):
        raise RuntimeError("simulated crash after ledger commit")

    interrupted_store.complete_receive = crash_before_replay_completion
    with pytest.raises(RuntimeError, match="simulated crash after ledger commit"):
        apply_sync_response(
            signed_response=response,
            trusted_node_keys={"node-a": nodes["node-a"].public_bytes},
            local_node_id="node-c",
            cluster_id=CLUSTER,
            scope_id=SCOPE,
            now=NOW,
            ledger=ledgers["node-c"],
            policy=policy,
            replay_store=interrupted_store,
        )

    # The certificate ledger committed, while the replay inbox remains
    # processing: this is the cross-store crash window the retry must recover.
    committed_chain = chain(ledgers["node-c"], policy)
    assert committed_chain == chain(ledgers["node-a"], policy)

    restarted_store = SQLiteSnapshotWitnessReplayStore(
        tmp_path / "node-c.replay.db"
    )
    recovered = apply_sync_response(
        signed_response=response,
        trusted_node_keys={"node-a": nodes["node-a"].public_bytes},
        local_node_id="node-c",
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        now=NOW,
        ledger=ledgers["node-c"],
        policy=policy,
        replay_store=restarted_store,
    )

    assert recovered["status"] == "accepted"
    assert [item["status"] for item in recovered["certificates"]] == [
        "already_accepted", "already_accepted"
    ]
    assert chain(ledgers["node-c"], policy) == committed_chain



def test_same_message_id_with_different_valid_signature_is_equivocation(tmp_path):
    policy, witnesses, nodes, ledgers, replay = make_world(tmp_path)
    add_generation(ledgers["node-a"], 1, None, policy, witnesses, "canonical")

    request = create_sync_request(
        signer=nodes["node-c"],
        peer_node_id="node-a",
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        ledger=ledgers["node-c"],
        policy=policy,
        replay_store=replay["node-c"],
        issued_at=NOW,
        expires_at="2026-12-27T00:05:00Z",
    )
    response = build_sync_response(
        signed_request=request,
        trusted_node_keys={"node-c": nodes["node-c"].public_bytes},
        local_node_id="node-a",
        signer=nodes["node-a"],
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        ledger=ledgers["node-a"],
        policy=policy,
        issued_at=NOW,
    )

    first = replay["node-c"].begin_receive(
        response,
        trusted_node_keys={"node-a": nodes["node-a"].public_bytes},
        expected_cluster_id=CLUSTER,
        expected_scope_id=SCOPE,
        expected_recipient_node_id="node-c",
        now=NOW,
    )
    assert first["status"] == "processing"

    conflicting = {
        "statement": {
            **response["statement"],
            "payload": {
                **response["statement"]["payload"],
                "certificates": [
                    {
                        **response["statement"]["payload"]["certificates"][0],
                        "accepted_at": "2026-12-27T00:00:01Z",
                    }
                ],
            },
        }
    }
    conflicting["signature_hex"] = nodes["node-a"].private_key.sign(
        _message_digest(conflicting["statement"])
    ).hex()

    with pytest.raises(
        SnapshotWitnessReplayError,
        match="message_id equivocation: same ID has different signed content",
    ):
        replay["node-c"].begin_receive(
            conflicting,
            trusted_node_keys={"node-a": nodes["node-a"].public_bytes},
            expected_cluster_id=CLUSTER,
            expected_scope_id=SCOPE,
            expected_recipient_node_id="node-c",
            now=NOW,
        )



def test_concurrent_forked_responses_allow_only_one_ledger_history(tmp_path):
    policy, witnesses, nodes, ledgers, replay = make_world(tmp_path)
    common = add_generation(
        ledgers["node-a"], 1, None, policy, witnesses, "common-prefix"
    )
    add_generation(
        ledgers["node-b"], 1, None, policy, witnesses, "common-prefix"
    )
    add_generation(
        ledgers["node-a"], 2, common["certificate_sha256"],
        policy, witnesses, "branch-a",
    )
    add_generation(
        ledgers["node-b"], 2, common["certificate_sha256"],
        policy, witnesses, "branch-b",
    )

    responses = {}
    for peer_id in ("node-a", "node-b"):
        request = create_sync_request(
            signer=nodes["node-c"],
            peer_node_id=peer_id,
            cluster_id=CLUSTER,
            scope_id=SCOPE,
            ledger=ledgers["node-c"],
            policy=policy,
            replay_store=replay["node-c"],
            issued_at=NOW,
            expires_at="2026-12-27T00:05:00Z",
        )
        responses[peer_id] = build_sync_response(
            signed_request=request,
            trusted_node_keys={"node-c": nodes["node-c"].public_bytes},
            local_node_id=peer_id,
            signer=nodes[peer_id],
            cluster_id=CLUSTER,
            scope_id=SCOPE,
            ledger=ledgers[peer_id],
            policy=policy,
            issued_at=NOW,
        )

    def apply_from_peer(peer_id):
        worker_store = SQLiteSnapshotWitnessReplayStore(
            tmp_path / "node-c.replay.db"
        )
        try:
            result = apply_sync_response(
                signed_response=responses[peer_id],
                trusted_node_keys={peer_id: nodes[peer_id].public_bytes},
                local_node_id="node-c",
                cluster_id=CLUSTER,
                scope_id=SCOPE,
                now=NOW,
                ledger=ledgers["node-c"],
                policy=policy,
                replay_store=worker_store,
            )
            return peer_id, result["status"]
        except SnapshotWitnessLedgerConflict:
            return peer_id, "fork_rejected"

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(apply_from_peer, ("node-a", "node-b")))

    assert sorted(status for _, status in outcomes) == ["accepted", "fork_rejected"]
    accepted_peer = next(peer for peer, status in outcomes if status == "accepted")
    assert chain(ledgers["node-c"], policy) == chain(ledgers[accepted_peer], policy)
    assert len(chain(ledgers["node-c"], policy)) == 2
    assert chain(ledgers["node-c"], policy)[0] == chain(ledgers["node-a"], policy)[0]
    assert chain(ledgers["node-c"], policy)[0] == chain(ledgers["node-b"], policy)[0]
    rejected_peer = "node-b" if accepted_peer == "node-a" else "node-a"
    assert chain(ledgers["node-c"], policy) != chain(ledgers[rejected_peer], policy)



def test_sync_response_paginates_history_at_protocol_limit_and_resumes_from_new_head(tmp_path):
    policy, witnesses, nodes, ledgers, replay = make_world(tmp_path)
    previous_hash = None
    for generation in range(1, MAX_SYNC_CERTIFICATES + 2):
        result = add_generation(
            ledgers["node-a"], generation, previous_hash,
            policy, witnesses, "long-history",
        )
        previous_hash = result["certificate_sha256"]

    def request_and_response():
        request = create_sync_request(
            signer=nodes["node-c"],
            peer_node_id="node-a",
            cluster_id=CLUSTER,
            scope_id=SCOPE,
            ledger=ledgers["node-c"],
            policy=policy,
            replay_store=replay["node-c"],
            issued_at=NOW,
            expires_at="2026-12-27T00:05:00Z",
        )
        return build_sync_response(
            signed_request=request,
            trusted_node_keys={"node-c": nodes["node-c"].public_bytes},
            local_node_id="node-a",
            signer=nodes["node-a"],
            cluster_id=CLUSTER,
            scope_id=SCOPE,
            ledger=ledgers["node-a"],
            policy=policy,
            issued_at=NOW,
        )

    first_response = request_and_response()
    first_payload = first_response["statement"]["payload"]
    assert len(first_payload["certificates"]) == MAX_SYNC_CERTIFICATES
    assert first_payload["from_generation"] == 0
    assert first_payload["to_generation"] == MAX_SYNC_CERTIFICATES

    first_result = apply_sync_response(
        signed_response=first_response,
        trusted_node_keys={"node-a": nodes["node-a"].public_bytes},
        local_node_id="node-c",
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        now=NOW,
        ledger=ledgers["node-c"],
        policy=policy,
        replay_store=replay["node-c"],
    )
    assert first_result["status"] == "accepted"
    assert len(chain(ledgers["node-c"], policy)) == MAX_SYNC_CERTIFICATES

    second_response = request_and_response()
    second_payload = second_response["statement"]["payload"]
    assert second_payload["from_generation"] == MAX_SYNC_CERTIFICATES
    assert second_payload["to_generation"] == MAX_SYNC_CERTIFICATES + 1
    assert len(second_payload["certificates"]) == 1

    second_result = apply_sync_response(
        signed_response=second_response,
        trusted_node_keys={"node-a": nodes["node-a"].public_bytes},
        local_node_id="node-c",
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        now=NOW,
        ledger=ledgers["node-c"],
        policy=policy,
        replay_store=replay["node-c"],
    )
    assert second_result["status"] == "accepted"
    assert chain(ledgers["node-c"], policy) == chain(ledgers["node-a"], policy)



def test_sync_response_paginates_by_encoded_byte_limit(tmp_path):
    policy, _, nodes, ledgers, replay = make_world(tmp_path)
    request = create_sync_request(
        signer=nodes["node-c"],
        peer_node_id="node-a",
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        ledger=ledgers["node-c"],
        policy=policy,
        replay_store=replay["node-c"],
        issued_at=NOW,
        expires_at="2026-12-27T00:05:00Z",
    )

    class LargeCertificateHistory:
        def __init__(self, certificate_size):
            self.history = tuple(
                {
                    "generation": generation,
                    "certificate_sha256": sha256(
                        f"large-certificate-{generation}".encode()
                    ).hexdigest(),
                    "accepted_at": NOW,
                    "certificate": {"opaque_test_payload": "x" * certificate_size},
                }
                for generation in (1, 2)
            )

        def get_history(self, scope_id, *, policy, historical_policies=None):
            assert scope_id == SCOPE
            return self.history

    # Two 600 KB certificates exceed the 1 MiB envelope cap together, while
    # either certificate fits individually. The responder must make progress
    # with the largest fitting prefix instead of failing the entire sync.
    response = build_sync_response(
        signed_request=request,
        trusted_node_keys={"node-c": nodes["node-c"].public_bytes},
        local_node_id="node-a",
        signer=nodes["node-a"],
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        ledger=LargeCertificateHistory(600_000),
        policy=policy,
        issued_at=NOW,
    )
    statement = response["statement"]
    payload = statement["payload"]
    assert payload["from_generation"] == 0
    assert payload["to_generation"] == 1
    assert len(payload["certificates"]) == 1
    assert len(canonical_json(statement)) <= MAX_SYNC_MESSAGE_BYTES

    # If even the first certificate cannot fit, fail explicitly rather than
    # emitting an oversized envelope or silently returning an empty page.
    with pytest.raises(
        SnapshotWitnessSyncRuntimeError,
        match="single certificate exceeds the maximum sync message size",
    ):
        build_sync_response(
            signed_request=request,
            trusted_node_keys={"node-c": nodes["node-c"].public_bytes},
            local_node_id="node-a",
            signer=nodes["node-a"],
            cluster_id=CLUSTER,
            scope_id=SCOPE,
            ledger=LargeCertificateHistory(MAX_SYNC_MESSAGE_BYTES + 1),
            policy=policy,
            issued_at=NOW,
        )
