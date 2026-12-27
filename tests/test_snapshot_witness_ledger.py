from __future__ import annotations

from hashlib import sha256
import sqlite3

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kee.anchor_protocol import canonical_json
from kee.unified_verifier_state import VerifierStateHead
from kee.verifier_snapshot_witness import (
    QUORUM_DOMAIN,
    SnapshotWitnessPolicy,
    create_snapshot_attestation,
    snapshot_digest,
    snapshot_witness_policy_digest,
    verified_heads_digest,
)
from kee.snapshot_witness_ledger import (
    LEDGER_DOMAIN,
    SnapshotWitnessLedgerConflict,
    SnapshotWitnessLedgerError,
    SQLiteSnapshotWitnessLedger,
)

NOW = "2026-12-27T00:00:00Z"
SNAPSHOT_DOMAIN = b"KEE:M052:F7E:C:VERIFIER_STATE_SNAPSHOT:V1\0"


class Signer:
    def __init__(self, key_id, private_key):
        self.key_id = key_id
        self.private_key = private_key

    def sign_digest(self, digest):
        return self.private_key.sign(digest)


def setup_trust():
    private = {
        witness_id: Ed25519PrivateKey.generate()
        for witness_id in ("witness-a", "witness-b", "witness-c")
    }
    public = {
        witness_id: {
            "key-v1": key.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        }
        for witness_id, key in private.items()
    }
    policy = SnapshotWitnessPolicy("ledger-policy-v1", 2, public)
    signers = {name: Signer("key-v1", key) for name, key in private.items()}
    return policy, signers


def make_snapshot(generation, *, created_at=NOW):
    heads = [
        {
            "domain": domain, "subject_id": "production", "sequence": generation,
            "object_sha256": (str(generation) if domain == "arca_epoch" else str(generation + 3)) * 64,
            "predecessor_sha256": None if generation == 1 else ("a" if domain == "arca_epoch" else "b") * 64,
            "scope": "ledger-test", "accepted_at": NOW,
            "verification_profile": "test-v1",
        }
        for domain in ("arca_epoch", "transparency_tree_head")
    ]
    payload = {
        "format": "kee.m052.f7e.c.verifier-state-snapshot.v1",
        "created_at": created_at, "records": [], "heads": heads,
    }
    return canonical_json({
        "payload": payload,
        "snapshot_sha256": sha256(SNAPSHOT_DOMAIN + canonical_json(payload)).hexdigest(),
    })


def make_heads(generation):
    return tuple(
        VerifierStateHead(
            domain=domain, subject_id="production", sequence=generation,
            object_sha256=(str(generation) if domain == "arca_epoch" else str(generation + 3)) * 64,
            predecessor_sha256=None if generation == 1 else ("a" if domain == "arca_epoch" else "b") * 64,
            scope="ledger-test", accepted_at=NOW, verification_profile="test-v1",
        )
        for domain in ("arca_epoch", "transparency_tree_head")
    )


def make_attestations(snapshot, generation, previous, policy, signers):
    heads = make_heads(generation)
    return [
        create_snapshot_attestation(
            snapshot, heads, scope_id="prod-cluster-a", policy_id=policy.policy_id,
            policy_sha256=snapshot_witness_policy_digest(policy), witness_id=witness_id, signer=signer,
            generation=generation, previous_attestation_sha256=previous,
            issued_at=NOW,
        )
        for witness_id, signer in list(signers.items())[:2]
    ]


def accept(ledger, snapshot, generation, previous, policy, signers):
    return ledger.accept_quorum(
        scope_id="prod-cluster-a",
        attestations=make_attestations(snapshot, generation, previous, policy, signers),
        policy=policy,
        expected_snapshot_sha256=snapshot_digest(snapshot),
        expected_verified_heads_sha256=verified_heads_digest(make_heads(generation)),
        accepted_at=NOW,
    )


def test_ledger_accepts_monotonic_quorum_chain_and_recovers_history(tmp_path):
    policy, signers = setup_trust()
    ledger = SQLiteSnapshotWitnessLedger(tmp_path / "witness.db")
    first = accept(ledger, make_snapshot(1), 1, None, policy, signers)
    second = accept(
        ledger, make_snapshot(2), 2, first["certificate_sha256"], policy, signers
    )

    recovered = SQLiteSnapshotWitnessLedger(tmp_path / "witness.db").get_history(
        "prod-cluster-a", policy=policy
    )
    assert first["status"] == "accepted"
    assert second["status"] == "accepted"
    assert [item["generation"] for item in recovered] == [1, 2]
    assert recovered[1]["previous_certificate_sha256"] == first["certificate_sha256"]


def test_ledger_exact_retry_is_idempotent(tmp_path):
    policy, signers = setup_trust()
    ledger = SQLiteSnapshotWitnessLedger(tmp_path / "witness.db")
    snapshot = make_snapshot(1)
    first = accept(ledger, snapshot, 1, None, policy, signers)
    retry = accept(ledger, snapshot, 1, None, policy, signers)

    assert first["status"] == "accepted"
    assert retry["status"] == "already_accepted"
    assert len(ledger.get_history("prod-cluster-a", policy=policy)) == 1


def test_ledger_rejects_same_generation_equivocation(tmp_path):
    policy, signers = setup_trust()
    ledger = SQLiteSnapshotWitnessLedger(tmp_path / "witness.db")
    accept(ledger, make_snapshot(1), 1, None, policy, signers)
    forked = make_snapshot(1, created_at="2026-12-27T00:00:01Z")

    with pytest.raises(SnapshotWitnessLedgerConflict, match="same witness generation"):
        accept(ledger, forked, 1, None, policy, signers)


def test_ledger_rejects_generation_gap_and_bad_predecessor(tmp_path):
    policy, signers = setup_trust()
    ledger = SQLiteSnapshotWitnessLedger(tmp_path / "witness.db")
    with pytest.raises(SnapshotWitnessLedgerConflict, match="generation gap"):
        accept(ledger, make_snapshot(2), 2, "0" * 64, policy, signers)

    first = accept(ledger, make_snapshot(1), 1, None, policy, signers)
    with pytest.raises(SnapshotWitnessLedgerConflict, match="predecessor fork"):
        accept(ledger, make_snapshot(2), 2, "f" * 64, policy, signers)
    assert len(ledger.get_history("prod-cluster-a", policy=policy)) == 1


def test_ledger_detects_persisted_certificate_tampering(tmp_path):
    policy, signers = setup_trust()
    path = tmp_path / "witness.db"
    ledger = SQLiteSnapshotWitnessLedger(path)
    accept(ledger, make_snapshot(1), 1, None, policy, signers)

    with sqlite3.connect(path) as db:
        db.execute(
            "UPDATE snapshot_witness_history SET canonical_certificate=? WHERE scope_id=?",
            (b'{"tampered":true}', "prod-cluster-a"),
        )
        db.commit()

    with pytest.raises(SnapshotWitnessLedgerError, match="persisted quorum signature verification failed"):
        ledger.get_history("prod-cluster-a", policy=policy)


def test_ledger_rejects_rehashed_certificate_with_invalid_witness_signatures(tmp_path):
    policy, signers = setup_trust()
    path = tmp_path / "witness.db"
    ledger = SQLiteSnapshotWitnessLedger(path)
    accepted = accept(ledger, make_snapshot(1), 1, None, policy, signers)

    with sqlite3.connect(path) as db:
        raw = db.execute(
            "SELECT canonical_certificate FROM snapshot_witness_history WHERE scope_id=?",
            ("prod-cluster-a",),
        ).fetchone()[0]
        certificate = __import__("json").loads(bytes(raw))
        signature = certificate["attestations"][0]["signature_hex"]
        certificate["attestations"][0]["signature_hex"] = (
            ("0" if signature[0] != "0" else "1") + signature[1:]
        )
        unsigned = dict(certificate)
        unsigned.pop("quorum_sha256")
        certificate["quorum_sha256"] = sha256(
            QUORUM_DOMAIN + canonical_json(unsigned)
        ).hexdigest()
        forged_hash = sha256(
            LEDGER_DOMAIN + canonical_json(certificate)
        ).hexdigest()
        db.execute(
            "UPDATE snapshot_witness_history SET certificate_sha256=?, canonical_certificate=? "
            "WHERE scope_id=? AND generation=1",
            (forged_hash, canonical_json(certificate), "prod-cluster-a"),
        )
        db.commit()

    with pytest.raises(SnapshotWitnessLedgerError, match="persisted quorum signature verification failed"):
        ledger.get_history("prod-cluster-a", policy=policy)


def test_ledger_rejects_untrusted_or_insufficient_witness_evidence(tmp_path):
    policy, signers = setup_trust()
    ledger = SQLiteSnapshotWitnessLedger(tmp_path / "witness.db")
    snapshot = make_snapshot(1)
    only_one = make_attestations(snapshot, 1, None, policy, signers)[:1]

    with pytest.raises(SnapshotWitnessLedgerError, match="quorum verification failed"):
        ledger.accept_quorum(
            scope_id="prod-cluster-a", attestations=only_one,
            policy=policy, expected_snapshot_sha256=snapshot_digest(snapshot),
            expected_verified_heads_sha256=verified_heads_digest(make_heads(1)),
            accepted_at=NOW,
        )
    assert ledger.get_history("prod-cluster-a", policy=policy) == ()



def test_ledger_revalidates_each_generation_with_its_pinned_policy_version(tmp_path):
    from kee.verifier_snapshot_witness import snapshot_witness_policy_digest

    policy_v1, signers_v1 = setup_trust()
    path = tmp_path / "versioned-witness.db"
    ledger = SQLiteSnapshotWitnessLedger(path)
    first = accept(ledger, make_snapshot(1), 1, None, policy_v1, signers_v1)

    private_v2 = {
        witness_id: Ed25519PrivateKey.generate()
        for witness_id in ("witness-a", "witness-b", "witness-c")
    }
    trusted_v2 = {
        witness_id: dict(versions)
        for witness_id, versions in policy_v1.trusted_keys.items()
    }
    signers_v2 = {}
    for witness_id, private_key in private_v2.items():
        trusted_v2[witness_id]["key-v2"] = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        signers_v2[witness_id] = Signer("key-v2", private_key)
    policy_v2 = SnapshotWitnessPolicy(
        policy_v1.policy_id,
        policy_v1.threshold,
        trusted_v2,
        revoked_keys={
            witness_id: {"key-v1": NOW}
            for witness_id in ("witness-a", "witness-b", "witness-c")
        },
    )

    second_snapshot = make_snapshot(2)
    second = ledger.accept_quorum(
        scope_id="prod-cluster-a",
        attestations=make_attestations(
            second_snapshot, 2, first["certificate_sha256"], policy_v2, signers_v2
        ),
        policy=policy_v2,
        expected_snapshot_sha256=snapshot_digest(second_snapshot),
        expected_verified_heads_sha256=verified_heads_digest(make_heads(2)),
        accepted_at=NOW,
        historical_policies={snapshot_witness_policy_digest(policy_v1): policy_v1},
    )
    assert second["status"] == "accepted"

    # The new policy rejects generation 1's now-revoked key. Historical replay
    # succeeds only when the exact policy fingerprint used for generation 1
    # is supplied as an independently retained historical policy.
    with pytest.raises(SnapshotWitnessLedgerError, match="historical witness policy is unavailable"):
        ledger.get_history("prod-cluster-a", policy=policy_v2)

    history = ledger.get_history(
        "prod-cluster-a",
        policy=policy_v2,
        historical_policies={snapshot_witness_policy_digest(policy_v1): policy_v1},
    )
    assert [item["generation"] for item in history] == [1, 2]
    assert history[0]["certificate"]["policy_sha256"] == snapshot_witness_policy_digest(policy_v1)
    assert history[1]["certificate"]["policy_sha256"] == snapshot_witness_policy_digest(policy_v2)


def test_three_independent_ledgers_accept_identical_quorum_evidence(tmp_path):
    policy, signers = setup_trust()
    snapshot = make_snapshot(1)
    heads = make_heads(1)
    attestations = make_attestations(snapshot, 1, None, policy, signers)
    ledgers = [
        SQLiteSnapshotWitnessLedger(tmp_path / f"replica-{index}.db")
        for index in range(3)
    ]

    results = [
        ledger.accept_quorum(
            scope_id="prod-cluster-a",
            attestations=attestations,
            policy=policy,
            expected_snapshot_sha256=snapshot_digest(snapshot),
            expected_verified_heads_sha256=verified_heads_digest(heads),
            accepted_at=NOW,
        )
        for ledger in ledgers
    ]

    assert {result["certificate_sha256"] for result in results}.__len__() == 1
    for ledger in ledgers:
        history = ledger.get_history("prod-cluster-a", policy=policy)
        assert len(history) == 1
        assert history[0]["certificate_sha256"] == results[0]["certificate_sha256"]


def test_independent_ledgers_detect_conflicting_certificates_for_same_generation(tmp_path):
    policy, signers = setup_trust()
    first_snapshot = make_snapshot(1)
    conflicting_snapshot = make_snapshot(1, created_at="2026-12-27T00:00:01Z")
    first_attestations = make_attestations(first_snapshot, 1, None, policy, signers)
    conflicting_attestations = make_attestations(
        conflicting_snapshot, 1, None, policy, signers
    )
    replicas = [
        SQLiteSnapshotWitnessLedger(tmp_path / f"fork-replica-{index}.db")
        for index in range(2)
    ]

    for ledger, snapshot, attestations in (
        (replicas[0], first_snapshot, first_attestations),
        (replicas[1], conflicting_snapshot, conflicting_attestations),
    ):
        ledger.accept_quorum(
            scope_id="prod-cluster-a",
            attestations=attestations,
            policy=policy,
            expected_snapshot_sha256=snapshot_digest(snapshot),
            expected_verified_heads_sha256=verified_heads_digest(make_heads(1)),
            accepted_at=NOW,
        )

    with pytest.raises(SnapshotWitnessLedgerConflict, match="same witness generation"):
        replicas[0].accept_quorum(
            scope_id="prod-cluster-a",
            attestations=conflicting_attestations,
            policy=policy,
            expected_snapshot_sha256=snapshot_digest(conflicting_snapshot),
            expected_verified_heads_sha256=verified_heads_digest(make_heads(1)),
            accepted_at=NOW,
        )
    with pytest.raises(SnapshotWitnessLedgerConflict, match="same witness generation"):
        replicas[1].accept_quorum(
            scope_id="prod-cluster-a",
            attestations=first_attestations,
            policy=policy,
            expected_snapshot_sha256=snapshot_digest(first_snapshot),
            expected_verified_heads_sha256=verified_heads_digest(make_heads(1)),
            accepted_at=NOW,
        )


def test_lagging_independent_ledger_recovers_by_replaying_verified_history(tmp_path):
    policy, signers = setup_trust()
    source = SQLiteSnapshotWitnessLedger(tmp_path / "source.db")
    lagging = SQLiteSnapshotWitnessLedger(tmp_path / "lagging.db")

    first_snapshot = make_snapshot(1)
    first = accept(source, first_snapshot, 1, None, policy, signers)
    second_snapshot = make_snapshot(2)
    second = accept(
        source, second_snapshot, 2, first["certificate_sha256"], policy, signers
    )
    source_history = source.get_history("prod-cluster-a", policy=policy)

    second_certificate = source_history[1]["certificate"]
    with pytest.raises(SnapshotWitnessLedgerConflict, match="generation gap"):
        lagging.accept_quorum(
            scope_id="prod-cluster-a",
            attestations=second_certificate["attestations"],
            policy=policy,
            expected_snapshot_sha256=second_certificate["snapshot_sha256"],
            expected_verified_heads_sha256=second_certificate["verified_heads_sha256"],
            accepted_at=source_history[1]["accepted_at"],
        )

    for item in source_history:
        certificate = item["certificate"]
        lagging.accept_quorum(
            scope_id="prod-cluster-a",
            attestations=certificate["attestations"],
            policy=policy,
            expected_snapshot_sha256=certificate["snapshot_sha256"],
            expected_verified_heads_sha256=certificate["verified_heads_sha256"],
            accepted_at=item["accepted_at"],
        )

    recovered = lagging.get_history("prod-cluster-a", policy=policy)
    assert [item["generation"] for item in recovered] == [1, 2]
    assert recovered[-1]["certificate_sha256"] == second["certificate_sha256"]


def test_attestations_cannot_be_replayed_into_another_replica_scope(tmp_path):
    policy, signers = setup_trust()
    snapshot = make_snapshot(1)
    attestations = make_attestations(snapshot, 1, None, policy, signers)
    ledger = SQLiteSnapshotWitnessLedger(tmp_path / "scope-replica.db")

    with pytest.raises(SnapshotWitnessLedgerError, match="quorum verification failed"):
        ledger.accept_quorum(
            scope_id="prod-cluster-b",
            attestations=attestations,
            policy=policy,
            expected_snapshot_sha256=snapshot_digest(snapshot),
            expected_verified_heads_sha256=verified_heads_digest(make_heads(1)),
            accepted_at=NOW,
        )
    assert ledger.get_history("prod-cluster-b", policy=policy) == ()
