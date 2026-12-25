from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kee.anti_rollback import (
    AntiRollbackConflictError,
    AntiRollbackError,
    SQLitePublicationStore,
    SQLiteVerifierHighWater,
    canonical_entries,
    classify_recovery,
    create_manifest,
    manifest_digest,
    merkle_inclusion_proof,
    merkle_root,
    sign_manifest,
    validate_manifest,
    verify_merkle_inclusion,
    verify_manifest_entries,
    verify_scope_matches_entries,
    verify_signed_manifest,
)


def entry(tenant="tenant-a", stream="stream-a", sequence=1, witness=1, peer=1):
    return {
        "tenant_ref": tenant, "stream_ref": stream,
        "anchor_sequence": sequence, "witness_sequence": witness,
        "checkpoint_sha256": "1" * 64 if sequence else None,
        "anchor_receipt_sha256": "2" * 64 if sequence else None,
        "witness_record_sha256": "3" * 64 if witness else None,
        "peer_head_sequence": peer,
        "peer_head_sha256": "4" * 64 if peer else None,
        "quorum_verified": bool(witness),
        "unresolved_conflict_count": 0, "conflict_set_sha256": None,
        "observation_generation": 1, "observation_ledger_sha256": "5" * 64,
        "last_reconciliation_epoch": 0,
    }


def make_manifest(entries, *, epoch=1, previous=None, complete=True):
    pairs = [{"tenant_ref": item["tenant_ref"], "stream_ref": item["stream_ref"]}
             for item in entries]
    return create_manifest(
        checkpoint_authority_id="arca-prod", authority_key_id="arca-key-v1",
        epoch=epoch, previous_manifest_sha256=previous,
        created_at="2026-12-26T00:00:00Z", policy_id="policy-v1",
        scope={"scope_id": "tenant-a-snapshot", "complete": complete,
               "tenant_streams": pairs},
        entries=entries, witness_membership_digest="a" * 64,
        verifier_set_digest="b" * 64,
        software_protocol_versions={"anchor": "v1", "witness": "v1"},
    )


def test_merkle_empty_singleton_and_order_are_deterministic():
    first, second = entry(stream="a"), entry(stream="b")
    assert len(merkle_root([])) == 64
    assert merkle_root([first]) == merkle_root([first])
    assert merkle_root([first, second]) == merkle_root([second, first])
    assert merkle_root([first, second]) != merkle_root([first])


@pytest.mark.parametrize("count", [1, 2, 3, 5, 7])
def test_merkle_inclusion_proofs_verify_for_odd_and_multi_level_trees(count):
    entries = [entry(stream=f"stream-{i}") for i in range(count)]
    root = merkle_root(entries)
    for item in entries:
        proof = merkle_inclusion_proof(
            entries, tenant_ref=item["tenant_ref"], stream_ref=item["stream_ref"]
        )
        assert verify_merkle_inclusion(item, proof, root)
    changed = dict(entries[0], checkpoint_sha256="9" * 64)
    proof = merkle_inclusion_proof(entries, tenant_ref="tenant-a", stream_ref="stream-0")
    assert not verify_merkle_inclusion(changed, proof, root)


def test_merkle_rejects_duplicate_entries_and_missing_proof_target():
    duplicate = entry()
    with pytest.raises(AntiRollbackError, match="duplicate"):
        canonical_entries([duplicate, duplicate])
    with pytest.raises(AntiRollbackError, match="not included"):
        merkle_inclusion_proof([duplicate], tenant_ref="tenant-a", stream_ref="missing")


def test_manifest_canonical_validation_and_signature_round_trip():
    private = Ed25519PrivateKey.from_private_bytes(b"\x11" * 32)

    class Signer:
        key_id = "arca-key-v1"
        def sign_digest(self, digest):
            return private.sign(digest)

    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    entries = [entry(), entry(stream="stream-b")]
    manifest = make_manifest(entries)
    signed = sign_manifest(manifest, Signer())
    verified = verify_signed_manifest(
        signed, trusted_keys={"arca-prod": {"arca-key-v1": public}}
    )
    assert verified == manifest
    assert signed["manifest_sha256"] == manifest_digest(manifest)
    assert verify_scope_matches_entries(manifest["scope"], entries)
    mutated = dict(signed)
    mutated["manifest_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="digest mismatch"):
        verify_signed_manifest(mutated, trusted_keys={"arca-prod": {"arca-key-v1": public}})


def test_manifest_rejects_wrong_epoch_predecessor_and_scope_count():
    with pytest.raises(AntiRollbackError, match="predecessor"):
        make_manifest([entry()], epoch=2, previous=None)
    manifest = make_manifest([entry()])
    bad = dict(manifest, entry_count=2)
    with pytest.raises(AntiRollbackError, match="scope count"):
        validate_manifest(bad)
    wrong_scope = {"scope_id": "wrong", "complete": True,
                   "tenant_streams": [{"tenant_ref": "tenant-b", "stream_ref": "stream-x"}]}
    with pytest.raises(AntiRollbackError, match="exactly match"):
        create_manifest(
            checkpoint_authority_id="arca-prod", authority_key_id="arca-key-v1",
            epoch=1, previous_manifest_sha256=None,
            created_at="2026-12-26T00:00:00Z", policy_id="policy-v1",
            scope=wrong_scope, entries=[entry()],
            witness_membership_digest="a" * 64, verifier_set_digest="b" * 64,
            software_protocol_versions={"anchor": "v1"},
        )


def test_verifier_high_water_is_monotonic_idempotent_and_detects_fork(tmp_path):
    store = SQLiteVerifierHighWater(tmp_path / "high-water.db")
    first = "1" * 64
    second = "2" * 64
    assert store.accept(epoch=1, manifest_sha256=first,
                        previous_manifest_sha256=None) == "accepted"
    assert store.accept(epoch=1, manifest_sha256=first,
                        previous_manifest_sha256=None) == "already_accepted"
    with pytest.raises(AntiRollbackConflictError, match="same epoch"):
        store.accept(epoch=1, manifest_sha256=second,
                     previous_manifest_sha256=None)
    with pytest.raises(AntiRollbackConflictError, match="monotonic"):
        store.accept(epoch=3, manifest_sha256=second,
                     previous_manifest_sha256=first)
    assert store.accept(epoch=2, manifest_sha256=second,
                        previous_manifest_sha256=first) == "accepted"
    assert store.get()["epoch"] == 2


def test_publication_store_is_idempotent_but_explicitly_not_durable(tmp_path):
    store = SQLitePublicationStore(tmp_path / "publications.db")
    args = {"manifest_sha256": "a" * 64, "epoch": 1,
            "payload": b"signed-manifest", "idempotency_key": "epoch-1"}
    first = store.publish(**args)
    retry = store.publish(**args)
    assert first["status"] == "stored"
    assert retry["status"] == "already_published"
    assert first["durable"] is False
    with pytest.raises(AntiRollbackConflictError):
        store.publish(**{**args, "payload": b"different"})


def test_recovery_classification_detects_rollback_and_uncheckpointed_progress():
    expected = entry(sequence=3, witness=3, peer=3)
    behind = entry(sequence=2, witness=2, peer=2)
    ahead = entry(sequence=4, witness=4, peer=4)
    result = classify_recovery(
        recovered_entries=[behind], external_entries=[expected],
        manifest_epoch=4, verifier_high_water={"epoch": 4, "manifest_sha256": "a" * 64},
    )
    assert result["classification"] == "rollback_detected"
    result = classify_recovery(
        recovered_entries=[ahead], external_entries=[expected],
        manifest_epoch=4, verifier_high_water={"epoch": 4, "manifest_sha256": "a" * 64},
    )
    assert result["classification"] == "uncheckpointed_progress"


def test_recovery_classification_preserves_equivocation_and_pending_states():
    expected = entry()
    fork = dict(expected, witness_record_sha256="9" * 64)
    result = classify_recovery(
        recovered_entries=[fork], external_entries=[expected],
        manifest_epoch=1, verifier_high_water=None,
    )
    assert result["classification"] == "checkpoint_equivocation"
    assert classify_recovery(
        recovered_entries=[expected], external_entries=[expected], manifest_epoch=1,
        manifest_sha256="9" * 64,
        verifier_high_water={"epoch": 1, "manifest_sha256": "8" * 64},
    )["classification"] == "checkpoint_equivocation"
    assert classify_recovery(
        recovered_entries=[], external_entries=[], manifest_epoch=1,
        verifier_high_water=None, authority_available=False,
    )["classification"] == "recovery_pending"
    assert classify_recovery(
        recovered_entries=[], external_entries=[], manifest_epoch=1,
        verifier_high_water=None, inclusion_proof_valid=False,
    )["classification"] == "external_durability_unproven"



def test_manifest_verifies_exact_entries_root_scope_and_count():
    entries = [entry(), entry(stream="stream-b")]
    item = make_manifest(entries)
    assert verify_manifest_entries(item, entries)
    changed = [dict(entries[0], checkpoint_sha256="9" * 64), entries[1]]
    assert not verify_manifest_entries(item, changed)
    assert not verify_manifest_entries(item, entries[:1])
    out_of_scope = [entries[0], entry(tenant="tenant-b", stream="outside")]
    assert not verify_manifest_entries(item, out_of_scope)


def test_recovery_detects_anchor_rollback_even_when_witness_sequence_matches():
    expected = entry(sequence=4, witness=3, peer=3)
    restored = dict(expected, anchor_sequence=3, checkpoint_sha256="9" * 64,
                    anchor_receipt_sha256="8" * 64)
    result = classify_recovery(
        recovered_entries=[restored], external_entries=[expected], manifest_epoch=2,
        verifier_high_water={"epoch": 2, "manifest_sha256": "a" * 64},
    )
    assert result["classification"] == "rollback_detected"


def test_recovery_detects_peer_observation_rollback():
    expected = entry(sequence=4, witness=3, peer=5)
    restored = dict(expected, peer_head_sequence=4, peer_head_sha256="8" * 64)
    result = classify_recovery(
        recovered_entries=[restored], external_entries=[expected], manifest_epoch=2,
        verifier_high_water={"epoch": 2, "manifest_sha256": "a" * 64},
    )
    assert result["classification"] == "rollback_detected"


def test_recovery_detects_observation_ledger_equivocation():
    expected = entry(sequence=4, witness=3, peer=3)
    restored = dict(expected, observation_ledger_sha256="9" * 64)
    result = classify_recovery(
        recovered_entries=[restored], external_entries=[expected], manifest_epoch=2,
        verifier_high_water={"epoch": 2, "manifest_sha256": "a" * 64},
    )
    assert result["classification"] == "checkpoint_equivocation"
