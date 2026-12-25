from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from kee.anchor_protocol import PROTOCOL, sign_checkpoint
from kee.anchor_store import SQLiteAnchorService
from kee.witness_store import Ed25519WitnessSigner, SQLiteWitnessStore
from kee.witness_quorum import (
    WitnessAuthenticationError, WitnessQuorumConflictError, WitnessQuorumError,
    WitnessQuorumPolicy, verify_witness_quorum,
)

PRODUCER_SEED = b"p" * 32
ANCHOR_SEED = b"a" * 32
WITNESS_SEEDS = {"witness-a": b"A" * 32, "witness-b": b"B" * 32, "witness-c": b"C" * 32}


def public(seed):
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )


def checkpoint():
    return {
        "protocol": PROTOCOL, "tenant_id": "tenant-a", "stream_id": "stream-a",
        "sequence": 1, "previous_checkpoint_sha256": None,
        "local_head_sha256": "a" * 64, "event_count": 1, "digest_version": 1,
        "schema_version": 1, "created_at": "2026-12-26T10:00:00Z",
        "producer_id": "kee-host", "key_id": "producer-key",
        "signature_algorithm": "Ed25519",
    }


def make_evidence(tmp_path, witness_id, seed, receipt, envelope):
    anchor_signature = receipt["signature_hex"]
    store = SQLiteWitnessStore(
        tmp_path / f"{witness_id}.db", witness_id=witness_id,
        signer=Ed25519WitnessSigner(key_id=f"{witness_id}-key", private_key=seed),
        clock=lambda: "2026-12-26T10:00:02Z",
    )
    result = store.submit_receipt(
        envelope=envelope, receipt=receipt["receipt"],
        anchor_signature=bytes.fromhex(anchor_signature), anchor_public_key=public(ANCHOR_SEED),
    )
    return {"record": result["record"], "signature_hex": result["signature_hex"]}


def anchored_receipt(tmp_path):
    anchor = SQLiteAnchorService(
        tmp_path / "anchor.db", producer_keys={"producer-key": public(PRODUCER_SEED)},
        anchor_key_id="anchor-key", anchor_private_key=ANCHOR_SEED,
        clock=lambda: "2026-12-26T10:00:01Z",
    )
    item = checkpoint()
    result = anchor.submit_checkpoint(item, sign_checkpoint(item, PRODUCER_SEED))
    return item, result


def policy(threshold=2):
    return WitnessQuorumPolicy(
        policy_id="policy-2026-01", threshold=threshold,
        trusted_keys={
            witness_id: {f"{witness_id}-key": public(seed)}
            for witness_id, seed in WITNESS_SEEDS.items()
        },
    )


def test_two_of_three_verified_acknowledgements_produce_deterministic_quorum(tmp_path):
    item, receipt = anchored_receipt(tmp_path)
    evidence = [
        make_evidence(tmp_path, witness_id, WITNESS_SEEDS[witness_id], receipt, item)
        for witness_id in ("witness-b", "witness-a")
    ]
    first = verify_witness_quorum(
        evidence, policy=policy(), tenant_id="tenant-a", stream_id="stream-a",
        sequence=1, anchor_receipt_sha256=evidence[0]["record"]["anchor_receipt_sha256"],
    )
    second = verify_witness_quorum(
        list(reversed(evidence)), policy=policy(), tenant_id="tenant-a", stream_id="stream-a",
        sequence=1, anchor_receipt_sha256=evidence[0]["record"]["anchor_receipt_sha256"],
    )
    assert first == second
    assert first["witness_count"] == 2
    assert first["threshold"] == 2


def test_duplicate_witness_identity_does_not_increase_quorum(tmp_path):
    item, receipt = anchored_receipt(tmp_path)
    evidence = make_evidence(tmp_path, "witness-a", WITNESS_SEEDS["witness-a"], receipt, item)
    with pytest.raises(WitnessQuorumError, match="duplicate witness identity"):
        verify_witness_quorum(
            [evidence, evidence], policy=policy(), tenant_id="tenant-a",
            stream_id="stream-a", sequence=1,
            anchor_receipt_sha256=evidence["record"]["anchor_receipt_sha256"],
        )


def test_untrusted_identity_and_key_version_are_rejected(tmp_path):
    item, receipt = anchored_receipt(tmp_path)
    evidence = make_evidence(tmp_path, "witness-a", WITNESS_SEEDS["witness-a"], receipt, item)
    altered = {**evidence, "record": {**evidence["record"], "witness_id": "untrusted"}}
    with pytest.raises(WitnessAuthenticationError, match="not trusted"):
        verify_witness_quorum(
            [altered], policy=policy(threshold=1), tenant_id="tenant-a",
            stream_id="stream-a", sequence=1,
            anchor_receipt_sha256=evidence["record"]["anchor_receipt_sha256"],
        )


def test_wrong_tenant_or_receipt_binding_is_rejected(tmp_path):
    item, receipt = anchored_receipt(tmp_path)
    evidence = make_evidence(tmp_path, "witness-a", WITNESS_SEEDS["witness-a"], receipt, item)
    with pytest.raises(WitnessQuorumError, match="scope or receipt binding"):
        verify_witness_quorum(
            [evidence], policy=policy(threshold=1), tenant_id="tenant-b",
            stream_id="stream-a", sequence=1,
            anchor_receipt_sha256=evidence["record"]["anchor_receipt_sha256"],
        )


def test_quorum_not_reached_fails_closed(tmp_path):
    item, receipt = anchored_receipt(tmp_path)
    evidence = make_evidence(tmp_path, "witness-a", WITNESS_SEEDS["witness-a"], receipt, item)
    with pytest.raises(WitnessQuorumError, match="quorum not reached"):
        verify_witness_quorum(
            [evidence], policy=policy(), tenant_id="tenant-a", stream_id="stream-a",
            sequence=1, anchor_receipt_sha256=evidence["record"]["anchor_receipt_sha256"],
        )


def test_policy_rejects_same_public_key_for_multiple_witnesses():
    key = public(WITNESS_SEEDS["witness-a"])
    with pytest.raises(ValueError, match="cannot count as multiple"):
        WitnessQuorumPolicy(
            policy_id="bad", threshold=2,
            trusted_keys={"witness-a": {"a": key}, "witness-b": {"b": key}},
        )


def test_conflicting_receipt_digest_is_security_conflict(tmp_path):
    item, receipt = anchored_receipt(tmp_path)
    first = make_evidence(tmp_path, "witness-a", WITNESS_SEEDS["witness-a"], receipt, item)
    # Build a second valid witness record for the same position but a different
    # anchor receipt digest using an isolated anchor with a forked checkpoint.
    fork = {**item, "local_head_sha256": "b" * 64}
    fork_anchor = SQLiteAnchorService(
        tmp_path / "fork-anchor.db", producer_keys={"producer-key": public(PRODUCER_SEED)},
        anchor_key_id="anchor-key", anchor_private_key=ANCHOR_SEED,
        clock=lambda: "2026-12-26T10:00:03Z",
    )
    fork_result = fork_anchor.submit_checkpoint(fork, sign_checkpoint(fork, PRODUCER_SEED))
    second = make_evidence(tmp_path, "witness-b", WITNESS_SEEDS["witness-b"], fork_result, fork)
    # Both are individually valid, but the caller's expected digest binds the
    # batch. A conflicting acknowledgement cannot be counted toward quorum.
    with pytest.raises(WitnessQuorumConflictError, match="disagree on anchor receipt"):
        verify_witness_quorum(
            [first, second], policy=policy(), tenant_id="tenant-a",
            stream_id="stream-a", sequence=1,
            anchor_receipt_sha256=first["record"]["anchor_receipt_sha256"],
        )
