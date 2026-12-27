from __future__ import annotations

from copy import deepcopy

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kee.anchor_protocol import canonical_json
from kee.snapshot_witness_sync import (
    MAX_SYNC_MESSAGE_BYTES,
    SnapshotWitnessSyncError,
    _message_digest,
    create_sync_message,
    verify_sync_message,
)

NOW = "2026-12-27T00:00:00Z"
CLUSTER = "cluster-prod"
SCOPE = "deployment-a"
RECIPIENT = "node-b"


class NodeSigner:
    def __init__(self, node_id: str, private_key: Ed25519PrivateKey):
        self.node_id = node_id
        self.private_key = private_key

    def sign_digest(self, digest: bytes) -> bytes:
        return self.private_key.sign(digest)


def make_trust():
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return NodeSigner("node-a", private), {"node-a": public}


def request(signer):
    return create_sync_message(
        message_type="sync_request",
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        recipient_node_id=RECIPIENT,
        signer=signer,
        issued_at=NOW,
        payload={"known_generation": 4, "known_certificate_sha256": "a" * 64},
    )


def verify(message, trusted):
    return verify_sync_message(
        message,
        trusted_node_keys=trusted,
        expected_cluster_id=CLUSTER,
        expected_scope_id=SCOPE,
        expected_recipient_node_id=RECIPIENT,
    )


def test_signed_sync_request_round_trips_with_node_identity_and_scope_binding():
    signer, trusted = make_trust()
    message = request(signer)

    statement = verify(message, trusted)

    assert statement["protocol"] == "kee.m052.f7e.d.snapshot-witness-sync.v1"
    assert statement["message_type"] == "sync_request"
    assert statement["sender_node_id"] == "node-a"
    assert statement["recipient_node_id"] == RECIPIENT
    assert statement["scope_id"] == SCOPE
    assert statement["payload"]["known_generation"] == 4


def test_signed_sync_response_requires_request_correlation_and_exact_range():
    signer, trusted = make_trust()
    message = create_sync_message(
        message_type="sync_response",
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        recipient_node_id=RECIPIENT,
        signer=signer,
        issued_at=NOW,
        request_id="request-123",
        payload={
            "from_generation": 2,
            "to_generation": 4,
            "certificates": [{"generation": 3}, {"generation": 4}],
        },
    )

    statement = verify(message, trusted)

    assert statement["request_id"] == "request-123"
    assert len(statement["payload"]["certificates"]) == 2


@pytest.mark.parametrize(
    ("expected", "value", "message"),
    [
        ("cluster", "other-cluster", "cluster mismatch"),
        ("scope", "other-scope", "scope mismatch"),
        ("recipient", "node-c", "recipient mismatch"),
    ],
)
def test_sync_message_rejects_wrong_cluster_scope_or_recipient(expected, value, message):
    signer, trusted = make_trust()
    signed = request(signer)
    kwargs = {
        "expected_cluster_id": CLUSTER,
        "expected_scope_id": SCOPE,
        "expected_recipient_node_id": RECIPIENT,
    }
    kwargs[{
        "cluster": "expected_cluster_id",
        "scope": "expected_scope_id",
        "recipient": "expected_recipient_node_id",
    }[expected]] = value

    with pytest.raises(SnapshotWitnessSyncError, match=message):
        verify_sync_message(signed, trusted_node_keys=trusted, **kwargs)


def test_sync_message_rejects_unknown_sender_and_duplicate_node_keys():
    signer, trusted = make_trust()
    signed = request(signer)
    unknown_node_key = Ed25519PrivateKey.generate().public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    with pytest.raises(SnapshotWitnessSyncError, match="sender is not trusted"):
        verify(signed, {"node-x": unknown_node_key})

    duplicate = dict(trusted)
    duplicate["node-c"] = next(iter(trusted.values()))
    with pytest.raises(SnapshotWitnessSyncError, match="one public key"):
        verify(signed, duplicate)


def test_sync_message_rejects_payload_or_signature_tampering():
    signer, trusted = make_trust()
    signed = request(signer)
    altered = deepcopy(signed)
    altered["statement"]["payload"]["known_generation"] = 5

    with pytest.raises(SnapshotWitnessSyncError, match="signature verification failed"):
        verify(altered, trusted)

    altered_signature = deepcopy(signed)
    altered_signature["signature_hex"] = "0" * 128
    with pytest.raises(SnapshotWitnessSyncError, match="signature verification failed"):
        verify(altered_signature, trusted)


def test_sync_request_rejects_inconsistent_generation_and_hash():
    signer, _ = make_trust()
    with pytest.raises(SnapshotWitnessSyncError, match="generation and certificate hash disagree"):
        create_sync_message(
            message_type="sync_request",
            cluster_id=CLUSTER,
            scope_id=SCOPE,
            recipient_node_id=RECIPIENT,
            signer=signer,
            issued_at=NOW,
            payload={"known_generation": 0, "known_certificate_sha256": "a" * 64},
        )


def test_sync_response_rejects_gap_or_missing_request_correlation():
    signer, _ = make_trust()
    args = {
        "message_type": "sync_response",
        "cluster_id": CLUSTER,
        "scope_id": SCOPE,
        "recipient_node_id": RECIPIENT,
        "signer": signer,
        "issued_at": NOW,
        "payload": {
            "from_generation": 1,
            "to_generation": 3,
            "certificates": [{"generation": 2}],
        },
    }
    with pytest.raises(SnapshotWitnessSyncError, match="range does not match"):
        create_sync_message(**args)

    args["payload"]["certificates"] = [{"generation": 2}, {"generation": 3}]
    with pytest.raises(SnapshotWitnessSyncError, match="requires request_id"):
        create_sync_message(**args)


def test_sync_message_rejects_malformed_identity_and_timestamp():
    signer, _ = make_trust()
    with pytest.raises(SnapshotWitnessSyncError, match="issued_at must be UTC"):
        create_sync_message(
            message_type="sync_request",
            cluster_id=CLUSTER,
            scope_id=SCOPE,
            recipient_node_id=RECIPIENT,
            signer=signer,
            issued_at="2026-12-27T00:00:00+08:00",
            payload={"known_generation": 0, "known_certificate_sha256": None},
        )



def test_sync_message_size_limit_includes_complete_signed_envelope():
    signer, trusted = make_trust()
    statement = {
        "protocol": "kee.m052.f7e.d.snapshot-witness-sync.v1",
        "message_id": "12345678-1234-4234-8234-123456789abc",
        "message_type": "sync_response",
        "cluster_id": CLUSTER,
        "scope_id": SCOPE,
        "sender_node_id": "node-a",
        "recipient_node_id": RECIPIENT,
        "request_id": "request-123",
        "issued_at": NOW,
        "payload": {
            "from_generation": 0,
            "to_generation": 1,
            "certificates": [{"generation": 1, "blob": ""}],
        },
    }
    # Keep the signed statement just below the cap while making the complete
    # JSON envelope exceed it once the fixed-size signature is included.
    base_size = len(canonical_json(statement))
    blob_size = MAX_SYNC_MESSAGE_BYTES - base_size - 1
    statement["payload"]["certificates"][0]["blob"] = "x" * blob_size
    assert len(canonical_json(statement)) == MAX_SYNC_MESSAGE_BYTES - 1

    signature_hex = signer.sign_digest(_message_digest(statement)).hex()
    signed = {"statement": statement, "signature_hex": signature_hex}
    assert len(canonical_json(signed)) > MAX_SYNC_MESSAGE_BYTES

    with pytest.raises(SnapshotWitnessSyncError, match="maximum encoded size"):
        verify(signed, trusted)

    with pytest.raises(SnapshotWitnessSyncError, match="maximum encoded size"):
        create_sync_message(
            message_type="sync_response",
            cluster_id=CLUSTER,
            scope_id=SCOPE,
            recipient_node_id=RECIPIENT,
            signer=signer,
            issued_at=NOW,
            request_id="request-123",
            payload=statement["payload"],
        )



def test_sync_response_normalizes_tuple_certificates_to_json_list():
    signer, trusted = make_trust()
    message = create_sync_message(
        message_type="sync_response",
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        recipient_node_id=RECIPIENT,
        signer=signer,
        issued_at=NOW,
        request_id="request-tuple",
        payload={
            "from_generation": 0,
            "to_generation": 1,
            "certificates": ({"generation": 1},),
        },
    )

    assert isinstance(message["statement"]["payload"]["certificates"], list)
    verified = verify(message, trusted)
    assert verified["payload"]["certificates"] == [{"generation": 1}]
