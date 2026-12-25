from __future__ import annotations

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kee.anchor_keys import ProducerKeyRecord
from kee.anchor_protocol import PROTOCOL, sign_checkpoint
from kee.anchor_store import AnchorAuthenticationError, SQLiteAnchorService
from kee.producer_registry import SQLiteProducerKeyRegistry


PRODUCER_SEED = bytes(range(32))
ANCHOR_SEED = bytes(reversed(range(32)))
PRODUCER_PUBLIC = Ed25519PrivateKey.from_private_bytes(PRODUCER_SEED).public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)


def envelope():
    return {
        "protocol": PROTOCOL,
        "tenant_id": "tenant-a",
        "stream_id": "audit-main",
        "sequence": 1,
        "previous_checkpoint_sha256": None,
        "local_head_sha256": "a" * 64,
        "event_count": 1,
        "digest_version": 1,
        "schema_version": 1,
        "created_at": "2026-12-26T00:00:00Z",
        "producer_id": "kee-host",
        "key_id": "producer-key-1",
        "signature_algorithm": "Ed25519",
    }


def test_anchor_service_uses_durable_registry_and_fails_closed_after_revocation(tmp_path):
    registry_path = tmp_path / "producer-registry.db"
    anchor_path = tmp_path / "remote-anchor.db"
    registry = SQLiteProducerKeyRegistry(registry_path)
    registry.register(ProducerKeyRecord(
        tenant_id="tenant-a",
        producer_id="kee-host",
        key_id="producer-key-1",
        public_key=PRODUCER_PUBLIC,
        not_before="2026-01-01T00:00:00Z",
    ))
    current_time = ["2026-12-26T00:00:01Z"]
    anchor = SQLiteAnchorService(
        anchor_path,
        producer_keys=registry,
        anchor_key_id="anchor-key-1",
        anchor_private_key=ANCHOR_SEED,
        clock=lambda: current_time[0],
    )
    checkpoint = envelope()
    accepted = anchor.submit_checkpoint(checkpoint, sign_checkpoint(checkpoint, PRODUCER_SEED))
    assert accepted["status"] == "anchored"

    registry.revoke(
        tenant_id="tenant-a",
        producer_id="kee-host",
        key_id="producer-key-1",
        revoked_at="2026-12-26T00:00:02Z",
    )
    current_time[0] = "2026-12-26T00:00:03Z"
    next_checkpoint = dict(checkpoint)
    next_checkpoint.update(
        sequence=2,
        previous_checkpoint_sha256=accepted["receipt"]["checkpoint_sha256"],
        local_head_sha256="b" * 64,
        created_at="2026-12-26T00:00:03Z",
    )
    with pytest.raises(AnchorAuthenticationError, match="not authorized"):
        anchor.submit_checkpoint(
            next_checkpoint, sign_checkpoint(next_checkpoint, PRODUCER_SEED)
        )


def test_anchor_service_does_not_fallback_to_global_mapping_when_resolver_fails(tmp_path):
    class UnavailableResolver:
        def resolve(self, **kwargs):
            raise RuntimeError("registry unavailable")

    anchor = SQLiteAnchorService(
        tmp_path / "anchor.db",
        producer_keys=UnavailableResolver(),
        anchor_key_id="anchor-key-1",
        anchor_private_key=ANCHOR_SEED,
        clock=lambda: "2026-12-26T00:00:01Z",
    )
    checkpoint = envelope()
    with pytest.raises(RuntimeError, match="registry unavailable"):
        anchor.submit_checkpoint(checkpoint, sign_checkpoint(checkpoint, PRODUCER_SEED))
