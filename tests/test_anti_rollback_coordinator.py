from __future__ import annotations

from hashlib import sha256
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kee.anchor_signer import Ed25519SeedSigner
from kee.anti_rollback import (
    AntiRollbackAuthenticationError,
    SQLitePublicationStore,
    SQLiteVerifierHighWater,
)
from kee.anti_rollback_coordinator import (
    AntiRollbackPublicationCoordinator,
    AntiRollbackPublicationPending,
    AntiRollbackPublicationRejected,
)


AUTHORITY_SEED = bytes(range(32))
AUTHORITY_PRIVATE = Ed25519PrivateKey.from_private_bytes(AUTHORITY_SEED)
AUTHORITY_PUBLIC = AUTHORITY_PRIVATE.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)


def entry(*, quorum_verified=True, conflicts=0):
    return {
        "tenant_ref": "tenant-a",
        "stream_ref": "audit-main",
        "anchor_sequence": 1,
        "witness_sequence": 1,
        "checkpoint_sha256": "a" * 64,
        "anchor_receipt_sha256": "b" * 64,
        "witness_record_sha256": "c" * 64,
        "peer_head_sequence": 1,
        "peer_head_sha256": "d" * 64,
        "quorum_verified": quorum_verified,
        "unresolved_conflict_count": conflicts,
        "conflict_set_sha256": None,
        "observation_generation": 0,
        "observation_ledger_sha256": None,
        "last_reconciliation_epoch": 0,
    }


def scope():
    return {
        "scope_id": "full-production-scope",
        "complete": True,
        "tenant_streams": [
            {"tenant_ref": "tenant-a", "stream_ref": "audit-main"}
        ],
    }


class FakePublicationStore:
    def __init__(self):
        self.items = {}

    def publish(self, *, manifest_sha256, epoch, payload, idempotency_key):
        existing = self.items.get(epoch)
        if existing is not None:
            assert existing == (manifest_sha256, payload, idempotency_key)
            status = "already_published"
        else:
            self.items[epoch] = (manifest_sha256, payload, idempotency_key)
            status = "stored"
        receipt_digest = sha256(payload + b":external-receipt").hexdigest()
        return {
            "status": status,
            "epoch": epoch,
            "manifest_sha256": manifest_sha256,
            "durable": True,
            "retention_confirmed": True,
            "publication_receipt_sha256": receipt_digest,
            "log_position": f"transparency-log:{epoch}",
            "payload": payload,
        }


class FailOnceHighWater:
    def __init__(self, delegate):
        self.delegate = delegate
        self.fail = True

    def get(self):
        return self.delegate.get()

    def accept(self, **kwargs):
        if self.fail:
            self.fail = False
            raise RuntimeError("simulated verifier store outage")
        return self.delegate.accept(**kwargs)


def make_coordinator(tmp_path, *, store=None, high_water=None, evidence=None):
    return AntiRollbackPublicationCoordinator(
        signer=Ed25519SeedSigner(
            key_id="arca-key-v1", private_key=AUTHORITY_SEED
        ),
        publication_store=store or FakePublicationStore(),
        verifier_high_water=high_water or SQLiteVerifierHighWater(
            tmp_path / "verifier-high-water.db"
        ),
        trusted_authority_keys={
            "arca-primary": {"arca-key-v1": AUTHORITY_PUBLIC}
        },
        evidence_verifier=evidence or (
            lambda *, signed_manifest, publication:
            publication["publication_receipt_sha256"]
            == sha256(publication["payload"] + b":external-receipt").hexdigest()
        ),
    )


def publish(coordinator, *, created_at="2026-12-26T00:00:00Z", entries=None):
    return coordinator.publish_snapshot(
        checkpoint_authority_id="arca-primary",
        epoch_policy_id="policy-v1",
        created_at=created_at,
        scope=scope(),
        entries=entries if entries is not None else [entry()],
        witness_membership_digest="e" * 64,
        verifier_set_digest="f" * 64,
        software_protocol_versions={
            "anchor": "v1",
            "witness": "v1",
            "anti_rollback": "v1",
        },
    )


def test_coordinator_publishes_only_after_external_proof_and_advances_epochs(tmp_path):
    store = FakePublicationStore()
    high_water = SQLiteVerifierHighWater(tmp_path / "high-water.db")
    coordinator = make_coordinator(tmp_path, store=store, high_water=high_water)

    first = publish(coordinator)
    assert first["status"] == "externally_checkpointed"
    assert first["epoch"] == 1
    assert first["durability_verified"] is True
    assert high_water.get()["manifest_sha256"] == first["manifest_sha256"]

    second = publish(coordinator, created_at="2026-12-26T00:01:00Z")
    assert second["epoch"] == 2
    assert high_water.get()["epoch"] == 2
    first_manifest = json.loads(store.items[1][1])["manifest"]
    second_manifest = json.loads(store.items[2][1])["manifest"]
    assert second_manifest["previous_manifest_sha256"] == first["manifest_sha256"]
    assert first_manifest["epoch"] == 1


def test_coordinator_retries_exact_publication_after_high_water_outage(tmp_path):
    store = FakePublicationStore()
    delegate = SQLiteVerifierHighWater(tmp_path / "high-water.db")
    high_water = FailOnceHighWater(delegate)
    coordinator = make_coordinator(tmp_path, store=store, high_water=high_water)

    with pytest.raises(AntiRollbackPublicationPending, match="high-water update failed"):
        publish(coordinator)
    assert delegate.get() is None
    assert len(store.items) == 1

    result = publish(coordinator)
    assert result["epoch"] == 1
    assert result["high_water_status"] == "accepted"
    assert len(store.items) == 1


def test_local_sqlite_publication_is_not_misreported_as_external_durability(tmp_path):
    store = SQLitePublicationStore(tmp_path / "local-publications.db")
    high_water = SQLiteVerifierHighWater(tmp_path / "high-water.db")
    coordinator = make_coordinator(tmp_path, store=store, high_water=high_water)

    with pytest.raises(AntiRollbackPublicationPending, match="durability is not confirmed"):
        publish(coordinator)
    assert high_water.get() is None


@pytest.mark.parametrize(
    "snapshot",
    [
        [entry(quorum_verified=False)],
        [entry(conflicts=1)],
    ],
)
def test_unverified_quorum_or_unresolved_conflicts_block_publication(tmp_path, snapshot):
    store = FakePublicationStore()
    coordinator = make_coordinator(tmp_path, store=store)

    with pytest.raises(AntiRollbackAuthenticationError):
        publish(coordinator, entries=snapshot)
    assert store.items == {}


def test_invalid_external_inclusion_evidence_never_advances_high_water(tmp_path):
    high_water = SQLiteVerifierHighWater(tmp_path / "high-water.db")
    coordinator = make_coordinator(
        tmp_path,
        high_water=high_water,
        evidence=lambda **_kwargs: False,
    )

    with pytest.raises(AntiRollbackPublicationRejected, match="evidence verification failed"):
        publish(coordinator)
    assert high_water.get() is None


def test_publication_provider_failure_keeps_high_water_unchanged(tmp_path):
    class BrokenStore:
        def publish(self, **_kwargs):
            raise OSError("storage unavailable")

    high_water = SQLiteVerifierHighWater(tmp_path / "high-water.db")
    coordinator = make_coordinator(
        tmp_path, store=BrokenStore(), high_water=high_water
    )
    with pytest.raises(AntiRollbackPublicationPending, match="provider failed"):
        publish(coordinator)
    assert high_water.get() is None


def test_publication_response_cannot_substitute_another_manifest(tmp_path):
    class WrongManifestStore(FakePublicationStore):
        def publish(self, **kwargs):
            result = super().publish(**kwargs)
            result["manifest_sha256"] = "0" * 64
            return result

    high_water = SQLiteVerifierHighWater(tmp_path / "high-water.db")
    coordinator = make_coordinator(
        tmp_path, store=WrongManifestStore(), high_water=high_water
    )
    with pytest.raises(AntiRollbackPublicationRejected, match="does not bind"):
        publish(coordinator)
    assert high_water.get() is None
