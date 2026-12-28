from __future__ import annotations

from dataclasses import FrozenInstanceError, replace

import json

import pytest

from aios_harness.recovery import HMACSHA256RecordProtector
from aios_harness.migration import (
    prepare_recovery_migration_bundle,
    verify_prepared_recovery_migration_bundle,
)


class _HMACSignerAdapter:
    def __init__(self, protector):
        self.protector = protector
        self.key_id = protector.key_id

    def sign(self, key_id: str, canonical_payload: bytes) -> bytes:
        assert key_id == self.key_id
        return self.protector.protect(canonical_payload)


def test_migration_bundle_signs_each_artifact_with_database_schema_and_snapshot_binding():
    protector = HMACSHA256RecordProtector(b"migration-key-material-32-bytes!!", key_id="kms:migration:v1")
    signer = _HMACSignerAdapter(protector)
    verifier = HMACSHA256RecordProtector(b"migration-key-material-32-bytes!!", key_id="kms:migration:v1")
    snapshot = bytes.fromhex("11" * 32)
    bundle = prepare_recovery_migration_bundle(
        database_id="recovery-db:production-a",
        source_schema_version=1,
        target_schema_version=7,
        snapshot_digest=snapshot,
        key_id=signer.key_id,
        signer=signer,
        payloads=(
            ("record:a", "legacy_anchor", b"anchor-payload-a"),
            ("record:a", "event_chain_head", b"chain-head-payload-a"),
            ("record:b", "legacy_anchor", b"anchor-payload-b"),
        ),
    )

    assert bundle.database_id == "recovery-db:production-a"
    assert bundle.source_schema_version == 1
    assert bundle.target_schema_version == 7
    assert bundle.snapshot_digest == snapshot
    assert len(bundle.migration_id) == 64
    assert tuple((item.record_id, item.purpose) for item in bundle.artifacts) == (
        ("record:a", "legacy_anchor"),
        ("record:a", "event_chain_head"),
        ("record:b", "legacy_anchor"),
    )
    assert all(verifier.verify(item.canonical_payload, item.authenticator) for item in bundle.artifacts)
    assert all(snapshot.hex().encode() in item.canonical_payload for item in bundle.artifacts)
    with pytest.raises(FrozenInstanceError):
        bundle.target_schema_version = 8


def test_migration_bundle_changes_identity_when_database_or_snapshot_changes():
    signer = _HMACSignerAdapter(HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    ))

    def prepare(database_id: str, snapshot: bytes):
        return prepare_recovery_migration_bundle(
            database_id=database_id, source_schema_version=1, target_schema_version=7,
            snapshot_digest=snapshot, key_id=signer.key_id, signer=signer,
            payloads=(("record:a", "legacy_anchor", b"anchor"),),
        )

    first = prepare("database-a", b"A" * 32)
    same = prepare("database-a", b"A" * 32)
    other_database = prepare("database-b", b"A" * 32)
    other_snapshot = prepare("database-a", b"B" * 32)

    assert first.migration_id == same.migration_id
    assert first.migration_id != other_database.migration_id
    assert first.migration_id != other_snapshot.migration_id
    assert first.artifacts[0].canonical_payload == same.artifacts[0].canonical_payload


def test_migration_bundle_signing_failure_returns_no_partial_bundle():
    class FailingSigner:
        key_id = "kms:migration:v1"

        def __init__(self):
            self.calls = 0

        def sign(self, key_id: str, canonical_payload: bytes) -> bytes:
            self.calls += 1
            if self.calls == 2:
                raise RuntimeError("KMS unavailable")
            return b"signature"

    signer = FailingSigner()
    with pytest.raises(RuntimeError, match="KMS unavailable"):
        prepare_recovery_migration_bundle(
            database_id="recovery-db:test", source_schema_version=1, target_schema_version=7,
            snapshot_digest=b"S" * 32, key_id=signer.key_id, signer=signer,
            payloads=(
                ("record:a", "legacy_anchor", b"anchor-a"),
                ("record:b", "legacy_anchor", b"anchor-b"),
            ),
        )
    assert signer.calls == 2


def test_migration_bundle_verification_requires_exact_local_key_identity():
    signer = _HMACSignerAdapter(HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    ))
    bundle = prepare_recovery_migration_bundle(
        database_id="recovery-db:test", source_schema_version=1, target_schema_version=7,
        snapshot_digest=b"S" * 32, key_id=signer.key_id, signer=signer,
        payloads=(("record:a", "legacy_anchor", b"anchor"),),
    )
    wrong = HMACSHA256RecordProtector(b"different-migration-key-material!", key_id="kms:migration:v2")
    with pytest.raises(ValueError, match="key identity"):
        verify_prepared_recovery_migration_bundle(bundle, wrong)
    verify_prepared_recovery_migration_bundle(bundle, signer.protector)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"database_id": "", "source_schema_version": 1, "target_schema_version": 7, "snapshot_digest": b"S" * 32, "key_id": "kms:v1", "payloads": (("r", "p", b"x"),)},
        {"database_id": "db", "source_schema_version": 7, "target_schema_version": 7, "snapshot_digest": b"S" * 32, "key_id": "kms:v1", "payloads": (("r", "p", b"x"),)},
        {"database_id": "db", "source_schema_version": 1, "target_schema_version": 7, "snapshot_digest": b"short", "key_id": "kms:v1", "payloads": (("r", "p", b"x"),)},
        {"database_id": "db", "source_schema_version": 1, "target_schema_version": 7, "snapshot_digest": b"S" * 32, "key_id": "kms:v1", "payloads": (("r", "p", b"x"), ("r", "p", b"y"))},
    ],
)
def test_migration_bundle_rejects_invalid_or_duplicate_inputs(kwargs):
    class Signer:
        def sign(self, key_id: str, canonical_payload: bytes) -> bytes:
            return b"signature"

    with pytest.raises(ValueError):
        prepare_recovery_migration_bundle(signer=Signer(), **kwargs)


def test_migration_bundle_verification_rejects_tampered_artifact_payload():
    signer = _HMACSignerAdapter(HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    ))
    bundle = prepare_recovery_migration_bundle(
        database_id="recovery-db:test", source_schema_version=1, target_schema_version=7,
        snapshot_digest=b"S" * 32, key_id=signer.key_id, signer=signer,
        payloads=(("record:a", "legacy_anchor", b"anchor"),),
    )
    artifact = bundle.artifacts[0]
    domain = b"AIOS-H010-D3-MIGRATION-ARTIFACT-v1\\0"
    envelope = json.loads(artifact.canonical_payload[len(domain):].decode("utf-8"))
    envelope["payload_hex"] = b"tampered".hex()
    tampered_payload = domain + json.dumps(
        envelope, ensure_ascii=False, sort_keys=True,
        separators=(",", ":"), allow_nan=False,
    ).encode("utf-8")
    tampered = replace(artifact, canonical_payload=tampered_payload)
    bad_bundle = replace(bundle, artifacts=(tampered,))

    with pytest.raises(ValueError, match="verification failed"):
        verify_prepared_recovery_migration_bundle(bad_bundle, signer.protector)


def test_migration_bundle_verification_rejects_detached_artifact_identity():
    signer = _HMACSignerAdapter(HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    ))
    bundle = prepare_recovery_migration_bundle(
        database_id="recovery-db:test", source_schema_version=1, target_schema_version=7,
        snapshot_digest=b"S" * 32, key_id=signer.key_id, signer=signer,
        payloads=(("record:a", "legacy_anchor", b"anchor"),),
    )
    detached = replace(bundle.artifacts[0], record_id="record:other")
    with pytest.raises(ValueError, match="metadata does not match"):
        verify_prepared_recovery_migration_bundle(
            replace(bundle, artifacts=(detached,)), signer.protector,
        )

    with pytest.raises(ValueError, match="migration_id does not match"):
        replace(bundle, snapshot_digest=b"T" * 32)



def test_migration_bundle_verification_rejects_removed_artifact_from_signed_inventory():
    signer = _HMACSignerAdapter(HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    ))
    bundle = prepare_recovery_migration_bundle(
        database_id="recovery-db:test", source_schema_version=1, target_schema_version=7,
        snapshot_digest=b"S" * 32, key_id=signer.key_id, signer=signer,
        payloads=(
            ("record:a", "legacy_anchor", b"anchor-a"),
            ("record:b", "legacy_anchor", b"anchor-b"),
        ),
    )
    truncated = replace(bundle, artifacts=bundle.artifacts[:1])
    with pytest.raises(ValueError, match="inventory"):
        verify_prepared_recovery_migration_bundle(truncated, signer.protector)


def test_migration_bundle_verification_rejects_manifest_authenticator_tampering():
    signer = _HMACSignerAdapter(HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    ))
    bundle = prepare_recovery_migration_bundle(
        database_id="recovery-db:test", source_schema_version=1, target_schema_version=7,
        snapshot_digest=b"S" * 32, key_id=signer.key_id, signer=signer,
        payloads=(("record:a", "legacy_anchor", b"anchor"),),
    )
    tampered = replace(bundle, manifest_authenticator=b"X" * len(bundle.manifest_authenticator))
    with pytest.raises(ValueError, match="manifest verification failed"):
        verify_prepared_recovery_migration_bundle(tampered, signer.protector)
