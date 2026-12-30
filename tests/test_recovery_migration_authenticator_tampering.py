from __future__ import annotations

from dataclasses import replace

import pytest

from aios_harness.migration import (
    prepare_recovery_migration_bundle,
    verify_prepared_recovery_migration_bundle,
)
from aios_harness.recovery import HMACSHA256RecordProtector


class _HMACSignerAdapter:
    def __init__(self, protector: HMACSHA256RecordProtector):
        self.protector = protector
        self.key_id = protector.key_id

    def sign(self, key_id: str, canonical_payload: bytes) -> bytes:
        assert key_id == self.key_id
        return self.protector.protect(canonical_payload)


def test_migration_bundle_verification_rejects_tampered_artifact_authenticator():
    signer = _HMACSignerAdapter(HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!",
        key_id="kms:migration:v1",
    ))
    bundle = prepare_recovery_migration_bundle(
        database_id="recovery-db:tamper-test",
        source_schema_version=1,
        target_schema_version=7,
        snapshot_digest=b"S" * 32,
        key_id=signer.key_id,
        signer=signer,
        payloads=(("record:tamper", "legacy_anchor", b"anchor-payload"),),
    )

    artifact = bundle.artifacts[0]
    tampered_artifact = replace(
        artifact,
        authenticator=b"X" * len(artifact.authenticator),
    )
    tampered_artifacts = (tampered_artifact,)
    # Re-sign the modified inventory so verification reaches the individual
    # artifact authenticator check rather than failing at manifest consistency.
    from aios_harness.migration import _canonical_migration_manifest

    tampered_manifest = _canonical_migration_manifest(
        database_id=bundle.database_id,
        migration_id=bundle.migration_id,
        source_schema_version=bundle.source_schema_version,
        target_schema_version=bundle.target_schema_version,
        snapshot_digest=bundle.snapshot_digest,
        key_id=bundle.key_id,
        artifacts=tampered_artifacts,
    )
    tampered_bundle = replace(
        bundle,
        artifacts=tampered_artifacts,
        manifest_payload=tampered_manifest,
        manifest_authenticator=signer.protector.protect(tampered_manifest),
    )

    with pytest.raises(
        ValueError,
        match="prepared migration artifact verification failed: record:tamper:legacy_anchor",
    ):
        verify_prepared_recovery_migration_bundle(
            tampered_bundle,
            signer.protector,
        )
