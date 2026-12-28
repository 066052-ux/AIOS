"""Prepare authenticated artifacts for a future atomic recovery-schema migration.

This module deliberately does not open SQLite or run migrations. Callers must
capture and validate a migration snapshot, prepare this bundle outside every
SQLite transaction, then re-read/CAS the snapshot and verify locally before
committing schema and data changes.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass

from .authentication import (
    LocalPreparedCallVerifier,
    RemotePreparedCallSigner,
)


_MIGRATION_ARTIFACT_DOMAIN = b"AIOS-H010-D3-MIGRATION-ARTIFACT-v1\\0"
_MIGRATION_ID_DOMAIN = b"AIOS-H010-D3-MIGRATION-ID-v1\\0"


def _migration_identity(
    database_id: str,
    source_schema_version: int,
    target_schema_version: int,
    snapshot_digest: bytes,
) -> str:
    material = json.dumps({
        "database_id": database_id,
        "snapshot_digest": snapshot_digest.hex(),
        "source_schema_version": source_schema_version,
        "target_schema_version": target_schema_version,
    }, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(_MIGRATION_ID_DOMAIN + material).hexdigest()


@dataclass(frozen=True, slots=True)
class PreparedRecoveryMigrationArtifact:
    record_id: str
    purpose: str
    key_id: str
    canonical_payload: bytes
    authenticator: bytes

    def __post_init__(self) -> None:
        for name in ("record_id", "purpose", "key_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"migration artifact {name} must be non-empty")
        if not isinstance(self.canonical_payload, bytes) or not self.canonical_payload:
            raise ValueError("migration artifact canonical_payload must be non-empty bytes")
        if not isinstance(self.authenticator, bytes) or not self.authenticator:
            raise ValueError("migration artifact authenticator must be non-empty bytes")


@dataclass(frozen=True, slots=True)
class PreparedRecoveryMigrationBundle:
    database_id: str
    migration_id: str
    source_schema_version: int
    target_schema_version: int
    snapshot_digest: bytes
    key_id: str
    artifacts: tuple[PreparedRecoveryMigrationArtifact, ...]
    manifest_payload: bytes
    manifest_authenticator: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.database_id, str) or not self.database_id.strip():
            raise ValueError("migration database_id must be non-empty")
        if not isinstance(self.migration_id, str) or len(self.migration_id) != 64:
            raise ValueError("migration_id must be a SHA-256 hex digest")
        try:
            bytes.fromhex(self.migration_id)
        except ValueError as exc:
            raise ValueError("migration_id must be a SHA-256 hex digest") from exc
        for name, value in (
            ("source_schema_version", self.source_schema_version),
            ("target_schema_version", self.target_schema_version),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        if self.target_schema_version <= self.source_schema_version:
            raise ValueError("target schema version must exceed source schema version")
        if not isinstance(self.snapshot_digest, bytes) or len(self.snapshot_digest) != 32:
            raise ValueError("snapshot_digest must be exactly 32 bytes")
        if self.migration_id != _migration_identity(
            self.database_id, self.source_schema_version,
            self.target_schema_version, self.snapshot_digest,
        ):
            raise ValueError("migration_id does not match database/schema/snapshot identity")
        if not isinstance(self.key_id, str) or not self.key_id.strip():
            raise ValueError("migration key_id must be non-empty")
        if not isinstance(self.artifacts, tuple) or not self.artifacts:
            raise ValueError("migration artifacts must be a non-empty tuple")
        if not isinstance(self.manifest_payload, bytes) or not self.manifest_payload:
            raise ValueError("migration manifest_payload must be non-empty bytes")
        if not isinstance(self.manifest_authenticator, bytes) or not self.manifest_authenticator:
            raise ValueError("migration manifest_authenticator must be non-empty bytes")
        identities: set[tuple[str, str]] = set()
        for artifact in self.artifacts:
            if not isinstance(artifact, PreparedRecoveryMigrationArtifact):
                raise ValueError("migration artifacts have an invalid type")
            if artifact.key_id != self.key_id:
                raise ValueError("all migration artifacts must use the bundle key_id")
            identity = (artifact.record_id, artifact.purpose)
            if identity in identities:
                raise ValueError("migration artifact (record_id, purpose) pairs must be unique")
            identities.add(identity)


def _canonical_migration_artifact(
    *,
    database_id: str,
    migration_id: str,
    source_schema_version: int,
    target_schema_version: int,
    snapshot_digest: bytes,
    record_id: str,
    purpose: str,
    key_id: str,
    payload: bytes,
) -> bytes:
    envelope = {
        "database_id": database_id,
        "key_id": key_id,
        "migration_id": migration_id,
        "payload_hex": payload.hex(),
        "protocol_version": 1,
        "purpose": purpose,
        "record_id": record_id,
        "snapshot_digest": snapshot_digest.hex(),
        "source_schema_version": source_schema_version,
        "target_schema_version": target_schema_version,
    }
    encoded = json.dumps(
        envelope, ensure_ascii=False, sort_keys=True,
        separators=(",", ":"), allow_nan=False,
    ).encode("utf-8")
    return _MIGRATION_ARTIFACT_DOMAIN + encoded



def _canonical_migration_manifest(
    *,
    database_id: str,
    migration_id: str,
    source_schema_version: int,
    target_schema_version: int,
    snapshot_digest: bytes,
    key_id: str,
    artifacts: tuple[PreparedRecoveryMigrationArtifact, ...],
) -> bytes:
    """Bind the complete artifact inventory, including each signed artifact."""
    inventory = sorted(
        (
            {
                "authenticator_sha256": hashlib.sha256(item.authenticator).hexdigest(),
                "canonical_payload_sha256": hashlib.sha256(item.canonical_payload).hexdigest(),
                "key_id": item.key_id,
                "purpose": item.purpose,
                "record_id": item.record_id,
            }
            for item in artifacts
        ),
        key=lambda item: (item["record_id"], item["purpose"]),
    )
    envelope = {
        "artifacts": inventory,
        "database_id": database_id,
        "key_id": key_id,
        "migration_id": migration_id,
        "protocol_version": 1,
        "snapshot_digest": snapshot_digest.hex(),
        "source_schema_version": source_schema_version,
        "target_schema_version": target_schema_version,
    }
    return b"AIOS-H010-D3-MIGRATION-MANIFEST-v1\\0" + json.dumps(
        envelope, ensure_ascii=False, sort_keys=True,
        separators=(",", ":"), allow_nan=False,
    ).encode("utf-8")


def prepare_recovery_migration_bundle(
    *,
    database_id: str,
    source_schema_version: int,
    target_schema_version: int,
    snapshot_digest: bytes,
    key_id: str,
    signer: RemotePreparedCallSigner,
    payloads: tuple[tuple[str, str, bytes], ...],
) -> PreparedRecoveryMigrationBundle:
    """Sign all migration artifacts outside SQLite transaction control.

    Each payload tuple is (record_id, purpose, canonical_migration_payload).
    The generated signed envelope binds every artifact to the same database,
    schema transition, migration ID, and complete snapshot digest.
    """
    if not isinstance(database_id, str) or not database_id.strip():
        raise ValueError("migration database_id must be non-empty")
    if isinstance(source_schema_version, bool) or not isinstance(source_schema_version, int) or source_schema_version < 0:
        raise ValueError("source_schema_version must be a non-negative integer")
    if isinstance(target_schema_version, bool) or not isinstance(target_schema_version, int) or target_schema_version <= source_schema_version:
        raise ValueError("target_schema_version must exceed source_schema_version")
    if not isinstance(snapshot_digest, bytes) or len(snapshot_digest) != 32:
        raise ValueError("snapshot_digest must be exactly 32 bytes")
    if not isinstance(key_id, str) or not key_id.strip():
        raise ValueError("migration key_id must be non-empty")
    if not callable(getattr(signer, "sign", None)):
        raise TypeError("signer must implement sign(key_id, canonical_payload)")
    if not isinstance(payloads, tuple) or not payloads:
        raise ValueError("migration payloads must be a non-empty tuple")

    identities: set[tuple[str, str]] = set()
    normalized: list[tuple[str, str, bytes]] = []
    for item in payloads:
        if not isinstance(item, tuple) or len(item) != 3:
            raise ValueError("migration payload entries must be (record_id, purpose, payload)")
        record_id, purpose, payload = item
        if not isinstance(record_id, str) or not record_id.strip():
            raise ValueError("migration payload record_id must be non-empty")
        if not isinstance(purpose, str) or not purpose.strip():
            raise ValueError("migration payload purpose must be non-empty")
        if not isinstance(payload, bytes) or not payload:
            raise ValueError("migration payload must be non-empty bytes")
        identity = (record_id, purpose)
        if identity in identities:
            raise ValueError("migration payload identities must be unique")
        identities.add(identity)
        normalized.append((record_id, purpose, payload))

    migration_id = _migration_identity(
        database_id, source_schema_version, target_schema_version, snapshot_digest,
    )

    artifacts: list[PreparedRecoveryMigrationArtifact] = []
    for record_id, purpose, payload in normalized:
        canonical = _canonical_migration_artifact(
            database_id=database_id,
            migration_id=migration_id,
            source_schema_version=source_schema_version,
            target_schema_version=target_schema_version,
            snapshot_digest=snapshot_digest,
            record_id=record_id,
            purpose=purpose,
            key_id=key_id,
            payload=payload,
        )
        authenticator = signer.sign(key_id, canonical)
        if not isinstance(authenticator, bytes) or not authenticator:
            raise ValueError(f"migration signer returned invalid authenticator for {record_id}:{purpose}")
        artifacts.append(PreparedRecoveryMigrationArtifact(
            record_id=record_id, purpose=purpose, key_id=key_id,
            canonical_payload=canonical, authenticator=authenticator,
        ))

    artifact_tuple = tuple(artifacts)
    manifest_payload = _canonical_migration_manifest(
        database_id=database_id, migration_id=migration_id,
        source_schema_version=source_schema_version,
        target_schema_version=target_schema_version,
        snapshot_digest=snapshot_digest, key_id=key_id,
        artifacts=artifact_tuple,
    )
    manifest_authenticator = signer.sign(key_id, manifest_payload)
    if not isinstance(manifest_authenticator, bytes) or not manifest_authenticator:
        raise ValueError("migration signer returned an invalid manifest authenticator")

    return PreparedRecoveryMigrationBundle(
        database_id=database_id,
        migration_id=migration_id,
        source_schema_version=source_schema_version,
        target_schema_version=target_schema_version,
        snapshot_digest=snapshot_digest,
        key_id=key_id,
        artifacts=artifact_tuple,
        manifest_payload=manifest_payload,
        manifest_authenticator=manifest_authenticator,
    )


def verify_prepared_recovery_migration_bundle(
    bundle: PreparedRecoveryMigrationBundle,
    verifier: LocalPreparedCallVerifier,
) -> None:
    """Verify a prepared bundle using a pre-resolved local verifier only."""
    if not isinstance(bundle, PreparedRecoveryMigrationBundle):
        raise TypeError("bundle must be a PreparedRecoveryMigrationBundle")
    if (
        getattr(verifier, "key_id", None) != bundle.key_id
        or not callable(getattr(verifier, "verify", None))
    ):
        raise ValueError("local verifier key identity does not match migration bundle")
    expected_manifest = _canonical_migration_manifest(
        database_id=bundle.database_id, migration_id=bundle.migration_id,
        source_schema_version=bundle.source_schema_version,
        target_schema_version=bundle.target_schema_version,
        snapshot_digest=bundle.snapshot_digest, key_id=bundle.key_id,
        artifacts=bundle.artifacts,
    )
    if bundle.manifest_payload != expected_manifest:
        raise ValueError("prepared migration artifact inventory does not match its signed manifest")
    if not verifier.verify(bundle.manifest_payload, bundle.manifest_authenticator):
        raise ValueError("prepared migration manifest verification failed")

    for artifact in bundle.artifacts:
        if not artifact.canonical_payload.startswith(_MIGRATION_ARTIFACT_DOMAIN):
            raise ValueError("prepared migration artifact has an unsupported canonical domain")
        try:
            envelope = json.loads(
                artifact.canonical_payload[len(_MIGRATION_ARTIFACT_DOMAIN):].decode("utf-8")
            )
            payload_hex = envelope["payload_hex"]
            if not isinstance(payload_hex, str):
                raise ValueError("payload_hex must be a string")
            payload = bytes.fromhex(payload_hex)
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            raise ValueError("prepared migration artifact envelope is malformed") from exc
        expected = _canonical_migration_artifact(
            database_id=bundle.database_id,
            migration_id=bundle.migration_id,
            source_schema_version=bundle.source_schema_version,
            target_schema_version=bundle.target_schema_version,
            snapshot_digest=bundle.snapshot_digest,
            record_id=artifact.record_id,
            purpose=artifact.purpose,
            key_id=bundle.key_id,
            payload=payload,
        )
        if artifact.key_id != bundle.key_id or artifact.canonical_payload != expected:
            raise ValueError("prepared migration artifact metadata does not match its bundle")
        if not verifier.verify(artifact.canonical_payload, artifact.authenticator):
            raise ValueError(
                f"prepared migration artifact verification failed: {artifact.record_id}:{artifact.purpose}"
            )


_MIGRATION_SNAPSHOT_TABLES = (
    "prepared_call_recovery",
    "prepared_call_recovery_events",
    "prepared_call_recovery_legacy_anchors",
    "prepared_call_recovery_event_chain_heads",
    "prepared_call_recovery_event_id_heads",
    "prepared_call_recovery_event_id_allocator",
)


def _snapshot_value(value: object) -> object:
    if isinstance(value, bytes):
        return {"$blob_hex": value.hex()}
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise TypeError(f"unsupported SQLite snapshot value type: {type(value).__name__}")


@dataclass(frozen=True, slots=True)
class RecoveryMigrationSnapshot:
    """Deterministic logical snapshot of all recovery migration state."""

    database_id: str
    schema_version: int
    canonical_payload: bytes
    digest: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.database_id, str) or not self.database_id.strip():
            raise ValueError("snapshot database_id must be non-empty")
        if isinstance(self.schema_version, bool) or not isinstance(self.schema_version, int) or self.schema_version < 0:
            raise ValueError("snapshot schema_version must be a non-negative integer")
        if not isinstance(self.canonical_payload, bytes) or not self.canonical_payload:
            raise ValueError("snapshot canonical_payload must be non-empty bytes")
        if not isinstance(self.digest, bytes) or len(self.digest) != 32:
            raise ValueError("snapshot digest must be exactly 32 bytes")
        if hashlib.sha256(self.canonical_payload).digest() != self.digest:
            raise ValueError("snapshot digest does not match canonical payload")


def capture_recovery_migration_snapshot(
    connection: sqlite3.Connection,
    *,
    database_id: str,
) -> RecoveryMigrationSnapshot:
    """Capture a consistent, deterministic logical snapshot without writing data.

    If the caller already owns a transaction, the snapshot uses that transaction.
    Otherwise this function opens and closes a read transaction itself. It includes
    schema SQL, every row in each known recovery table, and the event AUTOINCREMENT
    sequence where present. Missing post-v1 tables are represented explicitly.
    """
    if not isinstance(connection, sqlite3.Connection):
        raise TypeError("connection must be a sqlite3.Connection")
    if not isinstance(database_id, str) or not database_id.strip():
        raise ValueError("database_id must be non-empty")
    owns_transaction = not connection.in_transaction
    if owns_transaction:
        connection.execute("BEGIN")
    try:
        schema_version = connection.execute("PRAGMA user_version").fetchone()[0]
        objects = connection.execute(
            "SELECT type, name, tbl_name, sql FROM sqlite_master "
            "WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
        ).fetchall()
        object_names = {
            row[1] for row in objects
            if row[0] == "table"
        }
        schema_inventory = [
            [row[0], row[1], row[2], row[3]]
            for row in objects
            if row[2] in _MIGRATION_SNAPSHOT_TABLES
            or row[1] in _MIGRATION_SNAPSHOT_TABLES
        ]
        table_inventory = []
        for table_name in _MIGRATION_SNAPSHOT_TABLES:
            if table_name not in object_names:
                table_inventory.append({"name": table_name, "present": False, "columns": [], "rows": []})
                continue
            columns = connection.execute(
                f'PRAGMA table_info("{table_name}")'
            ).fetchall()
            rows = connection.execute(
                f'SELECT * FROM "{table_name}"'
            ).fetchall()
            normalized_rows = [
                [_snapshot_value(value) for value in row]
                for row in rows
            ]
            normalized_rows.sort(
                key=lambda row: json.dumps(
                    row, ensure_ascii=False, sort_keys=True,
                    separators=(",", ":"), allow_nan=False,
                )
            )
            table_inventory.append({
                "name": table_name,
                "present": True,
                "columns": [
                    [row[1], row[2], row[3], row[4], row[5]]
                    for row in columns
                ],
                "rows": normalized_rows,
            })
        sequence_inventory = []
        if "sqlite_sequence" in object_names or connection.execute(
            "SELECT 1 FROM sqlite_master WHERE name='sqlite_sequence'"
        ).fetchone() is not None:
            sequence_inventory = [
                [row[0], row[1]]
                for row in connection.execute(
                    "SELECT name, seq FROM sqlite_sequence "
                    "WHERE name = 'prepared_call_recovery_events' ORDER BY name"
                ).fetchall()
            ]
        envelope = {
            "database_id": database_id,
            "schema_version": schema_version,
            "schema_objects": schema_inventory,
            "tables": table_inventory,
            "event_autoincrement_sequence": sequence_inventory,
            "snapshot_protocol_version": 1,
        }
        canonical = json.dumps(
            envelope, ensure_ascii=False, sort_keys=True,
            separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")
        return RecoveryMigrationSnapshot(
            database_id=database_id,
            schema_version=schema_version,
            canonical_payload=canonical,
            digest=hashlib.sha256(canonical).digest(),
        )
    finally:
        if owns_transaction and connection.in_transaction:
            connection.execute("ROLLBACK")


def prepare_recovery_migration_bundle_from_snapshot(
    snapshot: RecoveryMigrationSnapshot,
    *,
    target_schema_version: int,
    key_id: str,
    signer: RemotePreparedCallSigner,
    payloads: tuple[tuple[str, str, bytes], ...],
) -> PreparedRecoveryMigrationBundle:
    """Prepare a bundle whose database identity and source version come only from a captured snapshot."""
    if not isinstance(snapshot, RecoveryMigrationSnapshot):
        raise TypeError("snapshot must be a RecoveryMigrationSnapshot")
    return prepare_recovery_migration_bundle(
        database_id=snapshot.database_id,
        source_schema_version=snapshot.schema_version,
        target_schema_version=target_schema_version,
        snapshot_digest=snapshot.digest,
        key_id=key_id,
        signer=signer,
        payloads=payloads,
    )


class RecoveryMigrationSnapshotConflict(RuntimeError):
    """The live recovery database no longer matches a prepared migration snapshot."""


def assert_recovery_migration_snapshot_unchanged(
    connection: sqlite3.Connection,
    snapshot: RecoveryMigrationSnapshot,
) -> None:
    """Recheck a prepared snapshot inside the caller's final SQLite transaction.

    The caller must first acquire its final write reservation with BEGIN IMMEDIATE.
    This function requires an active transaction and never commits or rolls it back.
    It does not itself apply migration writes or provide a cross-database transaction.
    """
    if not isinstance(snapshot, RecoveryMigrationSnapshot):
        raise TypeError("snapshot must be a RecoveryMigrationSnapshot")
    if not connection.in_transaction:
        raise RuntimeError(
            "snapshot revalidation requires an active caller-owned SQLite transaction"
        )
    current = capture_recovery_migration_snapshot(
        connection, database_id=snapshot.database_id,
    )
    if current.digest != snapshot.digest:
        raise RecoveryMigrationSnapshotConflict(
            "recovery database changed after migration snapshot preparation"
        )


def verify_prepared_recovery_migration_bundle_for_snapshot(
    bundle: PreparedRecoveryMigrationBundle,
    snapshot: RecoveryMigrationSnapshot,
    verifier: LocalPreparedCallVerifier,
) -> None:
    """Verify signatures and require exact binding to the supplied database snapshot."""
    if not isinstance(bundle, PreparedRecoveryMigrationBundle):
        raise TypeError("bundle must be a PreparedRecoveryMigrationBundle")
    if not isinstance(snapshot, RecoveryMigrationSnapshot):
        raise TypeError("snapshot must be a RecoveryMigrationSnapshot")
    if (
        bundle.database_id != snapshot.database_id
        or bundle.source_schema_version != snapshot.schema_version
        or bundle.snapshot_digest != snapshot.digest
    ):
        raise RecoveryMigrationSnapshotConflict(
            "prepared migration bundle is not bound to the supplied database snapshot"
        )
    verify_prepared_recovery_migration_bundle(bundle, verifier)
