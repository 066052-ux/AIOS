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
from datetime import datetime, timezone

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
        if self.target_schema_version < self.source_schema_version:
            raise ValueError("target schema version must not precede source schema version")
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
    _allow_noop: bool = False,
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
    if (
        isinstance(target_schema_version, bool)
        or not isinstance(target_schema_version, int)
        or target_schema_version < source_schema_version
        or (target_schema_version == source_schema_version and not _allow_noop)
    ):
        raise ValueError("target_schema_version must advance beyond source_schema_version")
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
        _allow_noop=True,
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


def _snapshot_derived_migration_payloads(
    snapshot: RecoveryMigrationSnapshot,
) -> tuple[tuple[str, str, bytes], ...]:
    """Derive a complete deterministic artifact inventory from a captured snapshot."""
    try:
        envelope = json.loads(snapshot.canonical_payload)
    except (TypeError, ValueError) as exc:
        raise ValueError("snapshot canonical payload is not valid JSON") from exc
    if (
        envelope.get("database_id") != snapshot.database_id
        or envelope.get("schema_version") != snapshot.schema_version
        or envelope.get("snapshot_protocol_version") != 1
        or not isinstance(envelope.get("tables"), list)
        or not isinstance(envelope.get("schema_objects"), list)
    ):
        raise ValueError("snapshot canonical payload metadata is inconsistent")

    table_names = [
        item.get("name") for item in envelope["tables"]
        if isinstance(item, dict)
    ]
    if (
        len(table_names) != len(_MIGRATION_SNAPSHOT_TABLES)
        or set(table_names) != set(_MIGRATION_SNAPSHOT_TABLES)
    ):
        raise ValueError("snapshot table inventory does not match the migration allowlist")
    schema_objects = envelope["schema_objects"]
    if any(
        not isinstance(item, list) or len(item) != 4
        or any(value is not None and not isinstance(value, str) for value in item)
        for item in schema_objects
    ):
        raise ValueError("snapshot schema-object inventory is malformed")
    sequence = envelope.get("event_autoincrement_sequence", [])
    if (
        not isinstance(sequence, list)
        or any(
            not isinstance(item, list) or len(item) != 2
            or item[0] != "prepared_call_recovery_events"
            or isinstance(item[1], bool) or not isinstance(item[1], int)
            or item[1] < 0
            for item in sequence
        )
        or len(sequence) > 1
    ):
        raise ValueError("snapshot event sequence inventory is malformed")

    database_record_id = f"database:{snapshot.database_id}"
    payloads: list[tuple[str, str, bytes]] = []

    def encode(value: object) -> bytes:
        return json.dumps(
            value, ensure_ascii=False, sort_keys=True,
            separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")

    payloads.append((
        database_record_id,
        "snapshot:database:metadata",
        encode({
            "database_id": snapshot.database_id,
            "schema_version": snapshot.schema_version,
            "schema_objects": envelope["schema_objects"],
            "event_autoincrement_sequence": envelope.get(
                "event_autoincrement_sequence", [],
            ),
            "snapshot_protocol_version": envelope["snapshot_protocol_version"],
        }),
    ))

    for table in sorted(envelope["tables"], key=lambda item: item["name"]):
        table_name = table.get("name")
        columns = table.get("columns")
        rows = table.get("rows")
        if (
            not isinstance(table_name, str) or not table_name
            or not isinstance(columns, list)
            or not isinstance(rows, list)
            or not isinstance(table.get("present"), bool)
        ):
            raise ValueError("snapshot contains malformed table inventory")
        if not table["present"] and (columns or rows):
            raise ValueError("absent snapshot table cannot contain columns or rows")
        if table["present"] and not columns:
            raise ValueError("present snapshot table must contain column metadata")
        if any(
            not isinstance(column, list) or len(column) != 5
            or not isinstance(column[0], str) or not column[0]
            or isinstance(column[4], bool) or not isinstance(column[4], int)
            or column[4] < 0
            for column in columns
        ):
            raise ValueError(f"snapshot table {table_name} has malformed column metadata")
        column_names = [column[0] for column in columns]
        if len(column_names) != len(set(column_names)):
            raise ValueError(f"snapshot table {table_name} has duplicate column names")
        payloads.append((
            database_record_id,
            f"snapshot:table:{table_name}:schema",
            encode({
                "name": table_name,
                "present": table["present"],
                "columns": columns,
            }),
        ))
        primary_key_columns = [
            (column[4], column[0])
            for column in columns
            if isinstance(column, list) and len(column) >= 5
            and isinstance(column[4], int) and column[4] > 0
        ]
        primary_key_columns.sort()
        for row_index, row in enumerate(rows):
            if not isinstance(row, list) or len(row) != len(column_names):
                raise ValueError(f"snapshot table {table_name} contains malformed row")
            values = dict(zip(column_names, row))
            record_id = values.get("record_id")
            if not isinstance(record_id, str) or not record_id:
                record_id = database_record_id
            if primary_key_columns:
                identity = [
                    [name, values[name]]
                    for _, name in primary_key_columns
                ]
            else:
                identity = [["row_index", row_index]]
            identity_text = json.dumps(
                identity, ensure_ascii=False, sort_keys=True,
                separators=(",", ":"), allow_nan=False,
            )
            payloads.append((
                record_id,
                f"snapshot:table:{table_name}:row:{identity_text}",
                encode({
                    "table": table_name,
                    "columns": column_names,
                    "row": row,
                }),
            ))
    return tuple(payloads)


def _canonical_recovery_migration_plan(plan: "RecoveryMigrationPlan") -> bytes:
    encoded = json.dumps({
        "database_id": plan.database_id,
        "migration_id": plan.migration_id,
        "protocol_version": 1,
        "snapshot_digest": plan.snapshot_digest.hex(),
        "source_schema_version": plan.source_schema_version,
        "steps": [
            {
                "required_invariants": list(step.required_invariants),
                "source_schema_version": step.source_schema_version,
                "step_id": step.step_id,
                "target_schema_version": step.target_schema_version,
            }
            for step in plan.steps
        ],
        "target_schema_version": plan.target_schema_version,
    }, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return b"AIOS-H010-D3-MIGRATION-PLAN-v1\\0" + encoded.encode("utf-8")


def prepare_complete_recovery_migration_bundle_from_snapshot(
    snapshot: RecoveryMigrationSnapshot,
    *,
    target_schema_version: int,
    key_id: str,
    signer: RemotePreparedCallSigner,
) -> PreparedRecoveryMigrationBundle:
    """Prepare signatures for every schema object and row represented by a snapshot."""
    if not isinstance(snapshot, RecoveryMigrationSnapshot):
        raise TypeError("snapshot must be a RecoveryMigrationSnapshot")
    return prepare_recovery_migration_bundle_from_snapshot(
        snapshot,
        target_schema_version=target_schema_version,
        key_id=key_id,
        signer=signer,
        payloads=(
            *_snapshot_derived_migration_payloads(snapshot),
            (
                snapshot.database_id,
                "snapshot:migration:plan",
                _canonical_recovery_migration_plan(
                    build_recovery_migration_plan(
                        snapshot, target_schema_version=target_schema_version
                    )
                ),
            ),
        ),
    )


def verify_complete_recovery_migration_bundle_for_snapshot(
    bundle: PreparedRecoveryMigrationBundle,
    snapshot: RecoveryMigrationSnapshot,
    verifier: LocalPreparedCallVerifier,
) -> None:
    """Verify signatures, snapshot binding, and exact derived artifact completeness."""
    verify_prepared_recovery_migration_bundle_for_snapshot(
        bundle, snapshot, verifier,
    )
    expected = {
        (record_id, purpose): payload
        for record_id, purpose, payload
        in (
            *_snapshot_derived_migration_payloads(snapshot),
            (
                snapshot.database_id,
                "snapshot:migration:plan",
                _canonical_recovery_migration_plan(
                    build_recovery_migration_plan(
                        snapshot, target_schema_version=bundle.target_schema_version
                    )
                ),
            ),
        )
    }
    actual: dict[tuple[str, str], bytes] = {}
    for artifact in bundle.artifacts:
        if not artifact.canonical_payload.startswith(_MIGRATION_ARTIFACT_DOMAIN):
            raise ValueError("migration artifact has an unknown canonical domain")
        try:
            envelope = json.loads(
                artifact.canonical_payload[len(_MIGRATION_ARTIFACT_DOMAIN):]
            )
            payload = bytes.fromhex(envelope["payload_hex"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("migration artifact payload is malformed") from exc
        identity = (artifact.record_id, artifact.purpose)
        if identity in actual:
            raise ValueError("migration artifact inventory contains duplicates")
        if (
            envelope.get("record_id") != artifact.record_id
            or envelope.get("purpose") != artifact.purpose
        ):
            raise ValueError("migration artifact identity does not match its envelope")
        actual[identity] = payload
    if actual != expected:
        raise ValueError("migration artifact inventory is incomplete or differs from snapshot")


@dataclass(frozen=True, slots=True)
class RecoveryMigrationStep:
    """One explicit, adjacent schema-version transition in a migration plan."""

    source_schema_version: int
    target_schema_version: int
    step_id: str
    required_invariants: tuple[str, ...]

    def __post_init__(self) -> None:
        if (
            isinstance(self.source_schema_version, bool)
            or not isinstance(self.source_schema_version, int)
            or self.source_schema_version < 1
        ):
            raise ValueError("migration step source version must be >= 1")
        if (
            isinstance(self.target_schema_version, bool)
            or not isinstance(self.target_schema_version, int)
            or self.target_schema_version != self.source_schema_version + 1
        ):
            raise ValueError("migration steps must advance exactly one schema version")
        if not isinstance(self.step_id, str) or not self.step_id.strip():
            raise ValueError("migration step_id must be non-empty")
        if (
            not isinstance(self.required_invariants, tuple)
            or not self.required_invariants
            or any(not isinstance(item, str) or not item.strip()
                   for item in self.required_invariants)
        ):
            raise ValueError("migration step invariants must be a non-empty tuple")


@dataclass(frozen=True, slots=True)
class RecoveryMigrationPlan:
    """Deterministic, reviewable plan; it does not execute SQLite migrations."""

    database_id: str
    snapshot_digest: bytes
    source_schema_version: int
    target_schema_version: int
    migration_id: str
    steps: tuple[RecoveryMigrationStep, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.database_id, str) or not self.database_id.strip():
            raise ValueError("migration plan database_id must be non-empty")
        if not isinstance(self.snapshot_digest, bytes) or len(self.snapshot_digest) != 32:
            raise ValueError("migration plan snapshot_digest must be exactly 32 bytes")
        if (
            isinstance(self.source_schema_version, bool)
            or not isinstance(self.source_schema_version, int)
            or self.source_schema_version < 1
        ):
            raise ValueError("migration plan source version must be >= 1")
        if (
            isinstance(self.target_schema_version, bool)
            or not isinstance(self.target_schema_version, int)
            or self.target_schema_version > 7
            or self.target_schema_version < self.source_schema_version
        ):
            raise ValueError("migration plan target must be between source and schema v7")
        if self.migration_id != _migration_identity(
            self.database_id, self.source_schema_version,
            self.target_schema_version, self.snapshot_digest,
        ):
            raise ValueError("migration plan identity does not match its snapshot")
        if not isinstance(self.steps, tuple) or len(self.steps) != (
            self.target_schema_version - self.source_schema_version
        ):
            raise ValueError("migration plan must contain every adjacent schema transition")
        expected_source = self.source_schema_version
        for step in self.steps:
            if not isinstance(step, RecoveryMigrationStep):
                raise ValueError("migration plan contains an invalid step")
            if step.source_schema_version != expected_source:
                raise ValueError("migration plan steps are not contiguous")
            expected_source = step.target_schema_version
        if expected_source != self.target_schema_version:
            raise ValueError("migration plan does not reach its target version")
        for step in self.steps:
            expected_step_id, expected_invariants = _RECOVERY_SCHEMA_TRANSITIONS[
                step.source_schema_version
            ]
            if (
                step.step_id != expected_step_id
                or step.required_invariants != expected_invariants
            ):
                raise ValueError("migration plan step does not match the canonical transition contract")


_RECOVERY_SCHEMA_TRANSITIONS = {
    1: (
        "schema-v2-event-integrity-metadata",
        ("legacy_events_default_to_legacy_unverified", "event_metadata_columns_added_without_rewriting_event_payloads"),
    ),
    2: (
        "schema-v3-legacy-prefix-anchors",
        ("legacy_events_remain_legacy_unverified", "anchor_and_schema_version_commit_atomically"),
    ),
    3: (
        "schema-v4-authenticated-event-chain",
        ("verify_legacy_anchor_before_chain_initialization", "chain_head_matches_event_history"),
    ),
    4: (
        "schema-v5-key-identity-and-resolution",
        ("every_authenticated_record_names_key_id", "missing_historical_key_fails_closed"),
    ),
    5: (
        "schema-v6-event-identity-head",
        ("event_id_is_bound_to_event_identity", "identity_head_matches_complete_event_inventory"),
    ),
    6: (
        "schema-v7-monotonic-event-id-allocator",
        ("allocator_high_water_covers_historical_event_ids", "reserved_event_ids_are_never_reused"),
    ),
}


def build_recovery_migration_plan(
    snapshot: RecoveryMigrationSnapshot,
    *,
    target_schema_version: int,
) -> RecoveryMigrationPlan:
    """Build the supported v1-v7 adjacent migration plan from a captured snapshot."""
    if not isinstance(snapshot, RecoveryMigrationSnapshot):
        raise TypeError("snapshot must be a RecoveryMigrationSnapshot")
    if (
        isinstance(target_schema_version, bool)
        or not isinstance(target_schema_version, int)
        or target_schema_version > 7
        or target_schema_version < snapshot.schema_version
    ):
        raise ValueError("target schema version must not precede source and must be <= 7")
    if snapshot.schema_version not in range(1, 8):
        raise ValueError("source schema version must be between 1 and 7")
    steps = tuple(
        RecoveryMigrationStep(
            source_schema_version=version,
            target_schema_version=version + 1,
            step_id=_RECOVERY_SCHEMA_TRANSITIONS[version][0],
            required_invariants=_RECOVERY_SCHEMA_TRANSITIONS[version][1],
        )
        for version in range(snapshot.schema_version, target_schema_version)
    )
    return RecoveryMigrationPlan(
        database_id=snapshot.database_id,
        snapshot_digest=snapshot.digest,
        source_schema_version=snapshot.schema_version,
        target_schema_version=target_schema_version,
        migration_id=_migration_identity(
            snapshot.database_id, snapshot.schema_version,
            target_schema_version, snapshot.digest,
        ),
        steps=steps,
    )

@dataclass(frozen=True, slots=True)
class PreparedRecoveryMigration:
    """Immutable, snapshot-bound input to the future atomic migration coordinator."""

    snapshot: RecoveryMigrationSnapshot
    plan: RecoveryMigrationPlan
    bundle: PreparedRecoveryMigrationBundle

    def __post_init__(self) -> None:
        if not isinstance(self.snapshot, RecoveryMigrationSnapshot):
            raise TypeError("prepared migration snapshot has an invalid type")
        if not isinstance(self.plan, RecoveryMigrationPlan):
            raise TypeError("prepared migration plan has an invalid type")
        if not isinstance(self.bundle, PreparedRecoveryMigrationBundle):
            raise TypeError("prepared migration bundle has an invalid type")
        expected = (
            self.snapshot.database_id,
            self.snapshot.digest,
            self.snapshot.schema_version,
        )
        if (
            self.plan.database_id,
            self.plan.snapshot_digest,
            self.plan.source_schema_version,
        ) != expected:
            raise ValueError("prepared migration plan does not match its snapshot")
        if (
            self.bundle.database_id != self.plan.database_id
            or self.bundle.migration_id != self.plan.migration_id
            or self.bundle.snapshot_digest != self.plan.snapshot_digest
            or self.bundle.source_schema_version != self.plan.source_schema_version
            or self.bundle.target_schema_version != self.plan.target_schema_version
        ):
            raise ValueError("prepared migration bundle does not match its plan")


def prepare_recovery_migration(
    snapshot: RecoveryMigrationSnapshot,
    *,
    target_schema_version: int,
    key_id: str,
    signer: RemotePreparedCallSigner,
) -> PreparedRecoveryMigration:
    """Build the canonical plan and sign its complete snapshot-derived inventory.

    All remote signing occurs in this preparation function, which has no SQLite
    connection and therefore cannot execute inside a database transaction.
    """
    plan = build_recovery_migration_plan(
        snapshot, target_schema_version=target_schema_version,
    )
    bundle = prepare_complete_recovery_migration_bundle_from_snapshot(
        snapshot,
        target_schema_version=target_schema_version,
        key_id=key_id,
        signer=signer,
    )
    return PreparedRecoveryMigration(snapshot=snapshot, plan=plan, bundle=bundle)


def verified_recovery_migration_payloads(
    prepared: PreparedRecoveryMigration,
    verifier: LocalPreparedCallVerifier,
) -> tuple[tuple[str, str, bytes], ...]:
    """Return the exact signed payload inventory only after full local verification.

    The returned tuple is deterministic and immutable. It is an input bridge
    for a future transaction coordinator; it does not itself apply SQLite DDL.
    """
    verify_prepared_recovery_migration(prepared, verifier)
    payloads: list[tuple[str, str, bytes]] = []
    for artifact in prepared.bundle.artifacts:
        try:
            envelope = json.loads(
                artifact.canonical_payload[len(_MIGRATION_ARTIFACT_DOMAIN):]
            )
            payload = bytes.fromhex(envelope["payload_hex"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("verified migration artifact payload is malformed") from exc
        payloads.append((artifact.record_id, artifact.purpose, payload))
    return tuple(sorted(payloads, key=lambda item: (item[0], item[1])))


def verify_prepared_recovery_migration(
    prepared: PreparedRecoveryMigration,
    verifier: LocalPreparedCallVerifier,
) -> None:
    """Locally verify the exact plan and complete artifact inventory before apply."""
    if not isinstance(prepared, PreparedRecoveryMigration):
        raise TypeError("prepared must be a PreparedRecoveryMigration")
    expected_plan = build_recovery_migration_plan(
        prepared.snapshot,
        target_schema_version=prepared.plan.target_schema_version,
    )
    if expected_plan != prepared.plan:
        raise ValueError("prepared migration plan differs from canonical snapshot plan")
    verify_complete_recovery_migration_bundle_for_snapshot(
        prepared.bundle, prepared.snapshot, verifier,
    )



def _snapshot_event_id_high_water(snapshot: RecoveryMigrationSnapshot) -> int:
    """Derive the v7 allocator seed from the signed v6 event inventory."""
    try:
        envelope = json.loads(snapshot.canonical_payload)
    except (TypeError, ValueError) as exc:
        raise ValueError("migration snapshot payload is malformed") from exc
    if envelope.get("schema_version") != 6:
        raise ValueError("event-ID allocator preparation requires schema v6")
    tables = envelope.get("tables")
    if not isinstance(tables, list):
        raise ValueError("migration snapshot table inventory is malformed")
    matches = [
        table for table in tables
        if isinstance(table, dict)
        and table.get("name") == "prepared_call_recovery_events"
    ]
    if len(matches) != 1:
        raise ValueError("migration snapshot must contain exactly one event table entry")
    table = matches[0]
    columns, rows = table.get("columns"), table.get("rows")
    if table.get("present") is not True or not isinstance(columns, list) or not isinstance(rows, list):
        raise ValueError("schema v6 snapshot is missing its recovery event table")
    names = [column[0] for column in columns if isinstance(column, list) and column]
    if len(names) != len(columns) or names.count("event_id") != 1:
        raise ValueError("recovery event table has invalid event_id column metadata")
    event_index = names.index("event_id")
    event_ids: list[int] = []
    for row in rows:
        if not isinstance(row, list) or len(row) != len(names):
            raise ValueError("recovery event snapshot row has invalid cardinality")
        event_id = row[event_index]
        if isinstance(event_id, bool) or not isinstance(event_id, int) or event_id <= 0:
            raise ValueError("recovery event snapshot contains an invalid event_id")
        event_ids.append(event_id)
    if len(event_ids) != len(set(event_ids)):
        raise ValueError("recovery event snapshot contains duplicate event IDs")
    maximum = max(event_ids, default=0)
    sequence = envelope.get("event_autoincrement_sequence")
    if not isinstance(sequence, list) or len(sequence) > 1:
        raise ValueError("recovery event AUTOINCREMENT sequence inventory is malformed")
    sequence_value = 0
    if sequence:
        entry = sequence[0]
        if (
            not isinstance(entry, list) or len(entry) != 2
            or entry[0] != "prepared_call_recovery_events"
            or isinstance(entry[1], bool) or not isinstance(entry[1], int)
            or entry[1] < 0
        ):
            raise ValueError("recovery event AUTOINCREMENT sequence is malformed")
        sequence_value = entry[1]
    # AUTOINCREMENT remembers IDs that may no longer have visible event rows.
    # Preserve that reservation watermark so deleted event IDs are never reused.
    return max(maximum, sequence_value)


def apply_recovery_migration_v6_to_v7(
    connection: sqlite3.Connection,
    prepared: PreparedRecoveryMigration,
    verifier: LocalPreparedCallVerifier,
) -> int:
    """Atomically apply the supported v6→v7 allocator migration.

    The complete v6 logical snapshot and migration plan are authenticated before
    this call. This function owns its transaction, rechecks the snapshot after
    BEGIN IMMEDIATE, verifies locally while the write reservation is held, and
    applies the allocator DDL plus user_version update in one commit. No remote
    signer or network-capable operation is invoked here.
    """
    if not isinstance(connection, sqlite3.Connection):
        raise TypeError("connection must be a sqlite3.Connection")
    if not isinstance(prepared, PreparedRecoveryMigration):
        raise TypeError("prepared must be a PreparedRecoveryMigration")
    if prepared.snapshot.schema_version != 6 or (
        prepared.plan.source_schema_version != 6
        or prepared.plan.target_schema_version != 7
        or len(prepared.plan.steps) != 1
        or prepared.plan.steps[0].step_id != "schema-v7-monotonic-event-id-allocator"
    ):
        raise ValueError("only the canonical schema v6→v7 migration is supported")
    if connection.in_transaction:
        raise RuntimeError("v6→v7 migration requires an idle connection and owns its transaction")

    high_water = _snapshot_event_id_high_water(prepared.snapshot)
    try:
        connection.execute("BEGIN IMMEDIATE")
        assert_recovery_migration_snapshot_unchanged(connection, prepared.snapshot)
        verify_prepared_recovery_migration(prepared, verifier)
        # Import lazily to keep the preparation module independent of recovery
        # store initialization and to reuse the exact transaction-neutral DDL.
        from .recovery import _apply_recovery_schema_v7

        _apply_recovery_schema_v7(connection, high_water)
        connection.execute("COMMIT")
        return high_water
    except Exception:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        raise


def apply_recovery_migration_v1_to_v2(
    connection: sqlite3.Connection,
    prepared: PreparedRecoveryMigration,
    verifier: LocalPreparedCallVerifier,
) -> None:
    """Atomically apply v1→v2 event-integrity metadata migration.

    The signed complete snapshot and canonical migration plan are prepared
    before this call. The coordinator owns one BEGIN IMMEDIATE transaction,
    rechecks the snapshot, verifies the bundle locally, and applies the
    transaction-neutral v2 DDL without certifying historical events.
    """
    if not isinstance(connection, sqlite3.Connection):
        raise TypeError("connection must be a sqlite3.Connection")
    if not isinstance(prepared, PreparedRecoveryMigration):
        raise TypeError("prepared must be a PreparedRecoveryMigration")
    if (
        prepared.snapshot.schema_version != 1
        or prepared.plan.source_schema_version != 1
        or prepared.plan.target_schema_version != 2
        or len(prepared.plan.steps) != 1
        or prepared.plan.steps[0].step_id != "schema-v2-event-integrity-metadata"
    ):
        raise ValueError("only the canonical schema v1→v2 migration is supported")
    if connection.in_transaction:
        raise RuntimeError("v1→v2 migration requires an idle connection and owns its transaction")
    try:
        connection.execute("BEGIN IMMEDIATE")
        assert_recovery_migration_snapshot_unchanged(connection, prepared.snapshot)
        verify_prepared_recovery_migration(prepared, verifier)
        from .recovery import _apply_recovery_schema_v2

        _apply_recovery_schema_v2(connection)
        connection.execute("COMMIT")
    except Exception:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        raise


@dataclass(frozen=True, slots=True)
class PreparedRecoveryLegacyAnchor:
    """One typed v2→v3 legacy-prefix anchor signed before the write transaction."""

    record_id: str
    prefix_last_event_id: int
    prefix_record_version: int
    prefix_digest: str
    key_id: str
    anchored_at: str
    authenticator: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.record_id, str) or not self.record_id:
            raise ValueError("legacy anchor record_id must be non-empty")
        for name in ("prefix_last_event_id", "prefix_record_version"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"legacy anchor {name} must be a positive integer")
        if not isinstance(self.prefix_digest, str) or len(self.prefix_digest) != 64:
            raise ValueError("legacy anchor prefix_digest must be a SHA-256 hex digest")
        try:
            bytes.fromhex(self.prefix_digest)
        except ValueError as exc:
            raise ValueError("legacy anchor prefix_digest must be a SHA-256 hex digest") from exc
        if not isinstance(self.key_id, str) or not self.key_id:
            raise ValueError("legacy anchor key_id must be non-empty")
        if not isinstance(self.anchored_at, str) or not self.anchored_at:
            raise ValueError("legacy anchor anchored_at must be non-empty")
        if not isinstance(self.authenticator, bytes) or not self.authenticator:
            raise ValueError("legacy anchor authenticator must be non-empty bytes")


@dataclass(frozen=True, slots=True)
class PreparedRecoveryV2ToV3:
    """Snapshot-bound migration plan plus the complete typed legacy-anchor set."""

    migration: PreparedRecoveryMigration
    legacy_record_key_id: str
    anchors: tuple[PreparedRecoveryLegacyAnchor, ...]
    manifest_payload: bytes
    manifest_authenticator: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.migration, PreparedRecoveryMigration):
            raise TypeError("migration must be a PreparedRecoveryMigration")
        if not isinstance(self.legacy_record_key_id, str) or not self.legacy_record_key_id:
            raise ValueError("legacy_record_key_id must be non-empty")
        if not isinstance(self.anchors, tuple) or any(
            not isinstance(item, PreparedRecoveryLegacyAnchor) for item in self.anchors
        ):
            raise ValueError("anchors must be a tuple of PreparedRecoveryLegacyAnchor")
        if not isinstance(self.manifest_payload, bytes) or not self.manifest_payload:
            raise ValueError("anchor manifest payload must be non-empty bytes")
        if not isinstance(self.manifest_authenticator, bytes) or not self.manifest_authenticator:
            raise ValueError("anchor manifest authenticator must be non-empty bytes")
        identities = [item.record_id for item in self.anchors]
        if identities != sorted(identities) or len(identities) != len(set(identities)):
            raise ValueError("legacy anchors must be unique and sorted by record_id")


_V2_V3_ANCHOR_MANIFEST_DOMAIN = b"AIOS-H010-D3-V2-V3-ANCHOR-MANIFEST-v1\\0"


def _snapshot_v2_v3_anchor_expectations(
    snapshot: RecoveryMigrationSnapshot,
    legacy_record_verifier: LocalPreparedCallVerifier,
    legacy_record_key_id: str,
) -> tuple[tuple[str, int, int, str], ...]:
    """Validate v2 records/events and derive the exact legacy-prefix inventory."""
    if snapshot.schema_version != 2:
        raise ValueError("legacy anchor preparation requires a schema v2 snapshot")
    if getattr(legacy_record_verifier, "key_id", None) != legacy_record_key_id:
        raise ValueError("legacy record verifier key identity does not match legacy_record_key_id")
    try:
        envelope = json.loads(snapshot.canonical_payload)
    except (TypeError, ValueError) as exc:
        raise ValueError("migration snapshot payload is malformed") from exc
    tables = envelope.get("tables")
    if not isinstance(tables, list):
        raise ValueError("migration snapshot table inventory is malformed")

    def table_rows(name: str) -> tuple[list[str], list[dict[str, object]]]:
        matches = [item for item in tables if isinstance(item, dict) and item.get("name") == name]
        if len(matches) != 1 or matches[0].get("present") is not True:
            raise ValueError(f"schema v2 snapshot is missing {name}")
        item = matches[0]
        columns, rows = item.get("columns"), item.get("rows")
        if not isinstance(columns, list) or not isinstance(rows, list):
            raise ValueError(f"schema v2 snapshot table {name} is malformed")
        names = [column[0] for column in columns if isinstance(column, list) and column]
        if len(names) != len(columns) or len(names) != len(set(names)):
            raise ValueError(f"schema v2 snapshot table {name} has invalid columns")
        result = []
        for row in rows:
            if not isinstance(row, list) or len(row) != len(names):
                raise ValueError(f"schema v2 snapshot table {name} has malformed row")
            values = {}
            for column, value in zip(names, row):
                if isinstance(value, dict) and set(value) == {"$blob_hex"}:
                    try:
                        value = bytes.fromhex(value["$blob_hex"])
                    except (TypeError, ValueError) as exc:
                        raise ValueError(f"schema v2 snapshot table {name} has malformed BLOB") from exc
                values[column] = value
            result.append(values)
        return names, result

    from .recovery import _decode, _legacy_prefix_digest

    record_columns, record_rows = table_rows("prepared_call_recovery")
    event_columns, event_rows = table_rows("prepared_call_recovery_events")
    required_record = {"record_id", "record_version", "state", "payload_json", "authenticator"}
    required_event = {
        "event_id", "record_id", "record_version", "event_type", "payload_json", "created_at",
    }
    if not required_record.issubset(record_columns) or not required_event.issubset(event_columns):
        raise ValueError("schema v2 snapshot lacks required recovery record/event columns")

    events_by_record: dict[str, list[dict[str, object]]] = {}
    for event in event_rows:
        record_id = event.get("record_id")
        if not isinstance(record_id, str) or not record_id:
            raise ValueError("legacy event has an invalid record_id")
        events_by_record.setdefault(record_id, []).append(event)

    expectations = []
    record_ids: set[str] = set()
    global_event_ids: set[int] = set()
    for row in record_rows:
        record_id = row.get("record_id")
        raw = row.get("payload_json")
        authenticator = row.get("authenticator")
        if (
            not isinstance(record_id, str) or not record_id
            or not isinstance(raw, str)
            or not isinstance(authenticator, bytes)
        ):
            raise ValueError("legacy recovery record row is malformed")
        if not legacy_record_verifier.verify(raw.encode("utf-8"), authenticator):
            raise ValueError(f"legacy recovery record authentication failed: {record_id}")
        record = _decode(raw)
        if (
            record.record_id != record_id
            or record.version != row.get("record_version")
            or record.state.value != row.get("state")
        ):
            raise ValueError("legacy recovery record does not match its database index")
        if record_id in record_ids:
            raise ValueError("duplicate legacy recovery record_id")
        record_ids.add(record_id)
        events = sorted(events_by_record.pop(record_id, []), key=lambda item: item.get("event_id", -1))
        for event in events:
            event_id = event.get("event_id")
            if (
                isinstance(event_id, bool) or not isinstance(event_id, int)
                or event_id < 1 or event_id in global_event_ids
            ):
                raise ValueError("legacy recovery event IDs must be globally unique positive integers")
            global_event_ids.add(event_id)
        if len(events) != record.version:
            raise ValueError("legacy recovery event count does not match authenticated record version")
        if [event.get("record_version") for event in events] != list(range(1, record.version + 1)):
            raise ValueError("legacy recovery event versions are not contiguous")
        if any(event.get("record_id") != record_id for event in events):
            raise ValueError("legacy recovery event record binding is inconsistent")
        digest = _legacy_prefix_digest(events)
        last_event_id = events[-1].get("event_id")
        if isinstance(last_event_id, bool) or not isinstance(last_event_id, int) or last_event_id < 1:
            raise ValueError("legacy recovery event history has an invalid last event ID")
        expectations.append((record_id, last_event_id, record.version, digest))
    if events_by_record:
        raise ValueError("legacy recovery events have no authenticated parent record")
    return tuple(sorted(expectations, key=lambda item: item[0]))


def _v2_v3_anchor_manifest_payload(
    migration: PreparedRecoveryMigration,
    anchors: tuple[PreparedRecoveryLegacyAnchor, ...],
    legacy_record_key_id: str,
) -> bytes:
    inventory = [
        {
            "anchored_at": item.anchored_at,
            "authenticator_sha256": hashlib.sha256(item.authenticator).hexdigest(),
            "key_id": item.key_id,
            "prefix_digest": item.prefix_digest,
            "prefix_last_event_id": item.prefix_last_event_id,
            "prefix_record_version": item.prefix_record_version,
            "record_id": item.record_id,
        }
        for item in anchors
    ]
    material = {
        "anchors": inventory,
        "database_id": migration.snapshot.database_id,
        "migration_id": migration.plan.migration_id,
        "protocol_version": 1,
        "legacy_record_key_id": legacy_record_key_id,
        "snapshot_digest": migration.snapshot.digest.hex(),
        "source_schema_version": 2,
        "target_schema_version": 3,
        "signing_key_id": migration.bundle.key_id,
    }
    return _V2_V3_ANCHOR_MANIFEST_DOMAIN + json.dumps(
        material, ensure_ascii=False, sort_keys=True,
        separators=(",", ":"), allow_nan=False,
    ).encode("utf-8")


def prepare_recovery_migration_v2_to_v3(
    snapshot: RecoveryMigrationSnapshot,
    *,
    legacy_record_verifier: LocalPreparedCallVerifier,
    legacy_record_key_id: str,
    signing_key_id: str,
    signer: RemotePreparedCallSigner,
) -> PreparedRecoveryV2ToV3:
    """Prepare the complete v2→v3 anchor set and signatures outside SQLite."""
    if snapshot.schema_version != 2:
        raise ValueError("v2→v3 preparation requires a schema v2 snapshot")
    if signing_key_id != legacy_record_key_id:
        raise ValueError(
            "schema v3 stores one key_id for both legacy record verification and anchor authentication; "
            "signing_key_id must equal legacy_record_key_id until the schema carries separate identities"
        )
    expectations = _snapshot_v2_v3_anchor_expectations(
        snapshot, legacy_record_verifier, legacy_record_key_id,
    )
    migration = prepare_recovery_migration(
        snapshot, target_schema_version=3, key_id=signing_key_id, signer=signer,
    )
    from .recovery import _legacy_anchor_payload

    anchors = []
    for record_id, last_event_id, record_version, prefix_digest in expectations:
        anchored_at = datetime.now(timezone.utc).isoformat()
        payload = _legacy_anchor_payload(
            record_id=record_id,
            prefix_last_event_id=last_event_id,
            prefix_record_version=record_version,
            prefix_digest=prefix_digest,
            key_id=signing_key_id,
            anchored_at=anchored_at,
        )
        authenticator = signer.sign(signing_key_id, payload)
        if not isinstance(authenticator, bytes) or not authenticator:
            raise ValueError("legacy anchor signer must return non-empty bytes")
        anchors.append(PreparedRecoveryLegacyAnchor(
            record_id=record_id,
            prefix_last_event_id=last_event_id,
            prefix_record_version=record_version,
            prefix_digest=prefix_digest,
            key_id=signing_key_id,
            anchored_at=anchored_at,
            authenticator=authenticator,
        ))
    anchor_tuple = tuple(anchors)
    manifest = _v2_v3_anchor_manifest_payload(
        migration, anchor_tuple, legacy_record_key_id,
    )
    manifest_authenticator = signer.sign(signing_key_id, manifest)
    if not isinstance(manifest_authenticator, bytes) or not manifest_authenticator:
        raise ValueError("legacy anchor manifest signer must return non-empty bytes")
    return PreparedRecoveryV2ToV3(
        migration=migration,
        legacy_record_key_id=legacy_record_key_id,
        anchors=anchor_tuple,
        manifest_payload=manifest,
        manifest_authenticator=manifest_authenticator,
    )


def verify_prepared_recovery_migration_v2_to_v3(
    prepared: PreparedRecoveryV2ToV3,
    *,
    legacy_record_verifier: LocalPreparedCallVerifier,
    verifier: LocalPreparedCallVerifier,
) -> None:
    """Verify snapshot, legacy records, exact anchor inventory, and all signatures."""
    if not isinstance(prepared, PreparedRecoveryV2ToV3):
        raise TypeError("prepared must be a PreparedRecoveryV2ToV3")
    migration = prepared.migration
    if (
        migration.snapshot.schema_version != 2
        or migration.plan.source_schema_version != 2
        or migration.plan.target_schema_version != 3
        or migration.bundle.key_id != getattr(verifier, "key_id", None)
    ):
        raise ValueError("prepared artifact is not a canonical v2→v3 migration for this key")
    verify_prepared_recovery_migration(migration, verifier)
    expectations = _snapshot_v2_v3_anchor_expectations(
        migration.snapshot, legacy_record_verifier, prepared.legacy_record_key_id,
    )
    if len(expectations) != len(prepared.anchors):
        raise ValueError("prepared legacy anchor inventory is incomplete")
    from .recovery import _legacy_anchor_payload
    for expected, anchor in zip(expectations, prepared.anchors):
        record_id, last_event_id, record_version, prefix_digest = expected
        if (
            anchor.record_id != record_id
            or anchor.prefix_last_event_id != last_event_id
            or anchor.prefix_record_version != record_version
            or anchor.prefix_digest != prefix_digest
            or anchor.key_id != verifier.key_id
        ):
            raise ValueError("prepared legacy anchor does not match snapshot-derived history")
        payload = _legacy_anchor_payload(
            record_id=anchor.record_id,
            prefix_last_event_id=anchor.prefix_last_event_id,
            prefix_record_version=anchor.prefix_record_version,
            prefix_digest=anchor.prefix_digest,
            key_id=anchor.key_id,
            anchored_at=anchor.anchored_at,
        )
        if not verifier.verify(payload, anchor.authenticator):
            raise ValueError("prepared legacy anchor signature verification failed")
    expected_manifest = _v2_v3_anchor_manifest_payload(
        migration, prepared.anchors, prepared.legacy_record_key_id,
    )
    if (
        prepared.manifest_payload != expected_manifest
        or not verifier.verify(prepared.manifest_payload, prepared.manifest_authenticator)
    ):
        raise ValueError("prepared legacy anchor manifest verification failed")


def apply_recovery_migration_v2_to_v3(
    connection: sqlite3.Connection,
    prepared: PreparedRecoveryV2ToV3,
    *,
    legacy_record_verifier: LocalPreparedCallVerifier,
    verifier: LocalPreparedCallVerifier,
) -> None:
    """Atomically install the verified v2→v3 legacy anchors and schema version."""
    if not isinstance(connection, sqlite3.Connection):
        raise TypeError("connection must be a sqlite3.Connection")
    if not isinstance(prepared, PreparedRecoveryV2ToV3):
        raise TypeError("prepared must be a PreparedRecoveryV2ToV3")
    if connection.in_transaction:
        raise RuntimeError("v2→v3 migration requires an idle connection and owns its transaction")
    try:
        connection.execute("BEGIN IMMEDIATE")
        assert_recovery_migration_snapshot_unchanged(connection, prepared.migration.snapshot)
        verify_prepared_recovery_migration_v2_to_v3(
            prepared,
            legacy_record_verifier=legacy_record_verifier,
            verifier=verifier,
        )
        from .recovery import _apply_recovery_schema_v3

        prepared_anchors = tuple(
            (
                item.record_id,
                item.prefix_last_event_id,
                item.prefix_record_version,
                item.prefix_digest,
                item.key_id,
                item.anchored_at,
                item.authenticator,
            )
            for item in prepared.anchors
        )
        _apply_recovery_schema_v3(connection, prepared_anchors)
        connection.execute("COMMIT")
    except Exception:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        raise


@dataclass(frozen=True, slots=True)
class PreparedRecoveryEventChainHead:
    """One signed per-record event-chain baseline prepared outside SQLite."""

    record_id: str
    last_event_id: int
    last_record_version: int
    chain_digest: str
    key_id: str
    authenticator: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.record_id, str) or not self.record_id:
            raise ValueError("chain-head record_id must be non-empty")
        for name in ("last_event_id", "last_record_version"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"chain-head {name} must be a positive integer")
        if (
            not isinstance(self.chain_digest, str) or len(self.chain_digest) != 64
            or any(ch not in "0123456789abcdef" for ch in self.chain_digest)
        ):
            raise ValueError("chain-head digest must be lowercase SHA-256 hex")
        if not isinstance(self.key_id, str) or not self.key_id:
            raise ValueError("chain-head key_id must be non-empty")
        if not isinstance(self.authenticator, bytes) or not self.authenticator:
            raise ValueError("chain-head authenticator must be non-empty bytes")


@dataclass(frozen=True, slots=True)
class PreparedRecoveryV3ToV4:
    """Snapshot-bound v3→v4 migration with complete typed chain-head inventory."""

    migration: PreparedRecoveryMigration
    legacy_anchor_verifiers: tuple[tuple[str, LocalPreparedCallVerifier], ...]
    heads: tuple[PreparedRecoveryEventChainHead, ...]
    manifest_payload: bytes
    manifest_authenticator: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.migration, PreparedRecoveryMigration):
            raise TypeError("migration must be a PreparedRecoveryMigration")
        if not isinstance(self.legacy_anchor_verifiers, tuple):
            raise ValueError("legacy_anchor_verifiers must be a tuple")
        key_ids = [item[0] for item in self.legacy_anchor_verifiers]
        if key_ids != sorted(key_ids) or len(key_ids) != len(set(key_ids)):
            raise ValueError("legacy anchor verifiers must be unique and sorted by key_id")
        if not isinstance(self.heads, tuple) or any(
            not isinstance(item, PreparedRecoveryEventChainHead) for item in self.heads
        ):
            raise ValueError("heads must be a tuple of PreparedRecoveryEventChainHead")
        record_ids = [item.record_id for item in self.heads]
        if record_ids != sorted(record_ids) or len(record_ids) != len(set(record_ids)):
            raise ValueError("chain heads must be unique and sorted by record_id")
        if not isinstance(self.manifest_payload, bytes) or not self.manifest_payload:
            raise ValueError("chain-head manifest payload must be non-empty bytes")
        if not isinstance(self.manifest_authenticator, bytes) or not self.manifest_authenticator:
            raise ValueError("chain-head manifest authenticator must be non-empty bytes")


_V3_V4_HEAD_MANIFEST_DOMAIN = b"AIOS-H010-D3-V3-V4-HEAD-MANIFEST-v1\\0"


def _snapshot_table_dicts(
    snapshot: RecoveryMigrationSnapshot, table_name: str,
) -> tuple[list[str], list[dict[str, object]]]:
    try:
        envelope = json.loads(snapshot.canonical_payload)
    except (TypeError, ValueError) as exc:
        raise ValueError("migration snapshot payload is malformed") from exc
    tables = envelope.get("tables")
    if not isinstance(tables, list):
        raise ValueError("migration snapshot table inventory is malformed")
    matches = [item for item in tables if isinstance(item, dict) and item.get("name") == table_name]
    if len(matches) != 1 or matches[0].get("present") is not True:
        raise ValueError(f"schema snapshot is missing {table_name}")
    item = matches[0]
    columns, rows = item.get("columns"), item.get("rows")
    if not isinstance(columns, list) or not isinstance(rows, list):
        raise ValueError(f"schema snapshot table {table_name} is malformed")
    names = [column[0] for column in columns if isinstance(column, list) and column]
    if len(names) != len(columns) or len(names) != len(set(names)):
        raise ValueError(f"schema snapshot table {table_name} has invalid columns")
    result = []
    for row in rows:
        if not isinstance(row, list) or len(row) != len(names):
            raise ValueError(f"schema snapshot table {table_name} has malformed row")
        values = {}
        for column, value in zip(names, row):
            if isinstance(value, dict) and set(value) == {"$blob_hex"}:
                try:
                    value = bytes.fromhex(value["$blob_hex"])
                except (TypeError, ValueError) as exc:
                    raise ValueError(f"schema snapshot table {table_name} has malformed BLOB") from exc
            values[column] = value
        result.append(values)
    return names, result


def _snapshot_v3_v4_chain_head_expectations(
    snapshot: RecoveryMigrationSnapshot,
    anchor_verifiers: tuple[tuple[str, LocalPreparedCallVerifier], ...],
    active_key_id: str,
) -> tuple[tuple[str, int, int, str], ...]:
    """Derive and verify the complete chain-head state for schema v3 or v4."""
    if snapshot.schema_version not in {3, 4, 5}:
        raise ValueError("chain-head verification requires a schema v3, v4, or v5 snapshot")
    verifier_map = dict(anchor_verifiers)
    if len(verifier_map) != len(anchor_verifiers):
        raise ValueError("duplicate recovery verifier key IDs")
    from .recovery import (
        _audit_event_digest, _canonical_event_envelope, _canonical_event_chain_head,
        _decode, _event_genesis_digest, _legacy_anchor_payload, _legacy_prefix_digest,
        _verify_audit_event_authenticator, _verify_event_chain_head_authenticator,
    )
    _, records = _snapshot_table_dicts(snapshot, "prepared_call_recovery")
    _, events = _snapshot_table_dicts(snapshot, "prepared_call_recovery_events")
    _, anchors = _snapshot_table_dicts(snapshot, "prepared_call_recovery_legacy_anchors")
    chain_heads = []
    if snapshot.schema_version in {4, 5}:
        _, chain_heads = _snapshot_table_dicts(
            snapshot, "prepared_call_recovery_event_chain_heads",
        )
    records_by_id = {}
    for row in records:
        record_id = row.get("record_id")
        if not isinstance(record_id, str) or not record_id or record_id in records_by_id:
            raise ValueError("recovery record identities are invalid or duplicated")
        records_by_id[record_id] = row
    events_by_record: dict[str, list[dict[str, object]]] = {}
    seen_event_ids: set[int] = set()
    for event in events:
        event_id, record_id = event.get("event_id"), event.get("record_id")
        if (
            isinstance(event_id, bool) or not isinstance(event_id, int) or event_id < 1
            or event_id in seen_event_ids or not isinstance(record_id, str) or not record_id
        ):
            raise ValueError("recovery event identity is invalid or duplicated")
        seen_event_ids.add(event_id)
        events_by_record.setdefault(record_id, []).append(event)
    anchors_by_id = {}
    for anchor in anchors:
        record_id = anchor.get("record_id")
        if not isinstance(record_id, str) or not record_id or record_id in anchors_by_id:
            raise ValueError("legacy anchor identities are invalid or duplicated")
        anchors_by_id[record_id] = anchor
    if set(records_by_id) != set(anchors_by_id):
        raise ValueError("recovery records and legacy anchors do not have an exact inventory")
    heads_by_id = {}
    for head in chain_heads:
        record_id = head.get("record_id")
        if not isinstance(record_id, str) or not record_id or record_id in heads_by_id:
            raise ValueError("event chain-head identities are invalid or duplicated")
        heads_by_id[record_id] = head
    if snapshot.schema_version in {4, 5} and set(heads_by_id) != set(records_by_id):
        raise ValueError("event chain heads and recovery records do not have an exact inventory")

    expectations = []
    for record_id in sorted(records_by_id):
        anchor = anchors_by_id[record_id]
        last_id, version = anchor.get("prefix_last_event_id"), anchor.get("prefix_record_version")
        digest, key_id = anchor.get("prefix_digest"), anchor.get("key_id")
        protocol, anchored_at, authenticator = (
            anchor.get("protocol_version"), anchor.get("anchored_at"), anchor.get("authenticator")
        )
        if (
            isinstance(last_id, bool) or not isinstance(last_id, int) or last_id < 1
            or isinstance(version, bool) or not isinstance(version, int) or version < 1
            or not isinstance(digest, str) or len(digest) != 64
            or not isinstance(key_id, str) or not key_id
            or protocol != 1 or not isinstance(authenticator, bytes)
            or not isinstance(anchored_at, str) or not anchored_at
        ):
            raise ValueError("legacy anchor metadata is malformed")
        verifier = verifier_map.get(key_id)
        if verifier is None or getattr(verifier, "key_id", None) != key_id:
            raise ValueError(f"legacy anchor verifier unavailable for key ID: {key_id}")
        anchor_payload = _legacy_anchor_payload(
            record_id=record_id, prefix_last_event_id=last_id,
            prefix_record_version=version, prefix_digest=digest,
            key_id=key_id, anchored_at=anchored_at, protocol_version=protocol,
        )
        if not verifier.verify(anchor_payload, authenticator):
            raise ValueError(f"legacy anchor authentication failed: {record_id}")

        record = records_by_id[record_id]
        if snapshot.schema_version == 5 and record.get("key_id") != key_id:
            raise ValueError("v5 record key identity does not match its legacy anchor")
        raw, record_auth = record.get("payload_json"), record.get("authenticator")
        if not isinstance(raw, str) or not isinstance(record_auth, bytes):
            raise ValueError("recovery record authentication fields are malformed")
        if not verifier.verify(raw.encode("utf-8"), record_auth):
            raise ValueError(f"recovery record authentication failed: {record_id}")
        decoded = _decode(raw)
        if (
            decoded.record_id != record_id
            or decoded.state.value != record.get("state")
        ):
            raise ValueError("recovery record payload does not match its database index")

        record_events = events_by_record.pop(record_id, [])
        prefix = sorted(
            (event for event in record_events if event.get("event_id", 0) <= last_id),
            key=lambda event: event["event_id"],
        )
        suffix = [event for event in record_events if event.get("event_id", 0) > last_id]
        if (
            len(prefix) != version or not prefix or prefix[-1].get("event_id") != last_id
            or prefix[-1].get("record_version") != version
            or _legacy_prefix_digest(prefix) != digest
        ):
            raise ValueError(f"legacy event prefix does not match anchor: {record_id}")
        if snapshot.schema_version == 3 and suffix:
            raise ValueError("schema v3 contains events beyond the legacy anchor")
        if any(
            event.get("integrity_status") not in {"legacy_unverified", "authenticated"}
            for event in prefix
        ):
            raise ValueError("legacy event prefix has an unsupported integrity status")
        authenticated = [event for event in prefix if event.get("integrity_status") == "authenticated"]
        chain_digest = digest
        if authenticated:
            if len(authenticated) != len(prefix):
                raise ValueError("legacy anchor mixes authenticated and unverified events")
            previous = _event_genesis_digest(record_id)
            for event in prefix:
                if (
                    event.get("protocol_version") != 1
                    or not isinstance(event.get("key_id"), str)
                    or event.get("previous_digest") != previous
                    or not isinstance(event.get("event_digest"), bytes)
                ):
                    raise ValueError("authenticated creation prefix linkage is invalid")
                try:
                    payload = json.loads(event["payload_json"])
                except (TypeError, ValueError) as exc:
                    raise ValueError("authenticated creation event payload is malformed") from exc
                canonical = _canonical_event_envelope(
                    record_id=record_id, record_version=event["record_version"],
                    event_type=event["event_type"], payload=payload,
                    created_at=event["created_at"], previous_digest=event["previous_digest"],
                    key_id=event["key_id"], protocol_version=event["protocol_version"],
                )
                computed = _audit_event_digest(canonical)
                event_key_id = event.get("key_id")
                event_verifier = verifier_map.get(event_key_id)
                if (
                    computed != event["event_digest"]
                    or event_verifier is None
                    or getattr(event_verifier, "key_id", None) != event_key_id
                    or not _verify_audit_event_authenticator(
                        event_verifier, canonical, computed, event.get("authenticator"),
                    )
                ):
                    raise ValueError("authenticated creation event digest or signature mismatch")
                previous = computed.hex()
            chain_digest = bytes(prefix[-1]["event_digest"]).hex()

        last_event_id, last_version = last_id, version
        for event in sorted(suffix, key=lambda item: item["event_id"]):
            event_key_id = event.get("key_id")
            event_verifier = verifier_map.get(event_key_id)
            if (
                event.get("event_id", 0) <= last_event_id
                or event.get("record_version") != last_version + 1
                or event.get("integrity_status") != "authenticated"
                or event.get("protocol_version") != 1
                or event.get("previous_digest") != chain_digest
                or event_verifier is None
                or getattr(event_verifier, "key_id", None) != event_key_id
                or not isinstance(event.get("event_digest"), bytes)
            ):
                raise ValueError("post-anchor authenticated event chain linkage is invalid")
            try:
                payload = json.loads(event["payload_json"])
            except (TypeError, ValueError) as exc:
                raise ValueError("post-anchor authenticated event payload is malformed") from exc
            if not isinstance(payload, dict):
                raise ValueError("post-anchor event payload must be an object")
            canonical = _canonical_event_envelope(
                record_id=record_id, record_version=event["record_version"],
                event_type=event["event_type"], payload=payload,
                created_at=event["created_at"], previous_digest=chain_digest,
                key_id=event_key_id, protocol_version=1,
            )
            computed = _audit_event_digest(canonical)
            if not _verify_audit_event_authenticator(
                event_verifier, canonical, computed, event.get("authenticator"),
            ) or computed != event["event_digest"]:
                raise ValueError("post-anchor event digest or signature mismatch")
            chain_digest = computed.hex()
            last_event_id, last_version = event["event_id"], event["record_version"]

        if (
            isinstance(record.get("record_version"), bool)
            or not isinstance(record.get("record_version"), int)
            or record.get("record_version") != last_version
            or decoded.version != last_version
        ):
            raise ValueError("record index version does not match legacy anchor or authenticated event history")

        if snapshot.schema_version in {4, 5}:
            head = heads_by_id[record_id]
            head_key_id = head.get("key_id")
            head_verifier = verifier_map.get(head_key_id)
            if (
                head.get("last_event_id") != last_event_id
                or head.get("last_record_version") != last_version
                or head.get("chain_digest") != chain_digest
                or not isinstance(head_key_id, str)
                or head_verifier is None
                or getattr(head_verifier, "key_id", None) != head_key_id
                or head.get("protocol_version") != 1
                or not isinstance(head.get("authenticator"), bytes)
            ):
                raise ValueError("v4 chain head does not match verified event history")
            canonical_head = _canonical_event_chain_head(
                record_id=record_id, last_event_id=last_event_id,
                last_record_version=last_version, chain_digest=chain_digest,
                key_id=head_key_id, protocol_version=1,
            )
            if not _verify_event_chain_head_authenticator(
                head_verifier, canonical_head, head["authenticator"],
            ):
                raise ValueError("v4 chain-head signature verification failed")
        expectations.append((record_id, last_event_id, last_version, chain_digest))

    if events_by_record:
        raise ValueError("recovery events contain orphan record identities")
    return tuple(expectations)


def _v3_v4_head_manifest_payload(
    migration: PreparedRecoveryMigration,
    heads: tuple[PreparedRecoveryEventChainHead, ...],
    anchor_key_ids: tuple[str, ...],
) -> bytes:
    inventory = [
        {
            "authenticator_sha256": hashlib.sha256(item.authenticator).hexdigest(),
            "chain_digest": item.chain_digest, "key_id": item.key_id,
            "last_event_id": item.last_event_id,
            "last_record_version": item.last_record_version, "record_id": item.record_id,
        }
        for item in heads
    ]
    material = {
        "anchor_key_ids": list(anchor_key_ids), "database_id": migration.snapshot.database_id,
        "heads": inventory, "migration_id": migration.plan.migration_id,
        "protocol_version": 1, "snapshot_digest": migration.snapshot.digest.hex(),
        "source_schema_version": 3, "target_schema_version": 4,
        "signing_key_id": migration.bundle.key_id,
    }
    return _V3_V4_HEAD_MANIFEST_DOMAIN + json.dumps(
        material, ensure_ascii=False, sort_keys=True,
        separators=(",", ":"), allow_nan=False,
    ).encode("utf-8")


def prepare_recovery_migration_v3_to_v4(
    snapshot: RecoveryMigrationSnapshot,
    *,
    anchor_verifiers: tuple[tuple[str, LocalPreparedCallVerifier], ...],
    signing_key_id: str,
    signer: RemotePreparedCallSigner,
) -> PreparedRecoveryV3ToV4:
    """Verify v3 anchors/history and pre-sign every chain head outside SQLite."""
    expectations = _snapshot_v3_v4_chain_head_expectations(
        snapshot, anchor_verifiers, signing_key_id,
    )
    migration = prepare_recovery_migration(
        snapshot, target_schema_version=4, key_id=signing_key_id, signer=signer,
    )
    from .recovery import (
        _EVENT_CHAIN_HEAD_AUTH_DOMAIN, _canonical_event_chain_head,
    )
    heads = []
    for record_id, last_id, version, digest in expectations:
        canonical = _canonical_event_chain_head(
            record_id=record_id, last_event_id=last_id, last_record_version=version,
            chain_digest=digest, key_id=signing_key_id,
        )
        authenticator = signer.sign(
            signing_key_id, _EVENT_CHAIN_HEAD_AUTH_DOMAIN + canonical,
        )
        heads.append(PreparedRecoveryEventChainHead(
            record_id, last_id, version, digest, signing_key_id, authenticator,
        ))
    head_tuple = tuple(heads)
    key_ids = tuple(sorted(key_id for key_id, _ in anchor_verifiers))
    manifest = _v3_v4_head_manifest_payload(migration, head_tuple, key_ids)
    manifest_authenticator = signer.sign(signing_key_id, manifest)
    if not isinstance(manifest_authenticator, bytes) or not manifest_authenticator:
        raise ValueError("chain-head manifest signer must return non-empty bytes")
    return PreparedRecoveryV3ToV4(
        migration, anchor_verifiers, head_tuple, manifest, manifest_authenticator,
    )


def verify_prepared_recovery_migration_v3_to_v4(
    prepared: PreparedRecoveryV3ToV4,
    *,
    verifier: LocalPreparedCallVerifier,
    historical_verifiers: tuple[tuple[str, LocalPreparedCallVerifier], ...] | None = None,
) -> None:
    if not isinstance(prepared, PreparedRecoveryV3ToV4):
        raise TypeError("prepared must be a PreparedRecoveryV3ToV4")
    migration = prepared.migration
    if (
        migration.snapshot.schema_version != 3
        or migration.plan.source_schema_version != 3
        or migration.plan.target_schema_version != 4
        or migration.bundle.key_id != getattr(verifier, "key_id", None)
    ):
        raise ValueError("prepared artifact is not a canonical v3→v4 migration for this key")
    verify_prepared_recovery_migration(migration, verifier)
    trusted_historical_verifiers = (
        prepared.legacy_anchor_verifiers
        if historical_verifiers is None else historical_verifiers
    )
    if tuple(key_id for key_id, _ in trusted_historical_verifiers) != tuple(
        key_id for key_id, _ in prepared.legacy_anchor_verifiers
    ):
        raise ValueError("external historical verifier inventory does not match the signed key inventory")
    expectations = _snapshot_v3_v4_chain_head_expectations(
        migration.snapshot, trusted_historical_verifiers, verifier.key_id,
    )
    if len(expectations) != len(prepared.heads):
        raise ValueError("prepared chain-head inventory is incomplete")
    from .recovery import _canonical_event_chain_head, _verify_event_chain_head_authenticator
    for expected, head in zip(expectations, prepared.heads):
        record_id, last_id, version, digest = expected
        if (
            head.record_id != record_id or head.last_event_id != last_id
            or head.last_record_version != version or head.chain_digest != digest
            or head.key_id != verifier.key_id
        ):
            raise ValueError("prepared chain head does not match snapshot-derived history")
        canonical = _canonical_event_chain_head(
            record_id=head.record_id, last_event_id=head.last_event_id,
            last_record_version=head.last_record_version, chain_digest=head.chain_digest,
            key_id=head.key_id,
        )
        if not _verify_event_chain_head_authenticator(verifier, canonical, head.authenticator):
            raise ValueError("prepared chain-head signature verification failed")
    key_ids = tuple(sorted(key_id for key_id, _ in prepared.legacy_anchor_verifiers))
    expected_manifest = _v3_v4_head_manifest_payload(migration, prepared.heads, key_ids)
    if (
        expected_manifest != prepared.manifest_payload
        or not verifier.verify(expected_manifest, prepared.manifest_authenticator)
    ):
        raise ValueError("prepared chain-head manifest verification failed")


def apply_recovery_migration_v3_to_v4(
    connection: sqlite3.Connection,
    prepared: PreparedRecoveryV3ToV4,
    *, verifier: LocalPreparedCallVerifier,
) -> None:
    """Atomically verify the v3 snapshot and install all authenticated chain heads."""
    if not isinstance(connection, sqlite3.Connection):
        raise TypeError("connection must be a sqlite3.Connection")
    if not isinstance(prepared, PreparedRecoveryV3ToV4):
        raise TypeError("prepared must be a PreparedRecoveryV3ToV4")
    if connection.in_transaction:
        raise RuntimeError("v3→v4 migration requires an idle connection")
    try:
        connection.execute("BEGIN IMMEDIATE")
        assert_recovery_migration_snapshot_unchanged(connection, prepared.migration.snapshot)
        verify_prepared_recovery_migration_v3_to_v4(prepared, verifier=verifier)
        from .recovery import _apply_recovery_schema_v4
        rows = tuple(
            (head.record_id, head.last_event_id, head.last_record_version,
             head.chain_digest, head.key_id, head.authenticator)
            for head in prepared.heads
        )
        _apply_recovery_schema_v4(connection, rows)
        connection.execute("COMMIT")
    except Exception:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        raise


@dataclass(frozen=True, slots=True)
class PreparedRecoveryV4ToV5:
    """Snapshot-bound v4→v5 record-key identity migration."""

    migration: PreparedRecoveryMigration
    verifiers: tuple[tuple[str, LocalPreparedCallVerifier], ...]
    record_key_ids: tuple[tuple[str, str], ...]
    manifest_payload: bytes
    manifest_authenticator: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.migration, PreparedRecoveryMigration):
            raise TypeError("migration must be a PreparedRecoveryMigration")
        if not isinstance(self.verifiers, tuple):
            raise ValueError("verifiers must be a tuple")
        verifier_ids = [item[0] for item in self.verifiers]
        if verifier_ids != sorted(verifier_ids) or len(verifier_ids) != len(set(verifier_ids)):
            raise ValueError("verifiers must be unique and sorted by key_id")
        if not isinstance(self.record_key_ids, tuple):
            raise ValueError("record_key_ids must be a tuple")
        record_ids = [item[0] for item in self.record_key_ids]
        if record_ids != sorted(record_ids) or len(record_ids) != len(set(record_ids)):
            raise ValueError("record key identities must be unique and sorted by record_id")
        if any(
            not isinstance(record_id, str) or not record_id
            or not isinstance(key_id, str) or not key_id
            for record_id, key_id in self.record_key_ids
        ):
            raise ValueError("record key identity entries are malformed")
        if not isinstance(self.manifest_payload, bytes) or not self.manifest_payload:
            raise ValueError("v4→v5 manifest payload must be non-empty bytes")
        if not isinstance(self.manifest_authenticator, bytes) or not self.manifest_authenticator:
            raise ValueError("v4→v5 manifest authenticator must be non-empty bytes")


_V4_V5_KEY_MANIFEST_DOMAIN = b"AIOS-H010-D3-V4-V5-KEY-MANIFEST-v1\\0"


def _snapshot_v4_v5_record_key_ids(
    snapshot: RecoveryMigrationSnapshot,
) -> tuple[tuple[str, str], ...]:
    _, records = _snapshot_table_dicts(snapshot, "prepared_call_recovery")
    _, anchors = _snapshot_table_dicts(snapshot, "prepared_call_recovery_legacy_anchors")
    record_ids = [row.get("record_id") for row in records]
    if (
        any(not isinstance(value, str) or not value for value in record_ids)
        or len(record_ids) != len(set(record_ids))
    ):
        raise ValueError("v4 recovery record identities are invalid or duplicated")
    anchors_by_id = {}
    for anchor in anchors:
        record_id, key_id = anchor.get("record_id"), anchor.get("key_id")
        if (
            not isinstance(record_id, str) or not record_id
            or record_id in anchors_by_id
            or not isinstance(key_id, str) or not key_id
        ):
            raise ValueError("v4 legacy anchor key identities are invalid or duplicated")
        anchors_by_id[record_id] = key_id
    if set(record_ids) != set(anchors_by_id):
        raise ValueError("v4 record and anchor key identity inventories differ")
    return tuple((record_id, anchors_by_id[record_id]) for record_id in sorted(record_ids))


def _v4_v5_key_manifest_payload(
    migration: PreparedRecoveryMigration,
    verifiers: tuple[tuple[str, LocalPreparedCallVerifier], ...],
    record_key_ids: tuple[tuple[str, str], ...],
) -> bytes:
    material = {
        "database_id": migration.snapshot.database_id,
        "migration_id": migration.plan.migration_id,
        "protocol_version": 1,
        "record_key_ids": [
            {"key_id": key_id, "record_id": record_id}
            for record_id, key_id in record_key_ids
        ],
        "signing_key_id": migration.bundle.key_id,
        "snapshot_digest": migration.snapshot.digest.hex(),
        "source_schema_version": 4,
        "target_schema_version": 5,
        "verifier_key_ids": [key_id for key_id, _ in verifiers],
    }
    return _V4_V5_KEY_MANIFEST_DOMAIN + json.dumps(
        material, ensure_ascii=False, sort_keys=True,
        separators=(",", ":"), allow_nan=False,
    ).encode("utf-8")


def prepare_recovery_migration_v4_to_v5(
    snapshot: RecoveryMigrationSnapshot,
    *,
    verifiers: tuple[tuple[str, LocalPreparedCallVerifier], ...],
    signing_key_id: str,
    signer: RemotePreparedCallSigner,
) -> PreparedRecoveryV4ToV5:
    """Verify all v4 record/event/anchor/head identities and pre-sign the migration."""
    if snapshot.schema_version != 4:
        raise ValueError("v4→v5 preparation requires a schema v4 snapshot")
    verifier_ids = [item[0] for item in verifiers]
    if verifier_ids != sorted(verifier_ids) or len(verifier_ids) != len(set(verifier_ids)):
        raise ValueError("verifiers must be unique and sorted by key_id")
    for key_id, verifier in verifiers:
        if (
            not isinstance(key_id, str) or not key_id
            or getattr(verifier, "key_id", None) != key_id
            or not callable(getattr(verifier, "verify", None))
        ):
            raise ValueError("each verifier must match its exact key_id")
    # This validates every record using the legacy anchor key ID, every anchor,
    # all authenticated events, and every chain head using its own exact key ID.
    _snapshot_v3_v4_chain_head_expectations(snapshot, verifiers, signing_key_id)
    record_key_ids = _snapshot_v4_v5_record_key_ids(snapshot)
    migration = prepare_recovery_migration(
        snapshot, target_schema_version=5, key_id=signing_key_id, signer=signer,
    )
    manifest = _v4_v5_key_manifest_payload(migration, verifiers, record_key_ids)
    authenticator = signer.sign(signing_key_id, manifest)
    if not isinstance(authenticator, bytes) or not authenticator:
        raise ValueError("v4→v5 key manifest signer must return non-empty bytes")
    return PreparedRecoveryV4ToV5(
        migration, verifiers, record_key_ids, manifest, authenticator,
    )


def verify_prepared_recovery_migration_v4_to_v5(
    prepared: PreparedRecoveryV4ToV5,
    *,
    verifier: LocalPreparedCallVerifier,
    historical_verifiers: tuple[tuple[str, LocalPreparedCallVerifier], ...] | None = None,
) -> None:
    if not isinstance(prepared, PreparedRecoveryV4ToV5):
        raise TypeError("prepared must be a PreparedRecoveryV4ToV5")
    migration = prepared.migration
    if (
        migration.snapshot.schema_version != 4
        or migration.plan.source_schema_version != 4
        or migration.plan.target_schema_version != 5
        or migration.bundle.key_id != getattr(verifier, "key_id", None)
    ):
        raise ValueError("prepared artifact is not a canonical v4→v5 migration for this key")
    verify_prepared_recovery_migration(migration, verifier)
    trusted_historical_verifiers = (
        prepared.verifiers if historical_verifiers is None else historical_verifiers
    )
    if tuple(key_id for key_id, _ in trusted_historical_verifiers) != tuple(
        key_id for key_id, _ in prepared.verifiers
    ):
        raise ValueError("external historical verifier inventory does not match the signed key inventory")
    _snapshot_v3_v4_chain_head_expectations(
        migration.snapshot, trusted_historical_verifiers, verifier.key_id,
    )
    expected_record_keys = _snapshot_v4_v5_record_key_ids(migration.snapshot)
    if expected_record_keys != prepared.record_key_ids:
        raise ValueError("prepared v4→v5 record key identity inventory is incomplete or altered")
    expected_manifest = _v4_v5_key_manifest_payload(
        migration, trusted_historical_verifiers, prepared.record_key_ids,
    )
    if (
        expected_manifest != prepared.manifest_payload
        or not verifier.verify(expected_manifest, prepared.manifest_authenticator)
    ):
        raise ValueError("prepared v4→v5 key manifest verification failed")


def apply_recovery_migration_v4_to_v5(
    connection: sqlite3.Connection,
    prepared: PreparedRecoveryV4ToV5,
    *, verifier: LocalPreparedCallVerifier,
) -> None:
    """Atomically persist record key IDs after snapshot-bound history verification."""
    if not isinstance(connection, sqlite3.Connection):
        raise TypeError("connection must be a sqlite3.Connection")
    if not isinstance(prepared, PreparedRecoveryV4ToV5):
        raise TypeError("prepared must be a PreparedRecoveryV4ToV5")
    if connection.in_transaction:
        raise RuntimeError("v4→v5 migration requires an idle connection")
    try:
        connection.execute("BEGIN IMMEDIATE")
        assert_recovery_migration_snapshot_unchanged(connection, prepared.migration.snapshot)
        verify_prepared_recovery_migration_v4_to_v5(prepared, verifier=verifier)
        from .recovery import _apply_recovery_schema_v5
        _apply_recovery_schema_v5(connection, prepared.record_key_ids)
        connection.execute("COMMIT")
    except Exception:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        raise


@dataclass(frozen=True, slots=True)
class PreparedRecoveryEventIdentityHead:
    """Pre-signed complete event-ID identity head for one recovery record."""

    record_id: str
    event_count: int
    last_event_id: int
    identity_digest: str
    key_id: str
    authenticator: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.record_id, str) or not self.record_id:
            raise ValueError("event identity head record_id must be non-empty")
        for name, value in (
            ("event_count", self.event_count), ("last_event_id", self.last_event_id),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"event identity head {name} must be a positive integer")
        if (
            not isinstance(self.identity_digest, str) or len(self.identity_digest) != 64
            or any(char not in "0123456789abcdef" for char in self.identity_digest)
        ):
            raise ValueError("event identity head digest must be lowercase SHA-256 hex")
        if not isinstance(self.key_id, str) or not self.key_id:
            raise ValueError("event identity head key_id must be non-empty")
        if not isinstance(self.authenticator, bytes) or not self.authenticator:
            raise ValueError("event identity head authenticator must be non-empty bytes")


@dataclass(frozen=True, slots=True)
class PreparedRecoveryV5ToV6:
    """Snapshot-bound v5→v6 migration with complete signed event identity heads."""

    migration: PreparedRecoveryMigration
    verifiers: tuple[tuple[str, LocalPreparedCallVerifier], ...]
    heads: tuple[PreparedRecoveryEventIdentityHead, ...]
    manifest_payload: bytes
    manifest_authenticator: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.migration, PreparedRecoveryMigration):
            raise TypeError("migration must be a PreparedRecoveryMigration")
        if not isinstance(self.verifiers, tuple):
            raise ValueError("verifiers must be a tuple")
        verifier_ids = [item[0] for item in self.verifiers]
        if verifier_ids != sorted(verifier_ids) or len(verifier_ids) != len(set(verifier_ids)):
            raise ValueError("verifiers must be unique and sorted by key_id")
        if not isinstance(self.heads, tuple) or any(
            not isinstance(item, PreparedRecoveryEventIdentityHead) for item in self.heads
        ):
            raise ValueError("heads must be a tuple of PreparedRecoveryEventIdentityHead")
        record_ids = [item.record_id for item in self.heads]
        if record_ids != sorted(record_ids) or len(record_ids) != len(set(record_ids)):
            raise ValueError("event identity heads must be unique and sorted by record_id")
        if not isinstance(self.manifest_payload, bytes) or not self.manifest_payload:
            raise ValueError("event identity manifest payload must be non-empty bytes")
        if not isinstance(self.manifest_authenticator, bytes) or not self.manifest_authenticator:
            raise ValueError("event identity manifest authenticator must be non-empty bytes")


_V5_V6_EVENT_ID_HEAD_AUTH_DOMAIN = b"AIOS-H010-D3-EVENT-ID-HEAD-AUTH-v1\\0"
_V5_V6_EVENT_ID_MAP_DOMAIN = b"AIOS-H010-D3-EVENT-ID-MAP-v1\\0"
_V5_V6_EVENT_ID_MANIFEST_DOMAIN = b"AIOS-H010-D3-V5-V6-EVENT-ID-MANIFEST-v1\\0"


def _snapshot_v5_v6_event_identity_material(
    snapshot: RecoveryMigrationSnapshot,
) -> tuple[tuple[str, int, int, str], ...]:
    """Derive event identity digests from the exact v5 snapshot rows."""
    _, records = _snapshot_table_dicts(snapshot, "prepared_call_recovery")
    _, events = _snapshot_table_dicts(snapshot, "prepared_call_recovery_events")
    record_ids = [row.get("record_id") for row in records]
    if (
        any(not isinstance(value, str) or not value for value in record_ids)
        or len(record_ids) != len(set(record_ids))
    ):
        raise ValueError("v5 recovery record identities are invalid or duplicated")
    grouped: dict[str, list[dict[str, object]]] = {record_id: [] for record_id in record_ids}
    seen_ids: set[int] = set()
    for event in events:
        event_id, record_id = event.get("event_id"), event.get("record_id")
        if (
            isinstance(event_id, bool) or not isinstance(event_id, int) or event_id < 1
            or event_id in seen_ids or record_id not in grouped
        ):
            raise ValueError("v5 event identity is invalid, duplicated, or orphaned")
        seen_ids.add(event_id)
        grouped[record_id].append(event)
    result = []
    for record_id in sorted(grouped):
        rows = sorted(grouped[record_id], key=lambda row: row["event_id"])
        if not rows:
            raise ValueError(f"v5 recovery event history is empty: {record_id}")
        normalized = []
        previous_id = previous_version = 0
        for row in rows:
            event_id, version = row.get("event_id"), row.get("record_version")
            raw_digest = row.get("event_digest")
            if (
                isinstance(event_id, bool) or not isinstance(event_id, int)
                or event_id <= previous_id
                or isinstance(version, bool) or not isinstance(version, int)
                or version != previous_version + 1
                or (raw_digest is not None and not isinstance(raw_digest, bytes))
            ):
                raise ValueError("v5 event identity ordering or digest encoding is invalid")
            normalized.append({
                "created_at": row.get("created_at"),
                "event_digest": raw_digest.hex() if isinstance(raw_digest, bytes) else None,
                "event_id": event_id,
                "event_type": row.get("event_type"),
                "payload_json": row.get("payload_json"),
                "record_version": version,
            })
            previous_id, previous_version = event_id, version
        encoded = json.dumps(
            normalized, ensure_ascii=False, sort_keys=True,
            separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")
        digest = hashlib.sha256(
            _V5_V6_EVENT_ID_MAP_DOMAIN + record_id.encode("utf-8") + encoded
        ).hexdigest()
        result.append((record_id, len(rows), previous_id, digest))
    return tuple(result)


def _v5_v6_event_id_manifest_payload(
    migration: PreparedRecoveryMigration,
    verifiers: tuple[tuple[str, LocalPreparedCallVerifier], ...],
    heads: tuple[PreparedRecoveryEventIdentityHead, ...],
) -> bytes:
    material = {
        "database_id": migration.snapshot.database_id,
        "heads": [
            {
                "authenticator_sha256": hashlib.sha256(item.authenticator).hexdigest(),
                "event_count": item.event_count,
                "identity_digest": item.identity_digest,
                "key_id": item.key_id,
                "last_event_id": item.last_event_id,
                "record_id": item.record_id,
            }
            for item in heads
        ],
        "migration_id": migration.plan.migration_id,
        "protocol_version": 1,
        "snapshot_digest": migration.snapshot.digest.hex(),
        "source_schema_version": 5,
        "target_schema_version": 6,
        "signing_key_id": migration.bundle.key_id,
        "verifier_key_ids": [key_id for key_id, _ in verifiers],
    }
    return _V5_V6_EVENT_ID_MANIFEST_DOMAIN + json.dumps(
        material, ensure_ascii=False, sort_keys=True,
        separators=(",", ":"), allow_nan=False,
    ).encode("utf-8")


def prepare_recovery_migration_v5_to_v6(
    snapshot: RecoveryMigrationSnapshot,
    *,
    verifiers: tuple[tuple[str, LocalPreparedCallVerifier], ...],
    signing_key_id: str,
    signer: RemotePreparedCallSigner,
) -> PreparedRecoveryV5ToV6:
    """Verify complete v5 history and pre-sign every event identity head."""
    if snapshot.schema_version != 5:
        raise ValueError("v5→v6 preparation requires a schema v5 snapshot")
    verifier_ids = [item[0] for item in verifiers]
    if verifier_ids != sorted(verifier_ids) or len(verifier_ids) != len(set(verifier_ids)):
        raise ValueError("verifiers must be unique and sorted by key_id")
    for key_id, historical_verifier in verifiers:
        if (
            not isinstance(key_id, str) or not key_id
            or getattr(historical_verifier, "key_id", None) != key_id
            or not callable(getattr(historical_verifier, "verify", None))
        ):
            raise ValueError("each verifier must match its exact key_id")
    # Re-verify parent records, anchors, all authenticated events and v4 chain heads.
    _snapshot_v3_v4_chain_head_expectations(snapshot, verifiers, signing_key_id)
    identity_material = _snapshot_v5_v6_event_identity_material(snapshot)
    migration = prepare_recovery_migration(
        snapshot, target_schema_version=6, key_id=signing_key_id, signer=signer,
    )
    heads = []
    for record_id, count, last_event_id, digest in identity_material:
        envelope = json.dumps({
            "event_count": count, "identity_digest": digest, "key_id": signing_key_id,
            "last_event_id": last_event_id, "record_id": record_id,
            "protocol_version": 1,
        }, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        authenticator = signer.sign(
            signing_key_id, _V5_V6_EVENT_ID_HEAD_AUTH_DOMAIN + envelope,
        )
        heads.append(PreparedRecoveryEventIdentityHead(
            record_id, count, last_event_id, digest, signing_key_id, authenticator,
        ))
    head_tuple = tuple(heads)
    manifest = _v5_v6_event_id_manifest_payload(migration, verifiers, head_tuple)
    manifest_authenticator = signer.sign(signing_key_id, manifest)
    if not isinstance(manifest_authenticator, bytes) or not manifest_authenticator:
        raise ValueError("event identity manifest signer must return non-empty bytes")
    return PreparedRecoveryV5ToV6(
        migration, verifiers, head_tuple, manifest, manifest_authenticator,
    )


def verify_prepared_recovery_migration_v5_to_v6(
    prepared: PreparedRecoveryV5ToV6,
    *,
    verifier: LocalPreparedCallVerifier,
    historical_verifiers: tuple[tuple[str, LocalPreparedCallVerifier], ...] | None = None,
) -> None:
    if not isinstance(prepared, PreparedRecoveryV5ToV6):
        raise TypeError("prepared must be a PreparedRecoveryV5ToV6")
    migration = prepared.migration
    if (
        migration.snapshot.schema_version != 5
        or migration.plan.source_schema_version != 5
        or migration.plan.target_schema_version != 6
        or migration.bundle.key_id != getattr(verifier, "key_id", None)
    ):
        raise ValueError("prepared artifact is not a canonical v5→v6 migration for this key")
    verify_prepared_recovery_migration(migration, verifier)
    trusted_historical_verifiers = (
        prepared.verifiers if historical_verifiers is None else historical_verifiers
    )
    if tuple(key_id for key_id, _ in trusted_historical_verifiers) != tuple(
        key_id for key_id, _ in prepared.verifiers
    ):
        raise ValueError("external historical verifier inventory does not match the signed key inventory")
    _snapshot_v3_v4_chain_head_expectations(
        migration.snapshot, trusted_historical_verifiers, verifier.key_id,
    )
    expected_material = _snapshot_v5_v6_event_identity_material(migration.snapshot)
    expected_heads = []
    for record_id, count, last_event_id, digest in expected_material:
        envelope = json.dumps({
            "event_count": count, "identity_digest": digest, "key_id": verifier.key_id,
            "last_event_id": last_event_id, "record_id": record_id,
            "protocol_version": 1,
        }, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        expected_heads.append((record_id, count, last_event_id, digest, verifier.key_id,
                               _V5_V6_EVENT_ID_HEAD_AUTH_DOMAIN + envelope))
    if len(expected_heads) != len(prepared.heads):
        raise ValueError("prepared event identity head inventory is incomplete")
    for expected, actual in zip(expected_heads, prepared.heads):
        if (
            expected[:5] != (
                actual.record_id, actual.event_count, actual.last_event_id,
                actual.identity_digest, actual.key_id,
            )
            or not verifier.verify(expected[5], actual.authenticator)
        ):
            raise ValueError("prepared event identity head does not match verified snapshot history")
    expected_manifest = _v5_v6_event_id_manifest_payload(
        migration, trusted_historical_verifiers, prepared.heads,
    )
    if (
        expected_manifest != prepared.manifest_payload
        or not verifier.verify(expected_manifest, prepared.manifest_authenticator)
    ):
        raise ValueError("prepared v5→v6 event identity manifest verification failed")


def apply_recovery_migration_v5_to_v6(
    connection: sqlite3.Connection,
    prepared: PreparedRecoveryV5ToV6,
    *, verifier: LocalPreparedCallVerifier,
) -> None:
    """Atomically install verified event identity heads under one SQLite write txn."""
    if not isinstance(connection, sqlite3.Connection):
        raise TypeError("connection must be a sqlite3.Connection")
    if not isinstance(prepared, PreparedRecoveryV5ToV6):
        raise TypeError("prepared must be a PreparedRecoveryV5ToV6")
    if connection.in_transaction:
        raise RuntimeError("v5→v6 migration requires an idle connection")
    try:
        connection.execute("BEGIN IMMEDIATE")
        assert_recovery_migration_snapshot_unchanged(connection, prepared.migration.snapshot)
        verify_prepared_recovery_migration_v5_to_v6(prepared, verifier=verifier)
        from .recovery import _apply_recovery_schema_v6
        rows = tuple(
            (head.record_id, head.event_count, head.last_event_id,
             head.identity_digest, head.key_id, head.authenticator)
            for head in prepared.heads
        )
        _apply_recovery_schema_v6(connection, rows, preserve_existing=False)
        connection.execute("COMMIT")
    except Exception:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        raise


_SEQUENCE_MANIFEST_DOMAIN = b"AIOS-H010-D3-MIGRATION-SEQUENCE-v1\\0"


def _sequence_step_snapshot(step):
    if isinstance(step, PreparedRecoveryMigration):
        return step.snapshot
    return step.migration.snapshot


def _sequence_step_descriptor(step) -> dict[str, object]:
    migration = step if isinstance(step, PreparedRecoveryMigration) else step.migration
    descriptor: dict[str, object] = {
        "migration_id": migration.plan.migration_id,
        "snapshot_digest": migration.snapshot.digest.hex(),
        "source_schema_version": migration.plan.source_schema_version,
        "target_schema_version": migration.plan.target_schema_version,
        "bundle_manifest_authenticator_sha256": hashlib.sha256(
            migration.bundle.manifest_authenticator
        ).hexdigest(),
    }
    typed_manifest = getattr(step, "manifest_authenticator", None)
    descriptor["typed_manifest_authenticator_sha256"] = (
        hashlib.sha256(typed_manifest).hexdigest()
        if isinstance(typed_manifest, bytes) else None
    )
    return descriptor


def _validate_recovery_migration_sequence_steps(steps: tuple[object, ...]) -> None:
    allowed = (
        PreparedRecoveryMigration,
        PreparedRecoveryV2ToV3,
        PreparedRecoveryV3ToV4,
        PreparedRecoveryV4ToV5,
        PreparedRecoveryV5ToV6,
    )
    if not isinstance(steps, tuple) or not steps:
        raise ValueError("migration sequence must contain at least one prepared step")
    database_id = None
    expected_version = None
    for step in steps:
        if not isinstance(step, allowed):
            raise TypeError("migration sequence contains an unsupported prepared step")
        snapshot = _sequence_step_snapshot(step)
        migration = step if isinstance(step, PreparedRecoveryMigration) else step.migration
        source, target = migration.plan.source_schema_version, migration.plan.target_schema_version
        if target != source + 1:
            raise ValueError("migration sequence steps must be adjacent schema transitions")
        if isinstance(step, PreparedRecoveryMigration):
            if (source, target) not in {(1, 2), (6, 7)}:
                raise ValueError("generic migration artifacts are supported only for v1→v2 and v6→v7")
        elif isinstance(step, PreparedRecoveryV2ToV3) and (source, target) != (2, 3):
            raise ValueError("typed v2→v3 artifact has an invalid schema range")
        elif isinstance(step, PreparedRecoveryV3ToV4) and (source, target) != (3, 4):
            raise ValueError("typed v3→v4 artifact has an invalid schema range")
        elif isinstance(step, PreparedRecoveryV4ToV5) and (source, target) != (4, 5):
            raise ValueError("typed v4→v5 artifact has an invalid schema range")
        elif isinstance(step, PreparedRecoveryV5ToV6) and (source, target) != (5, 6):
            raise ValueError("typed v5→v6 artifact has an invalid schema range")
        if snapshot.schema_version != source:
            raise ValueError("migration step snapshot version differs from its plan")
        if database_id is None:
            database_id, expected_version = snapshot.database_id, source
        if snapshot.database_id != database_id or source != expected_version:
            raise ValueError("migration sequence database identity or schema chain is discontinuous")
        expected_version = target


def _recovery_migration_sequence_manifest_payload(
    steps: tuple[object, ...], sequence_key_id: str,
) -> bytes:
    first = _sequence_step_snapshot(steps[0])
    last = steps[-1] if isinstance(steps[-1], PreparedRecoveryMigration) else steps[-1].migration
    material = {
        "database_id": first.database_id,
        "protocol_version": 1,
        "sequence_key_id": sequence_key_id,
        "source_schema_version": first.schema_version,
        "steps": [_sequence_step_descriptor(step) for step in steps],
        "target_schema_version": last.plan.target_schema_version,
    }
    return _SEQUENCE_MANIFEST_DOMAIN + json.dumps(
        material, ensure_ascii=False, sort_keys=True,
        separators=(",", ":"), allow_nan=False,
    ).encode("utf-8")


@dataclass(frozen=True, slots=True)
class PreparedRecoveryMigrationSequence:
    """Signed ordered set of adjacent migrations intended for one SQLite transaction."""

    steps: tuple[object, ...]
    sequence_key_id: str
    manifest_payload: bytes
    manifest_authenticator: bytes

    def __post_init__(self) -> None:
        _validate_recovery_migration_sequence_steps(self.steps)
        if not isinstance(self.sequence_key_id, str) or not self.sequence_key_id:
            raise ValueError("migration sequence key_id must be non-empty")
        if not isinstance(self.manifest_payload, bytes) or not self.manifest_payload:
            raise ValueError("migration sequence manifest payload must be non-empty")
        if not isinstance(self.manifest_authenticator, bytes) or not self.manifest_authenticator:
            raise ValueError("migration sequence authenticator must be non-empty")


def prepare_recovery_migration_sequence(
    steps: tuple[object, ...],
    *,
    sequence_key_id: str,
    signer: RemotePreparedCallSigner,
) -> PreparedRecoveryMigrationSequence:
    """Bind pre-prepared adjacent migration artifacts into one signed sequence."""
    _validate_recovery_migration_sequence_steps(steps)
    if not isinstance(sequence_key_id, str) or not sequence_key_id:
        raise ValueError("migration sequence key_id must be non-empty")
    payload = _recovery_migration_sequence_manifest_payload(steps, sequence_key_id)
    authenticator = signer.sign(sequence_key_id, payload)
    if not isinstance(authenticator, bytes) or not authenticator:
        raise ValueError("migration sequence signer must return non-empty bytes")
    return PreparedRecoveryMigrationSequence(
        steps, sequence_key_id, payload, authenticator,
    )


def verify_prepared_recovery_migration_sequence(
    prepared: PreparedRecoveryMigrationSequence,
    *,
    verifiers: tuple[tuple[str, LocalPreparedCallVerifier], ...],
    legacy_record_verifiers: tuple[tuple[str, LocalPreparedCallVerifier], ...] = (),
) -> None:
    """Verify the sequence envelope and every stage using local pre-resolved keys."""
    if not isinstance(prepared, PreparedRecoveryMigrationSequence):
        raise TypeError("prepared must be a PreparedRecoveryMigrationSequence")
    _validate_recovery_migration_sequence_steps(prepared.steps)
    verifier_map = dict(verifiers)
    legacy_map = dict(legacy_record_verifiers)
    if len(verifier_map) != len(verifiers) or len(legacy_map) != len(legacy_record_verifiers):
        raise ValueError("migration verifier inventories must not contain duplicate key IDs")
    for key_id, verifier in (*verifiers, *legacy_record_verifiers):
        if (
            not isinstance(key_id, str) or not key_id
            or getattr(verifier, "key_id", None) != key_id
            or not callable(getattr(verifier, "verify", None))
        ):
            raise ValueError("migration verifier inventory contains an invalid key binding")
    sequence_verifier = verifier_map.get(prepared.sequence_key_id)
    if sequence_verifier is None:
        raise ValueError("migration sequence signing verifier is unavailable")
    expected_manifest = _recovery_migration_sequence_manifest_payload(
        prepared.steps, prepared.sequence_key_id,
    )
    if (
        expected_manifest != prepared.manifest_payload
        or not sequence_verifier.verify(expected_manifest, prepared.manifest_authenticator)
    ):
        raise ValueError("migration sequence manifest authentication failed")

    for step in prepared.steps:
        migration = step if isinstance(step, PreparedRecoveryMigration) else step.migration
        stage_verifier = verifier_map.get(migration.bundle.key_id)
        if stage_verifier is None:
            raise ValueError(f"migration stage verifier is unavailable: {migration.bundle.key_id}")
        if isinstance(step, PreparedRecoveryMigration):
            verify_prepared_recovery_migration(step, stage_verifier)
        elif isinstance(step, PreparedRecoveryV2ToV3):
            legacy_verifier = legacy_map.get(step.legacy_record_key_id)
            if legacy_verifier is None:
                raise ValueError(
                    f"legacy record verifier is unavailable: {step.legacy_record_key_id}"
                )
            verify_prepared_recovery_migration_v2_to_v3(
                step, legacy_record_verifier=legacy_verifier, verifier=stage_verifier,
            )
        elif isinstance(step, PreparedRecoveryV3ToV4):
            historical = tuple(
                (key_id, verifier_map[key_id])
                for key_id, _ in step.legacy_anchor_verifiers
                if key_id in verifier_map
            )
            verify_prepared_recovery_migration_v3_to_v4(
                step, verifier=stage_verifier, historical_verifiers=historical,
            )
        elif isinstance(step, PreparedRecoveryV4ToV5):
            historical = tuple(
                (key_id, verifier_map[key_id])
                for key_id, _ in step.verifiers if key_id in verifier_map
            )
            verify_prepared_recovery_migration_v4_to_v5(
                step, verifier=stage_verifier, historical_verifiers=historical,
            )
        elif isinstance(step, PreparedRecoveryV5ToV6):
            historical = tuple(
                (key_id, verifier_map[key_id])
                for key_id, _ in step.verifiers if key_id in verifier_map
            )
            verify_prepared_recovery_migration_v5_to_v6(
                step, verifier=stage_verifier, historical_verifiers=historical,
            )


def apply_recovery_migration_sequence(
    connection: sqlite3.Connection,
    prepared: PreparedRecoveryMigrationSequence,
    *,
    verifiers: tuple[tuple[str, LocalPreparedCallVerifier], ...],
    legacy_record_verifiers: tuple[tuple[str, LocalPreparedCallVerifier], ...] = (),
) -> int:
    """Apply a pre-signed adjacent migration sequence in one SQLite transaction.

    Each intermediate snapshot is checked against the live transaction state
    after the preceding schema step. All signing happens before this function;
    the apply path performs local verification only and commits once.
    """
    if not isinstance(connection, sqlite3.Connection):
        raise TypeError("connection must be a sqlite3.Connection")
    if not isinstance(prepared, PreparedRecoveryMigrationSequence):
        raise TypeError("prepared must be a PreparedRecoveryMigrationSequence")
    if connection.in_transaction:
        raise RuntimeError("migration sequence requires an idle connection")
    first_snapshot = _sequence_step_snapshot(prepared.steps[0])
    last_step = prepared.steps[-1]
    last_migration = last_step if isinstance(last_step, PreparedRecoveryMigration) else last_step.migration
    target_version = last_migration.plan.target_schema_version
    try:
        connection.execute("BEGIN IMMEDIATE")
        assert_recovery_migration_snapshot_unchanged(connection, first_snapshot)
        verify_prepared_recovery_migration_sequence(
            prepared, verifiers=verifiers,
            legacy_record_verifiers=legacy_record_verifiers,
        )
        from .recovery import (
            _apply_recovery_schema_v2, _apply_recovery_schema_v3,
            _apply_recovery_schema_v4, _apply_recovery_schema_v5,
            _apply_recovery_schema_v6, _apply_recovery_schema_v7,
            RecoveryVersionConflict,
        )
        for step in prepared.steps:
            migration = step if isinstance(step, PreparedRecoveryMigration) else step.migration
            expected_snapshot = migration.snapshot
            current = capture_recovery_migration_snapshot(
                connection, database_id=expected_snapshot.database_id,
            )
            if current.digest != expected_snapshot.digest:
                raise RecoveryMigrationSnapshotConflict(
                    "intermediate migration snapshot differs from the preceding applied step"
                )
            source = migration.plan.source_schema_version
            if source == 1:
                _apply_recovery_schema_v2(connection)
            elif source == 2:
                anchors = tuple(
                    (item.record_id, item.prefix_last_event_id, item.prefix_record_version,
                     item.prefix_digest, item.key_id, item.anchored_at, item.authenticator)
                    for item in step.anchors
                )
                _apply_recovery_schema_v3(connection, anchors)
            elif source == 3:
                heads = tuple(
                    (item.record_id, item.last_event_id, item.last_record_version,
                     item.chain_digest, item.key_id, item.authenticator)
                    for item in step.heads
                )
                _apply_recovery_schema_v4(connection, heads)
            elif source == 4:
                _apply_recovery_schema_v5(connection, step.record_key_ids)
            elif source == 5:
                heads = tuple(
                    (item.record_id, item.event_count, item.last_event_id,
                     item.identity_digest, item.key_id, item.authenticator)
                    for item in step.heads
                )
                _apply_recovery_schema_v6(connection, heads, preserve_existing=False)
            elif source == 6:
                _apply_recovery_schema_v7(
                    connection, _snapshot_event_id_high_water(expected_snapshot),
                )
            else:
                raise ValueError(f"unsupported migration sequence source version: {source}")
            actual_version = connection.execute("PRAGMA user_version").fetchone()[0]
            if actual_version != migration.plan.target_schema_version:
                raise RecoveryVersionConflict(
                    "migration step did not advance to its declared target schema version"
                )
        connection.execute("COMMIT")
        return target_version
    except Exception:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        raise


def prepare_full_recovery_migration_sequence(
    connection: sqlite3.Connection,
    *,
    database_id: str,
    signing_key_id: str,
    signer: RemotePreparedCallSigner,
    verifiers: tuple[tuple[str, LocalPreparedCallVerifier], ...],
    legacy_record_key_id: str | None = None,
) -> PreparedRecoveryMigrationSequence:
    """Prepare every adjacent migration from the live schema through v7.

    The source connection is read-only for this operation. A private in-memory
    SQLite backup is advanced one transaction-neutral schema primitive at a
    time; each intermediate snapshot is captured and its next stage is signed
    only after the prior shadow transaction commits. All remote signing occurs
    with no SQLite transaction open. The returned sequence is later applied
    atomically to the original connection by apply_recovery_migration_sequence.
    """
    if not isinstance(connection, sqlite3.Connection):
        raise TypeError("connection must be a sqlite3.Connection")
    if connection.in_transaction:
        raise RuntimeError("full migration preparation requires an idle source connection")
    if not isinstance(database_id, str) or not database_id:
        raise ValueError("database_id must be non-empty")
    if not isinstance(signing_key_id, str) or not signing_key_id:
        raise ValueError("signing_key_id must be non-empty")
    if not isinstance(verifiers, tuple):
        raise TypeError("verifiers must be a tuple")
    verifier_ids = [item[0] for item in verifiers]
    if verifier_ids != sorted(verifier_ids) or len(verifier_ids) != len(set(verifier_ids)):
        raise ValueError("verifiers must be unique and sorted by key_id")
    verifier_map = dict(verifiers)
    if signing_key_id not in verifier_map:
        raise ValueError("the migration signing key must have a local verifier")
    for key_id, verifier in verifiers:
        if (
            not isinstance(key_id, str) or not key_id
            or getattr(verifier, "key_id", None) != key_id
            or not callable(getattr(verifier, "verify", None))
        ):
            raise ValueError("each verifier must match its exact key_id")
    legacy_key_id = signing_key_id if legacy_record_key_id is None else legacy_record_key_id
    if not isinstance(legacy_key_id, str) or not legacy_key_id:
        raise ValueError("legacy_record_key_id must be non-empty when explicitly supplied")
    if legacy_key_id != signing_key_id:
        raise ValueError(
            "schema v3 stores one key_id for legacy records and anchors; "
            "legacy_record_key_id must equal signing_key_id"
        )
    legacy_verifier = verifier_map.get(legacy_key_id)
    if legacy_verifier is None:
        raise ValueError("the exact legacy record verifier is unavailable")

    shadow = sqlite3.connect(":memory:")
    steps: list[object] = []

    def apply_shadow(operation) -> None:
        try:
            shadow.execute("BEGIN IMMEDIATE")
            operation()
            shadow.execute("COMMIT")
        except Exception:
            if shadow.in_transaction:
                shadow.execute("ROLLBACK")
            raise

    try:
        connection.backup(shadow)
        version = shadow.execute("PRAGMA user_version").fetchone()[0]
        if isinstance(version, bool) or not isinstance(version, int) or version < 1 or version >= 7:
            raise ValueError("full migration preparation requires a source schema version from 1 through 6")

        from .recovery import (
            _apply_recovery_schema_v2, _apply_recovery_schema_v3,
            _apply_recovery_schema_v4, _apply_recovery_schema_v5,
            _apply_recovery_schema_v6, _apply_recovery_schema_v7,
            RecoveryVersionConflict,
        )

        while version < 7:
            snapshot = capture_recovery_migration_snapshot(
                shadow, database_id=database_id,
            )
            if snapshot.schema_version != version:
                raise RecoveryVersionConflict(
                    "shadow snapshot schema version changed unexpectedly"
                )

            if version == 1:
                prepared = prepare_recovery_migration(
                    snapshot, target_schema_version=2,
                    key_id=signing_key_id, signer=signer,
                )
                steps.append(prepared)
                apply_shadow(lambda: _apply_recovery_schema_v2(shadow))

            elif version == 2:
                prepared = prepare_recovery_migration_v2_to_v3(
                    snapshot,
                    legacy_record_verifier=legacy_verifier,
                    legacy_record_key_id=legacy_key_id,
                    signing_key_id=signing_key_id,
                    signer=signer,
                )
                steps.append(prepared)
                anchors = tuple(
                    (
                        item.record_id, item.prefix_last_event_id,
                        item.prefix_record_version, item.prefix_digest,
                        item.key_id, item.anchored_at, item.authenticator,
                    )
                    for item in prepared.anchors
                )
                apply_shadow(lambda: _apply_recovery_schema_v3(shadow, anchors))

            elif version == 3:
                prepared = prepare_recovery_migration_v3_to_v4(
                    snapshot, anchor_verifiers=verifiers,
                    signing_key_id=signing_key_id, signer=signer,
                )
                steps.append(prepared)
                heads = tuple(
                    (
                        item.record_id, item.last_event_id,
                        item.last_record_version, item.chain_digest,
                        item.key_id, item.authenticator,
                    )
                    for item in prepared.heads
                )
                apply_shadow(lambda: _apply_recovery_schema_v4(shadow, heads))

            elif version == 4:
                prepared = prepare_recovery_migration_v4_to_v5(
                    snapshot, verifiers=verifiers,
                    signing_key_id=signing_key_id, signer=signer,
                )
                steps.append(prepared)
                apply_shadow(lambda: _apply_recovery_schema_v5(
                    shadow, prepared.record_key_ids,
                ))

            elif version == 5:
                prepared = prepare_recovery_migration_v5_to_v6(
                    snapshot, verifiers=verifiers,
                    signing_key_id=signing_key_id, signer=signer,
                )
                steps.append(prepared)
                heads = tuple(
                    (
                        item.record_id, item.event_count,
                        item.last_event_id, item.identity_digest,
                        item.key_id, item.authenticator,
                    )
                    for item in prepared.heads
                )
                apply_shadow(lambda: _apply_recovery_schema_v6(
                    shadow, heads, preserve_existing=False,
                ))

            elif version == 6:
                prepared = prepare_recovery_migration(
                    snapshot, target_schema_version=7,
                    key_id=signing_key_id, signer=signer,
                )
                steps.append(prepared)
                high_water = _snapshot_event_id_high_water(snapshot)
                apply_shadow(lambda: _apply_recovery_schema_v7(
                    shadow, high_water,
                ))

            version = shadow.execute("PRAGMA user_version").fetchone()[0]

        return prepare_recovery_migration_sequence(
            tuple(steps), sequence_key_id=signing_key_id, signer=signer,
        )
    finally:
        shadow.close()

def migrate_recovery_database(
    connection: sqlite3.Connection,
    *,
    database_id: str,
    signing_key_id: str,
    signer: RemotePreparedCallSigner,
    verifiers: tuple[tuple[str, LocalPreparedCallVerifier], ...],
    legacy_record_key_id: str,
    legacy_record_verifiers: tuple[tuple[str, LocalPreparedCallVerifier], ...],
) -> int:
    """Explicitly prepare and atomically migrate a v1-v6 recovery database to v7.

    This is the host-invoked migration entry point. It never opens a Store,
    selects a database identity, resolves keys, or falls back to legacy
    per-version migrations. All remote signing is completed by preparation
    before the apply coordinator acquires its single SQLite write transaction.
    """
    if not isinstance(connection, sqlite3.Connection):
        raise TypeError("connection must be a sqlite3.Connection")
    if connection.in_transaction:
        raise RuntimeError("explicit recovery migration requires an idle connection")
    for name, value in (
        ("database_id", database_id),
        ("signing_key_id", signing_key_id),
        ("legacy_record_key_id", legacy_record_key_id),
    ):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{name} must be a non-empty string")
    if not isinstance(verifiers, tuple) or not isinstance(legacy_record_verifiers, tuple):
        raise TypeError("verifier inventories must be tuples")
    # Validate all caller-supplied trust roots before invoking the signer.
    for inventory_name, inventory in (
        ("verifiers", verifiers),
        ("legacy_record_verifiers", legacy_record_verifiers),
    ):
        ids = [item[0] for item in inventory]
        if ids != sorted(ids) or len(ids) != len(set(ids)):
            raise ValueError(f"{inventory_name} must be unique and sorted by key_id")
        for key_id, verifier in inventory:
            if (
                not isinstance(key_id, str) or not key_id
                or getattr(verifier, "key_id", None) != key_id
                or not callable(getattr(verifier, "verify", None))
            ):
                raise ValueError(f"{inventory_name} contains an invalid exact-key verifier")
    if legacy_record_key_id != signing_key_id:
        raise ValueError(
            "schema v3 requires legacy_record_key_id to equal signing_key_id"
        )
    if signing_key_id not in dict(verifiers):
        raise ValueError("migration signing verifier is unavailable")
    if legacy_record_key_id not in dict(legacy_record_verifiers):
        raise ValueError("legacy record verifier is unavailable")

    prepared = prepare_full_recovery_migration_sequence(
        connection,
        database_id=database_id,
        signing_key_id=signing_key_id,
        signer=signer,
        verifiers=verifiers,
        legacy_record_key_id=legacy_record_key_id,
    )
    return apply_recovery_migration_sequence(
        connection,
        prepared,
        verifiers=verifiers,
        legacy_record_verifiers=legacy_record_verifiers,
    )
