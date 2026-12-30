"""Authenticated durable prepared-call recovery records (H010-D3-B).

This store persists only binding metadata and digests. It never stores raw tool
arguments, credentials, adapter instances, or executable Python objects.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from enum import Enum
import hashlib
import hmac
import json
from math import isfinite
import sqlite3
from pathlib import Path
from threading import RLock
from typing import Any, Protocol


class RecoveryStoreError(RuntimeError):
    """Base error for durable prepared-call recovery storage."""


class RecoveryRecordNotFound(RecoveryStoreError):
    pass


class RecoveryVersionConflict(RecoveryStoreError):
    pass


class RecoveryTransitionError(RecoveryStoreError):
    pass


class RecoveryIntegrityError(RecoveryStoreError):
    pass


class RecoveryProtectionError(RecoveryStoreError):
    pass


class PreparedCallState(str, Enum):
    PREPARED = "prepared"
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVED = "approved"
    EXECUTION_CLAIMED = "execution_claimed"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    UNKNOWN = "unknown"
    RECONCILED = "reconciled"
    REJECTED = "rejected"
    EXPIRED = "expired"
    REVOKED = "revoked"
    ABORTED = "aborted"


_TERMINAL = {
    PreparedCallState.SUCCEEDED, PreparedCallState.FAILED,
    PreparedCallState.RECONCILED, PreparedCallState.REJECTED,
    PreparedCallState.EXPIRED, PreparedCallState.REVOKED,
    PreparedCallState.ABORTED,
}
_ALLOWED = {
    PreparedCallState.PREPARED: {PreparedCallState.AWAITING_APPROVAL, PreparedCallState.ABORTED},
    PreparedCallState.AWAITING_APPROVAL: {
        PreparedCallState.APPROVED, PreparedCallState.REJECTED,
        PreparedCallState.EXPIRED, PreparedCallState.REVOKED,
        PreparedCallState.ABORTED,
    },
    PreparedCallState.APPROVED: {PreparedCallState.EXECUTION_CLAIMED, PreparedCallState.ABORTED},
    PreparedCallState.EXECUTION_CLAIMED: {
        PreparedCallState.SUCCEEDED, PreparedCallState.FAILED, PreparedCallState.UNKNOWN,
    },
    PreparedCallState.UNKNOWN: {PreparedCallState.RECONCILED},
}


def _required(value: str, name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")


def _aware_iso(value: str, name: str) -> None:
    _required(value, name)
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"{name} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware")


@dataclass(frozen=True)
class PreparedCallRecoveryRecord:
    record_id: str
    run_id: str
    task_id: str
    plan_id: str
    plan_version: int
    step_id: str
    actor_ref: str
    scope: str
    tool_name: str
    tool_version: str
    action: str
    resource_ref: str
    tool_spec_digest: str
    argument_digest: str
    idempotency_key_digest: str | None
    side_effect_class: str
    decision_ref: str
    decision_effect: str
    decision_reason_code: str
    decision_request_digest: str
    approval_ref: str | None
    policy_version: str
    state: PreparedCallState
    version: int
    created_at: str
    updated_at: str
    reason_code: str = "created"
    adapter_idempotency_ref: str | None = None
    provider_operation_ref: str | None = None
    provider_reconciliation_outcome: str | None = None
    provider_reconciliation_digest: str | None = None
    provider_reconciliation_at: str | None = None
    schema_version: int = 1

    def __post_init__(self) -> None:
        for name in (
            "record_id", "run_id", "task_id", "plan_id", "step_id", "actor_ref",
            "scope", "tool_name", "tool_version", "action", "resource_ref",
            "tool_spec_digest", "argument_digest", "side_effect_class", "decision_ref", "decision_effect",
            "decision_reason_code", "decision_request_digest", "policy_version", "reason_code",
        ):
            _required(getattr(self, name), name)
        for name in ("approval_ref", "adapter_idempotency_ref", "provider_operation_ref", "idempotency_key_digest"):
            value = getattr(self, name)
            if value is not None:
                _required(value, name)
        if isinstance(self.plan_version, bool) or not isinstance(self.plan_version, int) or self.plan_version < 1:
            raise ValueError("plan_version must be a positive integer")
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 1:
            raise ValueError("version must be a positive integer")
        if self.schema_version != 1:
            raise ValueError("unsupported recovery record schema_version")
        if not isinstance(self.state, PreparedCallState):
            raise ValueError("state must be a PreparedCallState")
        if self.side_effect_class not in {"reversible", "consequential"}:
            raise ValueError("prepared-call recovery requires a side-effecting SideEffectClass")
        if self.decision_effect != "require_approval":
            raise ValueError("prepared-call recovery requires a REQUIRE_APPROVAL decision")
        if len(self.decision_request_digest) != 64 or any(c not in "0123456789abcdef" for c in self.decision_request_digest):
            raise ValueError("decision_request_digest must be a lowercase SHA-256 hex digest")
        binding = {
            "task_id": self.task_id, "plan_id": self.plan_id,
            "plan_version": self.plan_version, "step_id": self.step_id,
            "actor_ref": self.actor_ref, "scope": self.scope,
            "tool_name": self.tool_name, "tool_version": self.tool_version,
            "action": self.action, "resource_ref": self.resource_ref,
            "side_effect_class": self.side_effect_class,
            "arguments_digest": self.argument_digest,
        }
        expected_digest = hashlib.sha256(json.dumps(
            binding, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")).hexdigest()
        if self.decision_request_digest != expected_digest:
            raise ValueError("decision_request_digest does not match the persisted request binding")
        for name in ("created_at", "updated_at"):
            _aware_iso(getattr(self, name), name)
        if self.provider_reconciliation_outcome is not None and self.provider_reconciliation_outcome not in {"SUCCEEDED", "FAILED", "PENDING", "UNKNOWN"}:
            raise ValueError("provider_reconciliation_outcome is invalid")
        if self.provider_reconciliation_digest is not None and (
            len(self.provider_reconciliation_digest) != 64
            or any(c not in "0123456789abcdef" for c in self.provider_reconciliation_digest)
        ):
            raise ValueError("provider_reconciliation_digest must be a lowercase SHA-256 hex digest")
        if self.provider_reconciliation_at is not None:
            _aware_iso(self.provider_reconciliation_at, "provider_reconciliation_at")
        if (self.provider_reconciliation_outcome is None) != (self.provider_reconciliation_digest is None) or (self.provider_reconciliation_outcome is None) != (self.provider_reconciliation_at is None):
            raise ValueError("provider reconciliation metadata must be set atomically")
        if self.provider_reconciliation_outcome is not None:
            if self.provider_operation_ref is None:
                raise ValueError("provider reconciliation requires a provider_operation_ref")
            expected_state = {
                "SUCCEEDED": PreparedCallState.SUCCEEDED,
                "FAILED": PreparedCallState.FAILED,
                "PENDING": PreparedCallState.UNKNOWN,
                "UNKNOWN": PreparedCallState.UNKNOWN,
            }[self.provider_reconciliation_outcome]
            if self.state is not expected_state:
                raise ValueError("provider reconciliation outcome does not match recovery state")
        if datetime.fromisoformat(self.updated_at) < datetime.fromisoformat(self.created_at):
            raise ValueError("updated_at cannot precede created_at")
        for name in ("tool_spec_digest", "argument_digest"):
            digest = getattr(self, name)
            if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                raise ValueError(f"{name} must be a lowercase SHA-256 hex digest")
        if self.idempotency_key_digest is not None and (
            len(self.idempotency_key_digest) != 64
            or any(c not in "0123456789abcdef" for c in self.idempotency_key_digest)
        ):
            raise ValueError("idempotency_key_digest must be a lowercase SHA-256 hex digest")


class PreparedCallRecordProtector(Protocol):
    """Host-supplied authenticated integrity boundary for recovery records."""

    def protect(self, canonical_payload: bytes) -> bytes: ...
    def verify(self, canonical_payload: bytes, authenticator: bytes) -> bool: ...


class HMACSHA256RecordProtector:
    """HMAC-SHA256 protector; the host must supply and manage the secret key."""

    _DOMAIN = b"AIOS-H010-D3-PREPARED-CALL-RECORD-v1\0"

    def __init__(self, key: bytes) -> None:
        if not isinstance(key, bytes) or len(key) < 32:
            raise RecoveryProtectionError("protector key must contain at least 32 bytes")
        self._key = bytes(key)

    def protect(self, canonical_payload: bytes) -> bytes:
        if not isinstance(canonical_payload, bytes):
            raise TypeError("canonical_payload must be bytes")
        return hmac.new(self._key, self._DOMAIN + canonical_payload, hashlib.sha256).digest()

    def verify(self, canonical_payload: bytes, authenticator: bytes) -> bool:
        if not isinstance(authenticator, bytes):
            return False
        return hmac.compare_digest(self.protect(canonical_payload), authenticator)


def _canonical(record: PreparedCallRecoveryRecord) -> bytes:
    data = asdict(record)
    data["state"] = record.state.value
    return json.dumps(
        data, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False,
    ).encode("utf-8")


def _decode(raw: str) -> PreparedCallRecoveryRecord:
    try:
        data: dict[str, Any] = json.loads(raw)
        data["state"] = PreparedCallState(data["state"])
        return PreparedCallRecoveryRecord(**data)
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise RecoveryIntegrityError("stored recovery record is malformed or incompatible") from exc


class SQLitePreparedCallRecoveryStore:
    """SQLite CAS store with authenticated records and append-only audit events.

    A protector is mandatory. The key is never written to SQLite. Each successful
    transition and its audit event are committed in one local transaction.
    """

    SCHEMA_VERSION = 2

    def __init__(
        self, database: str, *, protector: PreparedCallRecordProtector,
        timeout_seconds: float = 10.0,
    ) -> None:
        if not isinstance(database, str) or not database.strip():
            raise ValueError("database must be a non-empty path")
        if protector is None or not callable(getattr(protector, "protect", None)) or not callable(getattr(protector, "verify", None)):
            raise RecoveryProtectionError("a host-provided record protector is required")
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be finite and positive")
        self.database = database
        self._protector = protector
        self._lock = RLock()
        if database != ":memory:":
            Path(database).parent.mkdir(parents=True, exist_ok=True)
        try:
            self._db = sqlite3.connect(database, timeout=float(timeout_seconds), isolation_level=None, check_same_thread=False)
            self._db.row_factory = sqlite3.Row
            self._db.execute("PRAGMA foreign_keys = ON")
            self._db.execute("PRAGMA busy_timeout = %d" % int(timeout_seconds * 1000))
            if database != ":memory:":
                self._db.execute("PRAGMA journal_mode = WAL")
                self._db.execute("PRAGMA synchronous = FULL")
            self._initialize()
        except sqlite3.Error as exc:
            db = getattr(self, "_db", None)
            if db is not None:
                db.close()
            raise RecoveryStoreError("unable to initialize prepared-call recovery store") from exc

    def _initialize(self) -> None:
        version = self._db.execute("PRAGMA user_version").fetchone()[0]
        if version > self.SCHEMA_VERSION:
            raise RecoveryStoreError("database schema is newer than this runtime")
        self._db.executescript("""
            CREATE TABLE IF NOT EXISTS prepared_call_recovery (
                record_id TEXT PRIMARY KEY,
                record_version INTEGER NOT NULL CHECK(record_version > 0),
                state TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                authenticator BLOB NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS prepared_call_recovery_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                record_id TEXT NOT NULL,
                record_version INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                authenticator BLOB,
                UNIQUE(record_id, record_version),
                FOREIGN KEY(record_id) REFERENCES prepared_call_recovery(record_id) ON DELETE RESTRICT
            );
            CREATE INDEX IF NOT EXISTS idx_prepared_call_recovery_events
                ON prepared_call_recovery_events(record_id, event_id);
            CREATE TRIGGER IF NOT EXISTS prepared_call_recovery_events_no_update
                BEFORE UPDATE ON prepared_call_recovery_events
                BEGIN SELECT RAISE(ABORT, 'recovery audit events are append-only'); END;
            CREATE TRIGGER IF NOT EXISTS prepared_call_recovery_events_no_delete
                BEFORE DELETE ON prepared_call_recovery_events
                BEGIN SELECT RAISE(ABORT, 'recovery audit events are append-only'); END;
        """)
        event_columns = {
            row["name"] for row in self._db.execute(
                "PRAGMA table_info(prepared_call_recovery_events)"
            ).fetchall()
        }
        if "authenticator" not in event_columns:
            self._db.execute(
                "ALTER TABLE prepared_call_recovery_events ADD COLUMN authenticator BLOB"
            )
        self._db.execute(f"PRAGMA user_version = {self.SCHEMA_VERSION}")

    def _insert_event(
        self, *, record_id: str, record_version: int, event_type: str,
        payload_json: str, created_at: str,
    ) -> None:
        canonical = json.dumps({
            "record_id": record_id,
            "record_version": record_version,
            "event_type": event_type,
            "payload_json": payload_json,
            "created_at": created_at,
        }, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        authenticator = self._protector.protect(
            b"AIOS-H010-D3-AUDIT-EVENT-v1\\0" + canonical
        )
        if not isinstance(authenticator, bytes) or not authenticator:
            raise RecoveryProtectionError("event protector must return non-empty bytes")
        self._db.execute(
            "INSERT INTO prepared_call_recovery_events(record_id, record_version, event_type, payload_json, created_at, authenticator) VALUES (?, ?, ?, ?, ?, ?)",
            (record_id, record_version, event_type, payload_json, created_at, authenticator),
        )

    def _load_row(self, row: sqlite3.Row) -> PreparedCallRecoveryRecord:
        raw = row["payload_json"]
        payload = raw.encode("utf-8")
        if not self._protector.verify(payload, row["authenticator"]):
            raise RecoveryIntegrityError("prepared-call recovery record authentication failed")
        record = _decode(raw)
        if record.record_id != row["record_id"] or record.version != row["record_version"] or record.state.value != row["state"]:
            raise RecoveryIntegrityError("recovery record does not match its database index")
        return record

    def create(self, record: PreparedCallRecoveryRecord) -> None:
        if (
            not isinstance(record, PreparedCallRecoveryRecord)
            or record.version != 1
            or record.state is not PreparedCallState.PREPARED
        ):
            raise ValueError("create requires a version-1 PREPARED recovery record")
        raw = _canonical(record).decode("utf-8")
        mac = self._protector.protect(raw.encode("utf-8"))
        if not isinstance(mac, bytes) or not mac:
            raise RecoveryProtectionError("record protector must return non-empty bytes")
        event = json.dumps({"state": record.state.value, "reason_code": record.reason_code}, sort_keys=True, separators=(",", ":"))
        with self._lock:
            try:
                self._db.execute("BEGIN IMMEDIATE")
                self._db.execute(
                    "INSERT INTO prepared_call_recovery(record_id, record_version, state, payload_json, authenticator, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (record.record_id, record.version, record.state.value, raw, mac, record.updated_at),
                )
                self._insert_event(
                    record_id=record.record_id, record_version=record.version,
                    event_type="record.created", payload_json=event,
                    created_at=record.updated_at,
                )
                self._db.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                self._db.execute("ROLLBACK")
                raise RecoveryVersionConflict("recovery record already exists") from exc
            except sqlite3.Error as exc:
                self._db.execute("ROLLBACK")
                raise RecoveryStoreError("unable to create recovery record") from exc

    def get(self, record_id: str) -> PreparedCallRecoveryRecord:
        _required(record_id, "record_id")
        with self._lock:
            row = self._db.execute("SELECT * FROM prepared_call_recovery WHERE record_id = ?", (record_id,)).fetchone()
        if row is None:
            raise RecoveryRecordNotFound(record_id)
        return self._load_row(row)

    def transition(
        self, record_id: str, *, expected_version: int, new_state: PreparedCallState,
        reason_code: str, approval_ref: str | None = None,
        adapter_idempotency_ref: str | None = None,
    ) -> PreparedCallRecoveryRecord:
        _required(record_id, "record_id")
        _required(reason_code, "reason_code")
        if isinstance(expected_version, bool) or not isinstance(expected_version, int) or expected_version < 1:
            raise ValueError("expected_version must be a positive integer")
        if not isinstance(new_state, PreparedCallState):
            raise ValueError("new_state must be a PreparedCallState")
        if approval_ref is not None:
            _required(approval_ref, "approval_ref")
        if adapter_idempotency_ref is not None:
            _required(adapter_idempotency_ref, "adapter_idempotency_ref")
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            try:
                self._db.execute("BEGIN IMMEDIATE")
                row = self._db.execute("SELECT * FROM prepared_call_recovery WHERE record_id = ?", (record_id,)).fetchone()
                if row is None:
                    raise RecoveryRecordNotFound(record_id)
                current = self._load_row(row)
                if current.version != expected_version:
                    raise RecoveryVersionConflict(
                        f"recovery version conflict: expected {expected_version}, current {current.version}"
                    )
                if new_state not in _ALLOWED.get(current.state, set()):
                    raise RecoveryTransitionError(f"invalid recovery transition: {current.state.value} -> {new_state.value}")
                if new_state in {
                    PreparedCallState.AWAITING_APPROVAL,
                    PreparedCallState.APPROVED,
                    PreparedCallState.EXECUTION_CLAIMED,
                } and not (approval_ref or current.approval_ref):
                    raise RecoveryTransitionError("approval_ref must be durably bound before approval lifecycle transitions")
                updated = replace(
                    current, state=new_state, version=current.version + 1, updated_at=now,
                    reason_code=reason_code,
                    approval_ref=approval_ref if approval_ref is not None else current.approval_ref,
                    adapter_idempotency_ref=adapter_idempotency_ref if adapter_idempotency_ref is not None else current.adapter_idempotency_ref,
                )
                raw = _canonical(updated).decode("utf-8")
                mac = self._protector.protect(raw.encode("utf-8"))
                if not isinstance(mac, bytes) or not mac:
                    raise RecoveryProtectionError("record protector must return non-empty bytes")
                event = json.dumps({
                    "from_state": current.state.value, "to_state": new_state.value,
                    "reason_code": reason_code, "approval_ref": updated.approval_ref,
                }, sort_keys=True, separators=(",", ":"))
                self._db.execute(
                    "UPDATE prepared_call_recovery SET record_version=?, state=?, payload_json=?, authenticator=?, updated_at=? WHERE record_id=? AND record_version=?",
                    (updated.version, updated.state.value, raw, mac, now, record_id, expected_version),
                )
                if self._db.execute("SELECT changes()").fetchone()[0] != 1:
                    raise RecoveryVersionConflict("recovery record changed concurrently")
                self._insert_event(
                    record_id=record_id, record_version=updated.version,
                    event_type="record.transitioned", payload_json=event, created_at=now,
                )
                self._db.execute("COMMIT")
                return updated
            except (RecoveryRecordNotFound, RecoveryVersionConflict, RecoveryTransitionError, RecoveryIntegrityError, RecoveryProtectionError):
                self._db.execute("ROLLBACK")
                raise
            except sqlite3.Error as exc:
                self._db.execute("ROLLBACK")
                raise RecoveryStoreError("transactional recovery transition failed") from exc
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def record_provider_operation_ref(
        self, record_id: str, *, expected_version: int,
        provider_operation_ref: str,
    ) -> PreparedCallRecoveryRecord:
        """Bind one opaque provider operation reference while execution is claimed."""
        _required(record_id, "record_id")
        _required(provider_operation_ref, "provider_operation_ref")
        if isinstance(expected_version, bool) or not isinstance(expected_version, int) or expected_version < 1:
            raise ValueError("expected_version must be a positive integer")
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            try:
                self._db.execute("BEGIN IMMEDIATE")
                row = self._db.execute(
                    "SELECT * FROM prepared_call_recovery WHERE record_id = ?", (record_id,)
                ).fetchone()
                if row is None:
                    raise RecoveryRecordNotFound(record_id)
                current = self._load_row(row)
                if current.version != expected_version:
                    raise RecoveryVersionConflict(
                        f"recovery version conflict: expected {expected_version}, current {current.version}"
                    )
                if current.state is not PreparedCallState.EXECUTION_CLAIMED:
                    raise RecoveryTransitionError("provider operation reference requires EXECUTION_CLAIMED state")
                if current.provider_operation_ref is not None:
                    if current.provider_operation_ref == provider_operation_ref:
                        raise RecoveryTransitionError("provider operation reference is immutable and already recorded")
                    raise RecoveryIntegrityError("provider operation reference cannot be replaced")
                updated = replace(
                    current, version=current.version + 1, updated_at=now,
                    provider_operation_ref=provider_operation_ref,
                    reason_code="provider_operation_reference_recorded",
                )
                raw = _canonical(updated).decode("utf-8")
                mac = self._protector.protect(raw.encode("utf-8"))
                if not isinstance(mac, bytes) or not mac:
                    raise RecoveryProtectionError("record protector must return non-empty bytes")
                event = json.dumps({
                    "provider_operation_ref_digest": hashlib.sha256(provider_operation_ref.encode("utf-8")).hexdigest(),
                    "state": current.state.value,
                }, sort_keys=True, separators=(",", ":"))
                self._db.execute(
                    "UPDATE prepared_call_recovery SET record_version=?, state=?, payload_json=?, authenticator=?, updated_at=? WHERE record_id=? AND record_version=?",
                    (updated.version, updated.state.value, raw, mac, now, record_id, expected_version),
                )
                if self._db.execute("SELECT changes()").fetchone()[0] != 1:
                    raise RecoveryVersionConflict("recovery record changed concurrently")
                self._insert_event(
                    record_id=record_id, record_version=updated.version,
                    event_type="provider.operation_reference_recorded", payload_json=event, created_at=now,
                )
                self._db.execute("COMMIT")
                return updated
            except (
                RecoveryRecordNotFound, RecoveryVersionConflict, RecoveryTransitionError,
                RecoveryIntegrityError, RecoveryProtectionError,
            ):
                self._db.execute("ROLLBACK")
                raise
            except sqlite3.Error as exc:
                self._db.execute("ROLLBACK")
                raise RecoveryStoreError("provider operation reference persistence failed") from exc
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def record_provider_reconciliation(
        self, record_id: str, *, expected_version: int,
        provider_operation_ref: str, outcome: str, result_digest: str,
    ) -> PreparedCallRecoveryRecord:
        """Persist one provider observation; terminal outcomes close UNKNOWN atomically."""
        _required(record_id, "record_id")
        _required(provider_operation_ref, "provider_operation_ref")
        if outcome not in {"SUCCEEDED", "FAILED", "PENDING", "UNKNOWN"}:
            raise ValueError("outcome must be a supported provider reconciliation outcome")
        if (
            not isinstance(result_digest, str) or len(result_digest) != 64
            or any(c not in "0123456789abcdef" for c in result_digest)
        ):
            raise ValueError("result_digest must be a lowercase SHA-256 hex digest")
        if isinstance(expected_version, bool) or not isinstance(expected_version, int) or expected_version < 1:
            raise ValueError("expected_version must be a positive integer")
        now = datetime.now(timezone.utc).isoformat()
        new_state = {
            "SUCCEEDED": PreparedCallState.SUCCEEDED,
            "FAILED": PreparedCallState.FAILED,
            "PENDING": PreparedCallState.UNKNOWN,
            "UNKNOWN": PreparedCallState.UNKNOWN,
        }[outcome]
        with self._lock:
            try:
                self._db.execute("BEGIN IMMEDIATE")
                row = self._db.execute(
                    "SELECT * FROM prepared_call_recovery WHERE record_id = ?", (record_id,)
                ).fetchone()
                if row is None:
                    raise RecoveryRecordNotFound(record_id)
                current = self._load_row(row)
                if current.version != expected_version:
                    raise RecoveryVersionConflict(
                        f"recovery version conflict: expected {expected_version}, current {current.version}"
                    )
                if current.state is not PreparedCallState.UNKNOWN:
                    raise RecoveryTransitionError("provider reconciliation requires an UNKNOWN recovery record")
                if current.provider_operation_ref != provider_operation_ref:
                    raise RecoveryIntegrityError("provider operation reference does not match the durable record")
                updated = replace(
                    current, state=new_state, version=current.version + 1,
                    updated_at=now, reason_code=f"provider_reconciliation_{outcome.lower()}",
                    provider_reconciliation_outcome=outcome,
                    provider_reconciliation_digest=result_digest,
                    provider_reconciliation_at=now,
                )
                raw = _canonical(updated).decode("utf-8")
                mac = self._protector.protect(raw.encode("utf-8"))
                if not isinstance(mac, bytes) or not mac:
                    raise RecoveryProtectionError("record protector must return non-empty bytes")
                event = json.dumps({
                    "outcome": outcome,
                    "result_digest": result_digest,
                    "provider_operation_ref_digest": hashlib.sha256(provider_operation_ref.encode("utf-8")).hexdigest(),
                    "from_state": current.state.value,
                    "to_state": new_state.value,
                }, sort_keys=True, separators=(",", ":"))
                self._db.execute(
                    "UPDATE prepared_call_recovery SET record_version=?, state=?, payload_json=?, authenticator=?, updated_at=? WHERE record_id=? AND record_version=?",
                    (updated.version, updated.state.value, raw, mac, now, record_id, expected_version),
                )
                if self._db.execute("SELECT changes()").fetchone()[0] != 1:
                    raise RecoveryVersionConflict("recovery record changed concurrently")
                self._insert_event(
                    record_id=record_id, record_version=updated.version,
                    event_type="provider.reconciliation_recorded", payload_json=event, created_at=now,
                )
                self._db.execute("COMMIT")
                return updated
            except (
                RecoveryRecordNotFound, RecoveryVersionConflict, RecoveryTransitionError,
                RecoveryIntegrityError, RecoveryProtectionError,
            ):
                self._db.execute("ROLLBACK")
                raise
            except sqlite3.Error as exc:
                self._db.execute("ROLLBACK")
                raise RecoveryStoreError("provider reconciliation persistence failed") from exc
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def list_events(self, record_id: str, *, after_event_id: int = 0, limit: int = 100) -> tuple[dict[str, Any], ...]:
        _required(record_id, "record_id")
        if isinstance(after_event_id, bool) or not isinstance(after_event_id, int) or after_event_id < 0:
            raise ValueError("after_event_id must be a non-negative integer")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        with self._lock:
            record_row = self._db.execute(
                "SELECT record_version FROM prepared_call_recovery WHERE record_id=?",
                (record_id,),
            ).fetchone()
            if record_row is None:
                raise RecoveryRecordNotFound(record_id)
            all_rows = self._db.execute(
                "SELECT event_id, record_id, record_version, event_type, payload_json, created_at, authenticator FROM prepared_call_recovery_events WHERE record_id=? ORDER BY record_version",
                (record_id,),
            ).fetchall()
        try:
            if len(all_rows) != record_row["record_version"] or any(
                row["record_version"] != index
                for index, row in enumerate(all_rows, start=1)
            ):
                raise RecoveryIntegrityError("recovery audit event sequence is incomplete or reordered")
            events = []
            for row in all_rows:
                if row["authenticator"] is None:
                    integrity_status = "legacy_unverified"
                else:
                    canonical = json.dumps({
                        "record_id": row["record_id"],
                        "record_version": row["record_version"],
                        "event_type": row["event_type"],
                        "payload_json": row["payload_json"],
                        "created_at": row["created_at"],
                    }, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                    if not self._protector.verify(
                        b"AIOS-H010-D3-AUDIT-EVENT-v1\\0" + canonical,
                        row["authenticator"],
                    ):
                        raise RecoveryIntegrityError(
                            f"recovery audit event authentication failed: {row['event_id']}"
                        )
                    integrity_status = "verified"
                events.append({
                    "event_id": row["event_id"], "record_id": row["record_id"],
                    "record_version": row["record_version"], "event_type": row["event_type"],
                    "payload": json.loads(row["payload_json"]), "created_at": row["created_at"],
                    "integrity_status": integrity_status,
                })
            page = [
                event for event in events
                if event["event_id"] > after_event_id
            ][:limit]
            return tuple(page)
        except json.JSONDecodeError as exc:
            raise RecoveryIntegrityError("stored recovery event JSON is malformed") from exc

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> "SQLitePreparedCallRecoveryStore":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()
