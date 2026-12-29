"""Action-scoped, expiring, single-use approval service (H004)."""
from __future__ import annotations

import json
import sqlite3
import uuid
from pathlib import Path
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from enum import Enum
from math import isfinite
from threading import RLock
from typing import Protocol

from .contracts import SideEffectClass
from .gateway import (
    PermissionDecision, PermissionEffect, PermissionRequest,
)


class ApprovalError(RuntimeError):
    """Base class for approval lifecycle errors."""


class ApprovalNotFound(ApprovalError):
    pass


class ApprovalStateError(ApprovalError):
    pass


class ApprovalExpired(ApprovalError):
    pass


class SelfApprovalDenied(ApprovalError):
    pass


class ApprovalAuthorizationDenied(ApprovalError):
    pass


class ApprovalVersionConflict(ApprovalError):
    pass


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    REVOKED = "revoked"
    EXPIRED = "expired"
    CONSUMED = "consumed"


class ApprovalEventType(str, Enum):
    CREATED = "created"
    APPROVED = "approved"
    REJECTED = "rejected"
    REVOKED = "revoked"
    EXPIRED = "expired"
    CONSUMED = "consumed"
    VERIFICATION_DENIED = "verification_denied"


def _aware(value: datetime, name: str) -> None:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware")


@dataclass(frozen=True)
class ApprovalRecord:
    approval_ref: str
    permission_request: PermissionRequest
    decision_ref: str
    requested_by: str
    requested_at: datetime
    expires_at: datetime
    status: ApprovalStatus = ApprovalStatus.PENDING
    version: int = 0
    approved_by: str | None = None
    approved_at: datetime | None = None
    closed_by: str | None = None
    closed_at: datetime | None = None
    consumed_at: datetime | None = None

    def __post_init__(self) -> None:
        for name in ("approval_ref", "decision_ref", "requested_by"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if not isinstance(self.permission_request, PermissionRequest):
            raise ValueError("permission_request must be a PermissionRequest")
        _aware(self.requested_at, "requested_at")
        _aware(self.expires_at, "expires_at")
        if self.expires_at <= self.requested_at:
            raise ValueError("expires_at must be later than requested_at")
        if not isinstance(self.status, ApprovalStatus):
            raise ValueError("status must be an ApprovalStatus")
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 0:
            raise ValueError("version must be a non-negative integer")
        for name in ("approved_at", "closed_at", "consumed_at"):
            value = getattr(self, name)
            if value is not None:
                _aware(value, name)


@dataclass(frozen=True)
class ApprovalEvent:
    event_id: str
    approval_ref: str
    event_type: ApprovalEventType
    actor_ref: str
    at: datetime
    record_version: int
    reason_code: str
    binding_digest: str

    def __post_init__(self) -> None:
        for name in ("event_id", "approval_ref", "actor_ref", "reason_code", "binding_digest"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if not isinstance(self.event_type, ApprovalEventType):
            raise ValueError("event_type must be an ApprovalEventType")
        _aware(self.at, "at")
        if isinstance(self.record_version, bool) or not isinstance(self.record_version, int) or self.record_version < 0:
            raise ValueError("record_version must be a non-negative integer")


class ApprovalActorAuthorizer(Protocol):
    def can_approve(self, actor_ref: str, record: ApprovalRecord) -> bool: ...
    def can_revoke(self, actor_ref: str, record: ApprovalRecord) -> bool: ...


class ApprovalStore(Protocol):
    def create(self, record: ApprovalRecord, event: ApprovalEvent) -> None: ...
    def get(self, approval_ref: str) -> ApprovalRecord | None: ...
    def transition(
        self, approval_ref: str, *, expected_version: int,
        updated: ApprovalRecord, event: ApprovalEvent,
    ) -> None: ...
    def consume(
        self, approval_ref: str, *, request: PermissionRequest,
        decision_ref: str, at: datetime, actor_ref: str,
    ) -> bool: ...
    def list_events(self, approval_ref: str | None = None) -> tuple[ApprovalEvent, ...]: ...


class InMemoryApprovalStore:
    """Thread-safe process-local store; records do not survive process restart."""

    def __init__(self) -> None:
        self._records: dict[str, ApprovalRecord] = {}
        self._events: list[ApprovalEvent] = []
        self._lock = RLock()

    def create(self, record: ApprovalRecord, event: ApprovalEvent) -> None:
        with self._lock:
            if record.approval_ref in self._records:
                raise ApprovalStateError("approval_ref already exists")
            if record.version != 0 or event.record_version != 0:
                raise ApprovalStateError("new approval must start at version 0")
            self._records[record.approval_ref] = record
            self._events.append(event)

    def get(self, approval_ref: str) -> ApprovalRecord | None:
        with self._lock:
            return self._records.get(approval_ref)

    def transition(
        self, approval_ref: str, *, expected_version: int,
        updated: ApprovalRecord, event: ApprovalEvent,
    ) -> None:
        with self._lock:
            current = self._records.get(approval_ref)
            if current is None:
                raise ApprovalNotFound(approval_ref)
            if current.version != expected_version:
                raise ApprovalVersionConflict(
                    f"approval version conflict: expected {expected_version}, current {current.version}"
                )
            if updated.approval_ref != approval_ref or updated.version != current.version + 1:
                raise ApprovalVersionConflict("approval transition must increment the current version exactly once")
            if event.approval_ref != approval_ref or event.record_version != updated.version:
                raise ApprovalStateError("audit event does not match the updated approval record")
            self._records[approval_ref] = updated
            self._events.append(event)

    def consume(
        self, approval_ref: str, *, request: PermissionRequest,
        decision_ref: str, at: datetime, actor_ref: str,
    ) -> bool:
        _aware(at, "at")
        with self._lock:
            current = self._records.get(approval_ref)
            if current is None:
                return False
            if current.status is not ApprovalStatus.APPROVED:
                self._events.append(self._event(
                    current, ApprovalEventType.VERIFICATION_DENIED, actor_ref, at,
                    current.version, "approval_not_approved",
                ))
                return False
            if at >= current.expires_at:
                updated = replace(
                    current, status=ApprovalStatus.EXPIRED, version=current.version + 1,
                    closed_by=actor_ref, closed_at=at,
                )
                self._records[approval_ref] = updated
                self._events.append(self._event(
                    updated, ApprovalEventType.EXPIRED, actor_ref, at,
                    updated.version, "approval_expired",
                ))
                return False
            if current.permission_request != request or current.decision_ref != decision_ref:
                self._events.append(self._event(
                    current, ApprovalEventType.VERIFICATION_DENIED, actor_ref, at,
                    current.version, "approval_binding_mismatch",
                ))
                return False
            updated = replace(
                current, status=ApprovalStatus.CONSUMED, version=current.version + 1,
                consumed_at=at,
            )
            self._records[approval_ref] = updated
            self._events.append(self._event(
                updated, ApprovalEventType.CONSUMED, actor_ref, at,
                updated.version, "approval_consumed_once",
            ))
            return True

    def list_events(self, approval_ref: str | None = None) -> tuple[ApprovalEvent, ...]:
        with self._lock:
            if approval_ref is None:
                return tuple(self._events)
            return tuple(event for event in self._events if event.approval_ref == approval_ref)

    @staticmethod
    def _event(
        record: ApprovalRecord, event_type: ApprovalEventType,
        actor_ref: str, at: datetime, version: int, reason_code: str,
    ) -> ApprovalEvent:
        return ApprovalEvent(
            event_id=uuid.uuid4().hex,
            approval_ref=record.approval_ref,
            event_type=event_type,
            actor_ref=actor_ref,
            at=at,
            record_version=version,
            reason_code=reason_code,
            binding_digest=record.permission_request.request_digest,
        )


class ApprovalService:
    """Approval lifecycle and H003 ApprovalVerifier implementation."""

    def __init__(
        self,
        authorizer: ApprovalActorAuthorizer,
        *,
        store: ApprovalStore | None = None,
        max_ttl_seconds: float = 3600.0,
        default_ttl_seconds: float = 600.0,
        allow_self_approval: bool = False,
    ) -> None:
        if not callable(getattr(authorizer, "can_approve", None)) or not callable(
            getattr(authorizer, "can_revoke", None)
        ):
            raise ValueError("authorizer must implement can_approve and can_revoke")
        for name, value in (
            ("max_ttl_seconds", max_ttl_seconds),
            ("default_ttl_seconds", default_ttl_seconds),
        ):
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not isfinite(value) or value <= 0:
                raise ValueError(f"{name} must be finite and positive")
        if default_ttl_seconds > max_ttl_seconds:
            raise ValueError("default_ttl_seconds cannot exceed max_ttl_seconds")
        if not isinstance(allow_self_approval, bool):
            raise ValueError("allow_self_approval must be a boolean")
        self._authorizer = authorizer
        self._store = store or InMemoryApprovalStore()
        self._max_ttl_seconds = float(max_ttl_seconds)
        self._default_ttl_seconds = float(default_ttl_seconds)
        self._allow_self_approval = allow_self_approval

    def create_request(
        self,
        request: PermissionRequest,
        decision: PermissionDecision,
        *,
        requested_by: str,
        ttl_seconds: float | None = None,
        at: datetime | None = None,
    ) -> ApprovalRecord:
        if not isinstance(request, PermissionRequest) or not isinstance(decision, PermissionDecision):
            raise ValueError("request and decision must be typed permission contracts")
        if decision.effect is not PermissionEffect.REQUIRE_APPROVAL:
            raise ApprovalStateError("only REQUIRE_APPROVAL decisions can create approval requests")
        if requested_by != request.actor_ref:
            raise ApprovalStateError("approval requester must match the authenticated task actor")
        if not self._decision_matches_request(request, decision):
            raise ApprovalStateError("permission decision does not bind to the requested action")
        ttl = self._default_ttl_seconds if ttl_seconds is None else ttl_seconds
        if isinstance(ttl, bool) or not isinstance(ttl, (int, float)) or not isfinite(ttl) or ttl <= 0:
            raise ValueError("ttl_seconds must be finite and positive")
        if ttl > self._max_ttl_seconds:
            raise ValueError("ttl_seconds exceeds max_ttl_seconds")
        now = self._now(at)
        record = ApprovalRecord(
            approval_ref=f"approval:{uuid.uuid4().hex}",
            permission_request=request,
            decision_ref=decision.decision_ref,
            requested_by=requested_by,
            requested_at=now,
            expires_at=now + timedelta(seconds=ttl),
        )
        event = self._make_event(
            record, ApprovalEventType.CREATED, requested_by, now, 0, "approval_requested"
        )
        self._store.create(record, event)
        return record

    def approve(
        self, approval_ref: str, *, approver_ref: str,
        at: datetime | None = None,
    ) -> ApprovalRecord:
        record, now = self._pending(approval_ref, at)
        if not self._allow_self_approval and approver_ref == record.requested_by:
            raise SelfApprovalDenied("requester cannot approve their own consequential action")
        if not self._authorized("can_approve", approver_ref, record):
            raise ApprovalAuthorizationDenied("actor is not authorized to approve this action")
        updated = replace(
            record, status=ApprovalStatus.APPROVED, version=record.version + 1,
            approved_by=approver_ref, approved_at=now,
        )
        event = self._make_event(
            updated, ApprovalEventType.APPROVED, approver_ref, now,
            updated.version, "approval_granted",
        )
        self._store.transition(
            approval_ref, expected_version=record.version, updated=updated, event=event
        )
        return updated

    def reject(
        self, approval_ref: str, *, approver_ref: str,
        reason_code: str = "approval_rejected", at: datetime | None = None,
    ) -> ApprovalRecord:
        record, now = self._pending(approval_ref, at)
        if not self._authorized("can_approve", approver_ref, record):
            raise ApprovalAuthorizationDenied("actor is not authorized to reject this action")
        updated = replace(
            record, status=ApprovalStatus.REJECTED, version=record.version + 1,
            closed_by=approver_ref, closed_at=now,
        )
        event = self._make_event(
            updated, ApprovalEventType.REJECTED, approver_ref, now,
            updated.version, reason_code,
        )
        self._store.transition(
            approval_ref, expected_version=record.version, updated=updated, event=event
        )
        return updated

    def revoke(
        self, approval_ref: str, *, actor_ref: str,
        reason_code: str = "approval_revoked", at: datetime | None = None,
    ) -> ApprovalRecord:
        record = self._get(approval_ref)
        now = self._now(at)
        if record.status not in {ApprovalStatus.PENDING, ApprovalStatus.APPROVED}:
            raise ApprovalStateError(f"cannot revoke approval in state {record.status.value}")
        if not self._authorized("can_revoke", actor_ref, record):
            raise ApprovalAuthorizationDenied("actor is not authorized to revoke this approval")
        updated = replace(
            record, status=ApprovalStatus.REVOKED, version=record.version + 1,
            closed_by=actor_ref, closed_at=now,
        )
        event = self._make_event(
            updated, ApprovalEventType.REVOKED, actor_ref, now,
            updated.version, reason_code,
        )
        self._store.transition(
            approval_ref, expected_version=record.version, updated=updated, event=event
        )
        return updated

    def expire_if_due(
        self, approval_ref: str, *, at: datetime | None = None,
    ) -> ApprovalRecord:
        """Persist expiry for an approved record whose authorization window elapsed.

        The version-checked transition races safely with revoke/consume: on a
        concurrent transition, return the latest durable record instead.
        """
        now = self._now(at)
        current = self._get(approval_ref)
        if current.status is not ApprovalStatus.APPROVED or now < current.expires_at:
            return current
        updated = replace(
            current, status=ApprovalStatus.EXPIRED, version=current.version + 1,
            closed_by="approval_service", closed_at=now,
        )
        event = self._make_event(
            updated, ApprovalEventType.EXPIRED, "approval_service", now,
            updated.version, "approval_expired",
        )
        try:
            self._store.transition(
                approval_ref, expected_version=current.version,
                updated=updated, event=event,
            )
            return updated
        except ApprovalVersionConflict:
            latest = self._get(approval_ref)
            return latest

    def verify(
        self,
        approval_ref: str,
        request: PermissionRequest,
        decision: PermissionDecision,
        *,
        at: datetime | None = None,
    ) -> bool:
        if not isinstance(decision, PermissionDecision) or decision.effect is not PermissionEffect.REQUIRE_APPROVAL:
            return False
        if not self._decision_matches_request(request, decision):
            return False
        return self._store.consume(
            approval_ref,
            request=request,
            decision_ref=decision.decision_ref,
            at=self._now(at),
            actor_ref="tool_gateway",
        )

    def get(self, approval_ref: str) -> ApprovalRecord:
        return self._get(approval_ref)

    def events(self, approval_ref: str | None = None) -> tuple[ApprovalEvent, ...]:
        return self._store.list_events(approval_ref)

    def _pending(self, approval_ref: str, at: datetime | None) -> tuple[ApprovalRecord, datetime]:
        record = self._get(approval_ref)
        now = self._now(at)
        if record.status is not ApprovalStatus.PENDING:
            raise ApprovalStateError(f"approval is not pending: {record.status.value}")
        if now >= record.expires_at:
            updated = replace(
                record, status=ApprovalStatus.EXPIRED, version=record.version + 1,
                closed_by="approval_service", closed_at=now,
            )
            event = self._make_event(
                updated, ApprovalEventType.EXPIRED, "approval_service", now,
                updated.version, "approval_expired",
            )
            self._store.transition(
                approval_ref, expected_version=record.version, updated=updated, event=event
            )
            raise ApprovalExpired("approval request has expired")
        return record, now

    def _get(self, approval_ref: str) -> ApprovalRecord:
        if not isinstance(approval_ref, str) or not approval_ref.strip():
            raise ValueError("approval_ref must be a non-empty string")
        record = self._store.get(approval_ref)
        if record is None:
            raise ApprovalNotFound(approval_ref)
        return record

    def _authorized(self, method: str, actor_ref: str, record: ApprovalRecord) -> bool:
        if not isinstance(actor_ref, str) or not actor_ref.strip():
            return False
        try:
            return getattr(self._authorizer, method)(actor_ref, record) is True
        except Exception:
            return False

    @staticmethod
    def _decision_matches_request(
        request: PermissionRequest, decision: PermissionDecision
    ) -> bool:
        return (
            decision.request_digest == request.request_digest
            and decision.plan_id == request.plan_id
            and decision.plan_version == request.plan_version
            and decision.actor_ref == request.actor_ref
            and decision.scope == request.scope
            and decision.tool_name == request.tool_name
            and decision.action == request.action
            and decision.resource_ref == request.resource_ref
        )

    @staticmethod
    def _now(at: datetime | None) -> datetime:
        value = at or datetime.now(timezone.utc)
        _aware(value, "at")
        return value

    @staticmethod
    def _make_event(
        record: ApprovalRecord, event_type: ApprovalEventType,
        actor_ref: str, at: datetime, version: int, reason_code: str,
    ) -> ApprovalEvent:
        return ApprovalEvent(
            event_id=uuid.uuid4().hex,
            approval_ref=record.approval_ref,
            event_type=event_type,
            actor_ref=actor_ref,
            at=at,
            record_version=version,
            reason_code=reason_code,
            binding_digest=record.permission_request.request_digest,
        )


def _record_to_json(record: ApprovalRecord) -> str:
    request = record.permission_request
    payload = {
        "approval_ref": record.approval_ref,
        "permission_request": {
            "task_id": request.task_id,
            "plan_id": request.plan_id,
            "plan_version": request.plan_version,
            "step_id": request.step_id,
            "actor_ref": request.actor_ref,
            "scope": request.scope,
            "tool_name": request.tool_name,
            "tool_version": request.tool_version,
            "action": request.action,
            "resource_ref": request.resource_ref,
            "side_effect_class": request.side_effect_class.value,
            "arguments_digest": request.arguments_digest,
        },
        "decision_ref": record.decision_ref,
        "requested_by": record.requested_by,
        "requested_at": record.requested_at.isoformat(),
        "expires_at": record.expires_at.isoformat(),
        "status": record.status.value,
        "version": record.version,
        "approved_by": record.approved_by,
        "approved_at": record.approved_at.isoformat() if record.approved_at else None,
        "closed_by": record.closed_by,
        "closed_at": record.closed_at.isoformat() if record.closed_at else None,
        "consumed_at": record.consumed_at.isoformat() if record.consumed_at else None,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def _record_from_json(value: str) -> ApprovalRecord:
    payload = json.loads(value)
    raw = payload["permission_request"]
    request = PermissionRequest(
        task_id=raw["task_id"], plan_id=raw["plan_id"],
        plan_version=raw["plan_version"], step_id=raw["step_id"],
        actor_ref=raw["actor_ref"], scope=raw["scope"],
        tool_name=raw["tool_name"], tool_version=raw["tool_version"],
        action=raw["action"], resource_ref=raw["resource_ref"],
        side_effect_class=SideEffectClass(raw["side_effect_class"]),
        arguments_digest=raw["arguments_digest"],
    )
    parse = lambda item: datetime.fromisoformat(item) if item else None
    return ApprovalRecord(
        approval_ref=payload["approval_ref"],
        permission_request=request,
        decision_ref=payload["decision_ref"],
        requested_by=payload["requested_by"],
        requested_at=parse(payload["requested_at"]),
        expires_at=parse(payload["expires_at"]),
        status=ApprovalStatus(payload["status"]),
        version=payload["version"],
        approved_by=payload["approved_by"],
        approved_at=parse(payload["approved_at"]),
        closed_by=payload["closed_by"],
        closed_at=parse(payload["closed_at"]),
        consumed_at=parse(payload["consumed_at"]),
    )


def _event_to_json(event: ApprovalEvent) -> str:
    return json.dumps({
        "event_id": event.event_id,
        "approval_ref": event.approval_ref,
        "event_type": event.event_type.value,
        "actor_ref": event.actor_ref,
        "at": event.at.isoformat(),
        "record_version": event.record_version,
        "reason_code": event.reason_code,
        "binding_digest": event.binding_digest,
    }, sort_keys=True, separators=(",", ":"))


def _event_from_json(value: str) -> ApprovalEvent:
    payload = json.loads(value)
    return ApprovalEvent(
        event_id=payload["event_id"],
        approval_ref=payload["approval_ref"],
        event_type=ApprovalEventType(payload["event_type"]),
        actor_ref=payload["actor_ref"],
        at=datetime.fromisoformat(payload["at"]),
        record_version=payload["record_version"],
        reason_code=payload["reason_code"],
        binding_digest=payload["binding_digest"],
    )


class SQLiteApprovalStore:
    """SQLite-backed approval store with transactional single-use consumption.

    A file-backed database survives process restarts. SQLite transactions and
    compare-and-set updates serialize competing writers on the same database.
    """

    def __init__(self, database_path: str | Path) -> None:
        if not isinstance(database_path, (str, Path)) or not str(database_path).strip():
            raise ValueError("database_path must be a non-empty path")
        self.database_path = str(database_path)
        if self.database_path != ":memory:":
            Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        self._connection = sqlite3.connect(
            self.database_path, timeout=30.0, isolation_level=None,
            check_same_thread=False,
        )
        self._connection.row_factory = sqlite3.Row
        self._connection.execute("PRAGMA foreign_keys = ON")
        self._connection.execute("PRAGMA busy_timeout = 30000")
        self._connection.execute("PRAGMA journal_mode = WAL")
        self._connection.execute("PRAGMA synchronous = FULL")
        self._initialize()

    def _initialize(self) -> None:
        with self._lock:
            self._connection.executescript("""
                CREATE TABLE IF NOT EXISTS approval_records (
                    approval_ref TEXT PRIMARY KEY,
                    version INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    record_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS approval_events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    approval_ref TEXT NOT NULL,
                    event_json TEXT NOT NULL,
                    FOREIGN KEY (approval_ref) REFERENCES approval_records(approval_ref)
                );
                CREATE INDEX IF NOT EXISTS approval_events_by_ref
                    ON approval_events(approval_ref, sequence);
                CREATE TRIGGER IF NOT EXISTS approval_events_no_update
                    BEFORE UPDATE ON approval_events
                    BEGIN SELECT RAISE(ABORT, 'approval audit events are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS approval_events_no_delete
                    BEFORE DELETE ON approval_events
                    BEGIN SELECT RAISE(ABORT, 'approval audit events are append-only'); END;
            """)

    def create(self, record: ApprovalRecord, event: ApprovalEvent) -> None:
        if record.version != 0 or event.record_version != 0 or event.approval_ref != record.approval_ref:
            raise ApprovalStateError("new approval and creation event must start at version 0")
        with self._lock:
            try:
                self._connection.execute("BEGIN IMMEDIATE")
                self._connection.execute(
                    "INSERT INTO approval_records VALUES (?, ?, ?, ?)",
                    (record.approval_ref, record.version, record.status.value, _record_to_json(record)),
                )
                self._connection.execute(
                    "INSERT INTO approval_events(event_id, approval_ref, event_json) VALUES (?, ?, ?)",
                    (event.event_id, event.approval_ref, _event_to_json(event)),
                )
                self._connection.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                self._connection.execute("ROLLBACK")
                raise ApprovalStateError("approval_ref or audit event already exists") from exc
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def get(self, approval_ref: str) -> ApprovalRecord | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT record_json FROM approval_records WHERE approval_ref = ?",
                (approval_ref,),
            ).fetchone()
        return _record_from_json(row["record_json"]) if row else None

    def transition(
        self, approval_ref: str, *, expected_version: int,
        updated: ApprovalRecord, event: ApprovalEvent,
    ) -> None:
        if updated.approval_ref != approval_ref or updated.version != expected_version + 1:
            raise ApprovalVersionConflict("approval transition must increment the expected version exactly once")
        if event.approval_ref != approval_ref or event.record_version != updated.version:
            raise ApprovalStateError("audit event does not match the updated approval record")
        with self._lock:
            try:
                self._connection.execute("BEGIN IMMEDIATE")
                cursor = self._connection.execute(
                    "UPDATE approval_records SET version = ?, status = ?, record_json = ? "
                    "WHERE approval_ref = ? AND version = ?",
                    (updated.version, updated.status.value, _record_to_json(updated),
                     approval_ref, expected_version),
                )
                if cursor.rowcount != 1:
                    row = self._connection.execute(
                        "SELECT version FROM approval_records WHERE approval_ref = ?",
                        (approval_ref,),
                    ).fetchone()
                    if row is None:
                        raise ApprovalNotFound(approval_ref)
                    raise ApprovalVersionConflict(
                        f"approval version conflict: expected {expected_version}, current {row['version']}"
                    )
                self._connection.execute(
                    "INSERT INTO approval_events(event_id, approval_ref, event_json) VALUES (?, ?, ?)",
                    (event.event_id, event.approval_ref, _event_to_json(event)),
                )
                self._connection.execute("COMMIT")
            except Exception:
                if self._connection.in_transaction:
                    self._connection.execute("ROLLBACK")
                raise

    def consume(
        self, approval_ref: str, *, request: PermissionRequest,
        decision_ref: str, at: datetime, actor_ref: str,
    ) -> bool:
        _aware(at, "at")
        with self._lock:
            try:
                self._connection.execute("BEGIN IMMEDIATE")
                row = self._connection.execute(
                    "SELECT record_json FROM approval_records WHERE approval_ref = ?",
                    (approval_ref,),
                ).fetchone()
                if row is None:
                    self._connection.execute("COMMIT")
                    return False
                current = _record_from_json(row["record_json"])
                if current.status is not ApprovalStatus.APPROVED:
                    event = InMemoryApprovalStore._event(
                        current, ApprovalEventType.VERIFICATION_DENIED, actor_ref, at,
                        current.version, "approval_not_approved",
                    )
                    self._insert_event(event)
                    self._connection.execute("COMMIT")
                    return False
                if at >= current.expires_at:
                    updated = replace(
                        current, status=ApprovalStatus.EXPIRED, version=current.version + 1,
                        closed_by=actor_ref, closed_at=at,
                    )
                    self._update_record(updated, current.version)
                    self._insert_event(InMemoryApprovalStore._event(
                        updated, ApprovalEventType.EXPIRED, actor_ref, at,
                        updated.version, "approval_expired",
                    ))
                    self._connection.execute("COMMIT")
                    return False
                if current.permission_request != request or current.decision_ref != decision_ref:
                    self._insert_event(InMemoryApprovalStore._event(
                        current, ApprovalEventType.VERIFICATION_DENIED, actor_ref, at,
                        current.version, "approval_binding_mismatch",
                    ))
                    self._connection.execute("COMMIT")
                    return False
                updated = replace(
                    current, status=ApprovalStatus.CONSUMED, version=current.version + 1,
                    consumed_at=at,
                )
                self._update_record(updated, current.version)
                self._insert_event(InMemoryApprovalStore._event(
                    updated, ApprovalEventType.CONSUMED, actor_ref, at,
                    updated.version, "approval_consumed_once",
                ))
                self._connection.execute("COMMIT")
                return True
            except Exception:
                if self._connection.in_transaction:
                    self._connection.execute("ROLLBACK")
                raise

    def _update_record(self, updated: ApprovalRecord, expected_version: int) -> None:
        cursor = self._connection.execute(
            "UPDATE approval_records SET version = ?, status = ?, record_json = ? "
            "WHERE approval_ref = ? AND version = ?",
            (updated.version, updated.status.value, _record_to_json(updated),
             updated.approval_ref, expected_version),
        )
        if cursor.rowcount != 1:
            raise ApprovalVersionConflict("approval changed during atomic transition")

    def _insert_event(self, event: ApprovalEvent) -> None:
        self._connection.execute(
            "INSERT INTO approval_events(event_id, approval_ref, event_json) VALUES (?, ?, ?)",
            (event.event_id, event.approval_ref, _event_to_json(event)),
        )

    def list_events(self, approval_ref: str | None = None) -> tuple[ApprovalEvent, ...]:
        with self._lock:
            if approval_ref is None:
                rows = self._connection.execute(
                    "SELECT event_json FROM approval_events ORDER BY sequence"
                ).fetchall()
            else:
                rows = self._connection.execute(
                    "SELECT event_json FROM approval_events WHERE approval_ref = ? ORDER BY sequence",
                    (approval_ref,),
                ).fetchall()
        return tuple(_event_from_json(row["event_json"]) for row in rows)

    def close(self) -> None:
        with self._lock:
            self._connection.close()
