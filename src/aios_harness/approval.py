"""Action-scoped, expiring, single-use approval service (H004)."""
from __future__ import annotations

import uuid
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from enum import Enum
from math import isfinite
from threading import RLock
from typing import Protocol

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
