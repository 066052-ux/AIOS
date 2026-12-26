"""F7H approval-gated recovery authorization primitives."""
from __future__ import annotations
import hashlib, json
from datetime import datetime
from typing import Callable, Mapping, Protocol, Sequence

class RecoveryAuthorizationError(ValueError):
    """Authorization evidence is invalid, incomplete, stale or out of scope."""

class OneTimeNonceStore(Protocol):
    def consume_once(self, *, ticket_id: str, nonce: str, expires_at: str) -> bool: ...

class AuditWriter(Protocol):
    def append(self, event: Mapping[str, object]) -> str: ...

def _time(value: object, field: str) -> datetime:
    if not isinstance(value, str):
        raise RecoveryAuthorizationError(f"{field} must be an ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise RecoveryAuthorizationError(f"{field} is invalid") from exc
    if parsed.tzinfo is None:
        raise RecoveryAuthorizationError(f"{field} must include a timezone")
    return parsed

def _canonical_digest(value: Mapping[str, object]) -> str:
    try:
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise RecoveryAuthorizationError("authorization payload is not canonical JSON") from exc
    return hashlib.sha256(b"KEE-M052-F7H-v1\\x00" + encoded).hexdigest()

def authorize_recovery(*, request: Mapping[str, object],
    approvals: Sequence[Mapping[str, object]], required_roles: Sequence[str],
    quorum: int, now: str, expires_at: str,
    verify_approval: Callable[[Mapping[str, object]], bool],
    issue_ticket: Callable[[Mapping[str, object]], Mapping[str, object]]) -> dict[str, object]:
    """Validate independent approvals and issue a scope-bound signed ticket."""
    if not isinstance(request, Mapping) or not request:
        raise RecoveryAuthorizationError("request must be a non-empty object")
    required = {"tenant_ref", "stream_ref", "checkpoint_digest", "action", "operator_id", "state_digest"}
    if not required.issubset(request):
        raise RecoveryAuthorizationError("request is missing required scope fields")
    for field in required:
        if not isinstance(request[field], str) or not request[field]:
            raise RecoveryAuthorizationError(f"request.{field} must be a non-empty string")
    allowed = {"restore_from_external_checkpoint", "replay_unanchored_outbox",
               "quarantine_node", "rotate_or_revalidate_key"}
    if request["action"] not in allowed:
        raise RecoveryAuthorizationError("recovery action is not allowlisted")
    if isinstance(quorum, bool) or not isinstance(quorum, int) or quorum < 1:
        raise RecoveryAuthorizationError("quorum must be a positive integer")
    if not isinstance(required_roles, Sequence) or isinstance(required_roles, (str, bytes)) or not required_roles:
        raise RecoveryAuthorizationError("required_roles must be a non-empty sequence")
    if any(not isinstance(role, str) or not role for role in required_roles):
        raise RecoveryAuthorizationError("required roles must be non-empty strings")
    now_dt, expiry_dt = _time(now, "now"), _time(expires_at, "expires_at")
    if expiry_dt <= now_dt:
        raise RecoveryAuthorizationError("ticket expiry must be in the future")
    if (expiry_dt - now_dt).total_seconds() > 900:
        raise RecoveryAuthorizationError("ticket lifetime exceeds 15-minute policy")
    if not isinstance(approvals, Sequence) or isinstance(approvals, (str, bytes)):
        raise RecoveryAuthorizationError("approvals must be a sequence")
    seen, accepted_roles, accepted = set(), set(), []
    for approval in approvals:
        if not isinstance(approval, Mapping):
            raise RecoveryAuthorizationError("approval entries must be objects")
        approver, role = approval.get("approver_id"), approval.get("role")
        if not isinstance(approver, str) or not approver or not isinstance(role, str) or not role:
            raise RecoveryAuthorizationError("approval identity and role are required")
        if approver == request["operator_id"]:
            raise RecoveryAuthorizationError("operator cannot approve their own recovery")
        if approver in seen:
            raise RecoveryAuthorizationError("duplicate approver identity")
        if role not in required_roles:
            raise RecoveryAuthorizationError("approval role is not authorized")
        if approval.get("request_digest") != _canonical_digest(request):
            raise RecoveryAuthorizationError("approval request scope does not match")
        if approval.get("expires_at") != expires_at:
            raise RecoveryAuthorizationError("approval expiry does not match ticket expiry")
        if approval.get("approved") is not True:
            raise RecoveryAuthorizationError("approval was not explicitly granted")
        if verify_approval(approval) is not True:
            raise RecoveryAuthorizationError("approval signature/provider verification failed")
        seen.add(approver); accepted_roles.add(role)
        accepted.append({"approver_id": approver, "role": role, "approval_ref": approval.get("approval_ref")})
    if len(accepted) < quorum:
        raise RecoveryAuthorizationError("approval quorum not met")
    if not set(required_roles).issubset(accepted_roles):
        raise RecoveryAuthorizationError("required role coverage is incomplete")
    payload = {"protocol": "kee.anchor.recovery.authorization.v1",
        "request": dict(request), "request_digest": _canonical_digest(request),
        "approvals": accepted, "quorum": quorum, "required_roles": list(required_roles),
        "issued_at": now, "expires_at": expires_at}
    ticket = issue_ticket(payload)
    if not isinstance(ticket, Mapping):
        raise RecoveryAuthorizationError("ticket issuer returned an invalid response")
    if ticket.get("payload") != payload or not isinstance(ticket.get("ticket_id"), str) or not ticket["ticket_id"]:
        raise RecoveryAuthorizationError("ticket issuer did not bind the exact authorization payload")
    if not isinstance(ticket.get("nonce"), str) or not ticket["nonce"]:
        raise RecoveryAuthorizationError("ticket issuer did not provide a one-time nonce")
    if not isinstance(ticket.get("signature"), str) or not ticket["signature"]:
        raise RecoveryAuthorizationError("ticket issuer did not provide a signature")
    return dict(ticket)

def consume_recovery_authorization(*, ticket: Mapping[str, object],
    expected_scope: Mapping[str, object], current_state_digest: str, now: str,
    verify_ticket: Callable[[Mapping[str, object]], bool],
    nonce_store: OneTimeNonceStore, audit_writer: AuditWriter) -> dict[str, object]:
    """Validate, consume once and audit a ticket. Never executes recovery."""
    if not isinstance(ticket, Mapping) or ticket.get("payload") is None:
        raise RecoveryAuthorizationError("signed authorization ticket is required")
    if verify_ticket(ticket) is not True:
        raise RecoveryAuthorizationError("ticket signature/provider verification failed")
    payload = ticket["payload"]
    if not isinstance(payload, Mapping) or payload.get("protocol") != "kee.anchor.recovery.authorization.v1":
        raise RecoveryAuthorizationError("ticket protocol is invalid")
    request = payload.get("request")
    if not isinstance(request, Mapping):
        raise RecoveryAuthorizationError("ticket request is invalid")
    if dict(request) != dict(expected_scope):
        raise RecoveryAuthorizationError("ticket scope/action does not match execution request")
    if payload.get("request_digest") != _canonical_digest(request):
        raise RecoveryAuthorizationError("ticket request digest is invalid")
    if current_state_digest != request.get("state_digest"):
        raise RecoveryAuthorizationError("state changed after approval; new approval is required")
    now_dt, expiry_dt = _time(now, "now"), _time(payload.get("expires_at"), "expires_at")
    if now_dt >= expiry_dt:
        raise RecoveryAuthorizationError("authorization ticket has expired")
    ticket_id, nonce = ticket.get("ticket_id"), ticket.get("nonce")
    if not isinstance(ticket_id, str) or not ticket_id or not isinstance(nonce, str) or not nonce:
        raise RecoveryAuthorizationError("ticket id and nonce are required")
    event = {"event_type": "recovery_authorization_consumption", "ticket_id": ticket_id,
        "request_digest": payload["request_digest"], "tenant_ref": request["tenant_ref"],
        "stream_ref": request["stream_ref"], "action": request["action"],
        "consumed_at": now, "execution_performed": False}
    audit_ref = audit_writer.append(event)
    if not isinstance(audit_ref, str) or not audit_ref:
        raise RecoveryAuthorizationError("audit provider did not confirm durable append")
    if nonce_store.consume_once(ticket_id=ticket_id, nonce=nonce,
                                expires_at=payload["expires_at"]) is not True:
        raise RecoveryAuthorizationError("ticket nonce already consumed or unavailable")
    return {"authorized": True, "ticket_id": ticket_id, "audit_ref": audit_ref,
            "execution_performed": False, "state_digest": current_state_digest}

__all__ = ["RecoveryAuthorizationError", "OneTimeNonceStore", "AuditWriter",
           "authorize_recovery", "consume_recovery_authorization"]
