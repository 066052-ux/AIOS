"""M052 F7K production fencing-token authority provider contract.

This module defines data contracts and fail-closed validation only. It does
not implement a distributed consensus service, durable authority, signatures,
or production lease storage.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable


class FencingAuthorityError(RuntimeError):
    """Reject invalid authority contracts, grants, or handoff evidence."""


class FencingAuthorityUnavailable(FencingAuthorityError):
    """The authority cannot establish current lease ownership; fail closed."""


@dataclass(frozen=True, slots=True)
class FencingScope:
    tenant_ref: str
    stream_ref: str
    fencing_domain: str


@dataclass(frozen=True, slots=True)
class LeaseRequest:
    scope: FencingScope
    owner_id: str
    owner_region: str
    target_region: str
    drill_id: str
    idempotency_key: str
    ttl_seconds: int


@dataclass(frozen=True, slots=True)
class LeaseGrant:
    scope: FencingScope
    lease_id: str
    owner_id: str
    owner_region: str
    target_region: str
    drill_id: str
    idempotency_key: str
    fencing_token: int
    lease_epoch: int
    owner_generation: int
    authority_term: int
    issued_at_epoch: int
    expires_at_epoch: int
    proof: str


@dataclass(frozen=True, slots=True)
class LeaseValidation:
    is_current: bool
    checked_at_epoch: int
    current_fencing_token: int
    current_lease_id: str | None
    lease_epoch: int
    authority_term: int
    reason_code: str
    proof: str


@dataclass(frozen=True, slots=True)
class LeaseRevocation:
    revoked: bool
    lease_id: str
    fencing_token: int
    revoked_at_epoch: int
    authority_term: int
    proof: str


@runtime_checkable
class FencingTokenAuthority(Protocol):
    """Provider contract; every operation must be linearizable per scope.

    Implementations must persist token/epoch/idempotency state durably and
    consistently across authority failover. The authority must use its own
    trusted clock; callers cannot supply the authoritative current time.
    """

    def acquire_lease(self, request: LeaseRequest) -> LeaseGrant:
        """Atomically claim an unowned/expired scope and issue a higher token."""

    def renew_lease(
        self, grant: LeaseGrant, *, idempotency_key: str, ttl_seconds: int
    ) -> LeaseGrant:
        """Renew the same live owner lease without decreasing its fencing token."""

    def validate_lease(self, grant: LeaseGrant) -> LeaseValidation:
        """Return a current, authenticated ownership decision using authority time."""

    def revoke_lease(
        self, grant: LeaseGrant, *, idempotency_key: str
    ) -> LeaseRevocation:
        """Idempotently revoke the exact lease; never revoke a successor lease."""


def _text(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise FencingAuthorityError(f"{field} must be a non-empty string")
    return value


def _positive_int(value: object, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise FencingAuthorityError(f"{field} must be a positive integer")
    return value


def validate_scope(scope: object) -> FencingScope:
    if not isinstance(scope, FencingScope):
        raise FencingAuthorityError("scope must be a FencingScope")
    _text(scope.tenant_ref, "tenant_ref")
    _text(scope.stream_ref, "stream_ref")
    _text(scope.fencing_domain, "fencing_domain")
    return scope


def validate_lease_request(request: object) -> LeaseRequest:
    if not isinstance(request, LeaseRequest):
        raise FencingAuthorityError("request must be a LeaseRequest")
    validate_scope(request.scope)
    for field in ("owner_id", "owner_region", "target_region", "drill_id",
                  "idempotency_key"):
        _text(getattr(request, field), field)
    _positive_int(request.ttl_seconds, "ttl_seconds")
    if request.owner_region == request.target_region:
        raise FencingAuthorityError("owner and target regions must differ")
    return request


def validate_lease_grant(grant: object) -> LeaseGrant:
    if not isinstance(grant, LeaseGrant):
        raise FencingAuthorityError("authority must return a LeaseGrant")
    validate_scope(grant.scope)
    for field in ("lease_id", "owner_id", "owner_region", "target_region",
                  "drill_id", "idempotency_key", "proof"):
        _text(getattr(grant, field), field)
    for field in ("fencing_token", "lease_epoch", "owner_generation",
                  "authority_term", "issued_at_epoch", "expires_at_epoch"):
        _positive_int(getattr(grant, field), field)
    if grant.expires_at_epoch <= grant.issued_at_epoch:
        raise FencingAuthorityError("lease expiry must follow issue time")
    if grant.owner_region == grant.target_region:
        raise FencingAuthorityError("owner and target regions must differ")
    return grant


def validate_lease_validation(result: object, grant: LeaseGrant) -> LeaseValidation:
    validate_lease_grant(grant)
    if not isinstance(result, LeaseValidation):
        raise FencingAuthorityError("authority must return a LeaseValidation")
    if not isinstance(result.is_current, bool):
        raise FencingAuthorityError("is_current must be a boolean")
    _positive_int(result.checked_at_epoch, "checked_at_epoch")
    _positive_int(result.current_fencing_token, "current_fencing_token")
    _positive_int(result.lease_epoch, "lease_epoch")
    _positive_int(result.authority_term, "authority_term")
    _text(result.reason_code, "reason_code")
    _text(result.proof, "proof")
    if result.checked_at_epoch < grant.issued_at_epoch:
        raise FencingAuthorityError("validation time precedes lease issuance")
    if result.current_fencing_token < grant.fencing_token:
        raise FencingAuthorityError("authority fencing token rolled back")
    if result.lease_epoch < grant.lease_epoch:
        raise FencingAuthorityError("authority lease epoch rolled back")
    if result.authority_term < grant.authority_term:
        raise FencingAuthorityError("authority term rolled back")
    if result.is_current:
        if result.reason_code != "current":
            raise FencingAuthorityError("current lease must use reason_code=current")
        if result.current_lease_id != grant.lease_id:
            raise FencingAuthorityError("current lease identity does not match grant")
        if result.current_fencing_token != grant.fencing_token:
            raise FencingAuthorityError("current fencing token does not match grant")
        if result.lease_epoch != grant.lease_epoch:
            raise FencingAuthorityError("current lease epoch does not match grant")
    elif result.reason_code not in {"expired", "revoked", "superseded"}:
        raise FencingAuthorityError("non-current lease reason is not an authoritative terminal state")
    elif result.reason_code in {"expired", "revoked"}:
        if result.current_lease_id != grant.lease_id:
            raise FencingAuthorityError("expired/revoked status is not bound to the exact lease")
        if result.current_fencing_token != grant.fencing_token:
            raise FencingAuthorityError("expired/revoked status token does not match the lease")
    elif result.reason_code == "superseded":
        if result.current_fencing_token <= grant.fencing_token:
            raise FencingAuthorityError("superseded lease must have a higher current token")
        if result.current_lease_id == grant.lease_id:
            raise FencingAuthorityError("superseded lease still owns the current lease identity")
    return result


def validate_lease_handoff(
    previous: LeaseGrant,
    previous_validation: LeaseValidation,
    successor: LeaseGrant,
) -> LeaseGrant:
    """Prove the old lease is terminal before accepting a higher-epoch successor.

    A provider outage, unknown status, or still-current previous lease is never
    sufficient evidence to transfer writer ownership.
    """
    validate_lease_grant(previous)
    validate_lease_validation(previous_validation, previous)
    validate_lease_grant(successor)
    if previous_validation.is_current:
        raise FencingAuthorityError("previous owner lease is still current")
    if previous_validation.reason_code not in {"expired", "revoked", "superseded"}:
        raise FencingAuthorityError("previous owner lease is not proven terminal")
    if successor.scope != previous.scope:
        raise FencingAuthorityError("successor fencing scope does not match previous lease")
    if successor.owner_id == previous.owner_id:
        raise FencingAuthorityError("successor owner must differ from previous owner")
    if successor.owner_region == previous.owner_region:
        raise FencingAuthorityError("successor owner region must differ from previous owner")
    if successor.fencing_token <= previous.fencing_token:
        raise FencingAuthorityError("successor fencing token must strictly increase")
    if successor.lease_epoch <= previous.lease_epoch:
        raise FencingAuthorityError("successor lease epoch must strictly increase")
    if successor.owner_generation <= previous.owner_generation:
        raise FencingAuthorityError("successor owner generation must strictly increase")
    if successor.authority_term < previous.authority_term:
        raise FencingAuthorityError("authority term must not roll back")
    if successor.issued_at_epoch < previous.issued_at_epoch:
        raise FencingAuthorityError("successor issue time must not precede previous lease")
    return successor


def validate_revocation(result: object, grant: LeaseGrant) -> LeaseRevocation:
    validate_lease_grant(grant)
    if not isinstance(result, LeaseRevocation):
        raise FencingAuthorityError("authority must return a LeaseRevocation")
    if not isinstance(result.revoked, bool):
        raise FencingAuthorityError("revoked must be a boolean")
    _text(result.lease_id, "lease_id")
    _positive_int(result.fencing_token, "fencing_token")
    _positive_int(result.revoked_at_epoch, "revoked_at_epoch")
    _positive_int(result.authority_term, "authority_term")
    _text(result.proof, "proof")
    if result.lease_id != grant.lease_id or result.fencing_token != grant.fencing_token:
        raise FencingAuthorityError("revocation does not bind the exact lease grant")
    if result.authority_term < grant.authority_term:
        raise FencingAuthorityError("revocation authority term rolled back")
    if result.revoked_at_epoch < grant.issued_at_epoch:
        raise FencingAuthorityError("revocation time precedes lease issuance")
    if result.revoked is not True:
        raise FencingAuthorityError("authority did not confirm revocation")
    return result


__all__ = [
    "FencingAuthorityError", "FencingAuthorityUnavailable",
    "FencingScope", "LeaseRequest", "LeaseGrant", "LeaseValidation",
    "LeaseRevocation", "FencingTokenAuthority", "validate_scope",
    "validate_lease_request", "validate_lease_grant",
    "validate_lease_validation", "validate_lease_handoff",
    "validate_revocation",
]
