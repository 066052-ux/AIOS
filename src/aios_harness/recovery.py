"""Authenticated durable prepared-call recovery records (H010-D3-B).

This store persists only binding metadata and digests. It never stores raw tool
arguments, credentials, adapter instances, or executable Python objects.
"""
from __future__ import annotations

import base64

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
from types import MappingProxyType
from typing import Any, Mapping, Protocol

from .authentication import (
    LocalPreparedCallVerifierResolver,
    RemotePreparedCallSigner,
    prepare_authentication_bundle,
)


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


class RecoveryKeyUnavailable(RecoveryIntegrityError):
    """The exact historical key version required for verification is unavailable."""


class ReconciliationDisposition(str, Enum):
    EFFECT_CONFIRMED = "effect_confirmed"
    NO_EFFECT_CONFIRMED = "no_effect_confirmed"
    PARTIAL_EFFECT_CONFIRMED = "partial_effect_confirmed"


@dataclass(frozen=True)
class ReconciliationAttestation:
    """Immutable, signed claims binding a human reconciliation to one recovery request.

    This value object validates shape and canonicalization only. It does not
    authenticate the issuer, authorize the principal, or establish evidence truth.
    Those checks belong to a host-provided ReconciliationAttestationVerifier.
    """

    attestation_id: str
    record_id: str
    expected_record_version: int
    run_id: str
    task_id: str
    plan_id: str
    plan_version: int
    step_id: str
    tenant_scope: str
    actor_ref: str
    tool_name: str
    tool_version: str
    action: str
    resource_ref: str
    argument_digest: str
    tool_spec_digest: str
    approval_ref: str
    reconciler_principal_ref: str
    authorization_grant_ref: str
    evidence_refs: tuple[str, ...]
    evidence_manifest_digest: str
    disposition: ReconciliationDisposition
    finding_code: str
    issued_at: str
    expires_at: str
    issuer_key_id: str
    signature: bytes

    def __post_init__(self) -> None:
        for name in (
            "attestation_id", "record_id", "run_id", "task_id", "plan_id",
            "step_id", "tenant_scope", "actor_ref", "tool_name", "tool_version",
            "action", "resource_ref", "approval_ref", "reconciler_principal_ref",
            "authorization_grant_ref", "finding_code", "issuer_key_id",
        ):
            value = getattr(self, name)
            _required(value, name)
            if len(value) > 512:
                raise ValueError(f"{name} exceeds 512 characters")
        for name in ("expected_record_version", "plan_version"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        for name in ("argument_digest", "tool_spec_digest", "evidence_manifest_digest"):
            value = getattr(self, name)
            if (
                not isinstance(value, str) or len(value) != 64
                or any(char not in "0123456789abcdef" for char in value)
            ):
                raise ValueError(f"{name} must be a lowercase SHA-256 hex digest")
        if not isinstance(self.evidence_refs, tuple) or not 1 <= len(self.evidence_refs) <= 32:
            raise ValueError("evidence_refs must be a tuple containing 1 to 32 references")
        for reference in self.evidence_refs:
            _required(reference, "evidence reference")
            if len(reference) > 512:
                raise ValueError("evidence reference exceeds 512 characters")
        if len(set(self.evidence_refs)) != len(self.evidence_refs):
            raise ValueError("evidence_refs must not contain duplicates")
        if not isinstance(self.disposition, ReconciliationDisposition):
            raise ValueError("disposition must be a ReconciliationDisposition")
        _aware_iso(self.issued_at, "issued_at")
        _aware_iso(self.expires_at, "expires_at")
        if datetime.fromisoformat(self.expires_at) <= datetime.fromisoformat(self.issued_at):
            raise ValueError("expires_at must be later than issued_at")
        if not isinstance(self.signature, bytes) or not self.signature or len(self.signature) > 4096:
            raise ValueError("signature must contain 1 to 4096 bytes")

    def canonical_payload(self) -> bytes:
        """Return deterministic signed claims; the signature itself is excluded."""
        claims = {
            "attestation_id": self.attestation_id,
            "record_id": self.record_id,
            "expected_record_version": self.expected_record_version,
            "run_id": self.run_id,
            "task_id": self.task_id,
            "plan_id": self.plan_id,
            "plan_version": self.plan_version,
            "step_id": self.step_id,
            "tenant_scope": self.tenant_scope,
            "actor_ref": self.actor_ref,
            "tool_name": self.tool_name,
            "tool_version": self.tool_version,
            "action": self.action,
            "resource_ref": self.resource_ref,
            "argument_digest": self.argument_digest,
            "tool_spec_digest": self.tool_spec_digest,
            "approval_ref": self.approval_ref,
            "reconciler_principal_ref": self.reconciler_principal_ref,
            "authorization_grant_ref": self.authorization_grant_ref,
            "evidence_refs": list(self.evidence_refs),
            "evidence_manifest_digest": self.evidence_manifest_digest,
            "disposition": self.disposition.value,
            "finding_code": self.finding_code,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "issuer_key_id": self.issuer_key_id,
        }
        return json.dumps(
            claims, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode("utf-8")

    @classmethod
    def from_event_payload(cls, payload: Mapping[str, Any]) -> "ReconciliationAttestation":
        """Reconstruct and integrity-check a signed attestation from its audit payload.

        This validates canonical claims and retained signature bytes only. Issuer
        authentication, authorization, and evidence validation still require the
        host-provided verifier.
        """
        claim_fields = {
            "attestation_id", "record_id", "expected_record_version", "run_id",
            "task_id", "plan_id", "plan_version", "step_id", "tenant_scope",
            "actor_ref", "tool_name", "tool_version", "action", "resource_ref",
            "argument_digest", "tool_spec_digest", "approval_ref",
            "reconciler_principal_ref", "authorization_grant_ref", "evidence_refs",
            "evidence_manifest_digest", "disposition", "finding_code", "issued_at",
            "expires_at", "issuer_key_id",
        }
        required_fields = claim_fields | {
            "attestation_digest", "signature_b64", "signature_digest",
            "from_state", "to_state",
        }
        if not isinstance(payload, Mapping) or set(payload) != required_fields:
            raise ValueError("reconciliation audit payload has an invalid field set")
        for name in ("attestation_digest", "signature_b64", "signature_digest"):
            if not isinstance(payload[name], str):
                raise ValueError(f"reconciliation audit payload {name} must be a string")
        if not isinstance(payload["evidence_refs"], list) or any(
            not isinstance(item, str) for item in payload["evidence_refs"]
        ):
            raise ValueError("reconciliation audit payload evidence_refs must be a string list")
        try:
            signature = base64.b64decode(payload["signature_b64"], validate=True)
            attestation = cls(
                **{
                    **{name: payload[name] for name in claim_fields if name not in {
                        "evidence_refs", "disposition",
                    }},
                    "evidence_refs": tuple(payload["evidence_refs"]),
                    "disposition": ReconciliationDisposition(payload["disposition"]),
                    "signature": signature,
                }
            )
        except (TypeError, ValueError, KeyError) as exc:
            raise ValueError("reconciliation audit payload cannot reconstruct an attestation") from exc
        canonical_digest = hashlib.sha256(attestation.canonical_payload()).hexdigest()
        signature_digest = hashlib.sha256(attestation.signature).hexdigest()
        if (
            not hmac.compare_digest(canonical_digest, payload["attestation_digest"])
            or not hmac.compare_digest(signature_digest, payload["signature_digest"])
            or payload["to_state"] != PreparedCallState.RECONCILED.value
            or payload["from_state"] != PreparedCallState.UNKNOWN.value
        ):
            raise ValueError("reconciliation audit payload integrity check failed")
        return attestation


class ReconciliationAttestationVerifier(Protocol):
    """Host trust boundary for signature, identity, grant, and evidence validation."""

    def verify(
        self,
        attestation: ReconciliationAttestation,
        record: "PreparedCallRecoveryRecord",
        *,
        now: datetime,
    ) -> bool: ...


class HistoricalReconciliationAttestationVerifier(Protocol):
    """Host trust boundary for temporal verification of a committed reconciliation."""

    def verify_historical(
        self,
        attestation: ReconciliationAttestation,
        current_record: "PreparedCallRecoveryRecord",
        audit_event: Mapping[str, Any],
        *,
        verified_at: datetime,
    ) -> bool: ...


class TemporalReconciliationTrustRegistry(Protocol):
    """Host adapter for immutable, time-aware reconciliation trust records.

    Implementations must resolve exact issuer key versions, principal/grant
    policy versions, and immutable evidence versions. They must not substitute
    current mutable state for the historical state requested by these times.
    """

    def verify_issuer_key_and_signature(
        self,
        attestation: ReconciliationAttestation,
        *,
        issued_at: datetime,
        verified_at: datetime,
    ) -> bool: ...

    def verify_principal_and_grant(
        self,
        attestation: ReconciliationAttestation,
        *,
        issued_at: datetime,
        verified_at: datetime,
    ) -> bool: ...

    def verify_evidence_manifest(
        self,
        attestation: ReconciliationAttestation,
        *,
        observed_at: datetime,
        verified_at: datetime,
    ) -> bool: ...


class TemporalReconciliationAttestationVerifier:
    """Compose the three temporal trust lookups with strict fail-closed semantics.

    This is orchestration, not a registry implementation. The host must supply
    a registry backed by its KMS/HSM, identity/policy history, and immutable
    evidence store. Each lookup must return the literal boolean True.
    """

    def __init__(self, registry: TemporalReconciliationTrustRegistry) -> None:
        required = (
            "verify_issuer_key_and_signature",
            "verify_principal_and_grant",
            "verify_evidence_manifest",
        )
        if registry is None or any(
            not callable(getattr(registry, name, None)) for name in required
        ):
            raise RecoveryProtectionError(
                "temporal reconciliation trust registry is incomplete"
            )
        self._registry = registry

    def verify_historical(
        self,
        attestation: ReconciliationAttestation,
        current_record: "PreparedCallRecoveryRecord",
        audit_event: Mapping[str, Any],
        *,
        verified_at: datetime,
    ) -> bool:
        if not isinstance(attestation, ReconciliationAttestation):
            raise RecoveryProtectionError("historical attestation has an invalid type")
        if not isinstance(current_record, PreparedCallRecoveryRecord):
            raise RecoveryProtectionError("historical recovery record has an invalid type")
        if not isinstance(audit_event, Mapping):
            raise RecoveryProtectionError("historical audit event has an invalid type")
        if (
            not isinstance(verified_at, datetime)
            or verified_at.tzinfo is None
            or verified_at.utcoffset() is None
        ):
            raise RecoveryProtectionError("verified_at must be timezone-aware")

        try:
            issued_at = datetime.fromisoformat(attestation.issued_at).astimezone(timezone.utc)
            expires_at = datetime.fromisoformat(attestation.expires_at).astimezone(timezone.utc)
            event_time_value = audit_event.get("created_at")
            if not isinstance(event_time_value, str):
                raise ValueError("audit event created_at is missing")
            event_at = datetime.fromisoformat(event_time_value).astimezone(timezone.utc)
            checked_at = verified_at.astimezone(timezone.utc)
        except (TypeError, ValueError) as exc:
            raise RecoveryProtectionError("historical reconciliation timestamps are invalid") from exc

        payload = audit_event.get("payload")
        if not isinstance(payload, Mapping):
            raise RecoveryProtectionError("historical reconciliation event payload is invalid")
        record_bindings = (
            attestation.record_id == current_record.record_id,
            attestation.expected_record_version + 1 == current_record.version,
            attestation.run_id == current_record.run_id,
            attestation.task_id == current_record.task_id,
            attestation.plan_id == current_record.plan_id,
            attestation.plan_version == current_record.plan_version,
            attestation.step_id == current_record.step_id,
            attestation.tenant_scope == current_record.scope,
            attestation.actor_ref == current_record.actor_ref,
            attestation.tool_name == current_record.tool_name,
            attestation.tool_version == current_record.tool_version,
            attestation.action == current_record.action,
            attestation.resource_ref == current_record.resource_ref,
            attestation.argument_digest == current_record.argument_digest,
            attestation.tool_spec_digest == current_record.tool_spec_digest,
            attestation.approval_ref == current_record.approval_ref,
        )
        event_bindings = (
            audit_event.get("event_type") == "record.reconciled",
            audit_event.get("record_id") == current_record.record_id,
            audit_event.get("record_version") == current_record.version,
            payload.get("attestation_id") == attestation.attestation_id,
            payload.get("expected_record_version") == attestation.expected_record_version,
            payload.get("from_state") == PreparedCallState.UNKNOWN.value,
            payload.get("to_state") == PreparedCallState.RECONCILED.value,
        )
        if not all(record_bindings) or not all(event_bindings):
            return False
        if not (issued_at <= event_at <= expires_at and event_at <= checked_at):
            return False

        checks = (
            (
                self._registry.verify_issuer_key_and_signature,
                {"issued_at": issued_at, "verified_at": checked_at},
            ),
            (
                self._registry.verify_principal_and_grant,
                {"issued_at": issued_at, "verified_at": checked_at},
            ),
            (
                self._registry.verify_evidence_manifest,
                {"observed_at": issued_at, "verified_at": checked_at},
            ),
        )
        try:
            for check, time_args in checks:
                if check(attestation, **time_args) is not True:
                    return False
        except Exception as exc:
            raise RecoveryProtectionError(
                "temporal reconciliation trust lookup failed"
            ) from exc
        return True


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
    PreparedCallState.APPROVED: {
        PreparedCallState.EXECUTION_CLAIMED, PreparedCallState.EXPIRED, PreparedCallState.ABORTED,
    },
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


def _require_aware_datetime(value: datetime, name: str) -> None:
    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError(f"{name} must be a timezone-aware datetime")


def _require_sha256(value: str, name: str) -> None:
    if (
        not isinstance(value, str) or len(value) != 64
        or any(char not in "0123456789abcdef" for char in value)
    ):
        raise ValueError(f"{name} must be a lowercase SHA-256 hex digest")


@dataclass(frozen=True)
class IssuerKeyVersion:
    """Immutable issuer-key metadata for historical signature verification.

    Key bytes and cryptographic operations remain in the host KMS/HSM adapter.
    A revocation or compromise timestamp after issuance does not by itself
    invalidate a signature made before that timestamp.
    """

    key_id: str
    version: int
    algorithm: str
    key_material_digest: str
    valid_from: datetime
    valid_until: datetime | None = None
    revoked_at: datetime | None = None
    compromised_at: datetime | None = None

    def __post_init__(self) -> None:
        for name in ("key_id", "algorithm"):
            _required(getattr(self, name), name)
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 1:
            raise ValueError("version must be a positive integer")
        _require_sha256(self.key_material_digest, "key_material_digest")
        _require_aware_datetime(self.valid_from, "valid_from")
        for name in ("valid_until", "revoked_at", "compromised_at"):
            value = getattr(self, name)
            if value is not None:
                _require_aware_datetime(value, name)
        if self.valid_until is not None and self.valid_until <= self.valid_from:
            raise ValueError("valid_until must be later than valid_from")

    def valid_at_issuance(self, issued_at: datetime) -> bool:
        _require_aware_datetime(issued_at, "issued_at")
        instant = issued_at.astimezone(timezone.utc)
        start = self.valid_from.astimezone(timezone.utc)
        end = self.valid_until.astimezone(timezone.utc) if self.valid_until else None
        revoked = self.revoked_at.astimezone(timezone.utc) if self.revoked_at else None
        compromised = (
            self.compromised_at.astimezone(timezone.utc)
            if self.compromised_at else None
        )
        return (
            start <= instant
            and (end is None or instant < end)
            and (revoked is None or instant < revoked)
            and (compromised is None or instant < compromised)
        )


@dataclass(frozen=True)
class AuthorizationGrantVersion:
    """Immutable, versioned authorization grant evaluated at assertion time."""

    principal_ref: str
    grant_ref: str
    version: int
    tenant_scope: str
    policy_version: str
    allowed_actions: tuple[str, ...]
    valid_from: datetime
    valid_until: datetime | None = None
    revoked_at: datetime | None = None

    def __post_init__(self) -> None:
        for name in ("principal_ref", "grant_ref", "tenant_scope", "policy_version"):
            _required(getattr(self, name), name)
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 1:
            raise ValueError("version must be a positive integer")
        if not isinstance(self.allowed_actions, tuple) or not self.allowed_actions:
            raise ValueError("allowed_actions must be a non-empty tuple")
        for action in self.allowed_actions:
            _required(action, "allowed action")
        if len(set(self.allowed_actions)) != len(self.allowed_actions):
            raise ValueError("allowed_actions must not contain duplicates")
        _require_aware_datetime(self.valid_from, "valid_from")
        for name in ("valid_until", "revoked_at"):
            value = getattr(self, name)
            if value is not None:
                _require_aware_datetime(value, name)
        if self.valid_until is not None and self.valid_until <= self.valid_from:
            raise ValueError("valid_until must be later than valid_from")

    def valid_at_issuance(self, issued_at: datetime) -> bool:
        _require_aware_datetime(issued_at, "issued_at")
        instant = issued_at.astimezone(timezone.utc)
        start = self.valid_from.astimezone(timezone.utc)
        end = self.valid_until.astimezone(timezone.utc) if self.valid_until else None
        revoked = self.revoked_at.astimezone(timezone.utc) if self.revoked_at else None
        return (
            start <= instant
            and (end is None or instant < end)
            and (revoked is None or instant < revoked)
        )


@dataclass(frozen=True)
class EvidenceManifestVersion:
    """Immutable evidence manifest descriptor; evidence bytes live in host storage.

    Each entry is (immutable_evidence_ref, content_sha256, observed_at_iso).
    The manifest digest is SHA-256 over the canonical ordered entry list.
    """

    manifest_ref: str
    version: int
    entries: tuple[tuple[str, str, str], ...]
    manifest_digest: str

    def __post_init__(self) -> None:
        _required(self.manifest_ref, "manifest_ref")
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 1:
            raise ValueError("version must be a positive integer")
        if not isinstance(self.entries, tuple) or not self.entries:
            raise ValueError("entries must be a non-empty tuple")
        seen: set[str] = set()
        canonical_entries = []
        for entry in self.entries:
            if not isinstance(entry, tuple) or len(entry) != 3:
                raise ValueError("each evidence entry must be a 3-item tuple")
            reference, digest, observed_at = entry
            _required(reference, "evidence reference")
            if reference in seen:
                raise ValueError("evidence references must not contain duplicates")
            seen.add(reference)
            _require_sha256(digest, "evidence content digest")
            _aware_iso(observed_at, "evidence observed_at")
            parsed = datetime.fromisoformat(observed_at).astimezone(timezone.utc)
            canonical_entries.append((reference, digest, parsed.isoformat()))
        _require_sha256(self.manifest_digest, "manifest_digest")
        payload = json.dumps(
            canonical_entries, separators=(",", ":"), ensure_ascii=False,
        ).encode("utf-8")
        expected = hashlib.sha256(payload).hexdigest()
        if not hmac.compare_digest(expected, self.manifest_digest):
            raise ValueError("manifest_digest does not match canonical evidence entries")

    @classmethod
    def build(
        cls,
        manifest_ref: str,
        version: int,
        entries: tuple[tuple[str, str, str], ...],
    ) -> "EvidenceManifestVersion":
        canonical_entries = []
        for reference, digest, observed_at in entries:
            _aware_iso(observed_at, "evidence observed_at")
            canonical_entries.append((
                reference, digest,
                datetime.fromisoformat(observed_at).astimezone(timezone.utc).isoformat(),
            ))
        payload = json.dumps(
            canonical_entries, separators=(",", ":"), ensure_ascii=False,
        ).encode("utf-8")
        return cls(
            manifest_ref=manifest_ref,
            version=version,
            entries=entries,
            manifest_digest=hashlib.sha256(payload).hexdigest(),
        )


class TemporalIssuerKeyResolver:
    """Resolve exactly one issuer key version active at the requested instant.

    Returns metadata only. The host KMS/HSM must still verify the signature
    using key material whose digest matches the resolved version.
    """

    def __init__(self, versions: tuple[IssuerKeyVersion, ...]) -> None:
        if not isinstance(versions, tuple) or any(
            not isinstance(item, IssuerKeyVersion) for item in versions
        ):
            raise RecoveryProtectionError("issuer key versions must be an immutable tuple")
        self._versions = versions

    def resolve(self, key_id: str, *, issued_at: datetime) -> IssuerKeyVersion:
        _required(key_id, "key_id")
        _require_aware_datetime(issued_at, "issued_at")
        matches = tuple(
            item for item in self._versions
            if item.key_id == key_id and item.valid_at_issuance(issued_at)
        )
        if len(matches) != 1:
            raise RecoveryProtectionError(
                "issuer key version is missing or temporally ambiguous"
            )
        return matches[0]


class TemporalAuthorizationResolver:
    """Resolve one grant valid for the exact principal, tenant, action and time."""

    def __init__(self, versions: tuple[AuthorizationGrantVersion, ...]) -> None:
        if not isinstance(versions, tuple) or any(
            not isinstance(item, AuthorizationGrantVersion) for item in versions
        ):
            raise RecoveryProtectionError("authorization grant versions must be an immutable tuple")
        self._versions = versions

    def resolve(
        self,
        principal_ref: str,
        grant_ref: str,
        tenant_scope: str,
        action: str,
        *,
        issued_at: datetime,
    ) -> AuthorizationGrantVersion:
        for value, name in (
            (principal_ref, "principal_ref"), (grant_ref, "grant_ref"),
            (tenant_scope, "tenant_scope"), (action, "action"),
        ):
            _required(value, name)
        _require_aware_datetime(issued_at, "issued_at")
        matches = tuple(
            item for item in self._versions
            if item.principal_ref == principal_ref
            and item.grant_ref == grant_ref
            and item.tenant_scope == tenant_scope
            and action in item.allowed_actions
            and item.valid_at_issuance(issued_at)
        )
        if len(matches) != 1:
            raise RecoveryProtectionError(
                "authorization grant is missing, insufficient, or temporally ambiguous"
            )
        return matches[0]


class TemporalEvidenceResolver:
    """Resolve one immutable manifest matching the attested digest and references."""

    def __init__(self, versions: tuple[EvidenceManifestVersion, ...]) -> None:
        if not isinstance(versions, tuple) or any(
            not isinstance(item, EvidenceManifestVersion) for item in versions
        ):
            raise RecoveryProtectionError("evidence manifest versions must be an immutable tuple")
        self._versions = versions

    def resolve(
        self,
        manifest_digest: str,
        evidence_refs: tuple[str, ...],
        *,
        observed_at: datetime,
    ) -> EvidenceManifestVersion:
        _require_sha256(manifest_digest, "manifest_digest")
        if (
            not isinstance(evidence_refs, tuple)
            or not evidence_refs
            or any(not isinstance(reference, str) or not reference.strip() for reference in evidence_refs)
        ):
            raise RecoveryProtectionError(
                "evidence references must be non-empty strings in an immutable tuple"
            )
        if len(set(evidence_refs)) != len(evidence_refs):
            raise RecoveryProtectionError("evidence references must not contain duplicates")
        _require_aware_datetime(observed_at, "observed_at")
        expected_refs = set(evidence_refs)
        matches = []
        for item in self._versions:
            if not hmac.compare_digest(item.manifest_digest, manifest_digest):
                continue
            actual_refs = {entry[0] for entry in item.entries}
            if actual_refs != expected_refs:
                continue
            observation_times = tuple(
                datetime.fromisoformat(entry[2]).astimezone(timezone.utc)
                for entry in item.entries
            )
            if all(value <= observed_at.astimezone(timezone.utc) for value in observation_times):
                matches.append(item)
        if len(matches) != 1:
            raise RecoveryProtectionError(
                "evidence manifest is missing, temporally invalid, or ambiguous"
            )
        return matches[0]


class ResolvedTemporalReconciliationTrustAdapter:
    """Bind temporal metadata resolvers to mandatory host verification callbacks.

    The callbacks must perform real cryptographic signature verification,
    resource-level authorization/policy evaluation, and evidence-byte plus
    provenance verification. This adapter only resolves version metadata and
    enforces strict callback results; it is not a KMS, policy engine, or store.
    """

    def __init__(
        self,
        *,
        issuer_keys: TemporalIssuerKeyResolver,
        authorization: TemporalAuthorizationResolver,
        evidence: TemporalEvidenceResolver,
        verify_signature: Any,
        verify_authorization_policy: Any,
        verify_evidence_content: Any,
    ) -> None:
        if not isinstance(issuer_keys, TemporalIssuerKeyResolver):
            raise RecoveryProtectionError("issuer key resolver is required")
        if not isinstance(authorization, TemporalAuthorizationResolver):
            raise RecoveryProtectionError("authorization resolver is required")
        if not isinstance(evidence, TemporalEvidenceResolver):
            raise RecoveryProtectionError("evidence resolver is required")
        callbacks = (
            verify_signature, verify_authorization_policy, verify_evidence_content,
        )
        if any(not callable(callback) for callback in callbacks):
            raise RecoveryProtectionError("all host trust verification callbacks are required")
        self._issuer_keys = issuer_keys
        self._authorization = authorization
        self._evidence = evidence
        self._verify_signature = verify_signature
        self._verify_authorization_policy = verify_authorization_policy
        self._verify_evidence_content = verify_evidence_content

    def verify_issuer_key_and_signature(
        self,
        attestation: ReconciliationAttestation,
        *,
        issued_at: datetime,
        verified_at: datetime,
    ) -> bool:
        _require_aware_datetime(issued_at, "issued_at")
        _require_aware_datetime(verified_at, "verified_at")
        key_version = self._issuer_keys.resolve(
            attestation.issuer_key_id, issued_at=issued_at,
        )
        return self._verify_signature(attestation, key_version) is True

    def verify_principal_and_grant(
        self,
        attestation: ReconciliationAttestation,
        *,
        issued_at: datetime,
        verified_at: datetime,
    ) -> bool:
        _require_aware_datetime(issued_at, "issued_at")
        _require_aware_datetime(verified_at, "verified_at")
        grant_version = self._authorization.resolve(
            attestation.reconciler_principal_ref,
            attestation.authorization_grant_ref,
            attestation.tenant_scope,
            attestation.action,
            issued_at=issued_at,
        )
        return self._verify_authorization_policy(
            attestation, grant_version,
        ) is True

    def verify_evidence_manifest(
        self,
        attestation: ReconciliationAttestation,
        *,
        observed_at: datetime,
        verified_at: datetime,
    ) -> bool:
        _require_aware_datetime(observed_at, "observed_at")
        _require_aware_datetime(verified_at, "verified_at")
        manifest_version = self._evidence.resolve(
            attestation.evidence_manifest_digest,
            attestation.evidence_refs,
            observed_at=observed_at,
        )
        return self._verify_evidence_content(
            attestation, manifest_version, verified_at,
        ) is True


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
    schema_version: int = 1

    def __post_init__(self) -> None:
        for name in (
            "record_id", "run_id", "task_id", "plan_id", "step_id", "actor_ref",
            "scope", "tool_name", "tool_version", "action", "resource_ref",
            "tool_spec_digest", "argument_digest", "side_effect_class", "decision_ref", "decision_effect",
            "decision_reason_code", "decision_request_digest", "policy_version", "reason_code",
        ):
            _required(getattr(self, name), name)
        for name in ("approval_ref", "adapter_idempotency_ref", "idempotency_key_digest"):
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


class PreparedCallRecordVerifier(Protocol):
    """Read-only verifier for one immutable historical key version."""

    @property
    def key_id(self) -> str: ...

    def verify(self, canonical_payload: bytes, authenticator: bytes) -> bool: ...


class PreparedCallRecordProtector(PreparedCallRecordVerifier, Protocol):
    """Active host-supplied signer and verifier for newly written records."""

    def protect(self, canonical_payload: bytes) -> bytes: ...


class PreparedCallRecordKeyResolver(Protocol):
    """Resolve an exact persisted key ID; implementations must never fall back."""

    def resolve(self, key_id: str) -> PreparedCallRecordVerifier: ...


class StaticPreparedCallRecordKeyResolver:
    """Immutable exact-ID resolver, useful for tests and host-side key registries.

    This class stores verifier objects only in process memory. Production hosts
    should resolve immutable key versions from their KMS/HSM-backed registry.
    """

    def __init__(self, verifiers: Mapping[str, PreparedCallRecordVerifier]) -> None:
        if not isinstance(verifiers, Mapping) or not verifiers:
            raise RecoveryProtectionError("key resolver requires a non-empty verifier mapping")
        resolved: dict[str, PreparedCallRecordVerifier] = {}
        for key_id, verifier in verifiers.items():
            if (
                not isinstance(key_id, str) or not key_id.strip()
                or not isinstance(getattr(verifier, "key_id", None), str)
                or verifier.key_id != key_id
                or not callable(getattr(verifier, "verify", None))
            ):
                raise RecoveryProtectionError("key resolver entries must match exact verifier key IDs")
            resolved[key_id] = verifier
        self._verifiers = MappingProxyType(resolved)

    def resolve(self, key_id: str) -> PreparedCallRecordVerifier:
        if not isinstance(key_id, str) or not key_id.strip():
            raise RecoveryKeyUnavailable("recovery key ID is invalid or unavailable")
        verifier = self._verifiers.get(key_id)
        if verifier is None:
            raise RecoveryKeyUnavailable(f"recovery verification key is unavailable: {key_id}")
        if verifier.key_id != key_id:
            raise RecoveryKeyUnavailable("resolved recovery verifier key identity mismatch")
        return verifier


def _resolve_recovery_verifier(
    resolver: PreparedCallRecordKeyResolver, key_id: str,
) -> PreparedCallRecordVerifier:
    """Resolve and identity-check one exact historical key version."""
    try:
        verifier = resolver.resolve(key_id)
    except RecoveryKeyUnavailable:
        raise
    except Exception as exc:
        raise RecoveryKeyUnavailable(f"recovery verification key is unavailable: {key_id}") from exc
    if (
        verifier is None
        or not isinstance(getattr(verifier, "key_id", None), str)
        or verifier.key_id != key_id
        or not callable(getattr(verifier, "verify", None))
    ):
        raise RecoveryKeyUnavailable("resolved recovery verifier key identity mismatch")
    return verifier


class HMACSHA256RecordProtector:
    """HMAC-SHA256 protector; the host must supply and manage the secret key.

    If the host does not supply a key_id, a stable opaque fingerprint is derived
    from the high-entropy key. The identifier is not key material and cannot be
    used to authenticate data.
    """

    _DOMAIN = b"AIOS-H010-D3-PREPARED-CALL-RECORD-v1\0"
    _KEY_ID_DOMAIN = b"AIOS-H010-D3-KEY-ID-v1\0"

    def __init__(self, key: bytes, *, key_id: str | None = None) -> None:
        if not isinstance(key, bytes) or len(key) < 32:
            raise RecoveryProtectionError("protector key must contain at least 32 bytes")
        if key_id is not None and (
            not isinstance(key_id, str) or not key_id.strip() or len(key_id) > 128
        ):
            raise RecoveryProtectionError(
                "protector key_id must be a non-empty string of at most 128 characters"
            )
        self._key = bytes(key)
        fingerprint = hashlib.sha256(self._KEY_ID_DOMAIN + self._key).hexdigest()
        self._key_id = key_id if key_id is not None else f"hmac-sha256:{fingerprint}"

    @property
    def key_id(self) -> str:
        return self._key_id

    def protect(self, canonical_payload: bytes) -> bytes:
        if not isinstance(canonical_payload, bytes):
            raise TypeError("canonical_payload must be bytes")
        return hmac.new(self._key, self._DOMAIN + canonical_payload, hashlib.sha256).digest()

    def verify(self, canonical_payload: bytes, authenticator: bytes) -> bool:
        if not isinstance(authenticator, bytes):
            return False
        return hmac.compare_digest(self.protect(canonical_payload), authenticator)


_EVENT_CANONICAL_DOMAIN = b"AIOS-H010-D3-AUDIT-EVENT-CANONICAL-v1\\0"
_EVENT_AUTH_DOMAIN = b"AIOS-H010-D3-AUDIT-EVENT-AUTH-v1\\0"
_EVENT_GENESIS_DOMAIN = b"AIOS-H010-D3-AUDIT-EVENT-GENESIS-v1\\0"


def _event_genesis_digest(record_id: str) -> str:
    _required(record_id, "record_id")
    return hashlib.sha256(_EVENT_GENESIS_DOMAIN + record_id.encode("utf-8")).hexdigest()


def _canonical_event_envelope(
    *,
    record_id: str,
    record_version: int,
    event_type: str,
    payload: dict[str, Any],
    created_at: str,
    previous_digest: str,
    key_id: str,
    protocol_version: int = 1,
) -> bytes:
    """Serialize the fixed, versioned audit-event authentication envelope."""
    _required(record_id, "record_id")
    _required(event_type, "event_type")
    _required(created_at, "created_at")
    _required(key_id, "key_id")
    _aware_iso(created_at, "created_at")
    if isinstance(record_version, bool) or not isinstance(record_version, int) or record_version < 1:
        raise ValueError("record_version must be a positive integer")
    if protocol_version != 1:
        raise ValueError("unsupported audit event protocol_version")
    if not isinstance(payload, dict):
        raise ValueError("audit event payload must be an object")
    if not isinstance(previous_digest, str) or (
        len(previous_digest) != 64
        or any(character not in "0123456789abcdef" for character in previous_digest)
    ):
        raise ValueError("previous_digest must be a lowercase SHA-256 hex digest")
    envelope = {
        "created_at": created_at,
        "event_type": event_type,
        "key_id": key_id,
        "payload": payload,
        "previous_digest": previous_digest,
        "protocol_version": protocol_version,
        "record_id": record_id,
        "record_version": record_version,
    }
    try:
        return _EVENT_CANONICAL_DOMAIN + json.dumps(
            envelope, ensure_ascii=False, sort_keys=True,
            separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError("audit event payload is not canonical-JSON compatible") from exc


def _audit_event_digest(canonical_envelope: bytes) -> bytes:
    if not isinstance(canonical_envelope, bytes) or not canonical_envelope.startswith(_EVENT_CANONICAL_DOMAIN):
        raise ValueError("canonical_envelope must use the audit event domain")
    return hashlib.sha256(canonical_envelope).digest()


def _audit_event_authenticator(
    protector: PreparedCallRecordProtector, canonical_envelope: bytes, event_digest: bytes,
) -> bytes:
    if not isinstance(event_digest, bytes) or len(event_digest) != hashlib.sha256().digest_size:
        raise ValueError("event_digest must be a SHA-256 digest")
    if not canonical_envelope.startswith(_EVENT_CANONICAL_DOMAIN):
        raise ValueError("canonical_envelope must use the audit event domain")
    authenticator = protector.protect(_EVENT_AUTH_DOMAIN + canonical_envelope + event_digest)
    if not isinstance(authenticator, bytes) or not authenticator:
        raise RecoveryProtectionError("event protector must return non-empty bytes")
    return authenticator


def _verify_audit_event_authenticator(
    verifier: PreparedCallRecordVerifier,
    canonical_envelope: bytes,
    event_digest: bytes,
    authenticator: bytes,
) -> bool:
    try:
        expected_digest = _audit_event_digest(canonical_envelope)
        if not hmac.compare_digest(expected_digest, event_digest):
            return False
        return bool(verifier.verify(
            _EVENT_AUTH_DOMAIN + canonical_envelope + event_digest,
            authenticator,
        ))
    except Exception:
        return False



_EVENT_CHAIN_HEAD_DOMAIN = b"AIOS-H010-D3-EVENT-CHAIN-HEAD-v1\\0"
_EVENT_CHAIN_HEAD_AUTH_DOMAIN = b"AIOS-H010-D3-EVENT-CHAIN-HEAD-AUTH-v1\\0"


def _canonical_event_chain_head(
    *,
    record_id: str,
    last_event_id: int,
    last_record_version: int,
    chain_digest: str,
    key_id: str,
    protocol_version: int = 1,
) -> bytes:
    """Serialize the authenticated per-record event-chain head."""
    _required(record_id, "record_id")
    _required(key_id, "key_id")
    if (
        isinstance(last_event_id, bool) or not isinstance(last_event_id, int)
        or last_event_id < 1
        or isinstance(last_record_version, bool) or not isinstance(last_record_version, int)
        or last_record_version < 1
    ):
        raise ValueError("event chain-head position must use positive integers")
    if (
        not isinstance(chain_digest, str) or len(chain_digest) != 64
        or any(character not in "0123456789abcdef" for character in chain_digest)
    ):
        raise ValueError("chain_digest must be a lowercase SHA-256 hex digest")
    if protocol_version != 1:
        raise ValueError("unsupported event chain-head protocol_version")
    envelope = {
        "chain_digest": chain_digest,
        "key_id": key_id,
        "last_event_id": last_event_id,
        "last_record_version": last_record_version,
        "protocol_version": protocol_version,
        "record_id": record_id,
    }
    return _EVENT_CHAIN_HEAD_DOMAIN + json.dumps(
        envelope, ensure_ascii=False, sort_keys=True,
        separators=(",", ":"), allow_nan=False,
    ).encode("utf-8")


def _event_chain_head_authenticator(
    protector: PreparedCallRecordProtector, canonical_head: bytes,
) -> bytes:
    if (
        not isinstance(canonical_head, bytes)
        or not canonical_head.startswith(_EVENT_CHAIN_HEAD_DOMAIN)
    ):
        raise ValueError("canonical_head must use the event chain-head domain")
    authenticator = protector.protect(
        _EVENT_CHAIN_HEAD_AUTH_DOMAIN + canonical_head
    )
    if not isinstance(authenticator, bytes) or not authenticator:
        raise RecoveryProtectionError("event chain-head protector must return non-empty bytes")
    return authenticator


def _verify_event_chain_head_authenticator(
    verifier: PreparedCallRecordVerifier,
    canonical_head: bytes,
    authenticator: bytes,
) -> bool:
    try:
        if not isinstance(canonical_head, bytes) or not canonical_head.startswith(_EVENT_CHAIN_HEAD_DOMAIN):
            return False
        return bool(verifier.verify(
            _EVENT_CHAIN_HEAD_AUTH_DOMAIN + canonical_head,
            authenticator,
        ))
    except Exception:
        return False


_LEGACY_PREFIX_DOMAIN = b"AIOS-H010-D3-LEGACY-PREFIX-v1\0"
_LEGACY_ANCHOR_DOMAIN = b"AIOS-H010-D3-LEGACY-ANCHOR-AUTH-v1\0"


def _legacy_prefix_digest(events: list[dict[str, Any]]) -> str:
    """Digest the ordered legacy event prefix without asserting its prior authenticity."""
    normalized = []
    previous_event_id = 0
    previous_version = 0
    for event in events:
        event_id = event.get("event_id")
        record_version = event.get("record_version")
        if (
            isinstance(event_id, bool) or not isinstance(event_id, int)
            or event_id <= previous_event_id
            or isinstance(record_version, bool) or not isinstance(record_version, int)
            or record_version != previous_version + 1
        ):
            raise RecoveryIntegrityError("legacy recovery event history is not strictly ordered")
        _required(event.get("record_id"), "record_id")
        _required(event.get("event_type"), "event_type")
        _aware_iso(event.get("created_at"), "created_at")
        payload_json = event.get("payload_json")
        if not isinstance(payload_json, str):
            raise RecoveryIntegrityError("legacy recovery event payload is malformed")
        try:
            payload = json.loads(payload_json)
        except json.JSONDecodeError as exc:
            raise RecoveryIntegrityError("legacy recovery event JSON is malformed") from exc
        if not isinstance(payload, dict):
            raise RecoveryIntegrityError("legacy recovery event payload must be an object")
        normalized.append({
            "created_at": event["created_at"],
            "event_id": event_id,
            "event_type": event["event_type"],
            "payload_json": payload_json,
            "record_id": event["record_id"],
            "record_version": record_version,
        })
        previous_event_id = event_id
        previous_version = record_version
    try:
        canonical = json.dumps(
            normalized, ensure_ascii=False, sort_keys=True,
            separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise RecoveryIntegrityError("legacy recovery event history is not canonicalizable") from exc
    return hashlib.sha256(_LEGACY_PREFIX_DOMAIN + canonical).hexdigest()


def _legacy_anchor_payload(
    *, record_id: str, prefix_last_event_id: int, prefix_record_version: int,
    prefix_digest: str, key_id: str, anchored_at: str, protocol_version: int = 1,
) -> bytes:
    _required(record_id, "record_id")
    _required(key_id, "key_id")
    _aware_iso(anchored_at, "anchored_at")
    if (
        isinstance(prefix_last_event_id, bool) or not isinstance(prefix_last_event_id, int)
        or prefix_last_event_id < 1
        or isinstance(prefix_record_version, bool) or not isinstance(prefix_record_version, int)
        or prefix_record_version < 1
        or not isinstance(prefix_digest, str) or len(prefix_digest) != 64
    ):
        raise ValueError("legacy anchor prefix metadata is invalid")
    envelope = {
        "anchored_at": anchored_at,
        "key_id": key_id,
        "prefix_digest": prefix_digest,
        "prefix_last_event_id": prefix_last_event_id,
        "prefix_record_version": prefix_record_version,
        "protocol_version": protocol_version,
        "record_id": record_id,
    }
    return _LEGACY_ANCHOR_DOMAIN + json.dumps(
        envelope, ensure_ascii=False, sort_keys=True,
        separators=(",", ":"), allow_nan=False,
    ).encode("utf-8")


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


def _create_recovery_base_schema(connection: sqlite3.Connection) -> None:
    """Create base recovery tables, index, and append-only triggers in caller transaction."""
    connection.execute("""
        CREATE TABLE IF NOT EXISTS prepared_call_recovery (
            record_id TEXT PRIMARY KEY,
            record_version INTEGER NOT NULL CHECK(record_version > 0),
            state TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            authenticator BLOB NOT NULL,
            updated_at TEXT NOT NULL
        )
    """)
    connection.execute("""
        CREATE TABLE IF NOT EXISTS prepared_call_recovery_events (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT,
            record_id TEXT NOT NULL,
            record_version INTEGER NOT NULL,
            event_type TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(record_id, record_version),
            FOREIGN KEY(record_id) REFERENCES prepared_call_recovery(record_id) ON DELETE RESTRICT
        )
    """)
    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_prepared_call_recovery_events
        ON prepared_call_recovery_events(record_id, event_id)
    """)
    connection.execute("""
        CREATE TRIGGER IF NOT EXISTS prepared_call_recovery_events_no_update
        BEFORE UPDATE ON prepared_call_recovery_events
        BEGIN SELECT RAISE(ABORT, 'recovery audit events are append-only'); END
    """)
    connection.execute("""
        CREATE TRIGGER IF NOT EXISTS prepared_call_recovery_events_no_delete
        BEFORE DELETE ON prepared_call_recovery_events
        BEGIN SELECT RAISE(ABORT, 'recovery audit events are append-only'); END
    """)


_RECOVERY_SCHEMA_V2_EVENT_COLUMNS = (
    ("integrity_status", "TEXT NOT NULL DEFAULT 'legacy_unverified' "
     "CHECK(integrity_status IN ('legacy_unverified', 'authenticated'))"),
    ("protocol_version", "INTEGER"),
    ("key_id", "TEXT"),
    ("previous_digest", "TEXT"),
    ("event_digest", "BLOB"),
    ("authenticator", "BLOB"),
)


def _apply_recovery_schema_v2(connection: sqlite3.Connection) -> None:
    """Apply v1→v2 DDL inside the caller-owned transaction; never begin or commit."""
    columns = {
        row[1]
        for row in connection.execute(
            "PRAGMA table_info(prepared_call_recovery_events)"
        ).fetchall()
    }
    for name, declaration in _RECOVERY_SCHEMA_V2_EVENT_COLUMNS:
        if name not in columns:
            connection.execute(
                f"ALTER TABLE prepared_call_recovery_events "
                f"ADD COLUMN {name} {declaration}"
            )
    connection.execute("PRAGMA user_version = 2")


def _apply_recovery_schema_v4(
    connection: sqlite3.Connection,
    prepared_heads: tuple[tuple[Any, ...], ...],
) -> None:
    """Apply v3→v4 chain-head writes inside the caller-owned transaction."""
    connection.execute("""
        CREATE TABLE prepared_call_recovery_event_chain_heads (
            record_id TEXT PRIMARY KEY,
            last_event_id INTEGER NOT NULL CHECK(last_event_id > 0),
            last_record_version INTEGER NOT NULL CHECK(last_record_version > 0),
            chain_digest TEXT NOT NULL,
            key_id TEXT NOT NULL,
            protocol_version INTEGER NOT NULL CHECK(protocol_version = 1),
            authenticator BLOB NOT NULL,
            FOREIGN KEY(record_id) REFERENCES prepared_call_recovery(record_id) ON DELETE RESTRICT
        )
    """)
    for (
        record_id, last_event_id, record_version, chain_digest,
        key_id, authenticator,
    ) in prepared_heads:
        connection.execute(
            "INSERT INTO prepared_call_recovery_event_chain_heads "
            "(record_id, last_event_id, last_record_version, chain_digest, key_id, "
            "protocol_version, authenticator) VALUES (?, ?, ?, ?, ?, 1, ?)",
            (
                record_id, last_event_id, record_version,
                chain_digest, key_id, authenticator,
            ),
        )
    connection.execute("PRAGMA user_version = 4")


def _apply_recovery_schema_v3(
    connection: sqlite3.Connection,
    prepared_anchors: tuple[tuple[Any, ...], ...],
) -> None:
    """Apply v2→v3 legacy anchors inside the caller-owned transaction."""
    connection.execute("""
        CREATE TABLE IF NOT EXISTS prepared_call_recovery_legacy_anchors (
            record_id TEXT PRIMARY KEY,
            prefix_last_event_id INTEGER NOT NULL CHECK(prefix_last_event_id > 0),
            prefix_record_version INTEGER NOT NULL CHECK(prefix_record_version > 0),
            prefix_digest TEXT NOT NULL,
            key_id TEXT NOT NULL,
            protocol_version INTEGER NOT NULL CHECK(protocol_version = 1),
            anchored_at TEXT NOT NULL,
            authenticator BLOB NOT NULL,
            FOREIGN KEY(record_id) REFERENCES prepared_call_recovery(record_id) ON DELETE RESTRICT
        )
    """)
    for (
        record_id, last_event_id, record_version, prefix_digest,
        key_id, anchored_at, authenticator,
    ) in prepared_anchors:
        existing = connection.execute(
            "SELECT 1 FROM prepared_call_recovery_legacy_anchors WHERE record_id = ?",
            (record_id,),
        ).fetchone()
        if existing is not None:
            raise RecoveryIntegrityError(
                "legacy recovery anchor already exists before schema migration"
            )
        connection.execute(
            "INSERT INTO prepared_call_recovery_legacy_anchors "
            "(record_id, prefix_last_event_id, prefix_record_version, prefix_digest, "
            "key_id, protocol_version, anchored_at, authenticator) "
            "VALUES (?, ?, ?, ?, ?, 1, ?, ?)",
            (
                record_id, last_event_id, record_version, prefix_digest,
                key_id, anchored_at, authenticator,
            ),
        )
    connection.execute("PRAGMA user_version = 3")


def _apply_recovery_schema_v6(
    connection: sqlite3.Connection,
    prepared_heads: tuple[tuple[Any, ...], ...],
    *,
    preserve_existing: bool,
) -> None:
    """Apply v5→v6 event-ID heads inside the caller-owned transaction."""
    existing = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' "
        "AND name = 'prepared_call_recovery_event_id_heads'"
    ).fetchone() is not None
    if existing != preserve_existing:
        raise RecoveryVersionConflict(
            "event-ID identity-head table changed before schema v6 apply"
        )
    if not preserve_existing:
        connection.execute("""
            CREATE TABLE prepared_call_recovery_event_id_heads (
                record_id TEXT PRIMARY KEY,
                event_count INTEGER NOT NULL CHECK(event_count > 0),
                last_event_id INTEGER NOT NULL CHECK(last_event_id > 0),
                identity_digest TEXT NOT NULL,
                key_id TEXT NOT NULL,
                authenticator BLOB NOT NULL,
                FOREIGN KEY(record_id) REFERENCES prepared_call_recovery(record_id) ON DELETE RESTRICT
            )
        """)
        for record_id, count, last_event_id, digest, key_id, authenticator in prepared_heads:
            connection.execute(
                "INSERT INTO prepared_call_recovery_event_id_heads "
                "(record_id, event_count, last_event_id, identity_digest, key_id, authenticator) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (record_id, count, last_event_id, digest, key_id, authenticator),
            )
    connection.execute("PRAGMA user_version = 6")


def _apply_recovery_schema_v7(
    connection: sqlite3.Connection,
    high_water: int,
) -> None:
    """Apply v6→v7 allocator initialization inside the caller-owned transaction."""
    if (
        isinstance(high_water, bool) or not isinstance(high_water, int)
        or high_water < 0 or high_water > 2**63 - 1
    ):
        raise RecoveryIntegrityError("event-ID allocator high-water mark is invalid")
    existing = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' "
        "AND name = 'prepared_call_recovery_event_id_allocator'"
    ).fetchone()
    if existing is not None:
        raise RecoveryIntegrityError("event-ID allocator already exists before schema v7 apply")
    connection.execute("""
        CREATE TABLE prepared_call_recovery_event_id_allocator (
            singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
            high_water INTEGER NOT NULL CHECK(high_water >= 0)
        )
    """)
    connection.execute(
        "INSERT INTO prepared_call_recovery_event_id_allocator "
        "(singleton, high_water) VALUES (1, ?)",
        (high_water,),
    )
    connection.execute("PRAGMA user_version = 7")


def _apply_recovery_schema_v5(
    connection: sqlite3.Connection,
    prepared_key_ids: tuple[tuple[str, str], ...],
) -> None:
    """Apply v4→v5 key-identity writes inside the caller-owned transaction."""
    columns = {
        row[1]
        for row in connection.execute(
            "PRAGMA table_info(prepared_call_recovery)"
        ).fetchall()
    }
    if "key_id" not in columns:
        connection.execute(
            "ALTER TABLE prepared_call_recovery ADD COLUMN key_id TEXT"
        )
        for record_id, key_id in prepared_key_ids:
            connection.execute(
                "UPDATE prepared_call_recovery SET key_id = ? WHERE record_id = ?",
                (key_id, record_id),
            )
            if connection.execute("SELECT changes()").fetchone()[0] != 1:
                raise RecoveryVersionConflict(
                    "recovery record changed while schema v5 key identity was being applied"
                )
    else:
        for record_id, expected_key_id in prepared_key_ids:
            existing_key = connection.execute(
                "SELECT key_id FROM prepared_call_recovery WHERE record_id = ?",
                (record_id,),
            ).fetchone()
            if existing_key is None or existing_key[0] != expected_key_id:
                raise RecoveryIntegrityError(
                    "existing recovery record key identity does not match its legacy anchor"
                )
    missing = connection.execute(
        "SELECT 1 FROM prepared_call_recovery "
        "WHERE key_id IS NULL OR key_id = '' LIMIT 1"
    ).fetchone()
    if missing is not None:
        raise RecoveryIntegrityError(
            "recovery record key identity is missing during schema v5 migration"
        )
    connection.execute("PRAGMA user_version = 5")


def _reconciliation_event_payload(
    attestation: ReconciliationAttestation, *, from_state: PreparedCallState,
) -> dict[str, Any]:
    """Persist the complete signed claim and its signature in the authenticated event."""
    canonical = attestation.canonical_payload()
    claims = json.loads(canonical.decode("utf-8"))
    return {
        **claims,
        "attestation_digest": hashlib.sha256(canonical).hexdigest(),
        "signature_b64": base64.b64encode(attestation.signature).decode("ascii"),
        "signature_digest": hashlib.sha256(attestation.signature).hexdigest(),
        "from_state": from_state.value,
        "to_state": PreparedCallState.RECONCILED.value,
    }


class SQLitePreparedCallRecoveryStore:
    """SQLite CAS store with authenticated records and append-only audit events.

    A protector is mandatory. The key is never written to SQLite. Each successful
    transition and its audit event are committed in one local transaction.
    """

    SCHEMA_VERSION = 7

    def __init__(
        self, database: str, *, protector: PreparedCallRecordProtector,
        key_resolver: PreparedCallRecordKeyResolver | None = None,
        timeout_seconds: float = 10.0,
        signer: RemotePreparedCallSigner | None = None,
        signing_key_id: str | None = None,
        local_verifier_resolver: LocalPreparedCallVerifierResolver | None = None,
        reconciliation_verifier: ReconciliationAttestationVerifier | None = None,
    ) -> None:
        if not isinstance(database, str) or not database.strip():
            raise ValueError("database must be a non-empty path")
        if (
            protector is None
            or not callable(getattr(protector, "protect", None))
            or not callable(getattr(protector, "verify", None))
            or not isinstance(getattr(protector, "key_id", None), str)
            or not getattr(protector, "key_id", "").strip()
        ):
            raise RecoveryProtectionError(
                "a host-provided record protector with a stable key_id is required"
            )
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be finite and positive")
        if signer is not None and (
            not callable(getattr(signer, "sign", None))
            or not isinstance(signing_key_id, str)
            or not signing_key_id.strip()
            or local_verifier_resolver is None
            or not callable(getattr(local_verifier_resolver, "resolve_local", None))
        ):
            raise RecoveryProtectionError(
                "remote signing requires signer, signing_key_id, and a local verifier resolver"
            )
        if (signing_key_id is None) != (local_verifier_resolver is None):
            raise RecoveryProtectionError(
                "local verifier configuration requires both signing_key_id and local_verifier_resolver"
            )
        if signing_key_id is not None and (
            not isinstance(signing_key_id, str) or not signing_key_id.strip()
        ):
            raise RecoveryProtectionError("signing_key_id must be a non-empty string")
        if local_verifier_resolver is not None and not callable(
            getattr(local_verifier_resolver, "resolve_local", None)
        ):
            raise RecoveryProtectionError("local_verifier_resolver must implement resolve_local")
        self.database = database
        self._protector = protector
        self._key_resolver = key_resolver or StaticPreparedCallRecordKeyResolver({protector.key_id: protector})
        self._remote_signer = signer
        self._signing_key_id = signing_key_id
        self._local_verifier_resolver = local_verifier_resolver
        if reconciliation_verifier is not None and not callable(getattr(reconciliation_verifier, "verify", None)):
            raise RecoveryProtectionError("reconciliation_verifier must implement verify")
        self._reconciliation_verifier = reconciliation_verifier
        self._local_verifier_cache: dict[str, PreparedCallRecordVerifier] | None = None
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
        except Exception:
            db = getattr(self, "_db", None)
            if db is not None:
                db.close()
            raise

    def _initialize(self) -> None:
        version = self._db.execute("PRAGMA user_version").fetchone()[0]
        if version > self.SCHEMA_VERSION:
            raise RecoveryStoreError("database schema is newer than this runtime")
        if self._remote_signer is not None and version < self.SCHEMA_VERSION:
            existing_records_table = self._db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' "
                "AND name='prepared_call_recovery'"
            ).fetchone()
            if existing_records_table is not None:
                existing_records = self._db.execute(
                    "SELECT 1 FROM prepared_call_recovery LIMIT 1"
                ).fetchone()
                if existing_records is not None:
                    raise RecoveryStoreError(
                        "remote signing mode requires schema v7 before opening a database "
                        "with existing records; run the dedicated local migration workflow first"
                    )
        try:
            self._db.execute("BEGIN IMMEDIATE")
            _create_recovery_base_schema(self._db)
            if version == 0:
                self._db.execute("PRAGMA user_version = 1")
            self._db.execute("COMMIT")
        except sqlite3.Error as exc:
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise RecoveryStoreError("unable to initialize recovery base schema") from exc
        if version < 2:
            self._migrate_v2()
        self._validate_schema_v2()
        if version < 3:
            self._migrate_v3()
        self._validate_schema_v3()
        if version < 4:
            self._migrate_v4()
        self._validate_schema_v4()
        if version < 5:
            self._migrate_v5()
        self._validate_schema_v5()
        if version < 6:
            self._migrate_v6()
        self._validate_schema_v6()
        if version < 7:
            self._migrate_v7()
        self._validate_schema_v7()

    def _legacy_v5_source_fingerprint(self) -> str:
        """Fingerprint the v4 schema and authenticated data used by key-identity migration."""
        def normalize(value: Any) -> Any:
            if isinstance(value, (bytes, bytearray, memoryview)):
                return {"$blob_hex": bytes(value).hex()}
            if value is None or isinstance(value, (str, int, float, bool)):
                return value
            raise RecoveryIntegrityError("unsupported v5 migration source value")

        tables = (
            "prepared_call_recovery",
            "prepared_call_recovery_events",
            "prepared_call_recovery_legacy_anchors",
            "prepared_call_recovery_event_chain_heads",
        )
        schema = self._db.execute(
            "SELECT type, name, tbl_name, sql FROM sqlite_master "
            "WHERE (type = 'table' AND name IN (?, ?, ?, ?)) "
            "OR (type IN ('index', 'trigger') AND tbl_name IN (?, ?, ?, ?)) "
            "ORDER BY type, name",
            (*tables, *tables),
        ).fetchall()
        material = {
            "user_version": self._db.execute("PRAGMA user_version").fetchone()[0],
            "schema": [[normalize(value) for value in tuple(row)] for row in schema],
            "tables": {},
        }
        for table, order in (
            ("prepared_call_recovery", "record_id"),
            ("prepared_call_recovery_events", "event_id"),
            ("prepared_call_recovery_legacy_anchors", "record_id"),
            ("prepared_call_recovery_event_chain_heads", "record_id"),
        ):
            material["tables"][table] = {
                "columns": [
                    [normalize(value) for value in tuple(row)]
                    for row in self._db.execute(f"PRAGMA table_info({table})").fetchall()
                ],
                "rows": [
                    [normalize(value) for value in tuple(row)]
                    for row in self._db.execute(
                        f"SELECT * FROM {table} ORDER BY {order}"
                    ).fetchall()
                ],
            }
        encoded = json.dumps(
            material, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def _prepare_v5_record_key_ids(self) -> tuple[str, tuple[tuple[str, str], ...]]:
        """Resolve historical verifiers and validate v4 records before the write transaction."""
        key_rows = self._db.execute(
            "SELECT key_id FROM prepared_call_recovery_legacy_anchors "
            "UNION SELECT key_id FROM prepared_call_recovery_event_chain_heads "
            "UNION SELECT DISTINCT key_id FROM prepared_call_recovery_events "
            "WHERE integrity_status = 'authenticated'"
        ).fetchall()
        key_ids = {row["key_id"] for row in key_rows if row["key_id"]}
        verifiers = {
            key_id: _resolve_recovery_verifier(self._key_resolver, key_id)
            for key_id in key_ids
        }

        prepared: list[tuple[str, str]] = []
        self._local_verifier_cache = verifiers
        try:
            self._db.execute("BEGIN")
            source_fingerprint = self._legacy_v5_source_fingerprint()
            records = self._db.execute(
                "SELECT * FROM prepared_call_recovery ORDER BY record_id"
            ).fetchall()
            for record_row in records:
                record_id = record_row["record_id"]
                self._verify_legacy_anchor(record_id)
                self._verify_event_chain_head(record_id)
                self._load_row(record_row)
                anchor = self._db.execute(
                    "SELECT key_id FROM prepared_call_recovery_legacy_anchors "
                    "WHERE record_id = ?",
                    (record_id,),
                ).fetchone()
                if anchor is None or not isinstance(anchor["key_id"], str) or not anchor["key_id"]:
                    raise RecoveryIntegrityError(
                        "recovery legacy anchor key identity is missing during schema v5 migration"
                    )
                prepared.append((record_id, anchor["key_id"]))
            self._db.execute("COMMIT")
        except Exception:
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise
        finally:
            self._local_verifier_cache = None
        return source_fingerprint, tuple(prepared)

    def _migrate_v5(self) -> None:
        """Persist verified record key identities using a pre-transaction read and source CAS."""
        source_fingerprint, prepared_key_ids = self._prepare_v5_record_key_ids()
        try:
            self._db.execute("BEGIN IMMEDIATE")
            if self._legacy_v5_source_fingerprint() != source_fingerprint:
                raise RecoveryVersionConflict(
                    "recovery v4 source changed while record key identities were being prepared"
                )
            _apply_recovery_schema_v5(self._db, prepared_key_ids)
            self._db.execute("COMMIT")
        except Exception:
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise

    def _validate_schema_v5(self) -> None:
        columns = {row["name"] for row in self._db.execute("PRAGMA table_info(prepared_call_recovery)").fetchall()}
        version = self._db.execute("PRAGMA user_version").fetchone()[0]
        if "key_id" not in columns or version not in {5, 6, 7}:
            raise RecoveryIntegrityError("recovery record key identity schema is inconsistent")

    def _legacy_v6_source_fingerprint(self) -> str:
        """Fingerprint v5 source and any pre-existing v6 identity-head state."""
        def normalize(value: Any) -> Any:
            if isinstance(value, (bytes, bytearray, memoryview)):
                return {"$blob_hex": bytes(value).hex()}
            if value is None or isinstance(value, (str, int, float, bool)):
                return value
            raise RecoveryIntegrityError("unsupported v6 migration source value")

        tables = [
            "prepared_call_recovery",
            "prepared_call_recovery_events",
            "prepared_call_recovery_legacy_anchors",
            "prepared_call_recovery_event_chain_heads",
        ]
        existing_head = self._db.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' "
            "AND name = 'prepared_call_recovery_event_id_heads'"
        ).fetchone()
        if existing_head is not None:
            tables.append("prepared_call_recovery_event_id_heads")
        placeholders = ", ".join("?" for _ in tables)
        schema = self._db.execute(
            "SELECT type, name, tbl_name, sql FROM sqlite_master "
            f"WHERE (type = 'table' AND name IN ({placeholders})) "
            f"OR (type IN ('index', 'trigger') AND tbl_name IN ({placeholders})) "
            "ORDER BY type, name",
            (*tables, *tables),
        ).fetchall()
        order_by = {
            "prepared_call_recovery": "record_id",
            "prepared_call_recovery_events": "event_id",
            "prepared_call_recovery_legacy_anchors": "record_id",
            "prepared_call_recovery_event_chain_heads": "record_id",
            "prepared_call_recovery_event_id_heads": "record_id",
        }
        material = {
            "user_version": self._db.execute("PRAGMA user_version").fetchone()[0],
            "schema": [[normalize(value) for value in tuple(row)] for row in schema],
            "tables": {},
        }
        for table in tables:
            order = order_by[table]
            material["tables"][table] = {
                "columns": [
                    [normalize(value) for value in tuple(row)]
                    for row in self._db.execute(f"PRAGMA table_info({table})").fetchall()
                ],
                "rows": [
                    [normalize(value) for value in tuple(row)]
                    for row in self._db.execute(
                        f"SELECT * FROM {table} ORDER BY {order}"
                    ).fetchall()
                ],
            }
        encoded = json.dumps(
            material, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def _prepare_v6_event_id_heads(
        self,
    ) -> tuple[str, tuple[tuple[Any, ...], ...], bool]:
        """Verify v5 or preserved v6 heads in a read snapshot; sign only missing heads."""
        existing_head = self._db.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' "
            "AND name = 'prepared_call_recovery_event_id_heads'"
        ).fetchone() is not None
        key_query = (
            "SELECT key_id FROM prepared_call_recovery "
            "UNION SELECT key_id FROM prepared_call_recovery_legacy_anchors "
            "UNION SELECT key_id FROM prepared_call_recovery_event_chain_heads "
            "UNION SELECT DISTINCT key_id FROM prepared_call_recovery_events "
            "WHERE integrity_status = 'authenticated'"
        )
        if existing_head:
            key_query += (
                " UNION SELECT key_id FROM prepared_call_recovery_event_id_heads"
            )
        key_rows = self._db.execute(key_query).fetchall()
        key_ids = {row["key_id"] for row in key_rows if row["key_id"]}
        verifiers = {
            key_id: _resolve_recovery_verifier(self._key_resolver, key_id)
            for key_id in key_ids
        }

        unsigned_heads: list[tuple[Any, ...]] = []
        self._local_verifier_cache = verifiers
        try:
            self._db.execute("BEGIN")
            source_fingerprint = self._legacy_v6_source_fingerprint()
            records = self._db.execute(
                "SELECT * FROM prepared_call_recovery ORDER BY record_id"
            ).fetchall()
            for record_row in records:
                record_id = record_row["record_id"]
                self._verify_legacy_anchor(record_id)
                self._verify_event_chain_head(record_id)
                self._load_row(record_row)
                if existing_head:
                    # A prior, authenticated v6 head may survive an interrupted
                    # or deliberately downgraded schema-version marker. Preserve
                    # its original key identity rather than re-signing with the
                    # currently active key.
                    self._verify_event_id_head(record_id)
                    continue
                count, last_event_id, digest = self._event_identity_material(record_id)
                key_id = self._protector.key_id
                envelope = json.dumps({
                    "event_count": count, "identity_digest": digest, "key_id": key_id,
                    "last_event_id": last_event_id, "record_id": record_id,
                    "protocol_version": 1,
                }, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
                unsigned_heads.append((
                    record_id, count, last_event_id, digest, key_id,
                    b"AIOS-H010-D3-EVENT-ID-HEAD-AUTH-v1\\0" + envelope,
                ))
            self._db.execute("COMMIT")
        except Exception:
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise
        finally:
            self._local_verifier_cache = None

        prepared = []
        for record_id, count, last_event_id, digest, key_id, canonical_payload in unsigned_heads:
            authenticator = self._protector.protect(canonical_payload)
            if not isinstance(authenticator, bytes) or not authenticator:
                raise RecoveryProtectionError("event-ID head protector returned no authenticator")
            prepared.append((
                record_id, count, last_event_id, digest, key_id, authenticator,
            ))
        return source_fingerprint, tuple(prepared), existing_head

    def _migrate_v6(self) -> None:
        """Apply pre-signed heads or preserve verified existing heads after source CAS."""
        source_fingerprint, prepared_heads, existing_head = self._prepare_v6_event_id_heads()
        try:
            self._db.execute("BEGIN IMMEDIATE")
            if self._legacy_v6_source_fingerprint() != source_fingerprint:
                raise RecoveryVersionConflict(
                    "recovery v5 source changed while event-ID heads were being prepared"
                )
            _apply_recovery_schema_v6(
                self._db, prepared_heads, preserve_existing=existing_head,
            )
            self._db.execute("COMMIT")
        except Exception:
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise

    def _validate_schema_v6(self) -> None:
        columns = {
            row["name"] for row in self._db.execute(
                "PRAGMA table_info(prepared_call_recovery_event_id_heads)"
            ).fetchall()
        }
        required = {
            "record_id", "event_count", "last_event_id",
            "identity_digest", "key_id", "authenticator",
        }
        if not required.issubset(columns) or self._db.execute(
            "PRAGMA user_version"
        ).fetchone()[0] not in {6, 7}:
            raise RecoveryIntegrityError("recovery event-ID identity schema is inconsistent")

    def _legacy_v7_source_fingerprint(self) -> str:
        """Fingerprint the complete v6 authenticated state before allocator initialization."""
        def normalize(value: Any) -> Any:
            if isinstance(value, (bytes, bytearray, memoryview)):
                return {"$blob_hex": bytes(value).hex()}
            if value is None or isinstance(value, (str, int, float, bool)):
                return value
            raise RecoveryIntegrityError("unsupported v7 migration source value")

        tables = (
            "prepared_call_recovery",
            "prepared_call_recovery_events",
            "prepared_call_recovery_legacy_anchors",
            "prepared_call_recovery_event_chain_heads",
            "prepared_call_recovery_event_id_heads",
        )
        schema = self._db.execute(
            "SELECT type, name, tbl_name, sql FROM sqlite_master "
            "WHERE (type = 'table' AND name IN (?, ?, ?, ?, ?)) "
            "OR (type IN ('index', 'trigger') AND tbl_name IN (?, ?, ?, ?, ?)) "
            "ORDER BY type, name",
            (*tables, *tables),
        ).fetchall()
        material = {
            "user_version": self._db.execute("PRAGMA user_version").fetchone()[0],
            "schema": [[normalize(value) for value in tuple(row)] for row in schema],
            "tables": {},
        }
        for table, order in (
            ("prepared_call_recovery", "record_id"),
            ("prepared_call_recovery_events", "event_id"),
            ("prepared_call_recovery_legacy_anchors", "record_id"),
            ("prepared_call_recovery_event_chain_heads", "record_id"),
            ("prepared_call_recovery_event_id_heads", "record_id"),
        ):
            material["tables"][table] = {
                "columns": [
                    [normalize(value) for value in tuple(row)]
                    for row in self._db.execute(f"PRAGMA table_info({table})").fetchall()
                ],
                "rows": [
                    [normalize(value) for value in tuple(row)]
                    for row in self._db.execute(
                        f"SELECT * FROM {table} ORDER BY {order}"
                    ).fetchall()
                ],
            }
        encoded = json.dumps(
            material, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def _prepare_v7_allocator(self) -> tuple[str, int]:
        """Resolve and verify v6 history before the allocator write transaction."""
        key_rows = self._db.execute(
            "SELECT key_id FROM prepared_call_recovery "
            "UNION SELECT key_id FROM prepared_call_recovery_legacy_anchors "
            "UNION SELECT key_id FROM prepared_call_recovery_event_chain_heads "
            "UNION SELECT key_id FROM prepared_call_recovery_event_id_heads "
            "UNION SELECT DISTINCT key_id FROM prepared_call_recovery_events "
            "WHERE integrity_status = 'authenticated'"
        ).fetchall()
        key_ids = {row["key_id"] for row in key_rows if row["key_id"]}
        verifiers = {
            key_id: _resolve_recovery_verifier(self._key_resolver, key_id)
            for key_id in key_ids
        }

        self._local_verifier_cache = verifiers
        try:
            self._db.execute("BEGIN")
            source_fingerprint = self._legacy_v7_source_fingerprint()
            records = self._db.execute(
                "SELECT * FROM prepared_call_recovery ORDER BY record_id"
            ).fetchall()
            for record_row in records:
                record_id = record_row["record_id"]
                self._verify_legacy_anchor(record_id)
                self._verify_event_chain_head(record_id)
                self._verify_event_id_head(record_id)
                self._load_row(record_row)
            maximum = self._db.execute(
                "SELECT COALESCE(MAX(event_id), 0) FROM prepared_call_recovery_events"
            ).fetchone()[0]
            sequence_row = self._db.execute(
                "SELECT seq FROM sqlite_sequence "
                "WHERE name = 'prepared_call_recovery_events'"
            ).fetchone()
            sequence = 0 if sequence_row is None else sequence_row["seq"]
            if (
                isinstance(maximum, bool) or not isinstance(maximum, int) or maximum < 0
                or isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 0
            ):
                raise RecoveryIntegrityError("event-ID history maximum or AUTOINCREMENT sequence is invalid during v7 migration")
            if sequence != maximum:
                raise RecoveryIntegrityError(
                    "event-ID AUTOINCREMENT sequence does not match visible history during v7 migration"
                )
            self._db.execute("COMMIT")
        except Exception:
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise
        finally:
            self._local_verifier_cache = None
        return source_fingerprint, maximum

    def _migrate_v7(self) -> None:
        """Initialize the event-ID allocator after verified read-snapshot CAS."""
        source_fingerprint, maximum = self._prepare_v7_allocator()
        try:
            self._db.execute("BEGIN IMMEDIATE")
            if self._legacy_v7_source_fingerprint() != source_fingerprint:
                raise RecoveryVersionConflict(
                    "recovery v6 source changed while event-ID allocator was being prepared"
                )
            _apply_recovery_schema_v7(self._db, maximum)
            self._db.execute("COMMIT")
        except Exception:
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise

    def _validate_schema_v7(self) -> None:
        columns = {
            row["name"] for row in self._db.execute(
                "PRAGMA table_info(prepared_call_recovery_event_id_allocator)"
            ).fetchall()
        }
        if not {"singleton", "high_water"}.issubset(columns):
            raise RecoveryIntegrityError("recovery event-ID allocator schema is incomplete")
        allocator = self._db.execute(
            "SELECT singleton, high_water FROM prepared_call_recovery_event_id_allocator"
        ).fetchall()
        maximum = self._db.execute(
            "SELECT COALESCE(MAX(event_id), 0) FROM prepared_call_recovery_events"
        ).fetchone()[0]
        version = self._db.execute("PRAGMA user_version").fetchone()[0]
        high_water = allocator[0]["high_water"] if len(allocator) == 1 else None
        if (
            version != 7 or len(allocator) != 1
            or allocator[0]["singleton"] != 1
            or isinstance(high_water, bool) or not isinstance(high_water, int)
            or high_water < maximum
        ):
            raise RecoveryIntegrityError("recovery event-ID allocator state is inconsistent")

    def _reserve_event_id_in_transaction(self) -> int:
        """Reserve an event ID inside the caller's transaction for local atomic commits."""
        if not self._db.in_transaction:
            raise RecoveryStoreError("transactional event-ID reservation requires an active transaction")
        row = self._db.execute(
            "SELECT high_water FROM prepared_call_recovery_event_id_allocator "
            "WHERE singleton = 1"
        ).fetchone()
        if row is None:
            raise RecoveryIntegrityError("recovery event-ID allocator is unavailable")
        high_water = row["high_water"]
        if isinstance(high_water, bool) or not isinstance(high_water, int) or high_water < 0:
            raise RecoveryIntegrityError("recovery event-ID allocator high-water mark is invalid")
        if high_water >= 2**63 - 1:
            raise RecoveryStoreError("recovery event-ID allocator is exhausted")
        reserved = high_water + 1
        self._db.execute(
            "UPDATE prepared_call_recovery_event_id_allocator "
            "SET high_water = ? WHERE singleton = 1 AND high_water = ?",
            (reserved, high_water),
        )
        if self._db.execute("SELECT changes()").fetchone()[0] != 1:
            raise RecoveryStoreError("event-ID reservation lost its allocator compare-and-swap")
        return reserved

    def _reserve_event_id(self) -> int:
        """Commit a globally unique event ID reservation before any remote signing."""
        with self._lock:
            try:
                self._db.execute("BEGIN IMMEDIATE")
                row = self._db.execute(
                    "SELECT high_water FROM prepared_call_recovery_event_id_allocator "
                    "WHERE singleton = 1"
                ).fetchone()
                if row is None:
                    raise RecoveryIntegrityError("recovery event-ID allocator is unavailable")
                high_water = row["high_water"]
                if isinstance(high_water, bool) or not isinstance(high_water, int) or high_water < 0:
                    raise RecoveryIntegrityError("recovery event-ID allocator high-water mark is invalid")
                if high_water >= 2**63 - 1:
                    raise RecoveryStoreError("recovery event-ID allocator is exhausted")
                reserved = high_water + 1
                self._db.execute(
                    "UPDATE prepared_call_recovery_event_id_allocator "
                    "SET high_water = ? WHERE singleton = 1 AND high_water = ?",
                    (reserved, high_water),
                )
                if self._db.execute("SELECT changes()").fetchone()[0] != 1:
                    raise RecoveryStoreError("event-ID reservation lost its allocator compare-and-swap")
                self._db.execute("COMMIT")
                return reserved
            except (RecoveryIntegrityError, RecoveryStoreError):
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise
            except sqlite3.Error:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise
            except Exception:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    def _event_identity_material(self, record_id: str) -> tuple[int, int, str]:
        rows = self._db.execute(
            "SELECT event_id, record_version, event_type, payload_json, created_at, event_digest "
            "FROM prepared_call_recovery_events WHERE record_id = ? ORDER BY event_id",
            (record_id,),
        ).fetchall()
        if not rows:
            raise RecoveryIntegrityError("recovery event identity history is empty")
        normalized = []
        previous_id = previous_version = 0
        for row in rows:
            event_id, version = row["event_id"], row["record_version"]
            if (
                isinstance(event_id, bool) or not isinstance(event_id, int)
                or event_id <= previous_id
                or isinstance(version, bool) or not isinstance(version, int)
                or version != previous_version + 1
            ):
                raise RecoveryIntegrityError("recovery event identity order is invalid")
            raw_digest = row["event_digest"]
            normalized.append({
                "created_at": row["created_at"],
                "event_digest": bytes(raw_digest).hex()
                    if isinstance(raw_digest, (bytes, bytearray)) else None,
                "event_id": event_id,
                "event_type": row["event_type"],
                "payload_json": row["payload_json"],
                "record_version": version,
            })
            previous_id, previous_version = event_id, version
        encoded = json.dumps(
            normalized, ensure_ascii=False, sort_keys=True,
            separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")
        digest = hashlib.sha256(
            b"AIOS-H010-D3-EVENT-ID-MAP-v1\\0" + record_id.encode("utf-8") + encoded
        ).hexdigest()
        return len(rows), previous_id, digest

    def _refresh_event_id_head(self, record_id: str) -> None:
        count, last_event_id, digest = self._event_identity_material(record_id)
        key_id = self._protector.key_id
        envelope = json.dumps({
            "event_count": count, "identity_digest": digest, "key_id": key_id,
            "last_event_id": last_event_id, "record_id": record_id,
            "protocol_version": 1,
        }, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        authenticator = self._protector.protect(
            b"AIOS-H010-D3-EVENT-ID-HEAD-AUTH-v1\\0" + envelope
        )
        if not isinstance(authenticator, bytes) or not authenticator:
            raise RecoveryProtectionError("event-ID head protector returned no authenticator")
        self._db.execute(
            "INSERT INTO prepared_call_recovery_event_id_heads "
            "(record_id, event_count, last_event_id, identity_digest, key_id, authenticator) "
            "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(record_id) DO UPDATE SET "
            "event_count=excluded.event_count, last_event_id=excluded.last_event_id, "
            "identity_digest=excluded.identity_digest, key_id=excluded.key_id, "
            "authenticator=excluded.authenticator",
            (record_id, count, last_event_id, digest, key_id, authenticator),
        )

    def _verify_event_id_head(self, record_id: str) -> None:
        head = self._db.execute(
            "SELECT event_count, last_event_id, identity_digest, key_id, authenticator "
            "FROM prepared_call_recovery_event_id_heads WHERE record_id = ?",
            (record_id,),
        ).fetchone()
        if head is None:
            raise RecoveryIntegrityError("recovery event-ID identity head is missing")
        count, last_event_id, digest = self._event_identity_material(record_id)
        if (
            head["event_count"] != count or head["last_event_id"] != last_event_id
            or head["identity_digest"] != digest
        ):
            raise RecoveryIntegrityError("recovery event-ID mapping does not match its authenticated head")
        envelope = json.dumps({
            "event_count": head["event_count"],
            "identity_digest": head["identity_digest"], "key_id": head["key_id"],
            "last_event_id": head["last_event_id"], "record_id": record_id,
            "protocol_version": 1,
        }, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        if not self._verifier(head["key_id"]).verify(
            b"AIOS-H010-D3-EVENT-ID-HEAD-AUTH-v1\\0" + envelope,
            head["authenticator"],
        ):
            raise RecoveryIntegrityError("recovery event-ID identity head authentication failed")

    def _verifier(self, key_id: str) -> PreparedCallRecordVerifier:
        if self._local_verifier_cache is not None:
            verifier = self._local_verifier_cache.get(key_id)
            if verifier is None:
                raise RecoveryKeyUnavailable(f"recovery verification key was not pre-resolved: {key_id}")
            return verifier
        if self._local_verifier_resolver is not None and key_id == self._signing_key_id:
            try:
                verifier = self._local_verifier_resolver.resolve_local(key_id)
            except Exception as exc:
                raise RecoveryKeyUnavailable(
                    f"local recovery verification key is unavailable: {key_id}"
                ) from exc
            if (
                verifier is None
                or getattr(verifier, "key_id", None) != key_id
                or not callable(getattr(verifier, "verify", None))
            ):
                raise RecoveryKeyUnavailable("resolved local recovery verifier identity mismatch")
            return verifier
        return _resolve_recovery_verifier(self._key_resolver, key_id)

    def _migrate_v2(self) -> None:
        """Own the transaction around the transaction-neutral v1→v2 primitive."""
        try:
            self._db.execute("BEGIN IMMEDIATE")
            _apply_recovery_schema_v2(self._db)
            self._db.execute("COMMIT")
        except sqlite3.Error as exc:
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise RecoveryStoreError("unable to migrate recovery audit-event schema") from exc

    def _validate_schema_v2(self) -> None:
        columns = {
            row["name"]
            for row in self._db.execute(
                "PRAGMA table_info(prepared_call_recovery_events)"
            ).fetchall()
        }
        required = {
            "event_id", "record_id", "record_version", "event_type",
            "payload_json", "created_at", "integrity_status",
            "protocol_version", "key_id", "previous_digest",
            "event_digest", "authenticator",
        }
        if not required.issubset(columns):
            raise RecoveryIntegrityError("recovery audit-event schema is incomplete")
        version = self._db.execute("PRAGMA user_version").fetchone()[0]
        if version < 2 or version > self.SCHEMA_VERSION:
            raise RecoveryIntegrityError("recovery audit-event schema version is inconsistent")


    def _legacy_v3_source_fingerprint(self) -> str:
        """Fingerprint the exact v2 record/event source read before anchor signing."""
        def normalize(value: Any) -> Any:
            if isinstance(value, bytes):
                return {"$blob_hex": value.hex()}
            if value is None or isinstance(value, (str, int, float, bool)):
                return value
            raise RecoveryIntegrityError("unsupported legacy migration source value")

        material = {
            "records": [
                [normalize(value) for value in tuple(row)]
                for row in self._db.execute(
                    "SELECT * FROM prepared_call_recovery ORDER BY record_id"
                ).fetchall()
            ],
            "events": [
                [normalize(value) for value in tuple(row)]
                for row in self._db.execute(
                    "SELECT * FROM prepared_call_recovery_events ORDER BY event_id"
                ).fetchall()
            ],
        }
        encoded = json.dumps(
            material, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def _prepare_v3_legacy_anchors(self) -> tuple[str, tuple[tuple[Any, ...], ...]]:
        """Read and sign legacy anchors before acquiring the migration write lock."""
        source_fingerprint = self._legacy_v3_source_fingerprint()
        orphan = self._db.execute(
            "SELECT e.record_id FROM prepared_call_recovery_events e "
            "LEFT JOIN prepared_call_recovery r ON r.record_id = e.record_id "
            "WHERE r.record_id IS NULL LIMIT 1"
        ).fetchone()
        if orphan is not None:
            raise RecoveryIntegrityError("legacy recovery events have no parent record")

        key_id = self._protector.key_id
        prepared: list[tuple[Any, ...]] = []
        records = self._db.execute(
            "SELECT * FROM prepared_call_recovery ORDER BY record_id"
        ).fetchall()
        for row in records:
            record = self._load_row(row)
            events = self._db.execute(
                "SELECT event_id, record_id, record_version, event_type, payload_json, created_at "
                "FROM prepared_call_recovery_events WHERE record_id = ? ORDER BY event_id",
                (record.record_id,),
            ).fetchall()
            if len(events) != record.version:
                raise RecoveryIntegrityError(
                    "legacy recovery event count does not match the authenticated record version"
                )
            event_data = [dict(event) for event in events]
            if any(event["record_id"] != record.record_id for event in event_data):
                raise RecoveryIntegrityError("legacy recovery event record binding is inconsistent")
            prefix_digest = _legacy_prefix_digest(event_data)
            if [event["record_version"] for event in event_data] != list(range(1, record.version + 1)):
                raise RecoveryIntegrityError(
                    "legacy recovery event versions do not match the authenticated record version"
                )
            last_event_id = event_data[-1]["event_id"]
            anchored_at = datetime.now(timezone.utc).isoformat()
            payload = _legacy_anchor_payload(
                record_id=record.record_id,
                prefix_last_event_id=last_event_id,
                prefix_record_version=record.version,
                prefix_digest=prefix_digest,
                key_id=key_id,
                anchored_at=anchored_at,
            )
            authenticator = self._protector.protect(payload)
            if not isinstance(authenticator, bytes) or not authenticator:
                raise RecoveryProtectionError("legacy anchor protector must return non-empty bytes")
            prepared.append((
                record.record_id, last_event_id, record.version, prefix_digest,
                key_id, anchored_at, authenticator,
            ))
        return source_fingerprint, tuple(prepared)

    def _migrate_v3(self) -> None:
        """Prepare signatures outside the write transaction; apply them with source CAS."""
        source_fingerprint, prepared_anchors = self._prepare_v3_legacy_anchors()
        try:
            self._db.execute("BEGIN IMMEDIATE")
            if self._legacy_v3_source_fingerprint() != source_fingerprint:
                raise RecoveryVersionConflict(
                    "legacy recovery source changed while v3 anchors were being prepared"
                )
            _apply_recovery_schema_v3(self._db, prepared_anchors)
            self._db.execute("COMMIT")
        except Exception:
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise

    def _validate_schema_v3(self) -> None:
        columns = {
            row["name"]
            for row in self._db.execute(
                "PRAGMA table_info(prepared_call_recovery_legacy_anchors)"
            ).fetchall()
        }
        required = {
            "record_id", "prefix_last_event_id", "prefix_record_version",
            "prefix_digest", "key_id", "protocol_version", "anchored_at",
            "authenticator",
        }
        if not required.issubset(columns):
            raise RecoveryIntegrityError("recovery legacy-anchor schema is incomplete")
        version = self._db.execute("PRAGMA user_version").fetchone()[0]
        if version < 3 or version > self.SCHEMA_VERSION:
            raise RecoveryIntegrityError("recovery legacy-anchor schema version is inconsistent")

    def _legacy_v4_source_fingerprint(self) -> str:
        """Fingerprint v3 schema and data used to derive authenticated chain heads."""
        def normalize(value: Any) -> Any:
            if isinstance(value, bytes):
                return {"$blob_hex": value.hex()}
            if value is None or isinstance(value, (str, int, float, bool)):
                return value
            raise RecoveryIntegrityError("unsupported v4 migration source value")

        tables = (
            "prepared_call_recovery",
            "prepared_call_recovery_events",
            "prepared_call_recovery_legacy_anchors",
        )
        schema = self._db.execute(
            "SELECT type, name, tbl_name, sql FROM sqlite_master "
            "WHERE (type = 'table' AND name IN (?, ?, ?)) "
            "OR (type IN ('index', 'trigger') AND tbl_name IN (?, ?, ?)) "
            "ORDER BY type, name",
            (*tables, *tables),
        ).fetchall()
        material = {
            "user_version": self._db.execute("PRAGMA user_version").fetchone()[0],
            "schema": [[normalize(value) for value in tuple(row)] for row in schema],
            "tables": {},
        }
        for table, order in (
            ("prepared_call_recovery", "record_id"),
            ("prepared_call_recovery_events", "event_id"),
            ("prepared_call_recovery_legacy_anchors", "record_id"),
        ):
            material["tables"][table] = {
                "columns": [
                    [normalize(value) for value in tuple(row)]
                    for row in self._db.execute(f"PRAGMA table_info({table})").fetchall()
                ],
                "rows": [
                    [normalize(value) for value in tuple(row)]
                    for row in self._db.execute(
                        f"SELECT * FROM {table} ORDER BY {order}"
                    ).fetchall()
                ],
            }
        encoded = json.dumps(
            material, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def _prepare_v4_chain_heads(self) -> tuple[str, tuple[tuple[Any, ...], ...]]:
        """Verify one stable read snapshot, then sign its chain heads outside SQLite."""
        key_rows = self._db.execute(
            "SELECT key_id FROM prepared_call_recovery_legacy_anchors "
            "UNION SELECT DISTINCT key_id FROM prepared_call_recovery_events "
            "WHERE integrity_status = 'authenticated'"
        ).fetchall()
        key_ids = {row["key_id"] for row in key_rows if row["key_id"]}
        verifiers = {
            key_id: _resolve_recovery_verifier(self._key_resolver, key_id)
            for key_id in key_ids
        }

        unsigned_heads = []
        self._local_verifier_cache = verifiers
        try:
            self._db.execute("BEGIN")
            source_fingerprint = self._legacy_v4_source_fingerprint()
            records = self._db.execute(
                "SELECT record_id FROM prepared_call_recovery ORDER BY record_id"
            ).fetchall()
            for row in records:
                record_id = row["record_id"]
                self._verify_legacy_anchor(record_id)
                anchor = self._db.execute(
                    "SELECT prefix_last_event_id, prefix_record_version, prefix_digest "
                    "FROM prepared_call_recovery_legacy_anchors WHERE record_id = ?",
                    (record_id,),
                ).fetchone()
                if anchor is None:
                    raise RecoveryIntegrityError(
                        "legacy anchor unavailable for chain-head migration"
                    )
                anchor_event = self._db.execute(
                    "SELECT integrity_status, event_digest FROM prepared_call_recovery_events "
                    "WHERE record_id = ? AND event_id = ?",
                    (record_id, anchor["prefix_last_event_id"]),
                ).fetchone()
                chain_digest = (
                    bytes(anchor_event["event_digest"]).hex()
                    if anchor_event is not None
                    and anchor_event["integrity_status"] == "authenticated"
                    and isinstance(anchor_event["event_digest"], (bytes, bytearray, memoryview))
                    else anchor["prefix_digest"]
                )
                canonical = _canonical_event_chain_head(
                    record_id=record_id,
                    last_event_id=anchor["prefix_last_event_id"],
                    last_record_version=anchor["prefix_record_version"],
                    chain_digest=chain_digest,
                    key_id=self._protector.key_id,
                )
                unsigned_heads.append((
                    record_id, anchor["prefix_last_event_id"],
                    anchor["prefix_record_version"], chain_digest,
                    self._protector.key_id, canonical,
                ))
            self._db.execute("COMMIT")
        except Exception:
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise
        finally:
            self._local_verifier_cache = None

        # No SQLite transaction is open while the active signer is invoked.
        prepared = []
        for (
            record_id, last_event_id, record_version, chain_digest,
            key_id, canonical,
        ) in unsigned_heads:
            authenticator = _event_chain_head_authenticator(self._protector, canonical)
            prepared.append((
                record_id, last_event_id, record_version,
                chain_digest, key_id, authenticator,
            ))
        return source_fingerprint, tuple(prepared)

    def _migrate_v4(self) -> None:
        """Create authenticated chain-head baselines using pre-signed CAS artifacts."""
        source_fingerprint, prepared_heads = self._prepare_v4_chain_heads()
        try:
            self._db.execute("BEGIN IMMEDIATE")
            current_fingerprint = self._legacy_v4_source_fingerprint()
            if current_fingerprint != source_fingerprint:
                raise RecoveryVersionConflict(
                    "recovery v3 source changed while v4 chain heads were being signed"
                )
            existing = self._db.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' "
                "AND name = 'prepared_call_recovery_event_chain_heads'"
            ).fetchone()
            if existing is not None:
                raise RecoveryIntegrityError(
                    "event-chain-head table exists before schema v4 migration"
                )
            _apply_recovery_schema_v4(self._db, prepared_heads)
            self._db.execute("COMMIT")
        except Exception:
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise

    def _validate_schema_v4(self) -> None:
        columns = {
            row["name"]
            for row in self._db.execute(
                "PRAGMA table_info(prepared_call_recovery_event_chain_heads)"
            ).fetchall()
        }
        required = {
            "record_id", "last_event_id", "last_record_version", "chain_digest",
            "key_id", "protocol_version", "authenticator",
        }
        if not required.issubset(columns):
            raise RecoveryIntegrityError("recovery event-chain-head schema is incomplete")
        version = self._db.execute("PRAGMA user_version").fetchone()[0]
        if version not in (4, 5, 6, 7):
            raise RecoveryIntegrityError("recovery event-chain-head schema version is inconsistent")

    def _insert_event_chain_head_from_anchor(self, record_id: str) -> None:
        anchor = self._db.execute(
            "SELECT prefix_last_event_id, prefix_record_version, prefix_digest, key_id "
            "FROM prepared_call_recovery_legacy_anchors WHERE record_id = ?",
            (record_id,),
        ).fetchone()
        if anchor is None:
            raise RecoveryIntegrityError("cannot initialize chain head without legacy anchor")
        anchor_verifier = self._verifier(anchor["key_id"])
        last_event = self._db.execute(
            "SELECT integrity_status, event_digest FROM prepared_call_recovery_events "
            "WHERE record_id = ? AND event_id = ?",
            (record_id, anchor["prefix_last_event_id"]),
        ).fetchone()
        if last_event is None:
            raise RecoveryIntegrityError("cannot initialize chain head without its final event")
        chain_digest = (
            bytes(last_event["event_digest"]).hex()
            if last_event["integrity_status"] == "authenticated"
            and isinstance(last_event["event_digest"], bytes)
            else anchor["prefix_digest"]
        )
        canonical = _canonical_event_chain_head(
            record_id=record_id,
            last_event_id=anchor["prefix_last_event_id"],
            last_record_version=anchor["prefix_record_version"],
            chain_digest=chain_digest,
            key_id=anchor["key_id"],
        )
        authenticator = _event_chain_head_authenticator(anchor_verifier, canonical)
        self._db.execute(
            "INSERT INTO prepared_call_recovery_event_chain_heads "
            "(record_id, last_event_id, last_record_version, chain_digest, key_id, "
            "protocol_version, authenticator) VALUES (?, ?, ?, ?, ?, 1, ?)",
            (
                record_id, anchor["prefix_last_event_id"], anchor["prefix_record_version"],
                chain_digest, anchor["key_id"], authenticator,
            ),
        )

    def _verify_event_chain_head(self, record_id: str) -> None:
        """Verify the authenticated chain head and every post-anchor event."""
        head = self._db.execute(
            "SELECT last_event_id, last_record_version, chain_digest, key_id, "
            "protocol_version, authenticator FROM prepared_call_recovery_event_chain_heads "
            "WHERE record_id = ?", (record_id,),
        ).fetchone()
        anchor = self._db.execute(
            "SELECT prefix_last_event_id, prefix_record_version, prefix_digest, key_id "
            "FROM prepared_call_recovery_legacy_anchors WHERE record_id = ?", (record_id,),
        ).fetchone()
        if head is None or anchor is None:
            raise RecoveryIntegrityError("recovery event-chain head or legacy anchor is missing")
        record_index = self._db.execute(
            "SELECT record_version FROM prepared_call_recovery WHERE record_id = ?",
            (record_id,),
        ).fetchone()
        if record_index is None:
            raise RecoveryRecordNotFound(record_id)
        if head["last_record_version"] != record_index["record_version"]:
            raise RecoveryIntegrityError("recovery record does not match its database index")
        if not isinstance(head["key_id"], str) or not head["key_id"].strip():
            raise RecoveryIntegrityError("recovery event-chain-head key identity is invalid")
        if head["protocol_version"] != 1:
            raise RecoveryIntegrityError("recovery event-chain-head protocol is unsupported")
        canonical = _canonical_event_chain_head(
            record_id=record_id,
            last_event_id=head["last_event_id"],
            last_record_version=head["last_record_version"],
            chain_digest=head["chain_digest"],
            key_id=head["key_id"],
            protocol_version=head["protocol_version"],
        )
        if not _verify_event_chain_head_authenticator(
            self._verifier(head["key_id"]), canonical, head["authenticator"],
        ):
            raise RecoveryIntegrityError("recovery event-chain-head authentication failed")
        anchor_event = self._db.execute(
            "SELECT integrity_status, event_digest FROM prepared_call_recovery_events "
            "WHERE record_id = ? AND event_id = ?",
            (record_id, anchor["prefix_last_event_id"]),
        ).fetchone()
        anchor_chain_digest = (
            bytes(anchor_event["event_digest"]).hex()
            if anchor_event is not None
            and anchor_event["integrity_status"] == "authenticated"
            and isinstance(anchor_event["event_digest"], bytes)
            else anchor["prefix_digest"]
        )
        if (
            head["last_event_id"] < anchor["prefix_last_event_id"]
            or head["last_record_version"] < anchor["prefix_record_version"]
            or head["last_event_id"] == anchor["prefix_last_event_id"]
            and (
                head["last_record_version"] != anchor["prefix_record_version"]
                or head["chain_digest"] != anchor_chain_digest
            )
        ):
            raise RecoveryIntegrityError("recovery event-chain-head position precedes or conflicts with legacy anchor")

        previous_event_id = anchor["prefix_last_event_id"]
        previous_version = anchor["prefix_record_version"]
        previous_digest = anchor_chain_digest
        events = self._db.execute(
            "SELECT event_id, record_version, event_type, payload_json, created_at, "
            "integrity_status, protocol_version, key_id, previous_digest, event_digest, authenticator "
            "FROM prepared_call_recovery_events WHERE record_id = ? AND event_id > ? "
            "ORDER BY event_id",
            (record_id, anchor["prefix_last_event_id"]),
        ).fetchall()
        for event in events:
            if (
                event["event_id"] <= previous_event_id
                or event["record_version"] != previous_version + 1
                or event["integrity_status"] != "authenticated"
                or event["protocol_version"] != 1
                or not isinstance(event["key_id"], str)
                or event["previous_digest"] != previous_digest
            ):
                raise RecoveryIntegrityError("recovery authenticated event chain linkage is invalid")
            try:
                payload = json.loads(event["payload_json"])
            except (TypeError, json.JSONDecodeError) as exc:
                raise RecoveryIntegrityError("recovery authenticated event JSON is malformed") from exc
            if not isinstance(payload, dict):
                raise RecoveryIntegrityError("recovery authenticated event payload must be an object")
            envelope = _canonical_event_envelope(
                record_id=record_id,
                record_version=event["record_version"],
                event_type=event["event_type"],
                payload=payload,
                created_at=event["created_at"],
                previous_digest=event["previous_digest"],
                key_id=event["key_id"],
                protocol_version=event["protocol_version"],
            )
            digest = _audit_event_digest(envelope)
            if not _verify_audit_event_authenticator(
                self._verifier(event["key_id"]), envelope, digest, event["authenticator"],
            ) or not isinstance(event["event_digest"], bytes) or not hmac.compare_digest(
                digest, event["event_digest"],
            ):
                raise RecoveryIntegrityError("recovery authenticated event integrity verification failed")
            previous_event_id = event["event_id"]
            previous_version = event["record_version"]
            previous_digest = digest.hex()

        if (
            head["last_event_id"] != previous_event_id
            or head["last_record_version"] != previous_version
            or head["chain_digest"] != previous_digest
        ):
            raise RecoveryIntegrityError("recovery event-chain head does not match authenticated event history")

    def _append_authenticated_event(
        self, *, event_id: int, record_id: str, record_version: int, event_type: str,
        payload: dict[str, Any], created_at: str,
    ) -> None:
        """Append one signed event and advance its authenticated head in the caller's transaction."""
        head = self._db.execute(
            "SELECT last_event_id, last_record_version, chain_digest, key_id "
            "FROM prepared_call_recovery_event_chain_heads WHERE record_id = ?",
            (record_id,),
        ).fetchone()
        if head is None or not isinstance(head["key_id"], str):
            raise RecoveryIntegrityError("recovery event-chain head is unavailable for append")
        if record_version != head["last_record_version"] + 1:
            raise RecoveryIntegrityError("recovery event version is not the next chain position")
        previous_digest = head["chain_digest"]
        envelope = _canonical_event_envelope(
            record_id=record_id,
            record_version=record_version,
            event_type=event_type,
            payload=payload,
            created_at=created_at,
            previous_digest=previous_digest,
            key_id=self._protector.key_id,
        )
        digest = _audit_event_digest(envelope)
        authenticator = _audit_event_authenticator(self._protector, envelope, digest)
        payload_json = json.dumps(
            payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False,
        )
        self._db.execute(
            "INSERT INTO prepared_call_recovery_events "
            "(event_id, record_id, record_version, event_type, payload_json, created_at, "
            "integrity_status, protocol_version, key_id, previous_digest, event_digest, authenticator) "
            "VALUES (?, ?, ?, ?, ?, ?, 'authenticated', 1, ?, ?, ?, ?)",
            (
                event_id, record_id, record_version, event_type, payload_json, created_at,
                self._protector.key_id, previous_digest, digest, authenticator,
            ),
        )
        last_event_id = event_id
        canonical_head = _canonical_event_chain_head(
            record_id=record_id,
            last_event_id=last_event_id,
            last_record_version=record_version,
            chain_digest=digest.hex(),
            key_id=self._protector.key_id,
        )
        head_authenticator = _event_chain_head_authenticator(self._protector, canonical_head)
        self._db.execute(
            "UPDATE prepared_call_recovery_event_chain_heads SET last_event_id = ?, "
            "last_record_version = ?, chain_digest = ?, key_id = ?, protocol_version = 1, "
            "authenticator = ? WHERE record_id = ?",
            (
                last_event_id, record_version, digest.hex(), self._protector.key_id,
                head_authenticator, record_id,
            ),
        )
        if self._db.execute("SELECT changes()").fetchone()[0] != 1:
            raise RecoveryIntegrityError("recovery event-chain head update did not affect one record")
        self._refresh_event_id_head(record_id)

    def _verify_legacy_anchor(self, record_id: str) -> None:
        """Verify the authenticated migration-time prefix, not post-anchor events."""
        anchor = self._db.execute(
            "SELECT prefix_last_event_id, prefix_record_version, prefix_digest, "
            "key_id, protocol_version, anchored_at, authenticator "
            "FROM prepared_call_recovery_legacy_anchors WHERE record_id = ?",
            (record_id,),
        ).fetchone()
        if anchor is None:
            raise RecoveryIntegrityError("recovery legacy-prefix anchor is missing")
        last_event_id, prefix_version, expected_digest, key_id, protocol_version, anchored_at, authenticator = anchor
        anchor_verifier = self._verifier(key_id)
        if protocol_version != 1:
            raise RecoveryIntegrityError("recovery legacy-prefix anchor protocol is unsupported")
        payload = _legacy_anchor_payload(
            record_id=record_id,
            prefix_last_event_id=last_event_id,
            prefix_record_version=prefix_version,
            prefix_digest=expected_digest,
            key_id=key_id,
            anchored_at=anchored_at,
            protocol_version=protocol_version,
        )
        if not anchor_verifier.verify(payload, authenticator):
            raise RecoveryIntegrityError("recovery legacy-prefix anchor authentication failed")
        rows = self._db.execute(
            "SELECT event_id, record_id, record_version, event_type, payload_json, created_at, "
            "integrity_status, protocol_version, key_id, previous_digest, event_digest, authenticator "
            "FROM prepared_call_recovery_events WHERE record_id = ? AND event_id <= ? "
            "ORDER BY event_id",
            (record_id, last_event_id),
        ).fetchall()
        event_data = [dict(row) for row in rows]
        if (
            len(event_data) != prefix_version
            or not event_data
            or event_data[-1]["event_id"] != last_event_id
            or event_data[-1]["record_version"] != prefix_version
            or _legacy_prefix_digest(event_data) != expected_digest
        ):
            raise RecoveryIntegrityError("recovery legacy event prefix does not match its migration anchor")
        authenticated_prefix = [
            event for event in event_data
            if event["integrity_status"] == "authenticated"
        ]
        if authenticated_prefix:
            if len(authenticated_prefix) != len(event_data):
                raise RecoveryIntegrityError("recovery anchor mixes authenticated and legacy-unverified events")
            previous_digest = _event_genesis_digest(record_id)
            for event in event_data:
                if (
                    event["protocol_version"] != 1
                    or not isinstance(event["key_id"], str)
                    or event["previous_digest"] != previous_digest
                    or not isinstance(event["event_digest"], bytes)
                ):
                    raise RecoveryIntegrityError("recovery authenticated creation prefix linkage is invalid")
                try:
                    payload = json.loads(event["payload_json"])
                except (TypeError, json.JSONDecodeError) as exc:
                    raise RecoveryIntegrityError("recovery authenticated creation event JSON is malformed") from exc
                envelope = _canonical_event_envelope(
                    record_id=record_id,
                    record_version=event["record_version"],
                    event_type=event["event_type"],
                    payload=payload,
                    created_at=event["created_at"],
                    previous_digest=event["previous_digest"],
                    key_id=event["key_id"],
                    protocol_version=event["protocol_version"],
                )
                digest = _audit_event_digest(envelope)
                if (
                    not hmac.compare_digest(digest, event["event_digest"])
                    or not _verify_audit_event_authenticator(
                        self._verifier(event["key_id"]), envelope, digest, event["authenticator"],
                    )
                ):
                    raise RecoveryIntegrityError("recovery authenticated creation event integrity verification failed")
                previous_digest = digest.hex()

    def _insert_legacy_anchor(self, record_id: str) -> None:
        """Anchor the current event prefix; this is not retroactive event authentication."""
        events = self._db.execute(
            "SELECT event_id, record_id, record_version, event_type, payload_json, created_at "
            "FROM prepared_call_recovery_events WHERE record_id = ? ORDER BY event_id",
            (record_id,),
        ).fetchall()
        record_row = self._db.execute(
            "SELECT * FROM prepared_call_recovery WHERE record_id = ?", (record_id,)
        ).fetchone()
        if record_row is None:
            raise RecoveryIntegrityError("cannot anchor events without a recovery record")
        record = self._load_row(record_row)
        event_data = [dict(event) for event in events]
        if len(event_data) != record.version:
            raise RecoveryIntegrityError("recovery event count does not match record version")
        prefix_digest = _legacy_prefix_digest(event_data)
        if [event["record_version"] for event in event_data] != list(range(1, record.version + 1)):
            raise RecoveryIntegrityError("recovery event versions do not match record version")
        anchored_at = datetime.now(timezone.utc).isoformat()
        payload = _legacy_anchor_payload(
            record_id=record_id,
            prefix_last_event_id=event_data[-1]["event_id"],
            prefix_record_version=record.version,
            prefix_digest=prefix_digest,
            key_id=self._protector.key_id,
            anchored_at=anchored_at,
        )
        authenticator = self._protector.protect(payload)
        if not isinstance(authenticator, bytes) or not authenticator:
            raise RecoveryProtectionError("legacy anchor protector must return non-empty bytes")
        self._db.execute(
            "INSERT INTO prepared_call_recovery_legacy_anchors "
            "(record_id, prefix_last_event_id, prefix_record_version, prefix_digest, "
            "key_id, protocol_version, anchored_at, authenticator) "
            "VALUES (?, ?, ?, ?, ?, 1, ?, ?)",
            (
                record_id, event_data[-1]["event_id"], record.version, prefix_digest,
                self._protector.key_id, anchored_at, authenticator,
            ),
        )
        self._insert_event_chain_head_from_anchor(record_id)

    def _load_row(self, row: sqlite3.Row) -> PreparedCallRecoveryRecord:
        raw = row["payload_json"]
        payload = raw.encode("utf-8")
        key_id = row["key_id"] if "key_id" in row.keys() and row["key_id"] else None
        if key_id is None:
            # v1/v2 databases are authenticated before the v3 anchor table exists.
            # Do not query a table that the migration being executed has not created.
            has_anchors = self._db.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' "
                "AND name = 'prepared_call_recovery_legacy_anchors'"
            ).fetchone()
            anchor = None
            if has_anchors is not None:
                anchor = self._db.execute(
                    "SELECT key_id FROM prepared_call_recovery_legacy_anchors WHERE record_id = ?",
                    (row["record_id"],),
                ).fetchone()
            key_id = anchor["key_id"] if anchor is not None else self._protector.key_id
        if not self._verifier(key_id).verify(payload, row["authenticator"]):
            raise RecoveryIntegrityError("prepared-call recovery record authentication failed")
        record = _decode(raw)
        if record.record_id != row["record_id"] or record.version != row["record_version"] or record.state.value != row["state"]:
            raise RecoveryIntegrityError("recovery record does not match its database index")
        return record

    def _create_with_prepared_authentication(
        self, record: PreparedCallRecoveryRecord, event_id: int,
    ) -> None:
        """Create a record using remote-prepared signatures and transaction-local verification."""
        signer = self._remote_signer
        key_id = self._signing_key_id
        resolver = self._local_verifier_resolver
        if signer is None or key_id is None or resolver is None:
            raise RecoveryProtectionError("prepared remote authentication is not fully configured")

        raw = _canonical(record)
        event_payload = {
            "state": record.state.value,
            "reason_code": record.reason_code,
        }
        payload_json = json.dumps(
            event_payload, ensure_ascii=False, sort_keys=True,
            separators=(",", ":"), allow_nan=False,
        )
        previous_digest = _event_genesis_digest(record.record_id)
        event_envelope = _canonical_event_envelope(
            record_id=record.record_id,
            record_version=record.version,
            event_type="record.created",
            payload=event_payload,
            created_at=record.updated_at,
            previous_digest=previous_digest,
            key_id=key_id,
        )
        event_digest = _audit_event_digest(event_envelope)
        event_auth_payload = _EVENT_AUTH_DOMAIN + event_envelope + event_digest

        legacy_event = {
            "event_id": event_id,
            "record_id": record.record_id,
            "record_version": record.version,
            "event_type": "record.created",
            "payload_json": payload_json,
            "created_at": record.updated_at,
        }
        prefix_digest = _legacy_prefix_digest([legacy_event])
        anchor_payload = _legacy_anchor_payload(
            record_id=record.record_id,
            prefix_last_event_id=event_id,
            prefix_record_version=record.version,
            prefix_digest=prefix_digest,
            key_id=key_id,
            anchored_at=record.updated_at,
        )

        chain_digest = event_digest.hex()
        canonical_chain_head = _canonical_event_chain_head(
            record_id=record.record_id,
            last_event_id=event_id,
            last_record_version=record.version,
            chain_digest=chain_digest,
            key_id=key_id,
        )
        chain_head_auth_payload = _EVENT_CHAIN_HEAD_AUTH_DOMAIN + canonical_chain_head

        identity_rows = [{
            "created_at": record.updated_at,
            "event_digest": event_digest.hex(),
            "event_id": event_id,
            "event_type": "record.created",
            "payload_json": payload_json,
            "record_version": record.version,
        }]
        identity_encoded = json.dumps(
            identity_rows, ensure_ascii=False, sort_keys=True,
            separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")
        identity_digest = hashlib.sha256(
            b"AIOS-H010-D3-EVENT-ID-MAP-v1\\0"
            + record.record_id.encode("utf-8") + identity_encoded
        ).hexdigest()
        identity_head_envelope = json.dumps({
            "event_count": 1,
            "identity_digest": identity_digest,
            "key_id": key_id,
            "last_event_id": event_id,
            "record_id": record.record_id,
            "protocol_version": 1,
        }, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        identity_head_auth_payload = (
            b"AIOS-H010-D3-EVENT-ID-HEAD-AUTH-v1\\0" + identity_head_envelope
        )

        bundle = prepare_authentication_bundle(
            record_id=record.record_id,
            expected_version=None,
            reserved_event_id=event_id,
            key_id=key_id,
            signer=signer,
            payloads=(
                ("record", raw),
                ("event", event_auth_payload),
                ("legacy_anchor", anchor_payload),
                ("event_chain_head", chain_head_auth_payload),
                ("event_id_head", identity_head_auth_payload),
            ),
        )
        if (
            bundle.record_id != record.record_id
            or bundle.expected_version is not None
            or bundle.reserved_event_id != event_id
            or bundle.key_id != key_id
        ):
            raise RecoveryProtectionError("prepared authentication bundle binding mismatch")
        artifacts = {artifact.purpose: artifact for artifact in bundle.artifacts}
        required_purposes = {
            "record", "event", "legacy_anchor", "event_chain_head", "event_id_head",
        }
        if set(artifacts) != required_purposes:
            raise RecoveryProtectionError("prepared authentication bundle is incomplete")

        # Resolve exactly once, before BEGIN IMMEDIATE. Only this local verifier
        # is used while the write transaction is open.
        try:
            verifier = resolver.resolve_local(key_id)
        except Exception as exc:
            raise RecoveryKeyUnavailable(
                f"local recovery verification key is unavailable: {key_id}"
            ) from exc
        if (
            verifier is None
            or getattr(verifier, "key_id", None) != key_id
            or not callable(getattr(verifier, "verify", None))
        ):
            raise RecoveryKeyUnavailable("resolved local recovery verifier identity mismatch")

        with self._lock:
            try:
                self._db.execute("BEGIN IMMEDIATE")
                for purpose in (
                    "record", "event", "legacy_anchor", "event_chain_head", "event_id_head",
                ):
                    artifact = artifacts[purpose]
                    if not verifier.verify(artifact.canonical_payload, artifact.authenticator):
                        raise RecoveryProtectionError(
                            f"prepared authentication artifact failed local verification: {purpose}"
                        )

                self._db.execute(
                    "INSERT INTO prepared_call_recovery "
                    "(record_id, record_version, state, payload_json, authenticator, updated_at, key_id) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        record.record_id, record.version, record.state.value,
                        raw.decode("utf-8"), artifacts["record"].authenticator,
                        record.updated_at, key_id,
                    ),
                )
                self._db.execute(
                    "INSERT INTO prepared_call_recovery_events "
                    "(event_id, record_id, record_version, event_type, payload_json, created_at, "
                    "integrity_status, protocol_version, key_id, previous_digest, event_digest, authenticator) "
                    "VALUES (?, ?, ?, 'record.created', ?, ?, 'authenticated', 1, ?, ?, ?, ?)",
                    (
                        event_id, record.record_id, record.version, payload_json,
                        record.updated_at, key_id, previous_digest, event_digest,
                        artifacts["event"].authenticator,
                    ),
                )
                self._db.execute(
                    "INSERT INTO prepared_call_recovery_legacy_anchors "
                    "(record_id, prefix_last_event_id, prefix_record_version, prefix_digest, "
                    "key_id, protocol_version, anchored_at, authenticator) "
                    "VALUES (?, ?, ?, ?, ?, 1, ?, ?)",
                    (
                        record.record_id, event_id, record.version, prefix_digest,
                        key_id, record.updated_at, artifacts["legacy_anchor"].authenticator,
                    ),
                )
                self._db.execute(
                    "INSERT INTO prepared_call_recovery_event_chain_heads "
                    "(record_id, last_event_id, last_record_version, chain_digest, key_id, "
                    "protocol_version, authenticator) VALUES (?, ?, ?, ?, ?, 1, ?)",
                    (
                        record.record_id, event_id, record.version, chain_digest,
                        key_id, artifacts["event_chain_head"].authenticator,
                    ),
                )
                self._db.execute(
                    "INSERT INTO prepared_call_recovery_event_id_heads "
                    "(record_id, event_count, last_event_id, identity_digest, key_id, authenticator) "
                    "VALUES (?, 1, ?, ?, ?, ?)",
                    (
                        record.record_id, event_id, identity_digest, key_id,
                        artifacts["event_id_head"].authenticator,
                    ),
                )
                self._db.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise RecoveryVersionConflict("recovery record already exists") from exc
            except sqlite3.Error as exc:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise RecoveryStoreError("unable to create recovery record") from exc
            except Exception:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    def create(self, record: PreparedCallRecoveryRecord) -> None:
        if (
            not isinstance(record, PreparedCallRecoveryRecord)
            or record.version != 1
            or record.state is not PreparedCallState.PREPARED
        ):
            raise ValueError("create requires a version-1 PREPARED recovery record")
        try:
            event_id = self._reserve_event_id()
        except sqlite3.Error as exc:
            raise RecoveryStoreError("unable to create recovery record") from exc
        if self._remote_signer is not None:
            self._create_with_prepared_authentication(record, event_id)
            return
        raw = _canonical(record).decode("utf-8")
        mac = self._protector.protect(raw.encode("utf-8"))
        if not isinstance(mac, bytes) or not mac:
            raise RecoveryProtectionError("record protector must return non-empty bytes")
        event = json.dumps({"state": record.state.value, "reason_code": record.reason_code}, sort_keys=True, separators=(",", ":"))
        with self._lock:
            try:
                self._db.execute("BEGIN IMMEDIATE")
                self._db.execute(
                    "INSERT INTO prepared_call_recovery(record_id, record_version, state, payload_json, authenticator, updated_at, key_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (record.record_id, record.version, record.state.value, raw, mac, record.updated_at, self._protector.key_id),
                )
                event_payload = {
                    "state": record.state.value,
                    "reason_code": record.reason_code,
                }
                previous_digest = _event_genesis_digest(record.record_id)
                event_envelope = _canonical_event_envelope(
                    record_id=record.record_id,
                    record_version=record.version,
                    event_type="record.created",
                    payload=event_payload,
                    created_at=record.updated_at,
                    previous_digest=previous_digest,
                    key_id=self._protector.key_id,
                )
                event_digest = _audit_event_digest(event_envelope)
                event_authenticator = _audit_event_authenticator(
                    self._protector, event_envelope, event_digest,
                )
                event = json.dumps(
                    event_payload, ensure_ascii=False, sort_keys=True,
                    separators=(",", ":"), allow_nan=False,
                )
                self._db.execute(
                    "INSERT INTO prepared_call_recovery_events "
                    "(event_id, record_id, record_version, event_type, payload_json, created_at, "
                    "integrity_status, protocol_version, key_id, previous_digest, event_digest, authenticator) "
                    "VALUES (?, ?, ?, 'record.created', ?, ?, 'authenticated', 1, ?, ?, ?, ?)",
                    (
                        event_id, record.record_id, record.version, event, record.updated_at,
                        self._protector.key_id, previous_digest, event_digest, event_authenticator,
                    ),
                )
                self._insert_legacy_anchor(record.record_id)
                self._refresh_event_id_head(record.record_id)
                self._db.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise RecoveryVersionConflict("recovery record already exists") from exc
            except sqlite3.Error as exc:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise RecoveryStoreError("unable to create recovery record") from exc
            except Exception:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    def get(self, record_id: str) -> PreparedCallRecoveryRecord:
        _required(record_id, "record_id")
        with self._lock:
            row = self._db.execute("SELECT * FROM prepared_call_recovery WHERE record_id = ?", (record_id,)).fetchone()
            if row is None:
                raise RecoveryRecordNotFound(record_id)
            self._verify_legacy_anchor(record_id)
            self._verify_event_chain_head(record_id)
            self._verify_event_id_head(record_id)
            return self._load_row(row)

    def _transition_with_prepared_authentication(
        self, record_id: str, *, expected_version: int, new_state: PreparedCallState,
        reason_code: str, approval_ref: str | None, adapter_idempotency_ref: str | None,
        now: str, event_id: int, event_type: str = "record.transitioned",
        event_payload: dict[str, Any] | None = None,
    ) -> PreparedCallRecoveryRecord:
        signer, active_key, resolver = self._remote_signer, self._signing_key_id, self._local_verifier_resolver
        if signer is None or active_key is None or resolver is None:
            raise RecoveryProtectionError("remote transition authentication is not fully configured")

        # Discover key identities before transactions; all are resolved locally.
        with self._lock:
            key_ids = {active_key}
            for table in (
                "prepared_call_recovery", "prepared_call_recovery_legacy_anchors",
                "prepared_call_recovery_event_chain_heads", "prepared_call_recovery_event_id_heads",
            ):
                found = self._db.execute(
                    f"SELECT key_id FROM {table} WHERE record_id = ?", (record_id,)
                ).fetchone()
                if found is not None and found["key_id"]:
                    key_ids.add(found["key_id"])
            for found in self._db.execute(
                "SELECT DISTINCT key_id FROM prepared_call_recovery_events "
                "WHERE record_id = ? AND integrity_status = 'authenticated'", (record_id,)
            ).fetchall():
                if found["key_id"]:
                    key_ids.add(found["key_id"])

        verifiers = {}
        for key_id in key_ids:
            try:
                verifier = resolver.resolve_local(key_id)
            except Exception as exc:
                raise RecoveryKeyUnavailable(f"local recovery verification key is unavailable: {key_id}") from exc
            if getattr(verifier, "key_id", None) != key_id or not callable(getattr(verifier, "verify", None)):
                raise RecoveryKeyUnavailable("resolved local recovery verifier identity mismatch")
            verifiers[key_id] = verifier

        # Authenticate a stable read snapshot using only pre-resolved local verifiers.
        with self._lock:
            try:
                self._db.execute("BEGIN")
                self._local_verifier_cache = verifiers
                row = self._db.execute(
                    "SELECT * FROM prepared_call_recovery WHERE record_id = ?", (record_id,)
                ).fetchone()
                if row is None:
                    raise RecoveryRecordNotFound(record_id)
                self._verify_legacy_anchor(record_id)
                self._verify_event_chain_head(record_id)
                self._verify_event_id_head(record_id)
                current = self._load_row(row)
                if current.version != expected_version:
                    raise RecoveryVersionConflict(
                        f"recovery version conflict: expected {expected_version}, current {current.version}"
                    )
                if new_state not in _ALLOWED.get(current.state, set()):
                    raise RecoveryTransitionError(f"invalid recovery transition: {current.state.value} -> {new_state.value}")
                if new_state in {
                    PreparedCallState.AWAITING_APPROVAL, PreparedCallState.APPROVED,
                    PreparedCallState.EXECUTION_CLAIMED,
                } and not (approval_ref or current.approval_ref):
                    raise RecoveryTransitionError("approval_ref must be durably bound before approval lifecycle transitions")
                snapshot = {
                    "record": [dict(row)],
                    "anchor": [dict(self._db.execute(
                        "SELECT * FROM prepared_call_recovery_legacy_anchors WHERE record_id=?", (record_id,)
                    ).fetchone())],
                    "chain": [dict(self._db.execute(
                        "SELECT * FROM prepared_call_recovery_event_chain_heads WHERE record_id=?", (record_id,)
                    ).fetchone())],
                    "identity": [dict(self._db.execute(
                        "SELECT * FROM prepared_call_recovery_event_id_heads WHERE record_id=?", (record_id,)
                    ).fetchone())],
                    "events": [dict(x) for x in self._db.execute(
                        "SELECT * FROM prepared_call_recovery_events WHERE record_id=? ORDER BY event_id", (record_id,)
                    ).fetchall()],
                }
                if event_type == "record.reconciled" and any(
                    json.loads(item["payload_json"]).get("attestation_id") == (event_payload or {}).get("attestation_id")
                    for item in snapshot["events"] if item["event_type"] == "record.reconciled"
                ):
                    raise RecoveryTransitionError("reconciliation attestation has already been consumed")
                self._db.execute("COMMIT")
            except Exception:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise
            finally:
                self._local_verifier_cache = None

        updated = replace(
            current, state=new_state, version=current.version + 1, updated_at=now,
            reason_code=reason_code,
            approval_ref=approval_ref if approval_ref is not None else current.approval_ref,
            adapter_idempotency_ref=adapter_idempotency_ref if adapter_idempotency_ref is not None else current.adapter_idempotency_ref,
        )
        raw = _canonical(updated)
        payload = event_payload if event_payload is not None else {
            "from_state": current.state.value, "to_state": new_state.value,
            "reason_code": reason_code, "approval_ref": updated.approval_ref,
        }
        payload_json = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
        previous_digest = snapshot["chain"][0]["chain_digest"]
        envelope = _canonical_event_envelope(
            record_id=record_id, record_version=updated.version, event_type=event_type,
            payload=payload, created_at=now, previous_digest=previous_digest, key_id=active_key,
        )
        digest = _audit_event_digest(envelope)
        chain_head = _canonical_event_chain_head(
            record_id=record_id, last_event_id=event_id, last_record_version=updated.version,
            chain_digest=digest.hex(), key_id=active_key,
        )
        identity_rows = []
        for event in snapshot["events"]:
            raw_digest = event["event_digest"]
            identity_rows.append({
                "created_at": event["created_at"],
                "event_digest": bytes(raw_digest).hex() if isinstance(raw_digest, (bytes, bytearray, memoryview)) else None,
                "event_id": event["event_id"], "event_type": event["event_type"],
                "payload_json": event["payload_json"], "record_version": event["record_version"],
            })
        identity_rows.append({
            "created_at": now, "event_digest": digest.hex(), "event_id": event_id,
            "event_type": event_type, "payload_json": payload_json,
            "record_version": updated.version,
        })
        identity_encoded = json.dumps(
            identity_rows, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")
        identity_digest = hashlib.sha256(
            b"AIOS-H010-D3-EVENT-ID-MAP-v1\\0" + record_id.encode("utf-8") + identity_encoded
        ).hexdigest()
        identity_head = json.dumps({
            "event_count": len(identity_rows), "identity_digest": identity_digest,
            "key_id": active_key, "last_event_id": event_id, "record_id": record_id,
            "protocol_version": 1,
        }, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")

        bundle = prepare_authentication_bundle(
            record_id=record_id, expected_version=expected_version, reserved_event_id=event_id,
            key_id=active_key, signer=signer,
            payloads=(
                ("record", raw),
                ("event", _EVENT_AUTH_DOMAIN + envelope + digest),
                ("event_chain_head", _EVENT_CHAIN_HEAD_AUTH_DOMAIN + chain_head),
                ("event_id_head", b"AIOS-H010-D3-EVENT-ID-HEAD-AUTH-v1\\0" + identity_head),
            ),
        )
        artifacts = {x.purpose: x for x in bundle.artifacts}
        if (
            bundle.record_id != record_id or bundle.expected_version != expected_version
            or bundle.reserved_event_id != event_id or bundle.key_id != active_key
            or set(artifacts) != {"record", "event", "event_chain_head", "event_id_head"}
        ):
            raise RecoveryProtectionError("prepared transition authentication bundle binding mismatch")
        active_verifier = verifiers[active_key]

        def row_signature(rows):
            return tuple(tuple(sorted(
                (k, ("bytes", bytes(v).hex()) if isinstance(v, (bytes, bytearray, memoryview)) else v)
                for k, v in row.items()
            )) for row in rows)

        # Full snapshot equality is the CAS guard for every event/head dependency.
        with self._lock:
            try:
                self._db.execute("BEGIN IMMEDIATE")
                current_snapshot = {
                    "record": [dict(self._db.execute(
                        "SELECT * FROM prepared_call_recovery WHERE record_id=?", (record_id,)
                    ).fetchone())],
                    "anchor": [dict(self._db.execute(
                        "SELECT * FROM prepared_call_recovery_legacy_anchors WHERE record_id=?", (record_id,)
                    ).fetchone())],
                    "chain": [dict(self._db.execute(
                        "SELECT * FROM prepared_call_recovery_event_chain_heads WHERE record_id=?", (record_id,)
                    ).fetchone())],
                    "identity": [dict(self._db.execute(
                        "SELECT * FROM prepared_call_recovery_event_id_heads WHERE record_id=?", (record_id,)
                    ).fetchone())],
                    "events": [dict(x) for x in self._db.execute(
                        "SELECT * FROM prepared_call_recovery_events WHERE record_id=? ORDER BY event_id", (record_id,)
                    ).fetchall()],
                }
                if any(row_signature(current_snapshot[k]) != row_signature(snapshot[k]) for k in snapshot):
                    raise RecoveryVersionConflict("recovery snapshot changed during signature preparation")
                if event_type == "record.reconciled":
                    attestation_id = (event_payload or {}).get("attestation_id")
                    existing = self._db.execute(
                        "SELECT payload_json FROM prepared_call_recovery_events "
                        "WHERE event_type = 'record.reconciled'"
                    ).fetchall()
                    if any(
                        json.loads(item["payload_json"]).get("attestation_id") == attestation_id
                        for item in existing
                    ):
                        raise RecoveryTransitionError("reconciliation attestation has already been consumed")
                for purpose in ("record", "event", "event_chain_head", "event_id_head"):
                    artifact = artifacts[purpose]
                    if not active_verifier.verify(artifact.canonical_payload, artifact.authenticator):
                        raise RecoveryProtectionError(f"prepared transition artifact failed local verification: {purpose}")
                self._db.execute(
                    "UPDATE prepared_call_recovery SET record_version=?,state=?,payload_json=?,authenticator=?,updated_at=?,key_id=? "
                    "WHERE record_id=? AND record_version=?",
                    (updated.version, updated.state.value, raw.decode("utf-8"),
                     artifacts["record"].authenticator, now, active_key, record_id, expected_version),
                )
                if self._db.execute("SELECT changes()").fetchone()[0] != 1:
                    raise RecoveryVersionConflict("recovery record changed concurrently")
                self._db.execute(
                    "INSERT INTO prepared_call_recovery_events "
                    "(event_id,record_id,record_version,event_type,payload_json,created_at,integrity_status,protocol_version,key_id,previous_digest,event_digest,authenticator) "
                    "VALUES (?,?,?,?,?,?,'authenticated',1,?,?,?,?)",
                    (event_id, record_id, updated.version, event_type, payload_json, now, active_key,
                     previous_digest, digest, artifacts["event"].authenticator),
                )
                self._db.execute(
                    "UPDATE prepared_call_recovery_event_chain_heads SET last_event_id=?,last_record_version=?,chain_digest=?,key_id=?,protocol_version=1,authenticator=? WHERE record_id=?",
                    (event_id, updated.version, digest.hex(), active_key,
                     artifacts["event_chain_head"].authenticator, record_id),
                )
                if self._db.execute("SELECT changes()").fetchone()[0] != 1:
                    raise RecoveryIntegrityError("recovery event-chain head update did not affect one record")
                self._db.execute(
                    "UPDATE prepared_call_recovery_event_id_heads SET event_count=?,last_event_id=?,identity_digest=?,key_id=?,authenticator=? WHERE record_id=?",
                    (len(identity_rows), event_id, identity_digest, active_key,
                     artifacts["event_id_head"].authenticator, record_id),
                )
                if self._db.execute("SELECT changes()").fetchone()[0] != 1:
                    raise RecoveryIntegrityError("recovery event-ID identity head update did not affect one record")
                self._db.execute("COMMIT")
                return updated
            except (RecoveryRecordNotFound, RecoveryVersionConflict, RecoveryTransitionError,
                    RecoveryIntegrityError, RecoveryProtectionError):
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise
            except sqlite3.IntegrityError as exc:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise RecoveryVersionConflict("recovery transition lost its compare-and-swap") from exc
            except sqlite3.Error as exc:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise RecoveryStoreError("transactional recovery transition failed") from exc
            except Exception:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    def reconcile_unknown(
        self, record_id: str, *, expected_version: int,
        attestation: ReconciliationAttestation,
    ) -> PreparedCallRecoveryRecord:
        """Reconcile UNKNOWN only with a host-verified, request-bound attestation.

        Local and remote-signed stores commit the record and authenticated event
        atomically; remote signing uses a prepared bundle and full-snapshot CAS.
        """
        _required(record_id, "record_id")
        if isinstance(expected_version, bool) or not isinstance(expected_version, int) or expected_version < 1:
            raise ValueError("expected_version must be a positive integer")
        if not isinstance(attestation, ReconciliationAttestation):
            raise RecoveryTransitionError("a ReconciliationAttestation is required")
        verifier = self._reconciliation_verifier
        if verifier is None:
            raise RecoveryProtectionError("reconciliation verifier is not configured")
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        if self._remote_signer is not None:
            current = self.get(record_id)
            if current.version != expected_version:
                raise RecoveryVersionConflict(
                    f"recovery version conflict: expected {expected_version}, current {current.version}"
                )
            if current.state is not PreparedCallState.UNKNOWN:
                raise RecoveryTransitionError("only UNKNOWN records may be reconciled")
            binding = {
                "record_id": current.record_id, "expected_record_version": current.version,
                "run_id": current.run_id, "task_id": current.task_id,
                "plan_id": current.plan_id, "plan_version": current.plan_version,
                "step_id": current.step_id, "tenant_scope": current.scope,
                "actor_ref": current.actor_ref, "tool_name": current.tool_name,
                "tool_version": current.tool_version, "action": current.action,
                "resource_ref": current.resource_ref, "argument_digest": current.argument_digest,
                "tool_spec_digest": current.tool_spec_digest, "approval_ref": current.approval_ref,
            }
            if any(getattr(attestation, key) != value for key, value in binding.items()):
                raise RecoveryProtectionError("reconciliation attestation does not match the persisted request")
            if datetime.fromisoformat(attestation.issued_at) > now_dt or datetime.fromisoformat(attestation.expires_at) <= now_dt:
                raise RecoveryProtectionError("reconciliation attestation is not currently valid")
            try:
                verified = verifier.verify(attestation, current, now=now_dt)
            except Exception as exc:
                raise RecoveryProtectionError("reconciliation attestation verifier failed") from exc
            if verified is not True:
                raise RecoveryProtectionError("reconciliation attestation was not verified")
            with self._lock:
                prior_reconciliations = self._db.execute(
                    "SELECT payload_json FROM prepared_call_recovery_events "
                    "WHERE event_type = 'record.reconciled'"
                ).fetchall()
            if any(
                json.loads(item["payload_json"]).get("attestation_id") == attestation.attestation_id
                for item in prior_reconciliations
            ):
                raise RecoveryTransitionError("reconciliation attestation has already been consumed")
            payload = _reconciliation_event_payload(attestation, from_state=current.state)
            event_id = self._reserve_event_id()
            return self._transition_with_prepared_authentication(
                record_id, expected_version=expected_version,
                new_state=PreparedCallState.RECONCILED,
                reason_code=attestation.finding_code, approval_ref=None,
                adapter_idempotency_ref=None, now=now, event_id=event_id,
                event_type="record.reconciled", event_payload=payload,
            )

        with self._lock:
            try:
                self._db.execute("BEGIN IMMEDIATE")
                row = self._db.execute("SELECT * FROM prepared_call_recovery WHERE record_id = ?", (record_id,)).fetchone()
                if row is None:
                    raise RecoveryRecordNotFound(record_id)
                self._verify_legacy_anchor(record_id)
                self._verify_event_chain_head(record_id)
                self._verify_event_id_head(record_id)
                current = self._load_row(row)
                if current.version != expected_version:
                    raise RecoveryVersionConflict(f"recovery version conflict: expected {expected_version}, current {current.version}")
                if current.state is not PreparedCallState.UNKNOWN:
                    raise RecoveryTransitionError("only UNKNOWN records may be reconciled")
                binding = {
                    "record_id": current.record_id, "expected_record_version": current.version,
                    "run_id": current.run_id, "task_id": current.task_id,
                    "plan_id": current.plan_id, "plan_version": current.plan_version,
                    "step_id": current.step_id, "tenant_scope": current.scope,
                    "actor_ref": current.actor_ref, "tool_name": current.tool_name,
                    "tool_version": current.tool_version, "action": current.action,
                    "resource_ref": current.resource_ref, "argument_digest": current.argument_digest,
                    "tool_spec_digest": current.tool_spec_digest, "approval_ref": current.approval_ref,
                }
                if any(getattr(attestation, key) != value for key, value in binding.items()):
                    raise RecoveryProtectionError("reconciliation attestation does not match the persisted request")
                if datetime.fromisoformat(attestation.issued_at) > now_dt or datetime.fromisoformat(attestation.expires_at) <= now_dt:
                    raise RecoveryProtectionError("reconciliation attestation is not currently valid")
                try:
                    verified = verifier.verify(attestation, current, now=now_dt)
                except Exception as exc:
                    raise RecoveryProtectionError("reconciliation attestation verifier failed") from exc
                if verified is not True:
                    raise RecoveryProtectionError("reconciliation attestation was not verified")
                prior_reconciliations = self._db.execute(
                    "SELECT payload_json FROM prepared_call_recovery_events "
                    "WHERE event_type = 'record.reconciled'"
                ).fetchall()
                if any(
                    json.loads(item["payload_json"]).get("attestation_id") == attestation.attestation_id
                    for item in prior_reconciliations
                ):
                    raise RecoveryTransitionError("reconciliation attestation has already been consumed")
                event_id = self._reserve_event_id_in_transaction()
                updated = replace(current, state=PreparedCallState.RECONCILED,
                    version=current.version + 1, updated_at=now, reason_code=attestation.finding_code)
                raw = _canonical(updated).decode("utf-8")
                authenticator = self._protector.protect(raw.encode("utf-8"))
                if not isinstance(authenticator, bytes) or not authenticator:
                    raise RecoveryProtectionError("record protector must return non-empty bytes")
                payload = _reconciliation_event_payload(attestation, from_state=current.state)
                self._db.execute(
                    "UPDATE prepared_call_recovery SET record_version=?, state=?, payload_json=?, authenticator=?, updated_at=?, key_id=? WHERE record_id=? AND record_version=?",
                    (updated.version, updated.state.value, raw, authenticator, now, self._protector.key_id, record_id, expected_version),
                )
                if self._db.execute("SELECT changes()").fetchone()[0] != 1:
                    raise RecoveryVersionConflict("recovery record changed concurrently")
                self._append_authenticated_event(event_id=event_id, record_id=record_id,
                    record_version=updated.version, event_type="record.reconciled", payload=payload, created_at=now)
                self._db.execute("COMMIT")
                return updated
            except (RecoveryRecordNotFound, RecoveryVersionConflict, RecoveryTransitionError,
                    RecoveryIntegrityError, RecoveryProtectionError):
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise
            except sqlite3.IntegrityError as exc:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise RecoveryVersionConflict("recovery reconciliation lost its compare-and-swap") from exc
            except sqlite3.Error as exc:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise RecoveryStoreError("transactional recovery reconciliation failed") from exc
            except Exception:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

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
        if new_state is PreparedCallState.RECONCILED:
            raise RecoveryTransitionError(
                "RECONCILED requires reconcile_unknown() with a verified attestation"
            )
        now = datetime.now(timezone.utc).isoformat()
        try:
            event_id = self._reserve_event_id()
        except sqlite3.Error as exc:
            raise RecoveryStoreError("transactional recovery transition failed") from exc
        if self._remote_signer is not None:
            return self._transition_with_prepared_authentication(
                record_id, expected_version=expected_version, new_state=new_state,
                reason_code=reason_code, approval_ref=approval_ref,
                adapter_idempotency_ref=adapter_idempotency_ref, now=now, event_id=event_id,
            )
        with self._lock:
            try:
                self._db.execute("BEGIN IMMEDIATE")
                row = self._db.execute("SELECT * FROM prepared_call_recovery WHERE record_id = ?", (record_id,)).fetchone()
                if row is None:
                    raise RecoveryRecordNotFound(record_id)
                self._verify_legacy_anchor(record_id)
                self._verify_event_chain_head(record_id)
                self._verify_event_id_head(record_id)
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
                    "UPDATE prepared_call_recovery SET record_version=?, state=?, payload_json=?, authenticator=?, updated_at=?, key_id=? WHERE record_id=? AND record_version=?",
                    (updated.version, updated.state.value, raw, mac, now, self._protector.key_id, record_id, expected_version),
                )
                if self._db.execute("SELECT changes()").fetchone()[0] != 1:
                    raise RecoveryVersionConflict("recovery record changed concurrently")
                self._append_authenticated_event(
                    event_id=event_id,
                    record_id=record_id,
                    record_version=updated.version,
                    event_type="record.transitioned",
                    payload={
                        "from_state": current.state.value,
                        "to_state": new_state.value,
                        "reason_code": reason_code,
                        "approval_ref": updated.approval_ref,
                    },
                    created_at=now,
                )
                self._db.execute("COMMIT")
                return updated
            except (RecoveryRecordNotFound, RecoveryVersionConflict, RecoveryTransitionError, RecoveryIntegrityError, RecoveryProtectionError):
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise
            except sqlite3.Error as exc:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise RecoveryStoreError("transactional recovery transition failed") from exc
            except Exception:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    def verify_historical_reconciliation(
        self,
        record_id: str,
        *,
        attestation_id: str,
        verifier: HistoricalReconciliationAttestationVerifier,
        verified_at: datetime | None = None,
    ) -> bool:
        """Verify a committed attestation against its authenticated terminal audit event.

        This is read-only: it never changes recovery state, checkpoints, approvals,
        or adapter execution. Temporal key, identity, grant, and evidence history
        remain the responsibility of the host-provided verifier.
        """
        _required(record_id, "record_id")
        _required(attestation_id, "attestation_id")
        if verifier is None or not callable(getattr(verifier, "verify_historical", None)):
            raise RecoveryProtectionError("historical reconciliation verifier is not configured")
        checked_at = datetime.now(timezone.utc) if verified_at is None else verified_at
        if (
            not isinstance(checked_at, datetime)
            or checked_at.tzinfo is None
            or checked_at.utcoffset() is None
        ):
            raise ValueError("verified_at must be a timezone-aware datetime")

        current = self.get(record_id)
        if current.state is not PreparedCallState.RECONCILED:
            raise RecoveryTransitionError("historical verification requires a RECONCILED record")

        matching_event: dict[str, Any] | None = None
        cursor = 0
        while True:
            page = self.list_events(record_id, after_event_id=cursor, limit=1000)
            if not page:
                break
            for event in page:
                cursor = max(cursor, event["event_id"])
                if (
                    event["event_type"] == "record.reconciled"
                    and event["payload"].get("attestation_id") == attestation_id
                ):
                    if matching_event is not None:
                        raise RecoveryIntegrityError(
                            "multiple reconciliation events reference the same attestation ID"
                        )
                    matching_event = event
            if len(page) < 1000:
                break

        if matching_event is None:
            raise RecoveryProtectionError("historical reconciliation attestation event was not found")
        try:
            attestation = ReconciliationAttestation.from_event_payload(matching_event["payload"])
        except (TypeError, ValueError) as exc:
            raise RecoveryIntegrityError("historical reconciliation attestation payload is invalid") from exc
        if (
            attestation.attestation_id != attestation_id
            or attestation.record_id != current.record_id
            or attestation.expected_record_version + 1 != matching_event["record_version"]
            or matching_event["record_version"] != current.version
            or matching_event["record_id"] != current.record_id
            or matching_event["payload"].get("from_state") != PreparedCallState.UNKNOWN.value
            or matching_event["payload"].get("to_state") != PreparedCallState.RECONCILED.value
        ):
            raise RecoveryIntegrityError("historical reconciliation event is not bound to the current record")
        try:
            result = verifier.verify_historical(
                attestation, current, MappingProxyType(dict(matching_event)),
                verified_at=checked_at.astimezone(timezone.utc),
            )
        except Exception as exc:
            raise RecoveryProtectionError("historical reconciliation verifier failed") from exc
        if result is not True:
            raise RecoveryProtectionError("historical reconciliation attestation was not verified")
        return True

    def list_events(self, record_id: str, *, after_event_id: int = 0, limit: int = 100) -> tuple[dict[str, Any], ...]:
        _required(record_id, "record_id")
        if isinstance(after_event_id, bool) or not isinstance(after_event_id, int) or after_event_id < 0:
            raise ValueError("after_event_id must be a non-negative integer")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        with self._lock:
            parent_row = self._db.execute(
                "SELECT * FROM prepared_call_recovery WHERE record_id = ?", (record_id,)
            ).fetchone()
            if parent_row is not None:
                # Authenticate the parent record and the complete event chain before
                # returning any page; neither integrity layer substitutes for the other.
                self._load_row(parent_row)
                self._verify_legacy_anchor(record_id)
                self._verify_event_chain_head(record_id)
                self._verify_event_id_head(record_id)
            rows = self._db.execute(
                "SELECT event_id, record_id, record_version, event_type, payload_json, created_at FROM prepared_call_recovery_events WHERE record_id=? AND event_id>? ORDER BY event_id LIMIT ?",
                (record_id, after_event_id, limit),
            ).fetchall()
        try:
            return tuple({
                "event_id": row["event_id"], "record_id": row["record_id"],
                "record_version": row["record_version"], "event_type": row["event_type"],
                "payload": json.loads(row["payload_json"]), "created_at": row["created_at"],
            } for row in rows)
        except json.JSONDecodeError as exc:
            raise RecoveryIntegrityError("stored recovery event JSON is malformed") from exc

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> "SQLitePreparedCallRecoveryStore":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()


# Durable bitemporal trust-history append-item contracts. These records carry
# source-authenticated facts; the store, not the caller, assigns recorded sequence.
def _trust_required_text(value: str, name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")


def _trust_sha256(value: str, name: str) -> None:
    _require_sha256(value, name)


def _trust_utc(value: datetime, name: str) -> datetime:
    _require_aware_datetime(value, name)
    return value.astimezone(timezone.utc)


def _trust_timestamp(value: datetime) -> str:
    return _trust_utc(value, "timestamp").isoformat()


def _trust_canonical_value(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        return _trust_timestamp(value)
    if isinstance(value, tuple):
        return [_trust_canonical_value(item) for item in value]
    if isinstance(value, EvidenceObjectVersionEntry):
        return {
            "content_sha256": value.content_sha256,
            "immutable_object_version_ref": value.immutable_object_version_ref,
            "observed_at": _trust_timestamp(value.observed_at),
        }
    return value


class _CanonicalTemporalTrustRecord:
    """Shared deterministic, domain-separated serialization for trust records."""

    RECORD_TYPE: str

    def canonical_payload(self) -> bytes:
        values = {
            name: _trust_canonical_value(getattr(self, name))
            for name in self.__dataclass_fields__
        }
        envelope = {
            "protocol_version": 1,
            "record_type": self.RECORD_TYPE,
            "record": values,
        }
        return json.dumps(
            envelope, ensure_ascii=False, sort_keys=True,
            separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")

    @property
    def record_digest(self) -> str:
        return hashlib.sha256(self.canonical_payload()).hexdigest()


@dataclass(frozen=True)
class IssuerKeyVersionRecord(_CanonicalTemporalTrustRecord):
    """Source-provenanced immutable issuer-key version metadata; never key bytes."""

    RECORD_TYPE = "issuer_key_version"
    issuer_ref: str
    key_id: str
    version: int
    algorithm: str
    protected_key_ref: str
    key_material_digest: str
    valid_from: datetime
    valid_until: datetime | None
    source_record_ref: str
    source_cursor: str
    source_provenance_digest: str

    def __post_init__(self) -> None:
        for name in (
            "issuer_ref", "key_id", "algorithm", "protected_key_ref",
            "source_record_ref", "source_cursor",
        ):
            _trust_required_text(getattr(self, name), name)
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 1:
            raise ValueError("version must be a positive integer")
        _trust_sha256(self.key_material_digest, "key_material_digest")
        _trust_sha256(self.source_provenance_digest, "source_provenance_digest")
        _trust_utc(self.valid_from, "valid_from")
        if self.valid_until is not None:
            _trust_utc(self.valid_until, "valid_until")
            if self.valid_until.astimezone(timezone.utc) <= self.valid_from.astimezone(timezone.utc):
                raise ValueError("valid_until must be later than valid_from")


class IssuerKeyStatus(str, Enum):
    REVOKED = "revoked"
    COMPROMISED = "compromised"


@dataclass(frozen=True)
class IssuerKeyStatusEvent(_CanonicalTemporalTrustRecord):
    """Append-only key status fact; effective time is distinct from record time."""

    RECORD_TYPE = "issuer_key_status_event"
    event_id: str
    issuer_ref: str
    key_id: str
    key_version: int
    status: IssuerKeyStatus
    effective_at: datetime
    source_record_ref: str
    source_cursor: str
    source_provenance_digest: str

    def __post_init__(self) -> None:
        for name in ("event_id", "issuer_ref", "key_id", "source_record_ref", "source_cursor"):
            _trust_required_text(getattr(self, name), name)
        if isinstance(self.key_version, bool) or not isinstance(self.key_version, int) or self.key_version < 1:
            raise ValueError("key_version must be a positive integer")
        if not isinstance(self.status, IssuerKeyStatus):
            raise ValueError("status must be an IssuerKeyStatus")
        _trust_utc(self.effective_at, "effective_at")
        _trust_sha256(self.source_provenance_digest, "source_provenance_digest")


@dataclass(frozen=True)
class AuthorizationGrantVersionRecord(_CanonicalTemporalTrustRecord):
    """Source-provenanced immutable authorization grant version metadata."""

    RECORD_TYPE = "authorization_grant_version"
    principal_ref: str
    grant_ref: str
    version: int
    tenant_scope: str
    policy_version: str
    allowed_actions: tuple[str, ...]
    valid_from: datetime
    valid_until: datetime | None
    authority_ref: str
    source_record_ref: str
    source_cursor: str
    source_provenance_digest: str

    def __post_init__(self) -> None:
        for name in (
            "principal_ref", "grant_ref", "tenant_scope", "policy_version",
            "authority_ref", "source_record_ref", "source_cursor",
        ):
            _trust_required_text(getattr(self, name), name)
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 1:
            raise ValueError("version must be a positive integer")
        if not isinstance(self.allowed_actions, tuple) or not self.allowed_actions:
            raise ValueError("allowed_actions must be a non-empty tuple")
        for action in self.allowed_actions:
            _trust_required_text(action, "allowed action")
        if len(set(self.allowed_actions)) != len(self.allowed_actions):
            raise ValueError("allowed_actions must not contain duplicates")
        _trust_utc(self.valid_from, "valid_from")
        if self.valid_until is not None:
            _trust_utc(self.valid_until, "valid_until")
            if self.valid_until.astimezone(timezone.utc) <= self.valid_from.astimezone(timezone.utc):
                raise ValueError("valid_until must be later than valid_from")
        _trust_sha256(self.source_provenance_digest, "source_provenance_digest")


class AuthorizationGrantStatus(str, Enum):
    REVOKED = "revoked"
    SUSPENDED = "suspended"


@dataclass(frozen=True)
class AuthorizationGrantStatusEvent(_CanonicalTemporalTrustRecord):
    """Append-only grant status fact with independent effective and recorded time."""

    RECORD_TYPE = "authorization_grant_status_event"
    event_id: str
    principal_ref: str
    grant_ref: str
    grant_version: int
    status: AuthorizationGrantStatus
    effective_at: datetime
    source_record_ref: str
    source_cursor: str
    source_provenance_digest: str

    def __post_init__(self) -> None:
        for name in (
            "event_id", "principal_ref", "grant_ref", "source_record_ref", "source_cursor",
        ):
            _trust_required_text(getattr(self, name), name)
        if isinstance(self.grant_version, bool) or not isinstance(self.grant_version, int) or self.grant_version < 1:
            raise ValueError("grant_version must be a positive integer")
        if not isinstance(self.status, AuthorizationGrantStatus):
            raise ValueError("status must be an AuthorizationGrantStatus")
        _trust_utc(self.effective_at, "effective_at")
        _trust_sha256(self.source_provenance_digest, "source_provenance_digest")


@dataclass(frozen=True)
class EvidenceObjectVersionEntry:
    """One immutable, version-addressed evidence object; never a mutable URL alias."""

    immutable_object_version_ref: str
    content_sha256: str
    observed_at: datetime

    def __post_init__(self) -> None:
        _trust_required_text(self.immutable_object_version_ref, "immutable_object_version_ref")
        _trust_sha256(self.content_sha256, "content_sha256")
        _trust_utc(self.observed_at, "observed_at")


@dataclass(frozen=True)
class EvidenceManifestVersionRecord(_CanonicalTemporalTrustRecord):
    """Ordered evidence-object versions bound by a canonical manifest digest."""

    RECORD_TYPE = "evidence_manifest_version"
    manifest_ref: str
    version: int
    entries: tuple[EvidenceObjectVersionEntry, ...]
    manifest_digest: str
    authority_ref: str
    source_record_ref: str
    source_cursor: str
    source_provenance_digest: str

    def __post_init__(self) -> None:
        for name in ("manifest_ref", "authority_ref", "source_record_ref", "source_cursor"):
            _trust_required_text(getattr(self, name), name)
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 1:
            raise ValueError("version must be a positive integer")
        if not isinstance(self.entries, tuple) or not self.entries:
            raise ValueError("entries must be a non-empty immutable tuple")
        if any(not isinstance(item, EvidenceObjectVersionEntry) for item in self.entries):
            raise ValueError("entries must contain EvidenceObjectVersionEntry values")
        refs = tuple(item.immutable_object_version_ref for item in self.entries)
        if len(set(refs)) != len(refs):
            raise ValueError("immutable evidence object-version references must be unique")
        _trust_sha256(self.manifest_digest, "manifest_digest")
        _trust_sha256(self.source_provenance_digest, "source_provenance_digest")
        if not hmac.compare_digest(self.manifest_digest, self.entries_digest(self.entries)):
            raise ValueError("manifest_digest does not match canonical ordered entries")

    @staticmethod
    def entries_digest(entries: tuple[EvidenceObjectVersionEntry, ...]) -> str:
        payload = json.dumps(
            [_trust_canonical_value(item) for item in entries],
            ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    @classmethod
    def build(
        cls,
        *,
        manifest_ref: str,
        version: int,
        entries: tuple[EvidenceObjectVersionEntry, ...],
        authority_ref: str,
        source_record_ref: str,
        source_cursor: str,
        source_provenance_digest: str,
    ) -> "EvidenceManifestVersionRecord":
        return cls(
            manifest_ref=manifest_ref,
            version=version,
            entries=entries,
            manifest_digest=cls.entries_digest(entries),
            authority_ref=authority_ref,
            source_record_ref=source_record_ref,
            source_cursor=source_cursor,
            source_provenance_digest=source_provenance_digest,
        )


TemporalTrustAppendItem = (
    IssuerKeyVersionRecord
    | IssuerKeyStatusEvent
    | AuthorizationGrantVersionRecord
    | AuthorizationGrantStatusEvent
    | EvidenceManifestVersionRecord
)



@dataclass(frozen=True)
class TrustHistoryCheckpointRef:
    """Signed identity of one globally ordered trust-history commit."""

    sequence: int
    checkpoint_id: str
    checkpoint_digest: str
    signer_key_ref: str
    signature: bytes

    def __post_init__(self) -> None:
        if isinstance(self.sequence, bool) or not isinstance(self.sequence, int) or self.sequence < 1:
            raise ValueError("sequence must be a positive integer")
        for name in ("checkpoint_id", "signer_key_ref"):
            _trust_required_text(getattr(self, name), name)
        _trust_sha256(self.checkpoint_digest, "checkpoint_digest")
        if not isinstance(self.signature, bytes) or not self.signature:
            raise ValueError("signature must be non-empty immutable bytes")


@dataclass(frozen=True)
class TrustHistoryAppendBatch:
    """Immutable typed append batch; store assigns its commit sequence."""

    batch_id: str
    items: tuple[TemporalTrustAppendItem, ...]
    source_cursor_refs: tuple[str, ...]

    def __post_init__(self) -> None:
        _trust_required_text(self.batch_id, "batch_id")
        if not isinstance(self.items, tuple) or not self.items:
            raise ValueError("items must be a non-empty immutable tuple")
        allowed = (
            IssuerKeyVersionRecord, IssuerKeyStatusEvent,
            AuthorizationGrantVersionRecord, AuthorizationGrantStatusEvent,
            EvidenceManifestVersionRecord,
        )
        if any(not isinstance(item, allowed) for item in self.items):
            raise ValueError("items contain an unsupported temporal trust record")
        if not isinstance(self.source_cursor_refs, tuple) or not self.source_cursor_refs:
            raise ValueError("source_cursor_refs must be a non-empty immutable tuple")
        for cursor in self.source_cursor_refs:
            _trust_required_text(cursor, "source cursor reference")
        if len(set(self.source_cursor_refs)) != len(self.source_cursor_refs):
            raise ValueError("source_cursor_refs must not contain duplicates")
        cursor_refs = set(self.source_cursor_refs)
        missing_cursors = {
            item.source_cursor for item in self.items
            if item.source_cursor not in cursor_refs
        }
        if missing_cursors:
            raise ValueError("source_cursor_refs must cover every appended item's source_cursor")

        identities: set[tuple[str, str]] = set()
        for item in self.items:
            if isinstance(item, IssuerKeyVersionRecord):
                identity = ("issuer_key_version", f"{item.issuer_ref}:{item.key_id}:{item.version}")
            elif isinstance(item, IssuerKeyStatusEvent):
                identity = ("issuer_key_status_event", item.event_id)
            elif isinstance(item, AuthorizationGrantVersionRecord):
                identity = ("authorization_grant_version", f"{item.principal_ref}:{item.grant_ref}:{item.version}")
            elif isinstance(item, AuthorizationGrantStatusEvent):
                identity = ("authorization_grant_status_event", item.event_id)
            else:
                identity = ("evidence_manifest_version", f"{item.manifest_ref}:{item.version}")
            if identity in identities:
                raise ValueError("append batch contains duplicate immutable record identity")
            identities.add(identity)


@dataclass(frozen=True)
class TemporalTrustSnapshot:
    """Coherent cross-domain view pinned to valid time and one signed checkpoint."""

    checkpoint: TrustHistoryCheckpointRef
    valid_at: datetime
    issuer_key_versions: tuple[IssuerKeyVersionRecord, ...]
    issuer_key_status_events: tuple[IssuerKeyStatusEvent, ...]
    authorization_grant_versions: tuple[AuthorizationGrantVersionRecord, ...]
    authorization_grant_status_events: tuple[AuthorizationGrantStatusEvent, ...]
    evidence_manifest_versions: tuple[EvidenceManifestVersionRecord, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.checkpoint, TrustHistoryCheckpointRef):
            raise ValueError("checkpoint must be a TrustHistoryCheckpointRef")
        _trust_utc(self.valid_at, "valid_at")
        typed_fields = (
            ("issuer_key_versions", self.issuer_key_versions, IssuerKeyVersionRecord),
            ("issuer_key_status_events", self.issuer_key_status_events, IssuerKeyStatusEvent),
            ("authorization_grant_versions", self.authorization_grant_versions, AuthorizationGrantVersionRecord),
            ("authorization_grant_status_events", self.authorization_grant_status_events, AuthorizationGrantStatusEvent),
            ("evidence_manifest_versions", self.evidence_manifest_versions, EvidenceManifestVersionRecord),
        )
        for name, values, expected_type in typed_fields:
            if not isinstance(values, tuple) or any(not isinstance(item, expected_type) for item in values):
                raise ValueError(f"{name} must be an immutable tuple of {expected_type.__name__}")
        valid_at = self.valid_at.astimezone(timezone.utc)
        for event in self.issuer_key_status_events:
            if event.effective_at.astimezone(timezone.utc) > valid_at:
                raise ValueError("snapshot contains an issuer-key status event after valid_at")
        for event in self.authorization_grant_status_events:
            if event.effective_at.astimezone(timezone.utc) > valid_at:
                raise ValueError("snapshot contains an authorization status event after valid_at")
        for manifest in self.evidence_manifest_versions:
            if any(entry.observed_at.astimezone(timezone.utc) > valid_at for entry in manifest.entries):
                raise ValueError("snapshot contains evidence observed after valid_at")


class TemporalTrustHistoryStore(Protocol):
    """Bitemporal append/read boundary; implementations must verify signed checkpoints."""

    def current_checkpoint(self) -> TrustHistoryCheckpointRef:
        """Return the current externally anchored checkpoint reference."""

    def append_batch(
        self,
        batch: TrustHistoryAppendBatch,
        *,
        expected_checkpoint: TrustHistoryCheckpointRef,
        prepared_checkpoint_signature: bytes,
    ) -> TrustHistoryCheckpointRef:
        """Atomically CAS the head and append all items plus the next checkpoint."""

    def read_snapshot(
        self,
        *,
        valid_at: datetime,
        checkpoint: TrustHistoryCheckpointRef,
    ) -> TemporalTrustSnapshot:
        """Read one coherent snapshot at valid_at, known only through checkpoint."""

    def verify_snapshot(self, snapshot: TemporalTrustSnapshot) -> bool:
        """Verify checkpoint authenticity, linkage, completeness, and snapshot digest."""
