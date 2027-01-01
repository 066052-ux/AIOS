"""Typed, read-only provider operation lookup contracts."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Protocol, runtime_checkable


class ProviderEvidenceTrust(str, Enum):
    """How strongly an observation is authenticated; adapter output starts unverified."""

    UNVERIFIED = "UNVERIFIED"
    ADAPTER_ATTESTED = "ADAPTER_ATTESTED"
    PROVIDER_SIGNED = "PROVIDER_SIGNED"
    EXTERNALLY_VERIFIED = "EXTERNALLY_VERIFIED"


class BusinessOutcome(str, Enum):
    """Business-level conclusion; provider observations alone cannot set it."""

    NOT_ASSESSED = "NOT_ASSESSED"
    CONFIRMED_SUCCESS = "CONFIRMED_SUCCESS"
    CONFIRMED_FAILURE = "CONFIRMED_FAILURE"


class ProviderOperationOutcome(str, Enum):
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    PENDING = "PENDING"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class ProviderLookupResult:
    """Validated provider-side observation; never an instruction to execute."""

    outcome: ProviderOperationOutcome
    provider_status_code: str | None = None
    evidence_ref: str | None = None
    adapter_identity: str | None = None
    observed_at: datetime | None = None
    evidence_digest: str | None = None
    evidence_trust: ProviderEvidenceTrust = ProviderEvidenceTrust.UNVERIFIED

    def __post_init__(self) -> None:
        if not isinstance(self.outcome, ProviderOperationOutcome):
            raise ValueError("outcome must be a ProviderOperationOutcome")
        if not isinstance(self.evidence_trust, ProviderEvidenceTrust):
            raise ValueError("evidence_trust must be a ProviderEvidenceTrust")
        if self.observed_at is not None and (
            not isinstance(self.observed_at, datetime)
            or self.observed_at.tzinfo is None
            or self.observed_at.utcoffset() is None
        ):
            raise ValueError("observed_at must be timezone-aware")
        for name in ("provider_status_code", "evidence_ref", "adapter_identity", "evidence_digest"):
            value = getattr(self, name)
            if value is not None and (not isinstance(value, str) or not value.strip()):
                raise ValueError(f"{name} must be a non-empty string when supplied")


@runtime_checkable
class ProviderOperationLookup(Protocol):
    """Optional adapter capability. Implementations must perform read-only lookup."""

    def lookup_operation(self, provider_operation_ref: str) -> ProviderLookupResult: ...


@dataclass(frozen=True)
class EvidenceVerificationResult:
    """Verifier-authored result bound to an explicit verifier identity and time."""

    trust: ProviderEvidenceTrust
    verifier_identity: str
    verified_at: datetime
    evidence_digest: str
    provider_operation_ref: str
    adapter_identity: str
    observed_at: datetime

    def __post_init__(self) -> None:
        if not isinstance(self.trust, ProviderEvidenceTrust):
            raise ValueError("trust must be a ProviderEvidenceTrust")
        if not isinstance(self.verifier_identity, str) or not self.verifier_identity.strip():
            raise ValueError("verifier_identity must be a non-empty string")
        for name in ("verified_at", "observed_at"):
            value = getattr(self, name)
            if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
                raise ValueError(f"{name} must be timezone-aware")
        for name in ("evidence_digest", "provider_operation_ref", "adapter_identity"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")


@runtime_checkable
class ProviderEvidenceVerifier(Protocol):
    """Independent trust boundary; never implemented by the provider adapter."""

    def verify(self, observation: ProviderLookupResult) -> EvidenceVerificationResult: ...
