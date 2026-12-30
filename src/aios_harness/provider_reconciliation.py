"""Typed, read-only provider operation lookup contracts."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Protocol, runtime_checkable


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

    def __post_init__(self) -> None:
        if not isinstance(self.outcome, ProviderOperationOutcome):
            raise ValueError("outcome must be a ProviderOperationOutcome")
        for name in ("provider_status_code", "evidence_ref"):
            value = getattr(self, name)
            if value is not None and (not isinstance(value, str) or not value.strip()):
                raise ValueError(f"{name} must be a non-empty string when supplied")


@runtime_checkable
class ProviderOperationLookup(Protocol):
    """Optional adapter capability. Implementations must perform read-only lookup."""

    def lookup_operation(self, provider_operation_ref: str) -> ProviderLookupResult: ...
