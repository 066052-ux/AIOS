"""Typed, read-only provider operation lookup contracts."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import hashlib
import sqlite3
from threading import RLock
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

@runtime_checkable
class ProviderEvidenceReplayStore(Protocol):
    """Atomic registry for independently verified provider evidence."""

    def register_verified_evidence(
        self, *, evidence_digest: str, provider_operation_ref: str,
        adapter_identity: str, verifier_identity: str, observed_at: datetime,
        registered_at: datetime,
    ) -> bool: ...


class SQLiteEvidenceReplayStore:
    """Durable, cross-instance evidence-digest registry backed by SQLite.

    A successful registration is immutable. The UNIQUE digest constraint is the
    concurrency boundary; callers must only register after independent verification.
    """

    def __init__(self, database: str, *, timeout_seconds: float = 10.0) -> None:
        if not isinstance(database, str) or not database.strip():
            raise ValueError("database must be a non-empty path")
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.database = database
        self._lock = RLock()
        self._db = sqlite3.connect(
            database, timeout=float(timeout_seconds), isolation_level=None,
            check_same_thread=False,
        )
        self._db.execute("PRAGMA busy_timeout = %d" % int(timeout_seconds * 1000))
        self._db.execute("""
            CREATE TABLE IF NOT EXISTS provider_evidence_replay_v2 (
                evidence_digest TEXT PRIMARY KEY,
                provider_operation_ref_digest TEXT NOT NULL,
                adapter_identity TEXT NOT NULL,
                verifier_identity TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                registered_at TEXT NOT NULL
            )
        """)

    def register_verified_evidence(
        self, *, evidence_digest: str, provider_operation_ref: str,
        adapter_identity: str, verifier_identity: str, observed_at: datetime,
        registered_at: datetime,
    ) -> bool:
        for name, value in (
            ("evidence_digest", evidence_digest),
            ("provider_operation_ref", provider_operation_ref),
            ("adapter_identity", adapter_identity),
            ("verifier_identity", verifier_identity),
        ):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        for name, value in (("observed_at", observed_at), ("registered_at", registered_at)):
            if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
                raise ValueError(f"{name} must be timezone-aware")
        with self._lock:
            try:
                self._db.execute("BEGIN IMMEDIATE")
                self._db.execute(
                    """INSERT INTO provider_evidence_replay_v2
                    (evidence_digest, provider_operation_ref_digest, adapter_identity,
                     verifier_identity, observed_at, registered_at)
                    VALUES (?, ?, ?, ?, ?, ?)""",
                    (evidence_digest, hashlib.sha256(provider_operation_ref.encode("utf-8")).hexdigest(), adapter_identity,
                     verifier_identity, observed_at.astimezone(timezone.utc).isoformat(),
                     registered_at.astimezone(timezone.utc).isoformat()),
                )
                self._db.execute("COMMIT")
                return True
            except sqlite3.IntegrityError:
                self._db.execute("ROLLBACK")
                return False
            except Exception:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    def close(self) -> None:
        with self._lock:
            self._db.close()
