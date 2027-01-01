"""Typed, read-only provider operation lookup contracts."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import hashlib
import hmac
import json
import sqlite3
from math import isfinite
from threading import RLock
from typing import Protocol, runtime_checkable


class ProviderEvidenceTrust(str, Enum):
    """How strongly an observation is authenticated; adapter output starts unverified."""

    UNVERIFIED = "UNVERIFIED"
    ADAPTER_ATTESTED = "ADAPTER_ATTESTED"
    PROVIDER_SIGNED = "PROVIDER_SIGNED"
    PROVIDER_HMAC_AUTHENTICATED = "PROVIDER_HMAC_AUTHENTICATED"
    PROVIDER_ED25519_AUTHENTICATED = "PROVIDER_ED25519_AUTHENTICATED"
    EXTERNALLY_VERIFIED = "EXTERNALLY_VERIFIED"


@dataclass(frozen=True)
class ProviderVerifierTrustPolicy:
    """Explicit trust policy for one configured verifier identity.

    Identity is a deployment configuration binding, not cryptographic proof of
    the verifier process. A real signature-backed verifier is a separate layer.
    """

    verifier_identity: str
    allowed_trust_levels: frozenset[ProviderEvidenceTrust] = frozenset({
        ProviderEvidenceTrust.EXTERNALLY_VERIFIED,
    })
    require_durable_replay_store: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.verifier_identity, str) or not self.verifier_identity.strip():
            raise ValueError("verifier_identity must be a non-empty string")
        if not isinstance(self.allowed_trust_levels, frozenset) or not self.allowed_trust_levels:
            raise ValueError("allowed_trust_levels must be a non-empty frozenset")
        if any(
            not isinstance(level, ProviderEvidenceTrust)
            or level is ProviderEvidenceTrust.UNVERIFIED
            for level in self.allowed_trust_levels
        ):
            raise ValueError("allowed_trust_levels cannot contain invalid or UNVERIFIED levels")
        if not isinstance(self.require_durable_replay_store, bool):
            raise ValueError("require_durable_replay_store must be a boolean")


class BusinessOutcome(str, Enum):
    """Business-level conclusion; provider observations alone cannot set it."""

    NOT_ASSESSED = "NOT_ASSESSED"
    CONFIRMED_SUCCESS = "CONFIRMED_SUCCESS"
    CONFIRMED_FAILURE = "CONFIRMED_FAILURE"


@dataclass(frozen=True)
class BusinessOutcomeEvidence:
    """Independent business-system evidence; Provider observations are not evidence."""

    outcome: BusinessOutcome
    source_identity: str
    subject_ref: str
    observed_at: datetime
    key_id: str
    signature: str

    def __post_init__(self) -> None:
        if self.outcome not in {
            BusinessOutcome.CONFIRMED_SUCCESS,
            BusinessOutcome.CONFIRMED_FAILURE,
        }:
            raise ValueError("business evidence must assert a confirmed outcome")
        for name in ("source_identity", "subject_ref", "key_id", "signature"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if not isinstance(self.observed_at, datetime) or self.observed_at.tzinfo is None or self.observed_at.utcoffset() is None:
            raise ValueError("observed_at must be timezone-aware")


@dataclass(frozen=True)
class BusinessOutcomeVerificationResult:
    outcome: BusinessOutcome
    verifier_identity: str
    source_identity: str
    provider_operation_ref_digest: str
    subject_ref_digest: str
    evidence_digest: str
    observed_at: datetime
    verified_at: datetime

    def __post_init__(self) -> None:
        if self.outcome not in {
            BusinessOutcome.CONFIRMED_SUCCESS,
            BusinessOutcome.CONFIRMED_FAILURE,
        }:
            raise ValueError("verified business outcome must be confirmed")
        for name in (
            "verifier_identity", "source_identity", "provider_operation_ref_digest",
            "subject_ref_digest", "evidence_digest",
        ):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        for name in ("observed_at", "verified_at"):
            value = getattr(self, name)
            if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
                raise ValueError(f"{name} must be timezone-aware")


def business_outcome_signature_payload(
    evidence: BusinessOutcomeEvidence, *, provider_operation_ref: str,
) -> bytes:
    """Canonical business evidence payload, bound to one provider operation."""
    if not isinstance(evidence, BusinessOutcomeEvidence):
        raise ValueError("evidence must be BusinessOutcomeEvidence")
    if not isinstance(provider_operation_ref, str) or not provider_operation_ref.strip():
        raise ValueError("provider_operation_ref must be a non-empty string")
    payload = {
        "domain": "AIOS-BUSINESS-OUTCOME-HMAC-SHA256-v1",
        "provider_operation_ref": provider_operation_ref,
        "outcome": evidence.outcome.value,
        "source_identity": evidence.source_identity,
        "subject_ref": evidence.subject_ref,
        "observed_at": evidence.observed_at.astimezone(timezone.utc).isoformat(),
        "key_id": evidence.key_id,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class BusinessOutcomeHMACVerifier:
    """Authenticate independent business-system outcome evidence with shared keys."""

    def __init__(
        self, *, keys: dict[str, bytes], verifier_identity: str,
        revoked_key_ids: frozenset[str] = frozenset(),
        max_age_seconds: float = 300.0,
    ) -> None:
        if not isinstance(keys, dict) or not keys:
            raise ValueError("keys must be a non-empty key-id mapping")
        if not isinstance(verifier_identity, str) or not verifier_identity.strip():
            raise ValueError("verifier_identity must be a non-empty string")
        if not isinstance(revoked_key_ids, frozenset):
            raise ValueError("revoked_key_ids must be a frozenset")
        if any(not isinstance(key_id, str) or not key_id.strip() for key_id in revoked_key_ids):
            raise ValueError("revoked key ids must be non-empty strings")
        if isinstance(max_age_seconds, bool) or not isinstance(max_age_seconds, (int, float)) or not isfinite(max_age_seconds) or max_age_seconds <= 0:
            raise ValueError("max_age_seconds must be finite and positive")
        self._keys: dict[str, bytes] = {}
        for key_id, key in keys.items():
            if not isinstance(key_id, str) or not key_id.strip():
                raise ValueError("business evidence key ids must be non-empty strings")
            if not isinstance(key, bytes) or len(key) < 32:
                raise ValueError("business evidence HMAC keys must contain at least 32 bytes")
            self._keys[key_id] = bytes(key)
        self._verifier_identity = verifier_identity
        self._revoked_key_ids = revoked_key_ids
        self._max_age_seconds = float(max_age_seconds)

    def verify(
        self, evidence: BusinessOutcomeEvidence, *, provider_operation_ref: str,
    ) -> BusinessOutcomeVerificationResult:
        payload = business_outcome_signature_payload(
            evidence, provider_operation_ref=provider_operation_ref,
        )
        age = (datetime.now(timezone.utc) - evidence.observed_at.astimezone(timezone.utc)).total_seconds()
        if age < -5 or age > self._max_age_seconds:
            raise ValueError("business outcome evidence is outside the freshness window")
        if evidence.key_id in self._revoked_key_ids:
            raise ValueError("business evidence signing key is revoked")
        key = self._keys.get(evidence.key_id)
        if key is None:
            raise ValueError("business evidence signing key is not trusted")
        if (
            len(evidence.signature) != 64
            or any(char not in "0123456789abcdef" for char in evidence.signature)
        ):
            raise ValueError("business evidence HMAC must be lowercase SHA-256 hex")
        expected = hmac.new(key, payload, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, evidence.signature):
            raise ValueError("business evidence HMAC signature mismatch")
        subject_digest = hashlib.sha256(evidence.subject_ref.encode("utf-8")).hexdigest()
        operation_digest = hashlib.sha256(provider_operation_ref.encode("utf-8")).hexdigest()
        evidence_digest = hashlib.sha256(payload).hexdigest()
        return BusinessOutcomeVerificationResult(
            outcome=evidence.outcome,
            verifier_identity=self._verifier_identity,
            source_identity=evidence.source_identity,
            provider_operation_ref_digest=operation_digest,
            subject_ref_digest=subject_digest,
            evidence_digest=evidence_digest,
            observed_at=evidence.observed_at,
            verified_at=datetime.now(timezone.utc),
        )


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
    provider_operation_ref: str | None = None
    provider_key_id: str | None = None
    provider_signature: str | None = None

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
        for name in (
            "provider_status_code", "evidence_ref", "adapter_identity", "evidence_digest",
            "provider_operation_ref", "provider_key_id", "provider_signature",
        ):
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

def provider_hmac_signature_payload(observation: ProviderLookupResult) -> bytes:
    """Canonical UTF-8 payload a provider must authenticate with HMAC-SHA256."""
    if not isinstance(observation, ProviderLookupResult):
        raise ValueError("observation must be a ProviderLookupResult")
    if not isinstance(observation.provider_operation_ref, str) or not observation.provider_operation_ref.strip():
        raise ValueError("provider_operation_ref is required for provider authentication")
    if observation.observed_at is None:
        raise ValueError("observed_at is required for provider authentication")
    payload = {
        "domain": "AIOS-PROVIDER-OBSERVATION-HMAC-SHA256-v1",
        "provider_operation_ref": observation.provider_operation_ref,
        "outcome": observation.outcome.value,
        "provider_status_code": observation.provider_status_code,
        "evidence_ref": observation.evidence_ref,
        "observed_at": observation.observed_at.astimezone(timezone.utc).isoformat(),
    }
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")


class ProviderHMACSignatureVerifier:
    """Verify provider observations using externally provisioned shared secrets.

    HMAC authenticates possession of a shared key; it is not a public-key
    signature and does not provide non-repudiation. Keys are never persisted.
    """

    def __init__(
        self, *, keys: dict[str, bytes], verifier_identity: str,
        revoked_key_ids: frozenset[str] = frozenset(),
    ) -> None:
        if not isinstance(keys, dict) or not keys:
            raise ValueError("keys must be a non-empty key-id mapping")
        if not isinstance(verifier_identity, str) or not verifier_identity.strip():
            raise ValueError("verifier_identity must be a non-empty string")
        if not isinstance(revoked_key_ids, frozenset):
            raise ValueError("revoked_key_ids must be a frozenset")
        normalized: dict[str, bytes] = {}
        for key_id, key in keys.items():
            if not isinstance(key_id, str) or not key_id.strip():
                raise ValueError("provider key ids must be non-empty strings")
            if not isinstance(key, bytes) or len(key) < 32:
                raise ValueError("provider HMAC keys must contain at least 32 bytes")
            normalized[key_id] = bytes(key)
        if any(not isinstance(key_id, str) or not key_id.strip() for key_id in revoked_key_ids):
            raise ValueError("revoked key ids must be non-empty strings")
        self._keys = normalized
        self._verifier_identity = verifier_identity
        self._revoked_key_ids = revoked_key_ids

    def verify(self, observation: ProviderLookupResult) -> EvidenceVerificationResult:
        if not isinstance(observation, ProviderLookupResult):
            raise ValueError("observation must be a ProviderLookupResult")
        key_id = observation.provider_key_id
        signature = observation.provider_signature
        if not isinstance(key_id, str) or not key_id.strip():
            raise ValueError("provider key id is missing")
        if key_id in self._revoked_key_ids:
            raise ValueError("provider signing key is revoked")
        key = self._keys.get(key_id)
        if key is None:
            raise ValueError("provider signing key is not trusted")
        if (
            not isinstance(signature, str) or len(signature) != 64
            or any(char not in "0123456789abcdef" for char in signature)
        ):
            raise ValueError("provider HMAC signature must be lowercase SHA-256 hex")
        expected = hmac.new(
            key, provider_hmac_signature_payload(observation), hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(expected, signature):
            raise ValueError("provider HMAC signature mismatch")
        return EvidenceVerificationResult(
            trust=ProviderEvidenceTrust.PROVIDER_HMAC_AUTHENTICATED,
            verifier_identity=self._verifier_identity,
            verified_at=datetime.now(timezone.utc),
            evidence_digest=observation.evidence_digest or "",
            provider_operation_ref=observation.provider_operation_ref or "",
            adapter_identity=observation.adapter_identity or "",
            observed_at=observation.observed_at,
        )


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
        self._db.execute("""
            CREATE TRIGGER IF NOT EXISTS provider_evidence_replay_registry_no_update
            BEFORE UPDATE ON provider_evidence_replay_v2
            BEGIN SELECT RAISE(ABORT, 'provider evidence replay registry is immutable'); END
        """)
        self._db.execute("""
            CREATE TRIGGER IF NOT EXISTS provider_evidence_replay_registry_no_delete
            BEFORE DELETE ON provider_evidence_replay_v2
            BEGIN SELECT RAISE(ABORT, 'provider evidence replay registry is retained permanently'); END
        """)
        self._db.execute("""
            CREATE TABLE IF NOT EXISTS provider_evidence_replay_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                evidence_digest TEXT NOT NULL UNIQUE,
                event_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                event_digest TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(evidence_digest) REFERENCES provider_evidence_replay_v2(evidence_digest) ON DELETE RESTRICT
            )
        """)
        self._db.execute("""
            CREATE TRIGGER IF NOT EXISTS provider_evidence_replay_events_no_update
            BEFORE UPDATE ON provider_evidence_replay_events
            BEGIN SELECT RAISE(ABORT, 'provider evidence audit events are append-only'); END
        """)
        self._db.execute("""
            CREATE TRIGGER IF NOT EXISTS provider_evidence_replay_events_no_delete
            BEFORE DELETE ON provider_evidence_replay_events
            BEGIN SELECT RAISE(ABORT, 'provider evidence audit events are append-only'); END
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
        if (
            len(evidence_digest) != 64
            or any(character not in "0123456789abcdef" for character in evidence_digest)
        ):
            raise ValueError("evidence_digest must be a lowercase SHA-256 hex digest")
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
                audit_payload = {
                    "evidence_digest": evidence_digest,
                    "provider_operation_ref_digest": hashlib.sha256(provider_operation_ref.encode("utf-8")).hexdigest(),
                    "adapter_identity": adapter_identity,
                    "verifier_identity": verifier_identity,
                    "observed_at": observed_at.astimezone(timezone.utc).isoformat(),
                    "registered_at": registered_at.astimezone(timezone.utc).isoformat(),
                }
                payload_json = json.dumps(audit_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                event_digest = hashlib.sha256(
                    b"AIOS-PROVIDER-EVIDENCE-REPLAY-EVENT-v1\\0" + payload_json.encode("utf-8")
                ).hexdigest()
                self._db.execute(
                    """INSERT INTO provider_evidence_replay_events
                    (evidence_digest, event_type, payload_json, event_digest, created_at)
                    VALUES (?, ?, ?, ?, ?)""",
                    (evidence_digest, "provider.evidence_replay_registered", payload_json,
                     event_digest, registered_at.astimezone(timezone.utc).isoformat()),
                )
                self._db.execute("COMMIT")
                return True
            except sqlite3.IntegrityError:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                # A duplicate digest is a normal replay rejection. An audit-row
                # constraint failure is not: the replay row was rolled back too.
                existing = self._db.execute(
                    "SELECT 1 FROM provider_evidence_replay_v2 WHERE evidence_digest = ?",
                    (evidence_digest,),
                ).fetchone()
                if existing is not None:
                    return False
                raise
            except Exception:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    def list_audit_events(self) -> list[dict[str, str]]:
        """Return immutable registration events after verifying their content digests."""
        with self._lock:
            rows = self._db.execute(
                "SELECT evidence_digest, event_type, payload_json, event_digest, created_at "
                "FROM provider_evidence_replay_events ORDER BY event_id"
            ).fetchall()
        events: list[dict[str, str]] = []
        for evidence_digest, event_type, payload_json, event_digest, created_at in rows:
            expected = hashlib.sha256(
                b"AIOS-PROVIDER-EVIDENCE-REPLAY-EVENT-v1\\0" + payload_json.encode("utf-8")
            ).hexdigest()
            if not hmac.compare_digest(expected, event_digest):
                raise RuntimeError("provider evidence audit event integrity check failed")
            payload = json.loads(payload_json)
            if payload.get("evidence_digest") != evidence_digest:
                raise RuntimeError("provider evidence audit event binding mismatch")
            events.append({
                "evidence_digest": evidence_digest,
                "event_type": event_type,
                "payload_json": payload_json,
                "event_digest": event_digest,
                "created_at": created_at,
            })
        return events

    def close(self) -> None:
        with self._lock:
            self._db.close()
