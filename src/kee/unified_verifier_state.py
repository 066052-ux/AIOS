"""Atomic multi-domain verifier high-water state repository.

This is a local SQLite reference adapter. Domain-specific cryptographic
verification remains the responsibility of trusted verifier callbacks.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from types import MappingProxyType

from kee.anchor_protocol import AnchorProtocolError, canonical_json, strict_json_loads

STATE_DOMAINS = frozenset({
    "root_of_roots", "ita_authorization", "approver_root",
    "trust_policy", "arca_epoch", "transparency_tree_head",
})
_OBJECT_DOMAIN = b"KEE:M052:F7E:C:VERIFIER_STATE_OBJECT:V1\0"
_EVIDENCE_DOMAIN = b"KEE:M052:F7E:C:VERIFIER_STATE_EVIDENCE:V1\0"


class UnifiedVerifierStateError(ValueError):
    """Invalid verifier state or evidence."""


class UnifiedVerifierStateConflict(UnifiedVerifierStateError):
    """Rollback, gap, fork, equivocation or stale predecessor."""


@dataclass(frozen=True, slots=True)
class VerifierStateHead:
    domain: str
    subject_id: str
    sequence: int
    object_sha256: str
    predecessor_sha256: str | None
    scope: str
    accepted_at: str
    verification_profile: str


@dataclass(frozen=True, slots=True)
class VerifierStateCandidate:
    domain: str
    subject_id: str
    sequence: int
    predecessor_sha256: str | None
    scope: str
    canonical_object: bytes
    canonical_evidence: bytes
    verification_profile: str

    @property
    def object_sha256(self) -> str:
        return sha256(_OBJECT_DOMAIN + self.canonical_object).hexdigest()

    @property
    def evidence_sha256(self) -> str:
        return sha256(_EVIDENCE_DOMAIN + self.canonical_evidence).hexdigest()


@dataclass(frozen=True, slots=True)
class VerifierValidationContext:
    """Immutable view of accepted heads visible inside the active transaction."""
    heads: Mapping[tuple[str, str], VerifierStateHead]
    batch: tuple[VerifierStateCandidate, ...]


VerifierCallback = Callable[[VerifierStateCandidate, VerifierValidationContext], None]


def _utc(value: object, field: str) -> str:
    from datetime import datetime
    if not isinstance(value, str) or not value.endswith("Z"):
        raise UnifiedVerifierStateError(f"{field} must be an ISO-8601 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise UnifiedVerifierStateError(f"{field} must be a valid UTC timestamp") from exc
    if parsed.utcoffset() is None or parsed.utcoffset().total_seconds() != 0:
        raise UnifiedVerifierStateError(f"{field} must be UTC")
    return value


def _canonical_json_bytes(raw: object, field: str) -> bytes:
    if not isinstance(raw, bytes) or not raw:
        raise UnifiedVerifierStateError(f"{field} must be non-empty canonical JSON bytes")
    try:
        parsed = strict_json_loads(raw)
        if canonical_json(parsed) != raw:
            raise ValueError("non-canonical JSON")
    except (AnchorProtocolError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise UnifiedVerifierStateError(f"{field} is not strict canonical JSON") from exc
    return raw


def _candidate_validate(candidate: VerifierStateCandidate) -> None:
    if not isinstance(candidate, VerifierStateCandidate):
        raise UnifiedVerifierStateError("batch entries must be VerifierStateCandidate")
    if candidate.domain not in STATE_DOMAINS:
        raise UnifiedVerifierStateError("unknown verifier state domain")
    for value, field in (
        (candidate.subject_id, "subject_id"),
        (candidate.scope, "scope"),
        (candidate.verification_profile, "verification_profile"),
    ):
        if (not isinstance(value, str) or not value.strip() or len(value) > 512
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)):
            raise UnifiedVerifierStateError(f"{field} must be a valid non-empty string")
    if (isinstance(candidate.sequence, bool) or not isinstance(candidate.sequence, int)
            or candidate.sequence < 1):
        raise UnifiedVerifierStateError("sequence must be an integer >= 1")
    previous = candidate.predecessor_sha256
    if previous is not None and (
        not isinstance(previous, str) or len(previous) != 64
        or any(ch not in "0123456789abcdef" for ch in previous)
    ):
        raise UnifiedVerifierStateError("predecessor_sha256 must be lowercase SHA-256 hex or null")
    _canonical_json_bytes(candidate.canonical_object, "canonical_object")
    _canonical_json_bytes(candidate.canonical_evidence, "canonical_evidence")


class UnifiedVerifierStateStore:
    """One SQLite transaction for all accepted domain heads in a batch.

    Validators are trusted in-process verifier callbacks. They must verify
    signatures, authority, cross-domain bindings, time and scope. This store
    enforces canonical storage, sequencing, predecessor binding and atomicity;
    it does not replace those cryptographic verifiers.
    """

    def __init__(self, path: str | Path):
        self.path = str(path)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""CREATE TABLE IF NOT EXISTS verifier_state_heads (
                domain TEXT NOT NULL, subject_id TEXT NOT NULL,
                sequence INTEGER NOT NULL CHECK(sequence >= 1),
                object_sha256 TEXT NOT NULL, predecessor_sha256 TEXT,
                scope TEXT NOT NULL, accepted_at TEXT NOT NULL,
                verification_profile TEXT NOT NULL,
                PRIMARY KEY(domain, subject_id),
                UNIQUE(domain, subject_id, sequence)
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS verifier_state_history (
                domain TEXT NOT NULL, subject_id TEXT NOT NULL,
                sequence INTEGER NOT NULL CHECK(sequence >= 1),
                object_sha256 TEXT NOT NULL, evidence_sha256 TEXT NOT NULL,
                predecessor_sha256 TEXT, scope TEXT NOT NULL,
                canonical_object BLOB NOT NULL, canonical_evidence BLOB NOT NULL,
                verification_profile TEXT NOT NULL, accepted_at TEXT NOT NULL,
                previous_head_json BLOB,
                PRIMARY KEY(domain, subject_id, sequence),
                UNIQUE(domain, subject_id, object_sha256)
            )""")
            db.commit()

    @staticmethod
    def _head_from_row(row: tuple[object, ...]) -> VerifierStateHead:
        return VerifierStateHead(*row)

    def get(self, domain: str, subject_id: str) -> VerifierStateHead | None:
        if domain not in STATE_DOMAINS or not isinstance(subject_id, str) or not subject_id:
            raise UnifiedVerifierStateError("invalid state lookup key")
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                "SELECT domain, subject_id, sequence, object_sha256, predecessor_sha256, "
                "scope, accepted_at, verification_profile FROM verifier_state_heads "
                "WHERE domain=? AND subject_id=?", (domain, subject_id)
            ).fetchone()
        return self._head_from_row(row) if row else None

    def list_heads(self) -> tuple[VerifierStateHead, ...]:
        with closing(sqlite3.connect(self.path)) as db:
            rows = db.execute(
                "SELECT domain, subject_id, sequence, object_sha256, predecessor_sha256, "
                "scope, accepted_at, verification_profile FROM verifier_state_heads "
                "ORDER BY domain, subject_id"
            ).fetchall()
        return tuple(self._head_from_row(row) for row in rows)

    def history(self, domain: str, subject_id: str) -> tuple[Mapping[str, object], ...]:
        with closing(sqlite3.connect(self.path)) as db:
            rows = db.execute(
                "SELECT sequence, object_sha256, evidence_sha256, predecessor_sha256, "
                "scope, accepted_at, verification_profile FROM verifier_state_history "
                "WHERE domain=? AND subject_id=? ORDER BY sequence",
                (domain, subject_id),
            ).fetchall()
        fields = ("sequence", "object_sha256", "evidence_sha256", "predecessor_sha256",
                  "scope", "accepted_at", "verification_profile")
        return tuple(MappingProxyType(dict(zip(fields, row))) for row in rows)

    def accept_batch(
        self,
        candidates: Sequence[VerifierStateCandidate],
        *,
        validators: Mapping[str, VerifierCallback],
        verification_time: str,
    ) -> tuple[VerifierStateHead, ...]:
        """Validate and atomically advance one or more domain heads.

        Every candidate is checked against the current head read after BEGIN
        IMMEDIATE. A callback may inspect all current heads and the full batch
        to enforce cross-domain dependencies. Any exception rolls back all
        candidate history and head updates.
        """
        accepted_at = _utc(verification_time, "verification_time")
        if not isinstance(candidates, Sequence) or isinstance(candidates, (str, bytes)) or not candidates:
            raise UnifiedVerifierStateError("candidates must be a non-empty sequence")
        batch = tuple(candidates)
        for item in batch:
            _candidate_validate(item)
        keys = [(item.domain, item.subject_id) for item in batch]
        if len(set(keys)) != len(keys):
            raise UnifiedVerifierStateError("batch contains duplicate domain/subject entries")
        if not isinstance(validators, Mapping):
            raise UnifiedVerifierStateError("validators must be a mapping")
        for item in batch:
            if not callable(validators.get(item.domain)):
                raise UnifiedVerifierStateError(f"missing verifier callback for {item.domain}")

        with closing(sqlite3.connect(self.path, timeout=15)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            try:
                rows = db.execute(
                    "SELECT domain, subject_id, sequence, object_sha256, predecessor_sha256, "
                    "scope, accepted_at, verification_profile FROM verifier_state_heads"
                ).fetchall()
                heads = {(row[0], row[1]): self._head_from_row(row) for row in rows}
                context = VerifierValidationContext(
                    heads=MappingProxyType(dict(heads)), batch=batch
                )
                operations: list[tuple[VerifierStateCandidate, VerifierStateHead | None, bytes | None]] = []
                all_retries = True
                for item in batch:
                    key = (item.domain, item.subject_id)
                    current = heads.get(key)
                    previous_json: bytes | None = None
                    if current is None:
                        if item.sequence != 1 or item.predecessor_sha256 is not None:
                            raise UnifiedVerifierStateConflict("genesis must be sequence 1 with no predecessor")
                        all_retries = False
                    elif item.sequence == current.sequence:
                        hist = db.execute(
                            "SELECT object_sha256, evidence_sha256, predecessor_sha256, scope, "
                            "canonical_object, canonical_evidence, verification_profile, previous_head_json "
                            "FROM verifier_state_history WHERE domain=? AND subject_id=? AND sequence=?",
                            (item.domain, item.subject_id, item.sequence),
                        ).fetchone()
                        if hist is None:
                            raise UnifiedVerifierStateError("current head has no matching history")
                        (obj_hash, evidence_hash, prev_hash, scope, obj_raw, evidence_raw,
                         profile, previous_json) = hist
                        if (obj_hash != item.object_sha256 or evidence_hash != item.evidence_sha256
                                or prev_hash != item.predecessor_sha256 or scope != item.scope
                                or obj_raw != item.canonical_object or evidence_raw != item.canonical_evidence
                                or profile != item.verification_profile):
                            raise UnifiedVerifierStateConflict("same-sequence equivocation detected")
                        if previous_json is not None:
                            prev = strict_json_loads(previous_json)
                            retry_heads = dict(heads)
                            retry_heads[key] = VerifierStateHead(**prev)
                            retry_context = VerifierValidationContext(
                                heads=MappingProxyType(retry_heads), batch=batch
                            )
                        else:
                            retry_heads = dict(heads)
                            retry_heads.pop(key, None)
                            retry_context = VerifierValidationContext(
                                heads=MappingProxyType(retry_heads), batch=batch
                            )
                        validators[item.domain](item, retry_context)
                        operations.append((item, current, previous_json))
                        continue
                    else:
                        all_retries = False
                        if item.sequence < current.sequence:
                            raise UnifiedVerifierStateConflict("state rollback detected")
                        if item.sequence != current.sequence + 1:
                            raise UnifiedVerifierStateConflict("state sequence gap detected")
                        if item.predecessor_sha256 != current.object_sha256:
                            raise UnifiedVerifierStateConflict("predecessor digest mismatch")
                        previous_json = canonical_json({
                            "domain": current.domain, "subject_id": current.subject_id,
                            "sequence": current.sequence, "object_sha256": current.object_sha256,
                            "predecessor_sha256": current.predecessor_sha256,
                            "scope": current.scope, "accepted_at": current.accepted_at,
                            "verification_profile": current.verification_profile,
                        })
                    validators[item.domain](item, context)
                    operations.append((item, current, previous_json))

                if all_retries:
                    db.commit()
                    return tuple(heads[(item.domain, item.subject_id)] for item in batch)

                results: list[VerifierStateHead] = []
                for item, current, previous_json in operations:
                    if current is not None and item.sequence == current.sequence:
                        results.append(current)
                        continue
                    db.execute(
                        "INSERT INTO verifier_state_history "
                        "(domain, subject_id, sequence, object_sha256, evidence_sha256, "
                        "predecessor_sha256, scope, canonical_object, canonical_evidence, "
                        "verification_profile, accepted_at, previous_head_json) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (item.domain, item.subject_id, item.sequence, item.object_sha256,
                         item.evidence_sha256, item.predecessor_sha256, item.scope,
                         item.canonical_object, item.canonical_evidence,
                         item.verification_profile, accepted_at, previous_json),
                    )
                    db.execute(
                        "INSERT INTO verifier_state_heads "
                        "(domain, subject_id, sequence, object_sha256, predecessor_sha256, "
                        "scope, accepted_at, verification_profile) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                        "ON CONFLICT(domain, subject_id) DO UPDATE SET "
                        "sequence=excluded.sequence, object_sha256=excluded.object_sha256, "
                        "predecessor_sha256=excluded.predecessor_sha256, scope=excluded.scope, "
                        "accepted_at=excluded.accepted_at, verification_profile=excluded.verification_profile",
                        (item.domain, item.subject_id, item.sequence, item.object_sha256,
                         item.predecessor_sha256, item.scope, accepted_at, item.verification_profile),
                    )
                    results.append(VerifierStateHead(
                        item.domain, item.subject_id, item.sequence, item.object_sha256,
                        item.predecessor_sha256, item.scope, accepted_at, item.verification_profile
                    ))
                db.commit()
                return tuple(results)
            except Exception:
                db.rollback()
                raise


__all__ = [
    "STATE_DOMAINS", "UnifiedVerifierStateError", "UnifiedVerifierStateConflict",
    "VerifierStateHead", "VerifierStateCandidate", "VerifierValidationContext",
    "UnifiedVerifierStateStore",
]
