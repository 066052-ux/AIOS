"""Durable verifier-side high-water state for signed transparency trust policies.

SQLite is a local reference adapter only. Production state custody must be
outside the policy publisher, transparency-log operator, and KEE writer domains.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
import sqlite3
from typing import Mapping, Sequence

from kee.anchor_protocol import canonical_json
from kee.transparency_trust_policy import (
    TransparencyTrustPolicyError,
    VerifiedTransparencyTrustPolicy,
    verify_transparency_trust_policy,
)


class TrustPolicyStateError(ValueError):
    """Invalid trust-policy state or evidence."""


class TrustPolicyStateConflictError(TrustPolicyStateError):
    """Policy rollback, equivocation, or invalid version transition."""


@dataclass(frozen=True, slots=True)
class TrustPolicyState:
    policy_id: str
    sequence: int
    policy_sha256: str
    accepted_at: str


class TransparencyTrustPolicyStateStore:
    """Reference state store that verifies before atomically advancing high-water."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""CREATE TABLE IF NOT EXISTS transparency_trust_policy_heads (
                policy_id TEXT PRIMARY KEY,
                sequence INTEGER NOT NULL CHECK(sequence >= 1),
                policy_sha256 TEXT NOT NULL,
                accepted_at TEXT NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS transparency_trust_policy_history (
                policy_id TEXT NOT NULL,
                sequence INTEGER NOT NULL CHECK(sequence >= 1),
                policy_sha256 TEXT NOT NULL,
                previous_policy_sha256 TEXT,
                policy_json BLOB NOT NULL,
                signatures_json BLOB NOT NULL,
                accepted_at TEXT NOT NULL,
                PRIMARY KEY(policy_id, sequence),
                UNIQUE(policy_id, policy_sha256)
            )""")
            db.commit()

    def get(self, policy_id: str) -> TrustPolicyState | None:
        if not isinstance(policy_id, str) or not policy_id.strip():
            raise TrustPolicyStateError("policy_id must be a non-empty string")
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                "SELECT policy_id, sequence, policy_sha256, accepted_at "
                "FROM transparency_trust_policy_heads WHERE policy_id=?",
                (policy_id,),
            ).fetchone()
        return TrustPolicyState(*row) if row else None

    def history(self, policy_id: str) -> tuple[Mapping[str, object], ...]:
        if not isinstance(policy_id, str) or not policy_id.strip():
            raise TrustPolicyStateError("policy_id must be a non-empty string")
        with closing(sqlite3.connect(self.path)) as db:
            rows = db.execute(
                "SELECT policy_id, sequence, policy_sha256, previous_policy_sha256, "
                "accepted_at FROM transparency_trust_policy_history "
                "WHERE policy_id=? ORDER BY sequence",
                (policy_id,),
            ).fetchall()
        keys = ("policy_id", "sequence", "policy_sha256",
                "previous_policy_sha256", "accepted_at")
        return tuple(dict(zip(keys, row)) for row in rows)

    def accept_policy(
        self, policy: Mapping[str, object],
        signatures: Sequence[Mapping[str, object]], *,
        expected_policy_id: str,
        pinned_approver_keys: Mapping[str, bytes],
        required_approver_threshold: int = 2,
        verification_time: str,
    ) -> VerifiedTransparencyTrustPolicy:
        """Verify signatures/chain against stored high-water, then commit atomically."""
        if not isinstance(expected_policy_id, str) or not expected_policy_id.strip():
            raise TrustPolicyStateError("expected_policy_id must be a non-empty string")
        with closing(sqlite3.connect(self.path, timeout=10)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT sequence, policy_sha256 FROM transparency_trust_policy_heads "
                "WHERE policy_id=?",
                (expected_policy_id,),
            ).fetchone()
            if row is None:
                previous_sequence, previous_digest = 0, None
            else:
                previous_sequence, previous_digest = row

            # Exact retries are re-verified against their signed predecessor,
            # then compared with the independently stored current high-water.
            try:
                candidate_sequence = policy.get("sequence") if isinstance(policy, Mapping) else None
                if (row is not None and isinstance(candidate_sequence, int)
                        and not isinstance(candidate_sequence, bool)
                        and candidate_sequence == previous_sequence):
                    predecessor_sequence = previous_sequence - 1
                    predecessor_digest = policy.get("previous_policy_sha256")
                    verified = verify_transparency_trust_policy(
                        policy, signatures, expected_policy_id=expected_policy_id,
                        pinned_approver_keys=pinned_approver_keys,
                        required_approver_threshold=required_approver_threshold,
                        previous_sequence=predecessor_sequence,
                        previous_policy_sha256=predecessor_digest,
                        verification_time=verification_time,
                    )
                    if verified.policy_sha256 != previous_digest:
                        raise TrustPolicyStateConflictError(
                            "same-sequence trust policy equivocation detected"
                        )
                    db.commit()
                    return verified

                if row is not None and (
                    isinstance(candidate_sequence, int)
                    and not isinstance(candidate_sequence, bool)
                    and candidate_sequence < previous_sequence
                ):
                    raise TrustPolicyStateConflictError("trust policy rollback detected")

                verified = verify_transparency_trust_policy(
                    policy, signatures, expected_policy_id=expected_policy_id,
                    pinned_approver_keys=pinned_approver_keys,
                    required_approver_threshold=required_approver_threshold,
                    previous_sequence=previous_sequence,
                    previous_policy_sha256=previous_digest,
                    verification_time=verification_time,
                )
            except TrustPolicyStateConflictError:
                raise
            except TransparencyTrustPolicyError as exc:
                raise TrustPolicyStateConflictError(
                    f"trust policy verification rejected: {exc}"
                ) from exc

            policy_bytes = canonical_json(dict(policy))
            signatures_bytes = canonical_json([dict(item) for item in signatures])
            db.execute(
                "INSERT INTO transparency_trust_policy_history "
                "(policy_id, sequence, policy_sha256, previous_policy_sha256, "
                "policy_json, signatures_json, accepted_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (verified.policy_id, verified.sequence, verified.policy_sha256,
                 policy.get("previous_policy_sha256"), policy_bytes,
                 signatures_bytes, verification_time),
            )
            db.execute(
                "INSERT INTO transparency_trust_policy_heads "
                "(policy_id, sequence, policy_sha256, accepted_at) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(policy_id) DO UPDATE SET sequence=excluded.sequence, "
                "policy_sha256=excluded.policy_sha256, accepted_at=excluded.accepted_at",
                (verified.policy_id, verified.sequence, verified.policy_sha256,
                 verification_time),
            )
            db.commit()
            return verified


__all__ = [
    "TrustPolicyStateError", "TrustPolicyStateConflictError",
    "TrustPolicyState", "TransparencyTrustPolicyStateStore",
]
