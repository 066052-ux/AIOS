"""Verifier-side durable high-water store for approver-root rotations."""
from __future__ import annotations
from contextlib import closing
from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3
from typing import Mapping, Sequence
from kee.anchor_protocol import canonical_json
from kee.approver_root_rotation import (
    ApproverRootRotationError, VerifiedApproverRootTransition,
    approver_root_digest, verify_approver_root_transition,
)

class ApproverRootStateError(ValueError):
    """Invalid approver-root state or transition evidence."""

class ApproverRootStateConflictError(ApproverRootStateError):
    """Approver-root rollback, equivocation, or state mismatch."""

@dataclass(frozen=True, slots=True)
class ApproverRootState:
    policy_id: str
    sequence: int
    transition_sha256: str
    root_sha256: str
    root_threshold: int
    accepted_at: str

class ApproverRootStateStore:
    """Atomically verify and persist dual-control root transitions."""
    def __init__(self, path: str | Path):
        self.path = str(path)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""CREATE TABLE IF NOT EXISTS approver_root_heads (
                policy_id TEXT PRIMARY KEY, sequence INTEGER NOT NULL CHECK(sequence >= 1),
                transition_sha256 TEXT NOT NULL, root_sha256 TEXT NOT NULL,
                root_json BLOB NOT NULL, root_threshold INTEGER NOT NULL CHECK(root_threshold >= 1),
                accepted_at TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS approver_root_history (
                policy_id TEXT NOT NULL, sequence INTEGER NOT NULL CHECK(sequence >= 1),
                transition_sha256 TEXT NOT NULL, transition_json BLOB NOT NULL,
                signatures_json BLOB NOT NULL, old_root_sha256 TEXT NOT NULL,
                old_root_json BLOB NOT NULL, old_root_threshold INTEGER NOT NULL,
                new_root_sha256 TEXT NOT NULL, new_root_json BLOB NOT NULL,
                new_root_threshold INTEGER NOT NULL, accepted_at TEXT NOT NULL,
                PRIMARY KEY(policy_id, sequence), UNIQUE(policy_id, transition_sha256))""")
            db.commit()

    @staticmethod
    def _decode_root(raw: bytes | str) -> dict[str, bytes]:
        try:
            records = json.loads(raw)
            if not isinstance(records, dict) or not records:
                raise ValueError("empty root")
            decoded = {key: bytes.fromhex(value) for key, value in records.items()}
            if any(len(v) != 32 for v in decoded.values()) or len(set(decoded.values())) != len(decoded):
                raise ValueError("invalid root keys")
            return decoded
        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            raise ApproverRootStateError("stored approver root is corrupt") from exc

    @staticmethod
    def _encode_root(keys: Mapping[str, bytes]) -> bytes:
        return canonical_json({key: value.hex() for key, value in sorted(keys.items())})

    def get(self, policy_id: str) -> ApproverRootState | None:
        if not isinstance(policy_id, str) or not policy_id.strip():
            raise ApproverRootStateError("policy_id must be a non-empty string")
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                "SELECT policy_id, sequence, transition_sha256, root_sha256, root_threshold, accepted_at "
                "FROM approver_root_heads WHERE policy_id=?", (policy_id,)).fetchone()
        return ApproverRootState(*row) if row else None

    def history(self, policy_id: str) -> tuple[Mapping[str, object], ...]:
        with closing(sqlite3.connect(self.path)) as db:
            rows = db.execute(
                "SELECT policy_id, sequence, transition_sha256, old_root_sha256, new_root_sha256, "
                "old_root_threshold, new_root_threshold, accepted_at FROM approver_root_history "
                "WHERE policy_id=? ORDER BY sequence", (policy_id,)).fetchall()
        fields = ("policy_id", "sequence", "transition_sha256", "old_root_sha256",
                  "new_root_sha256", "old_root_threshold", "new_root_threshold", "accepted_at")
        return tuple(dict(zip(fields, row)) for row in rows)

    def accept_transition(
        self, transition: Mapping[str, object], signatures: Sequence[Mapping[str, object]], *,
        expected_policy_id: str, verification_time: str,
        initial_approver_keys: Mapping[str, bytes] | None = None,
        initial_root_threshold: int | None = None,
    ) -> VerifiedApproverRootTransition:
        if not isinstance(expected_policy_id, str) or not expected_policy_id.strip():
            raise ApproverRootStateError("expected_policy_id must be a non-empty string")
        with closing(sqlite3.connect(self.path, timeout=10)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT sequence, transition_sha256, root_sha256, root_json, root_threshold "
                "FROM approver_root_heads WHERE policy_id=?", (expected_policy_id,)).fetchone()
            candidate_sequence = transition.get("sequence") if isinstance(transition, Mapping) else None
            if row is None:
                if initial_approver_keys is None or initial_root_threshold is None:
                    raise ApproverRootStateError("initial pinned approver root and threshold are required")
                current_keys, current_threshold = dict(initial_approver_keys), initial_root_threshold
                previous_sequence, previous_digest = 0, None
            else:
                previous_sequence, previous_digest, stored_root_digest, root_json, current_threshold = row
                current_keys = self._decode_root(root_json)
                if approver_root_digest(current_keys) != stored_root_digest:
                    raise ApproverRootStateError("stored approver root digest mismatch")

            if row is not None and candidate_sequence == previous_sequence:
                hist = db.execute(
                    "SELECT transition_sha256, old_root_json, old_root_threshold "
                    "FROM approver_root_history WHERE policy_id=? AND sequence=?",
                    (expected_policy_id, previous_sequence)).fetchone()
                if hist is None:
                    raise ApproverRootStateError("current root history record is missing")
                stored_digest, old_root_json, old_threshold = hist
                try:
                    verified = verify_approver_root_transition(
                        transition, signatures, expected_policy_id=expected_policy_id,
                        current_approver_keys=self._decode_root(old_root_json),
                        current_root_threshold=old_threshold,
                        previous_sequence=previous_sequence - 1,
                        previous_transition_sha256=transition.get("previous_transition_sha256"),
                        verification_time=verification_time)
                except ApproverRootRotationError as exc:
                    raise ApproverRootStateConflictError(f"root transition verification rejected: {exc}") from exc
                if verified.transition_sha256 != stored_digest:
                    raise ApproverRootStateConflictError("same-sequence approver-root equivocation detected")
                db.commit()
                return verified

            if row is not None and isinstance(candidate_sequence, int) and not isinstance(candidate_sequence, bool) and candidate_sequence < previous_sequence:
                raise ApproverRootStateConflictError("approver-root rollback detected")
            try:
                verified = verify_approver_root_transition(
                    transition, signatures, expected_policy_id=expected_policy_id,
                    current_approver_keys=current_keys, current_root_threshold=current_threshold,
                    previous_sequence=previous_sequence,
                    previous_transition_sha256=previous_digest,
                    verification_time=verification_time)
            except ApproverRootRotationError as exc:
                raise ApproverRootStateConflictError(f"root transition verification rejected: {exc}") from exc

            old_root_json = self._encode_root(current_keys)
            new_keys = dict(verified.new_approver_keys)
            new_root_json = self._encode_root(new_keys)
            db.execute(
                "INSERT INTO approver_root_history (policy_id, sequence, transition_sha256, "
                "transition_json, signatures_json, old_root_sha256, old_root_json, old_root_threshold, "
                "new_root_sha256, new_root_json, new_root_threshold, accepted_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (verified.policy_id, verified.sequence, verified.transition_sha256,
                 canonical_json(dict(transition)), canonical_json([dict(x) for x in signatures]),
                 verified.old_root_sha256, old_root_json, current_threshold,
                 verified.new_root_sha256, new_root_json, verified.new_root_threshold, verification_time))
            db.execute(
                "INSERT INTO approver_root_heads (policy_id, sequence, transition_sha256, root_sha256, "
                "root_json, root_threshold, accepted_at) VALUES (?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(policy_id) DO UPDATE SET sequence=excluded.sequence, "
                "transition_sha256=excluded.transition_sha256, root_sha256=excluded.root_sha256, "
                "root_json=excluded.root_json, root_threshold=excluded.root_threshold, "
                "accepted_at=excluded.accepted_at",
                (verified.policy_id, verified.sequence, verified.transition_sha256,
                 verified.new_root_sha256, new_root_json, verified.new_root_threshold, verification_time))
            db.commit()
            return verified

__all__ = ["ApproverRootStateError", "ApproverRootStateConflictError",
           "ApproverRootState", "ApproverRootStateStore"]
