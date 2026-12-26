"""Durable verifier-side high-water state for Root-of-Roots rotations.

SQLite is a local reference adapter only. It does not provide independent
administrative custody or production anti-rollback guarantees.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Mapping, Sequence

from kee.anchor_protocol import canonical_json, strict_json_loads, AnchorProtocolError
from kee.root_of_roots_rotation import (
    RootOfRootsRotationError,
    VerifiedRootOfRootsTransition,
    root_of_roots_keyset_digest,
    verify_root_of_roots_transition,
)


class RootOfRootsStateError(ValueError):
    """Invalid Root-of-Roots state or transition evidence."""


class RootOfRootsStateConflictError(RootOfRootsStateError):
    """Root rollback, equivocation, fork, or invalid state transition."""


@dataclass(frozen=True, slots=True)
class RootOfRootsState:
    root_id: str
    sequence: int
    transition_sha256: str | None
    generation: int
    root_sha256: str
    root_threshold: int
    accepted_at: str


def _identifier(value: object, field: str) -> str:
    if (not isinstance(value, str) or not value.strip() or len(value) > 256
            or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise RootOfRootsStateError(f"{field} must be a valid identifier")
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise RootOfRootsStateError(f"{field} contains invalid Unicode") from exc
    return value


def _positive(value: object, field: str, *, allow_zero: bool = False) -> int:
    minimum = 0 if allow_zero else 1
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise RootOfRootsStateError(f"{field} must be an integer >= {minimum}")
    return value


def _utc_timestamp(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise RootOfRootsStateError(f"{field} must be an ISO-8601 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise RootOfRootsStateError(f"{field} must be a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise RootOfRootsStateError(f"{field} must be UTC")
    return value


class RootOfRootsStateStore:
    """SQLite reference store that verifies before atomically advancing root state."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""CREATE TABLE IF NOT EXISTS root_of_roots_heads (
                root_id TEXT PRIMARY KEY,
                sequence INTEGER NOT NULL CHECK(sequence >= 0),
                transition_sha256 TEXT,
                generation INTEGER NOT NULL CHECK(generation >= 1),
                root_sha256 TEXT NOT NULL,
                root_json BLOB NOT NULL,
                root_threshold INTEGER NOT NULL CHECK(root_threshold >= 1),
                accepted_at TEXT NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS root_of_roots_history (
                root_id TEXT NOT NULL,
                sequence INTEGER NOT NULL CHECK(sequence >= 1),
                transition_sha256 TEXT NOT NULL,
                transition_json BLOB NOT NULL,
                signatures_json BLOB NOT NULL,
                old_root_sha256 TEXT NOT NULL,
                old_root_json BLOB NOT NULL,
                old_root_threshold INTEGER NOT NULL,
                new_root_sha256 TEXT NOT NULL,
                new_root_json BLOB NOT NULL,
                new_root_threshold INTEGER NOT NULL,
                accepted_at TEXT NOT NULL,
                PRIMARY KEY(root_id, sequence),
                UNIQUE(root_id, transition_sha256)
            )""")
            db.commit()

    @staticmethod
    def _encode_root(keys: Mapping[str, bytes]) -> bytes:
        return canonical_json({key: value.hex() for key, value in sorted(keys.items())})

    @staticmethod
    def _decode_root(raw: bytes | str) -> dict[str, bytes]:
        try:
            value = strict_json_loads(raw)
            if not isinstance(value, dict) or not value:
                raise ValueError("empty root key set")
            raw_bytes = raw.encode("utf-8") if isinstance(raw, str) else raw
            if canonical_json(value) != raw_bytes:
                raise ValueError("non-canonical stored root")
            decoded = {key: bytes.fromhex(item) for key, item in value.items()}
            if any(not isinstance(key, str) or len(public) != 32
                   for key, public in decoded.items()):
                raise ValueError("invalid stored root key")
            if len(set(decoded.values())) != len(decoded):
                raise ValueError("duplicate stored root key material")
            return decoded
        except (AnchorProtocolError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise RootOfRootsStateError("stored Root-of-Roots snapshot is corrupt") from exc

    def get(self, root_id: str) -> RootOfRootsState | None:
        root_id = _identifier(root_id, "root_id")
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                "SELECT root_id, sequence, transition_sha256, generation, "
                "root_sha256, root_threshold, accepted_at "
                "FROM root_of_roots_heads WHERE root_id=?",
                (root_id,),
            ).fetchone()
        return RootOfRootsState(*row) if row else None

    def history(self, root_id: str) -> tuple[Mapping[str, object], ...]:
        root_id = _identifier(root_id, "root_id")
        with closing(sqlite3.connect(self.path)) as db:
            rows = db.execute(
                "SELECT root_id, sequence, transition_sha256, old_root_sha256, "
                "new_root_sha256, old_root_threshold, new_root_threshold, accepted_at "
                "FROM root_of_roots_history WHERE root_id=? ORDER BY sequence",
                (root_id,),
            ).fetchall()
        fields = (
            "root_id", "sequence", "transition_sha256", "old_root_sha256",
            "new_root_sha256", "old_root_threshold", "new_root_threshold", "accepted_at",
        )
        return tuple(dict(zip(fields, row)) for row in rows)

    def bootstrap(
        self,
        *,
        root_id: str,
        signer_keys: Mapping[str, bytes],
        threshold: int,
        generation: int,
        pinned_sha256: str,
        accepted_at: str,
    ) -> str:
        """Persist an externally provisioned genesis pin; never self-bootstrap."""
        root_id = _identifier(root_id, "root_id")
        threshold = _positive(threshold, "threshold")
        generation = _positive(generation, "generation")
        accepted_at = _utc_timestamp(accepted_at, "accepted_at")
        if not isinstance(signer_keys, Mapping) or not signer_keys:
            raise RootOfRootsStateError("externally pinned Root-of-Roots keys are required")
        keys = dict(signer_keys)
        try:
            actual_digest = root_of_roots_keyset_digest(keys)
        except RootOfRootsRotationError as exc:
            raise RootOfRootsStateError(f"invalid genesis root: {exc}") from exc
        if threshold > len(keys):
            raise RootOfRootsStateError("genesis threshold exceeds signer set")
        if pinned_sha256 != actual_digest:
            raise RootOfRootsStateError("genesis Root-of-Roots digest mismatch")
        root_json = self._encode_root(keys)

        with closing(sqlite3.connect(self.path, timeout=10)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute(
                    "SELECT sequence, generation, root_sha256, root_threshold "
                    "FROM root_of_roots_heads WHERE root_id=?",
                    (root_id,),
                ).fetchone()
                if row is not None:
                    sequence, stored_generation, stored_digest, stored_threshold = row
                    if (sequence == 0 and stored_generation == generation
                            and stored_digest == actual_digest and stored_threshold == threshold):
                        db.commit()
                        return "already_bootstrapped"
                    raise RootOfRootsStateConflictError(
                        "Root-of-Roots is already initialized with a different state"
                    )
                db.execute(
                    "INSERT INTO root_of_roots_heads "
                    "(root_id, sequence, transition_sha256, generation, root_sha256, "
                    "root_json, root_threshold, accepted_at) VALUES (?, 0, NULL, ?, ?, ?, ?, ?)",
                    (root_id, generation, actual_digest, root_json, threshold, accepted_at),
                )
                db.commit()
                return "bootstrapped"
            except Exception:
                db.rollback()
                raise

    def accept_transition(
        self,
        transition: Mapping[str, object],
        signatures: Sequence[Mapping[str, object]],
        *,
        expected_root_id: str,
        verification_time: str,
        minimum_threshold: int = 1,
        initial_signer_keys: Mapping[str, bytes] | None = None,
        initial_root_threshold: int | None = None,
        initial_generation: int | None = None,
    ) -> VerifiedRootOfRootsTransition:
        """Verify a dual-threshold transition and atomically advance high-water.

        On first use, the caller must supply the externally pinned genesis key
        set, threshold and generation. Later calls use the root snapshot and
        transition high-water stored in this database. Exact retries are
        re-verified against the historical predecessor and are idempotent.
        """
        root_id = _identifier(expected_root_id, "expected_root_id")
        verification_time = _utc_timestamp(verification_time, "verification_time")
        minimum_threshold = _positive(minimum_threshold, "minimum_threshold")
        candidate_sequence = transition.get("sequence") if isinstance(transition, Mapping) else None

        with closing(sqlite3.connect(self.path, timeout=10)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute(
                    "SELECT sequence, transition_sha256, generation, root_sha256, "
                    "root_json, root_threshold FROM root_of_roots_heads WHERE root_id=?",
                    (root_id,),
                ).fetchone()
                if row is None:
                    if (initial_signer_keys is None or initial_root_threshold is None
                            or initial_generation is None):
                        raise RootOfRootsStateError(
                            "first transition requires out-of-band genesis keys, threshold and generation"
                        )
                    current_keys = dict(initial_signer_keys)
                    current_threshold = _positive(initial_root_threshold, "initial_root_threshold")
                    current_generation = _positive(initial_generation, "initial_generation")
                    previous_sequence, previous_digest = 0, None
                    if current_threshold < minimum_threshold:
                        raise RootOfRootsStateError("pinned genesis threshold is below verifier minimum")
                    try:
                        root_of_roots_keyset_digest(current_keys)
                    except RootOfRootsRotationError as exc:
                        raise RootOfRootsStateError(f"invalid pinned genesis root: {exc}") from exc
                else:
                    (previous_sequence, previous_digest, current_generation,
                     stored_root_digest, root_json, current_threshold) = row
                    current_keys = self._decode_root(root_json)
                    try:
                        actual = root_of_roots_keyset_digest(current_keys)
                    except RootOfRootsRotationError as exc:
                        raise RootOfRootsStateError(f"stored root is invalid: {exc}") from exc
                    if actual != stored_root_digest:
                        raise RootOfRootsStateError("stored Root-of-Roots digest mismatch")
                    if current_threshold < minimum_threshold:
                        raise RootOfRootsStateError("stored Root-of-Roots threshold is below verifier minimum")

                if row is not None and candidate_sequence == previous_sequence:
                    history = db.execute(
                        "SELECT transition_sha256, transition_json, old_root_json, "
                        "old_root_threshold FROM root_of_roots_history "
                        "WHERE root_id=? AND sequence=?",
                        (root_id, previous_sequence),
                    ).fetchone()
                    if history is None:
                        raise RootOfRootsStateConflictError(
                            "same-sequence transition has no matching history record"
                        )
                    stored_transition_digest, stored_transition_json, old_root_json, old_threshold = history
                    stored_transition = strict_json_loads(stored_transition_json)
                    old_keys = self._decode_root(old_root_json)
                    try:
                        verified = verify_root_of_roots_transition(
                            transition, signatures,
                            expected_root_id=root_id,
                            current_signer_keys=old_keys,
                            current_root_threshold=old_threshold,
                            previous_sequence=previous_sequence - 1,
                            previous_transition_sha256=stored_transition.get("previous_transition_sha256"),
                            verification_time=verification_time,
                            minimum_threshold=minimum_threshold,
                        )
                    except RootOfRootsRotationError as exc:
                        raise RootOfRootsStateConflictError(
                            f"Root-of-Roots retry rejected: {exc}"
                        ) from exc
                    if verified.transition_sha256 != stored_transition_digest:
                        raise RootOfRootsStateConflictError(
                            "same-sequence Root-of-Roots equivocation detected"
                        )
                    if (previous_digest != stored_transition_digest
                            or verified.new_root_sha256 != stored_root_digest
                            or verified.new_root_threshold != current_threshold):
                        raise RootOfRootsStateError(
                            "stored Root-of-Roots head does not match its accepted history record"
                        )
                    db.commit()
                    return verified

                if row is not None and isinstance(candidate_sequence, int) and not isinstance(candidate_sequence, bool) and candidate_sequence < previous_sequence:
                    raise RootOfRootsStateConflictError("Root-of-Roots rollback detected")

                try:
                    verified = verify_root_of_roots_transition(
                        transition, signatures,
                        expected_root_id=root_id,
                        current_signer_keys=current_keys,
                        current_root_threshold=current_threshold,
                        previous_sequence=previous_sequence,
                        previous_transition_sha256=previous_digest,
                        verification_time=verification_time,
                        minimum_threshold=minimum_threshold,
                    )
                except RootOfRootsRotationError as exc:
                    raise RootOfRootsStateConflictError(
                        f"Root-of-Roots transition rejected: {exc}"
                    ) from exc

                new_keys = dict(verified.new_signer_keys)
                historical_material = set(current_keys.values())
                history_rows = db.execute(
                    "SELECT old_root_json, new_root_json FROM root_of_roots_history WHERE root_id=?",
                    (root_id,),
                ).fetchall()
                for historical_old_json, historical_new_json in history_rows:
                    historical_material.update(self._decode_root(historical_old_json).values())
                    historical_material.update(self._decode_root(historical_new_json).values())
                if set(new_keys.values()) & historical_material:
                    raise RootOfRootsStateConflictError(
                        "Root-of-Roots transition reuses historical key material"
                    )
                old_root_json = self._encode_root(current_keys)
                new_root_json = self._encode_root(new_keys)
                db.execute(
                    "INSERT INTO root_of_roots_history "
                    "(root_id, sequence, transition_sha256, transition_json, signatures_json, "
                    "old_root_sha256, old_root_json, old_root_threshold, new_root_sha256, "
                    "new_root_json, new_root_threshold, accepted_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (root_id, verified.sequence, verified.transition_sha256,
                     canonical_json(dict(transition)),
                     canonical_json([dict(item) for item in signatures]),
                     verified.old_root_sha256, old_root_json, current_threshold,
                     verified.new_root_sha256, new_root_json,
                     verified.new_root_threshold, verification_time),
                )
                db.execute(
                    "INSERT INTO root_of_roots_heads "
                    "(root_id, sequence, transition_sha256, generation, root_sha256, "
                    "root_json, root_threshold, accepted_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(root_id) DO UPDATE SET sequence=excluded.sequence, "
                    "transition_sha256=excluded.transition_sha256, generation=excluded.generation, "
                    "root_sha256=excluded.root_sha256, root_json=excluded.root_json, "
                    "root_threshold=excluded.root_threshold, accepted_at=excluded.accepted_at",
                    (root_id, verified.sequence, verified.transition_sha256,
                     current_generation + 1, verified.new_root_sha256, new_root_json,
                     verified.new_root_threshold, verification_time),
                )
                db.commit()
                return verified
            except Exception:
                db.rollback()
                raise


__all__ = [
    "RootOfRootsStateError", "RootOfRootsStateConflictError",
    "RootOfRootsState", "RootOfRootsStateStore",
]
