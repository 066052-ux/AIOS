"""SQLite reference ledger for monotonic signed snapshot-witness quorums.

The ledger validates quorum signatures before recording a certificate, then
revalidates those signatures and enforces a per-scope append-only generation
and predecessor chain on every history read/write. It is not independently
administered production witness custody.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime
from hashlib import sha256
from pathlib import Path
import sqlite3
from typing import Mapping, Sequence

from kee.anchor_protocol import canonical_json, strict_json_loads
from kee.verifier_snapshot_witness import (
    SnapshotWitnessError,
    SnapshotWitnessPolicy,
    snapshot_witness_policy_digest,
    verify_snapshot_witness_quorum,
)

LEDGER_DOMAIN = b"KEE:M052:F7E:C:SNAPSHOT:WITNESS:LEDGER:V1\0"


class SnapshotWitnessLedgerError(ValueError):
    """Invalid or inconsistent persisted snapshot-witness quorum history."""


class SnapshotWitnessLedgerConflict(SnapshotWitnessLedgerError):
    """Rollback, generation gap, fork or equivocation in witness quorum history."""


def _identifier(value: object, field: str) -> str:
    if (not isinstance(value, str) or not value.strip() or len(value) > 256
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise SnapshotWitnessLedgerError(f"{field} must be a valid identifier")
    return value


def _utc(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise SnapshotWitnessLedgerError(f"{field} must be UTC with Z suffix")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise SnapshotWitnessLedgerError(f"{field} is invalid") from exc
    if parsed.utcoffset().total_seconds() != 0:
        raise SnapshotWitnessLedgerError(f"{field} must be UTC")
    return value


def _certificate_digest(certificate: Mapping[str, object]) -> str:
    unsigned = dict(certificate)
    supplied = unsigned.pop("quorum_sha256", None)
    calculated = sha256(
        b"KEE:M052:F7E:C:SNAPSHOT:WITNESS:QUORUM:V3\0"
        + canonical_json(unsigned)
    ).hexdigest()
    if supplied != calculated:
        raise SnapshotWitnessLedgerError("persisted quorum certificate digest mismatch")
    return sha256(LEDGER_DOMAIN + canonical_json(dict(certificate))).hexdigest()


class SQLiteSnapshotWitnessLedger:
    """File-backed local reference ledger; not production independent custody."""

    def __init__(self, database: str | Path):
        self.database = str(database)
        if self.database == ":memory:":
            raise ValueError("snapshot witness ledger requires file-backed SQLite")
        Path(self.database).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS snapshot_witness_history (
                scope_id TEXT NOT NULL,
                generation INTEGER NOT NULL CHECK(generation >= 1),
                certificate_sha256 TEXT NOT NULL,
                previous_certificate_sha256 TEXT,
                canonical_certificate BLOB NOT NULL,
                accepted_at TEXT NOT NULL,
                PRIMARY KEY(scope_id, generation),
                UNIQUE(scope_id, certificate_sha256)
            )""")
            db.commit()

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        db.execute("PRAGMA busy_timeout=30000")
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    @staticmethod
    def _validate_history(
        db: sqlite3.Connection, scope_id: str, policy: SnapshotWitnessPolicy,
        historical_policies: Mapping[str, SnapshotWitnessPolicy] | None = None,
    ) -> list[dict[str, object]]:
        rows = db.execute(
            "SELECT generation, certificate_sha256, previous_certificate_sha256, "
            "canonical_certificate, accepted_at FROM snapshot_witness_history "
            "WHERE scope_id=? ORDER BY generation",
            (scope_id,),
        ).fetchall()
        history: list[dict[str, object]] = []
        policy_registry = {snapshot_witness_policy_digest(policy): policy}
        if historical_policies is not None:
            if not isinstance(historical_policies, Mapping):
                raise SnapshotWitnessLedgerError("historical_policies must be a fingerprint mapping")
            for fingerprint, historical_policy in historical_policies.items():
                if (not isinstance(fingerprint, str)
                        or not isinstance(historical_policy, SnapshotWitnessPolicy)
                        or snapshot_witness_policy_digest(historical_policy) != fingerprint):
                    raise SnapshotWitnessLedgerError("historical policy fingerprint mismatch")
                policy_registry[fingerprint] = historical_policy
        previous_hash = None
        for expected_generation, row in enumerate(rows, start=1):
            generation, stored_hash, predecessor, raw, accepted_at = row
            if generation != expected_generation:
                raise SnapshotWitnessLedgerError("persisted quorum generation is discontinuous")
            if predecessor != previous_hash:
                raise SnapshotWitnessLedgerError("persisted quorum predecessor chain mismatch")
            _utc(accepted_at, "persisted accepted_at")
            try:
                certificate = strict_json_loads(bytes(raw))
                if canonical_json(certificate) != bytes(raw):
                    raise ValueError("non-canonical certificate JSON")
                if not isinstance(certificate, dict):
                    raise ValueError("certificate must be an object")
                if certificate.get("scope_id") != scope_id:
                    raise ValueError("certificate scope does not match ledger scope")
                if certificate.get("generation") != generation:
                    raise ValueError("certificate generation does not match ledger")
                if certificate.get("previous_attestation_sha256") != predecessor:
                    raise ValueError("certificate predecessor does not match ledger")
                calculated_hash = _certificate_digest(certificate)
                # A recomputable checksum/hash chain is not proof that the
                # persisted witness signatures are authentic. Reverify every
                # historical signature against the caller's out-of-band policy.
                policy_fingerprint = certificate.get("policy_sha256")
                historical_policy = policy_registry.get(policy_fingerprint)
                if historical_policy is None:
                    raise ValueError("historical witness policy is unavailable")
                if certificate.get("policy_id") != historical_policy.policy_id:
                    raise ValueError("historical witness policy identity mismatch")
                verified = verify_snapshot_witness_quorum(
                    certificate["attestations"],
                    policy=historical_policy,
                    expected_snapshot_sha256=certificate["snapshot_sha256"],
                    expected_verified_heads_sha256=certificate["verified_heads_sha256"],
                    expected_scope_id=scope_id,
                )
                if verified != certificate:
                    raise ValueError("persisted quorum certificate does not match verified evidence")
            except (KeyError, TypeError, SnapshotWitnessError, ValueError) as exc:
                raise SnapshotWitnessLedgerError(
                    f"persisted quorum signature verification failed: {exc}"
                ) from exc
            if calculated_hash != stored_hash:
                raise SnapshotWitnessLedgerError("persisted quorum certificate hash mismatch")
            history.append({
                "generation": generation,
                "certificate_sha256": stored_hash,
                "previous_certificate_sha256": predecessor,
                "certificate": certificate,
                "accepted_at": accepted_at,
            })
            previous_hash = stored_hash
        return history

    def accept_quorum(
        self, *, scope_id: str,
        attestations: Sequence[Mapping[str, object]],
        policy: SnapshotWitnessPolicy,
        expected_snapshot_sha256: str,
        expected_verified_heads_sha256: str,
        accepted_at: str,
        historical_policies: Mapping[str, SnapshotWitnessPolicy] | None = None,
    ) -> dict[str, object]:
        scope = _identifier(scope_id, "scope_id")
        timestamp = _utc(accepted_at, "accepted_at")
        try:
            certificate = verify_snapshot_witness_quorum(
                attestations, policy=policy,
                expected_snapshot_sha256=expected_snapshot_sha256,
                expected_verified_heads_sha256=expected_verified_heads_sha256,
                expected_scope_id=scope,
            )
        except SnapshotWitnessError as exc:
            raise SnapshotWitnessLedgerError("witness quorum verification failed") from exc
        generation = certificate["generation"]
        predecessor = certificate["previous_attestation_sha256"]
        certificate_raw = canonical_json(certificate)
        certificate_hash = _certificate_digest(certificate)

        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                history = self._validate_history(db, scope, policy, historical_policies)
                existing = next(
                    (item for item in history if item["generation"] == generation), None
                )
                if existing is not None:
                    if existing["certificate_sha256"] != certificate_hash:
                        raise SnapshotWitnessLedgerConflict(
                            "same witness generation contains a different quorum certificate"
                        )
                    db.commit()
                    return {
                        "status": "already_accepted",
                        "scope_id": scope,
                        "generation": generation,
                        "certificate_sha256": certificate_hash,
                        "accepted_at": existing["accepted_at"],
                    }

                current = history[-1] if history else None
                expected_generation = 1 if current is None else int(current["generation"]) + 1
                expected_predecessor = None if current is None else current["certificate_sha256"]
                if generation < expected_generation:
                    raise SnapshotWitnessLedgerConflict("witness quorum rollback detected")
                if generation > expected_generation:
                    raise SnapshotWitnessLedgerConflict(
                        f"witness quorum generation gap: expected {expected_generation}, received {generation}"
                    )
                if predecessor != expected_predecessor:
                    raise SnapshotWitnessLedgerConflict("witness quorum predecessor fork detected")

                db.execute(
                    "INSERT INTO snapshot_witness_history "
                    "(scope_id, generation, certificate_sha256, previous_certificate_sha256, "
                    "canonical_certificate, accepted_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (scope, generation, certificate_hash, predecessor, certificate_raw, timestamp),
                )
                db.commit()
                return {
                    "status": "accepted",
                    "scope_id": scope,
                    "generation": generation,
                    "certificate_sha256": certificate_hash,
                    "accepted_at": timestamp,
                }
            except Exception:
                db.rollback()
                raise

    def get_history(
        self, scope_id: str, *, policy: SnapshotWitnessPolicy,
        historical_policies: Mapping[str, SnapshotWitnessPolicy] | None = None,
    ) -> tuple[dict[str, object], ...]:
        """Return history only after revalidating all persisted witness signatures."""
        scope = _identifier(scope_id, "scope_id")
        with closing(self._connect()) as db:
            db.execute("BEGIN")
            history = self._validate_history(db, scope, policy, historical_policies)
            db.commit()
        return tuple(history)


__all__ = [
    "SnapshotWitnessLedgerError", "SnapshotWitnessLedgerConflict",
    "SQLiteSnapshotWitnessLedger",
]
