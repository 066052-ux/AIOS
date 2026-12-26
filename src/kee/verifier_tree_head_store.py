"""Independent verifier high-water state for external transparency tree heads.

SQLite is a local reference adapter only. Production custody must be outside
KEE, transparency-log, ARCA, and witness administrative domains.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
from typing import Mapping, Protocol, Sequence

from kee.transparency_log import (
    TransparencyLogConflictError,
    TransparencyLogError,
    verify_consistency_proof,
)


class VerifierTreeHeadStateError(ValueError):
    """Invalid tree-head state or evidence."""


class VerifierTreeHeadConflictError(VerifierTreeHeadStateError):
    """Rollback, equivocation, or an invalid tree-head transition."""


class VerifierTreeHeadStateStore(Protocol):
    def get(self, log_id: str) -> Mapping[str, object] | None: ...

    def accept_verified_tree_head(
        self, *, log_id: str, tree_size: int, tree_root_sha256: str,
        log_key_id: str, manifest_epoch: int, receipt_sha256: str,
        accepted_at: str, consistency_proof: Sequence[str] = (),
        bootstrap_authorized: bool = False,
    ) -> str: ...


def _identifier(value: object, field: str) -> str:
    if (not isinstance(value, str) or not value.strip() or len(value) > 256
            or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise VerifierTreeHeadStateError(f"{field} must be a valid identifier")
    value.encode("utf-8", errors="strict")
    return value


def _digest(value: object, field: str) -> str:
    if (not isinstance(value, str) or len(value) != 64
            or any(c not in "0123456789abcdef" for c in value)):
        raise VerifierTreeHeadStateError(f"{field} must be lowercase SHA-256 hex")
    return value


def _positive(value: object, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise VerifierTreeHeadStateError(f"{field} must be an integer >= 1")
    return value


def _utc_timestamp(value: object) -> str:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise VerifierTreeHeadStateError("accepted_at must be an ISO-8601 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise VerifierTreeHeadStateError("accepted_at must be a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise VerifierTreeHeadStateError("accepted_at must be UTC")
    return value


@dataclass(frozen=True, slots=True)
class SQLiteVerifierTreeHeadStore:
    """SQLite reference implementation; not an independent production authority."""
    path: str | Path

    def __post_init__(self) -> None:
        with closing(sqlite3.connect(str(self.path))) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""CREATE TABLE IF NOT EXISTS verifier_transparency_tree_heads (
                log_id TEXT PRIMARY KEY,
                tree_size INTEGER NOT NULL CHECK(tree_size >= 1),
                tree_root_sha256 TEXT NOT NULL,
                log_key_id TEXT NOT NULL,
                manifest_epoch INTEGER NOT NULL CHECK(manifest_epoch >= 1),
                receipt_sha256 TEXT NOT NULL,
                accepted_at TEXT NOT NULL
            )""")
            db.commit()

    def get(self, log_id: str) -> Mapping[str, object] | None:
        _identifier(log_id, "log_id")
        with closing(sqlite3.connect(str(self.path))) as db:
            row = db.execute(
                "SELECT log_id, tree_size, tree_root_sha256, log_key_id, "
                "manifest_epoch, receipt_sha256, accepted_at "
                "FROM verifier_transparency_tree_heads WHERE log_id=?",
                (log_id,),
            ).fetchone()
        if row is None:
            return None
        keys = ("log_id", "tree_size", "tree_root_sha256", "log_key_id",
                "manifest_epoch", "receipt_sha256", "accepted_at")
        return dict(zip(keys, row))

    def accept_verified_tree_head(
        self, *, log_id: str, tree_size: int, tree_root_sha256: str,
        log_key_id: str, manifest_epoch: int, receipt_sha256: str,
        accepted_at: str, consistency_proof: Sequence[str] = (),
        bootstrap_authorized: bool = False,
    ) -> str:
        """Persist a previously signature- and inclusion-verified tree head.

        First-use bootstrap is an explicit operator/policy decision. The boolean
        is not a cryptographic authorization mechanism; production must enforce
        bootstrap authorization in a separate trusted policy boundary.
        """
        log_id = _identifier(log_id, "log_id")
        tree_size = _positive(tree_size, "tree_size")
        tree_root_sha256 = _digest(tree_root_sha256, "tree_root_sha256")
        log_key_id = _identifier(log_key_id, "log_key_id")
        manifest_epoch = _positive(manifest_epoch, "manifest_epoch")
        receipt_sha256 = _digest(receipt_sha256, "receipt_sha256")
        accepted_at = _utc_timestamp(accepted_at)
        if not isinstance(consistency_proof, Sequence) or isinstance(consistency_proof, (str, bytes)):
            raise VerifierTreeHeadStateError("consistency_proof must be a sequence")
        proof = list(consistency_proof)
        for item in proof:
            _digest(item, "consistency_proof item")
        if not isinstance(bootstrap_authorized, bool):
            raise VerifierTreeHeadStateError("bootstrap_authorized must be boolean")

        with closing(sqlite3.connect(str(self.path), timeout=10)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT tree_size, tree_root_sha256, log_key_id, manifest_epoch, "
                "receipt_sha256, accepted_at FROM verifier_transparency_tree_heads "
                "WHERE log_id=?", (log_id,),
            ).fetchone()
            if row is None:
                if not bootstrap_authorized:
                    raise VerifierTreeHeadConflictError(
                        "first tree head requires explicit out-of-band bootstrap authorization"
                    )
                if proof:
                    raise VerifierTreeHeadStateError("bootstrap consistency proof must be empty")
                db.execute(
                    "INSERT INTO verifier_transparency_tree_heads "
                    "(log_id, tree_size, tree_root_sha256, log_key_id, manifest_epoch, "
                    "receipt_sha256, accepted_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (log_id, tree_size, tree_root_sha256, log_key_id, manifest_epoch,
                     receipt_sha256, accepted_at),
                )
                db.commit()
                return "bootstrapped"

            old_size, old_root, old_key_id, old_epoch, old_receipt, old_accepted = row
            if tree_size < old_size:
                raise VerifierTreeHeadConflictError("transparency tree rollback detected")
            if tree_size == old_size:
                if tree_root_sha256 != old_root:
                    raise VerifierTreeHeadConflictError(
                        "same-size transparency tree-head equivocation detected"
                    )
                if proof:
                    raise VerifierTreeHeadStateError(
                        "same-size tree-head consistency proof must be empty"
                    )
                if (log_key_id, manifest_epoch, receipt_sha256, accepted_at) == (
                    old_key_id, old_epoch, old_receipt, old_accepted
                ):
                    db.commit()
                    return "already_accepted"
                raise VerifierTreeHeadConflictError(
                    "same-size tree-head metadata changed without tree growth"
                )

            try:
                consistent = verify_consistency_proof(
                    old_size, tree_size, old_root, tree_root_sha256, proof
                )
            except (TransparencyLogConflictError, TransparencyLogError) as exc:
                raise VerifierTreeHeadConflictError(
                    f"transparency tree consistency verification failed: {exc}"
                ) from exc
            if not consistent:
                raise VerifierTreeHeadConflictError(
                    "transparency tree consistency proof is invalid"
                )
            db.execute(
                "UPDATE verifier_transparency_tree_heads SET tree_size=?, "
                "tree_root_sha256=?, log_key_id=?, manifest_epoch=?, receipt_sha256=?, "
                "accepted_at=? WHERE log_id=?",
                (tree_size, tree_root_sha256, log_key_id, manifest_epoch,
                 receipt_sha256, accepted_at, log_id),
            )
            db.commit()
            return "advanced"


__all__ = [
    "VerifierTreeHeadStateError", "VerifierTreeHeadConflictError",
    "VerifierTreeHeadStateStore", "SQLiteVerifierTreeHeadStore",
]
