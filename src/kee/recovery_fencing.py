"""F7K.1 evidence freshness and monotonic fencing primitives.

These primitives are intended to be composed by the deployment coordinator.
A locally persisted token is not a distributed fencing guarantee until the
downstream storage/writer independently enforces it.
"""
from __future__ import annotations

import sqlite3
import threading
from collections.abc import Mapping


class FencingError(RuntimeError):
    """Reject stale, expired, replayed, or out-of-order fencing evidence."""


def validate_fresh_region_evidence(
    evidence: Mapping[str, object], *, now_epoch: int,
    max_age_seconds: int, allowed_clock_skew_seconds: int = 0,
) -> dict[str, int]:
    """Validate signed-provider timestamp fields after provider authentication.

    Required integer fields: observed_at_epoch and expires_at_epoch.
    Signature/authenticity verification remains the caller's responsibility.
    """
    if not isinstance(evidence, Mapping):
        raise FencingError("region evidence must be a mapping")
    values = {
        "now_epoch": now_epoch,
        "max_age_seconds": max_age_seconds,
        "allowed_clock_skew_seconds": allowed_clock_skew_seconds,
        "observed_at_epoch": evidence.get("observed_at_epoch"),
        "expires_at_epoch": evidence.get("expires_at_epoch"),
    }
    for name, value in values.items():
        if isinstance(value, bool) or not isinstance(value, int):
            raise FencingError(f"{name} must be an integer")
    observed = int(values["observed_at_epoch"])
    expires = int(values["expires_at_epoch"])
    now = int(now_epoch)
    max_age = int(max_age_seconds)
    skew = int(allowed_clock_skew_seconds)
    if max_age < 0 or skew < 0:
        raise FencingError("age and clock-skew limits must be non-negative")
    if observed > now + skew:
        raise FencingError("region evidence timestamp is in the future")
    age = now - observed
    if age > max_age:
        raise FencingError("region evidence is stale")
    if expires < now - skew:
        raise FencingError("region evidence has expired")
    if expires < observed:
        raise FencingError("region evidence expiry precedes observation")
    return {"observed_at_epoch": observed, "expires_at_epoch": expires,
            "age_seconds": max(0, age)}


class SQLiteFencingTokenStore:
    """Transactional monotonic token allocator/reference verifier.

    Use a durable shared linearizable store in production. Never treat this
    SQLite implementation as a cross-region consensus or fencing service.
    """

    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection
        self._lock = threading.RLock()
        self.connection.execute("""
            CREATE TABLE IF NOT EXISTS dr_fencing_counters (
                tenant_ref TEXT NOT NULL,
                stream_ref TEXT NOT NULL,
                last_token INTEGER NOT NULL CHECK(last_token >= 0),
                PRIMARY KEY (tenant_ref, stream_ref)
            )
        """)
        self.connection.execute("""
            CREATE TABLE IF NOT EXISTS dr_fencing_claims (
                tenant_ref TEXT NOT NULL,
                stream_ref TEXT NOT NULL,
                token INTEGER NOT NULL CHECK(token > 0),
                drill_id TEXT NOT NULL,
                target_region TEXT NOT NULL,
                claimed_at TEXT NOT NULL,
                PRIMARY KEY (tenant_ref, stream_ref, token),
                UNIQUE (tenant_ref, stream_ref, drill_id)
            )
        """)
        self.connection.commit()

    def issue_next(self, *, tenant_ref: str, stream_ref: str,
                   drill_id: str, target_region: str, claimed_at: str) -> int:
        fields = (tenant_ref, stream_ref, drill_id, target_region, claimed_at)
        if any(not isinstance(x, str) or not x for x in fields):
            raise FencingError("fencing scope and claim fields must be non-empty strings")
        with self._lock:
            try:
                self.connection.execute("BEGIN IMMEDIATE")
                row = self.connection.execute(
                    "SELECT last_token FROM dr_fencing_counters "
                    "WHERE tenant_ref=? AND stream_ref=?", (tenant_ref, stream_ref)
                ).fetchone()
                token = (row[0] if row else 0) + 1
                self.connection.execute(
                    "INSERT INTO dr_fencing_counters VALUES (?,?,?) "
                    "ON CONFLICT(tenant_ref,stream_ref) DO UPDATE SET last_token=excluded.last_token",
                    (tenant_ref, stream_ref, token))
                self.connection.execute(
                    "INSERT INTO dr_fencing_claims VALUES (?,?,?,?,?,?)",
                    (tenant_ref, stream_ref, token, drill_id, target_region, claimed_at))
                self.connection.commit()
                return token
            except sqlite3.IntegrityError as exc:
                self.connection.rollback()
                raise FencingError("duplicate drill fencing claim") from exc
            except Exception:
                self.connection.rollback()
                raise

    def accept_external(self, *, tenant_ref: str, stream_ref: str, token: int,
                        drill_id: str, target_region: str, claimed_at: str) -> bool:
        """Persist a caller-issued token only if it strictly advances the scope."""
        if isinstance(token, bool) or not isinstance(token, int) or token <= 0:
            raise FencingError("fencing token must be a positive integer")
        fields = (tenant_ref, stream_ref, drill_id, target_region, claimed_at)
        if any(not isinstance(x, str) or not x for x in fields):
            raise FencingError("fencing scope and claim fields must be non-empty strings")
        with self._lock:
            try:
                self.connection.execute("BEGIN IMMEDIATE")
                row = self.connection.execute(
                    "SELECT last_token FROM dr_fencing_counters "
                    "WHERE tenant_ref=? AND stream_ref=?", (tenant_ref, stream_ref)
                ).fetchone()
                current = row[0] if row else 0
                if token <= current:
                    self.connection.rollback()
                    return False
                self.connection.execute(
                    "INSERT INTO dr_fencing_counters VALUES (?,?,?) "
                    "ON CONFLICT(tenant_ref,stream_ref) DO UPDATE SET last_token=excluded.last_token",
                    (tenant_ref, stream_ref, token))
                self.connection.execute(
                    "INSERT INTO dr_fencing_claims VALUES (?,?,?,?,?,?)",
                    (tenant_ref, stream_ref, token, drill_id, target_region, claimed_at))
                self.connection.commit()
                return True
            except sqlite3.IntegrityError as exc:
                self.connection.rollback()
                raise FencingError("duplicate drill fencing claim") from exc
            except Exception:
                self.connection.rollback()
                raise

    def current_token(self, *, tenant_ref: str, stream_ref: str) -> int:
        row = self.connection.execute(
            "SELECT last_token FROM dr_fencing_counters WHERE tenant_ref=? AND stream_ref=?",
            (tenant_ref, stream_ref)).fetchone()
        return row[0] if row else 0

    def is_current(self, *, tenant_ref: str, stream_ref: str, token: int) -> bool:
        if isinstance(token, bool) or not isinstance(token, int):
            return False
        return self.current_token(tenant_ref=tenant_ref, stream_ref=stream_ref) == token


__all__ = ["FencingError", "SQLiteFencingTokenStore",
           "validate_fresh_region_evidence"]
