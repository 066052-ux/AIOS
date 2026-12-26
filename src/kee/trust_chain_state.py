"""Atomic local-reference high-water store for the M052 F7E trust chain.

This module persists one coherent trust-chain snapshot. SQLite is a local
reference adapter, not an independent trust domain or production custody.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict
from contextlib import closing
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
import sqlite3
from typing import Mapping, Protocol

from kee.anchor_protocol import AnchorProtocolError, canonical_json, strict_json_loads
from kee.trust_chain import (
    VerifiedARCAEvidence,
    VerifiedRootAnchoredTrustChain,
    VerifiedRootAnchoredTrustPolicy,
)

TRUST_CHAIN_HIGH_WATER_PROTOCOL = "kee.trust.chain.high_water.v1"
TRUST_CHAIN_HIGH_WATER_DOMAIN = b"KEE:TRUST:CHAIN:HIGH_WATER:V1\0"
_ZERO_DIGEST = "0" * 64


class TrustChainStateError(ValueError):
    """Invalid trust-chain state or rejected high-water transition."""


class TrustChainStateConflictError(TrustChainStateError):
    """Concurrent update, rollback, or same-position equivocation."""


def _identifier(value: object, field: str) -> str:
    if (not isinstance(value, str) or not value.strip() or len(value) > 256
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise TrustChainStateError(f"{field} must be a valid identifier")
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise TrustChainStateError(f"{field} contains invalid Unicode") from exc
    return value


def _digest(value: object, field: str, *, nullable: bool = False) -> str | None:
    if nullable and value is None:
        return None
    if (not isinstance(value, str) or len(value) != 64
            or any(char not in "0123456789abcdef" for char in value)):
        raise TrustChainStateError(f"{field} must be lowercase SHA-256 hex")
    return value


def _counter(value: object, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise TrustChainStateError(f"{field} must be an integer >= 0")
    return value


def _timestamp(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise TrustChainStateError(f"{field} must be a UTC ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise TrustChainStateError(f"{field} must be a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise TrustChainStateError(f"{field} must be UTC")
    return value


@dataclass(frozen=True, slots=True)
class TrustChainHighWater:
    scope_id: str
    bundle_generation: int
    bundle_sha256: str | None
    root_of_roots_generation: int
    root_of_roots_sha256: str | None
    approver_root_generation: int
    approver_root_sha256: str | None
    policy_sequence: int
    policy_sha256: str | None
    arca_epoch: int
    arca_manifest_sha256: str | None
    log_id: str
    log_tree_size: int
    log_tree_root_sha256: str
    consistency_verified: bool
    retention_attestation_verified: bool
    retention_until: str | None
    updated_at: str
    previous_state_sha256: str | None = None

    @classmethod
    def empty(cls, *, scope_id: str, log_id: str, updated_at: str) -> "TrustChainHighWater":
        """Create an empty state only when explicitly pinned by the verifier."""
        return cls(
            scope_id=_identifier(scope_id, "scope_id"),
            bundle_generation=0, bundle_sha256=None,
            root_of_roots_generation=0, root_of_roots_sha256=None,
            approver_root_generation=0, approver_root_sha256=None,
            policy_sequence=0, policy_sha256=None,
            arca_epoch=0, arca_manifest_sha256=None,
            log_id=_identifier(log_id, "log_id"),
            log_tree_size=0, log_tree_root_sha256=_ZERO_DIGEST,
            consistency_verified=False,
            retention_attestation_verified=False,
            retention_until=None,
            updated_at=_timestamp(updated_at, "updated_at"),
            previous_state_sha256=None,
        )

    def state_payload(self) -> dict[str, object]:
        """Return identity-bearing state, excluding non-identity update time."""
        value = asdict(self)
        value.pop("updated_at")
        return value

    @property
    def state_sha256(self) -> str:
        return sha256(
            TRUST_CHAIN_HIGH_WATER_DOMAIN + canonical_json(self.state_payload())
        ).hexdigest()


@dataclass(frozen=True, slots=True)
class TrustChainHighWaterCommit:
    state: TrustChainHighWater
    revision: int
    idempotent: bool


class TrustChainHighWaterStore(Protocol):
    def get(self, scope_id: str) -> TrustChainHighWater | None: ...

    def initialize(self, initial_state: TrustChainHighWater) -> TrustChainHighWaterCommit: ...

    def commit(
        self,
        candidate: TrustChainHighWater,
        *,
        expected_current_sha256: str,
    ) -> TrustChainHighWaterCommit: ...


def _validate_state(state: TrustChainHighWater) -> TrustChainHighWater:
    if not isinstance(state, TrustChainHighWater):
        raise TrustChainStateError("state must be a TrustChainHighWater")
    _identifier(state.scope_id, "scope_id")
    _identifier(state.log_id, "log_id")
    counters = {
        "bundle_generation": state.bundle_generation,
        "root_of_roots_generation": state.root_of_roots_generation,
        "approver_root_generation": state.approver_root_generation,
        "policy_sequence": state.policy_sequence,
        "arca_epoch": state.arca_epoch,
        "log_tree_size": state.log_tree_size,
    }
    for field, value in counters.items():
        _counter(value, field)
    digest_pairs = (
        (state.bundle_generation, state.bundle_sha256, "bundle_sha256"),
        (state.root_of_roots_generation, state.root_of_roots_sha256, "root_of_roots_sha256"),
        (state.approver_root_generation, state.approver_root_sha256, "approver_root_sha256"),
        (state.policy_sequence, state.policy_sha256, "policy_sha256"),
        (state.arca_epoch, state.arca_manifest_sha256, "arca_manifest_sha256"),
    )
    for generation, digest, field in digest_pairs:
        _digest(digest, field, nullable=(generation == 0))
        if generation == 0 and digest is not None:
            raise TrustChainStateError(f"{field} must be null at generation zero")
        if generation > 0 and digest is None:
            raise TrustChainStateError(f"{field} is required after the first accepted generation")
    _digest(state.log_tree_root_sha256, "log_tree_root_sha256")
    if not isinstance(state.consistency_verified, bool):
        raise TrustChainStateError("consistency_verified must be boolean")
    if not isinstance(state.retention_attestation_verified, bool):
        raise TrustChainStateError("retention_attestation_verified must be boolean")
    if state.retention_attestation_verified and state.retention_until is None:
        raise TrustChainStateError("verified retention attestation requires retention_until")
    if not state.retention_attestation_verified and state.retention_until is not None:
        raise TrustChainStateError("retention_until requires a verified retention attestation")
    if state.retention_until is not None:
        _timestamp(state.retention_until, "retention_until")
    _digest(state.previous_state_sha256, "previous_state_sha256", nullable=True)
    _timestamp(state.updated_at, "updated_at")
    return state


def build_trust_chain_high_water(
    chain: VerifiedRootAnchoredTrustChain,
    policy: VerifiedRootAnchoredTrustPolicy,
    arca: VerifiedARCAEvidence,
    *,
    previous_state: TrustChainHighWater,
    verification_time: str,
) -> TrustChainHighWater:
    """Create a candidate snapshot only from verified F7E-B result objects."""
    if not isinstance(chain, VerifiedRootAnchoredTrustChain):
        raise TrustChainStateError("verified root-anchored trust chain required")
    if not isinstance(policy, VerifiedRootAnchoredTrustPolicy) or policy.chain != chain:
        raise TrustChainStateError("verified policy must belong to the supplied trust chain")
    if not isinstance(arca, VerifiedARCAEvidence):
        raise TrustChainStateError("verified ARCA evidence required")
    previous_state = _validate_state(previous_state)
    bundle = chain.bootstrap.bundle
    if previous_state.scope_id != bundle.scope_id:
        raise TrustChainStateError("previous high-water scope does not match verified bundle")
    if previous_state.log_id != arca.log_id:
        raise TrustChainStateError("previous high-water log identity does not match verified ARCA evidence")
    if (
        arca.scope_id != bundle.scope_id
        or arca.manifest_sha256 != bundle.arca_manifest_sha256
        or policy.policy.policy_id != bundle.policy_id
        or policy.policy.sequence != bundle.policy_sequence
        or policy.policy.policy_sha256 != bundle.policy_sha256
    ):
        raise TrustChainStateError("verified policy or ARCA evidence does not match authenticated bundle")
    if arca.bundle_revocation_status is None:
        raise TrustChainStateError("bundle revocations must be enforced before high-water commit")
    state = TrustChainHighWater(
        scope_id=bundle.scope_id,
        bundle_generation=bundle.generation,
        bundle_sha256=bundle.bundle_sha256,
        root_of_roots_generation=chain.bootstrap.authority.root_generation,
        root_of_roots_sha256=chain.bootstrap.authority.root_sha256,
        approver_root_generation=chain.approver_root.generation,
        approver_root_sha256=chain.approver_root.root_sha256,
        policy_sequence=policy.policy.sequence,
        policy_sha256=policy.policy.policy_sha256,
        arca_epoch=arca.epoch,
        arca_manifest_sha256=arca.manifest_sha256,
        log_id=arca.log_id,
        log_tree_size=arca.tree_size,
        log_tree_root_sha256=arca.tree_root_sha256,
        consistency_verified=arca.consistency_verified,
        retention_attestation_verified=arca.retention_attestation_verified,
        retention_until=arca.retention_until,
        updated_at=_timestamp(verification_time, "verification_time"),
        previous_state_sha256=previous_state.state_sha256,
    )
    return _validate_state(state)


def _state_json(state: TrustChainHighWater) -> bytes:
    return canonical_json(asdict(_validate_state(state)))


def _decode_state(raw: bytes, expected_sha256: str) -> TrustChainHighWater:
    try:
        value = strict_json_loads(raw)
        state = TrustChainHighWater(**value)
    except (AnchorProtocolError, TypeError, ValueError) as exc:
        raise TrustChainStateError(f"stored trust-chain state is invalid: {exc}") from exc
    _validate_state(state)
    if state.state_sha256 != expected_sha256:
        raise TrustChainStateError("stored trust-chain state digest mismatch")
    if canonical_json(asdict(state)) != raw:
        raise TrustChainStateError("stored trust-chain state is not canonical")
    return state


def _validate_monotonic(current: TrustChainHighWater, candidate: TrustChainHighWater) -> None:
    if candidate.scope_id != current.scope_id:
        raise TrustChainStateError("trust-chain scope cannot change")
    if candidate.log_id != current.log_id:
        raise TrustChainStateConflictError("transparency log identity cannot change within a scope")
    counters = (
        ("bundle_generation", "bundle_sha256"),
        ("root_of_roots_generation", "root_of_roots_sha256"),
        ("approver_root_generation", "approver_root_sha256"),
        ("policy_sequence", "policy_sha256"),
        ("arca_epoch", "arca_manifest_sha256"),
    )
    for counter_name, digest_name in counters:
        old_counter = getattr(current, counter_name)
        new_counter = getattr(candidate, counter_name)
        old_digest = getattr(current, digest_name)
        new_digest = getattr(candidate, digest_name)
        if new_counter < old_counter:
            raise TrustChainStateConflictError(f"{counter_name} rollback detected")
        if new_counter == old_counter and new_digest != old_digest:
            raise TrustChainStateConflictError(f"{counter_name} same-position equivocation detected")
        if new_counter > old_counter and new_digest == old_digest and old_digest is not None:
            raise TrustChainStateConflictError(f"{counter_name} advanced without a new digest")
    if candidate.bundle_generation != current.bundle_generation + 1:
        raise TrustChainStateConflictError("bundle generation must advance exactly one step")
    if candidate.policy_sequence != current.policy_sequence + 1:
        raise TrustChainStateConflictError("policy sequence must advance exactly one step")
    if candidate.arca_epoch != current.arca_epoch + 1:
        raise TrustChainStateConflictError("ARCA epoch must advance exactly one step")

    old_updated = datetime.fromisoformat(current.updated_at[:-1] + "+00:00")
    new_updated = datetime.fromisoformat(candidate.updated_at[:-1] + "+00:00")
    if new_updated < old_updated:
        raise TrustChainStateConflictError("trust-chain update timestamp rollback detected")
    if candidate.log_tree_size < current.log_tree_size:
        raise TrustChainStateConflictError("transparency tree-size rollback detected")
    if candidate.log_tree_size == current.log_tree_size:
        if candidate.log_tree_root_sha256 != current.log_tree_root_sha256:
            raise TrustChainStateConflictError("same-size transparency tree equivocation detected")
    elif not candidate.consistency_verified:
        raise TrustChainStateConflictError("transparency tree growth requires a verified consistency proof")


class SQLiteTrustChainHighWaterStore:
    """SQLite local reference store with atomic compare-and-swap and history."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        self._initialize_schema()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        connection.execute("PRAGMA synchronous = FULL")
        return connection

    def _initialize_schema(self) -> None:
        with closing(self._connect()) as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS trust_chain_high_water (
                    scope_id TEXT PRIMARY KEY,
                    snapshot_json BLOB NOT NULL,
                    state_sha256 TEXT NOT NULL,
                    revision INTEGER NOT NULL CHECK (revision >= 1),
                    updated_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS trust_chain_high_water_history (
                    scope_id TEXT NOT NULL,
                    revision INTEGER NOT NULL CHECK (revision >= 1),
                    snapshot_json BLOB NOT NULL,
                    state_sha256 TEXT NOT NULL,
                    previous_state_sha256 TEXT,
                    recorded_at TEXT NOT NULL,
                    PRIMARY KEY (scope_id, revision),
                    UNIQUE (scope_id, state_sha256),
                    FOREIGN KEY (scope_id) REFERENCES trust_chain_high_water(scope_id)
                )
                """
            )

    def get(self, scope_id: str) -> TrustChainHighWater | None:
        scope_id = _identifier(scope_id, "scope_id")
        with self._connect() as connection:
            row = connection.execute(
                "SELECT snapshot_json, state_sha256 FROM trust_chain_high_water WHERE scope_id = ?",
                (scope_id,),
            ).fetchone()
        if row is None:
            return None
        return _decode_state(bytes(row[0]), row[1])

    def history(self, scope_id: str) -> tuple[TrustChainHighWater, ...]:
        scope_id = _identifier(scope_id, "scope_id")
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT snapshot_json, state_sha256
                   FROM trust_chain_high_water_history
                   WHERE scope_id = ? ORDER BY revision""",
                (scope_id,),
            ).fetchall()
        return tuple(_decode_state(bytes(raw), digest) for raw, digest in rows)

    def initialize(self, initial_state: TrustChainHighWater) -> TrustChainHighWaterCommit:
        state = _validate_state(initial_state)
        raw = _state_json(state)
        digest = state.state_sha256
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT snapshot_json, state_sha256, revision FROM trust_chain_high_water WHERE scope_id = ?",
                (state.scope_id,),
            ).fetchone()
            if row is not None:
                existing = _decode_state(bytes(row[0]), row[1])
                if existing.state_sha256 != digest:
                    raise TrustChainStateConflictError("trust-chain high-water is already initialized differently")
                connection.commit()
                return TrustChainHighWaterCommit(existing, row[2], True)
            connection.execute(
                """INSERT INTO trust_chain_high_water
                   (scope_id, snapshot_json, state_sha256, revision, updated_at)
                   VALUES (?, ?, ?, 1, ?)""",
                (state.scope_id, raw, digest, state.updated_at),
            )
            connection.execute(
                """INSERT INTO trust_chain_high_water_history
                   (scope_id, revision, snapshot_json, state_sha256, previous_state_sha256, recorded_at)
                   VALUES (?, 1, ?, ?, NULL, ?)""",
                (state.scope_id, raw, digest, state.updated_at),
            )
            connection.commit()
            return TrustChainHighWaterCommit(state, 1, False)
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def commit(
        self,
        candidate: TrustChainHighWater,
        *,
        expected_current_sha256: str,
    ) -> TrustChainHighWaterCommit:
        state = _validate_state(candidate)
        expected = _digest(expected_current_sha256, "expected_current_sha256")
        raw = _state_json(state)
        digest = state.state_sha256
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT snapshot_json, state_sha256, revision FROM trust_chain_high_water WHERE scope_id = ?",
                (state.scope_id,),
            ).fetchone()
            if row is None:
                raise TrustChainStateError("trust-chain high-water is not initialized")
            current = _decode_state(bytes(row[0]), row[1])
            revision = row[2]
            if digest == current.state_sha256:
                connection.commit()
                return TrustChainHighWaterCommit(current, revision, True)
            if current.state_sha256 != expected:
                raise TrustChainStateConflictError("trust-chain high-water compare-and-swap conflict")
            if state.previous_state_sha256 != current.state_sha256:
                raise TrustChainStateConflictError("candidate was not verified against the current high-water snapshot")
            _validate_monotonic(current, state)
            next_revision = revision + 1
            connection.execute(
                """INSERT INTO trust_chain_high_water_history
                   (scope_id, revision, snapshot_json, state_sha256, previous_state_sha256, recorded_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (state.scope_id, next_revision, raw, digest, current.state_sha256, state.updated_at),
            )
            connection.execute(
                """UPDATE trust_chain_high_water
                   SET snapshot_json = ?, state_sha256 = ?, revision = ?, updated_at = ?
                   WHERE scope_id = ? AND state_sha256 = ?""",
                (raw, digest, next_revision, state.updated_at, state.scope_id, current.state_sha256),
            )
            if connection.total_changes < 2:
                raise TrustChainStateConflictError("trust-chain high-water concurrent update conflict")
            connection.commit()
            return TrustChainHighWaterCommit(state, next_revision, False)
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()


__all__ = [
    "TRUST_CHAIN_HIGH_WATER_PROTOCOL", "TRUST_CHAIN_HIGH_WATER_DOMAIN",
    "TrustChainStateError", "TrustChainStateConflictError",
    "TrustChainHighWater", "TrustChainHighWaterCommit",
    "TrustChainHighWaterStore", "SQLiteTrustChainHighWaterStore",
    "build_trust_chain_high_water",
]
