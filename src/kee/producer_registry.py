"""Durable producer-key registry adapter for M052.

This SQLite adapter stores public keys only. Production deployments should place
its database under separate administrative controls from the KEE writer and
anchor receipt database. It is a durable reference adapter, not an external
identity provider or a substitute for independent operational isolation.
"""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
import sqlite3

from kee.anchor_keys import (
    ProducerKeyRecord,
    ProducerKeyRegistryError,
    _parse_utc,
)


class ProducerKeyRegistryConflict(ValueError):
    """Raised when a key identity is already registered with different data."""


class SQLiteProducerKeyRegistry:
    """File-backed durable registry for tenant-scoped Ed25519 public keys.

    Registration is insert-only. Revocation is one-way and timestamped.
    Private keys are never accepted or stored by this class.
    """

    def __init__(self, database: str | Path) -> None:
        self.database = str(database)
        if self.database == ":memory:":
            raise ValueError("SQLiteProducerKeyRegistry requires a file-backed database")
        Path(self.database).expanduser().resolve().parent.mkdir(
            parents=True, exist_ok=True
        )
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout = 30000")
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("PRAGMA journal_mode = WAL")
        db.execute("PRAGMA synchronous = FULL")
        return db

    def _initialize(self) -> None:
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                """CREATE TABLE IF NOT EXISTS kee_producer_keys (
                    tenant_id TEXT NOT NULL,
                    producer_id TEXT NOT NULL,
                    key_id TEXT NOT NULL,
                    public_key BLOB NOT NULL CHECK(length(public_key) = 32),
                    not_before TEXT NOT NULL,
                    not_after TEXT,
                    revoked_at TEXT,
                    PRIMARY KEY (tenant_id, producer_id, key_id)
                )"""
            )
            db.commit()

    def register(self, record: ProducerKeyRecord) -> None:
        if not isinstance(record, ProducerKeyRecord):
            raise TypeError("record must be a ProducerKeyRecord")
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                """SELECT public_key, not_before, not_after, revoked_at
                   FROM kee_producer_keys
                   WHERE tenant_id=? AND producer_id=? AND key_id=?""",
                (record.tenant_id, record.producer_id, record.key_id),
            ).fetchone()
            if existing is not None:
                same = (
                    bytes(existing["public_key"]) == record.public_key
                    and existing["not_before"] == record.not_before
                    and existing["not_after"] == record.not_after
                    and existing["revoked_at"] == record.revoked_at
                )
                if not same:
                    raise ProducerKeyRegistryConflict(
                        "producer key identity is already registered with different data"
                    )
                db.commit()
                return
            db.execute(
                """INSERT INTO kee_producer_keys
                   (tenant_id, producer_id, key_id, public_key, not_before, not_after, revoked_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    record.tenant_id, record.producer_id, record.key_id,
                    record.public_key, record.not_before, record.not_after,
                    record.revoked_at,
                ),
            )
            db.commit()

    def revoke(
        self, *, tenant_id: str, producer_id: str, key_id: str, revoked_at: str
    ) -> None:
        instant = _parse_utc(revoked_at, "revoked_at")
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                """SELECT not_before, revoked_at FROM kee_producer_keys
                   WHERE tenant_id=? AND producer_id=? AND key_id=?""",
                (tenant_id, producer_id, key_id),
            ).fetchone()
            if row is None:
                raise ProducerKeyRegistryError("producer key is not registered")
            if row["revoked_at"] is not None:
                if row["revoked_at"] == revoked_at:
                    db.commit()
                    return
                raise ProducerKeyRegistryConflict("producer key has already been revoked")
            if instant < _parse_utc(row["not_before"], "not_before"):
                raise ValueError("revoked_at cannot precede not_before")
            db.execute(
                """UPDATE kee_producer_keys SET revoked_at=?
                   WHERE tenant_id=? AND producer_id=? AND key_id=? AND revoked_at IS NULL""",
                (revoked_at, tenant_id, producer_id, key_id),
            )
            db.commit()

    def resolve(
        self, *, tenant_id: str, producer_id: str, key_id: str, at_time: str
    ) -> bytes:
        with closing(self._connect()) as db:
            row = db.execute(
                """SELECT public_key, not_before, not_after, revoked_at
                   FROM kee_producer_keys
                   WHERE tenant_id=? AND producer_id=? AND key_id=?""",
                (tenant_id, producer_id, key_id),
            ).fetchone()
        if row is None:
            raise ProducerKeyRegistryError(
                "producer key is not registered for this tenant and producer"
            )
        record = ProducerKeyRecord(
            tenant_id=tenant_id,
            producer_id=producer_id,
            key_id=key_id,
            public_key=bytes(row["public_key"]),
            not_before=row["not_before"],
            not_after=row["not_after"],
            revoked_at=row["revoked_at"],
        )
        instant = _parse_utc(at_time, "at_time")
        if instant < _parse_utc(record.not_before, "not_before"):
            raise ProducerKeyRegistryError("producer key is not yet valid")
        if record.not_after and instant >= _parse_utc(record.not_after, "not_after"):
            raise ProducerKeyRegistryError("producer key validity period has ended")
        if record.revoked_at and instant >= _parse_utc(record.revoked_at, "revoked_at"):
            raise ProducerKeyRegistryError("producer key has been revoked")
        return record.public_key


__all__ = ["ProducerKeyRegistryConflict", "SQLiteProducerKeyRegistry"]
