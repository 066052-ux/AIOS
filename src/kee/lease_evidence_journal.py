"""Append-only local journal for F7K lease handoff evidence.

This SQLite implementation is a restart-recovery reference journal, not a
distributed authority, consensus store, WORM service, or cryptographic trust
root. Stored provider proofs remain opaque and must be revalidated with the
live authority before they authorize any write.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from dataclasses import asdict
from typing import Any

from kee.fencing_authority import (
    FencingAuthorityError,
    FencingScope,
    LeaseGrant,
    LeaseValidation,
    validate_lease_grant,
    validate_lease_handoff,
    validate_lease_validation,
)


class LeaseEvidenceJournalError(RuntimeError):
    """Evidence could not be durably recorded or safely recovered."""


def _canonical(value: object) -> str:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise LeaseEvidenceJournalError("lease evidence is not canonical JSON") from exc


def _grant_payload(grant: LeaseGrant) -> dict[str, Any]:
    validate_lease_grant(grant)
    return asdict(grant)


def _validation_payload(validation: LeaseValidation, grant: LeaseGrant) -> dict[str, Any]:
    validate_lease_validation(validation, grant)
    return asdict(validation)


def _grant_from_payload(payload: dict[str, Any]) -> LeaseGrant:
    try:
        data = dict(payload)
        data["scope"] = FencingScope(**data["scope"])
        return validate_lease_grant(LeaseGrant(**data))
    except (KeyError, TypeError, ValueError, FencingAuthorityError) as exc:
        raise LeaseEvidenceJournalError("stored lease grant is malformed") from exc


def _validation_from_payload(payload: dict[str, Any], grant: LeaseGrant) -> LeaseValidation:
    try:
        return validate_lease_validation(LeaseValidation(**payload), grant)
    except (TypeError, ValueError, FencingAuthorityError) as exc:
        raise LeaseEvidenceJournalError("stored lease validation is malformed") from exc


class SQLiteLeaseEvidenceJournal:
    """Transactional, hash-chained local journal for complete lease handoffs.

    One immutable event stores the old lease, terminal validation, successor
    lease, and successor-current validation. A stable event ID makes retries
    idempotent and rejects conflicting reuse of a drill ID.
    """

    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection
        self._lock = threading.RLock()
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.connection.executescript("""
            CREATE TABLE IF NOT EXISTS lease_evidence_events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                tenant_ref TEXT NOT NULL,
                stream_ref TEXT NOT NULL,
                fencing_domain TEXT NOT NULL,
                drill_id TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                previous_hash TEXT,
                event_hash TEXT NOT NULL UNIQUE
            );
            CREATE UNIQUE INDEX IF NOT EXISTS lease_evidence_scope_drill
            ON lease_evidence_events(
                tenant_ref, stream_ref, fencing_domain, drill_id
            );
            CREATE TRIGGER IF NOT EXISTS lease_evidence_no_update
            BEFORE UPDATE ON lease_evidence_events
            BEGIN SELECT RAISE(ABORT, 'append-only lease evidence'); END;
            CREATE TRIGGER IF NOT EXISTS lease_evidence_no_delete
            BEFORE DELETE ON lease_evidence_events
            BEGIN SELECT RAISE(ABORT, 'append-only lease evidence'); END;
        """)
        self.connection.commit()

    @staticmethod
    def event_id_for(scope: FencingScope, drill_id: str) -> str:
        return "f7k-lease-handoff:" + hashlib.sha256(
            _canonical({
                "tenant_ref": scope.tenant_ref,
                "stream_ref": scope.stream_ref,
                "fencing_domain": scope.fencing_domain,
                "drill_id": drill_id,
            }).encode("utf-8")
        ).hexdigest()

    def record_handoff(
        self,
        *,
        previous_grant: LeaseGrant,
        previous_validation: LeaseValidation,
        successor_grant: LeaseGrant,
        successor_validation: LeaseValidation,
    ) -> str:
        validate_lease_grant(previous_grant)
        validate_lease_validation(previous_validation, previous_grant)
        validate_lease_grant(successor_grant)
        validate_lease_validation(successor_validation, successor_grant)
        try:
            validate_lease_handoff(previous_grant, previous_validation, successor_grant)
        except FencingAuthorityError as exc:
            raise LeaseEvidenceJournalError("lease handoff evidence is not valid") from exc
        if not successor_validation.is_current:
            raise LeaseEvidenceJournalError("successor lease is not current")

        scope = successor_grant.scope
        drill_id = successor_grant.drill_id
        event_id = self.event_id_for(scope, drill_id)
        payload = {
            "previous_grant": _grant_payload(previous_grant),
            "previous_validation": _validation_payload(previous_validation, previous_grant),
            "successor_grant": _grant_payload(successor_grant),
            "successor_validation": _validation_payload(successor_validation, successor_grant),
        }
        payload_json = _canonical(payload)
        with self._lock:
            try:
                self.connection.execute("BEGIN IMMEDIATE")
                existing = self.connection.execute(
                    "SELECT payload_json FROM lease_evidence_events WHERE event_id = ?",
                    (event_id,),
                ).fetchone()
                if existing is not None:
                    if existing[0] != payload_json:
                        raise LeaseEvidenceJournalError("drill ID already has conflicting lease evidence")
                    self.connection.commit()
                    return event_id
                conflicting = self.connection.execute(
                    """SELECT event_id FROM lease_evidence_events
                       WHERE tenant_ref=? AND stream_ref=? AND fencing_domain=? AND drill_id=?""",
                    (scope.tenant_ref, scope.stream_ref, scope.fencing_domain, drill_id),
                ).fetchone()
                if conflicting is not None:
                    raise LeaseEvidenceJournalError("scope/drill already has a different evidence event")
                previous = self.connection.execute(
                    "SELECT event_hash FROM lease_evidence_events ORDER BY sequence DESC LIMIT 1"
                ).fetchone()
                previous_hash = previous[0] if previous else None
                envelope = {
                    "event_id": event_id,
                    "tenant_ref": scope.tenant_ref,
                    "stream_ref": scope.stream_ref,
                    "fencing_domain": scope.fencing_domain,
                    "drill_id": drill_id,
                    "payload_json": payload_json,
                    "previous_hash": previous_hash,
                }
                event_hash = hashlib.sha256(_canonical(envelope).encode("utf-8")).hexdigest()
                self.connection.execute(
                    """INSERT INTO lease_evidence_events
                       (event_id, tenant_ref, stream_ref, fencing_domain, drill_id,
                        payload_json, previous_hash, event_hash)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (event_id, scope.tenant_ref, scope.stream_ref, scope.fencing_domain,
                     drill_id, payload_json, previous_hash, event_hash),
                )
                self.connection.commit()
                return event_id
            except Exception:
                self.connection.rollback()
                raise

    def load_handoff(
        self, *, scope: FencingScope, drill_id: str
    ) -> tuple[LeaseGrant, LeaseValidation, LeaseGrant, LeaseValidation] | None:
        event_id = self.event_id_for(scope, drill_id)
        if not self.verify_chain():
            raise LeaseEvidenceJournalError("lease evidence hash chain is invalid")
        with self._lock:
            row = self.connection.execute(
                """SELECT tenant_ref, stream_ref, fencing_domain, drill_id, payload_json
                   FROM lease_evidence_events WHERE event_id=?""",
                (event_id,),
            ).fetchone()
        if row is None:
            return None
        if row[:4] != (scope.tenant_ref, scope.stream_ref, scope.fencing_domain, drill_id):
            raise LeaseEvidenceJournalError("stored handoff scope does not match request")
        try:
            payload = json.loads(row[4])
            previous = _grant_from_payload(payload["previous_grant"])
            previous_validation = _validation_from_payload(payload["previous_validation"], previous)
            successor = _grant_from_payload(payload["successor_grant"])
            successor_validation = _validation_from_payload(payload["successor_validation"], successor)
            validate_lease_handoff(previous, previous_validation, successor)
            if successor.scope != scope or successor.drill_id != drill_id:
                raise LeaseEvidenceJournalError("stored successor identity does not match lookup")
            if not successor_validation.is_current:
                raise LeaseEvidenceJournalError("stored successor validation is not current")
            return previous, previous_validation, successor, successor_validation
        except (KeyError, TypeError, json.JSONDecodeError) as exc:
            raise LeaseEvidenceJournalError("stored handoff payload is malformed") from exc

    def verify_chain(self) -> bool:
        with self._lock:
            rows = self.connection.execute(
                """SELECT event_id, tenant_ref, stream_ref, fencing_domain, drill_id,
                          payload_json, previous_hash, event_hash
                   FROM lease_evidence_events ORDER BY sequence"""
            ).fetchall()
        previous_hash = None
        for row in rows:
            event_id, tenant, stream, domain, drill, payload_json, stored_previous, stored_hash = row
            if stored_previous != previous_hash:
                return False
            envelope = {
                "event_id": event_id, "tenant_ref": tenant, "stream_ref": stream,
                "fencing_domain": domain, "drill_id": drill,
                "payload_json": payload_json, "previous_hash": stored_previous,
            }
            expected = hashlib.sha256(_canonical(envelope).encode("utf-8")).hexdigest()
            if expected != stored_hash:
                return False
            previous_hash = stored_hash
        return True

    def event_count(self) -> int:
        with self._lock:
            return int(self.connection.execute(
                "SELECT COUNT(*) FROM lease_evidence_events"
            ).fetchone()[0])


__all__ = ["LeaseEvidenceJournalError", "SQLiteLeaseEvidenceJournal"]
