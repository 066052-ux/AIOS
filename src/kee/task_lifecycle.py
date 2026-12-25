"""Durable, append-only task lifecycle store for KEE (M038)."""
from __future__ import annotations

from hashlib import sha256
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from kee.task_integrity import (
    StrictJSONError, canonical_json, strict_json_loads,
    task_event_genesis_sha256, task_event_v2_sha256, task_payload_sha256,
)

ALGORITHM_VERSION = "0.38.0"
_STATES = {"proposed", "approved", "running", "completed", "failed", "interrupted", "rejected"}
_TRANSITIONS = {
    "proposed": {"approved", "rejected"},
    "approved": {"running", "rejected"},
    "running": {"completed", "failed", "interrupted"},
    "interrupted": {"approved", "failed"},
    "failed": set(),
    "completed": set(),
    "rejected": set(),
}


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False)


def _digest(value: Any) -> str:
    return sha256(_canonical(value).encode("utf-8")).hexdigest()

def _strict_event_payload(payload_json: str) -> dict[str, Any]:
    payload = strict_json_loads(payload_json)
    if not isinstance(payload, dict):
        raise StrictJSONError("event payload must be a JSON object")
    return payload


class TaskLifecycleStore:
    """SQLite task state with append-only events and compare-and-set transitions.

    This store tracks lifecycle metadata only. It does not execute handlers,
    grant permissions, resume external side effects, or infer task success.
    """

    def __init__(self, database: str | Path):
        self.database = str(database)
        if self.database != ":memory:":
            Path(self.database).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("PRAGMA busy_timeout = 30000")
        if self.database != ":memory:":
            db.execute("PRAGMA journal_mode = WAL")
            db.execute("PRAGMA synchronous = FULL")
        return db

    def _initialize(self) -> None:
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS kee_tasks (
                task_id TEXT PRIMARY KEY,
                task_json TEXT NOT NULL,
                task_sha256 TEXT NOT NULL,
                state TEXT NOT NULL,
                version INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS kee_task_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id TEXT NOT NULL REFERENCES kee_tasks(task_id),
                from_state TEXT,
                to_state TEXT NOT NULL,
                event_type TEXT NOT NULL,
                actor TEXT NOT NULL,
                occurred_at TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                event_sha256 TEXT NOT NULL UNIQUE)""")
            self._apply_m051_schema_migrations(db)
            db.commit()

    @staticmethod
    def _apply_m051_schema_migrations(db: sqlite3.Connection) -> None:
        """Apply additive, ordered M051 schema migrations without rewriting history."""
        db.execute("""CREATE TABLE IF NOT EXISTS kee_schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            checksum TEXT NOT NULL,
            applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )""")
        migration = {
            "version": 1,
            "name": "m051_event_digest_version_and_linkage_columns",
            "checksum": "sha256:kee-m051-v1-additive-event-columns-2026-12-25",
        }
        applied = db.execute(
            "SELECT name, checksum FROM kee_schema_migrations WHERE version=?",
            (migration["version"],),
        ).fetchone()
        if applied is not None:
            if applied["name"] != migration["name"] or applied["checksum"] != migration["checksum"]:
                raise RuntimeError("M051 schema migration ledger checksum mismatch")
        else:
            columns = {row["name"] for row in db.execute("PRAGMA table_info(kee_task_events)")}
            additions = (
                ("digest_version", "INTEGER NOT NULL DEFAULT 1"),
                ("task_sequence", "INTEGER"),
                ("previous_event_sha256", "TEXT"),
            )
            for column, declaration in additions:
                if column not in columns:
                    db.execute(f"ALTER TABLE kee_task_events ADD COLUMN {column} {declaration}")

            # Legacy rows stay explicitly v1; no historical sequence or predecessor is fabricated.
            db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS
                idx_kee_task_events_v2_task_sequence
                ON kee_task_events(task_id, task_sequence)
                WHERE digest_version = 2""")
            db.execute(
                "INSERT INTO kee_schema_migrations(version, name, checksum) VALUES (?, ?, ?)",
                (migration["version"], migration["name"], migration["checksum"]),
            )

        # Migration 2 distinguishes new domain-separated task fingerprints from
        # preserved M038 fingerprints. Existing rows remain explicitly legacy.
        migration2 = {
            "version": 2,
            "name": "m051_task_fingerprint_version_and_legacy_digest",
            "checksum": "sha256:kee-m051-v2-task-fingerprint-version-2026-12-25",
        }
        applied2 = db.execute(
            "SELECT name, checksum FROM kee_schema_migrations WHERE version=2"
        ).fetchone()
        if applied2 is not None:
            if applied2["name"] != migration2["name"] or applied2["checksum"] != migration2["checksum"]:
                raise RuntimeError("M051 schema migration v2 ledger checksum mismatch")
            return
        task_columns = {row["name"] for row in db.execute("PRAGMA table_info(kee_tasks)")}
        if "task_digest_version" not in task_columns:
            db.execute("ALTER TABLE kee_tasks ADD COLUMN task_digest_version INTEGER NOT NULL DEFAULT 1")
        if "legacy_task_sha256" not in task_columns:
            db.execute("ALTER TABLE kee_tasks ADD COLUMN legacy_task_sha256 TEXT")
        db.execute(
            "UPDATE kee_tasks SET legacy_task_sha256=task_sha256 WHERE task_digest_version=1 AND legacy_task_sha256 IS NULL"
        )
        db.execute(
            "INSERT INTO kee_schema_migrations(version, name, checksum) VALUES (?, ?, ?)",
            (migration2["version"], migration2["name"], migration2["checksum"]),
        )

    def submit_task(self, task: dict[str, Any], *, actor: str, occurred_at: str) -> dict[str, Any]:
        if not isinstance(task, dict) or not isinstance(task.get("task_id"), str) or not task["task_id"].strip():
            raise ValueError("task requires a non-empty task_id")
        if task.get("status") != "proposed" or task.get("execution") != "not_executed":
            raise ValueError("only proposed, not_executed tasks can be submitted")
        if not isinstance(actor, str) or not actor.strip() or not isinstance(occurred_at, str) or not occurred_at.strip():
            raise ValueError("actor and occurred_at are required")
        try:
            encoded = canonical_json(task).decode("utf-8")
            fingerprint = task_payload_sha256(task)
        except (StrictJSONError, UnicodeError) as exc:
            raise ValueError("task payload is not valid strict canonical JSON") from exc
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute("SELECT task_sha256, state, version FROM kee_tasks WHERE task_id=?",
                                  (task["task_id"],)).fetchone()
            if existing:
                if existing["task_sha256"] != fingerprint:
                    raise ValueError("task_id already exists with a different fingerprint")
                db.commit()
                return {"task_id": task["task_id"], "state": existing["state"],
                        "version": existing["version"], "task_sha256": fingerprint,
                        "status": "already_exists"}
            db.execute("""INSERT INTO kee_tasks
                (task_id, task_json, task_sha256, state, version, created_at, updated_at,
                 task_digest_version, legacy_task_sha256)
                VALUES (?, ?, ?, 'proposed', 1, ?, ?, 2, NULL)""",
                (task["task_id"], encoded, fingerprint, occurred_at, occurred_at))
            payload = {"task_sha256": fingerprint, "task_digest_version": 2}
            self._append_v2_event(db, task["task_id"], None, "proposed", "submitted",
                                  actor, occurred_at, payload)
            db.commit()
        return {"task_id": task["task_id"], "state": "proposed", "version": 1,
                "task_sha256": fingerprint, "status": "created"}

    @staticmethod
    def _append_event(db: sqlite3.Connection, task_id: str, from_state: str | None,
                      to_state: str, event_type: str, actor: str, occurred_at: str,
                      payload: dict[str, Any]) -> None:
        event = {"task_id": task_id, "from_state": from_state, "to_state": to_state,
                 "event_type": event_type, "actor": actor, "occurred_at": occurred_at,
                 "payload": payload}
        db.execute("""INSERT INTO kee_task_events
            (task_id, from_state, to_state, event_type, actor, occurred_at, payload_json, event_sha256)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (task_id, from_state, to_state, event_type, actor, occurred_at,
             _canonical(payload), _digest(event)))

    @staticmethod
    def _append_v2_event(db: sqlite3.Connection, task_id: str, from_state: str | None,
                         to_state: str, event_type: str, actor: str, occurred_at: str,
                         payload: dict[str, Any]) -> None:
        previous = db.execute(
            "SELECT task_sequence, event_sha256 FROM kee_task_events "
            "WHERE task_id=? AND digest_version=2 ORDER BY task_sequence DESC LIMIT 1",
            (task_id,),
        ).fetchone()
        if previous is None:
            sequence = 1
            previous_digest = task_event_genesis_sha256(task_id)
        else:
            sequence = previous["task_sequence"] + 1
            previous_digest = previous["event_sha256"]
        event = {
            "digest_version": 2,
            "task_id": task_id,
            "task_sequence": sequence,
            "previous_event_sha256": previous_digest,
            "from_state": from_state,
            "to_state": to_state,
            "event_type": event_type,
            "actor": actor,
            "occurred_at": occurred_at,
            "payload": payload,
        }
        digest = task_event_v2_sha256(event)
        db.execute("""INSERT INTO kee_task_events
            (task_id, from_state, to_state, event_type, actor, occurred_at,
             payload_json, event_sha256, digest_version, task_sequence, previous_event_sha256)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 2, ?, ?)""",
            (task_id, from_state, to_state, event_type, actor, occurred_at,
             canonical_json(payload).decode("utf-8"), digest, sequence, previous_digest))

    def transition_task(self, task_id: str, *, expected_state: str, new_state: str,
                        actor: str, occurred_at: str, payload: dict[str, Any] | None = None,
                        expected_version: int | None = None) -> dict[str, Any]:
        if expected_state not in _STATES or new_state not in _STATES:
            raise ValueError("unknown task state")
        if new_state not in _TRANSITIONS[expected_state]:
            raise ValueError(f"invalid task transition: {expected_state} -> {new_state}")
        if not isinstance(actor, str) or not actor.strip() or not isinstance(occurred_at, str) or not occurred_at.strip():
            raise ValueError("actor and occurred_at are required")
        if payload is not None and not isinstance(payload, dict):
            raise ValueError("payload must be an object")
        payload = payload or {}
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT state, version, task_digest_version FROM kee_tasks WHERE task_id=?", (task_id,)).fetchone()
            if row is None:
                raise KeyError(task_id)
            if row["state"] != expected_state:
                raise ValueError(f"stale task state: expected {expected_state}, found {row['state']}")
            if expected_version is not None and row["version"] != expected_version:
                raise ValueError("stale task version")
            version = row["version"] + 1
            db.execute("UPDATE kee_tasks SET state=?, version=?, updated_at=? WHERE task_id=?",
                       (new_state, version, occurred_at, task_id))
            if row["task_digest_version"] == 2:
                self._append_v2_event(db, task_id, expected_state, new_state, new_state,
                                      actor, occurred_at, payload)
            else:
                self._append_event(db, task_id, expected_state, new_state, new_state,
                                   actor, occurred_at, payload)
            db.commit()
        return {"task_id": task_id, "state": new_state, "version": version}

    def get_task(self, task_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as db:
            row = db.execute("SELECT * FROM kee_tasks WHERE task_id=?", (task_id,)).fetchone()
            events = db.execute("SELECT * FROM kee_task_events WHERE task_id=? ORDER BY event_id",
                                (task_id,)).fetchall()
        if row is None:
            return None
        task = strict_json_loads(row["task_json"])
        return {"task_id": row["task_id"], "task": task, "task_sha256": row["task_sha256"],
                "state": row["state"], "version": row["version"],
                "task_digest_version": row["task_digest_version"],
                "legacy_task_sha256": row["legacy_task_sha256"],
                "created_at": row["created_at"], "updated_at": row["updated_at"],
                "events": [{"event_id": e["event_id"], "from_state": e["from_state"],
                            "to_state": e["to_state"], "event_type": e["event_type"],
                            "actor": e["actor"], "occurred_at": e["occurred_at"],
                            "payload": _strict_event_payload(e["payload_json"]),
                            "payload_json": e["payload_json"],
                            "event_sha256": e["event_sha256"],
                            "digest_version": e["digest_version"],
                            "task_sequence": e["task_sequence"],
                            "previous_event_sha256": e["previous_event_sha256"]} for e in events]}

    def list_tasks(self, *, states: tuple[str, ...] = ()) -> list[dict[str, Any]]:
        if any(state not in _STATES for state in states):
            raise ValueError("unknown task state filter")
        with closing(self._connect()) as db:
            if states:
                placeholders = ",".join("?" for _ in states)
                rows = db.execute(f"SELECT task_id FROM kee_tasks WHERE state IN ({placeholders}) ORDER BY created_at, task_id",
                                  states).fetchall()
            else:
                rows = db.execute("SELECT task_id FROM kee_tasks ORDER BY created_at, task_id").fetchall()
        return [item for row in rows if (item := self.get_task(row["task_id"])) is not None]

    def recover_interrupted(self, *, actor: str, occurred_at: str) -> dict[str, Any]:
        """Mark stale running tasks interrupted; never rerun them automatically."""
        running = self.list_tasks(states=("running",))
        recovered = []
        for item in running:
            recovered.append(self.transition_task(
                item["task_id"], expected_state="running", new_state="interrupted",
                expected_version=item["version"], actor=actor, occurred_at=occurred_at,
                payload={"reason": "process_recovery_requires_manual_review"},
            ))
        return {"status": "recovery_scan_completed", "interrupted_count": len(recovered),
                "tasks": recovered, "execution_resumed": False}

    def migrate_legacy_task_to_v2(self, task_id: str, *, actor: str, occurred_at: str) -> dict[str, Any]:
        """Atomically bind a verified M038 transcript to a V2 migration boundary."""
        from kee.task_integrity import task_legacy_transcript_sha256
        if not isinstance(actor, str) or not actor.strip() or not isinstance(occurred_at, str) or not occurred_at.strip():
            raise ValueError("actor and occurred_at are required")
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                task_row = db.execute("SELECT * FROM kee_tasks WHERE task_id=?", (task_id,)).fetchone()
                if task_row is None:
                    raise KeyError(task_id)
                rows = db.execute("SELECT * FROM kee_task_events WHERE task_id=? ORDER BY event_id", (task_id,)).fetchall()
                if task_row["task_digest_version"] == 2:
                    db.rollback()
                    verified = self.verify_event_chain(task_id)
                    if verified.get("status") == "migrated_chain_valid":
                        return {"task_id": task_id, "status": "already_migrated", "task_sha256": verified["task_sha256"]}
                    raise ValueError("task is V2 but is not a verified legacy migration")
                if task_row["task_digest_version"] != 1 or not rows:
                    raise ValueError("task is not an eligible legacy V1 task")
                task = strict_json_loads(task_row["task_json"])
                if not isinstance(task, dict) or task.get("task_id") != task_id:
                    raise ValueError("legacy task payload schema mismatch")
                legacy_fp = _digest(task)
                if legacy_fp != task_row["task_sha256"] or legacy_fp != task_row["legacy_task_sha256"]:
                    raise ValueError("legacy task fingerprint mismatch")
                previous_state, submitted, transcript_rows = None, 0, []
                for index, row in enumerate(rows):
                    event = dict(row)
                    if event["digest_version"] != 1 or event["task_sequence"] is not None or event["previous_event_sha256"] is not None:
                        raise ValueError("legacy event has unsupported digest metadata")
                    payload = strict_json_loads(event["payload_json"])
                    if not isinstance(payload, dict):
                        raise ValueError("legacy event payload must be an object")
                    raw = {"task_id": task_id, "from_state": event["from_state"], "to_state": event["to_state"],
                           "event_type": event["event_type"], "actor": event["actor"], "occurred_at": event["occurred_at"], "payload": payload}
                    if _digest(raw) != event["event_sha256"] or event["from_state"] != previous_state:
                        raise ValueError("legacy event digest or state sequence mismatch")
                    if index == 0:
                        if event["from_state"] is not None or event["to_state"] != "proposed" or event["event_type"] != "submitted" or payload.get("task_sha256") != legacy_fp:
                            raise ValueError("legacy submission binding mismatch")
                        submitted += 1
                    elif event["to_state"] not in _TRANSITIONS.get(event["from_state"], set()) or event["event_type"] != event["to_state"]:
                        raise ValueError("invalid legacy state transition")
                    previous_state = event["to_state"]
                    transcript_rows.append(event)
                legacy_version = task_row["version"]
                if submitted != 1 or previous_state != task_row["state"] or len(rows) != legacy_version:
                    raise ValueError("legacy task state/version does not match transcript")
                commitment = task_legacy_transcript_sha256(task_id, legacy_fp, transcript_rows)
                new_fp = task_payload_sha256(task)
                payload = {"migration_format_version": 1, "task_sha256": new_fp, "task_digest_version": 2,
                           "legacy_task_sha256": legacy_fp, "legacy_event_count": len(rows),
                           "legacy_transcript_sha256": commitment, "legacy_state": task_row["state"],
                           "legacy_version": legacy_version}
                db.execute("UPDATE kee_tasks SET task_sha256=?, task_digest_version=2, legacy_task_sha256=? WHERE task_id=?",
                           (new_fp, legacy_fp, task_id))
                self._append_v2_event(db, task_id, task_row["state"], task_row["state"], "migration_boundary", actor, occurred_at, payload)
                db.commit()
                return {"task_id": task_id, "status": "migrated", "legacy_event_count": len(rows),
                        "legacy_version": legacy_version, "task_sha256": new_fp, "legacy_transcript_sha256": commitment}
            except Exception:
                if db.in_transaction:
                    db.rollback()
                raise
    def _verify_migrated_event_chain(self, item: dict[str, Any]) -> dict[str, Any]:
        """Verify preserved V1 history, its transcript commitment, and the V2 suffix."""
        from kee.task_integrity import task_legacy_transcript_sha256
        try:
            task_id, task = item["task_id"], item["task"]
            if not isinstance(task, dict) or task.get("task_id") != task_id:
                raise ValueError("task schema mismatch")
            current_fp = task_payload_sha256(task)
            if current_fp != item["task_sha256"] or item["task_digest_version"] != 2:
                raise ValueError("task fingerprint mismatch")
            versions = [event["digest_version"] for event in item["events"]]
            split = versions.index(2)
            legacy, v2 = item["events"][:split], item["events"][split:]
            if not legacy or not v2 or any(v != 1 for v in versions[:split]) or any(v != 2 for v in versions[split:]):
                raise ValueError("invalid legacy/V2 event ordering")
            previous_state = None
            for index, event in enumerate(legacy):
                if event["task_sequence"] is not None or event["previous_event_sha256"] is not None:
                    raise ValueError("legacy event has V2 linkage")
                payload = strict_json_loads(event["payload_json"])
                if not isinstance(payload, dict):
                    raise ValueError("legacy event payload must be an object")
                raw = {"task_id": task_id, "from_state": event["from_state"], "to_state": event["to_state"],
                       "event_type": event["event_type"], "actor": event["actor"], "occurred_at": event["occurred_at"], "payload": payload}
                if _digest(raw) != event["event_sha256"] or event["from_state"] != previous_state:
                    raise ValueError("legacy event digest/state mismatch")
                if index == 0:
                    if event["from_state"] is not None or event["to_state"] != "proposed" or event["event_type"] != "submitted" or payload.get("task_sha256") != item["legacy_task_sha256"]:
                        raise ValueError("legacy submission binding mismatch")
                elif event["to_state"] not in _TRANSITIONS.get(event["from_state"], set()) or event["event_type"] != event["to_state"]:
                    raise ValueError("invalid legacy transition")
                previous_state = event["to_state"]
            legacy_version = len(legacy)
            if not legacy or _digest(task) != item["legacy_task_sha256"] or legacy_version > item["version"]:
                raise ValueError("legacy fingerprint/version mismatch")
            legacy_rows = [{"event_id": e["event_id"], "task_id": task_id, "from_state": e["from_state"],
                "to_state": e["to_state"], "event_type": e["event_type"], "actor": e["actor"],
                "occurred_at": e["occurred_at"], "payload_json": e["payload_json"], "event_sha256": e["event_sha256"]} for e in legacy]
            commitment = task_legacy_transcript_sha256(task_id, item["legacy_task_sha256"], legacy_rows)
            previous_digest = task_event_genesis_sha256(task_id)
            boundary = v2[0]
            if boundary["task_sequence"] != 1 or boundary["previous_event_sha256"] != previous_digest:
                raise ValueError("migration boundary genesis mismatch")
            if boundary["event_type"] != "migration_boundary" or boundary["from_state"] != previous_state or boundary["to_state"] != previous_state:
                raise ValueError("invalid migration boundary state")
            expected_payload = {"migration_format_version": 1, "task_sha256": current_fp, "task_digest_version": 2,
                "legacy_task_sha256": item["legacy_task_sha256"], "legacy_event_count": len(legacy),
                "legacy_transcript_sha256": commitment, "legacy_state": previous_state, "legacy_version": legacy_version}
            if boundary["payload"] != expected_payload:
                raise ValueError("migration boundary commitment mismatch")
            expected_state = previous_state
            for index, event in enumerate(v2):
                if event["task_sequence"] != index + 1 or event["previous_event_sha256"] != previous_digest:
                    raise ValueError("V2 sequence/predecessor mismatch")
                if event["from_state"] != expected_state:
                    raise ValueError("V2 state continuity mismatch")
                if index and (event["to_state"] not in _TRANSITIONS.get(event["from_state"], set()) or event["event_type"] != event["to_state"]):
                    raise ValueError("invalid V2 state transition")
                raw = {"digest_version": 2, "task_id": task_id, "task_sequence": event["task_sequence"],
                    "previous_event_sha256": event["previous_event_sha256"], "from_state": event["from_state"],
                    "to_state": event["to_state"], "event_type": event["event_type"], "actor": event["actor"],
                    "occurred_at": event["occurred_at"], "payload": event["payload"]}
                if task_event_v2_sha256(raw) != event["event_sha256"]:
                    raise ValueError("V2 event digest mismatch")
                previous_digest, expected_state = event["event_sha256"], event["to_state"]
            if expected_state != item["state"] or len(item["events"]) != item["version"] + 1 or len(v2) != item["version"] - legacy_version + 1:
                raise ValueError("migrated task state/version mismatch")
            return {"status": "migrated_chain_valid", "event_count": len(item["events"]),
                    "legacy_event_count": len(legacy), "v2_event_count": len(v2), "task_sha256": current_fp,
                    "legacy_transcript_sha256": commitment, "digest_version": 2}
        except (StrictJSONError, TypeError, ValueError, KeyError, UnicodeError, RecursionError):
            return {"status": "integrity_failure", "reason": "migrated_transcript_verification_failed"}
    def verify_event_chain(self, task_id: str) -> dict[str, Any]:
        try:
            item = self.get_task(task_id)
        except (StrictJSONError, TypeError, ValueError, UnicodeError, RecursionError):
            return {"status": "integrity_failure", "reason": "stored_json_invalid"}
        if item is None:
            raise KeyError(task_id)
        if any(event["digest_version"] == 2 for event in item["events"]):
            if item["events"][0]["digest_version"] == 1:
                return self._verify_migrated_event_chain(item)
            try:
                stored_task = strict_json_loads(canonical_json(item["task"]))
                actual_fingerprint = task_payload_sha256(stored_task)
            except (StrictJSONError, TypeError, ValueError):
                return {"status": "integrity_failure", "reason": "task_payload_invalid"}
            if actual_fingerprint != item["task_sha256"] or item["task_digest_version"] != 2:
                return {"status": "integrity_failure", "reason": "task_fingerprint_mismatch"}
            previous_state = None
            previous_digest = task_event_genesis_sha256(task_id)
            expected_sequence = 1
            for event in item["events"]:
                if event["digest_version"] != 2:
                    return {"status": "integrity_failure", "event_id": event["event_id"],
                            "reason": "legacy_v2_interleaving"}
                if event["task_sequence"] != expected_sequence:
                    return {"status": "integrity_failure", "event_id": event["event_id"],
                            "reason": "task_sequence_gap_or_duplicate"}
                if event["previous_event_sha256"] != previous_digest:
                    return {"status": "integrity_failure", "event_id": event["event_id"],
                            "reason": "previous_digest_mismatch"}
                if event["from_state"] != previous_state:
                    return {"status": "integrity_failure", "event_id": event["event_id"],
                            "reason": "event_state_sequence_mismatch"}
                if expected_sequence == 1:
                    if event["to_state"] != "proposed":
                        return {"status": "integrity_failure", "event_id": event["event_id"],
                                "reason": "invalid_submission_state"}
                elif (
                    event["to_state"] not in _TRANSITIONS.get(event["from_state"], set())
                    or event["event_type"] != event["to_state"]
                ):
                    return {"status": "integrity_failure", "event_id": event["event_id"],
                            "reason": "invalid_state_transition"}
                raw = {
                    "digest_version": 2, "task_id": task_id,
                    "task_sequence": event["task_sequence"],
                    "previous_event_sha256": event["previous_event_sha256"],
                    "from_state": event["from_state"], "to_state": event["to_state"],
                    "event_type": event["event_type"], "actor": event["actor"],
                    "occurred_at": event["occurred_at"], "payload": event["payload"],
                }
                if task_event_v2_sha256(raw) != event["event_sha256"]:
                    return {"status": "integrity_failure", "event_id": event["event_id"],
                            "reason": "event_fingerprint_mismatch"}
                if expected_sequence == 1 and (
                    event["event_type"] != "submitted"
                    or event["payload"].get("task_sha256") != actual_fingerprint
                    or event["payload"].get("task_digest_version") != 2
                ):
                    return {"status": "integrity_failure", "event_id": event["event_id"],
                            "reason": "submission_fingerprint_binding_mismatch"}
                previous_state = event["to_state"]
                previous_digest = event["event_sha256"]
                expected_sequence += 1
            if previous_state != item["state"] or len(item["events"]) != item["version"]:
                return {"status": "integrity_failure", "reason": "current_state_or_version_mismatch"}
            return {"status": "chain_valid", "event_count": len(item["events"]),
                    "task_sha256": item["task_sha256"], "digest_version": 2}
        if item["task_digest_version"] != 1 or any(
            event["digest_version"] != 1
            or event["task_sequence"] is not None
            or event["previous_event_sha256"] is not None
            for event in item["events"]
        ):
            return {"status": "integrity_failure", "reason": "unsupported_or_mixed_digest_versions"}

        # Strictly validate the original M038 fingerprint format. This is
        # intentionally _digest(task), not the new domain-separated V2 hash.
        try:
            task = item["task"]
            if not isinstance(task, dict) or task.get("task_id") != task_id:
                return {"status": "integrity_failure", "reason": "legacy_task_schema_mismatch"}
            legacy_fingerprint = _digest(task)
        except (TypeError, ValueError, UnicodeError, RecursionError):
            return {"status": "integrity_failure", "reason": "legacy_task_payload_invalid"}
        if (
            legacy_fingerprint != item["task_sha256"]
            or legacy_fingerprint != item["legacy_task_sha256"]
        ):
            return {"status": "integrity_failure", "reason": "legacy_task_fingerprint_mismatch"}

        previous_state = None
        submitted_count = 0
        for index, event in enumerate(item["events"]):
            if event["from_state"] != previous_state:
                return {"status": "integrity_failure", "event_id": event["event_id"],
                        "reason": "event_state_sequence_mismatch"}
            raw = {"task_id": task_id, "from_state": event["from_state"],
                   "to_state": event["to_state"], "event_type": event["event_type"],
                   "actor": event["actor"], "occurred_at": event["occurred_at"],
                   "payload": event["payload"]}
            if _digest(raw) != event["event_sha256"]:
                return {"status": "integrity_failure", "event_id": event["event_id"],
                        "reason": "event_fingerprint_mismatch"}
            if index == 0:
                if (
                    event["from_state"] is not None
                    or event["to_state"] != "proposed"
                    or event["event_type"] != "submitted"
                    or event["payload"].get("task_sha256") != legacy_fingerprint
                ):
                    return {"status": "integrity_failure", "event_id": event["event_id"],
                            "reason": "legacy_submission_binding_mismatch"}
                submitted_count += 1
            else:
                if (
                    event["to_state"] not in _TRANSITIONS.get(event["from_state"], set())
                    or event["event_type"] != event["to_state"]
                ):
                    return {"status": "integrity_failure", "event_id": event["event_id"],
                            "reason": "invalid_state_transition"}
            previous_state = event["to_state"]

        if (
            submitted_count != 1
            or not item["events"]
            or previous_state != item["state"]
            or len(item["events"]) != item["version"]
        ):
            return {"status": "integrity_failure", "reason": "legacy_current_state_or_version_mismatch"}
        return {"status": "legacy_verified", "event_count": len(item["events"]),
                "task_sha256": item["task_sha256"], "digest_version": 1}
