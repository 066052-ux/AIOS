"""SQLite durable storage for KEE inference runs and immutable snapshots (M027)."""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from .inference_ledger import InferenceLedger, _canonical, _hash

SCHEMA_VERSION = 1


class SQLiteKnowledgeStore:
    """Transactional local store; database file ownership and backups belong to the host."""

    def __init__(self, database: str | Path):
        self.database = str(database)
        if self.database != ":memory:":
            Path(self.database).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 30000")
        if self.database != ":memory:":
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("PRAGMA synchronous = FULL")
        return connection

    def _initialize(self) -> None:
        """Apply ordered, transactional schema migrations without replacing user data."""
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS kee_schema_migrations (
                version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)""")
            migrations = {
                1: self._migration_1,
            }
            current = db.execute("SELECT COALESCE(MAX(version), 0) FROM kee_schema_migrations").fetchone()[0]
            if current > SCHEMA_VERSION:
                raise RuntimeError(f"Database schema {current} is newer than supported {SCHEMA_VERSION}")
            for version in range(current + 1, SCHEMA_VERSION + 1):
                migrations[version](db)
                db.execute(
                    "INSERT INTO kee_schema_migrations(version, applied_at) VALUES (?, datetime('now'))",
                    (version,),
                )
            db.commit()

    @staticmethod
    def _migration_1(db: sqlite3.Connection) -> None:
        db.execute("""CREATE TABLE IF NOT EXISTS kee_inference_runs (
            sequence INTEGER PRIMARY KEY,
            run_id TEXT NOT NULL UNIQUE,
            entry_json TEXT NOT NULL,
            entry_sha256 TEXT NOT NULL UNIQUE,
            previous_entry_sha256 TEXT NOT NULL,
            recorded_at TEXT NOT NULL)""")
        db.execute("""CREATE TABLE IF NOT EXISTS kee_snapshots (
            snapshot_id TEXT PRIMARY KEY,
            snapshot_type TEXT NOT NULL CHECK(snapshot_type IN ('knowledge','evidence')),
            content_json TEXT NOT NULL,
            content_sha256 TEXT NOT NULL,
            recorded_at TEXT NOT NULL)""")
    def append_run(self, **run: Any) -> dict[str, Any]:
        """Append one run under a write lock; duplicate IDs and invalid chain state fail closed."""
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            rows = db.execute("SELECT entry_json FROM kee_inference_runs ORDER BY sequence").fetchall()
            entries = [json.loads(row["entry_json"]) for row in rows]
            ledger = InferenceLedger(entries=entries)
            entry = ledger.append_run(**run)
            db.execute(
                """INSERT INTO kee_inference_runs
                (sequence, run_id, entry_json, entry_sha256, previous_entry_sha256, recorded_at)
                VALUES (?, ?, ?, ?, ?, ?)""",
                (entry["sequence"], entry["run_id"], _canonical(entry), entry["entry_sha256"],
                 entry["previous_entry_sha256"], entry["recorded_at"]))
            db.commit()
            return entry

    def list_runs(self) -> list[dict[str, Any]]:
        with closing(self._connect()) as db:
            rows = db.execute("SELECT entry_json FROM kee_inference_runs ORDER BY sequence").fetchall()
        return [json.loads(row["entry_json"]) for row in rows]

    def verify_runs(self) -> dict[str, Any]:
        try:
            return InferenceLedger(entries=self.list_runs()).verify_chain()
        except (ValueError, TypeError, KeyError) as exc:
            return {"status": "integrity_failure", "reason": str(exc)}

    def save_snapshot(self, *, snapshot_id: str, snapshot_type: str,
                      content: dict[str, Any], recorded_at: str) -> dict[str, Any]:
        if not isinstance(snapshot_id, str) or not snapshot_id.strip():
            raise ValueError("snapshot_id must be a non-empty string")
        if snapshot_type not in {"knowledge", "evidence"}:
            raise ValueError("snapshot_type must be knowledge or evidence")
        if not isinstance(content, dict):
            raise ValueError("snapshot content must be an object")
        if not isinstance(recorded_at, str) or not recorded_at.strip():
            raise ValueError("recorded_at must be a non-empty string")
        encoded = _canonical(content)
        digest = _hash(content)
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "INSERT INTO kee_snapshots(snapshot_id, snapshot_type, content_json, content_sha256, recorded_at) VALUES (?, ?, ?, ?, ?)",
                (snapshot_id, snapshot_type, encoded, digest, recorded_at))
            db.commit()
        return {"snapshot_id": snapshot_id, "snapshot_type": snapshot_type, "content_sha256": digest,
                "recorded_at": recorded_at}

    def get_snapshot(self, snapshot_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as db:
            row = db.execute("SELECT * FROM kee_snapshots WHERE snapshot_id = ?", (snapshot_id,)).fetchone()
        if row is None:
            return None
        content = json.loads(row["content_json"])
        return {"snapshot_id": row["snapshot_id"], "snapshot_type": row["snapshot_type"],
                "content": content, "content_sha256": row["content_sha256"],
                "integrity_valid": _hash(content) == row["content_sha256"],
                "recorded_at": row["recorded_at"]}

    def counts(self) -> dict[str, int]:
        with closing(self._connect()) as db:
            runs = db.execute("SELECT COUNT(*) FROM kee_inference_runs").fetchone()[0]
            snapshots = db.execute("SELECT COUNT(*) FROM kee_snapshots").fetchone()[0]
        return {"inference_runs": runs, "snapshots": snapshots}

    def integrity_check(self) -> dict[str, Any]:
        """Run SQLite structural checks and verify stored inference/snapshot hashes."""
        with closing(self._connect()) as db:
            rows = db.execute("PRAGMA integrity_check").fetchall()
            sqlite_status = "ok" if len(rows) == 1 and rows[0][0] == "ok" else "integrity_failure"
            snapshots = db.execute(
                "SELECT snapshot_id, content_json, content_sha256 FROM kee_snapshots"
            ).fetchall()
        invalid_snapshots = []
        for row in snapshots:
            try:
                content = json.loads(row["content_json"])
                if _hash(content) != row["content_sha256"]:
                    invalid_snapshots.append(row["snapshot_id"])
            except (ValueError, TypeError):
                invalid_snapshots.append(row["snapshot_id"])
        runs_status = self.verify_runs()["status"]
        status = "ok" if sqlite_status == "ok" and runs_status == "chain_valid" and not invalid_snapshots else "integrity_failure"
        return {
            "status": status,
            "sqlite": sqlite_status,
            "inference_runs": runs_status,
            "invalid_snapshots": invalid_snapshots,
        }

    def backup_to(self, destination: str | Path) -> dict[str, Any]:
        """Create a consistent SQLite backup using the online backup API."""
        target = Path(destination).expanduser()
        target.parent.mkdir(parents=True, exist_ok=True)
        if self.database != ":memory:" and Path(self.database).expanduser().resolve() == target.resolve():
            raise ValueError("backup destination must differ from the source database")
        with closing(self._connect()) as source, closing(sqlite3.connect(str(target))) as backup:
            source.backup(backup)
            check = backup.execute("PRAGMA integrity_check").fetchone()[0]
            if check != "ok":
                raise RuntimeError(f"backup integrity check failed: {check}")
        return {"status": "backup_created", "path": str(target), "integrity": "ok"}

    def restore_from(self, source: str | Path) -> dict[str, Any]:
        """Restore this store from a verified SQLite backup; no automatic merge occurs."""
        source_path = Path(source).expanduser()
        if not source_path.is_file():
            raise FileNotFoundError(source_path)
        if self.database != ":memory:" and source_path.resolve() == Path(self.database).expanduser().resolve():
            raise ValueError("restore source must differ from the target database")
        with closing(sqlite3.connect(str(source_path))) as backup:
            check = backup.execute("PRAGMA integrity_check").fetchone()[0]
            if check != "ok":
                raise RuntimeError(f"restore source integrity check failed: {check}")
            with closing(self._connect()) as target:
                backup.backup(target)
        result = self.integrity_check()
        if result["status"] != "ok":
            raise RuntimeError(f"restored database failed KEE integrity checks: {result}")
        return {"status": "restore_completed", "integrity": result}

    def close(self) -> None:
        """No persistent connection is held; provided for context-manager symmetry."""
        return None

    def __enter__(self) -> "SQLiteKnowledgeStore":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
