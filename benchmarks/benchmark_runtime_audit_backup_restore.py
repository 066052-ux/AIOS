#!/usr/bin/env python3
"""Exercise backup/restore verification and tampered-backup rejection.

This probe uses only public production backup_to()/restore_from() APIs. It
creates valid backups, alters one persisted audit field in copied backups,
then verifies restore refuses each corrupt source without changing the target.
It does not simulate interruption during SQLite's online backup operation.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import sqlite3
import tempfile
from typing import Any

from kee.agent_runtime import RuntimeDenied, SQLiteRuntimeAuditStore


TAMPERS = {
    "event_json": "UPDATE kee_runtime_audit SET event_json='{}' WHERE event_id=1",
    "previous_sha256": "UPDATE kee_runtime_audit SET previous_sha256=? WHERE event_id=1",
    "event_sha256": "UPDATE kee_runtime_audit SET event_sha256=? WHERE event_id=1",
    "idempotency_key": "UPDATE kee_runtime_audit SET idempotency_key=? WHERE event_id=1",
    "hash_version": "UPDATE kee_runtime_audit SET hash_version=99 WHERE event_id=1",
}


def _tamper(database: Path, field: str) -> None:
    sql = TAMPERS[field]
    with sqlite3.connect(str(database)) as db:
        if field in {"previous_sha256", "event_sha256"}:
            db.execute(sql, ("f" * 64,))
        elif field == "idempotency_key":
            db.execute(sql, ("tampered-idempotency-key",))
        else:
            db.execute(sql)


def _snapshot(store: SQLiteRuntimeAuditStore) -> dict[str, Any]:
    status = store.verify_chain()
    if status.get("valid") is not True:
        raise RuntimeError(f"expected valid target database: {status}")
    with sqlite3.connect(store.database) as db:
        count = db.execute("SELECT COUNT(*) FROM kee_runtime_audit").fetchone()[0]
    return {"events": count, "head_sha256": status["head_sha256"]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result: dict[str, Any] = {
        "experiment": "kee_runtime_audit_backup_restore_tampering",
        "method": "production backup_to/restore_from APIs; independent copied backups mutated field-by-field",
        "runs": [],
    }
    with tempfile.TemporaryDirectory(prefix="kee-audit-backup-restore-") as directory:
        root = Path(directory)
        source = SQLiteRuntimeAuditStore(root / "source.sqlite")
        source.append({"event": "seed", "sequence": 1}, idempotency_key="source-1")
        source.append({"event": "complete", "sequence": 2}, idempotency_key="source-2")
        source_state = _snapshot(source)
        valid_backup = root / "valid-backup.sqlite"
        backup_result = source.backup_to(valid_backup)

        successful_target = SQLiteRuntimeAuditStore(root / "successful-target.sqlite")
        successful_target.append({"event": "old-target"}, idempotency_key="old-target")
        restore_result = successful_target.restore_from(valid_backup)
        successful_state = _snapshot(successful_target)
        success_passed = (
            restore_result["events"] == source_state["events"]
            and successful_state == source_state
        )
        result["runs"].append({
            "case": "valid_backup_restore",
            "acceptance_passed": success_passed,
            "source": source_state,
            "restored": successful_state,
            "backup": backup_result,
        })

        for field in TAMPERS:
            damaged = root / f"tampered-{field}.sqlite"
            shutil.copy2(valid_backup, damaged)
            _tamper(damaged, field)
            target = SQLiteRuntimeAuditStore(root / f"target-{field}.sqlite")
            target.append({"event": "must-remain"}, idempotency_key=f"target-{field}")
            before = _snapshot(target)
            rejected = False
            error_type = None
            try:
                target.restore_from(damaged)
            except RuntimeDenied as exc:
                rejected = True
                error_type = type(exc).__name__
            after = _snapshot(target)
            passed = rejected and before == after
            result["runs"].append({
                "case": f"reject_tampered_{field}",
                "tamper_field": field,
                "restore_rejected": rejected,
                "error_type": error_type,
                "target_unchanged": before == after,
                "acceptance_passed": passed,
                "target_before": before,
                "target_after": after,
            })

        corrupt_source = root / "corrupt-source.sqlite"
        shutil.copy2(valid_backup, corrupt_source)
        _tamper(corrupt_source, "event_json")
        refused_backup = False
        try:
            SQLiteRuntimeAuditStore(corrupt_source).backup_to(root / "should-not-exist.sqlite")
        except RuntimeDenied:
            refused_backup = True
        result["runs"].append({
            "case": "refuse_backup_from_corrupt_source",
            "acceptance_passed": refused_backup,
            "backup_refused": refused_backup,
        })

    rendered = json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True)
    print(rendered)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\\n", encoding="utf-8")
    return 0 if all(item["acceptance_passed"] for item in result["runs"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
