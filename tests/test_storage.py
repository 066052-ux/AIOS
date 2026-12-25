import sqlite3

import pytest

from kee.storage import SQLiteKnowledgeStore


def run(run_id, answer):
    return {
        "run_id": run_id,
        "query": "test query",
        "input_snapshot": {"q": "test query"},
        "output_snapshot": {"answer": answer},
        "algorithm_versions": {"kee": "0.27.0"},
        "recorded_at": "2026-12-25T00:00:00Z",
    }


def test_persists_runs_across_store_instances(tmp_path):
    path = tmp_path / "kee.db"
    first = SQLiteKnowledgeStore(path)
    a = first.append_run(**run("r1", 1))
    first.append_run(**run("r2", 2))
    second = SQLiteKnowledgeStore(path)
    assert [x["run_id"] for x in second.list_runs()] == ["r1", "r2"]
    assert second.verify_runs()["status"] == "chain_valid"
    assert second.list_runs()[0]["entry_sha256"] == a["entry_sha256"]


def test_duplicate_run_id_rejected_and_transaction_remains_valid(tmp_path):
    store = SQLiteKnowledgeStore(tmp_path / "kee.db")
    store.append_run(**run("r1", 1))
    with pytest.raises(ValueError, match="unique"):
        store.append_run(**run("r1", 2))
    store.append_run(**run("r2", 2))
    assert store.verify_runs()["status"] == "chain_valid"


def test_immutable_knowledge_and_evidence_snapshots(tmp_path):
    store = SQLiteKnowledgeStore(tmp_path / "kee.db")
    saved = store.save_snapshot(snapshot_id="k1", snapshot_type="knowledge",
                                content={"records": [{"id": "f1"}]}, recorded_at="2026-12-25")
    loaded = store.get_snapshot("k1")
    assert loaded["integrity_valid"] is True
    assert loaded["content_sha256"] == saved["content_sha256"]
    with pytest.raises(sqlite3.IntegrityError):
        store.save_snapshot(snapshot_id="k1", snapshot_type="evidence",
                            content={}, recorded_at="2026-12-25")
    with pytest.raises(ValueError, match="snapshot_type"):
        store.save_snapshot(snapshot_id="e1", snapshot_type="other", content={}, recorded_at="now")


def test_counts_and_missing_snapshot(tmp_path):
    store = SQLiteKnowledgeStore(tmp_path / "kee.db")
    store.append_run(**run("r1", 1))
    store.save_snapshot(snapshot_id="e1", snapshot_type="evidence", content={"evidence": []},
                        recorded_at="2026-12-25")
    assert store.counts() == {"inference_runs": 1, "snapshots": 1}
    assert store.get_snapshot("missing") is None


def test_concurrent_appends_use_database_transaction(tmp_path):
    store = SQLiteKnowledgeStore(tmp_path / "kee.db")
    store.append_run(**run("r1", 1))
    # A second store instance must continue the existing hash chain.
    other = SQLiteKnowledgeStore(tmp_path / "kee.db")
    other.append_run(**run("r2", 2))
    assert [x["sequence"] for x in store.list_runs()] == [1, 2]
    assert store.verify_runs()["status"] == "chain_valid"



def test_integrity_check_and_backup_restore(tmp_path):
    source_path = tmp_path / "source.db"
    backup_path = tmp_path / "backup" / "kee-backup.db"
    restored_path = tmp_path / "restored.db"

    source = SQLiteKnowledgeStore(source_path)
    source.append_run(**run("r1", 1))
    source.save_snapshot(snapshot_id="k1", snapshot_type="knowledge",
                         content={"records": [{"id": "x"}]}, recorded_at="2026-12-25")
    assert source.integrity_check()["status"] == "ok"

    result = source.backup_to(backup_path)
    assert result["status"] == "backup_created"

    restored = SQLiteKnowledgeStore(restored_path)
    outcome = restored.restore_from(backup_path)
    assert outcome["status"] == "restore_completed"
    assert restored.counts() == {"inference_runs": 1, "snapshots": 1}
    assert restored.verify_runs()["status"] == "chain_valid"
    assert restored.get_snapshot("k1")["integrity_valid"] is True


def test_backup_rejects_same_source_and_destination(tmp_path):
    path = tmp_path / "same.db"
    store = SQLiteKnowledgeStore(path)
    with pytest.raises(ValueError, match="differ"):
        store.backup_to(path)


def test_migration_history_is_versioned_and_ordered(tmp_path):
    store = SQLiteKnowledgeStore(tmp_path / "migrations.db")
    with sqlite3.connect(store.database) as db:
        versions = db.execute(
            "SELECT version FROM kee_schema_migrations ORDER BY version"
        ).fetchall()
    assert versions == [(1,)]
