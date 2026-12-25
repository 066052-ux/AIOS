from kee.knowledge_repository import KnowledgeRepository
from kee.storage import SQLiteKnowledgeStore


def record(record_id="f-1"):
    return {
        "id": record_id, "type": "formula", "content": {"expression": "F=m*a"},
        "status": "provisional",
        "provenance": [{"source_id": "src-1", "claim_or_support": "formula definition"}],
        "created_at": "2026-12-25T00:00:00Z", "schema_version": "1.0",
        "domain": ["physics"], "assumptions": ["classical mechanics"],
        "symbols": [{"symbol": "F", "meaning": "force"}],
        "relations": [],
    }


def test_repository_round_trips_canonical_records(tmp_path):
    repo = KnowledgeRepository(SQLiteKnowledgeStore(tmp_path / "kee.db"))
    saved = repo.save_records(snapshot_id="knowledge-v1", records=[record()], recorded_at="2026-12-25T00:00:00Z")
    loaded = repo.load_records("knowledge-v1")
    assert saved["record_count"] == 1
    assert loaded["records"] == [record()]
    assert loaded["records_integrity_valid"] is True


def test_invalid_record_fails_before_persistence(tmp_path):
    store = SQLiteKnowledgeStore(tmp_path / "kee.db")
    repo = KnowledgeRepository(store)
    invalid = record()
    invalid["status"] = "trusted"
    try:
        repo.save_records(snapshot_id="bad", records=[invalid], recorded_at="2026-12-25")
    except ValueError as exc:
        assert "status is not a supported knowledge status" in str(exc)
    else:
        raise AssertionError("invalid record was persisted")
    assert store.counts()["snapshots"] == 0


def test_duplicate_record_ids_rejected(tmp_path):
    repo = KnowledgeRepository(SQLiteKnowledgeStore(tmp_path / "kee.db"))
    try:
        repo.save_records(snapshot_id="dup", records=[record(), record()], recorded_at="2026-12-25")
    except ValueError as exc:
        assert "record IDs must be unique" in str(exc)
    else:
        raise AssertionError("duplicate IDs accepted")
