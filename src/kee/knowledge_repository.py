"""Validated persistence boundary for canonical KEE knowledge records (M029)."""
from __future__ import annotations

from typing import Any

from .knowledge_contract import normalize_record, record_fingerprint
from .storage import SQLiteKnowledgeStore


class KnowledgeRepository:
    """Store schema-valid canonical records as immutable knowledge snapshots.

    Validation establishes structural conformance only; it never certifies truth.
    """
    def __init__(self, store: SQLiteKnowledgeStore):
        if not isinstance(store, SQLiteKnowledgeStore):
            raise TypeError("store must be a SQLiteKnowledgeStore")
        self.store = store

    def save_records(self, *, snapshot_id: str, records: list[dict[str, Any]],
                     recorded_at: str) -> dict[str, Any]:
        if not isinstance(records, list) or not records:
            raise ValueError("records must be a non-empty list")
        normalized = [normalize_record(record) for record in records]
        ids = [record["id"] for record in normalized]
        if len(ids) != len(set(ids)):
            raise ValueError("record IDs must be unique within a snapshot")
        payload = {
            "schema_version": "1.0",
            "records": normalized,
            "record_fingerprints": {record["id"]: record_fingerprint(record) for record in normalized},
        }
        saved = self.store.save_snapshot(
            snapshot_id=snapshot_id, snapshot_type="knowledge",
            content=payload, recorded_at=recorded_at,
        )
        return {**saved, "record_count": len(normalized), "status": "stored"}

    def load_records(self, snapshot_id: str) -> dict[str, Any] | None:
        snapshot = self.store.get_snapshot(snapshot_id)
        if snapshot is None:
            return None
        if snapshot["snapshot_type"] != "knowledge":
            raise ValueError("snapshot is not a knowledge snapshot")
        payload = snapshot["content"]
        records = payload.get("records")
        if not isinstance(records, list):
            raise ValueError("knowledge snapshot has invalid records payload")
        normalized = [normalize_record(record) for record in records]
        expected = payload.get("record_fingerprints", {})
        actual = {record["id"]: record_fingerprint(record) for record in normalized}
        return {
            **snapshot,
            "records": normalized,
            "records_integrity_valid": actual == expected,
            "record_count": len(normalized),
        }
