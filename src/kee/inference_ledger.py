"""Append-only, hash-chained inference run ledger (M026).

This records execution provenance and compares conclusions; it is not the
knowledge catalog lifecycle and does not persist outside the host process.
"""
from __future__ import annotations

from copy import deepcopy
from hashlib import sha256
import json
from typing import Any

VERSION = "0.26.0"
GENESIS = "0" * 64


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _hash(value: Any) -> str:
    return sha256(_canonical(value).encode("utf-8")).hexdigest()


def _required_text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    return value


class InferenceLedger:
    """In-memory append-only run ledger with a tamper-evident hash chain."""

    def __init__(self, entries: list[dict[str, Any]] | None = None):
        self._entries: list[dict[str, Any]] = deepcopy(entries or [])
        report = self.verify_chain()
        if report["status"] != "chain_valid":
            raise ValueError(f"invalid imported inference ledger: {report.get('reason', report['status'])}")
        if len({entry.get("run_id") for entry in self._entries}) != len(self._entries):
            raise ValueError("imported ledger contains duplicate run IDs")

    @property
    def entries(self) -> list[dict[str, Any]]:
        return deepcopy(self._entries)

    def append_run(
        self,
        *,
        run_id: str,
        query: str,
        input_snapshot: dict[str, Any],
        output_snapshot: dict[str, Any],
        algorithm_versions: dict[str, str],
        evidence_snapshot_sha256: str | None = None,
        knowledge_snapshot_sha256: str | None = None,
        recorded_at: str,
    ) -> dict[str, Any]:
        _required_text(run_id, "run_id")
        _required_text(query, "query")
        _required_text(recorded_at, "recorded_at")
        if any(entry["run_id"] == run_id for entry in self._entries):
            raise ValueError("run_id must be unique")
        if not isinstance(input_snapshot, dict) or not isinstance(output_snapshot, dict):
            raise ValueError("input_snapshot and output_snapshot must be objects")
        if not isinstance(algorithm_versions, dict) or not algorithm_versions:
            raise ValueError("algorithm_versions must be a non-empty object")
        for name, version in algorithm_versions.items():
            _required_text(name, "algorithm_versions key")
            _required_text(version, f"algorithm_versions[{name}]")
        for name, digest in (("evidence_snapshot_sha256", evidence_snapshot_sha256),
                             ("knowledge_snapshot_sha256", knowledge_snapshot_sha256)):
            if digest is not None and (not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest)):
                raise ValueError(f"{name} must be a lowercase SHA-256 hex digest or null")

        previous_hash = self._entries[-1]["entry_sha256"] if self._entries else GENESIS
        payload = {
            "sequence": len(self._entries) + 1,
            "run_id": run_id,
            "query": query,
            "recorded_at": recorded_at,
            "input_snapshot": deepcopy(input_snapshot),
            "output_snapshot": deepcopy(output_snapshot),
            "input_sha256": _hash(input_snapshot),
            "output_sha256": _hash(output_snapshot),
            "algorithm_versions": deepcopy(algorithm_versions),
            "evidence_snapshot_sha256": evidence_snapshot_sha256,
            "knowledge_snapshot_sha256": knowledge_snapshot_sha256,
            "previous_entry_sha256": previous_hash,
            "ledger_version": VERSION,
        }
        entry = {**payload, "entry_sha256": _hash(payload)}
        self._entries.append(entry)
        return deepcopy(entry)

    def verify_chain(self) -> dict[str, Any]:
        previous_hash = GENESIS
        for index, entry in enumerate(self._entries, start=1):
            payload = {key: value for key, value in entry.items() if key != "entry_sha256"}
            if entry.get("sequence") != index:
                return {"status": "integrity_failure", "failed_sequence": index, "reason": "sequence_mismatch"}
            if entry.get("previous_entry_sha256") != previous_hash:
                return {"status": "integrity_failure", "failed_sequence": index, "reason": "previous_hash_mismatch"}
            if entry.get("input_sha256") != _hash(entry.get("input_snapshot")):
                return {"status": "integrity_failure", "failed_sequence": index, "reason": "input_snapshot_hash_mismatch"}
            if entry.get("output_sha256") != _hash(entry.get("output_snapshot")):
                return {"status": "integrity_failure", "failed_sequence": index, "reason": "output_snapshot_hash_mismatch"}
            expected = _hash(payload)
            if entry.get("entry_sha256") != expected:
                return {"status": "integrity_failure", "failed_sequence": index, "reason": "entry_hash_mismatch"}
            previous_hash = expected
        return {
            "status": "chain_valid",
            "entry_count": len(self._entries),
            "head_sha256": previous_hash,
            "limitations": [
                "A valid hash chain detects accidental or unauthorized changes only relative to a trusted retained head; it does not prove who created entries.",
                "The ledger is in-memory; durable storage, access control, signatures and concurrency protection are host responsibilities.",
                "Recorded outputs are historical snapshots, not independently re-executed or proven correct.",
            ],
        }

    def compare_runs(self, first_run_id: str, second_run_id: str) -> dict[str, Any]:
        _required_text(first_run_id, "first_run_id")
        _required_text(second_run_id, "second_run_id")
        by_id = {entry["run_id"]: entry for entry in self._entries}
        if first_run_id not in by_id or second_run_id not in by_id:
            raise ValueError("both run IDs must exist in the ledger")
        first, second = by_id[first_run_id], by_id[second_run_id]
        first_output, second_output = first["output_snapshot"], second["output_snapshot"]
        keys = sorted(set(first_output) | set(second_output))
        changes = []
        for key in keys:
            before, after = first_output.get(key), second_output.get(key)
            if _canonical(before) != _canonical(after):
                changes.append({
                    "field": key,
                    "change_type": "added" if key not in first_output else "removed" if key not in second_output else "changed",
                    "before": deepcopy(before) if key in first_output else None,
                    "after": deepcopy(after) if key in second_output else None,
                })
        algorithm_changes = {
            key: {"before": first["algorithm_versions"].get(key), "after": second["algorithm_versions"].get(key)}
            for key in sorted(set(first["algorithm_versions"]) | set(second["algorithm_versions"]))
            if first["algorithm_versions"].get(key) != second["algorithm_versions"].get(key)
        }
        provenance_changes = {
            "input_changed": first["input_sha256"] != second["input_sha256"],
            "evidence_snapshot_changed": first["evidence_snapshot_sha256"] != second["evidence_snapshot_sha256"],
            "knowledge_snapshot_changed": first["knowledge_snapshot_sha256"] != second["knowledge_snapshot_sha256"],
            "algorithm_versions_changed": bool(algorithm_changes),
        }
        return {
            "status": "conclusion_changed" if changes else "conclusion_unchanged",
            "first_run_id": first_run_id,
            "second_run_id": second_run_id,
            "output_changes": changes,
            "algorithm_version_changes": algorithm_changes,
            "provenance_changes": provenance_changes,
            "first_output_sha256": first["output_sha256"],
            "second_output_sha256": second["output_sha256"],
            "limitations": [
                "Only top-level output fields are compared; nested objects are treated as whole values.",
                "A changed input, evidence snapshot or algorithm version is an observed difference, not proof of causation.",
                "The ledger compares stored runs; it does not re-run historical algorithms or restore knowledge catalog state.",
                "Use M013 for approved knowledge catalog changes and rollback; this ledger is a separate execution audit trail.",
            ],
        }
