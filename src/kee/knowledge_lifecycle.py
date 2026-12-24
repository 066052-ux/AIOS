"""Versioned, approval-gated lifecycle for trusted knowledge catalog records."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
from typing import Any

OPERATIONS = {"create", "update", "deprecate", "restore"}
STATES = {"proposed", "approved", "applied", "rejected", "rolled_back"}
ACTIVE_STATUSES = {"verified", "provisional", "hypothesis", "conflicted", "unknown"}


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _hash(value: Any) -> str:
    return sha256(_canonical(value).encode("utf-8")).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _validate_record(record: dict[str, Any]) -> None:
    if not isinstance(record, dict):
        raise ValueError("record must be an object")
    for key in ("id", "type", "expression", "provenance"):
        if key not in record:
            raise ValueError(f"record requires {key}")
    if not isinstance(record["id"], str) or not record["id"].strip():
        raise ValueError("record id must be a non-empty string")
    if record["type"] not in {"formula", "model"}:
        raise ValueError("record type must be formula or model")
    if not isinstance(record["expression"], str) or not record["expression"].strip():
        raise ValueError("record expression must be a non-empty string")
    if not isinstance(record["provenance"], list) or not record["provenance"]:
        raise ValueError("record provenance must be a non-empty list")
    if record.get("status", "unknown") not in ACTIVE_STATUSES | {"deprecated"}:
        raise ValueError("unsupported knowledge status")


@dataclass(frozen=True)
class LifecycleReport:
    catalog_version: int
    catalog_hash: str
    records: tuple[dict[str, Any], ...]
    changes: tuple[dict[str, Any], ...]
    events: tuple[dict[str, Any], ...]
    audit: dict[str, Any]
    limitations: tuple[str, ...]


class KnowledgeLifecycle:
    """In-memory versioned snapshots; persistence is delegated to the host."""

    def __init__(self, records: list[dict[str, Any]], *, version: int = 1):
        if not isinstance(records, list) or not isinstance(version, int) or version < 1:
            raise ValueError("records must be a list and version must be a positive integer")
        self._catalog: dict[str, dict[str, Any]] = {}
        for record in records:
            _validate_record(record)
            rid = record["id"]
            if rid in self._catalog:
                raise ValueError(f"duplicate record id: {rid}")
            self._catalog[rid] = deepcopy(record)
        self.version = version
        self._snapshots: dict[int, dict[str, dict[str, Any]]] = {version: deepcopy(self._catalog)}
        self.changes: dict[str, dict[str, Any]] = {}
        self.events: list[dict[str, Any]] = []

    @property
    def records(self) -> dict[str, dict[str, Any]]:
        return deepcopy(self._catalog)

    def propose(self, *, change_id: str, operation: str, record_id: str,
                payload: dict[str, Any] | None = None, reason: str,
                source_refs: list[str] | None = None) -> dict[str, Any]:
        if not isinstance(change_id, str) or not change_id.strip() or change_id in self.changes:
            raise ValueError("change_id must be non-empty and unique")
        if operation not in OPERATIONS:
            raise ValueError(f"unsupported operation: {operation}")
        if not isinstance(record_id, str) or not record_id.strip():
            raise ValueError("record_id must be non-empty")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("reason must be non-empty")
        exists = record_id in self._catalog
        if operation == "create" and exists:
            raise ValueError("create cannot overwrite an existing record")
        if operation != "create" and not exists:
            raise ValueError(f"{operation} requires an existing record")
        before = deepcopy(self._catalog.get(record_id))
        after = deepcopy(payload) if payload is not None else None
        if operation == "create":
            if after is None:
                raise ValueError("create requires a complete payload")
            _validate_record(after)
            if after["id"] != record_id:
                raise ValueError("payload id must match record_id")
            if after.get("status") == "verified":
                raise ValueError("create cannot introduce verified knowledge; submit it as provisional")
        elif operation == "update":
            if after is None:
                raise ValueError("update requires a complete replacement payload")
            _validate_record(after)
            if after["id"] != record_id:
                raise ValueError("payload id cannot change")
            if before.get("status") != "verified" and after.get("status") == "verified":
                raise ValueError("lifecycle cannot promote knowledge to verified")
        elif operation == "deprecate":
            if after is not None:
                raise ValueError("deprecate does not accept a payload")
            after = deepcopy(before)
            after["status"] = "deprecated"
        else:
            if after is not None:
                raise ValueError("restore uses the last active snapshot; payload is not accepted")
            prior = [v[record_id] for ver, v in self._snapshots.items()
                     if ver < self.version and record_id in v and v[record_id].get("status") != "deprecated"]
            if not prior:
                raise ValueError("no prior active version is available to restore")
            after = deepcopy(prior[-1])
        entry = {
            "change_id": change_id, "operation": operation, "record_id": record_id,
            "before_hash": _hash(before) if before is not None else None,
            "after_payload": after, "reason": reason,
            "source_refs": list(source_refs or []), "base_version": self.version,
            "status": "proposed", "created_at": _now(), "reviewer": None,
            "applied_version": None,
        }
        self.changes[change_id] = entry
        self._event("proposed", change_id, {"operation": operation, "record_id": record_id})
        return deepcopy(entry)

    def decide(self, change_id: str, decision: str, *, reviewer: str) -> dict[str, Any]:
        change = self._get_change(change_id)
        if not isinstance(reviewer, str) or not reviewer.strip():
            raise ValueError("explicit reviewer is required")
        if decision == "approve" and change["status"] == "proposed":
            change["status"] = "approved"
        elif decision == "reject" and change["status"] == "proposed":
            change["status"] = "rejected"
        else:
            raise ValueError("only proposed changes can be approved or rejected")
        change["reviewer"] = reviewer
        change["decided_at"] = _now()
        self._event(change["status"], change_id, {"reviewer": reviewer})
        return deepcopy(change)

    def apply(self, change_id: str, *, reviewer: str) -> dict[str, Any]:
        change = self._get_change(change_id)
        if change["status"] != "approved":
            raise ValueError("only approved changes can be applied")
        if not isinstance(reviewer, str) or not reviewer.strip():
            raise ValueError("explicit applying reviewer is required")
        if change["base_version"] != self.version:
            raise ValueError("stale base version; create a new proposal against the current catalog")
        rid = change["record_id"]
        current = self._catalog.get(rid)
        current_hash = _hash(current) if current is not None else None
        if current_hash != change["before_hash"]:
            raise ValueError("stale before_hash; catalog record changed after proposal")
        candidate = deepcopy(change["after_payload"])
        _validate_record(candidate)
        if change["operation"] == "create":
            if rid in self._catalog:
                raise ValueError("record already exists")
        elif rid not in self._catalog:
            raise ValueError("target record no longer exists")
        if change["operation"] != "restore" and current and current.get("status") != "verified" and candidate.get("status") == "verified":
            raise ValueError("lifecycle cannot promote knowledge to verified")
        updated = deepcopy(self._catalog)
        updated[rid] = candidate
        self._catalog = updated
        self.version += 1
        self._snapshots[self.version] = deepcopy(updated)
        change["status"] = "applied"
        change["applied_version"] = self.version
        change["applied_at"] = _now()
        change["applied_by"] = reviewer
        self._event("applied", change_id, {"catalog_version": self.version, "catalog_hash": self.catalog_hash})
        return deepcopy(change)

    def rollback(self, change_id: str, *, reviewer: str) -> dict[str, Any]:
        change = self._get_change(change_id)
        if change["status"] != "applied" or change["applied_version"] != self.version:
            raise ValueError("only the latest applied catalog change can be rolled back")
        if not isinstance(reviewer, str) or not reviewer.strip():
            raise ValueError("explicit rollback reviewer is required")
        previous_version = self.version - 1
        if previous_version not in self._snapshots:
            raise ValueError("previous catalog snapshot is unavailable")
        self._catalog = deepcopy(self._snapshots[previous_version])
        self.version += 1
        self._snapshots[self.version] = deepcopy(self._catalog)
        change["status"] = "rolled_back"
        change["rolled_back_at"] = _now()
        change["rolled_back_by"] = reviewer
        change["rollback_from_version"] = previous_version + 1
        change["rollback_to_hash"] = self.catalog_hash
        self._event("rolled_back", change_id, {"catalog_version": self.version, "reviewer": reviewer})
        return deepcopy(change)

    @property
    def catalog_hash(self) -> str:
        return _hash(self._catalog)

    def audit(self) -> dict[str, Any]:
        missing_quality, freshness_unknown, duplicate_groups = [], [], {}
        fingerprints: dict[str, list[str]] = {}
        for rid, record in self._catalog.items():
            if not record.get("source_quality"):
                missing_quality.append(rid)
            provenance = record.get("provenance", [])
            if not provenance or not any(x.get("source_date") or x.get("revision") for x in provenance if isinstance(x, dict)):
                freshness_unknown.append(rid)
            fingerprint = _hash({"type": record.get("type"), "expression": record.get("expression"),
                                 "domain": sorted(record.get("domain", []))})
            fingerprints.setdefault(fingerprint, []).append(rid)
        duplicate_groups = [sorted(ids) for ids in fingerprints.values() if len(ids) > 1]
        return {
            "record_count": len(self._catalog),
            "status_counts": {s: sum(1 for r in self._catalog.values() if r.get("status", "unknown") == s)
                              for s in sorted(ACTIVE_STATUSES | {"deprecated"})},
            "missing_source_quality": sorted(missing_quality),
            "source_freshness_unknown": sorted(freshness_unknown),
            "duplicate_candidate_groups": duplicate_groups,
            "catalog_hash": self.catalog_hash,
        }

    def report(self) -> LifecycleReport:
        return LifecycleReport(
            catalog_version=self.version, catalog_hash=self.catalog_hash,
            records=tuple(deepcopy(self._catalog[k]) for k in sorted(self._catalog)),
            changes=tuple(deepcopy(self.changes[k]) for k in sorted(self.changes)),
            events=tuple(deepcopy(self.events)),
            audit=self.audit(),
            limitations=(
                "Lifecycle state and snapshots are in-memory; durable persistence must be provided by the host.",
                "Source quality and freshness are reported only when explicit metadata exists; missing values remain unknown.",
                "Verified status cannot be introduced or promoted by lifecycle changes.",
                "Rollback creates a new version containing a prior snapshot; it does not erase audit history.",
                "Duplicate fingerprints are review candidates, not proof of semantic equivalence.",
            ),
        )

    def _get_change(self, change_id: str) -> dict[str, Any]:
        if change_id not in self.changes:
            raise ValueError(f"unknown change_id: {change_id}")
        return self.changes[change_id]

    def _event(self, event_type: str, change_id: str, details: dict[str, Any]) -> None:
        self.events.append({"sequence": len(self.events) + 1, "event": event_type,
                            "change_id": change_id, "timestamp": _now(), **details})


def lifecycle_to_dict(report: LifecycleReport) -> dict[str, Any]:
    return asdict(report)


def process_lifecycle(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("knowledge_lifecycle payload must be an object")
    engine = KnowledgeLifecycle(payload.get("records", []), version=payload.get("version", 1))
    action = payload.get("action", "report")
    if action == "report":
        return lifecycle_to_dict(engine.report())
    raise ValueError("stateful lifecycle actions require an embedded host session; use KnowledgeLifecycle API")
