"""Evidence-driven knowledge revalidation monitor (M024).

Produces review events only. Persistence and lifecycle mutations remain host-controlled.
"""
from __future__ import annotations

from hashlib import sha256
import json
from typing import Any

from .evidence_reconciliation import reconcile_evidence

VERSION = "0.24.0"


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _hash(value: Any) -> str:
    return sha256(_canonical(value).encode("utf-8")).hexdigest()


def monitor_knowledge_updates(
    knowledge_records: list[dict[str, Any]],
    previous_evidence: list[dict[str, Any]],
    current_evidence: list[dict[str, Any]],
    *,
    as_of: str | None = None,
    freshness_days_by_domain: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Identify knowledge records requiring review after explicit evidence changes.

    Each knowledge record requires id, claim_id, status and evidence_ids.
    No record is changed, deprecated, verified or persisted by this function.
    """
    if not isinstance(knowledge_records, list):
        raise ValueError("knowledge_records must be a list")
    records: dict[str, dict[str, Any]] = {}
    for i, item in enumerate(knowledge_records):
        if not isinstance(item, dict):
            raise ValueError(f"knowledge_records[{i}] must be an object")
        for key in ("id", "claim_id", "status", "evidence_ids"):
            if key not in item:
                raise ValueError(f"knowledge_records[{i}] requires {key}")
        if not isinstance(item["id"], str) or not item["id"].strip():
            raise ValueError(f"knowledge_records[{i}].id must be non-empty")
        if item["id"] in records:
            raise ValueError(f"duplicate knowledge record id: {item['id']}")
        if not isinstance(item["claim_id"], str) or not item["claim_id"].strip():
            raise ValueError(f"knowledge_records[{i}].claim_id must be non-empty")
        if not isinstance(item["status"], str) or not item["status"].strip():
            raise ValueError(f"knowledge_records[{i}].status must be non-empty")
        if not isinstance(item["evidence_ids"], list) or any(not isinstance(x, str) or not x.strip() for x in item["evidence_ids"]):
            raise ValueError(f"knowledge_records[{i}].evidence_ids must be a list of non-empty strings")
        if len(set(item["evidence_ids"])) != len(item["evidence_ids"]):
            raise ValueError(f"knowledge_records[{i}].evidence_ids must be unique")
        records[item["id"]] = dict(item)

    reconciliation = reconcile_evidence(
        previous_evidence, current_evidence, as_of=as_of,
        freshness_days_by_domain=freshness_days_by_domain,
    )
    current_by_id = {x["evidence_id"]: x for x in current_evidence}
    changed_ids = set(reconciliation["changes"]["added"]) | set(reconciliation["changes"]["changed"])
    removed_ids = set(reconciliation["changes"]["removed"])
    stale_ids = {x["evidence_id"] for x in reconciliation["freshness_reviews"]}
    conflicts = {x["claim_id"]: x for x in reconciliation["conflicts"]}

    events = []
    for record_id, record in sorted(records.items()):
        if record.get("status") in {"deprecated", "rejected", "invalid"}:
            continue
        dependencies = set(record["evidence_ids"])
        affected_changed = sorted(dependencies & changed_ids)
        affected_removed = sorted(dependencies & removed_ids)
        affected_stale = sorted(dependencies & stale_ids)
        conflict = conflicts.get(record["claim_id"])
        reasons = []
        if affected_changed:
            reasons.append("referenced_evidence_added_or_changed")
        if affected_removed:
            reasons.append("referenced_evidence_missing_from_current_snapshot")
        if affected_stale:
            reasons.append("referenced_evidence_outside_freshness_policy")
        if conflict:
            reasons.append("claim_has_opposing_evidence")
        if not reasons:
            continue
        actions = []
        if conflict:
            actions.append("human_conflict_review")
        if affected_removed:
            actions.append("verify_possible_retraction_or_snapshot_omission")
        if affected_stale:
            actions.append("freshness_reassessment")
        if affected_changed:
            actions.append("revalidate_knowledge_record")
        events.append({
            "knowledge_record_id": record_id,
            "claim_id": record["claim_id"],
            "current_status": record["status"],
            "trigger_reasons": reasons,
            "changed_dependency_ids": affected_changed,
            "removed_dependency_ids": affected_removed,
            "stale_dependency_ids": affected_stale,
            "conflict": conflict,
            "recommended_actions": actions,
            "event_status": "review_required",
        })

    payload = {
        "knowledge_records": list(records.values()),
        "previous_evidence": previous_evidence,
        "current_evidence": current_evidence,
        "as_of": as_of,
        "freshness_days_by_domain": freshness_days_by_domain or {},
        "algorithm_version": VERSION,
    }
    return {
        "status": "review_required" if events else "no_affected_knowledge_detected",
        "events": events,
        "event_count": len(events),
        "evidence_reconciliation": reconciliation,
        "snapshot": {
            "knowledge_records_sha256": _hash(list(records.values())),
            "previous_evidence_sha256": _hash(previous_evidence),
            "current_evidence_sha256": _hash(current_evidence),
            "monitor_input_sha256": _hash(payload),
        },
        "algorithm_version": VERSION,
        "limitations": [
            "The host must persist snapshots and events; this function is deterministic and stateless.",
            "Evidence IDs must be explicitly linked to knowledge records; unlinked evidence changes cannot trigger a record.",
            "A removed evidence ID may reflect snapshot omission rather than retraction and requires human verification.",
            "Freshness windows are caller-defined policies and do not establish that evidence is invalid.",
            "A detected conflict is a review trigger, not an automatic resolution or knowledge-status change.",
            "No lifecycle mutation, automatic deprecation, automatic verification or rollback is performed.",
        ],
    }
