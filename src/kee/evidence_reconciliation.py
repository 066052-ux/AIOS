"""Evidence conflict detection and change reconciliation (M021)."""
from __future__ import annotations

from datetime import date
from hashlib import sha256
import json
from typing import Any

VERSION = "0.21.0"
_VALID_STANCES = {"supports", "refutes", "neutral"}


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _hash(value: Any) -> str:
    return sha256(_canonical(value).encode("utf-8")).hexdigest()


def _index(records: list[dict[str, Any]], label: str) -> dict[str, dict[str, Any]]:
    if not isinstance(records, list):
        raise ValueError(f"{label} must be a list")
    result: dict[str, dict[str, Any]] = {}
    for i, record in enumerate(records):
        if not isinstance(record, dict):
            raise ValueError(f"{label}[{i}] must be an object")
        for key in ("evidence_id", "claim_id", "source_id", "stance"):
            if not isinstance(record.get(key), str) or not record[key].strip():
                raise ValueError(f"{label}[{i}] requires non-empty {key}")
        if record["stance"] not in _VALID_STANCES:
            raise ValueError(f"{label}[{i}] has unsupported stance")
        eid = record["evidence_id"]
        if eid in result:
            raise ValueError(f"{label} contains duplicate evidence_id: {eid}")
        result[eid] = dict(record)
    return result


def reconcile_evidence(
    previous_records: list[dict[str, Any]],
    current_records: list[dict[str, Any]],
    *,
    as_of: str | None = None,
    freshness_days_by_domain: dict[str, int] | None = None,
    source_priority: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Compare explicit snapshots and surface conflicts/staleness for human review.

    Freshness windows and source priorities are caller-defined policies, not inferred facts.
    Missing records are reported as removed, never silently treated as retracted.
    """
    previous = _index(previous_records, "previous_records")
    current = _index(current_records, "current_records")
    if as_of is not None:
        try:
            reference_date = date.fromisoformat(as_of)
        except (TypeError, ValueError) as exc:
            raise ValueError("as_of must be an ISO date YYYY-MM-DD") from exc
    else:
        reference_date = None
    windows = freshness_days_by_domain or {}
    priorities = source_priority or {}
    if not isinstance(windows, dict) or any(not isinstance(k, str) or isinstance(v, bool) or not isinstance(v, int) or v < 0 for k, v in windows.items()):
        raise ValueError("freshness_days_by_domain must map domain names to non-negative integer days")
    if not isinstance(priorities, dict) or any(not isinstance(k, str) or isinstance(v, bool) or not isinstance(v, int) for k, v in priorities.items()):
        raise ValueError("source_priority must map source IDs to integer ranks")

    prev_ids, curr_ids = set(previous), set(current)
    added = sorted(curr_ids - prev_ids)
    removed = sorted(prev_ids - curr_ids)
    changed = sorted(eid for eid in prev_ids & curr_ids if _hash(previous[eid]) != _hash(current[eid]))

    by_claim: dict[str, list[dict[str, Any]]] = {}
    for record in current.values():
        by_claim.setdefault(record["claim_id"], []).append(record)
    conflicts = []
    for claim_id, items in sorted(by_claim.items()):
        positions = {x["stance"] for x in items if x["stance"] in {"supports", "refutes"}}
        if positions == {"supports", "refutes"}:
            conflicts.append({
                "claim_id": claim_id,
                "supporting_evidence_ids": sorted(x["evidence_id"] for x in items if x["stance"] == "supports"),
                "refuting_evidence_ids": sorted(x["evidence_id"] for x in items if x["stance"] == "refutes"),
                "source_ids": sorted({x["source_id"] for x in items}),
                "status": "conflict_requires_review",
            })

    stale = []
    if reference_date is not None:
        for record in current.values():
            domain = record.get("domain")
            window = windows.get(domain)
            published = record.get("publication_date")
            if window is None or not published:
                continue
            try:
                published_date = date.fromisoformat(published)
            except (TypeError, ValueError):
                stale.append({"evidence_id": record["evidence_id"], "status": "invalid_publication_date"})
                continue
            age = (reference_date - published_date).days
            if age < 0:
                stale.append({"evidence_id": record["evidence_id"], "status": "future_publication_date"})
            elif age > window:
                stale.append({"evidence_id": record["evidence_id"], "domain": domain, "age_days": age,
                              "freshness_window_days": window, "status": "outside_caller_defined_freshness_window"})

    ranked_sources = sorted(
        ({"source_id": source_id, "priority": priorities[source_id]} for source_id in {r["source_id"] for r in current.values()} if source_id in priorities),
        key=lambda x: (x["priority"], x["source_id"]),
    )
    events = []
    for kind, ids in (("added", added), ("removed", removed), ("changed", changed)):
        for eid in ids:
            events.append({"event_type": f"evidence_{kind}", "evidence_id": eid,
                           "before_sha256": _hash(previous[eid]) if eid in previous else None,
                           "after_sha256": _hash(current[eid]) if eid in current else None})
    if conflicts:
        events.extend({"event_type": "claim_conflict_detected", "claim_id": item["claim_id"]} for item in conflicts)
    if stale:
        events.extend({"event_type": "freshness_review_required", "evidence_id": item["evidence_id"]} for item in stale)

    status = "conflicts_detected" if conflicts else ("evidence_changes_detected" if added or removed or changed or stale else "no_material_change_detected")
    return {
        "status": status,
        "previous_snapshot_sha256": _hash(previous_records),
        "current_snapshot_sha256": _hash(current_records),
        "previous_count": len(previous), "current_count": len(current),
        "changes": {"added": added, "removed": removed, "changed": changed},
        "conflicts": conflicts,
        "freshness_reviews": stale,
        "caller_defined_source_priority": ranked_sources,
        "events": events,
        "review_required": bool(conflicts or removed or changed or stale),
        "limitations": [
            "Opposing stances identify a conflict for review; evidence quantity, quality and truth are not inferred.",
            "Removed records are not assumed retracted; explicit retraction metadata and source verification are required.",
            "Freshness is assessed only when the caller supplies an as_of date, domain and domain-specific window.",
            "Source priority is reported only when explicitly supplied; it is not an authority or reliability score.",
            "This report is append-only in output form but persistence and immutable storage are the host application's responsibility.",
            "No trusted knowledge record is modified, deprecated or promoted automatically.",
        ],
        "algorithm_version": VERSION,
    }
