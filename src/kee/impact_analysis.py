"""Explicit dependency impact propagation for incremental revalidation (M025)."""
from __future__ import annotations

from collections import defaultdict, deque
from hashlib import sha256
import json
from typing import Any

VERSION = "0.25.0"


def _fingerprint(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return sha256(raw.encode("utf-8")).hexdigest()


def propagate_revalidation_impact(
    knowledge_records: list[dict[str, Any]],
    seed_record_ids: list[str],
) -> dict[str, Any]:
    """Propagate review impact through caller-declared depends_on edges.

    An edge A -> B means B explicitly depends on A. No dependency is inferred.
    """
    if not isinstance(knowledge_records, list) or not isinstance(seed_record_ids, list):
        raise ValueError("knowledge_records and seed_record_ids must be lists")
    records: dict[str, dict[str, Any]] = {}
    for i, record in enumerate(knowledge_records):
        if not isinstance(record, dict):
            raise ValueError(f"knowledge_records[{i}] must be an object")
        rid = record.get("id")
        if not isinstance(rid, str) or not rid.strip():
            raise ValueError(f"knowledge_records[{i}].id must be non-empty")
        if rid in records:
            raise ValueError(f"duplicate knowledge record id: {rid}")
        deps = record.get("depends_on", [])
        if not isinstance(deps, list) or any(not isinstance(x, str) or not x.strip() for x in deps):
            raise ValueError(f"knowledge_records[{i}].depends_on must be a list of non-empty IDs")
        if len(set(deps)) != len(deps):
            raise ValueError(f"knowledge_records[{i}].depends_on must be unique")
        records[rid] = dict(record)

    if any(not isinstance(x, str) or not x.strip() for x in seed_record_ids):
        raise ValueError("seed_record_ids must contain non-empty IDs")
    if len(set(seed_record_ids)) != len(seed_record_ids):
        raise ValueError("seed_record_ids must be unique")
    unknown_seeds = sorted(set(seed_record_ids) - set(records))
    if unknown_seeds:
        raise ValueError(f"unknown seed record IDs: {unknown_seeds}")

    dependents: dict[str, list[str]] = defaultdict(list)
    indegree = {rid: 0 for rid in records}
    unknown_dependencies = []
    for rid, record in records.items():
        for dep in record.get("depends_on", []):
            if dep not in records:
                unknown_dependencies.append({"record_id": rid, "dependency_id": dep})
                continue
            dependents[dep].append(rid)
            indegree[rid] += 1
    if unknown_dependencies:
        raise ValueError(f"unknown dependencies: {unknown_dependencies}")

    queue = deque(sorted(rid for rid, degree in indegree.items() if degree == 0))
    topo = []
    while queue:
        rid = queue.popleft()
        topo.append(rid)
        for child in sorted(dependents[rid]):
            indegree[child] -= 1
            if indegree[child] == 0:
                queue.append(child)
        queue = deque(sorted(queue))

    if len(topo) != len(records):
        cyclic = sorted(rid for rid, degree in indegree.items() if degree > 0)
        return {
            "status": "dependency_cycle_detected",
            "cycle_affected_record_ids": cyclic,
            "revalidation_order": [],
            "directly_affected_record_ids": [],
            "transitively_affected_record_ids": [],
            "input_sha256": _fingerprint({"knowledge_records": knowledge_records, "seed_record_ids": seed_record_ids}),
            "algorithm_version": VERSION,
            "limitations": ["Cycle members are identified by residual indegree; this is not a minimal cycle decomposition."],
        }

    impacted: set[str] = set(seed_record_ids)
    direct = set(seed_record_ids)
    paths: dict[str, list[str]] = {rid: [rid] for rid in seed_record_ids}
    for rid in topo:
        if rid not in impacted:
            continue
        for child in sorted(dependents[rid]):
            if child not in impacted:
                impacted.add(child)
                paths[child] = paths[rid] + [child]

    ordered = [rid for rid in topo if rid in impacted]
    transitive = impacted - direct
    return {
        "status": "revalidation_impact_found" if impacted else "no_revalidation_impact",
        "seed_record_ids": sorted(direct),
        "directly_affected_record_ids": sorted(direct),
        "transitively_affected_record_ids": sorted(transitive),
        "revalidation_order": [
            {"record_id": rid, "impact_type": "direct" if rid in direct else "transitive",
             "dependency_path": paths[rid]}
            for rid in ordered
        ],
        "affected_count": len(impacted),
        "unaffected_count": len(records) - len(impacted),
        "input_sha256": _fingerprint({"knowledge_records": knowledge_records, "seed_record_ids": seed_record_ids}),
        "algorithm_version": VERSION,
        "limitations": [
            "Only caller-declared depends_on edges are traversed; missing relationships cannot be inferred.",
            "A -> B means B depends on A; reverse or causal meaning is not implied.",
            "The order is a dependency-safe review order, not an assertion of truth or priority.",
            "This function emits a plan only; it does not execute revalidation, persist events or mutate lifecycle state.",
            "Cycles prevent a valid global topological order and must be resolved by a human-maintained dependency model.",
        ],
    }
