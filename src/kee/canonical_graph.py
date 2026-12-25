"""Canonical knowledge-record adapter for the explicit knowledge graph (M031)."""
from __future__ import annotations

from hashlib import sha256
from typing import Any, Iterable

from .knowledge_contract import normalize_record, record_fingerprint
from .knowledge_graph import KnowledgeGraph, graph_to_dict

_NODE_TYPE = {
    "formula": "formula", "model": "model", "law": "concept",
    "fact": "claim", "hypothesis": "claim", "inference": "claim",
    "decision_rule": "concept", "source": "source",
}
_EDGE_STATUSES = {
    "verified": "verified", "provisional": "provisional",
    "hypothesis": "candidate", "conflicted": "conflicted",
    "unknown": "unknown", "deprecated": "unknown",
}


def _edge_id(source: str, relation: str, target: str) -> str:
    payload = "\x1f".join((source, relation, target)).encode("utf-8")
    return "canonical:" + sha256(payload).hexdigest()[:24]


def build_canonical_knowledge_graph(
    records: Iterable[dict[str, Any]],
    *,
    action: str = "report",
    node_id: str | None = None,
    relation: str | None = None,
    domain: str | None = None,
    start: str | None = None,
    end: str | None = None,
) -> dict[str, Any]:
    """Build a graph only from explicit canonical relation declarations.

    No relationship is inferred from text, formulas, shared provenance or retrieval rank.
    """
    normalized = [normalize_record(item) for item in records]
    by_id: dict[str, dict[str, Any]] = {}
    for record in normalized:
        if record["id"] in by_id:
            raise ValueError(f"duplicate canonical record id: {record['id']}")
        by_id[record["id"]] = record

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    fingerprints: dict[str, str] = {}
    source_nodes: dict[str, dict[str, Any]] = {}
    skipped_relations: list[dict[str, str]] = []

    for record in normalized:
        rid = record["id"]
        domains = record.get("domain", [])
        nodes.append({
            "id": rid, "type": _NODE_TYPE[record["type"]],
            "domains": domains, "canonical_type": record["type"],
            "status": record["status"],
        })
        fingerprints[rid] = record_fingerprint(record)
        for provenance in record["provenance"]:
            sid = provenance["source_id"]
            source_nodes.setdefault(sid, {
                "id": "source:" + sid, "type": "source",
                "domains": domains, "canonical_source_id": sid,
            })

    nodes.extend(source_nodes.values())

    for record in normalized:
        source_id = record["id"]
        for item in record.get("relations", []):
            rel = item["relation"]
            target_id = item["target_id"]
            status = _EDGE_STATUSES[record["status"]]
            if rel not in {
                "uses_variable", "derived_from", "supports", "contradicts",
                "depends_on", "candidate_equivalent", "structurally_analogous",
                "applies_under", "refutes",
            }:
                skipped_relations.append({
                    "source_id": source_id, "target_id": target_id,
                    "relation": rel, "reason": "unsupported_graph_relation",
                })
                continue
            if rel == "candidate_equivalent" and status == "verified":
                raise ValueError(
                    f"record {source_id} declares candidate_equivalent with verified status; "
                    "review the relation explicitly before graph construction"
                )
            edges.append({
                "id": _edge_id(source_id, rel, target_id),
                "source": source_id, "target": target_id,
                "relation": rel, "status": status,
                "source_refs": [
                    {"source_id": p["source_id"], "claim_or_support": p["claim_or_support"]}
                    for p in record["provenance"]
                ],
                "assumptions": record.get("assumptions", []),
                "scope": {"domains": record.get("domain", [])},
            })

    graph = KnowledgeGraph(nodes, edges)
    if action == "report":
        result: dict[str, Any] = graph_to_dict(graph.report())
    elif action == "neighbors":
        result = {"results": graph.neighbors(node_id, relation=relation, domain=domain)}
    elif action == "path":
        if start is None or end is None:
            raise ValueError("path action requires start and end")
        result = {"path": graph.path(start, end)}
    elif action == "conflicts":
        result = {"results": graph.conflicts()}
    else:
        raise ValueError(f"unsupported graph action: {action}")

    return {
        "status": "completed",
        "schema_version": "1.0",
        "action": action,
        "graph": result,
        "node_fingerprints": fingerprints,
        "skipped_relations": skipped_relations,
        "limitations": [
            "Only explicit canonical relations are converted; no edges are inferred from text or retrieval similarity.",
            "Provenance is retained as source references, not upgraded to independently verified evidence nodes.",
            "Graph paths show declared connectivity, not proof, equivalence, causality or valid inference.",
            "Canonical record status is mapped conservatively to graph edge status; it does not validate the relation itself.",
            "This adapter is stateless and does not load or mutate repository snapshots.",
        ],
    }
