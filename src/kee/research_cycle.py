"""Bounded, auditable local-knowledge research cycle (M016).

This module coordinates retrieval, cross-domain matching, hypothesis generation
and optional caller-supplied assessment. It does not browse the web or invent evidence.
"""
from __future__ import annotations

from dataclasses import asdict
from hashlib import sha256
import json
from typing import Any

from .hypothesis import assess_hypothesis, generate_hypotheses
from .knowledge_fusion import discover_knowledge_relations
from .registry import KnowledgeRegistry

ALGORITHM_VERSION = "0.16.0"


def _digest(value: Any) -> str:
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return sha256(raw.encode("utf-8")).hexdigest()


def run_research_cycle(
    query: str,
    *,
    domains: list[str] | None = None,
    registry: KnowledgeRegistry | None = None,
    supplemental_records: list[dict[str, Any]] | None = None,
    limit: int = 10,
    min_structure_similarity: float = 0.75,
    min_semantic_similarity: float = 0.25,
    assessments: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run a deterministic, bounded cycle over local catalog records and explicit inputs."""
    if not isinstance(query, str) or not query.strip():
        raise ValueError("query must be a non-empty string")
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 50:
        raise ValueError("limit must be an integer between 1 and 50")
    if domains is None:
        domains = []
    if not isinstance(domains, list) or any(not isinstance(x, str) for x in domains):
        raise ValueError("domains must be a list of strings")
    if supplemental_records is None:
        supplemental_records = []
    if not isinstance(supplemental_records, list) or any(not isinstance(x, dict) for x in supplemental_records):
        raise ValueError("supplemental_records must be a list of objects")
    if assessments is None:
        assessments = {}
    if not isinstance(assessments, dict):
        raise ValueError("assessments must be an object keyed by hypothesis id")

    catalog = registry or KnowledgeRegistry.default()
    retrieval = catalog.search_report(query, domains=domains, limit=limit, include_provisional=True)
    retrieved_records = []
    for candidate in retrieval.results:
        item = asdict(candidate)
        item["domain"] = list(item.pop("domains"))
        item["symbols"] = list(item.get("symbols", []))
        item["provenance"] = list(item.get("provenance", []))
        item["assumptions"] = list(item.get("assumptions", []))
        retrieved_records.append(item)

    combined = retrieved_records + supplemental_records
    fusion = discover_knowledge_relations(
        combined,
        min_structure_similarity=min_structure_similarity,
        min_semantic_similarity=min_semantic_similarity,
    ) if len(combined) >= 2 else {
        "status": "no_candidate_found", "parsed_count": 0, "rejected": [],
        "relation_count": 0, "relations": [],
        "limitations": ["At least two eligible formula/model records are required for cross-domain matching."],
    }
    generated = generate_hypotheses(fusion["relations"])
    assessments_out = []
    by_id = {item["hypothesis_id"]: item for item in generated["hypotheses"]}
    unknown_assessment_ids = sorted(set(assessments) - set(by_id))
    for hypothesis_id, payload in assessments.items():
        if hypothesis_id not in by_id:
            continue
        if not isinstance(payload, dict):
            raise ValueError(f"assessment for {hypothesis_id} must be an object")
        record = payload.get("record", by_id[hypothesis_id])
        if not isinstance(record, dict) or record.get("hypothesis_id") != hypothesis_id:
            raise ValueError(f"assessment record id must match mapping key: {hypothesis_id}")
        assessments_out.append(assess_hypothesis(
            record,
            evidence=payload.get("evidence", []),
            numeric_tests=payload.get("numeric_tests", []),
        ))

    gaps = []
    if not retrieval.results:
        gaps.append("No local catalog records matched the query; add trusted sources or broaden the query.")
    if not fusion["relations"]:
        gaps.append("No cross-domain structural analogy met the configured structure, semantic and unit/dimension thresholds.")
    if generated["hypotheses"]:
        gaps.append("Generated hypotheses need domain-reviewed quantitative predictions and justified falsification tolerances.")
    if generated["hypotheses"] and not assessments_out:
        gaps.append("No evidence or independent prediction tests were supplied; all generated hypotheses remain unassessed.")

    status = "hypotheses_ready" if generated["hypotheses"] else (
        "knowledge_retrieved_no_hypothesis" if retrieval.results else "insufficient_local_knowledge"
    )
    if assessments_out and any(x["status"] == "rejected" for x in assessments_out):
        status = "counterexample_found"
    elif assessments_out and any(x["status"] == "conflicted" for x in assessments_out):
        status = "evidence_conflicted"
    elif assessments_out:
        status = "assessments_completed"

    input_payload = {
        "query": query, "domains": domains, "catalog_version": retrieval.catalog_version,
        "retrieved_ids": [x.id for x in retrieval.results],
        "supplemental_records": supplemental_records,
        "thresholds": [min_structure_similarity, min_semantic_similarity],
        "assessments": assessments,
    }
    return {
        "status": status,
        "algorithm_version": ALGORITHM_VERSION,
        "query": query.strip(),
        "retrieval": {
            "catalog_version": retrieval.catalog_version,
            "catalog_size": retrieval.catalog_size,
            "query_terms": list(retrieval.query_terms),
            "candidate_count": retrieval.candidate_count,
            "returned_count": retrieval.returned_count,
            "candidates": [asdict(x) for x in retrieval.results],
            "limitations": list(retrieval.limitations),
        },
        "fusion": fusion,
        "hypothesis_generation": generated,
        "assessments": assessments_out,
        "unknown_assessment_ids": unknown_assessment_ids,
        "research_gaps": gaps,
        "next_actions": [
            "Review each candidate relation and verify variable meanings, units, assumptions and boundary conditions.",
            "Specify measurable predictions before running numerical tests.",
            "Collect independent supporting and refuting evidence with source provenance.",
            "Search deliberately for counterexamples before considering any knowledge lifecycle proposal.",
        ] if generated["hypotheses"] else [
            "Improve catalog coverage with source-backed records and rerun the bounded cycle."
        ],
        "input_sha256": _digest(input_payload),
        "limitations": [
            "This is a bounded local-catalog cycle, not autonomous web research or an LLM agent.",
            "Only retrieved catalog records and explicitly supplied supplemental records are examined.",
            "The cycle never invents predictions, observations, evidence, units or source provenance.",
            "Structural similarity does not establish mathematical equivalence, transferability or causation.",
            "No hypothesis is promoted to verified knowledge; human review and independent validation remain required.",
        ],
    }
