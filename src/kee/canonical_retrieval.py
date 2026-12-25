"""Canonical-record adapter for the existing deterministic formula/model registry (M030)."""
from __future__ import annotations

from typing import Any, Iterable

from .knowledge_contract import normalize_record, record_fingerprint
from .registry import KnowledgeRegistry, retrieval_report_to_dict


def _registry_record(record: dict[str, Any]) -> dict[str, Any] | None:
    """Map a canonical formula/model record without inventing scientific content."""
    if record["type"] not in {"formula", "model"}:
        return None
    content = record["content"]
    if isinstance(content, dict):
        expression = content.get("expression") or content.get("formula")
        title = content.get("title") or record["id"]
        keywords = content.get("keywords", [])
        validity = content.get("validity", {})
    elif isinstance(content, str):
        expression = content.strip()
        title = record["id"]
        keywords = []
        validity = {}
    else:
        return None
    if not isinstance(expression, str) or not expression.strip():
        return None
    domains = record.get("domain", [])
    symbols = record.get("symbols", [])
    generated_keywords = list(keywords) if isinstance(keywords, list) else []
    generated_keywords.extend(domains)
    generated_keywords.extend(
        f"{item.get('symbol', '')} {item.get('meaning', '')}"
        for item in symbols if isinstance(item, dict)
    )
    provenance = [
        {**item, "source_id": item["source_id"], "claim_or_support": item["claim_or_support"]}
        for item in record["provenance"]
    ]
    return {
        "id": record["id"],
        "type": record["type"],
        "title": str(title),
        "domain": domains,
        "keywords": [str(item) for item in generated_keywords if str(item).strip()],
        "expression": expression,
        "symbols": symbols,
        "assumptions": record.get("assumptions", []),
        "validity": validity if isinstance(validity, dict) else {},
        "status": record["status"],
        "provenance": provenance,
    }


def search_canonical_records(
    records: Iterable[dict[str, Any]],
    query: str,
    *,
    domains: Iterable[str] = (),
    types: Iterable[str] = ("formula", "model"),
    limit: int = 10,
    min_score: float = 0.0,
    include_provisional: bool = True,
    include_hypotheses: bool = False,
) -> dict[str, Any]:
    """Search validated canonical records through the existing inverted index.

    Only formula/model records with an explicit expression are indexable.
    Hypothesis-status records are excluded unless explicitly opted in.
    Original IDs, statuses, provenance and canonical fingerprints are returned.
    """
    domain_filters = tuple(domains)
    type_filters = tuple(types)
    normalized = [normalize_record(item) for item in records]
    seen: set[str] = set()
    indexed: list[dict[str, Any]] = []
    fingerprints: dict[str, str] = {}
    skipped: list[dict[str, str]] = []
    allowed_statuses = {"verified", "provisional"}
    if include_hypotheses:
        allowed_statuses.add("hypothesis")
    allowed_types = set(type_filters)
    for record in normalized:
        rid = record["id"]
        if rid in seen:
            raise ValueError(f"duplicate canonical record id: {rid}")
        seen.add(rid)
        if record["type"] not in allowed_types or record["type"] not in {"formula", "model"}:
            skipped.append({"id": rid, "reason": "unsupported_retrieval_type"})
            continue
        if record["status"] not in allowed_statuses:
            skipped.append({"id": rid, "reason": f"status_excluded:{record['status']}"})
            continue
        adapted = _registry_record(record)
        if adapted is None:
            skipped.append({"id": rid, "reason": "missing_explicit_expression"})
            continue
        indexed.append(adapted)
        fingerprints[rid] = record_fingerprint(record)

    registry = KnowledgeRegistry(indexed, version="canonical-records")
    report = retrieval_report_to_dict(registry.search_report(
        query, domains=domain_filters, types=type_filters, limit=limit,
        min_score=min_score, include_provisional=include_provisional,
    ))
    results = []
    for candidate in report["results"]:
        results.append({
            **candidate,
            "canonical_id": candidate["id"],
            "canonical_fingerprint": fingerprints[candidate["id"]],
        })
    return {
        "status": "completed",
        "schema_version": "1.0",
        "catalog_version": report["catalog_version"],
        "indexed_record_count": len(indexed),
        "skipped_records": skipped,
        "retrieval": {**report, "results": results},
        "limitations": [
            "This adapter reuses lexical/domain ranking; it does not perform embedding or semantic search.",
            "Only canonical formula/model records with explicit expressions are indexed; facts, laws and other types are not coerced.",
            "Hypothesis-status records are excluded by default; provisional records remain controlled by include_provisional.",
            "A canonical fingerprint proves content identity, not factual correctness.",
            "Ranking scores are not relevance probabilities; retrieval does not establish equivalence, causality or applicability.",
        ],
    }
