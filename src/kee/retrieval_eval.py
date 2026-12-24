"""Offline, labeled retrieval evaluation metrics for the local KEE registry."""
from __future__ import annotations

from math import log2
from typing import Any, Iterable

from .registry import KnowledgeRegistry


def evaluate_retrieval(
    registry: KnowledgeRegistry,
    cases: Iterable[dict[str, Any]],
    *,
    k: int = 5,
) -> dict[str, Any]:
    if not isinstance(k, int) or isinstance(k, bool) or k < 1:
        raise ValueError("k must be a positive integer")
    items = list(cases)
    if not items:
        raise ValueError("at least one labeled query case is required")
    results = []
    for index, case in enumerate(items):
        if not isinstance(case, dict):
            raise ValueError(f"case {index} must be an object")
        query = case.get("query")
        relevant = case.get("relevant_ids")
        if not isinstance(query, str) or not query.strip():
            raise ValueError(f"case {index} requires a non-empty query")
        if not isinstance(relevant, list) or not relevant or any(not isinstance(x, str) or not x for x in relevant):
            raise ValueError(f"case {index} requires non-empty relevant_ids")
        relevant_set = set(relevant)
        ranked = registry.search(query, domains=case.get("domains", []), limit=k)
        ranked_ids = [item.id for item in ranked]
        hits = [1 if rid in relevant_set else 0 for rid in ranked_ids]
        hit_count = sum(hits)
        precision = hit_count / k
        recall = hit_count / len(relevant_set)
        reciprocal_rank = next((1.0 / rank for rank, hit in enumerate(hits, 1) if hit), 0.0)
        dcg = sum(hit / log2(rank + 1) for rank, hit in enumerate(hits, 1))
        ideal_hits = min(len(relevant_set), k)
        idcg = sum(1.0 / log2(rank + 1) for rank in range(1, ideal_hits + 1))
        results.append({
            "query": query,
            "relevant_ids": sorted(relevant_set),
            "ranked_ids": ranked_ids,
            "precision_at_k": round(precision, 4),
            "recall_at_k": round(recall, 4),
            "reciprocal_rank": round(reciprocal_rank, 4),
            "ndcg_at_k": round(dcg / idcg if idcg else 0.0, 4),
        })
    count = len(results)
    metric_names = ("precision_at_k", "recall_at_k", "reciprocal_rank", "ndcg_at_k")
    averages = {name: round(sum(row[name] for row in results) / count, 4) for name in metric_names}
    return {
        "status": "evaluated",
        "catalog_version": registry.version,
        "query_count": count,
        "k": k,
        "metrics": averages,
        "results": results,
        "limitations": [
            "Metrics are only as representative as the supplied labeled queries and relevance judgments.",
            "Small benchmark sets are diagnostic and do not establish general retrieval quality.",
            "Changing catalog contents or ranking rules requires rerunning the same versioned benchmark.",
            "Precision@k uses k as denominator even when fewer than k candidates are returned.",
        ],
    }
