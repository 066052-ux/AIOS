"""Labeled evaluation for canonical-record retrieval (M033)."""
from __future__ import annotations

from hashlib import sha256
from math import log2
import json
from typing import Any, Iterable

from .canonical_retrieval import search_canonical_records
from .knowledge_contract import normalize_record

ALGORITHM_VERSION = "0.33.0"


def evaluate_canonical_retrieval(
    records: Iterable[dict[str, Any]],
    cases: Iterable[dict[str, Any]],
    *,
    k: int = 5,
    domains: Iterable[str] = (),
    include_provisional: bool = True,
) -> dict[str, Any]:
    """Evaluate canonical retrieval against caller-supplied relevance labels.

    Labels are the evaluation oracle. This function does not infer relevance,
    tune ranking weights, or treat retrieval scores as probabilities.
    """
    if not isinstance(k, int) or isinstance(k, bool) or k < 1:
        raise ValueError("k must be a positive integer")
    normalized = [normalize_record(item) for item in records]
    case_list = list(cases)
    if not case_list:
        raise ValueError("at least one labeled query case is required")

    eligible_ids = {
        item["id"] for item in normalized
        if item["type"] in {"formula", "model"}
        and item["status"] in ({"verified", "provisional"} if include_provisional else {"verified"})
        and isinstance(item["content"], (str, dict))
        and (isinstance(item["content"], str) or bool(item["content"].get("expression") or item["content"].get("formula")))
    }
    rows: list[dict[str, Any]] = []
    for index, case in enumerate(case_list):
        if not isinstance(case, dict):
            raise ValueError(f"case {index} must be an object")
        query = case.get("query")
        relevant = case.get("relevant_ids")
        if not isinstance(query, str) or not query.strip():
            raise ValueError(f"case {index} requires a non-empty query")
        if not isinstance(relevant, list) or not relevant or any(not isinstance(x, str) or not x for x in relevant):
            raise ValueError(f"case {index} requires non-empty relevant_ids")
        if len(set(relevant)) != len(relevant):
            raise ValueError(f"case {index} relevant_ids must be unique")
        unknown = sorted(set(relevant) - {item["id"] for item in normalized})
        if unknown:
            raise ValueError(f"case {index} labels reference unknown record ids: {unknown}")
        eligible_relevant = set(relevant) & eligible_ids
        if not eligible_relevant:
            raise ValueError(f"case {index} has no eligible relevant records under the evaluation policy")
        case_domains = case.get("domains", list(domains))
        if not isinstance(case_domains, list) or any(not isinstance(x, str) for x in case_domains):
            raise ValueError(f"case {index} domains must be a list of strings")
        report = search_canonical_records(
            normalized, query, domains=case_domains, limit=k,
            include_provisional=include_provisional,
        )
        ranked = [item["canonical_id"] for item in report["retrieval"]["results"]]
        hits = [1 if rid in eligible_relevant else 0 for rid in ranked]
        hit_count = sum(hits)
        reciprocal_rank = next((1.0 / rank for rank, hit in enumerate(hits, 1) if hit), 0.0)
        dcg = sum(hit / log2(rank + 1) for rank, hit in enumerate(hits, 1))
        ideal_count = min(len(eligible_relevant), k)
        idcg = sum(1.0 / log2(rank + 1) for rank in range(1, ideal_count + 1))
        rows.append({
            "query": query,
            "domains": case_domains,
            "relevant_ids": sorted(eligible_relevant),
            "ranked_ids": ranked,
            "precision_at_k": round(hit_count / k, 4),
            "recall_at_k": round(hit_count / len(eligible_relevant), 4),
            "reciprocal_rank": round(reciprocal_rank, 4),
            "ndcg_at_k": round(dcg / idcg if idcg else 0.0, 4),
            "hit": bool(hit_count),
            "empty_result": not ranked,
            "eligible_relevant_count": len(eligible_relevant),
        })

    metric_names = ("precision_at_k", "recall_at_k", "reciprocal_rank", "ndcg_at_k")
    count = len(rows)
    metrics = {name: round(sum(row[name] for row in rows) / count, 4) for name in metric_names}
    payload = {
        "algorithm_version": ALGORITHM_VERSION,
        "k": k,
        "include_provisional": include_provisional,
        "cases": [{"query": row["query"], "domains": row["domains"],
                   "relevant_ids": row["relevant_ids"]} for row in rows],
        "record_fingerprints": sorted(
            sha256(json.dumps(item, ensure_ascii=False, sort_keys=True,
                              separators=(",", ":"), allow_nan=False).encode()).hexdigest()
            for item in normalized
        ),
    }
    by_domain: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        keys = row["domains"] or ["__unspecified__"]
        for domain in keys:
            by_domain.setdefault(domain, []).append(row)
    domain_metrics = {
        domain: {
            "query_count": len(group),
            "recall_at_k": round(sum(x["recall_at_k"] for x in group) / len(group), 4),
            "reciprocal_rank": round(sum(x["reciprocal_rank"] for x in group) / len(group), 4),
            "hit_rate": round(sum(x["hit"] for x in group) / len(group), 4),
        }
        for domain, group in sorted(by_domain.items())
    }
    return {
        "status": "evaluated",
        "algorithm_version": ALGORITHM_VERSION,
        "benchmark_sha256": sha256(json.dumps(payload, ensure_ascii=False, sort_keys=True,
                                                separators=(",", ":"), allow_nan=False).encode()).hexdigest(),
        "record_count": len(normalized),
        "eligible_record_count": len(eligible_ids),
        "query_count": count,
        "k": k,
        "metrics": metrics,
        "hit_rate": round(sum(row["hit"] for row in rows) / count, 4),
        "empty_result_rate": round(sum(row["empty_result"] for row in rows) / count, 4),
        "domain_metrics": domain_metrics,
        "results": rows,
        "limitations": [
            "评估依赖调用方提供的相关性标签；标签质量决定指标可信度。",
            "未提供独立训练/测试基准划分时，不得据此调参后宣称泛化性能。",
            "Precision@k 的分母固定为 k，即使实际返回结果少于 k。",
            "检索排名分数不是相关性概率；本模块不校准概率、不自动调整排序权重。",
            "不同记录集、标签集、过滤策略或 k 值之间的指标不可直接视为同条件比较。",
        ],
    }
