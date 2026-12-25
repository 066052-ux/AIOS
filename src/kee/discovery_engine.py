"""Unified end-to-end discovery over caller-supplied canonical knowledge (M032)."""
from __future__ import annotations

from hashlib import sha256
import json
from typing import Any, Iterable

from .core import KEEEngine, KEERequest
from .canonical_retrieval import search_canonical_records
from .canonical_graph import build_canonical_knowledge_graph

ALGORITHM_VERSION = "0.32.0"


def _digest(value: Any) -> str:
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False)
    return sha256(raw.encode("utf-8")).hexdigest()


def discover_knowledge(
    query: str,
    records: Iterable[dict[str, Any]],
    *,
    domains: Iterable[str] = (),
    limit: int = 10,
    include_provisional: bool = True,
    include_hypotheses: bool = False,
) -> dict[str, Any]:
    """Structure a question, retrieve canonical formulas/models and inspect declared graph links.

    The function is deterministic and offline. It never infers undeclared graph edges,
    invents evidence, runs arbitrary expressions, or promotes knowledge status.
    """
    if not isinstance(query, str) or not query.strip():
        raise ValueError("query must be a non-empty string")
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 100:
        raise ValueError("limit must be an integer between 1 and 100")
    record_list = list(records)
    domain_list = list(domains)
    if any(not isinstance(item, str) for item in domain_list):
        raise ValueError("domains must contain only strings")

    problem = KEEEngine().run(KEERequest(
        query=query, context={"domains": domain_list}
    ))
    retrieval = search_canonical_records(
        record_list, query, domains=domain_list, limit=limit,
        include_provisional=include_provisional,
        include_hypotheses=include_hypotheses,
    )
    graph = build_canonical_knowledge_graph(record_list, action="report")

    retrieved_ids = {
        item.get("canonical_id") for item in retrieval["retrieval"]["results"]
    }
    declared_edges = graph["graph"].get("edges", [])
    related_edges = [
        edge for edge in declared_edges
        if edge.get("source") in retrieved_ids or edge.get("target") in retrieved_ids
    ]
    conflicts = [
        edge for edge in declared_edges
        if edge.get("status") == "conflicted"
        or edge.get("relation") in {"contradicts", "refutes"}
    ]
    gaps: list[str] = []
    if not retrieval["retrieval"]["results"]:
        gaps.append("没有检索到匹配的公式或模型；需要补充可信知识记录或调整检索词。")
    if not related_edges:
        gaps.append("检索结果没有可见的显式图谱关联；不能据此推断不存在关联。")
    if conflicts:
        gaps.append("发现显式冲突/反驳关系；需要检查来源、适用范围和证据时效。")
    if retrieval["skipped_records"]:
        gaps.append("部分知识记录未进入检索；请检查类型、状态或是否缺少显式表达式。")

    trace = {
        "algorithm_version": ALGORITHM_VERSION,
        "input_sha256": _digest({
            "query": query.strip(), "domains": domain_list,
            "records": record_list, "limit": limit,
            "include_provisional": include_provisional,
            "include_hypotheses": include_hypotheses,
        }),
        "retrieved_record_ids": sorted(retrieved_ids),
        "retrieval_catalog_version": retrieval["catalog_version"],
        "record_fingerprints": retrieval["retrieval"]["results"],
        "graph_node_fingerprints": graph["node_fingerprints"],
    }
    return {
        "status": "qualified" if conflicts or gaps else "completed",
        "algorithm_version": ALGORITHM_VERSION,
        "problem": {
            "task_type": problem.task_type,
            "structured_problem": problem.problem,
            "next_actions": list(problem.next_actions),
            "limitations": list(problem.limitations),
        },
        "retrieval": retrieval,
        "knowledge_graph": {
            "node_count": len(graph["graph"].get("nodes", [])),
            "edge_count": len(declared_edges),
            "related_edges": related_edges,
            "conflicts": conflicts,
            "limitations": graph["limitations"],
        },
        "research_gaps": gaps,
        "trace": trace,
        "limitations": [
            "仅使用调用方传入的canonical records；不联网、不访问外部数据源。",
            "检索仅覆盖显式公式/模型表达式，词法排名不等于相关性概率。",
            "图谱只读取显式声明关系；关联路径不证明事实、等价、因果或可迁移性。",
            "本模块不执行公式代码、不生成未经证实的证据，也不改变知识状态。",
            "本次运行是无状态计算；持久化须由KnowledgeRepository/SQLite host显式完成。",
        ],
    }
