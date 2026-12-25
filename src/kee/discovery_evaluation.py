"""Run-level evaluation for the KEE discovery and evidence workflow (M034)."""
from __future__ import annotations
from hashlib import sha256
import json
from typing import Any

ALGORITHM_VERSION = "0.34.0"

def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)

def _digest(value: Any) -> str:
    return sha256(_canonical(value).encode("utf-8")).hexdigest()

def _section(name: str, report: Any) -> dict[str, Any]:
    if report is None:
        return {"name": name, "status": "not_provided", "applicable": None, "metrics": {}, "issues": ["未提供该阶段报告，不能评估。"]}
    if not isinstance(report, dict):
        return {"name": name, "status": "invalid_input", "applicable": True, "metrics": {}, "issues": ["阶段报告必须是对象。"]}
    status = report.get("status")
    issues = []
    if not isinstance(status, str) or not status:
        issues.append("缺少可识别的阶段status。")
    if status in {"failed", "error", "integrity_failure"}:
        issues.append("阶段报告标记为失败或完整性异常。")
    return {"name": name, "status": status if isinstance(status, str) else "unknown", "applicable": True, "metrics": {}, "issues": issues, "report_sha256": _digest(report)}

def evaluate_discovery_run(discovery_report: dict[str, Any], *, retrieval_evaluation: dict[str, Any] | None = None, specialist_reports: dict[str, Any] | None = None, input_snapshot: dict[str, Any] | None = None, store: Any = None, run_id: str | None = None, recorded_at: str | None = None) -> dict[str, Any]:
    """Evaluate an existing run artifact; never rerun stages or promote knowledge."""
    if not isinstance(discovery_report, dict):
        raise ValueError("discovery_report must be an object")
    if specialist_reports is not None and not isinstance(specialist_reports, dict):
        raise ValueError("specialist_reports must be an object")
    if input_snapshot is not None and not isinstance(input_snapshot, dict):
        raise ValueError("input_snapshot must be an object")
    sections = [_section("discovery", discovery_report)]
    retrieval = _section("retrieval_quality", retrieval_evaluation)
    if retrieval_evaluation is not None:
        raw = retrieval_evaluation.get("metrics", {}) if isinstance(retrieval_evaluation, dict) else {}
        retrieval["metrics"] = {k: raw[k] for k in ("precision_at_k", "recall_at_k", "reciprocal_rank", "ndcg_at_k") if isinstance(raw, dict) and k in raw}
    sections.append(retrieval)
    specialists = specialist_reports or {}
    for name in sorted(specialists):
        sections.append(_section(f"specialist:{name}", specialists[name]))
    gaps = discovery_report.get("research_gaps", [])
    gaps_valid = isinstance(gaps, list) and all(isinstance(x, str) for x in gaps)
    graph = discovery_report.get("knowledge_graph", {})
    trace = discovery_report.get("trace", {})
    retrieval_part = discovery_report.get("retrieval", {})
    retrieved = retrieval_part.get("retrieval", {}).get("results", []) if isinstance(retrieval_part, dict) else []
    conflicts = graph.get("conflicts", []) if isinstance(graph, dict) else []
    trace_valid = isinstance(trace, dict) and isinstance(trace.get("input_sha256"), str) and len(trace["input_sha256"]) == 64
    metrics = {
        "retrieved_record_count": len(retrieved) if isinstance(retrieved, list) else None,
        "declared_graph_edge_count": graph.get("edge_count") if isinstance(graph, dict) else None,
        "conflict_count": len(conflicts) if isinstance(conflicts, list) else None,
        "research_gap_count": len(gaps) if gaps_valid else None,
        "trace_input_fingerprint_present": trace_valid,
        "specialist_report_count": len(specialists),
    }
    issues = []
    if not trace_valid: issues.append("缺少有效格式的输入指纹；运行溯源不完整。")
    if not gaps_valid: issues.append("research_gaps缺失或格式无效。")
    if not isinstance(retrieved, list): issues.append("检索结果结构无效，无法统计检索数量。")
    if isinstance(conflicts, list) and conflicts: issues.append("发现显式冲突关系，需人工复核。")
    if isinstance(gaps, list) and gaps: issues.append("发现研究缺口，当前结果不构成完整知识闭环。")
    missing = sum(1 for item in sections if item["status"] == "not_provided")
    failed = sum(1 for item in sections if item["status"] in {"failed", "error", "integrity_failure", "invalid_input"})
    status = "evaluation_failed" if failed else "qualified" if missing or issues else "evaluated"
    report = {
        "status": status, "algorithm_version": ALGORITHM_VERSION, "metrics": metrics,
        "section_count": len(sections), "applicable_section_count": sum(1 for x in sections if x["applicable"] is True),
        "missing_section_count": missing, "failed_section_count": failed, "sections": sections, "issues": issues,
        "input_sha256": _digest(input_snapshot if input_snapshot is not None else trace),
        "discovery_report_sha256": _digest(discovery_report),
        "limitations": [
            "本模块只评估调用方提供的运行报告，不重新执行检索、验证或证据分析。",
            "未提供的阶段标记为not_provided，不按零分或成功处理。",
            "检索质量指标仅在提供独立标注的评估报告时适用；不将不同指标合成为智能分数。",
            "报告结构和哈希完整性不证明事实正确、证据独立或结论有效。",
            "本模块不升级知识状态、不解决证据冲突、不修改代码或知识目录。",
        ],
    }
    if store is not None:
        if not isinstance(run_id, str) or not run_id.strip(): raise ValueError("run_id is required when store is supplied")
        if not isinstance(recorded_at, str) or not recorded_at.strip(): raise ValueError("recorded_at is required when store is supplied")
        problem = discovery_report.get("problem")
        if not isinstance(problem, dict): raise ValueError("discovery_report.problem is required to persist a run")
        store.append_run(
            run_id=run_id, query=str(problem.get("structured_problem", "KEE discovery run")),
            input_snapshot=input_snapshot if input_snapshot is not None else {"trace": trace},
            output_snapshot=report,
            algorithm_versions={"m034": ALGORITHM_VERSION, "discovery": str(discovery_report.get("algorithm_version", "unknown"))},
            recorded_at=recorded_at,
        )
        report["persistence"] = {"status": "appended", "run_id": run_id}
    else:
        report["persistence"] = {"status": "not_requested"}
    return report
