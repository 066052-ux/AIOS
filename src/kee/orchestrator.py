"""Deterministic, demand-driven orchestration across KEE capabilities."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from time import perf_counter
from typing import Any

from .core import KEEEngine, KEERequest, TaskType
from .discovery import Observation, discover_patterns, report_to_dict as discovery_to_dict
from .evolution import process_evolution
from .knowledge_graph import query_graph
from .knowledge_lifecycle import KnowledgeLifecycle, lifecycle_to_dict
from .knowledge_fusion import discover_knowledge_relations
from .hypothesis import generate_hypotheses, assess_hypothesis
from .research_cycle import run_research_cycle
from .holdout import evaluate_holdout
from .cross_validation import evaluate_cross_validation
from .applicability import assess_model_applicability
from .evidence_quality import assess_evidence_quality
from .evidence_reconciliation import reconcile_evidence
from .evidence_calibration import calibrate_source_performance
from .evidence_fusion import analyze_evidence_fusion
from .knowledge_monitor import monitor_knowledge_updates
from .impact_analysis import propagate_revalidation_impact
from .inference_ledger import InferenceLedger
from .registry import KnowledgeRegistry
from .retrieval_eval import evaluate_retrieval
from .synthesis import Claim, Evidence, report_to_dict as synthesis_to_dict, synthesize
from .validation import validate_formula
from .composition import compose_models, report_to_dict as composition_to_dict


@dataclass(frozen=True)
class StepResult:
    name: str
    status: str
    duration_ms: float
    output: Any
    error: str | None = None


def _step(name: str, fn) -> StepResult:
    started = perf_counter()
    try:
        output = fn()
        status = str(output.get("status", "completed")) if isinstance(output, dict) else "completed"
        return StepResult(name, status, round((perf_counter() - started) * 1000, 3), output)
    except (ValueError, TypeError, KeyError) as exc:
        return StepResult(name, "failed", round((perf_counter() - started) * 1000, 3), None, str(exc))


def run_pipeline(payload: dict[str, Any], *, registry: KnowledgeRegistry | None = None) -> dict[str, Any]:
    """Run only explicitly requested specialist stages; never invent missing inputs."""
    if not isinstance(payload, dict):
        raise ValueError("pipeline payload must be an object")
    query = payload.get("query")
    if not isinstance(query, str) or not query.strip():
        raise ValueError("pipeline requires a non-empty query")

    domains = payload.get("domains", [])
    if not isinstance(domains, list) or any(not isinstance(x, str) for x in domains):
        raise ValueError("domains must be a list of strings")
    raw_task = payload.get("task_type")
    task = TaskType(raw_task) if raw_task else None
    base = KEEEngine().run(KEERequest(query=query, task_type=task, context={"domains": domains}))
    steps: list[StepResult] = [
        StepResult("structure", base.status, 0.0, {
            "task_type": base.task_type, "problem": base.problem,
            "next_actions": list(base.next_actions), "limitations": list(base.limitations),
        })
    ]

    retrieval = payload.get("retrieval", {})
    if retrieval is True:
        retrieval = {"enabled": True}
    if retrieval is not False and retrieval is not None:
        if not isinstance(retrieval, dict):
            raise ValueError("retrieval must be an object, boolean or null")
        if retrieval.get("enabled", False):
            def retrieve():
                catalog = registry or KnowledgeRegistry.default()
                report = catalog.search_report(
                    query, domains=domains,
                    types=retrieval.get("types", ["formula", "model"]),
                    limit=retrieval.get("limit", 5),
                    min_score=retrieval.get("min_score", 0.0),
                    include_provisional=retrieval.get("include_provisional", True),
                )
                result = {"status": "completed", "registry_size": catalog.size,
                          "catalog_version": report.catalog_version,
                          "query_terms": list(report.query_terms),
                          "candidate_count": report.candidate_count,
                          "returned_count": report.returned_count,
                          "candidates": [asdict(item) for item in report.results],
                          "limitations": list(report.limitations)}
                if retrieval.get("audit", False):
                    result["catalog_audit"] = catalog.audit()
                return result
            steps.append(_step("retrieval", retrieve))

    retrieval_evaluation = payload.get("retrieval_evaluation")
    if retrieval_evaluation is not None:
        def evaluate():
            if not isinstance(retrieval_evaluation, dict):
                raise ValueError("retrieval_evaluation must be an object")
            catalog = registry or KnowledgeRegistry.default()
            cases = retrieval_evaluation.get("cases")
            if cases is None:
                raise ValueError("retrieval_evaluation requires explicit labeled cases")
            return evaluate_retrieval(catalog, cases, k=retrieval_evaluation.get("k", 5))
        steps.append(_step("retrieval_evaluation", evaluate))

    validation = payload.get("validation")
    if validation is not None:
        def validate():
            if not isinstance(validation, dict):
                raise ValueError("validation must be an object")
            required = ("equation", "symbol_dimensions")
            if any(key not in validation for key in required):
                raise ValueError("validation requires equation and symbol_dimensions")
            return validate_formula(
                validation["equation"], validation["symbol_dimensions"],
                validation.get("constraints"), validation.get("values"))
        steps.append(_step("validation", validate))

    composition = payload.get("composition")
    if composition is not None:
        def compose():
            if not isinstance(composition, dict):
                raise ValueError("composition must be an object")
            report = compose_models(composition.get("models"), composition.get("connections"))
            return composition_to_dict(report)
        steps.append(_step("composition", compose))

    evidence_payload = payload.get("synthesis")
    if evidence_payload is not None:
        def assess():
            if not isinstance(evidence_payload, dict):
                raise ValueError("synthesis must be an object")
            claims = [Claim(**item) for item in evidence_payload.get("claims", [])]
            evidence = [Evidence(**item) for item in evidence_payload.get("evidence", [])]
            return synthesis_to_dict(synthesize(claims, evidence))
        steps.append(_step("synthesis", assess))

    discovery = payload.get("discovery")
    if discovery is not None:
        def discover():
            if not isinstance(discovery, dict):
                raise ValueError("discovery must be an object")
            points = [Observation(**item) for item in discovery.get("observations", [])]
            report = discover_patterns(
                points,
                min_r_squared=discovery.get("min_r_squared", 0.8),
                counterexample_tolerance=discovery.get("counterexample_tolerance", 0.05))
            return discovery_to_dict(report)
        steps.append(_step("discovery", discover))

    fusion = payload.get("knowledge_fusion")
    if fusion is not None:
        def fuse_knowledge():
            if not isinstance(fusion, dict):
                raise ValueError("knowledge_fusion must be an object")
            if "records" not in fusion:
                raise ValueError("knowledge_fusion requires explicit records")
            return discover_knowledge_relations(
                fusion["records"],
                min_structure_similarity=fusion.get("min_structure_similarity", 0.75),
                min_semantic_similarity=fusion.get("min_semantic_similarity", 0.25),
            )
        steps.append(_step("knowledge_fusion", fuse_knowledge))

    hypothesis_payload = payload.get("hypothesis")
    if hypothesis_payload is not None:
        def manage_hypothesis():
            if not isinstance(hypothesis_payload, dict):
                raise ValueError("hypothesis must be an object")
            if "relations" in hypothesis_payload:
                return generate_hypotheses(hypothesis_payload["relations"])
            if "record" in hypothesis_payload:
                return assess_hypothesis(
                    hypothesis_payload["record"],
                    evidence=hypothesis_payload.get("evidence", []),
                    numeric_tests=hypothesis_payload.get("numeric_tests", []),
                )
            raise ValueError("hypothesis requires relations or record")
        steps.append(_step("hypothesis", manage_hypothesis))

    research_cycle = payload.get("research_cycle")
    if research_cycle is not None:
        def run_bounded_research():
            if not isinstance(research_cycle, dict):
                raise ValueError("research_cycle must be an object")
            return run_research_cycle(
                query,
                domains=research_cycle.get("domains", domains),
                registry=registry,
                supplemental_records=research_cycle.get("supplemental_records", []),
                limit=research_cycle.get("limit", 10),
                min_structure_similarity=research_cycle.get("min_structure_similarity", 0.75),
                min_semantic_similarity=research_cycle.get("min_semantic_similarity", 0.25),
                assessments=research_cycle.get("assessments", {}),
            )
        steps.append(_step("research_cycle", run_bounded_research))

    holdout_evaluation = payload.get("holdout_evaluation")
    if holdout_evaluation is not None:
        def evaluate_holdout_stage():
            if not isinstance(holdout_evaluation, dict):
                raise ValueError("holdout_evaluation must be an object")
            if "training" not in holdout_evaluation or "holdout" not in holdout_evaluation:
                raise ValueError("holdout_evaluation requires training and holdout lists")
            return evaluate_holdout(
                holdout_evaluation["training"], holdout_evaluation["holdout"],
                min_r_squared=holdout_evaluation.get("min_r_squared", 0.8),
                counterexample_tolerance=holdout_evaluation.get("counterexample_tolerance", 0.05),
            )
        steps.append(_step("holdout_evaluation", evaluate_holdout_stage))

    cross_validation = payload.get("cross_validation")
    if cross_validation is not None:
        def evaluate_cross_validation_stage():
            if not isinstance(cross_validation, dict):
                raise ValueError("cross_validation must be an object")
            if "observations" not in cross_validation:
                raise ValueError("cross_validation requires explicit observations")
            return evaluate_cross_validation(
                cross_validation["observations"],
                folds=cross_validation.get("folds", 5),
                repeats=cross_validation.get("repeats", 3),
                seed=cross_validation.get("seed", 42),
                min_r_squared=cross_validation.get("min_r_squared", 0.8),
                counterexample_tolerance=cross_validation.get("counterexample_tolerance", 0.05),
            )
        steps.append(_step("cross_validation", evaluate_cross_validation_stage))

    evidence_quality = payload.get("evidence_quality")
    if evidence_quality is not None:
        steps.append(_step("evidence_quality", lambda: assess_evidence_quality(evidence_quality)))

    evidence_reconciliation = payload.get("evidence_reconciliation")
    if evidence_reconciliation is not None:
        def reconcile_evidence_stage():
            if not isinstance(evidence_reconciliation, dict):
                raise ValueError("evidence_reconciliation must be an object")
            if "previous_records" not in evidence_reconciliation or "current_records" not in evidence_reconciliation:
                raise ValueError("evidence_reconciliation requires previous_records and current_records")
            return reconcile_evidence(
                evidence_reconciliation["previous_records"],
                evidence_reconciliation["current_records"],
                as_of=evidence_reconciliation.get("as_of"),
                freshness_days_by_domain=evidence_reconciliation.get("freshness_days_by_domain"),
                source_priority=evidence_reconciliation.get("source_priority"),
            )
        steps.append(_step("evidence_reconciliation", reconcile_evidence_stage))

    evidence_calibration = payload.get("evidence_calibration")
    if evidence_calibration is not None:
        def calibrate_evidence_stage():
            if not isinstance(evidence_calibration, dict):
                raise ValueError("evidence_calibration must be an object")
            if "adjudicated_records" not in evidence_calibration:
                raise ValueError("evidence_calibration requires adjudicated_records")
            return calibrate_source_performance(
                evidence_calibration["adjudicated_records"],
                min_samples=evidence_calibration.get("min_samples", 20),
                confidence_z=evidence_calibration.get("confidence_z", 1.96),
            )
        steps.append(_step("evidence_calibration", calibrate_evidence_stage))

    evidence_fusion = payload.get("evidence_fusion")
    if evidence_fusion is not None:
        def fuse_evidence_stage():
            if not isinstance(evidence_fusion, dict):
                raise ValueError("evidence_fusion must be an object")
            if "claims" not in evidence_fusion or "evidence" not in evidence_fusion:
                raise ValueError("evidence_fusion requires claims and evidence")
            return analyze_evidence_fusion(evidence_fusion["claims"], evidence_fusion["evidence"])
        steps.append(_step("evidence_fusion", fuse_evidence_stage))

    knowledge_monitor = payload.get("knowledge_monitor")
    if knowledge_monitor is not None:
        def monitor_knowledge_stage():
            if not isinstance(knowledge_monitor, dict):
                raise ValueError("knowledge_monitor must be an object")
            required = ("knowledge_records", "previous_evidence", "current_evidence")
            if any(key not in knowledge_monitor for key in required):
                raise ValueError("knowledge_monitor requires knowledge_records, previous_evidence and current_evidence")
            return monitor_knowledge_updates(
                knowledge_monitor["knowledge_records"],
                knowledge_monitor["previous_evidence"],
                knowledge_monitor["current_evidence"],
                as_of=knowledge_monitor.get("as_of"),
                freshness_days_by_domain=knowledge_monitor.get("freshness_days_by_domain"),
            )
        steps.append(_step("knowledge_monitor", monitor_knowledge_stage))

    inference_ledger = payload.get("inference_ledger")
    if inference_ledger is not None:
        def inference_ledger_stage():
            if not isinstance(inference_ledger, dict):
                raise ValueError("inference_ledger must be an object")
            if inference_ledger.get("action", "append") != "append":
                raise ValueError("pipeline ledger action must be append")
            runs = inference_ledger.get("runs")
            if not isinstance(runs, list):
                raise ValueError("inference_ledger requires a runs list")
            ledger = InferenceLedger()
            for run in runs:
                if not isinstance(run, dict):
                    raise ValueError("each inference ledger run must be an object")
                ledger.append_run(**run)
            report = ledger.verify_chain()
            report["entries"] = ledger.entries
            pair = inference_ledger.get("compare")
            if pair is not None:
                if not isinstance(pair, list) or len(pair) != 2:
                    raise ValueError("inference_ledger compare must contain exactly two run IDs")
                report["comparison"] = ledger.compare_runs(pair[0], pair[1])
            return report
        steps.append(_step("inference_ledger", inference_ledger_stage))

    impact_analysis = payload.get("impact_analysis")
    if impact_analysis is not None:
        def analyze_impact_stage():
            if not isinstance(impact_analysis, dict):
                raise ValueError("impact_analysis must be an object")
            if "knowledge_records" not in impact_analysis or "seed_record_ids" not in impact_analysis:
                raise ValueError("impact_analysis requires knowledge_records and seed_record_ids")
            return propagate_revalidation_impact(
                impact_analysis["knowledge_records"], impact_analysis["seed_record_ids"])
        steps.append(_step("impact_analysis", analyze_impact_stage))

    model_applicability = payload.get("model_applicability")
    if model_applicability is not None:
        def assess_applicability_stage():
            if not isinstance(model_applicability, dict):
                raise ValueError("model_applicability must be an object")
            if "model" not in model_applicability or "inputs" not in model_applicability:
                raise ValueError("model_applicability requires model and inputs")
            return assess_model_applicability(
                model_applicability["model"], model_applicability["inputs"],
                observed_counterexamples=model_applicability.get("observed_counterexamples", []),
            )
        steps.append(_step("model_applicability", assess_applicability_stage))

    graph = payload.get("knowledge_graph")
    if graph is not None:
        steps.append(_step("knowledge_graph", lambda: query_graph(graph)))

    lifecycle = payload.get("knowledge_lifecycle")
    if lifecycle is not None:
        def manage_knowledge_lifecycle():
            if not isinstance(lifecycle, dict):
                raise ValueError("knowledge_lifecycle must be an object")
            engine = KnowledgeLifecycle(lifecycle.get("records", []), version=lifecycle.get("version", 1))
            return lifecycle_to_dict(engine.report())
        steps.append(_step("knowledge_lifecycle", manage_knowledge_lifecycle))

    evolution = payload.get("evolution")
    if evolution is not None:
        steps.append(_step("evolution", lambda: process_evolution(evolution)))

    failed = [item.name for item in steps if item.status == "failed"]
    statuses = [item.status for item in steps]
    overall = "failed" if failed and len(failed) == len(steps) else "partial_failure" if failed else "completed"
    if not failed and any(status in {"unknown", "provisional", "conflicted", "weak_candidate", "hypothesis_generated", "hypotheses_generated", "hypothesis", "hypotheses_ready", "knowledge_retrieved_no_hypothesis", "holdout_passed_not_verified", "holdout_counterexample_found", "insufficient_training_variation", "insufficient_data", "insufficient_context", "within_declared_scope_not_verified", "stop_use", "conflicts_detected", "evidence_changes_detected", "revalidation_impact_found", "dependency_cycle_detected"} for status in statuses):
        overall = "qualified"
    return {
        "schema_version": "1.0",
        "status": overall,
        "query": query.strip(),
        "task_type": base.task_type,
        "steps": [asdict(item) for item in steps],
        "summary": {
            "executed_steps": [item.name for item in steps],
            "failed_steps": failed,
            "step_count": len(steps),
        },
        "limitations": [
            "The orchestrator routes explicit inputs to deterministic specialist modules; it is not an LLM and does not perform web retrieval.",
            "Specialist stages run only when their input payload is supplied or explicitly enabled.",
            "A successful pipeline run does not imply that every claim is true; specialist status and limitations remain authoritative.",
            "Hypotheses, provisional assessments and graph structure are never promoted to verified knowledge.",
            "Per-step duration is local wall-clock timing and is not a benchmark of end-to-end model or network latency.",
            "Knowledge lifecycle reporting is read-only in a single pipeline call; stateful changes require a persistent host session.",
        ],
    }
