"""Command-line interface for the KEE minimum core."""
from __future__ import annotations

import argparse
import json
import sys

from .core import KEEEngine, KEEError, KEERequest, TaskType
from .composition import compose_models, report_to_dict as composition_report_to_dict
from .discovery import Observation, discover_patterns, report_to_dict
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
from .validation import validate_formula
from .orchestrator import run_pipeline


def main() -> int:
    parser = argparse.ArgumentParser(prog="kee", description="Knowledge Evolution Engine")
    parser.add_argument("query", help="Natural-language task or question")
    parser.add_argument("--task", choices=[x.value for x in TaskType], help="Explicit task class")
    parser.add_argument("--domains", nargs="*", default=[], help="Domain hints")
    parser.add_argument("--search-knowledge", action="store_true", help="Search the built-in formula/model registry")
    parser.add_argument("--type", dest="types", nargs="*", choices=["formula", "model"], default=["formula", "model"])
    parser.add_argument("--limit", type=int, default=5)
    parser.add_argument("--validate-equation", help="Check dimensions, e.g. 'F = m * a'")
    parser.add_argument("--symbol-dimensions", help="JSON object mapping symbols to SI base dimensions")
    parser.add_argument("--constraints", help="JSON array of numeric conditions")
    parser.add_argument("--values", help="JSON object of numeric values for constraint checks")
    parser.add_argument("--discover-data", help="JSON array of numeric observations")
    parser.add_argument("--min-r-squared", type=float, default=0.8)
    parser.add_argument("--counterexample-tolerance", type=float, default=0.05)
    parser.add_argument("--compose-models", help="JSON object with explicit models and connections")
    parser.add_argument("--knowledge-graph", help="JSON object with explicit graph nodes, edges and query action")
    parser.add_argument("--evolution", help="JSON object with feedback events, proposals and action")
    parser.add_argument("--pipeline", help="JSON object enabling the unified KEE reasoning pipeline")
    parser.add_argument("--knowledge-lifecycle", help="JSON object for read-only knowledge lifecycle audit")
    parser.add_argument("--knowledge-fusion", help="JSON object with explicit cross-domain formula records")
    parser.add_argument("--hypothesis", help="JSON object with candidate relations or a hypothesis assessment record")
    parser.add_argument("--research-cycle", help="JSON object configuring the bounded local knowledge research cycle")
    parser.add_argument("--evaluate-holdout", help="JSON object with separate training and holdout observation lists")
    parser.add_argument("--cross-validate", help="JSON object with observations, folds, repeats and seed")
    parser.add_argument("--check-model-applicability", help="JSON object with model, inputs and optional observed_counterexamples")
    parser.add_argument("--audit-evidence-quality", help="JSON array of evidence records with provenance metadata")
    parser.add_argument("--reconcile-evidence", help="JSON object with previous_records and current_records snapshots")
    parser.add_argument("--calibrate-evidence", help="JSON object with independently adjudicated_records and optional calibration policy")
    parser.add_argument("--fuse-evidence", help="JSON object with explicit claims and evidence intervals")
    parser.add_argument("--monitor-knowledge", help="JSON object with knowledge records and previous/current evidence snapshots")
    parser.add_argument("--analyze-impact", help="JSON object with knowledge_records and seed_record_ids")
    parser.add_argument("--inference-ledger", help="JSON object with runs and optional compare run IDs")
    args = parser.parse_args()
    try:
        if args.pipeline is not None:
            payload = json.loads(args.pipeline)
            if not isinstance(payload, dict):
                raise ValueError("--pipeline must be a JSON object")
            payload.setdefault("query", args.query)
            payload.setdefault("domains", args.domains)
            print(json.dumps(run_pipeline(payload), ensure_ascii=False, indent=2))
            return 0
        request = KEERequest(
            query=args.query,
            task_type=TaskType(args.task) if args.task else None,
            context={"domains": args.domains},
        )
        result = KEEEngine().run(request)
        output = {
            "status": result.status,
            "task_type": result.task_type,
            "problem": result.problem,
            "next_actions": result.next_actions,
            "limitations": result.limitations,
        }
        if args.validate_equation:
            if not args.symbol_dimensions:
                raise ValueError("--symbol-dimensions is required with --validate-equation")
            dimensions = json.loads(args.symbol_dimensions)
            constraints = json.loads(args.constraints) if args.constraints else []
            values = json.loads(args.values) if args.values else None
            output["validation"] = validate_formula(args.validate_equation, dimensions, constraints, values)
        if args.search_knowledge:
            registry = KnowledgeRegistry.default()
            candidates = registry.search(args.query, domains=args.domains, types=args.types, limit=args.limit)
            output["knowledge_candidates"] = [
                {
                    "id": x.id, "type": x.type, "title": x.title, "expression": x.expression,
                    "domains": x.domains, "status": x.status, "score": x.score,
                    "matched_terms": x.matched_terms, "assumptions": x.assumptions,
                    "validity": x.validity, "symbols": x.symbols, "provenance": x.provenance,
                } for x in candidates
            ]
        if args.compose_models:
            composition = json.loads(args.compose_models)
            if not isinstance(composition, dict):
                raise ValueError("--compose-models must be a JSON object")
            report = compose_models(composition.get("models"), composition.get("connections"))
            output["composition"] = composition_report_to_dict(report)
        if args.discover_data:
            raw = json.loads(args.discover_data)
            if not isinstance(raw, list):
                raise ValueError("--discover-data must be a JSON array")
            observations = [Observation(**item) for item in raw]
            report = discover_patterns(
                observations,
                min_r_squared=args.min_r_squared,
                counterexample_tolerance=args.counterexample_tolerance,
            )
            output["discovery"] = report_to_dict(report)
        if args.knowledge_graph:
            payload = json.loads(args.knowledge_graph)
            output["knowledge_graph"] = query_graph(payload)
        if args.evolution:
            payload = json.loads(args.evolution)
            output["evolution"] = process_evolution(payload)
        if args.knowledge_lifecycle:
            payload = json.loads(args.knowledge_lifecycle)
            engine = KnowledgeLifecycle(payload.get("records", []), version=payload.get("version", 1))
            output["knowledge_lifecycle"] = lifecycle_to_dict(engine.report())
        if args.knowledge_fusion:
            payload = json.loads(args.knowledge_fusion)
            output["knowledge_fusion"] = discover_knowledge_relations(
                payload.get("records", []),
                min_structure_similarity=payload.get("min_structure_similarity", 0.75),
                min_semantic_similarity=payload.get("min_semantic_similarity", 0.25))
        if args.hypothesis:
            payload = json.loads(args.hypothesis)
            output["hypothesis"] = (generate_hypotheses(payload["relations"]) if "relations" in payload else
                assess_hypothesis(payload["record"], evidence=payload.get("evidence", []), numeric_tests=payload.get("numeric_tests", [])))
        if args.research_cycle:
            payload = json.loads(args.research_cycle)
            output["research_cycle"] = run_research_cycle(
                args.query, domains=payload.get("domains", args.domains),
                supplemental_records=payload.get("supplemental_records", []),
                limit=payload.get("limit", 10),
                min_structure_similarity=payload.get("min_structure_similarity", 0.75),
                min_semantic_similarity=payload.get("min_semantic_similarity", 0.25),
                assessments=payload.get("assessments", {}))
        if args.evaluate_holdout:
            payload = json.loads(args.evaluate_holdout)
            if not isinstance(payload, dict):
                raise ValueError("--evaluate-holdout must be a JSON object")
            output["holdout_evaluation"] = evaluate_holdout(
                payload.get("training"), payload.get("holdout"),
                min_r_squared=payload.get("min_r_squared", 0.8),
                counterexample_tolerance=payload.get("counterexample_tolerance", 0.05))
        if args.cross_validate:
            payload = json.loads(args.cross_validate)
            if not isinstance(payload, dict):
                raise ValueError("--cross-validate must be a JSON object")
            output["cross_validation"] = evaluate_cross_validation(
                payload.get("observations"),
                folds=payload.get("folds", 5),
                repeats=payload.get("repeats", 3),
                seed=payload.get("seed", 42),
                min_r_squared=payload.get("min_r_squared", 0.8),
                counterexample_tolerance=payload.get("counterexample_tolerance", 0.05))
        if args.audit_evidence_quality:
            payload = json.loads(args.audit_evidence_quality)
            if not isinstance(payload, list):
                raise ValueError("--audit-evidence-quality must be a JSON array")
            output["evidence_quality"] = assess_evidence_quality(payload)
        if args.reconcile_evidence:
            payload = json.loads(args.reconcile_evidence)
            if not isinstance(payload, dict):
                raise ValueError("--reconcile-evidence must be a JSON object")
            output["evidence_reconciliation"] = reconcile_evidence(
                payload.get("previous_records", []), payload.get("current_records", []),
                as_of=payload.get("as_of"),
                freshness_days_by_domain=payload.get("freshness_days_by_domain"),
                source_priority=payload.get("source_priority"))
        if args.inference_ledger:
            payload = json.loads(args.inference_ledger)
            if not isinstance(payload, dict) or not isinstance(payload.get("runs"), list):
                raise ValueError("--inference-ledger requires a JSON object with a runs list")
            ledger = InferenceLedger()
            for run in payload["runs"]:
                if not isinstance(run, dict):
                    raise ValueError("each inference ledger run must be an object")
                ledger.append_run(**run)
            report = ledger.verify_chain()
            report["entries"] = ledger.entries
            pair = payload.get("compare")
            if pair is not None:
                if not isinstance(pair, list) or len(pair) != 2:
                    raise ValueError("inference ledger compare must contain exactly two run IDs")
                report["comparison"] = ledger.compare_runs(pair[0], pair[1])
            output["inference_ledger"] = report
        if args.analyze_impact:
            payload = json.loads(args.analyze_impact)
            if not isinstance(payload, dict) or "knowledge_records" not in payload or "seed_record_ids" not in payload:
                raise ValueError("--analyze-impact requires a JSON object with knowledge_records and seed_record_ids")
            output["impact_analysis"] = propagate_revalidation_impact(
                payload["knowledge_records"], payload["seed_record_ids"])
        if args.monitor_knowledge:
            payload = json.loads(args.monitor_knowledge)
            if not isinstance(payload, dict):
                raise ValueError("--monitor-knowledge must be a JSON object")
            required = ("knowledge_records", "previous_evidence", "current_evidence")
            if any(key not in payload for key in required):
                raise ValueError("--monitor-knowledge requires knowledge_records, previous_evidence and current_evidence")
            output["knowledge_monitor"] = monitor_knowledge_updates(
                payload["knowledge_records"], payload["previous_evidence"], payload["current_evidence"],
                as_of=payload.get("as_of"),
                freshness_days_by_domain=payload.get("freshness_days_by_domain"))
        if args.fuse_evidence:
            payload = json.loads(args.fuse_evidence)
            if not isinstance(payload, dict) or "claims" not in payload or "evidence" not in payload:
                raise ValueError("--fuse-evidence requires a JSON object with claims and evidence")
            output["evidence_fusion"] = analyze_evidence_fusion(payload["claims"], payload["evidence"])
        if args.calibrate_evidence:
            payload = json.loads(args.calibrate_evidence)
            if not isinstance(payload, dict):
                raise ValueError("--calibrate-evidence must be a JSON object")
            output["evidence_calibration"] = calibrate_source_performance(
                payload.get("adjudicated_records", []),
                min_samples=payload.get("min_samples", 20),
                confidence_z=payload.get("confidence_z", 1.96))
        if args.check_model_applicability:
            payload = json.loads(args.check_model_applicability)
            if not isinstance(payload, dict):
                raise ValueError("--check-model-applicability must be a JSON object")
            output["model_applicability"] = assess_model_applicability(
                payload.get("model"), payload.get("inputs"),
                observed_counterexamples=payload.get("observed_counterexamples", []))
        print(json.dumps(output, ensure_ascii=False, indent=2))
        return 0
    except (KEEError, ValueError, TypeError, KeyError) as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
