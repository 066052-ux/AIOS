# KEE M001–M040 Source / Test / Documentation Traceability

Status: repository inventory and name-level traceability, not a line-by-line code review or proof of behavioral correctness.  
Audited candidate: `feat/kee-m048-runtime-audit-durability` at baseline `a7f413e42044a2dc7c2b29a15a11636ca1610338`, with subsequent documentation-only updates on the same branch.  
This inventory maps M001–M040 source/test/spec paths; it does not establish assertion coverage or current runtime correctness.

| Milestone | Primary source | Focused test | Specification |
|---|---|---|---|
| M001 | `src/kee/core.py`, `src/kee/cli.py` | `tests/test_core.py` | `docs/m001-runtime.md` |
| M002 | `src/kee/registry.py`, `src/kee/data/knowledge_registry.json` | `tests/test_registry.py` | `docs/m002-retrieval.md` |
| M003 | `src/kee/validation.py` | `tests/test_validation.py` | `docs/m003-validation.md` |
| M004 | `src/kee/synthesis.py` | `tests/test_synthesis.py` | `docs/m004-synthesis.md` |
| M005 | `src/kee/discovery.py` | `tests/test_discovery.py` | `docs/m005-discovery.md` |
| M006 | `src/kee/composition.py` | `tests/test_composition.py` | `docs/m006-composition.md` |
| M007 | `src/kee/formula_structure.py` | `tests/test_formula_structure.py` | `docs/m007-formula-structure.md` |
| M008 | `src/kee/knowledge_graph.py` | `tests/test_knowledge_graph.py` | `docs/m008-knowledge-graph.md` |
| M009 | `src/kee/evolution.py` | `tests/test_evolution.py` | `docs/m009-evolution.md` |
| M010 | `src/kee/orchestrator.py` | `tests/test_orchestrator.py` | `docs/m010-orchestrator.md` |
| M011 | `src/kee/registry.py` | `tests/test_registry.py` | `docs/m011-retrieval.md` |
| M012 | `src/kee/retrieval_eval.py`, `src/kee/data/retrieval_benchmark.json` | `tests/test_retrieval_eval.py` | `docs/m012-retrieval-evaluation.md` |
| M013 | `src/kee/knowledge_lifecycle.py` | `tests/test_knowledge_lifecycle.py` | `docs/m013-knowledge-lifecycle.md` |
| M014 | `src/kee/knowledge_fusion.py` | `tests/test_knowledge_fusion.py` | `docs/m014-knowledge-fusion.md` |
| M015 | `src/kee/hypothesis.py` | `tests/test_hypothesis.py` | `docs/m015-hypothesis-engine.md` |
| M016 | `src/kee/research_cycle.py` | `tests/test_research_cycle.py` | `docs/m016-research-cycle.md` |
| M017 | `src/kee/holdout.py` | `tests/test_holdout.py` | `docs/m017-holdout-evaluation.md` |
| M018 | `src/kee/cross_validation.py` | `tests/test_cross_validation.py` | `docs/m018-cross-validation.md` |
| M019 | `src/kee/applicability.py` | `tests/test_applicability.py` | `docs/m019-applicability.md` |
| M020 | `src/kee/evidence_quality.py` | `tests/test_evidence_quality.py` | `docs/m020-evidence-quality.md` |
| M021 | `src/kee/evidence_reconciliation.py` | `tests/test_evidence_reconciliation.py` | `docs/m021-evidence-reconciliation.md` |
| M022 | `src/kee/evidence_calibration.py` | `tests/test_evidence_calibration.py` | `docs/m022-evidence-calibration.md` |
| M023 | `src/kee/evidence_fusion.py` | `tests/test_evidence_fusion.py` | `docs/m023-evidence-fusion.md` |
| M024 | `src/kee/knowledge_monitor.py` | `tests/test_knowledge_monitor.py` | `docs/m024-knowledge-monitor.md` |
| M025 | `src/kee/impact_analysis.py` | `tests/test_impact_analysis.py` | `docs/m025-impact-analysis.md` |
| M026 | `src/kee/inference_ledger.py` | `tests/test_inference_ledger.py` | `docs/m026-inference-ledger.md` |
| M027 | `src/kee/storage.py` | `tests/test_storage.py` | `docs/m027-durable-storage.md` |
| M028 | `src/kee/knowledge_contract.py` | `tests/test_knowledge_contract.py` | `docs/m028-knowledge-contract.md` |
| M029 | `src/kee/knowledge_repository.py` | `tests/test_knowledge_repository.py` | `docs/m029-knowledge-repository.md` |
| M030 | `src/kee/canonical_retrieval.py` | `tests/test_canonical_retrieval.py` | `docs/m030-canonical-retrieval.md` |
| M031 | `src/kee/canonical_graph.py` | `tests/test_canonical_graph.py` | `docs/m031-canonical-graph.md` |
| M032 | `src/kee/discovery_engine.py` | `tests/test_discovery_engine.py` | `docs/m032-unified-discovery-engine.md` |
| M033 | `src/kee/canonical_evaluation.py` | `tests/test_canonical_evaluation.py` | `docs/m033-retrieval-quality-evaluation.md` |
| M034 | `src/kee/discovery_evaluation.py` | `tests/test_discovery_evaluation.py` | `docs/m034-run-evaluation.md` |
| M035 | `src/kee/task_planner.py` | `tests/test_task_planner.py` | `docs/m035-task-planner.md` |
| M036 | `src/kee/task_executor.py` | `tests/test_task_executor.py` | `docs/m036-task-executor.md` |
| M037 | `src/kee/workflow.py` | `tests/test_workflow.py` | `docs/m037-unified-workflow.md` |
| M038 | `src/kee/task_lifecycle.py` | `tests/test_task_lifecycle.py` | `docs/m038-task-lifecycle.md` |
| M039 | `src/kee/feedback.py` | `tests/test_feedback.py` | `docs/m039-feedback-loop.md` |
| M040 | `src/kee/scheduler.py` | `tests/test_scheduler.py` | `docs/m040-scheduler.md` |

## Overlap and reuse observations

- M002 and M011 both use the local registry; M011 is an indexed-retrieval/audit evolution, not a second catalog engine.
- M007 and M014 cover formula structure and cross-domain matching at different abstraction levels; M014 reuses conservative structural and dimensional signals.
- M008 and M031 are distinct graph layers: M008 is the underlying graph engine; M031 adapts canonical records and explicit relations into it.
- M011 and M030 are distinct retrieval layers: M011 indexes registry records; M030 validates canonical records and adapts supported formula/model records into the existing index.
- M012 and M033 are distinct evaluation layers: M012 evaluates the local registry; M033 evaluates canonical retrieval.
- M032 composes M030/M031; M034 evaluates M032 and optional specialist reports; M035 plans from M034; M037 composes M032/M034/M035; M038 persists task lifecycle; M039 records verified feedback; M040 coordinates the plan-only workflow and lifecycle metadata.
- M041–M045 are integration layers, not replacements for M001–M040 specialist modules.

## Remaining audit work

This table proves that each milestone has a corresponding source entry, focused test file and specification document in the audited tree. It does **not** prove every public function is covered, every test assertion is sufficient, or that all implementation claims in each specification are current.

Still required before V1.0:
1. Line-by-line review of each module and its public call sites.
2. Test-to-requirement assertion coverage review, including negative cases and edge conditions.
3. Dead-code, import-cycle, duplicate-schema and unused-dependency analysis.
4. Review of README and all 40 milestone specifications against actual code behavior.
5. Independent human security/threat-model review.
6. Representative, independently reviewed retrieval benchmark labels.

Automated full-suite evidence is tracked in the release-readiness checklist and CI run; it is not a substitute for the remaining manual review.
