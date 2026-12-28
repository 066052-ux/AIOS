# AIOS — Knowledge Evolution Engine

AIOS is the host project for the Knowledge Evolution Engine (KEE).

## Mission
Turn questions into structured, evidence-backed knowledge:
`Question → Structure → Retrieve → Match → Synthesize → Discover → Hypothesize → Validate → Answer → Learn`

## Core principles
1. Evidence before confidence; distinguish verified facts, assumptions, hypotheses and unknowns.
2. Use equations, variables, constraints and causal structures where they genuinely fit.
3. Validate units, assumptions, boundaries, counterexamples and provenance.
4. No silent self-modification; trusted changes require tests, review and versioning.
5. Keep the core small and load specialist capabilities only when needed.
6. Trace material conclusions to evidence and transformations.

## Implemented milestones
- M001: runnable Python minimum core, deterministic task routing, CLI and CI.
- M002: provenance-aware formula/model registry and deterministic retrieval.
- M003: safe dimensional analysis and numeric constraint checks.
- M004: deterministic evidence synthesis with duplicate handling, independence grouping, conflict preservation and causality limitations.
- M005: deterministic proportional/linear pattern candidates, fit diagnostics and counterexample reporting.
- M006: explicit model dependency composition with port and dimensional checks.
- M007: safe formula canonicalization and conservative cross-domain candidate matching.
- M008: auditable knowledge graph with provenance-linked relations, conflict queries and path/neighbor traversal.
- M009: append-only feedback ledger and human-approved evolution lifecycle with regression and rollback gates.
- M010: demand-driven reasoning orchestrator combining existing KEE modules with per-stage status, timing and error isolation.
- M011: indexed local knowledge retrieval, query trace, catalog audit and duplicate-review signals.
- M012: offline labeled retrieval evaluation with Precision@k, Recall@k, MRR and NDCG@k.
- M013: approval-gated knowledge lifecycle with versioned snapshots, stale-write protection, rollback and source metadata audits.
- M014: conservative cross-domain formula fusion using normalized operator structure, explicit semantic metadata and unit/dimension compatibility.
- M015: auditable hypothesis generation and falsification assessment with explicit predictions, counterexamples, evidence synthesis and reproducible input fingerprints.
- M016: bounded local-knowledge research cycle combining retrieval, cross-domain fusion, hypothesis generation, optional explicit assessment and research-gap reporting.
- M017: leakage-resistant out-of-sample holdout evaluation for proportional and linear pattern candidates.

M005 accepts explicit numeric observations and emits hypotheses only. It does not infer causality, perform arbitrary scientific discovery, or certify laws. See [M004 specification](docs/m004-synthesis.md), [M005 specification](docs/m005-discovery.md), [M006 specification](docs/m006-composition.md), [M007 specification](docs/m007-formula-structure.md), [M008 specification](docs/m008-knowledge-graph.md), [M009 specification](docs/m009-evolution.md) and [roadmap](docs/roadmap.md).

## Retrieval quality evaluation
Use `kee` pipeline payload field `retrieval_evaluation` with explicit `cases` and optional `k` to calculate ranking metrics against labeled relevance judgments. The initial five-case benchmark is a smoke test, not a representative quality guarantee. See [M012 specification](docs/m012-retrieval-evaluation.md).

## Indexed knowledge retrieval
The local registry builds an inverted index per catalog snapshot. Use `search_report()` for query traces and `audit()` for catalog integrity signals. These are lexical retrieval and review tools, not semantic search or scientific verification. See [M011 specification](docs/m011-retrieval.md).

## Unified pipeline quick start
```bash
kee "Check Newton second law" --pipeline '{"domains":["physics"],"retrieval":{"enabled":true}}'
```

The pipeline runs only explicitly enabled or supplied stages. It does not perform web retrieval or LLM reasoning, and preserves specialist uncertainty states. See [M010 specification](docs/m010-orchestrator.md).

## Pattern discovery quick start
```bash
kee "inspect relationship" --discover-data '[{"observation_id":"o1","x":1,"y":3},{"observation_id":"o2","x":2,"y":5},{"observation_id":"o3","x":3,"y":7},{"observation_id":"o4","x":4,"y":9}]'
```

## Task classes
ANSWER · RESEARCH · ANALYSIS · DECISION · EXECUTION · LEARNING · EVOLUTION

## Non-goals
- Claiming autonomous scientific discovery without reproducible evidence.
- Treating model matches or generated formulas as verified facts.
- Replacing domain experts or authoritative sources in high-stakes decisions.


## Versioned knowledge lifecycle (M013)
`KnowledgeLifecycle` supports proposed → approved → applied/rejected changes for create, update, deprecate and restore operations. Each applied change creates a new catalog snapshot; rollback creates another version and preserves the audit trail. The lifecycle cannot introduce or promote records to `verified`. Missing source quality or freshness metadata remains unknown. Stateful mutations require a persistent host session; the CLI and pipeline expose read-only audits. See [M013 specification](docs/m013-knowledge-lifecycle.md).


## Cross-domain knowledge fusion (M014)
Use `knowledge_fusion` in a pipeline payload with explicit formula/model `records` to identify review-only structural analogies across distinct domains. Candidates require structural similarity plus at least one semantically matched symbol pair with compatible explicit dimensions or exact unit labels. Results include source references, assumptions and falsification/review questions. No records are merged, no causal claim is inferred and no candidate is promoted to verified. The CLI also exposes `--knowledge-fusion`. See [M014 specification](docs/m014-knowledge-fusion.md).


## Hypothesis generation and falsification (M015)
Use the `hypothesis` pipeline payload with explicit `relations` to generate reviewable hypotheses from M014 candidates, or provide a `record` with explicit predictions, falsification conditions, evidence requirements, optional evidence and numeric tests to assess one. Predictions are never invented. Numeric tests compare caller-supplied observed/predicted values against caller-supplied tolerances; counterexamples reject the tested hypothesis, while passing tests never prove it. Reports include provenance references, algorithm version and SHA-256 input fingerprint. The CLI exposes `--hypothesis`. See [M015 specification](docs/m015-hypothesis-engine.md).


## Bounded research cycle (M016)
Use `research_cycle` in a pipeline payload, or the `--research-cycle` CLI option, to run a bounded local-catalog workflow: retrieve relevant records, find cross-domain structural analogies, generate hypothesis scaffolds, optionally assess caller-supplied evidence/tests, and report research gaps and next actions. It does not browse the web, invent predictions or promote hypotheses to verified knowledge. See [M016 specification](docs/m016-research-cycle.md).


## Out-of-sample evaluation (M017)
Use `holdout_evaluation` in the pipeline or `--evaluate-holdout` in the CLI with separate `training` and `holdout` observation lists. Model parameters are fitted on training rows only; disjoint IDs are enforced; holdout MAE, RMSE, R² and counterexamples are reported. A passing holdout remains unverified. See [M017 specification](docs/m017-holdout-evaluation.md).


## Model applicability and failure boundaries (M019)
Use `model_applicability` in a pipeline payload or `--check-model-applicability` in the CLI with explicit model metadata, inputs, declared numeric bounds and assumption states. Violated bounds/assumptions, supplied counterexamples or blocked lifecycle states return `stop_use`; missing inputs or unknown assumptions return `insufficient_context`. A passing contract returns `within_declared_scope_not_verified` and never proves model validity. See [M019 specification](docs/m019-applicability.md).


## Evidence quality and provenance audit (M020)
Use `evidence_quality` in a pipeline payload or `--audit-evidence-quality` in the CLI to audit evidence IDs, claim/source links, duplicate IDs, declared independence groups and provenance metadata (URL, publication date, method, evidence type and limitations). Results distinguish missing metadata and causal-overreach risks from metadata-complete records. Metadata completeness is never treated as truth or verification. See [M020 specification](docs/m020-evidence-quality.md).


## M021 — Evidence conflict and change reconciliation

Use `reconcile_evidence(previous_records, current_records)` to compare explicit evidence snapshots, detect opposing supports/refutes stances, and report additions, removals and changed records. Optional caller-defined domain freshness windows and source priorities are surfaced for review only. M021 never resolves conflicts automatically or mutates trusted knowledge; approved catalog changes remain governed by M013 `KnowledgeLifecycle`. See `docs/m021-evidence-reconciliation.md`.


## M022 — Scoped evidence calibration

Use `evidence_calibration` in a pipeline payload or `--calibrate-evidence` in the CLI with independently adjudicated historical outcomes. Calibration is isolated by exact source, domain and method; groups below the configured sample threshold receive no weight. Qualified groups report a Wilson interval and a conservative lower-bound estimate. These estimates are not universal source-authority scores or individual-claim truth probabilities, and they never mutate trusted knowledge. See `docs/m022-evidence-calibration.md`.


## M023 — Interval-aware evidence fusion

Use `evidence_fusion` in a pipeline payload or `--fuse-evidence` in the CLI with explicit claims and evidence. The module propagates caller-declared quality, directness and calibration-weight intervals, preserves opposing evidence, aggregates within declared independence groups and reports leave-one-group-out sensitivity. Intervals are not probabilities; results never establish truth or mutate trusted knowledge. See `docs/m023-evidence-fusion.md`.


## M024 — Evidence-driven knowledge revalidation

Use `knowledge_monitor` in a pipeline payload or `--monitor-knowledge` in the CLI with explicit knowledge records and previous/current evidence snapshots. The monitor maps changed, missing, stale and conflicting evidence to review events, with deterministic snapshot fingerprints. It never mutates the catalog; M013 remains the approval-gated lifecycle and rollback mechanism. See `docs/m024-knowledge-monitor.md`.


## M025 — Incremental knowledge impact propagation

Use `impact_analysis` in a pipeline payload or `--analyze-impact` in the CLI with explicit knowledge records and seed record IDs. The module propagates review impact through declared `depends_on` edges, separates direct and transitive dependents, returns dependency-safe review order and detects cycles. It never infers dependencies or mutates lifecycle state. See `docs/m025-impact-analysis.md`.


## M026 — Inference run ledger

The `InferenceLedger` API records run inputs/outputs, algorithm versions and optional evidence/knowledge snapshot fingerprints in a SHA-256 hash chain. It verifies chain integrity and compares two runs to expose output-field, algorithm-version and provenance changes. The CLI accepts `--inference-ledger`; pipeline payloads can use `inference_ledger`. The current ledger is in-memory; durable persistence and exact historical re-execution remain host responsibilities. See `docs/m026-inference-ledger.md`.


## M027 — Durable local storage

`SQLiteKnowledgeStore` provides transactional, file-backed persistence for M026 inference runs and immutable knowledge/evidence snapshots. It uses SQLite WAL mode, full synchronous writes, serialized append transactions, unique IDs and hash-chain verification. Example:

```python
from kee.storage import SQLiteKnowledgeStore

store = SQLiteKnowledgeStore("data/kee.sqlite3")
store.append_run(
    run_id="run-001",
    query="Example research question",
    input_snapshot={"question": "Example research question"},
    output_snapshot={"status": "provisional"},
    algorithm_versions={"kee": "0.27.0"},
    recorded_at="2026-12-25T00:00:00Z",
)
print(store.verify_runs())
```

This is a local SQLite adapter, not a configured PostgreSQL/Supabase connection. See `docs/m027-durable-storage.md`.


## M028 — Canonical knowledge contract

The `kee.knowledge_contract` module provides `validate_record`, `normalize_record`, `canonical_json` and `record_fingerprint` as a dependency-free shared record boundary. It checks the required envelope, supported types/statuses, provenance shape, ISO-8601 creation time and schema version. Normalization returns a detached canonical JSON copy; invalid/non-finite data fails closed. Structural validity does not establish factual truth or promote a record to `verified`; lifecycle and evidence-quality decisions remain with M013 and M020–M023. See [M028 specification](docs/m028-knowledge-contract.md).


## M029 — Validated knowledge repository

`KnowledgeRepository` connects M028 canonical records to M027 SQLite snapshots. `save_records` validates and normalizes each record before persistence, rejects duplicate IDs, and stores per-record SHA-256 fingerprints. `load_records` reloads records and verifies both snapshot and record-level integrity. Schema conformance and hash integrity do not establish truth or promote records to `verified`; lifecycle and evidence review remain separate. See [M029 specification](docs/m029-knowledge-repository.md).


## M030 — Canonical record retrieval adapter

`search_canonical_records(records, query, ...)` validates M028 canonical records and adapts only explicit formula/model expressions into the existing M011 inverted-index registry. Results preserve canonical IDs, provenance, status and SHA-256 fingerprints. Facts and other unsupported types are reported as skipped rather than coerced; conflicted, unknown and deprecated records are excluded, and hypotheses require explicit opt-in. This is lexical/domain retrieval, not semantic embedding search or scientific verification. See `docs/m030-canonical-retrieval.md`.


## M031 — Canonical knowledge graph adapter

`build_canonical_knowledge_graph(records, ...)` validates M028 records and maps their explicitly declared relations into the existing M008 graph engine. It preserves canonical node IDs, provenance references and record fingerprints, and exposes report, neighbors, path and conflicts queries. Unsupported relations are reported; missing endpoints and unsafe verified equivalence declarations fail closed. No edges are inferred from text or retrieval similarity, and graph paths do not prove causality or truth. See `docs/m031-canonical-graph.md`.


## M032 — Unified Knowledge Discovery Engine

`discover_knowledge(query, records, ...)` is the canonical-record end-to-end entry point. It structures the question, reuses M030 canonical formula/model retrieval and M031 explicit knowledge-graph inspection, then returns related declared edges, conflicts, research gaps and a deterministic provenance trace. It is offline, stateless and limited to caller-supplied records; it does not infer relationships, invent evidence, execute expressions or promote knowledge to verified. See [M032 specification](docs/m032-unified-discovery-engine.md).


## M033 — Canonical Retrieval Quality Evaluation

`evaluate_canonical_retrieval(records, cases, ...)` measures canonical retrieval against explicit relevance labels using Precision@k, Recall@k, MRR, NDCG@k, hit rate, empty-result rate and per-domain diagnostics. Reports include reproducible SHA-256 fingerprints. It does not infer labels, tune ranking weights or treat scores as probabilities. See [M033 specification](docs/m033-retrieval-quality-evaluation.md).


## M034 — Knowledge Evolution Run Evaluation

`evaluate_discovery_run(discovery_report, ...)` evaluates M032 discovery outputs together with optional M033 labeled retrieval metrics and specialist-stage reports. It separates missing, failed and qualified stages; reports trace completeness, explicit conflicts, research gaps and run-level fingerprints. Optional append to the M026/M027 SQLite hash-chained ledger requires explicit store, run ID and timestamp. It does not produce a composite intelligence score, rerun stages, resolve conflicts or promote knowledge. See [M034 specification](docs/m034-run-evaluation.md).


## M035 — Deterministic Next-Task Planner

`plan_next_tasks(evaluation_report, discovery_report, ...)` converts explicit M034 failures, missing reports, retrieval gaps, provenance issues, evidence conflicts and M032 research gaps into deterministic, fingerprinted proposed tasks. Every task is marked `proposed` and `not_executed`; no tool execution, knowledge mutation or automatic conflict resolution occurs. See [M035 specification](docs/m035-task-planner.md).


## M036 — Approval-Gated Task Execution

`execute_approved_tasks(tasks, approvals, handlers, ...)` dispatches only unchanged proposed tasks with explicit fingerprint-bound approval and a registered host handler. Missing or mismatched approvals and unregistered actions are blocked; duplicate IDs are rejected, execution limits defer excess tasks, and handler failures are recorded without automatic retry. The module never executes task text or shell commands and does not mutate task or knowledge status. See [M036 specification](docs/m036-task-executor.md).


## M037 — Unified plan-only workflow

`run_knowledge_evolution_workflow(query, records, ...)` connects M032 discovery, M034 run evaluation and M035 task planning, then emits fingerprinted, approval-gated host execution plans. It is strictly plan-only: it never invokes M036, handlers, external tools, network calls or database writes. Every plan remains proposed and requires host-side permission checks, approval, verification and rollback design. See `docs/m037-unified-workflow.md`.


## M038 — Persistent task lifecycle

`TaskLifecycleStore` provides SQLite task persistence, append-only SHA-256 event records, explicit compare-and-set state transitions, idempotent submission and interrupted-task recovery. Recovery marks running tasks `interrupted`; it never automatically resumes external side effects. See `docs/m038-task-lifecycle.md`.


## M039 — Verified execution feedback

`validate_task_outcome` binds independent verification metadata to the exact task and result fingerprints. `record_task_feedback` appends the verified result to the M038 task history and, only after a passed verification, can produce an M025 dependency-based revalidation plan. It never mutates canonical knowledge or promotes records to `verified`. See `docs/m039-feedback-loop.md`.


## M040 — Durable knowledge evolution scheduler

`KnowledgeEvolutionScheduler` connects the M037 plan-only workflow with M038 task persistence and M039 verified feedback. It persists deterministic proposals, binds human approval and task start to the stored SHA-256 fingerprint, exposes a read-only queue, and verifies task event history. It does not invoke M036 handlers or bypass host authorization. See `docs/m040-scheduler.md`.


## Current integration and release status

Current package version: **0.40.0**. KEE V1.0 has not been released.

- M041: versioned public Python API.
- M042: optional MCP SDK v2 adapter with bounded local tools and host-authorized task reads.
- M043: ordered SQLite migrations, integrity checks, backup and restore.
- M044: host-controlled, deny-by-default Agent Runtime with approval expiry, policy version, task fingerprints, timeouts, idempotency and audit chain.
- M045: offline end-to-end lifecycle and restart/recovery acceptance.
- M046: Python 3.11/3.12/3.13 CI matrix, wheel build and clean virtual-environment install.
- M047: host authorization and approval event-chain hardening.

The latest security-hardened CI run passed **289 tests on each supported Python version** and verified wheel installation, CLI, public API, MCP adapter and bundled registry imports. This does not establish live ChatGPT plugin connectivity or production host deployment.

MCP does not expose Agent Runtime execution. External identity, credentials, authorization policy, network access and real-world handler compensation remain host responsibilities. Retrieval evaluation remains a smoke/limited-label benchmark, not a representative quality guarantee.


## Audit and release traceability

See [M001–M040 source/test/specification traceability](docs/KEE_M001_M040_TRACEABILITY.md), [baseline audit](docs/KEE_V1_BASELINE_AUDIT.md) and [V1.0 release readiness checklist](docs/KEE_V1_RELEASE_READINESS.md). The traceability table is a repository inventory, not a substitute for the remaining line-by-line manual review.


The targeted security review and residual deployment risks are recorded in [KEE V1.0 Security Review](docs/KEE_V1_SECURITY_REVIEW.md). It is not an independent security certification.
