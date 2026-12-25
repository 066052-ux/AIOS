# KEE Delivery Roadmap

## Phase 0 — Architecture bootstrap
- [x] Confirm AIOS as the host repository.
- [x] Establish architecture contract.
- [x] Establish canonical knowledge schema.
- [x] Define staged delivery and validation gates.

## Phase 1 — Runnable minimum core
- [x] Add Python 3.11+ package, deterministic task routing, CLI, example, tests and CI.

## Phase 2 — Retrieval and model matching
- [x] Add versioned formula/model registry and deterministic local retrieval (5 formulas, 2 models).
- [x] Add an in-memory inverted index, query trace and catalog integrity audit (M011).
- [ ] Add source adapters, persistent caching and invalidation.
- [x] Add offline labeled retrieval evaluation metrics and initial smoke benchmark (M012).
- [x] Add approval-gated versioned knowledge lifecycle, stale-write checks, snapshot rollback and provenance metadata audit (M013).
- [x] Add labeled canonical-record retrieval evaluation with ranking metrics, per-domain diagnostics and reproducible benchmark fingerprints (M033).
- [ ] Expand and independently review benchmark labels before using them as release gates.

## Phase 3 — Synthesis, discovery and validation
- [x] Add SI dimensional checks and numeric constraint checks (M003).
- [x] Add deterministic evidence synthesis with conflict preservation (M004).
- [x] Preserve provenance, duplicate evidence IDs, independence groups and evidence types.
- [x] Generate proportional and linear relationship hypotheses from numeric observations (M005).
- [x] Add explicit model composition and dependency-cycle/dimensional checks (M006).
- [x] Add safe formula structure and conservative cross-domain candidate discovery (M007).
- [x] Add provenance-linked knowledge graph, conflict/orphan reporting and deterministic graph queries (M008).
- [x] Report fit metrics and potential counterexamples; never promote candidates to verified knowledge.
- [x] Add explicit model applicability, assumption, scope-boundary and counterexample checks (M019).
- [x] Add explicit leakage-resistant holdout evaluation for proportional/linear candidates (M017).
- [x] Add deterministic repeated K-fold evaluation, empirical metric distributions and parameter-stability diagnostics (M018).
- [ ] Add calibrated uncertainty intervals, group/time-aware split strategies and domain-specific benchmarks.

## Phase 4 — Learning and controlled evolution
- [x] Capture feedback and task outcomes in an auditable event ledger (M009).
- [x] Generate evidence-linked improvement proposals from recorded failures (M009).
- [x] Gate approval, implementation and rollback with explicit reviewer and regression checks (M009).
- [ ] Build a versioned evaluation set.
- [x] Generate improvement proposals from measured failures (M009).
- [x] Require regression checks and explicit approval for trusted changes (M009).
- [x] Record rollback references and append-only audit history (M009).
- [x] Add unified demand-driven orchestration across existing specialist modules (M010).
- [x] Add versioned knowledge lifecycle and controlled catalog changes (M013).
- [x] Add conservative cross-domain formula fusion with structure, semantic, unit and provenance checks (M014).
- [x] Generate auditable hypotheses from explicit cross-domain candidates; assess caller-supplied predictions, counterexamples and evidence without auto-verification (M015).
- [x] Compose local retrieval, cross-domain fusion, hypothesis generation and optional explicit assessment into a bounded research cycle with provenance and gap reporting (M016).

- [x] Add evidence snapshot reconciliation, conflict detection and caller-policy freshness review without automatic trusted-knowledge mutation (M021).
- [x] Add scoped evidence-performance calibration from independently adjudicated outcomes, Wilson uncertainty intervals and minimum-sample safeguards (M022).
- [x] Add interval-aware evidence aggregation, conflict preservation and leave-one-independence-group-out sensitivity diagnostics (M023).
- [x] Add evidence-driven knowledge revalidation monitoring with snapshot fingerprints and human-reviewed lifecycle triggers (M024).
- [x] Add incremental impact propagation through explicit knowledge dependencies, topological review ordering and cycle detection (M025).
- [x] Add hash-chained inference run records, integrity verification and auditable conclusion/provenance comparison (M026).
- [x] Add transactional SQLite persistence for inference runs and immutable knowledge/evidence snapshots, with schema versioning and integrity verification (M027).
- [x] Add a dependency-free canonical knowledge-record contract with deterministic normalization, validation and SHA-256 fingerprints (M028).
- [x] Connect canonical records to immutable SQLite knowledge snapshots with validation-before-write, duplicate-ID rejection and record-level integrity fingerprints (M029).
- [x] Adapt canonical records into the existing indexed formula/model retrieval engine, preserving IDs, status, provenance and fingerprints while excluding unsupported or unsafe states (M030).
- [x] Connect canonical records and explicitly declared relations to the existing auditable knowledge graph, with conflict/path/neighbor queries and conservative status mapping (M031).
- [x] Add a unified canonical-record discovery entry point combining problem structuring, M030 retrieval, M031 declared graph inspection, conflict/gap reporting and deterministic provenance trace (M032).

- [x] Add run-level evolution evaluation across discovery, optional retrieval benchmarks and specialist reports, with missing/failure distinctions and opt-in hash-chained persistence (M034).

- [x] Convert explicit run-evaluation failures, missing reports, retrieval gaps, conflicts and research gaps into deterministic, review-gated proposed tasks (M035).

- [x] Add fingerprint-bound explicit approvals and allowlisted host-handler dispatch for proposed tasks, with bounded execution and failure records (M036).

## Phase 5 — Integrations and optimization
- [x] Expose a versioned public Python API and optional MCP adapter; live ChatGPT plugin/production host connectivity remains unverified.
- [ ] Add optional Notion and database adapters.
- [ ] Profile end-to-end latency and cost on a fixed representative workload.
- [ ] Add optional LLM and external-search provider adapters with explicit provenance contracts.
- [ ] Optimize only measured bottlenecks.
- [x] Add Python 3.11/3.12/3.13 CI matrix, wheel build/install and clean-environment smoke tests.
- [ ] Publish versioned V1.0 release after all manual/security/deployment gates and explicit approval.

## Release gates
A phase is complete only when implementation is runnable, automated tests pass, acceptance criteria pass, limitations are documented, and artifacts are reproducible.

## Performance target
“100x faster” remains a hypothesis until measured on a fixed workload. Report latency, throughput, retrieval quality and cost; never trade correctness or evidence quality for raw speed.

- [x] M037: Connect canonical discovery, run evaluation and deterministic task planning into a unified workflow that emits fingerprinted, approval-gated, strictly plan-only execution proposals.

- [x] M038: Add durable task lifecycle storage, append-only event fingerprints, compare-and-set transitions, idempotent task submission and safe interrupted-task marking without automatic execution recovery.

- [x] M039: Bind execution outcomes to task/result fingerprints, record verification outcomes in the durable task event history, and generate review-only knowledge impact plans after passed verification.

- [x] M040: Integrate plan-only workflow, durable task persistence, fingerprint-bound approval/start, read-only queue inspection and verified feedback into a host-controlled scheduler.


## Phase 6 — V1.0 integration and release hardening

- [x] M041: versioned public API facade over existing orchestration.
- [x] M042: optional MCP SDK v2 adapter with bounded tool surface and host-authorized task reads.
- [x] M043: ordered SQLite migrations, integrity checks and verified backup/restore.
- [x] M044: host-controlled Agent Runtime with deny-by-default authorization, approval binding, timeout and audit controls.
- [x] M045: offline end-to-end lifecycle, feedback and restart/recovery acceptance.
- [x] M046: Python 3.11/3.12/3.13 matrix, wheel packaging and clean installation smoke tests.
- [x] M047: MCP task-read authorization and durable approval-chain hardening.
- [ ] Complete human threat-model/security review and line-by-line M001–M040 source/test audit (inventory: `docs/KEE_M001_M040_TRACEABILITY.md`).
- [ ] Independently review representative retrieval benchmark labels.
- [ ] Validate live host/provider connectivity before claiming those integrations.
- [ ] Obtain explicit maintainer approval, then version/tag/publish KEE V1.0.

Current package version remains 0.40.0; V1.0 is not released.
