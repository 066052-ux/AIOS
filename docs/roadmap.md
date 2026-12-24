# KEE Delivery Roadmap

## Phase 0 — Architecture bootstrap
- [x] Confirm AIOS as the host repository.
- [x] Establish architecture contract.
- [x] Establish canonical knowledge schema.
- [x] Define staged delivery and validation gates.

## Phase 1 — Runnable minimum core
- [x] Add project/package structure and supported runtime (Python 3.11+, zero runtime dependencies).
- [x] Implement deterministic baseline task classification and request normalization.
- [x] Implement minimum knowledge-record validation aligned with the canonical schema.
- [x] Implement deterministic task routing and pipeline orchestration.
- [x] Add CLI entry point and example task. (HTTP API deferred.)
- [x] Add unit tests and CI (GitHub Actions verified: 10 tests passed on the M002 head commit).

## Phase 2 — Retrieval and model matching
- [ ] Add source adapters with provenance.
- [x] Add versioned formula/model registry and provenance-rich metadata (seed catalog: 5 formulas, 2 models).
- [x] Implement lightweight staged candidate retrieval and deterministic ranking.
- [ ] Add deduplication, caching, and invalidation rules.
- [ ] Evaluate retrieval precision and recall on a labeled benchmark set (micro-benchmark harness added; quality evaluation pending).

## Phase 3 — Synthesis and validation
- [ ] Implement evidence synthesis with conflict preservation.
- [x] Add SI dimensional checks for supported arithmetic equations and numeric constraint checks.
- [ ] Add assumption, scope, boundary, and counterexample checks.
- [ ] Produce machine-readable validation reports.
- [ ] Add benchmark cases across multiple domains.

## Phase 4 — Learning and controlled evolution
- [ ] Capture user feedback and task outcomes.
- [ ] Build a versioned evaluation set.
- [ ] Generate improvement proposals from measured failures.
- [ ] Require regression checks and explicit approval for trusted changes.
- [ ] Add rollback and audit history.

## Phase 5 — Integrations and optimization
- [ ] Expose stable APIs for ChatGPT/Codex/AI Agents.
- [ ] Add optional Notion and database adapters.
- [ ] Profile end-to-end latency and cost.
- [ ] Optimize only measured bottlenecks.
- [ ] Publish versioned releases and installation instructions.

## Release gates

A phase is not complete because files exist. It is complete only when:
- implementation is runnable;
- automated tests pass;
- documented acceptance criteria pass;
- known limitations are recorded;
- release artifacts and version metadata are reproducible.

## Performance target

“100x faster” is a hypothesis, not a claim. Establish a baseline first, then measure latency, throughput, retrieval quality, and cost on a fixed workload. Report actual speedup by workload and percentile; do not trade away correctness or evidence quality for raw speed.
