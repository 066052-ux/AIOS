# KEE V1.0 Finalization Task for Codex

Repository: `066052-ux/AIOS`
Default branch: `main`
Current package version observed: `0.40.0`
Current milestone: `M040`

## Mission

Turn the existing M001–M040 implementation into a coherent, installable, testable KEE V1.0 release. Do not add milestone modules merely to increase the count. Audit first, consolidate second, integrate and harden third, then release only when evidence supports it.

## Mandatory execution rules

1. Work directly in this repository. Inspect the full source, tests, schemas, examples, docs, package metadata and CI before editing.
2. Preserve working behavior and public APIs unless a documented compatibility reason justifies a change. Prefer adapters and deprecation paths over breaking changes.
3. Do not delete, weaken, skip or rewrite tests merely to obtain a green CI.
4. Do not claim tests, benchmarks, security checks, integrations or release steps were completed unless actually executed. Include commands, results and commit references.
5. Never invent data, evidence, benchmark results, external service availability or user credentials.
6. No automatic promotion of hypotheses or provisional records to `verified`. Preserve provenance, uncertainty, conflicts, counterexamples and human approval gates.
7. Do not silently execute external side effects. External handlers, network access, provider integrations and destructive operations must remain explicit, allowlisted and approval-gated.
8. Do not claim “100x faster” without reproducible before/after measurements on the same representative workload and hardware/runtime.
9. Keep the core dependency-light. Add dependencies only with a clear need, security review and documented rationale.
10. If a required integration needs credentials or external infrastructure not available in this environment, implement a clean adapter boundary and mark the integration as not verified. Do not fake a live integration.

## Work plan

### A. Baseline audit

- Map all modules M001–M040 to source files, public APIs, tests and docs.
- Identify duplicated orchestration, overlapping schemas, dead code, circular dependencies, inconsistent naming, hidden state and incompatible contracts.
- Inspect README and roadmap for malformed escaped newline text, stale claims and missing M018/M040+ documentation.
- Inspect package metadata, CLI entry points, data packaging, schema files, CI and installation behavior.
- Run the existing full test suite before changes and record the baseline.
- Produce a prioritized audit with severity, evidence and proposed disposition for each finding.

### B. Architecture consolidation

Establish one documented execution path and stable contracts across:
- Core runtime and problem structuring
- Canonical knowledge schema and repository
- Formula/model registry and retrieval
- Evidence synthesis, conflict handling and provenance
- Reasoning/discovery and hypothesis generation
- Scientific validation and applicability boundaries
- Evaluation and inference ledger
- Controlled evolution, task planning, approval and scheduler
- CLI and programmatic API

Reuse existing M001–M040 capabilities. Remove duplication only after proving no supported behavior is lost. Keep specialist modules independently testable and orchestrate them through one clear public entry point.

### C. Runtime and integration readiness

- Verify clean installation on Python 3.11+ from a fresh environment.
- Verify the documented CLI commands and add missing commands only where justified.
- Define and document stable Python API contracts, input/output schemas, error behavior and versioning.
- Ensure local SQLite storage initialization, migrations, integrity checks, backup/restore guidance and failure behavior are tested.
- Define host adapter interfaces for external search, LLM providers, Notion/database connectors and AI Agents. Do not claim live integrations unless exercised against real services.
- Add a minimal end-to-end example that runs entirely offline and is reproducible.
- Ensure packaged JSON/schema/data resources are available after installation, not only from the repository checkout.

### D. Quality, security and performance

- Add or complete tests for end-to-end workflow, persistence/restart, migration, malformed inputs, duplicate IDs, concurrency/locking, interrupted tasks, approval invalidation, provenance integrity and failure isolation.
- Review parsing/evaluation paths for unsafe code execution, path traversal, injection, unbounded resource use and unsafe deserialization.
- Use deterministic fixtures and fixed benchmark workloads.
- Measure cold/warm retrieval latency, end-to-end latency, throughput and memory where practical; report environment and sample sizes.
- Measure retrieval quality against labeled benchmark data. Clearly state if labels are too small or unrepresentative for release claims.
- Optimize measured bottlenecks only; preserve correctness and evidence quality.

### E. Documentation and release

- Rewrite README as a correct V1.0 entry point: scope, installation, quick start, API/CLI examples, architecture, data model, limitations and links.
- Reconcile architecture docs and roadmap with the actual implementation.
- Add migration and upgrade notes from 0.40.0 to 1.0.0, including compatibility policy.
- Add release notes, reproducible build/install instructions and a clear known-limitations section.
- Update package version to 1.0.0 only after release gates pass.
- Tag/release only if repository permissions and release process are available; otherwise provide exact release-ready instructions.

## Acceptance gates

V1.0 is ready only if all applicable gates pass:

- Clean editable install and wheel install from a fresh environment.
- Full test suite passes without weakened assertions or removed coverage.
- CLI smoke test and documented offline end-to-end workflow pass.
- SQLite persistence, restart recovery, integrity verification and migration tests pass.
- Public APIs and schemas are documented and internally consistent.
- No critical/high security finding remains unresolved; residual risks are documented.
- Benchmark report is reproducible and does not overstate performance or retrieval quality.
- README, architecture, roadmap, API docs and release notes match the code.
- CI passes on the final release commit.

## Required deliverables

1. Audit report with findings and dispositions.
2. Architecture and API contract for V1.0.
3. Refactored and integrated source code.
4. Tests and CI updates.
5. Installation artifacts (wheel and source distribution where supported).
6. Offline end-to-end example and CLI/API usage.
7. SQLite migration, backup and restore guidance.
8. Security review and reproducible benchmark reports.
9. Updated README, roadmap, architecture docs and release notes.
10. Final status report listing commit SHA, CI run, test count, commands executed, benchmark environment/results, known limitations and any blocked external integrations.

## Final instruction

Start with the baseline audit and report findings briefly. Then implement the highest-priority fixes in small, reviewable commits. Do not stop after producing a plan. Continue through tests and release preparation. If a gate cannot be completed, state exactly what is blocked and do not label KEE V1.0 as released.
