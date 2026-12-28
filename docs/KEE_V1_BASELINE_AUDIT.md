# KEE V1.0 Baseline Audit

- Repository: `066052-ux/AIOS`
- Audited ref: `main`
- Baseline commit: `a604a21769f792b3f3f9bcd15020732af00f69d5`
- Package version: `0.40.0`
- Audit type: repository inventory and targeted static architecture review
- Execution status: **No local test suite, clean install, security scan, or benchmark was executed as part of this audit.** CI evidence is reported separately and must not be treated as proof of release readiness.

## Executive result

The repository contains a substantial dependency-light Python package, a CLI, specialist modules, a unified plan-only workflow, a durable task lifecycle store, a scheduler, and automated tests. The existing work should be consolidated and integrated rather than replaced.

The main V1.0 gap is not a lack of specialist algorithms. It is the absence of one fully documented, stable runtime boundary connecting the existing orchestration and persistence capabilities to an installable public API and a tested MCP/host adapter.

## Findings

### F-01 — Public runtime contract is incomplete (High)

Evidence:
- `src/kee/__init__.py` exports many specialist functions and classes, including `KEEEngine`, `run_pipeline` is not exported, `run_knowledge_evolution_workflow`, and `KnowledgeEvolutionScheduler`.
- The package metadata exposes the `kee` CLI, but no dedicated versioned request/response envelope or stable engine factory is visible in the inspected public package surface.
- `docs/architecture.md` describes logical modules and processing stages, but does not define a single versioned external API contract.

Risk:
- Consumers may bind directly to internal module functions and become coupled to implementation details.
- Different entry points may be mistaken for equivalent end-to-end behavior.

Disposition:
- Implement M041 as a thin, typed facade over existing functions. Do not duplicate the domain workflow. Define API version, errors, request limits, response schema, and side-effect semantics.

### F-02 — Multiple orchestration surfaces need explicit routing (High)

Evidence:
- `src/kee/core.py` provides deterministic intake and task structuring.
- `src/kee/orchestrator.py` provides demand-driven specialist-stage orchestration.
- `src/kee/workflow.py` provides a bounded discovery/evaluation/planning workflow that is explicitly plan-only.
- `src/kee/scheduler.py` persists workflow proposals and coordinates approval/start/feedback lifecycle metadata.

Risk:
- These components have different scopes and safety semantics. Without a public routing contract, an integrator can select the wrong entry point or accidentally confuse a plan-only workflow with host-authorized execution.

Disposition:
- Preserve all components; define a single public facade with explicit operation modes and route to the existing component appropriate to the request. Keep host execution outside the core.

### F-03 — SQLite persistence is split across stores and migration guarantees are incomplete (High)

Evidence:
- `src/kee/storage.py` persists inference runs and immutable snapshots. It declares `SCHEMA_VERSION = 1` and creates a migration table, but the inspected implementation only inserts/checks the current version; no ordered migration functions are present in that file.
- `src/kee/task_lifecycle.py` separately persists tasks and append-only task events in SQLite. Its inspected initialization does not declare a schema-version table or migration sequence.
- The scheduler accepts a generic store interface and is commonly paired with `TaskLifecycleStore`.

Risk:
- Two independent database stores can lead to separate lifecycle and inference/snapshot state, inconsistent backup/restore expectations, and schema evolution without a shared migration contract.

Disposition:
- Define repository interfaces and decide whether to unify the database file or explicitly support separate stores. Add ordered migrations, integrity checks, backup/restore tests, and documented compatibility rules before release.

### F-04 — MCP and host Agent Runtime are not present in the inspected package inventory (High)

Evidence:
- The recursive repository inventory contains the existing `src/kee` modules but no dedicated MCP adapter or host runtime package/module.
- The current task executor accepts host-supplied handlers; its docstring assigns authorization, durable external-side-effect audit, cross-process idempotency, and compensation to the host.

Risk:
- A local Python workflow is not yet a callable MCP service, and the handler dispatcher alone is not a complete authorization/runtime boundary.

Disposition:
- Implement M042/M044 as narrow adapters over the public API. Keep credentials, identity, network access, tool allowlists, authorization, and external side effects host-controlled. Do not expose arbitrary shell, Python, SQL, or URL-fetch tools.

### F-05 — CI does not yet represent all V1.0 release gates (Medium)

Evidence:
- `.github/workflows/ci.yml` installs the editable package with dev dependencies and runs `pytest -q` on Python 3.11.
- The inspected workflow does not build/install a wheel, test multiple supported Python versions, run migration/backup acceptance as a separate gate, or publish benchmark/security artifacts.

Risk:
- A green CI result is useful but does not establish wheel correctness, full installation behavior, security readiness, or V1.0 acceptance.

Disposition:
- Expand CI only after defining stable test commands and fixtures. Add wheel installation, CLI/offline E2E, persistence migration/recovery, and security-oriented negative tests. Keep existing tests intact.

### F-06 — Documentation contains visible escaped-newline artifacts (Medium)

Evidence:
- The inspected `README.md` and `docs/roadmap.md` contain literal `\\n` sequences embedded in milestone list lines rather than actual line breaks.

Risk:
- Roadmap and milestone documentation render as malformed text and reduce the reliability of the repository as an implementation reference.

Disposition:
- Correct the formatting in a documentation-only change and verify rendered Markdown. Reconcile all completion claims against actual code and tests.

### F-07 — Retrieval-quality evidence is explicitly preliminary (Medium)

Evidence:
- `README.md` describes the initial labeled retrieval benchmark as a smoke test, not a representative quality guarantee.
- `docs/roadmap.md` leaves expansion and independent review of benchmark labels incomplete.

Risk:
- The current benchmark should not be used as a strong quality claim or release-grade evidence without additional labeled coverage.

Disposition:
- Preserve the existing benchmark as a smoke test. Expand and independently review a fixed evaluation set before making retrieval-quality claims.

## Confirmed strengths to preserve

- Python package requires Python 3.11+ and declares no runtime dependencies in `pyproject.toml`.
- The package includes a CLI and packaged JSON data resources.
- Canonical knowledge records, retrieval, graph, synthesis, discovery, evidence evaluation, hypothesis assessment, and validation are separated into testable specialist modules.
- M037 workflow is explicitly plan-only and records that it does not invoke handlers or external side effects.
- M038 task lifecycle includes append-only event fingerprints, compare-and-set transitions, idempotent submission, and interrupted-task recovery without automatic execution.
- M040 scheduler composes planning and durable lifecycle metadata while leaving authorization and external execution to the host.
- The repository contains dedicated tests for storage, task lifecycle, scheduler, workflow, and specialist modules.

## CI evidence available at audit time

GitHub Actions run #361 for commit `31ed31d0578aaa2bc4cd421c52ee36ebcc0bcbc8` completed successfully. It is a documentation-only PR check for the M041–M045 integration contract. It is **not** a full implementation or V1.0 release test.

## Recommended implementation order

1. M041: publish one stable, versioned Python facade over existing components.
2. M043: define repository boundaries and a tested migration/backup strategy for both existing SQLite stores.
3. M042: expose only the public facade through a narrow local MCP adapter.
4. M044: define host-controlled tool registration, authorization, approval binding, and audit interfaces.
5. M045: add offline end-to-end and negative/security tests across the complete lifecycle.
6. Expand CI, wheel installation checks, documentation, benchmark coverage, and release artifacts.

## Audit limitations

This report is based on repository inventory and targeted source inspection. It is not a complete line-by-line security audit, runtime test report, benchmark report, or confirmation that every M001–M040 behavior is correct. Those require execution in a clean environment and broader source/test review.


## Post-audit implementation dispositions (2026-12-25)

The findings above describe the historical baseline commit and remain valid as baseline evidence. Subsequent implementation and CI evidence are recorded separately:

| Finding | Disposition | Evidence |
|---|---|---|
| F-01 Public API | Implemented as a versioned facade over the existing orchestrator. | M041 in the integrated candidate PR #15. |
| F-02 Orchestration boundaries | Preserved core/orchestrator/plan-only workflow/scheduler as separate contracts; public API delegates rather than duplicating them. | M041/M045 integration tests. |
| F-03 SQLite migrations | Ordered migrations, integrity checks and backup/restore added; task and inference stores remain separate by design. | M043 implementation and combined integration CI. |
| F-04 MCP/host runtime | Optional MCP adapter and host-controlled Agent Runtime added. MCP does not expose runtime execution; task reads require host authorization. | M042/M044/M047 tests. |
| F-05 CI/release gates | Python 3.11/3.12/3.13 matrix, wheel build/install, pip check and CLI/API/MCP smoke tests added. | M046/M047 CI runs. |
| F-06 Documentation formatting | Literal escaped-newline artifacts are corrected in the current documentation branch. | Current README/roadmap commits; rendered Markdown still needs human review. |
| F-07 Retrieval benchmark | Still preliminary; no claim of representative retrieval quality is made. | Existing README/roadmap limitations remain open. |

Latest integrated security-hardening CI evidence: Python 3.11, 3.12 and 3.13 each passed 289 tests, built a wheel, installed it in a clean virtual environment outside the source tree, passed pip check, and passed CLI/API/MCP/registry smoke tests. This is automated offline evidence, not a complete line-by-line security audit or production deployment verification.

The package remains version 0.40.0. No PR has been merged and KEE V1.0 has not been released. Remaining gates include full M001–M040 source-to-test traceability, human security/threat-model review, documentation render review, live-host integration validation where claimed, representative labeled retrieval evaluation, and explicit release approval.
