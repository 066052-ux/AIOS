# KEE M041–M045 Runtime Integration Contract

Status: implementation contract (not evidence of completed implementation)
Baseline: `main` at `a604a21769f792b3f3f9bcd15020732af00f69d5`
Target: KEE V1.0

## 1. Architecture boundary

- **KEE Core** owns deterministic knowledge operations: normalization, retrieval, composition, discovery, validation, planning, and feedback evaluation.
- **Persistence Adapter** owns durable local state and migrations. SQLite is the default local backend.
- **MCP Adapter** exposes a narrow tool surface over the public Python API. It must not reimplement domain logic.
- **Host / Agent Runtime** owns identity, authorization, credentials, network access, external tools, and side effects.
- **ChatGPT plugin / Skill** describes task routing and user interaction; it is not itself the Python runtime or an MCP server.

The dependency direction is: Host → MCP Adapter → Public API → Core services → Repository interfaces. Persistence implementations sit behind repository interfaces. Core modules must not import host-specific SDKs.

## 2. M041 — public Python API

Create one documented public facade after auditing existing APIs. Do not introduce a second orchestration pipeline if `run_knowledge_evolution_workflow` or `KnowledgeEvolutionScheduler` already covers the required behavior.

Minimum operations (names are proposed; reconcile against existing APIs before implementation):

- `create_engine(config)`
- `run(request)`
- `search_knowledge(query, filters)`
- `validate_knowledge(record, evidence)`
- `plan_tasks(query, context)`
- `get_task(task_id)`
- `approve_task(task_id, approval)`
- `record_feedback(task_id, outcome, verification)`

Every operation must have typed input/output contracts, deterministic error classes, schema/API version, and documented side-effect semantics. Reject unknown fields where silent acceptance could alter meaning. Validate sizes and types at boundaries.

### Canonical response envelope

```json
{
  "api_version": "1",
  "status": "ok",
  "request_id": "caller-supplied-or-generated-id",
  "data": {},
  "warnings": [],
  "errors": [],
  "provenance": {
    "engine_version": "0.x",
    "knowledge_snapshot": null
  }
}
```

Do not return fabricated confidence scores. Omit unsupported values or represent them as unknown.

## 3. M042 — MCP adapter

Expose only a small set of versioned, documented tools, initially:

- `kee_run`: execute a bounded, offline-capable research workflow.
- `kee_search_knowledge`: retrieve canonical knowledge records.
- `kee_validate_record`: validate a record against explicit evidence and applicable checks.
- `kee_plan_tasks`: create a plan only; never execute it.
- `kee_get_task`: read task state and audit metadata.
- `kee_record_feedback`: record outcome plus independent verification.

MCP handlers must call the public API, enforce request limits, return structured errors, and avoid leaking secrets or local filesystem paths. Do not expose arbitrary Python execution, shell execution, unrestricted SQL, or arbitrary URL fetching.

Approval is not authorization to perform arbitrary external actions. Any execution adapter must separately enforce host policy and explicit allowlists.

## 4. M043 — SQLite persistence

Define repository interfaces before the SQLite implementation. Required behavior:

- explicit schema version and ordered migrations;
- transaction boundaries for each state transition;
- unique constraints and idempotency keys;
- append-only audit events with verifiable hashes;
- safe handling of interrupted writes and concurrent access;
- integrity-check command and tested backup/restore procedure;
- no silent destructive migration or implicit data reset.

A migration must be tested from every supported prior schema version using fixtures. Preserve source provenance and knowledge status.

## 5. M044 — Agent Runtime boundary

The runtime is a host-controlled coordinator, not an autonomous privilege escalation mechanism.

- Tools are registered by explicit names and schemas.
- Each tool declares read/write/network/destructive capability.
- Default policy is deny for external side effects.
- Every write/action records actor, timestamp, request/task ID, tool identity, input fingerprint, approval evidence and result.
- Human approval must bind to an immutable task fingerprint and expire according to policy.
- Revalidate permissions immediately before execution.
- Timeouts, retries, cancellation and idempotency must be explicit.
- A failed or interrupted operation must not be reported as successful.
- The runtime must never alter trusted KEE code, schemas, or validation policy by itself.

## 6. M045 — end-to-end verification

Build an offline fixture that exercises:

1. request validation and task classification;
2. problem structuring;
3. formula/model retrieval with provenance;
4. synthesis that preserves conflicting evidence;
5. hypothesis generation without automatic verification;
6. independent validation and counterexample handling;
7. plan creation and durable task registration;
8. approval fingerprint checks;
9. feedback recording and event-chain verification;
10. process restart and state recovery.

Add negative tests for malformed/oversized requests, invalid state transitions, stale approvals, duplicate submissions, tampered event records, failed migrations, interrupted writes, unauthorized tool calls and unavailable dependencies.

Run tests from a clean Python 3.11+ environment. Record exact commands and outputs. Do not weaken existing tests.

## 7. Versioning and release gates

- Keep package version at 0.40.0 while implementation is incomplete.
- Use additive API changes where possible; document any breaking change.
- Bump to 1.0.0 only after all applicable acceptance gates in `CODEX_KEE_V1_FINALIZATION.md` pass.
- A local MCP smoke test is not proof of ChatGPT plugin connectivity. Verify the deployed endpoint and real client handshake before claiming integration.
- Benchmarks must state hardware, runtime, dataset, repetitions, and baseline. No unsupported speed multiplier claims.

## 8. Definition of done

M041–M045 are complete only when code, tests, docs and reproducible execution evidence exist. This document is a contract, not a completion claim.