# KEE V1.0 Targeted Security Review

Review date: 2026-12-25  
Reviewed ref: `security/kee-host-boundary-hardening`  
Review type: targeted static review of integration boundaries plus automated negative-test evidence.  
Status: NOT an independent penetration test, third-party audit, or production deployment assessment.

## Scope inspected

- `src/kee/api.py`: versioned public request envelope.
- `src/kee/mcp_server.py`: optional MCP tools, request bounds and host-authorized task reads.
- `src/kee/agent_runtime.py`: tool registry, approval validation, host policy checks, timeout and audit.
- `src/kee/scheduler.py` and `src/kee/task_lifecycle.py`: durable task state, fingerprint-bound approval and append-only events.
- `src/kee/storage.py`: SQLite migration, integrity, backup and restore behavior.
- `src/kee/workflow.py` and `src/kee/task_executor.py`: plan-only boundary and existing handler dispatch contract.
- `pyproject.toml` and GitHub Actions packaging/test workflow.

## Controls present and tested

- MCP exposes bounded local run/search/plan operations; no arbitrary Python, shell, SQL or URL-fetch tool is registered.
- Task reads are not registered unless the trusted host injects both a task store and an authorization callback.
- The callback is evaluated before the task store is queried; task response size is bounded.
- M044 tool registry is explicit and default-deny; handlers must be async and declare a capability.
- Approval is retrieved from trusted host storage and bound to task SHA-256, expiry, policy version and idempotency key.
- TaskLifecycleApprovalStore fails closed if the task event chain is invalid or the task is outside approved/running states.
- Host authorization is checked immediately before handler invocation.
- Timeouts are explicit; automatic retries are not performed.
- Handler exception messages are not returned to callers.
- Audit records are hash-chained; duplicate idempotency keys are rejected.
- Negative tests cover missing/denied authorization, stale/expired approvals, policy-version mismatch, tampered event chains, terminal task states, duplicate dispatch, timeout and oversized task responses.

## Residual risks and deployment responsibilities

| Risk | Severity | Required owner action |
|---|---|---|
| Authentication and trusted actor identity are not implemented by the MCP stdio adapter. | Medium | Host must bind MCP sessions to authenticated identities and ensure the authorization callback uses that identity, not caller-supplied actor text. |
| Approval and audit databases are local SQLite files. A party able to rewrite the database and recompute the full chain can replace local history. | Medium | Restrict filesystem/database access, protect backups and trusted audit heads, and export high-value audit records to an independently controlled system where required. |
| Runtime audit SQLite store has no dedicated migration/backup/restore workflow comparable to M043 stores. | Medium | Host must back up and protect the runtime audit database; add versioned migrations/restore tests before using it as a long-term compliance ledger. |
| Cancelling an async handler on timeout does not reverse an external side effect already committed by that handler. | Medium | External handlers must provide their own transactional boundary, idempotency and compensation strategy. |
| Tool input validation implements a deliberately small JSON Schema subset. | Low | Keep schemas simple; use a fully specified validator if richer schema semantics become necessary. |
| MCP SDK in-memory handshake does not prove live ChatGPT plugin, remote MCP transport or production host connectivity. | Medium | Perform a real deployment handshake and authorization test before claiming those integrations. |
| No independent SAST, dependency vulnerability audit, penetration test or external security review is evidenced by this report. | Medium | Run these checks as separate release gates and record exact tool/version/results. |

## Conclusion

The inspected adapter boundaries are substantially safer than exposing arbitrary execution: MCP task reads require host authorization, and the Agent Runtime requires durable approval evidence plus immediate host policy checks. The automated Python 3.11/3.12/3.13 matrix passes 289 tests per version, including negative authorization and approval-integrity cases.

This review does not certify the host's identity provider, authorization callback, credentials, external handlers, local filesystem protection or production deployment. No independent security certification is claimed. KEE remains version 0.40.0 and is not released as V1.0.
