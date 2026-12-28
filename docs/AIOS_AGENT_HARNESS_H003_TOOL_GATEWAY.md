# AIOS Agent Harness H003 — Tool Gateway

**Status:** Implemented as a fail-closed, in-process tool gateway and adapter registry.  
**Depends on:** H001 contracts/state model and H002 local execution kernel.

## Delivered

- Versioned ToolRegistry keyed by tool name, version, and action.
- Strict JSON-compatible argument validation against a deliberately bounded JSON Schema subset.
- PermissionEvaluator contract with exact request binding across actor, scope, tool, action, resource, and argument digest.
- Fail-closed behavior for policy errors, DENY decisions, malformed/mismatched decisions, and missing/invalid approvals.
- Action-scoped ApprovalVerifier interface; H004 will supply the governed approval service.
- ToolCall creation only after schema, permission, and required-approval checks.
- Single-invocation adapter dispatch with normalized ToolResult outcomes.
- Timeouts and ambiguous exceptions on side-effecting tools become UNKNOWN; UNKNOWN/PARTIAL results are never retryable.
- Read-only adapter failures may be marked retryable only when the adapter explicitly declares it.
- Tests cover schema validation, registry behavior, permissions, approval gating, idempotency requirements, and uncertain side effects.

## Security and execution boundaries

1. Tool adapters are invoked only through ToolGateway; do not expose adapters directly to planners or model output.
2. Permission evaluation is rechecked for every invocation immediately before adapter dispatch. Policy exceptions fail closed.
3. A PermissionDecision must bind to the exact task and plan ID/version, actor, scope, tool/action, resource, and canonical argument digest. A plan version change invalidates the decision and any approval.
4. REQUIRE_APPROVAL is blocked unless an injected ApprovalVerifier validates the approval against the exact PermissionRequest and decision. H003 defines the interface; H004 implements durable approval records and invalidation.
6. Adapter invocation is performed once. H003 does not retry calls.
7. A timeout or unclassified exception for any side-effecting adapter is UNKNOWN because the external effect may have happened. It is not retried.
8. Only explicitly retryable FAILED results from read-only adapters may carry retryable=true; successful, rejected, unknown, partial, and side-effecting results cannot.
9. The adapter contract must enforce its own timeout. The gateway records the outcome but does not claim it can forcibly interrupt an arbitrary Python adapter.
10. ToolResult stores normalized output references, not raw private payloads or exception messages.
11. The schema validator intentionally supports a bounded subset; unsupported schema types fail closed.
12. No scheduler, background worker, concurrency, distributed coordination, or automatic approval is introduced.

## Integration

A planner supplies a ToolRequest. The gateway resolves the registered adapter, validates arguments, evaluates policy, verifies any required approval, creates a permission-bound ToolCall, invokes the adapter once, and returns a normalized GatewayResult. A caller must reconcile UNKNOWN side-effect outcomes before any further attempt.

## Validation

Run:

```bash
python -m pip install -e ".[dev]"
pytest -q tests/test_agent_harness_h001.py tests/test_agent_harness_h002.py tests/test_agent_harness_h003.py
```

Full-repository GitHub Actions CI is required before acceptance.
