# AIOS Agent Harness H001 — Contract and State Model

**Status:** Implemented as a local, deterministic Python contract/state module.  
**Parent architecture:** `AIOS_AGENT_HARNESS_ARCHITECTURE_V1.md`

## Delivered

- `aios_harness.contracts`: immutable typed contracts for TaskEnvelope, Plan, PlanStep, ToolCall, ToolResult, and EvidenceItem.
- Enums for task class, risk tier, side-effect class, tool outcome, and KEE evidence status.
- `aios_harness.state`: explicit RunState and StepState transition maps.
- Pure transition functions with expected-version checks, actor/reason attribution, and timezone-aware timestamps.
- Dedicated errors for invalid transitions and stale versions.

## State model guarantees

- Invalid and terminal-state transitions are rejected.
- Every accepted transition increments the record version exactly once.
- A stale expected version raises StateVersionConflict; no record is overwritten.
- Step UNKNOWN is terminal in H001 to prevent blind retry after an uncertain side effect.
- Run and step records are immutable values; this module does not persist them.

## Boundaries

H001 does not implement persistence, scheduling, concurrency, tool invocation, permission decisions, approval workflows, retries, or distributed coordination. The permission decision and approval references in ToolCall are evidence fields only; this milestone does not authorize execution.

## Validation

Run locally with:

```bash
python -m pip install -e ".[dev]"
pytest -q tests/test_agent_harness_h001.py
```

Full-repository CI is required before acceptance.
