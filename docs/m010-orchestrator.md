# M010 — Unified Reasoning Orchestrator

## Purpose
M010 provides one deterministic entry point that structures a query and dispatches explicitly supplied inputs to existing KEE specialist modules.

## Contract
- Required input: non-empty `query`.
- Optional inputs: `domains`, `task_type`, `retrieval`, `validation`, `composition`, `synthesis`, `discovery`, `knowledge_graph`, `evolution`.
- Only supplied/enabled stages execute. No missing evidence, observations, model parameters or source material is fabricated.
- Each stage returns its own status, output, duration and error.
- A stage validation error is isolated and later independent stages continue.
- `completed`, `qualified`, `partial_failure`, and `failed` describe orchestration execution, not truth.

## Example
```json
{
  "query": "Check Newton's second law and find related knowledge",
  "domains": ["physics"],
  "retrieval": {"enabled": true, "limit": 5},
  "validation": {
    "equation": "F = m * a",
    "symbol_dimensions": {
      "F": {"M": 1, "L": 1, "T": -2},
      "m": {"M": 1},
      "a": {"L": 1, "T": -2}
    }
  }
}
```

CLI:
```bash
kee "Check Newton's second law" --pipeline '{"domains":["physics"],"retrieval":{"enabled":true}}'
```

## Safety and epistemic boundaries
- The orchestrator is deterministic Python, not a language model or web search provider.
- Retrieval is local registry search; external retrieval requires a future explicit adapter.
- Provisional evidence, hypotheses, weak candidates and graph relationships are not promoted to verified.
- A dimensionally valid equation is not thereby scientifically proven.
- Per-stage wall-clock timing is diagnostic only; no 100x speed claim is made.

## Acceptance
- Existing CLI behavior remains compatible.
- Pipeline can execute a minimal structure-only request.
- Explicit stages can be combined in one payload.
- Invalid stage input is isolated in a failed step.
- Automated tests cover routing, retrieval, validation, isolation and epistemic status.
