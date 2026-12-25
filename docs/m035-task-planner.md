# M035 — Deterministic Next-Task Planner

Version: 0.35.0

API: plan_next_tasks(evaluation_report, discovery_report, max_tasks=20).

The planner converts explicit M034 run-evaluation signals and M032 research gaps into deterministic, fingerprinted proposed tasks. Supported actions include stage-failure investigation, missing-report collection, retrieval-coverage expansion, provenance repair, evidence-conflict review and research-gap investigation.

Tasks carry stable IDs, rule-based priority, reason, proposed status and an explicit not_executed marker. The planner deduplicates and orders tasks deterministically.

This is not an autonomous executor. It does not call tools, browse, modify source code, mutate knowledge, resolve conflicts or mark tasks complete. Approval, scheduling, dependencies and execution remain host-workflow responsibilities.
