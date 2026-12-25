# M037 — Unified Knowledge Evolution Workflow

Version: 0.37.0

## API

`run_knowledge_evolution_workflow(query, records, *, domains=(), limit=10, max_tasks=20)`

Connects M032 canonical discovery, M034 run evaluation and M035 deterministic task planning. It then creates host-facing execution-plan proposals with capability labels, approval gates, input fingerprints, idempotency keys, verification requirements and rollback reminders.

## Safety boundary

- Strictly plan-only: never calls M036, handlers, external tools, shell, network or database writes.
- All plans remain `proposed` and require host-side authorization and approval.
- Capability labels describe requirements; they do not grant permissions.
- Missing reports remain `not_provided`; incomplete evidence remains qualified.
- No knowledge mutation, conflict adjudication or promotion to `verified`.

## Verification

Run `pytest -q`. M037 is accepted only after the repository CI succeeds.
