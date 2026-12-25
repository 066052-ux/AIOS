# M040 — Knowledge Evolution Scheduler

Version: 0.40.0

## API

- `KnowledgeEvolutionScheduler(store)`
- `plan_cycle(query, records, actor, occurred_at, ...)`
- `approve_task(task_id, expected_task_sha256, approver, approved_at)`
- `start_task(task_id, actor, started_at, expected_task_sha256)`
- `record_feedback(task_id, result, verification, actor, occurred_at, knowledge_records=None)`
- `queue(states=...)`
- `verify_task(task_id)`

## Integrated lifecycle

`M037 plan-only workflow → M038 durable proposed task → fingerprint-bound human approval → host-authorized running state → M039 verified feedback → M025 review-only impact plan`

Planning is idempotent for deterministic task IDs and identical task payloads. A changed payload under an existing ID is rejected by M038. Approval and start operations use optimistic version checks and the stored SHA-256 task fingerprint.

## Host boundary

- The scheduler does not invoke M036 handlers. `start_task` records a host-authorized transition only; the host must separately enforce identity, permissions, execution limits and idempotency before calling a handler.
- An execution adapter must report results and independent verification using M039.
- Failed or interrupted tasks are not automatically retried.
- Knowledge/evidence snapshots are not modified and no record is promoted to `verified`.
- Scheduler/store availability, authenticated identities, database backups and external side-effect compensation remain host responsibilities.

## Verification

Run `pytest -q`. M040 is accepted only after repository CI succeeds.
