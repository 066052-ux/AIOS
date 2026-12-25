# M038 — Persistent Task Lifecycle and Recovery

Version: 0.38.0

## API

- `TaskLifecycleStore(database)`
- `submit_task(task, actor, occurred_at)`
- `transition_task(task_id, expected_state, new_state, actor, occurred_at, payload, expected_version)`
- `get_task(task_id)` / `list_tasks(states=())`
- `recover_interrupted(actor, occurred_at)`
- `verify_event_chain(task_id)`

## Guarantees

- SQLite persistence across store instances.
- Append-only task event records with deterministic SHA-256 fingerprints.
- Explicit state transitions and compare-and-set version checks.
- Repeated submission is idempotent only when task ID and fingerprint match.
- Process recovery marks running tasks interrupted; it never resumes side effects automatically.
- Completion/failure must be recorded explicitly by the host after independent result verification.

## State transitions

`proposed → approved → running → completed | failed | interrupted`

`proposed → rejected`; `approved → rejected`; `interrupted → approved | failed`.

## Safety boundary

This module does not invoke M036 handlers, grant permissions, infer approval, execute tasks, retry failures, or mutate knowledge. SQLite durability is local to the configured database; backup, access control, authenticated actor identity and trusted event-head anchoring remain host responsibilities.

## Verification

Run `pytest -q`. M038 is accepted only after repository CI succeeds.
