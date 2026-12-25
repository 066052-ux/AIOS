# M039 — Verified Execution Feedback Loop

Version: 0.39.0

## API

- `validate_task_outcome(task, result, verification)`
- `record_task_feedback(store, task_id, result, verification, knowledge_records=None, actor, occurred_at)`

## Flow

`running task → result fingerprint binding → independent verification report → durable task event → explicit dependency impact plan`

Verification states:
- `passed` → task `completed`
- `failed` → task `failed`
- `review_required` → task `interrupted`

The verification report must bind task ID, stored task SHA-256, exact result SHA-256, verifier ID, timestamp and method. Optional evidence IDs and affected knowledge IDs are explicit caller inputs.

## Safety boundaries

- Fingerprint checks bind the report to the exact task and result; they do not prove scientific correctness or verifier competence.
- Only the M038 task event is persisted. Evidence and canonical knowledge snapshots are not mutated.
- A passed result may trigger M025 impact propagation through explicitly declared `depends_on` edges.
- Failed or review-required outcomes do not trigger knowledge impact propagation.
- No record is promoted to `verified`; knowledge changes remain subject to M013 approval and review.
- Authenticated identity, independent verification, evidence acquisition and database security remain host responsibilities.

## Verification

Run `pytest -q`. M039 is accepted only after repository CI succeeds.
