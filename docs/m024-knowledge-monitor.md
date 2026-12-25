# M024 — Evidence-driven knowledge revalidation monitor

## API
`monitor_knowledge_updates(knowledge_records, previous_evidence, current_evidence, ...)` compares explicit evidence snapshots through M021 reconciliation and maps evidence changes to knowledge records through explicit `evidence_ids` dependencies.

## Trigger conditions
- A referenced evidence item was added or changed: request knowledge revalidation.
- A referenced evidence item is absent from the current snapshot: request verification of possible retraction or snapshot omission.
- Referenced evidence is outside a caller-defined freshness window: request freshness reassessment.
- Current evidence for the same claim contains both support and refutation: request human conflict review.

## Output and persistence
The report contains review events, recommended actions, M021 reconciliation details and SHA-256 fingerprints for the knowledge/evidence snapshots and complete monitor input. The module is deterministic and stateless. The host application is responsible for persisting snapshots and events and for presenting review queues.

## Safety boundaries
M024 does not mutate knowledge records, change lifecycle status, auto-deprecate or auto-verify. A missing evidence record is not proof of retraction. Freshness is a caller-defined review policy, not a truth test. M013 `KnowledgeLifecycle` remains the sole approval-gated path for catalog changes; a human-reviewed change must be proposed, approved and applied there, with stale-version protection and rollback.

## Acceptance
- Detect changed, added, removed and stale referenced evidence.
- Map opposing evidence to human review for linked claims.
- Ignore explicitly deprecated/rejected/invalid knowledge records.
- Produce deterministic snapshot/input fingerprints.
- Reject malformed and duplicate knowledge/dependency IDs.
- Preserve all existing M013 lifecycle safeguards.
