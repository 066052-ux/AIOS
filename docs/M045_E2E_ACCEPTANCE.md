# M045 End-to-End Acceptance

Status: integration acceptance candidate; not a V1.0 release.

## Scope

The offline acceptance fixture in tests/test_e2e_acceptance.py traverses:

1. Versioned request envelope and explicit task classification.
2. Local formula/model retrieval with catalog provenance.
3. Conflicting evidence synthesis without automatic conflict resolution.
4. Hypothesis assessment and numeric counterexample rejection without verification promotion.
5. Dimensional validation.
6. M037 plan-only task generation and M038 durable task registration.
7. M040 fingerprint-bound approval with timezone-aware expiry, policy version and idempotency key.
8. Read-only approval reconstruction from append-only lifecycle events, then M044 host authorization and allowlisted async handler dispatch.
9. Independently fingerprint-bound feedback and lifecycle event-chain verification.
10. Database reopen, completed-state persistence and interrupted-task recovery without automatic resumption.

## Durable approval contract

KnowledgeEvolutionScheduler.approve_task persists:
- immutable task SHA-256;
- approver and approval timestamp;
- timezone-aware expiry timestamp;
- host policy version;
- unique idempotency key.

TaskLifecycleApprovalStore reads this record from the trusted TaskLifecycleStore event history. It does not accept approval objects from MCP callers and does not itself authenticate the host; the host remains responsible for access control to the database and approval process.

## Validation

CI runs the full suite on Python 3.11 with the optional MCP dependency installed. The acceptance fixture is offline and uses local catalog data, temporary SQLite databases and deterministic handlers. It does not establish production ChatGPT plugin connectivity, external provider authorization or real-world handler safety.
