# M052 F7I - Recovery Execution Runtime

## Boundary
F7I is a narrow orchestration gate. It does not contain restore/replay/quarantine/key-rotation implementations. It accepts an injected executor only after F7H ticket validation and one-time consumption. The executor must be separately deployed, least-privileged and audited.

## Required sequence
1. Validate ticket payload and exact expected scope.
2. Read tenant/stream state immediately before authorization consumption; it must equal the approved state digest.
3. Invoke F7H verification, audit and atomic nonce-consumption gate.
4. Atomically claim the ticket in a durable execution journal.
5. Append a durable execution-start audit event.
6. Invoke the allowlisted executor with a deterministic idempotency key and exact scope.
7. Independently reread state and compare it to the executor post-state receipt.
8. Append completion audit and durably record the journal outcome.

## Failure policy
- State drift, invalid ticket, unavailable providers, duplicate journal claim or failed start audit: do not invoke the executor.
- Executor timeout/exception, malformed receipt, post-state mismatch, unavailable post-state reader, final audit failure or journal outcome failure: mark/return unknown where possible and require manual reconciliation.
- Never automatically retry an ambiguous operation. Executor must implement idempotency for the supplied key; journal must reject duplicate claims and retain uncertain states.
- No automatic compensating rollback. Rollback is another privileged state-changing action and requires its own diagnosis and authorization.

## Provider contracts
- F7H ticket verifier, nonce store and audit writer.
- State reader that independently reads authoritative pre/post state.
- Durable execution journal with atomic claim-once and immutable outcome records.
- Executor that enforces tenant/stream/action scope, supports idempotency, and returns pre-state, post-state and durable outcome reference.
- Production deployment must isolate executor credentials from diagnosis and approval services.

## Production boundary
No cloud IAM, KMS/HSM, WORM audit storage, distributed journal, real recovery executor or production deployment is included. Python Protocols and test doubles define contracts; they are not provider implementations or security certification.
