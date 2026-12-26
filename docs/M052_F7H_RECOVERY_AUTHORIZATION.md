# M052 F7H — Independent Trust Validation & Recovery Authorization

## Purpose
F7H is the authorization boundary between F7G's read-only diagnosis and a separately deployed recovery executor. F7G findings are recommendations, not permissions. An executor rejects requests without a fresh, scope-bound, independently verified ticket.

## Authorization flow
1. Operator submits a request binding tenant, stream, checkpoint digest, action, operator identity and current state digest.
2. Independent approvers approve that exact request. The operator cannot approve their own request; approver identities must be distinct.
3. Policy requires a configured quorum and coverage of every required role. Approval signatures are checked by an injected verifier backed by the deployment identity/trust system.
4. Ticket issuer signs the canonical, domain-separated request payload. Tickets expire within 15 minutes and carry a unique ticket ID and nonce.
5. Immediately before execution, executor validates signature, exact scope/action, request digest, expiry and current state digest.
6. Durable audit event is appended and ticket/nonce is atomically consumed by an external one-time store. Replay is rejected.
7. Executor performs the operation only after the gate returns authorized, then records outcome and verifies post-state.

## Required provider contracts
- Approval verifier: independently validates approver identity, role, authorization, signature, revocation and approval timestamp.
- Ticket issuer: signs the exact payload using a protected signing key.
- Ticket verifier: validates signature, issuer, key status and policy.
- One-time nonce store: atomic cross-process one-time consumption.
- Audit writer: durable append-only audit with externally verifiable integrity and retention.
- Executor: checks pre-state immediately before execution and validates post-state/result against the authorized action.

Provider failures, unknown identities, stale keys, invalid signatures, incomplete quorum, changed state, expired tickets, scope mismatch, nonce replay and audit failure must fail closed.

## Separation of duties
The operator is not an approver. Approvers must have distinct identities. Required roles are policy inputs, not caller-selected privileges. Production policy should separate security approval, data ownership and operational execution. A ticket authorizes one action on one tenant/stream/checkpoint/state binding, not general tenant access.

## Idempotency and replay
Ticket ID and nonce are consumed atomically. The nonce provider must be durable and shared by all executor instances. A repeated request must not execute twice. If an executor crashes after consumption, recovery requires new reviewed authorization unless a separately audited execution journal proves safe resumption. Never silently reset or reuse consumed nonces.

## Audit and state consistency
Audit append occurs before nonce consumption and before execution. Executor must persist an outcome event and verify post-state. If audit append or nonce consumption is unavailable, execution is blocked. If state changes after approval, the ticket is invalid and new approvals are required.

## Explicit non-goals / production boundary
This package supplies deterministic orchestration and provider contracts only. It does not deploy or certify an independent trust domain, cloud IAM, KMS/HSM, MFA, durable nonce database, WORM audit store, policy engine or recovery executor. Test callbacks are not cryptographic implementations. The module never restores, replays, quarantines, rotates keys or mutates recovered data.

## Validation
CI tests cover self-approval, duplicate identities, role separation, quorum, approval signature failure, scope mismatch, expiry, allowlisted actions, ticket signature failure, state drift, replay, provider outage, audit failure, canonical payload binding and malformed timestamps. CI is software validation, not production security certification.
