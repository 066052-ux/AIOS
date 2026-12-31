# H007 Audit Outbox, Sink, and Retention Acceptance

## Status

Draft implementation evidence. The H007 test suite passed on exact PR head
`957be40db810d63d635103cad93cad452b877532`:

- GitHub Actions: [KEE CI run 52897825365](https://github.com/066052-ux/AIOS/actions/runs/52897825365)
- Result: **890 passed in 7.70s**.
- This is repository CI evidence, not production deployment or compliance acceptance.

## Implemented behavior

### Durable outbox and delivery

- SQLite file-backed outbox with WAL and FULL synchronous mode.
- Atomic enqueue and claim transactions; stable event-ID conflict checks.
- Lease owner/token fencing on acknowledgement and failure.
- Expired-lease reclaim and bounded retry/dead-letter behavior.
- Explicit dead-letter replay.
- Delivery is **at-least-once**. A sender crash after receiver acceptance but before local acknowledgement can redeliver the same event.

### HTTPS sink adapter

- `HttpAuditSink` builds a deterministic JSON request and stable `Idempotency-Key`.
- HTTPS endpoint validation, finite timeout validation, controlled auth-header injection, and sanitized error codes.
- Transport is injected; this package does not create a production network client or bind real credentials.
- 2xx is accepted; retryable and rejected response classes are separated.
- Receiver-side atomic deduplication is a required integration contract, not an implemented production receiver.

### Retention and legal hold

- `SQLiteAuditRetentionStore` persists current legal-hold state and append-only hold history.
- Purge preview is read-only.
- Purge only removes delivered events past the configured retention cutoff when an explicit `clear` hold state exists.
- Missing hold state fails closed; held events are retained.
- Legal-hold updates and purge serialize using `BEGIN IMMEDIATE` on the same SQLite database.
- Purged event IDs receive tombstones; enqueue and late legal-hold updates reject tombstoned IDs.
- Tombstones and hold history are retained; no compaction or tombstone expiry policy is implemented.

## Executable test coverage

The H007 tests include:

- Outbox enqueue, deduplication, conflict, lease, retry, dead-letter, and replay behavior.
- Sender crash after receiver acceptance and before sender acknowledgement; redelivery preserves event ID and request body.
- Health snapshot and deterministic threshold evaluation.
- Purge preview, eligibility, fail-closed unknown hold, and held-event retention.
- Cross-process legal-hold versus purge race with SQLite write-lock serialization.
- Transaction rollback when deletion fails after tombstone insertion.
- Schema v1-to-v2 upgrade preserving existing outbox rows.
- Purged event-ID reuse and late legal-hold rejection.

## Explicit non-claims / remaining production work

The passing test suite does not establish:

1. Exactly-once external side effects. The sender is at-least-once; receiver deduplication must be atomic with the receiver's business effect.
2. A production HTTP transport, endpoint identity, TLS trust configuration, secret rotation, or credential provisioning.
3. OS-process/service supervision, deployment health probes, or restart policy.
4. Operational alert delivery, metrics export, alert deduplication, or escalation.
5. Backup/restore, disaster recovery, multi-host database coordination, or production-scale contention behavior.
6. Legal/compliance approval of retention duration, hold authorization, audit immutability, tombstone lifetime, or purge evidence.
7. Privacy classification or automatic PII/secret detection. Producers must only enqueue approved bounded metadata codes.
8. Production acceptance of H010-D3 or cross-store crash consistency.

## Deployment gate

Before production enablement, bind and test a real transport in a controlled environment; implement and verify receiver-side atomic idempotency; define authentication and key rotation; validate backup/restore and operational monitoring; and obtain policy/legal approval for retention and legal-hold procedures.

Missing evidence is **UNVERIFIED**, not PASS. Keep the integration PR in Draft until these deployment-owned controls and the broader H010-D3 acceptance gaps are reviewed.
