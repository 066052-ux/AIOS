# M052 F7K — Durable Lease Evidence Journal

## Purpose

This change adds a durable local journal for lease handoff evidence and
integrates it with the coordinator adapter. It addresses process-local
successor-grant loss during adapter restart. It does not turn SQLite into a
distributed fencing authority.

## Persisted handoff bundle

A single immutable journal event stores:

- The exact previous-owner lease grant.
- The authority's terminal validation for that previous lease.
- The exact successor-owner lease grant.
- The authority's current validation for the successor lease.
- Tenant, stream, fencing domain, drill identity, and stable event identity.

The journal uses a deterministic event ID scoped to tenant, stream, fencing
domain, and drill. Repeating the same handoff is idempotent. Reusing that
identity with different evidence is rejected. Events are hash chained and
protected by SQLite update/delete triggers.

## Restart recovery

When the coordinator adapter is reconstructed with the same journal and
requests the same drill:

1. It loads the persisted handoff bundle.
2. It checks that the stored previous grant matches the configured prior owner.
3. It asks the live authority to revalidate both the old and successor leases.
4. It refuses recovery if the old lease is current/unknown or the successor
   lease is no longer current.
5. It returns the persisted successor token only after live revalidation.

A journal record is evidence history, not a live authorization decision.
Persisted proof strings are opaque and must be authenticated by the injected
authority provider. The adapter never treats a stored validation as a
substitute for a fresh authority check.

If persistence or recovery is unavailable, token issuance fails closed. If the
authority has already issued a lease but the journal write fails, the adapter
withholds the token; a retry must use the same authority idempotency key.

## Local API

`SQLiteLeaseEvidenceJournal` exposes:

- `record_handoff(...)`: atomically append the four-part evidence bundle.
- `load_handoff(scope, drill_id)`: recover and validate the stored bundle.
- `verify_chain()`: verify the local event hash chain.
- `event_count()`: return the number of journal events.

Pass an instance as `evidence_journal` to
`FencingAuthorityCoordinatorAdapter`.

## Validation coverage

The tests cover:

- Process/adapter restart using a file-backed SQLite database.
- Recovery of the same successor lease without issuing another token.
- Idempotent exact replay and conflicting drill evidence rejection.
- Append-only trigger enforcement for ordinary SQL update/delete.
- Journal outage failing closed before a token is returned.

## Security and production boundary

This journal is a local SQLite reference implementation. Hash chaining and
triggers do not protect against a database administrator, filesystem rollback,
host compromise, or a malicious storage provider. It is not WORM storage,
cross-region consensus, a linearizable authority, or a cryptographic trust root.

Production still requires a separately operated durable linearizable lease
authority, authenticated/signed provider proofs, key lifecycle management,
trusted time, tamper-resistant replicated audit, durable coordinator claims,
and independent fencing enforcement at every writer. A recovered journal
entry must always be revalidated against that live authority before use.

Passing GitHub Actions validates this code path only; it is not production
security certification.
