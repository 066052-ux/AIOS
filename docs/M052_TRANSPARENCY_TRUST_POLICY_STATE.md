# M052 F7D Transparency Trust Policy State Store

## Purpose

Persist the verifier's accepted trust-policy high-water so an old but validly
signed policy cannot silently replace a newer policy after restart or restore.

## Acceptance transaction

1. Acquire a SQLite write transaction.
2. Read the current policy sequence and digest.
3. Verify the exact policy schema, detached Ed25519 threshold signatures,
   validity interval, expected policy identity, and predecessor chain against
   the stored high-water.
4. Reject rollback, sequence gaps, same-sequence different-digest forks,
   unknown approvers, invalid signatures, or expired policies.
5. Append the accepted policy envelope and detached signatures to history.
6. Atomically advance the current head and commit.

An exact retry of the current sequence and digest is idempotent. A policy is
never written to history or promoted to head before cryptographic verification.

## State and audit

The reference store retains policy identity, sequence, digest, predecessor
digest, canonical policy bytes, detached signatures, and acceptance time.
History is append-only through this API and keyed by policy identity and
sequence. Database administrators can still alter SQLite files directly;
this is not WORM storage or a tamper-proof audit log.

## Security boundary

This SQLite implementation is a deterministic local reference adapter only.
Production requires independent verifier administration, external anti-rollback
custody, immutable/WORM audit retention, authenticated trusted time, protected
approver-key roots, backup/restore controls, and recovery drills. The store does
not authenticate or rotate approver root keys and does not replace signature
verification at each policy acceptance.
