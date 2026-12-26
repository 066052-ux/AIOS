# M052 F7E-C: Unified Verifier State Contract

Status: design contract; not a runtime implementation.

## 1. Purpose

Define the verifier-side state model required to coordinate the trust domains used by F7E without treating independently persisted SQLite stores as one atomic system.

The contract covers six high-water domains:

1. Root-of-Roots generation and rotation sequence.
2. Independent Trust Authority (ITA) authorization generation.
3. Approver Root generation and rotation sequence.
4. Trust Policy sequence.
5. Independent Anti-Rollback Checkpoint Authority (ARCA) epoch.
6. Transparency Log tree head, scoped by log identity.

This document does not claim that these six domains are currently persisted or atomically committed together.

## 2. Security invariant

A verifier may advance its accepted state only when every candidate object in the proposed state transition has been verified against:
- an externally provisioned trust anchor or an already accepted predecessor;
- the exact canonical bytes whose digest is being committed;
- the verifier's current high-water for that trust domain;
- a trusted verification time and explicit scope;
- the required signature thresholds and key lifecycle rules.

A digest string, identifier, generation number, or signature embedded in a candidate bundle is not proof that the referenced object is authorized or valid.

## 3. Canonical state record

The future runtime MUST represent each accepted domain head with at least:

- `domain`: one of the six registered domain identifiers;
- `subject_id`: stable identity within that domain (for example ITA ID or log ID);
- `sequence`: monotonic domain sequence / generation / epoch;
- `object_sha256`: digest of the exact canonical object bytes;
- `predecessor_sha256`: accepted predecessor digest, or null only for an explicitly pinned genesis;
- `scope`: canonical, explicit scope binding;
- `accepted_at`: verifier-recorded UTC timestamp;
- `verification_profile`: versioned verifier ruleset identifier.

The primary key is (`domain`, `subject_id`). A unique constraint MUST prevent two different accepted object digests for the same domain, subject, and sequence.

## 4. Atomic batch acceptance

The future unified runtime MUST expose an all-or-nothing batch operation:

1. Begin a serializable write transaction (or the strongest equivalent supported by the selected backend).
2. Load all current heads for every affected domain.
3. Re-validate each supplied evidence object against those exact heads. Verification must not rely on stale snapshots fetched before the transaction.
4. Validate cross-domain bindings (for example: Root-of-Roots authorization of the ITA key; ITA authorization of the bundle; Approver Root authorization of Trust Policy; Trust Policy-derived log registry; ARCA evidence binding the intended manifest and scope).
5. Reject duplicate domain subjects, conflicting candidate heads, missing required domains, sequence gaps, rollback, and same-sequence equivocation.
6. Append immutable acceptance evidence and update every affected head in the same transaction.
7. Commit only if every validation succeeds; otherwise roll back all writes.

No partial acceptance is permitted for a declared atomic batch.

## 5. Idempotency and conflict handling

- An exact retry is idempotent only when canonical object bytes, signatures, scope, predecessor, and sequence match the previously accepted record.
- Same sequence with a different object digest is equivocation and MUST fail closed.
- A lower sequence is rollback and MUST fail closed.
- A higher sequence with a missing predecessor is a gap and MUST fail closed.
- Reusing a historical key identity or public-key material is rejected unless a future versioned policy explicitly defines a safe reuse exception.
- A retry must be re-verified against its historical predecessor; matching only the current head digest is insufficient.

## 6. Cross-domain dependency order

The verifier dependency graph is:

`externally pinned Root-of-Roots`
→ `verified ITA authorization`
→ `verified Trust State Bundle`
→ `verified Approver Root chain`
→ `verified Trust Policy`
→ `policy-derived Transparency Log Key Registry`
→ `verified ARCA manifest and publication evidence`
→ `verified transparency receipt / inclusion evidence`.

The exact graph may permit independent branches, but no downstream object may bootstrap its own upstream authority. The runtime must encode dependencies explicitly rather than trusting a bundle's claimed digests.

## 7. Existing implementation reuse

The implementation phase SHOULD reuse the existing pure verification primitives and state validation logic where their contracts are sufficient:

- `root_of_roots_rotation.py` and `root_of_roots_state.py`;
- `approver_root_rotation.py` and `approver_root_state.py`;
- `transparency_trust_policy.py` and `transparency_trust_policy_state.py`;
- `transparency_keys.py` and `transparency_log.py`;
- `anti_rollback.py` and the F7D verifier tree-head state implementation.

The existing state stores use separate SQLite schemas and transaction boundaries. Calling them sequentially does NOT provide cross-domain atomicity. The unified runtime must either:
- refactor the validators to accept a shared transaction / repository abstraction; or
- implement one canonical state repository and reuse only pure verification functions.

It MUST NOT claim atomicity by orchestrating multiple independent SQLite commits.

## 8. Persistence and operational boundary

SQLite may be used as a local reference backend for deterministic tests. A successful SQLite transaction proves local database atomicity only. It does not establish:
- independent administrative custody;
- tamper-resistant or WORM retention;
- protection against an administrator rewriting the database and backups;
- remote replication or quorum durability;
- trusted time;
- KMS/HSM key custody;
- production deployment or separation of trust domains.

Production claims require separate evidence for these controls.

## 9. Required tests for the runtime phase

At minimum:

- all six domains accepted in one atomic batch;
- failure in each domain leaves every head and history table unchanged;
- concurrent writers cannot create forks;
- exact retry is idempotent;
- same-sequence/different-digest equivocation is rejected;
- rollback, sequence gap, wrong predecessor and scope mismatch are rejected;
- candidate bundle cannot supply or replace the external genesis pin;
- cross-domain digest references are checked against actual canonical object bytes;
- policy cannot lower verifier-pinned threshold;
- log keys are derived from verified policy, not from candidate bundle claims;
- ARCA manifest, publication and inclusion evidence are cryptographically verified;
- restart preserves all heads and evidence;
- corrupted or incomplete persisted state fails closed.

## 10. Explicit non-goals

This design contract does not implement a unified state engine, remote service, ARCA, transparency log, WORM storage, trusted clock, KMS/HSM integration, or production deployment. Those remain separate implementation and operational milestones.
