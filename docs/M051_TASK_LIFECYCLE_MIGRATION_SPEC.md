# M051 Task Lifecycle Integrity and Legacy Migration Specification

Status: implementation specification; not runtime implementation or validation evidence.
Related: Issue #26, PR #27.
Baseline audited: main `a604a21769f792b3f3f9bcd15020732af00f69d5`, package `0.40.0`.

## 1. Security and compatibility objectives

M051 must make task payload verification and new event linkage deterministic while preserving the historical meaning of existing M038 records.

The migration must not:
- rewrite old event digests and describe them as a chain;
- silently drop, reorder, or synthesize historical events;
- mark a legacy event as v2 merely because a migration assigned it a sequence;
- claim that a hash chain stored in the same SQLite file protects against a local administrator who can rewrite the whole database;
- weaken M048 runtime audit verification.

A successful migration means: legacy history is explicitly classified and retained; a well-defined v2 boundary is created; all subsequent events are linked and bound to the task payload; the verifier rejects ambiguity or inconsistency.

## 2. Proposed schema

Use an ordered migration ledger, for example `kee_schema_migrations(version INTEGER PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at TEXT NOT NULL)`. Migration application and ledger insertion must commit in one SQLite transaction.

Add nullable/versioned columns to `kee_task_events`:
- `digest_version INTEGER NOT NULL DEFAULT 1`
- `task_sequence INTEGER NULL`
- `previous_event_sha256 TEXT NULL`
- retain the existing `event_sha256` column without rewriting legacy values.

Add a unique partial index for v2 task sequence, equivalent to uniqueness of `(task_id, task_sequence)` where `digest_version = 2`. Add constraints/indexes only after preflight checks prove existing data will not violate them.

Legacy rows remain `digest_version = 1`, with `task_sequence IS NULL` and `previous_event_sha256 IS NULL`. They are verified only under the explicitly named legacy verifier. Never backfill v2 sequence numbers or previous hashes onto old rows.

New v2 rows require:
- `digest_version = 2`;
- positive contiguous `task_sequence`;
- non-null `previous_event_sha256`;
- canonical event body and digest;
- a digest that includes the version, task ID, sequence, previous digest and every security-relevant event field.

The exact DDL must be tested against the repository's supported SQLite versions before implementation.

## 3. Canonical task payload rules

Parse stored `task_json` strictly:
- reject duplicate object keys at every nesting level;
- reject NaN, Infinity and -Infinity;
- reject invalid UTF-8 and malformed JSON;
- require the expected top-level task schema and types;
- canonicalize with one documented UTF-8 JSON encoding, sorted object keys, compact separators, and non-finite numbers forbidden.

Recompute `SHA256(canonical_task_json)` and require equality with `kee_tasks.task_sha256`. Do not hash the raw stored text and call that the canonical task fingerprint.

The submit event must bind the same recomputed fingerprint. Missing, duplicate, malformed or conflicting submission evidence fails closed. If the original task serializer permitted representations that cannot be safely parsed under strict rules, classify the record as legacy-unverifiable and refuse v2 migration for that task rather than guessing.

## 4. Legacy boundary and v2 genesis

For each task, migration first validates and snapshots the legacy state using the existing v1 verifier plus strict task payload checks. If any legacy event, task fingerprint, state transition, or task row is inconsistent, abort the migration transaction; do not partially migrate that task.

Construct a deterministic legacy transcript commitment from the ordered legacy event records, including their immutable identifiers, event fields, payload bytes and stored v1 digests. Store this commitment in the first v2 `migration_boundary` event payload. The commitment documents which legacy history the new chain starts after; it does not retroactively make that history a linked chain or prove that it was authentic before migration.

For each migrated task:
1. Preserve all v1 rows byte-for-byte and keep them marked v1/legacy.
2. Insert exactly one v2 `migration_boundary` event with `task_sequence = 1`, a fixed documented genesis previous digest, and a payload containing the strict task fingerprint, legacy transcript commitment, legacy event count, legacy terminal state/version, migration identifier and format version.
3. The boundary event must preserve the task's current state (a documented same-state boundary event); it must not fabricate a business state transition.
4. Subsequent v2 transitions use sequence 2 onward and link to the preceding v2 event digest.
5. Persist the per-task v2 head/sequence only if the implementation needs a materialized cache; treat it as untrusted derived data and recompute/compare it during verification.

If a task has no legacy history, use a separately specified empty-history genesis path; do not pretend it has a submitted event unless a real valid submission event exists.

The migration boundary is a trust-format boundary, not an external trust anchor. A full database rewrite by a local administrator can still rewrite the v1 rows, boundary commitment and v2 chain together.

## 5. Event digest definition

Use a versioned domain separator such as `KEE:TASK_EVENT:V2\0`. Define the exact canonical digest input in code and tests, including:
- digest version;
- task ID;
- per-task sequence;
- previous event digest;
- event ID if and only if its allocation semantics are stable and documented;
- from/to state;
- event type;
- actor;
- timestamp representation;
- canonical payload.

Do not include nondeterministic or mutable fields outside the canonical digest contract. Use fixed timestamp normalization and reject unsupported values. Compare digests with constant-time comparison where the surrounding security design requires it.

Genesis must be a fixed, documented digest derived from a domain-separated constant and task identity, or an equally explicit construction. Do not use an ambiguous all-zero sentinel without defining its scope and binding.

## 6. Verification algorithm

For a task, the verifier must:
1. Strictly parse and schema-check task JSON.
2. Recompute and compare the task fingerprint.
3. Load all events in deterministic order.
4. Validate the v1 legacy prefix using the v1 verifier and confirm there is no interleaving of v1 and v2 rows.
5. Require exactly one v2 migration boundary (or the explicitly specified empty-history genesis) when v2 exists.
6. Verify the legacy transcript commitment against the preserved v1 prefix.
7. Verify v2 sequence starts at 1 and is contiguous with no duplicates or gaps.
8. Verify the first v2 event uses the documented genesis and binds the recomputed task fingerprint.
9. For every v2 event, recompute the digest and compare its previous digest with the prior verified digest.
10. Validate legal state transitions, including the documented no-op migration boundary.
11. Verify final event state and task version against the task row using the actual version semantics defined by the implementation.
12. Reject unexpected digest versions, unknown event types, malformed canonical payloads, extra genesis events, missing boundaries, event reordering, missing events, duplicate events, or a stale/mismatched cached head.

Do not assume `event_id` is contiguous per task; it is a global key. The per-task sequence is the explicit ordering authority for v2.

## 7. Transaction and concurrency rules

Submission, transition, sequence allocation, event insertion, and task-row update must be atomic.

Use an explicit SQLite write transaction (for example `BEGIN IMMEDIATE`) or a compare-and-swap update that guarantees only one writer can claim the next task version/sequence. A failed insert or stale version must roll back the entire state change.

The implementation must define lock/busy behavior and must not silently retry non-idempotent operations. Concurrent transitions against the same expected version must result in exactly one successful transition; all others receive the documented conflict/stale-state result. Concurrent transitions on different tasks must not corrupt per-task sequence assignment.

## 8. Migration operational safety

Migration must be:
- ordered and versioned;
- transactional per database or per task with a documented atomicity boundary;
- idempotent after successful commit;
- safe to retry after process interruption;
- preceded by a verifiable backup;
- preflighted for duplicate keys, invalid JSON, missing submit events, orphaned events, foreign-key violations and state inconsistencies;
- reversible by restoring the pre-migration backup, not by silently downgrading v2 records.

Never run a destructive schema rewrite. If a database cannot be safely migrated, preserve it and return a typed, actionable migration refusal.

## 9. Required adversarial tests

### Payload and parser
- task JSON changed without changing fingerprint;
- task fingerprint changed without changing task JSON;
- duplicate JSON keys at nested levels;
- NaN/Infinity;
- malformed UTF-8/JSON and wrong schema;
- submit payload fingerprint missing, malformed or mismatched.

### Event chain
- missing, duplicated or multiple genesis/boundary events;
- changed previous digest, event body or digest;
- deleted, inserted, reordered or duplicated events;
- sequence gap, duplicate sequence and non-positive sequence;
- legacy/v2 interleaving and unsupported digest version;
- legacy transcript commitment mismatch;
- final state/version mismatch and illegal transition.

### Migration and recovery
- valid legacy fixture with byte-for-byte v1 preservation;
- invalid legacy fixture safely refused;
- interruption before migration commit, then reopen/retry;
- repeated migration is a no-op;
- backup restore before and after migration;
- foreign-key and unique-index preflight failures;
- concurrent migrations;
- migration and transition race.

### Concurrency
- two writers transition same task/version simultaneously: exactly one succeeds;
- two writers transition different tasks: both can succeed with valid independent sequences;
- crash before event insert and after insert-before-commit;
- reopen and verify after each injected interruption.

Tests must assert exact state, row count, sequence, digest and typed error. Do not merely assert that an exception occurred.

## 10. Acceptance and evidence

M051 is complete only when:
- the schema migration is ordered, transactional, repeatable and recovery-tested;
- all legacy rows remain intact and explicitly v1;
- strict task payload verification and v2 linkage pass all adversarial tests;
- concurrency tests prove atomic sequence allocation and state transitions;
- Python 3.11/3.12/3.13 CI passes;
- backup/restore and M048 tests remain passing;
- documentation states the local-admin rewrite limitation;
- the tested commit SHA and workflow run are recorded.

A GitHub draft PR without CI evidence is implementation-in-progress, not accepted. No merge, main-branch change, version bump or release is implied by this specification.
