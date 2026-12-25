# KEE V0.5 Unified Runtime Architecture Proposal

Status: proposed design; not an implementation claim.
Base: main at `a604a21769f792b3f3f9bcd15020732af00f69d5` (package `0.40.0`).
Purpose: consolidate the KEE runtime and define measurable performance work without weakening correctness, provenance, or authorization.

## 1. Executive decision

Do not perform a broad rewrite or add more milestone modules by default. Establish one canonical runtime path and evolve it through small, reversible PRs.

Target architecture:

1. Knowledge layer: canonical records, provenance, formulas, models, evidence, relationships.
2. Retrieval layer: structured filters, full-text search, optional vector retrieval, ranked candidates.
3. Reasoning layer: deterministic transformations, model applicability checks, hypothesis generation.
4. Validation layer: evidence checks, dimensional checks, counterexamples, uncertainty and conflict preservation.
5. Orchestration layer: one workflow entry point, task contracts, lifecycle and scheduling.
6. Execution boundary: host-owned identity, allowlisted capabilities, approval, idempotency and compensation.
7. Evolution layer: feedback proposals, evaluation, versioned promotion and rollback.

The existing M001-M040 modules remain independently testable specialists. A facade coordinates them; it must not duplicate their domain logic.

## 2. Non-negotiable invariants

- Preserve provenance, uncertainty, conflicts, counterexamples and source references.
- Never promote hypothesis/provisional knowledge to verified without the existing explicit validation process.
- No external side effect without host authorization and explicit allowlisting.
- No caller-supplied identity or approval evidence is trusted.
- No dynamic imports, eval, arbitrary shell, arbitrary SQL or unrestricted URL/filesystem access in the runtime.
- No automatic retry unless a handler declares an idempotency and retry contract.
- A timeout/cancellation does not prove that an external side effect did not happen.
- No same-database checkpoint is described as an independently protected trust anchor.
- Existing public behavior and APIs are preserved unless a documented migration justifies change.
- A performance target is not a measured result.

## 3. Canonical contracts

Define versioned, typed contracts for:

- `KnowledgeRecord`: id, kind, content, provenance, source, status, confidence/uncertainty, domain, relationships, schema_version.
- `FormulaModel`: id, expression, variables, units, assumptions, applicability, constraints, limitations, source, validation_status, version.
- `EvidenceRecord`: id, claim_id, source, method, observation, direction, quality, timestamp, limitations.
- `ReasoningRequest/Result`: request_id, problem structure, candidate models, evidence references, assumptions, counterexamples, conclusion, uncertainty.
- `TaskEnvelope`: task_id, canonical payload, payload fingerprint, requested capability, idempotency key, policy version, expiry.
- `ApprovalEvidence`: trusted actor, exact task fingerprint, capability set, policy version, expiry, decision and host-issued evidence reference.
- `AuditEvent`: event id, subject, actor, action, canonical payload, previous digest, digest version, timestamp, outcome and redaction metadata.

Contracts must define required fields, canonical serialization, size limits, error classes, compatibility rules and version negotiation. Avoid maintaining duplicate schemas in each adapter.

## 4. M051: task lifecycle integrity design

### 4.1 Versioned event chain

Introduce a new event digest version. For each task, define a documented genesis digest and calculate:

```text
event_digest = SHA256(
  domain_separator ||
  canonical_json({
    digest_version,
    task_id,
    event_id_or_sequence,
    previous_event_digest,
    event_body
  })
)
```

Use an unambiguous domain separator and canonical UTF-8 JSON. Include every security-relevant event field in the digest. Do not rely on mutable SQLite row order as the sole sequence authority; persist and validate a per-task sequence number under the same transaction.

### 4.2 Task payload binding

On every verification:
- Parse stored task JSON using strict rules.
- Re-canonicalize it and recompute its SHA-256.
- Compare against the stored task fingerprint.
- Require exactly one valid genesis/submitted event.
- Require the genesis event to bind the same task fingerprint.
- Verify sequence continuity, previous digest, event digest and state transition continuity.
- Verify final event state/version matches the task row.
- Fail closed on missing, duplicate, malformed or reordered events.

### 4.3 Legacy migration

Do not silently relabel old independently hashed events as a linked chain. Preserve their bytes and classify them as `legacy_unlinked`. Either:
- retain read-only legacy verification and begin a new v2 chain at a documented migration boundary; or
- reject migration if the legacy history cannot be safely reconciled.

Migration must be transactional, ordered, repeatable and tested against copied production-like databases. Never rewrite historical digests to imply guarantees they did not have.

### 4.4 Threat model

A hash chain stored only in the same SQLite file detects accidental or partial edits but does not prevent an administrator able to rewrite the entire database from recomputing the chain. Stronger tamper evidence requires an independently controlled anchor, authenticated storage or signatures whose keys are not writable by the database administrator.

## 5. M049: scalable audit architecture

### 5.1 Separate append path from full verification

The proposed append path is:
1. Acquire the SQLite write transaction.
2. Read the persisted current head and sequence.
3. Verify the head against the latest independently acknowledged anchor according to the configured assurance mode.
4. Compute the next event digest from the current head.
5. Insert the event and update the local head plus an anchor-outbox record atomically.
6. Commit.
7. Deliver the outbox record to the independent anchor service.
8. Mark the anchor receipt acknowledged only after verifying the service response.

The system must expose distinct states such as `locally_committed_unanchored` and `anchored`. Do not claim independent tamper evidence before anchor acknowledgement.

### 5.2 Avoid pretending a distributed transaction exists

SQLite and an external anchor cannot participate in one ordinary atomic transaction. Use an explicit outbox/reconciliation protocol:
- local event + outbox row commit atomically;
- anchor submission is idempotent by sequence and digest;
- anchor service rejects sequence gaps and conflicting digests;
- retries are bounded and observable;
- restart reconciliation resumes pending anchor delivery;
- if anchoring is mandatory, sensitive execution remains blocked while the chain head is unanchored;
- if offline operation is allowed, label the assurance downgrade and cap the unanchored event window by policy.

The external anchor must be separately administered and access-controlled. A second table or file writable by the same principal is not independent.

### 5.3 Verification modes

Provide explicit modes rather than silently changing guarantees:
- `strict`: full local integrity and chain verification plus required anchor agreement before sensitive operations.
- `incremental`: verify the trusted head and append only the next sequence; schedule full verification and require anchor reconciliation.
- `offline`: local-only operation with an explicit unanchored status and bounded policy window.

Full verification remains available and required for backup/restore, recovery, migrations, forensic checks and configured periodic audits. Any fast path must be opt-in, documented and threat-modelled.

### 5.4 Benchmark plan

Use the same runner class, Python, SQLite, storage and workload for before/after comparison. Measure:
- 1k, 10k and 100k events;
- p50/p95/p99 append latency and throughput;
- full verification latency;
- anchor acknowledgement latency and backlog;
- database and outbox size;
- CPU, memory and I/O;
- 1/2/4/8/16 writers with 100/1k/5k events per writer;
- crash/restart at local commit, before anchor submit, after anchor acceptance and before local acknowledgement;
- backup/restore with pending outbox and concurrent-writer quiescence.

The 20x objective applies only to a named metric and workload. Report it only if reproducible. Do not make a universal 20x claim.

## 6. Retrieval and reasoning performance

Build one retrieval facade over the existing knowledge repository:
- structured filters and SQLite indexes first;
- FTS5 for lexical retrieval;
- optional vector retrieval only when evaluated data shows added value;
- optional relationship traversal for multi-hop queries;
- provenance-preserving reranking.

Use a labelled benchmark set and report recall@k, precision@k, MRR/nDCG where applicable, plus cold/warm P50/P95 latency. A vector index is not automatically better and must not replace exact structured retrieval.

Model execution cache keys must include model version, canonical inputs, units, assumptions and relevant constraints. Never reuse results across different applicability conditions.

## 7. Single orchestration path

Expose one public workflow facade:

```text
request
 -> classify and structure
 -> retrieve
 -> synthesize evidence
 -> reason / generate hypotheses
 -> validate / counterexample checks
 -> produce conclusion and/or plan
 -> persist task proposal
 -> host approval
 -> host-authorized execution
 -> independent outcome verification
 -> feedback proposal
 -> reviewed, versioned evolution
```

The facade coordinates specialist modules but does not duplicate their algorithms. Plan-only remains the default. Execution is a separate explicit host-controlled operation.

## 8. Delivery sequence

1. M051 integrity fix and legacy migration design.
2. M049 benchmark harness completion: 100k, larger concurrency, anchor protocol fault tests.
3. M001-M040 source-to-test-to-contract traceability matrix.
4. Canonical contracts and single orchestration facade.
5. Retrieval index and labelled quality benchmark.
6. Model registry/cache with applicability-safe keys.
7. Agent execution boundary integration and host identity tests.
8. Evolution proposal/review/version/rollback path.
9. Full end-to-end, security, performance and packaging gates.
10. Release only after all V1.0 acceptance gates pass.

Each stage is a separate PR with evidence. Do not merge automatically.

## 9. Acceptance gates

- All task payload, genesis, event ordering, previous-head, final-state and migration tamper tests pass.
- Full legacy data remains readable or migration safely refuses.
- External anchor tests prove independent permissions, sequence continuity, replay resistance, idempotency and crash reconciliation.
- No external handler is called on denied, expired, stale or malformed approval paths.
- Retrieval quality does not regress on a fixed labelled set.
- Benchmark comparison uses identical environments and workloads.
- Existing tests remain intact; no skipped or weakened assertions.
- Python 3.11/3.12/3.13, wheel installation, CLI and offline E2E pass.
- Documentation states actual guarantees and residual limitations.
- No version bump, merge or release until explicit acceptance.

## 10. Immediate implementation tickets

- M051: task lifecycle payload and event-chain integrity.
- M052: audit append/outbox/independent anchor protocol.
- M053: canonical contracts and module traceability matrix.
- M054: unified retrieval facade and labelled benchmark.
- M055: unified orchestration contract and E2E integration.

These ticket numbers are proposals only; create them only after scope and dependencies are agreed.
