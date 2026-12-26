# M052 F7E-C Unified Verifier State Runtime — Phase 1

Status: local SQLite reference runtime for atomic verifier-state persistence. This is not a production trust service.

## Implemented

`src/kee/unified_verifier_state.py` provides:
- Six registered high-water domains: Root-of-Roots, ITA authorization, Approver Root, Trust Policy, ARCA epoch, and transparency tree head.
- Canonical JSON byte checks with duplicate-key and non-finite-number rejection.
- Domain-separated SHA-256 commitments to exact object and evidence bytes.
- One SQLite WAL / synchronous FULL database for all six state domains.
- `BEGIN IMMEDIATE` transaction around snapshot loading, sequence/predecessor checks, trusted verifier callbacks, append-only history writes and head updates.
- Atomic rollback if any callback or persistence operation fails.
- Per-domain/subject monotonic sequence, predecessor binding, rollback/gap/fork/equivocation rejection.
- Exact retry comparison and re-verification against the historical predecessor context.
- Restart-persistent heads and evidence history.

## Trust boundary

The repository is a persistence and transaction coordinator, not a cryptographic trust authority. Each domain's callback is trusted in-process code and MUST perform the appropriate signature, authorization, scope, validity, revocation, cross-domain object binding and trusted-time checks. The repository cannot establish that an arbitrary callback is correct.

The callback receives the accepted heads visible inside the transaction and the complete proposed batch. It can therefore enforce cross-domain relationships, but the caller must register only audited verifier callbacks. Missing callbacks fail closed.

The current phase does not yet wire all six existing domain-specific verifiers into a single production validation pipeline. In particular, this PR does not claim end-to-end integration of ITA authorization, approver-root rotation, signed Trust Policy, ARCA publication/retention evidence, and transparency consistency proofs into one callback registry.

## Atomicity semantics

All candidate heads in one call are checked and persisted in one SQLite transaction. A failure leaves all heads and history unchanged. The database transaction is serialised with `BEGIN IMMEDIATE`; concurrent writers cannot both advance the same predecessor in this reference adapter.

Exact retries compare canonical object bytes, evidence bytes, sequence, predecessor, scope and verification profile, then re-run the registered callback using the historical predecessor context. A retry does not create a second history record.

## Limitations

SQLite atomicity is local database atomicity only. It does not provide independent administrative custody, WORM retention, remote quorum durability, protection against privileged database/backup rewriting, trusted time, KMS/HSM custody, or deployment separation. Production use requires an independently administered state authority and operational controls.

## Test scope

Tests cover six-domain batch acceptance, whole-batch rollback, exact retry, same-sequence equivocation, sequence gap, rollback/predecessor mismatch, valid successor, duplicate batch keys, canonical byte enforcement, missing callbacks, and restart persistence. GitHub Actions results are reported separately and only after the run completes.
