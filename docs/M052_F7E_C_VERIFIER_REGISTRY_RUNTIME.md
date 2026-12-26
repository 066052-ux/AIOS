# M052 F7E-C Verifier Registry Runtime — Phase 2A

Status: registry framework implemented; domain cryptographic adapters are not yet wired.

## Implemented

`kee.verifier_registry` adds:
- `DomainVerifierSpec`: one domain's protocol ID, accepted verification profiles, dependencies, out-of-band trust inputs and verifier callback.
- `DomainVerifierRegistry`: immutable registry requiring exactly one verifier for each of the six `STATE_DOMAINS`.
- `VerifiedDomainState`: typed result binding domain, subject, sequence, scope, object digest, evidence digest and verification profile to the exact candidate.
- `callbacks()`: adapts typed verifier callbacks to the existing `UnifiedVerifierStateStore.accept_batch` callback interface.
- Recursive defensive copying/freezing of supported trust-input values.
- Fail-closed checks for missing/duplicate domains, unsupported profiles, unavailable declared dependencies, wrong callback domain, untyped verifier results and candidate/result binding mismatch.

## Security boundary

This phase establishes registry mechanics and trust-input separation only. It does not claim that the registered callbacks perform cryptographic verification. The callback supplied for each domain must invoke the existing domain-specific verifier using out-of-band pins and transaction context. Callback purity is a documented contract, not mechanically enforceable by Python.

The existing Phase 1 transaction coordinator currently supplies only the current heads and full candidate batch. Its retry path constructs a per-candidate predecessor view; it does not yet provide a coherent historical snapshot for every member of an all-domain retry. Therefore this registry phase does not claim complete cross-domain historical retry safety.

## Tests

The added tests cover exact six-domain registration, duplicate/missing/unknown domains, immutable trust-input snapshots, profile enforcement, dependency availability, typed result enforcement, exact candidate binding and immutable callback mapping. GitHub Actions results must be checked against the exact commit SHA before reporting pass counts.

## Next

1. Add coherent batch historical snapshots and reject mixed retry/new batches in the transaction coordinator.
2. Add persisted-head/history integrity validation.
3. Implement domain-specific adapters, beginning with externally pinned Root-of-Roots and ITA authorization, then the remaining domains.
4. Add cross-domain fixtures and whole-batch rollback tests using real domain verifier primitives.

SQLite remains a local reference adapter, not independent production custody.


## Phase 2B — persisted integrity and retry hardening

The transaction coordinator now validates the complete persisted history before accepting a batch:
- contiguous per-subject sequence beginning at genesis;
- predecessor digest chain;
- canonical object/evidence bytes and recomputed domain-separated digests;
- UTC accepted-at values;
- exact previous-head snapshots;
- one-to-one agreement between latest history records and current heads.

Retry handling classifies the whole batch before callbacks. Mixed retry/new batches fail closed before any callback is invoked. An all-retry batch reconstructs one coherent predecessor-head snapshot for every retried member and passes that same immutable snapshot to every callback.

These checks detect accidental or unauthorized database modification relative to the locally stored digests and chain. They do not provide an external trust anchor or protect against an attacker able to rewrite the entire SQLite database and all corresponding records. SQLite remains a local reference adapter.


## Phase 2C — transaction-bound accepted record snapshots

`VerifierValidationContext` now exposes an immutable `records` mapping alongside heads and the full candidate batch. Each record carries the exact accepted canonical object, canonical evidence, sequence, predecessor, scope, verification profile and acceptance timestamp.

For a new batch, callbacks receive the current accepted records visible under the active SQLite write transaction. For an all-retry batch, the coordinator reconstructs the same predecessor snapshot for every retried member, including the previous accepted record bytes; genesis retries correctly remove that domain from the predecessor snapshot.

This is necessary for domain verifiers that must validate a rotation against the actual previously accepted keyset or policy, rather than relying on a caller-maintained mutable cache. It is still only transaction-local context: domain-specific adapters must independently pin genesis trust inputs out of band and verify the complete candidate envelope.
