# M052 F7E-C Domain Verifier Adapter Contract — Phase 2

Status: proposed integration contract. This document does not implement or claim end-to-end verifier integration.

## Objective

Define the boundary between the Phase 1 `UnifiedVerifierStateStore` transaction coordinator and the existing domain-specific cryptographic verifiers. Phase 2 must reuse audited verification primitives; it must not duplicate cryptographic validation or call six independent state stores while claiming one atomic commit.

## Existing verified primitives (paths and public entry points)

The integration must inspect and pin the exact API contracts at implementation time. Current repository modules include:

- Root-of-Roots: `kee.root_of_roots_state.RootOfRootsStateStore`; `kee.root_of_roots_rotation.verify_root_of_roots_transition`; `kee.trust_chain.RootOfRootsTrustAnchor`.
- ITA authorization and root-anchored trust: `kee.trust_chain.verify_ita_authority_authorization`, `verify_root_anchored_trust_bundle`, and `verify_root_anchored_trust_chain`.
- Approver Root: `kee.approver_root_rotation.verify_approver_root_transition`; `kee.approver_root_state.ApproverRootStateStore`.
- Trust Policy: `kee.transparency_trust_policy.verify_transparency_trust_policy`; `kee.transparency_trust_policy_state.TransparencyTrustPolicyStateStore`.
- Transparency log keys and receipts: `kee.transparency_keys.StaticTransparencyLogKeyRegistry`; `kee.transparency_log.verify_publication_receipt` and `verify_consistency_proof`.
- ARCA: `kee.anti_rollback.verify_signed_manifest`, `verify_manifest_entries`, `verify_scope_matches_entries`; ARCA authority, publication and retention evidence verifiers in `kee.trust_chain`.

The existing SQLite state stores are local reference adapters. Phase 2 must not invoke their independent commits from inside the unified transaction.

## Required architecture

### 1. Explicit verifier registry

Introduce an immutable, explicitly constructed registry keyed by the six `STATE_DOMAINS`. Construction must fail unless every required domain has exactly one registered verifier implementation and a declared protocol/profile identifier.

A registry entry must contain:
- domain identifier;
- verifier implementation (pure validation; no persistence);
- accepted protocol/profile identifier(s);
- required external trust inputs, supplied out-of-band;
- declared cross-domain dependencies.

No candidate object may supply or override its own trust anchor, public-key registry, minimum threshold, policy floor, or verifier implementation.

### 2. Pure domain verification

Each verifier receives:
- the typed candidate;
- strict canonical object and evidence values;
- immutable externally provisioned trust configuration;
- a transaction-bound validation context;
- a single explicit verification-time value.

It must return an immutable verified result or raise a typed verification error. It must not write databases, update caches that affect trust decisions, perform network calls, or mutate global state. External I/O and trusted-time acquisition happen before the transaction and are represented by authenticated, freshness-bounded inputs.

### 3. Transaction-bound state context

The coordinator owns sequencing, predecessor checks, and the single SQLite transaction. A verifier may not independently advance high-water state.

The context must distinguish:
- accepted heads at transaction start;
- each candidate's historical predecessor snapshot;
- the full proposed batch;
- the registry's declared dependency graph.

For exact retries, the historical context must be reconstructed consistently for the entire retried batch, not by replacing only one domain's head while leaving other domains at their current values. For mixed retry/new batches, the implementation must define and test whether the batch is rejected or how a coherent validation snapshot is formed. The default safe behavior is reject mixed historical retries and new advances in one batch.

### 4. Cross-domain binding

The registry must declare and enforce applicable relationships, including:
- ITA authorization bound to the accepted Root-of-Roots generation and digest;
- Approver Root transition bound to the authorized ITA and predecessor root;
- Trust Policy bound to the accepted Approver Root and policy sequence;
- log-key registry bound to the accepted Trust Policy;
- ARCA manifest/publication/retention evidence bound to the correct authority, policy, epoch, scope and manifest digest;
- transparency tree-head growth bound to the pinned log identity and valid consistency proof.

A matching identifier or equal digest alone is not sufficient unless the underlying protocol defines that exact binding.

### 5. Canonical object and evidence binding

For every domain, the adapter must establish that:
- raw bytes are strict canonical JSON;
- the parsed object has the exact domain schema;
- candidate domain, subject, scope, sequence, predecessor and verification profile match the parsed object/evidence fields where the protocol defines them;
- the verifier validates signatures and authorization using externally pinned trust inputs;
- the returned verified result commits to the exact candidate object and evidence digests.

The generic coordinator's SHA-256 commitments are storage identities, not proof of authenticity.

### 6. Persistence integrity and concurrency

Before Phase 2 is considered complete, add checks that:
- the current head equals the latest append-only history record for that domain/subject;
- history sequence is contiguous from genesis;
- every predecessor digest matches the previous record's object digest;
- stored canonical object/evidence bytes recompute to their recorded digests;
- stored records parse and satisfy their canonical representation;
- corruption fails closed without advancing any state;
- concurrent writers serialize and stale candidates fail without partial writes.

The SQLite database remains a local reference store. These checks do not establish protection from a privileged database administrator or backup rewrite.

## Required test matrix

1. Each of the six domain verifiers accepts a valid fixture and rejects invalid signature, unauthorized signer, revoked/expired authority, wrong protocol and wrong scope.
2. External trust anchors cannot be self-supplied or replaced by candidate content.
3. Candidate domain/subject/scope/sequence/predecessor/profile mismatches are rejected.
4. Each declared cross-domain dependency is tested with valid and mismatched predecessor states.
5. One invalid candidate causes whole-batch rollback across all domains.
6. Exact retry re-verifies against a coherent historical batch context and creates no duplicate history.
7. Mixed retry/new batch follows the documented fail-closed rule.
8. Corrupt head, missing history, history gap, altered evidence bytes and digest mismatch fail closed.
9. Concurrent writers cannot both advance the same predecessor.
10. Restart preserves verified heads and history without silently repairing corruption.

## Non-goals and security boundary

Phase 2 does not itself deliver independent administrative custody, WORM retention, remote quorum durability, trusted time, KMS/HSM custody, secure deployment separation, or a production trust authority. Those require separately administered infrastructure, operational controls, threat modeling and independent review.

No claim of full six-domain end-to-end verification is permitted until the registry, all six adapters, cross-domain bindings, integrity checks and required tests are implemented and the GitHub Actions run for the exact head SHA succeeds.
