# M052 F7E Independent Trust Authority Architecture and Contract

Status: F7E architecture/contract proposal only. It is not a runtime implementation, deployed authority, production certification, or evidence that an external trust service is configured.

## 1. Objective

F7E defines how an independent verifier obtains, validates, retains, rotates, and recovers the trust state required to verify F7D transparency evidence.

F7D protects witness/verifier history against silent rollback. F7E addresses the trust dependencies underneath that protection: who authorizes approver roots, who authorizes trust-policy changes, which transparency-log keys are trusted, and how a verifier knows that the trust state itself has not been replaced or rolled back.

The design MUST prevent a publisher, log operator, witness operator, or single infrastructure administrator from unilaterally changing verifier trust roots or presenting a stale but correctly signed trust state as current.

## 2. Security objectives and non-goals

F7E MUST provide:
- explicit verifier trust bootstrap rooted in independently provisioned trust material;
- cryptographic binding between authority identity, authority keys, approver roots, trust policies, log-key registry snapshots, and F7D anti-rollback checkpoints;
- monotonic trust-state generations and predecessor binding;
- independently retained verifier high-water state;
- dual-control root rotation, key revocation, emergency recovery, and auditable restoration;
- fail-closed behavior when freshness, signatures, policy scope, or independent retention cannot be established.

F7E does NOT by itself provide:
- proof that a legal entity or human identity is genuine;
- secure hardware custody unless a separately reviewed KMS/HSM implementation is deployed;
- trusted time merely by parsing a timestamp;
- independence merely by using a second database, cloud region, account, or service;
- automatic trust repair, silent root replacement, or automatic acceptance of conflicting histories.

## 3. Trust domains and roles

The following roles MUST be separated by effective administrative authority, credentials, audit control, and recovery process:

1. **Verifier** — validates trust objects and retains its own highest accepted trust generation and digest.
2. **Independent Trust Authority (ITA)** — publishes signed trust-state transitions and maintains immutable, auditable history. ITA cannot overwrite verifier high-water state.
3. **Root Custodians** — independently control the offline root-of-roots key ceremony and authorize root transitions using a threshold.
4. **Policy Approvers** — authorize transparency trust-policy snapshots under the currently accepted approver root.
5. **Transparency Log Operator** — operates the append-only log and signs publication receipts using policy-authorized log keys.
6. **ARCA** — the F7D anti-rollback checkpoint authority, independently retaining witness/verifier recovery checkpoints.
7. **Witnesses and Gossip Verifiers** — validate anchor evidence and retain independent observations as specified by F7C/F7D.

ITA, ARCA, log, witness, and KEE writer MUST NOT share a single privileged administrator capable of changing both signed state and its only independent recovery reference. Root custodians MUST NOT be ordinary policy publishers or log operators.

## 4. Root-of-roots and bootstrap

### 4.1 Verifier trust anchor

Each verifier MUST be provisioned through an out-of-band ceremony with:
- stable ITA identity;
- protocol and schema version allowlist;
- initial root-of-roots public-key set;
- minimum root approval threshold;
- initial trust-state generation and digest, or an explicit genesis marker;
- accepted cryptographic algorithms and signature domains;
- trusted-time source requirements;
- independent high-water retention endpoints;
- recovery contacts and dual-control authorization policy.

The verifier MUST persist a digest of this bootstrap configuration in storage not administered by ITA. ITA responses MUST NOT redefine the verifier's initial root, threshold, algorithm allowlist, or independent high-water location.

A trust bundle cannot bootstrap itself. A public key, threshold, or authority identity contained only in the bundle being verified is not a trust anchor.

### 4.2 Root-of-roots transition

A root transition MUST bind:
- ITA identity and protocol identifier;
- strictly increasing root generation;
- exact digest of the previously accepted root set;
- complete replacement root set and threshold;
- validity interval and trusted-time policy reference;
- transition reason and incident/change-ticket digest;
- predecessor transition digest;
- distinct approval signatures from the old-root threshold;
- distinct acceptance signatures from the new-root threshold.

Old-root authorization and new-root acceptance are both mandatory. New key material MUST be disjoint from the old root set unless an explicitly versioned emergency exception is approved by a higher offline recovery ceremony. Unknown fields, duplicate identities, reused key material, unsupported algorithms, malformed signatures, expired transitions, generation gaps, and predecessor mismatch MUST fail closed.

No log receipt, policy payload, ITA API response, or ordinary operator credential may trigger root rotation.

## 5. Canonical Trust State Bundle

Protocol identifier: kee.trust.ita.bundle.v1.

The bundle is an immutable, canonical, signed snapshot binding all trust objects needed for a verifier decision. The exact schema MUST be fixed before implementation; unknown fields and missing required fields MUST be rejected.

Required logical fields:
- protocol identifier and schema version;
- stable ITA identity and authority signing-key version;
- strictly increasing global trust generation;
- predecessor bundle digest, null only for explicitly pinned genesis;
- root-of-roots generation and digest;
- active approver-root generation, digest, key identities, and threshold;
- active transparency trust-policy identity, sequence, and digest;
- complete authorized transparency-log identity/key registry digest;
- F7D ARCA identity, key version, latest accepted manifest epoch/digest, and external publication evidence reference;
- issuance and expiry timestamps;
- declared tenant/stream scope and completeness semantics;
- algorithm and protocol-version profile;
- revocation and emergency restriction set;
- audit/change-record digest.

The bundle digest and signature MUST use a dedicated domain-separated canonical encoding. Bundle signatures MUST NOT reuse anchor receipt, checkpoint, witness record, gossip, ARCA manifest, policy, or root-transition signature domains.

The bundle MUST bind the exact policy digest and log-key registry digest. A log key MUST NOT be accepted solely because it appears in a receipt or unverified bundle. The verifier MUST validate the complete authorization chain from its pinned root-of-roots to the active approver root, policy, and log-key record.

The bundle's ARCA reference MUST be checked against independently retained F7D state. Copying an ARCA epoch/digest into a signed bundle does not prove external publication or retention.

## 6. Verification algorithm

A verifier MUST perform these checks in order and MUST NOT expose a partially verified trust state as active:

1. Validate strict canonical encoding, exact schema, protocol version, scope, and algorithm allowlist.
2. Verify ITA identity and authority-key authorization under the currently pinned root-of-roots.
3. Verify the complete root transition chain from the pinned root generation to the bundle's declared root generation.
4. Verify approver-root transitions, old/new threshold signatures, predecessor links, and root high-water.
5. Verify the active trust policy under the authorized approver root and enforce the verifier-pinned minimum threshold.
6. Verify policy sequence/predecessor and exact log-key registry digest; reject unknown, expired, revoked, duplicate, or reused keys.
7. Verify the F7D ARCA manifest signature, predecessor chain, publication/inclusion/retention evidence, and independently stored verifier high-water.
8. Verify bundle generation/predecessor against the verifier's own high-water state.
9. Evaluate validity time using an explicitly trusted time source and apply revocation/emergency restrictions.
10. Atomically persist the accepted bundle digest, generation, root/policy/key versions, ARCA reference, and verification evidence before activating the new trust snapshot.

A failed check MUST leave the prior accepted trust state unchanged. If no previously verified state exists, the verifier remains uninitialized and MUST refuse trust-sensitive verification.

## 7. Freshness, anti-rollback, and equivocation

Each verifier MUST retain at least:
- highest accepted trust generation and bundle digest;
- root-of-roots generation/digest;
- approver-root generation/digest;
- trust-policy sequence/digest;
- latest accepted ARCA epoch/manifest digest;
- ITA authority-key version and revocation state;
- trusted-time evidence and verification-result digest.

The retained state MUST be outside the rollback domain of the ITA bundle cache and ordinary verifier database. A local SQLite row is useful for deterministic testing but is not independent anti-rollback custody.

Reject lower generation or component high-water, same-generation different digest, predecessor mismatch, missing transition, stale ARCA reference, revoked authority/root/policy/log key, incomplete scope presented as complete, or missing external publication/retention evidence.

Classify failures distinctly as trust_state_rollback, trust_state_equivocation, trust_chain_invalid, authority_revoked, external_checkpoint_unproven, or trust_state_incomplete. Preserve all conflicting signed objects and proofs. Never resolve equivocation by overwriting one branch.

## 8. Rotation, revocation, and emergency recovery

### Planned rotation
- Root custodians approve the new root set using old-root threshold authorization and new-root threshold acceptance.
- ITA publishes the immutable transition and next bundle generation.
- Independent verifiers validate the entire chain and independently persist the new high-water.
- Historical public keys and transition evidence remain available for verification of old signatures.

### Policy and log-key rotation
- Policy changes require the currently authorized approver threshold and exact predecessor policy digest.
- Log-key addition, expiry, or revocation is represented in a complete policy snapshot.
- Log receipts cannot add keys, change approver roots, or override revocation.

### Compromise response
- Freeze affected trust-sensitive acceptance when compromise is suspected.
- Preserve signed bundles, transition envelopes, signatures, external publication proofs, verifier high-water records, and audit logs.
- Revoke compromised keys through an authorization path not dependent on the compromised key.
- Re-establish trust only through the offline root recovery ceremony and independently verified evidence.
- Require multi-party approval and a signed reconciliation record referencing every conflicting state.

### Lost root / total recovery
If the active root is unavailable or compromised, recovery MUST use separately escrowed offline recovery material and predesignated independent custodians. If no valid recovery path exists, the verifier remains fail-closed; operators MUST NOT invent a replacement root or accept an ITA self-signed reset.

## 9. Availability and failure semantics

- ITA unavailable: use only a previously verified, unexpired trust snapshot if local policy explicitly permits it; otherwise return trust_refresh_pending.
- Trusted time unavailable: do not accept time-bounded transitions or claim current validity.
- ARCA unavailable: no new protected trust generation may be claimed; preserve prior accepted state and mark refresh pending.
- External storage/inclusion proof unavailable: publication is unproven; exact retry only.
- Signer/KMS/HSM unavailable: no signature or state advancement.
- Conflicting generations or digests: terminal security conflict pending independent review.
- Revocation feed stale: apply the configured maximum staleness bound; beyond it, fail closed for affected keys.
- Partial tenant/stream coverage: label exact scope; do not infer coverage outside it.

Availability policy may permit read-only verification using a previously verified, non-expired snapshot, but MUST NOT silently downgrade to an unpinned key map or local-only high-water state.

## 10. Audit, evidence, and operational acceptance

Every trust-state acceptance or rejection MUST produce an auditable evidence record containing:
- bundle and component digests;
- verifier identity and software/protocol versions;
- root, approver, policy, log-key, and ARCA versions;
- trusted-time source and observation;
- signature/chain/high-water verification outcomes;
- external inclusion and retention evidence references;
- decision classification and reason;
- operator and approver identities for manual recovery actions.

Production acceptance requires evidence of independently administered root custody and ITA operations; independently administered ARCA and verifier high-water custody; hardware-backed or equivalently reviewed signing-key custody; immutable audit/retention controls; tested revocation and emergency root recovery; backup/restore and stale-state attack exercises; cross-domain administrator/credential separation; reproducible protocol vectors; and independent implementation review.

A passing unit-test suite proves only tested implementation behavior. It does not prove independent administration, hardware custody, WORM retention, trusted time, production deployment, or operational recovery readiness.

## 11. Implementation gates

F7E implementation MUST be split into reviewable gates:

- **F7E-A — Protocol primitives:** exact bundle schema, canonical encoding, domain-separated digest/signature, fixed vectors, strict parser.
- **F7E-B — Trust-chain verifier:** root-of-roots to approver root to policy to log-key registry chain validation.
- **F7E-C — Verifier state store:** atomic generation/high-water persistence, exact retry, rollback/fork rejection, corruption and concurrency tests.
- **F7E-D — External authority adapters:** signer, trusted-time provider, independent high-water and append-only publication interfaces; deterministic local adapters clearly labeled reference-only.
- **F7E-E — Recovery and operations:** revocation, offline recovery ceremony, audit evidence, failure injection, restore/rollback exercises, threat-model review.
- **F7E-F — Independent deployment evidence:** separately administered ITA, ARCA, verifier, log and witness domains; operational evidence and security review before any production claim.

No gate may silently promote a reference adapter into a production trust boundary. Each gate requires separate threat-model review and GitHub Actions evidence. No merge, release, or main-branch update is implied by completion of a gate.
