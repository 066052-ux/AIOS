# M052 F7E-B Complete Trust-Chain Verification Contract

Status: design contract for the F7E-B reference verifier. This document does not claim that the verifier, an independent trust authority, or production custody has been deployed.

## 1. Objective and security invariant

F7E-A verifies a bundle signature using an out-of-band pinned ITA key. F7E-B replaces that single-key trust shortcut with a verifier that reconstructs and validates every authorization edge from an independently established trust anchor.

Required chain:

Root of Roots → ITA Authority → Approver Root → Trust Policy → Log Key Registry → ARCA Evidence

The trust bundle is a signed index of these objects, not a trust root. No object may authorize itself, and no digest string supplied by the bundle is sufficient evidence that the referenced object is authentic.

A successful result means that every supplied object was parsed from canonical bytes, its computed digest matches the bundle commitment, its signer was authorized by the preceding verified object, its validity and scope constraints hold, and its chain position matches independently supplied verifier state.

## 2. Inputs and trust boundary

The verifier input is an immutable TrustChainInputs value containing:

- exact canonical bundle bytes and detached ITA signature;
- Root-of-Roots genesis trust anchor supplied out of band (identity, key id, public key, threshold, protocol version and pinned genesis digest);
- canonical signed Root-of-Roots transition records from pinned genesis to claimed generation;
- canonical ITA authority-key authorization object and signatures under the active Root of Roots;
- canonical approver-root genesis/transition records, including old-root approval and new-root acceptance signatures;
- canonical signed transparency trust policy and its approver signatures;
- complete canonical log-key registry/policy object, not only its SHA-256 value;
- signed ARCA manifest, exact canonical bytes, authority key authorization, external publication receipt, and required consistency/retention evidence;
- verifier-supplied expected identities, minimum thresholds, required scope, previous bundle/root/policy/ARCA high-water values, and trusted verification time.

All high-water values and genesis trust anchors are verifier inputs from an independently protected channel. They must never be copied from the candidate bundle or fetched from the same ITA response being verified.

Raw signed objects are retained as bytes at the boundary. Parsing rejects duplicate JSON keys, unknown/missing fields, non-canonical encodings, malformed signatures, invalid UTF-8, and unsupported algorithms before authorization is evaluated.

## 2A. Implemented reference slice: Root-of-Roots, ITA and approver-root chain

The current F7E-B branch reconstructs both root layers before accepting the ITA and trust bundle:

- Root-of-Roots genesis is supplied as an external `RootOfRootsTrustAnchor`; the candidate bundle cannot provide or replace it.
- Optional Root-of-Roots transitions use protocol `kee.trust.root_of_roots.rotation.v1`. Each transition requires the current-root threshold to approve and the proposed root to accept. Transition payloads and detached signature arrays must be canonical JSON bytes.
- Root transition sequence, predecessor digest, generation, verifier-pinned minimum threshold, and historical key-material non-reuse are checked. The computed active root digest/generation must match the authenticated bundle commitment before it is used to authorize the ITA.
- The ITA authority authorization is checked against the reconstructed active Root-of-Roots identity, generation, digest, signer set and threshold. The authorized ITA key then verifies the canonical trust bundle.
- The approver-root genesis key set, threshold and generation are supplied independently by the verifier. They are not inferred from the bundle.
- Each approver-root transition and its detached signature array must arrive as canonical JSON bytes. Each transition is checked by the existing dual-control verifier: current-root threshold approval plus proposed-root threshold acceptance.
- Approver-root transition sequence and predecessor digest are checked in order. The final generation is computed as the external genesis generation plus the number of accepted transitions.
- The verifier enforces a caller-pinned minimum threshold and rejects key-material reuse across any previously seen approver-root generation, not only reuse from the immediately preceding root.
- The computed final approver-root digest and generation must exactly match the authenticated bundle's `approver_root_sha256` and `approver_root_generation` commitments.

Reference entry points:
- `verify_root_of_roots_chain(...)` reconstructs the active Root-of-Roots state from canonical transition/signature byte pairs.
- `verify_rotated_root_anchored_trust_chain(...)` verifies Root-of-Roots rotations before ITA authorization, bundle verification and approver-root reconstruction.
- `verify_approver_root_chain(...)` reconstructs the approver-root state from canonical transition/signature byte pairs.
- `verify_root_anchored_trust_chain(...)` verifies the ITA and bundle against an externally pinned Root-of-Roots snapshot, then binds the bundle to the reconstructed approver root.
- `VerifiedRootOfRootsChain`, `VerifiedApproverRootChain`, and the root-anchored chain result types are immutable.

Neither root high-water is persisted by this pure verifier. The existing SQLite approver-root state store remains a local reference adapter, not an independent production trust domain. The root-of-roots genesis and both initial thresholds must be provisioned through an independently protected channel.

## 2B. Implemented reference slice: trust policy and log-key registry

The verifier now also binds the transparency trust policy to the reconstructed approver root:

- Policy payload and detached signature-array inputs must be canonical JSON bytes.
- The active approver keys come only from `VerifiedApproverRootChain`; callers cannot substitute a separate approver mapping at this stage.
- The effective signature threshold is the maximum of the reconstructed approver-root threshold and the verifier-supplied minimum policy threshold. The policy's own threshold cannot lower either value.
- Policy identity, sequence, predecessor digest, validity window, distinct signer identities and Ed25519 signatures are checked by the existing `verify_transparency_trust_policy` implementation. Previous policy sequence/digest are supplied by the verifier; no SQLite state is treated as an independent trust domain.
- The verified policy digest and sequence must match the authenticated bundle's `policy_sha256` and `policy_sequence`.
- The immutable `StaticTransparencyLogKeyRegistry` is created by the existing policy verifier, not from a caller-provided registry or receipt.
- The bundle's `log_key_registry_sha256` is checked against a domain-separated digest of the complete policy `log_keys` snapshot. The registry records are sorted by `(log_id, key_id)` before hashing:
  `SHA256("KEE:TRUST:LOG_KEY_REGISTRY:V1\\0" || canonical_json(sorted_log_keys))`.

Reference entry points:
- `transparency_log_key_registry_digest(policy)` computes the registry commitment.
- `verify_transparency_policy_for_chain(...)` verifies the canonical policy evidence against a `VerifiedRootAnchoredTrustChain` and returns `VerifiedRootAnchoredTrustPolicy`, including the policy-derived immutable registry.

Fixed registry digest vector for the single-record fixture in `tests/test_trust_chain.py`:
`8aa2fa600f784241738ff36f6d31d7b83bb187096f4eeff580e88818e3e846ad`.

This verifies policy signatures and the bundle's policy/registry commitments. The ARCA manifest, snapshot entries, receipt inclusion and optional external tree consistency now have a separate reference-verification slice; retention remains unproven, bundle-wide revocation application remains incomplete, and policy/ARCA high-water is not persisted in an independent domain.

## 2C. Implemented reference slice: ARCA manifest and publication evidence

The verifier now validates the supplied ARCA checkpoint and transparency publication path:

- The ARCA authority key is authorized by a canonical authorization object signed by the already verified ITA key. The authorization binds ITA identity/key, ARCA identity/key, policy identity, scope, public key, validity and revocation timestamps.
- The signed ARCA manifest is parsed from canonical bytes and verified with that authorized ARCA key. Its computed digest, ARCA identity/key, epoch and policy identity must match the authenticated bundle and verified policy.
- The manifest scope must exactly equal the bundle's scope, including the sorted tenant/stream set. The verifier now retains those exact scope entries in the immutable verified bundle result.
- Canonical snapshot entries are checked against the manifest's exact scope, entry count and KEE Merkle root using the existing `verify_manifest_entries` implementation.
- The canonical publication-evidence object contains the signed transparency receipt and consistency proof. Its domain-separated digest must match the bundle's `arca_publication_evidence_sha256`.
- The receipt is verified using the policy-derived immutable log-key registry, with the expected log identity supplied independently by the verifier. Manifest digest, ARCA epoch, receipt signature and inclusion proof are all checked.
- If an external previous tree head is supplied, the consistency proof is verified against that independently supplied head. Without one, inclusion is verified but append-only continuity is explicitly unproven.

New protocols:
- ARCA key authorization: `kee.trust.arca.authority_authorization.v1`.
- ARCA publication evidence envelope: `kee.trust.arca.publication_evidence.v1`.
- The publication-evidence digest is `SHA256("KEE:TRUST:ARCA:PUBLICATION_EVIDENCE:V1\\0" || canonical_json(evidence))`.

Reference entry point:
- `verify_arca_evidence_for_policy(...)` returns immutable `VerifiedARCAEvidence`.

Fixed evidence-envelope vector for `tests/test_trust_chain.py::test_arca_publication_evidence_digest_fixed_vector`:
`8b537e681a8dd07f557bc9083260879d5141458082787217aa24f87bdb19758d`.

Explicit limitation: `retention_proven` is always false in this slice. A signed inclusion receipt is not proof of WORM/retention-locked storage or independent administration. A separately signed retention attestation and external retention-authority key pin remain to be specified and verified. This slice also does not persist ARCA or transparency tree high-water; F7E-C remains responsible for independently protected persistent state.

## 2D. Implemented reference slice: independently signed retention attestation

ARCA publication evidence now supports two explicit envelope versions:

- Evidence v1 contains the signed publication receipt and optional consistency proof. It does not claim retention.
- Evidence v2 additionally contains a signed retention attestation. The attestation binds the exact manifest digest, full signed receipt object digest, log identity, tree size/root, retention authority/key identity, retention policy identity, issue time and retention-until timestamp.
- The retention authority public key, expected authority/key/policy identities, trusted verification time and minimum retention horizon are supplied out of band by the verifier.
- The verifier checks the attestation signature, all receipt/manifest/tree bindings, that the attestation is not future-dated or earlier than the receipt, and that retention-until meets the caller's minimum horizon.
- The bundle's `arca_publication_evidence_sha256` commitment covers the complete v2 evidence envelope, including the retention attestation.

New protocol:
- `kee.trust.arca.retention_attestation.v1`
- `kee.trust.arca.publication_evidence.v2`

Reference entry points:
- `retention_attestation_signing_digest(...)` creates the domain-separated signing digest.
- `arca_receipt_object_digest(...)` binds the complete signed receipt object.
- `verify_arca_evidence_for_policy(...)` accepts v2 evidence only when the retention authority is independently pinned and the minimum retention horizon is supplied.

Fixed v2 evidence-envelope digest vector:
`80e13a93b6d7c3634938772945429d5c790d05a70b6a3ad3123cd84d8d9eb591`.

Important boundary: a valid signature authenticates the retention authority's claim; it does not prove that WORM/retention-lock controls are actually enforced or that the authority is administratively independent. Accordingly, `retention_attestation_verified` may be true while `retention_proven` remains false. Independent operational audit and production retention controls remain required.

## 2D. Implemented reference slice: independently signed retention attestation

ARCA publication evidence now supports two explicit envelope versions:

- Evidence v1 contains the signed publication receipt and optional consistency proof. It does not claim retention.
- Evidence v2 additionally contains a signed retention attestation. The attestation binds the exact manifest digest, full signed receipt object digest, log identity, tree size/root, retention authority/key identity, retention policy identity, issue time and retention-until timestamp.
- The retention authority public key, expected authority/key/policy identities, trusted verification time and minimum retention horizon are supplied out of band by the verifier.
- The verifier checks the attestation signature, all receipt/manifest/tree bindings, that the attestation is not future-dated or earlier than the receipt, and that retention-until meets the caller's minimum horizon.
- The bundle's `arca_publication_evidence_sha256` commitment covers the complete v2 evidence envelope, including the retention attestation.

New protocols:
- `kee.trust.arca.retention_attestation.v1`
- `kee.trust.arca.publication_evidence.v2`

Reference entry points:
- `retention_attestation_signing_digest(...)` creates the domain-separated signing digest.
- `arca_receipt_object_digest(...)` binds the complete signed receipt object.
- `verify_arca_evidence_for_policy(...)` accepts v2 evidence only when the retention authority is independently pinned and the minimum retention horizon is supplied.

Fixed v2 evidence-envelope digest vector:
`80e13a93b6d7c3634938772945429d5c790d05a70b6a3ad3123cd84d8d9eb591`.

Important boundary: a valid signature authenticates the retention authority's claim; it does not prove that WORM/retention-lock controls are actually enforced or that the authority is administratively independent. Accordingly, `retention_attestation_verified` may be true while `retention_proven` remains false. Independent operational audit and production retention controls remain required.

## 2E. Implemented reference slice: authenticated bundle revocations

The final ARCA verification step now applies the authenticated bundle's revocation list to active identities in the reconstructed chain. A matching revocation with `revoked_at <= verification_time` fails closed; a matching future revocation is reported but is not yet effective.

Object ID mapping is explicit:
- `ita_authority_key`: ITA `authority_key_id`.
- `root_of_roots_key`: root signer identity.
- `approver_key`: approver identity.
- `trust_policy`: `policy_id`.
- `transparency_log_key`: composite `log_id:key_id`.
- `arca_key`: ARCA `arca_key_id`.

The verifier retains and checks all signer identities observed in Root-of-Roots and approver-root rotation histories, plus the policy approvers and the active ITA/ARCA/log identities. `verify_arca_evidence_for_policy(...)` invokes this check before returning `VerifiedARCAEvidence`; the result includes `VerifiedBundleRevocationStatus` with evaluation counts and any matched future revocations.

This is current-chain revocation enforcement. It does not replace independent revocation distribution, emergency recovery, or persistent high-water; those still require protected state and operational procedures.

## 3. Verification stages

Stages execute in this order. A failure terminates verification without producing a verified result.

### 3.1 Bootstrap and Root-of-Roots

1. Validate the external genesis anchor against the verifier's configured identity, key id, key material, threshold and protocol profile.
2. Recompute the genesis root digest from the canonical key-set representation.
3. Verify every root transition in order, using the current root and threshold to authorize the transition and the proposed root to accept it.
4. Require contiguous sequence numbers and exact predecessor digests; reject gaps, rollback, forks, duplicate identities, reused key material, threshold downgrade below the verifier minimum, and invalid validity windows.
5. Require the final computed root digest and generation to equal the bundle's Root-of-Roots commitment.

A self-signed or bundle-supplied genesis is never accepted as an external trust anchor.

### 3.2 ITA authority authorization

1. Parse the canonical ITA authority authorization object.
2. Bind ITA identity, authority key id, public key, validity interval, scope and revocation state.
3. Verify authorization signatures against the active Root-of-Roots key set and threshold.
4. Recompute the authorization-object digest and compare it with the bundle commitment/authority reference.
5. Verify the bundle signature using the now-authorized ITA key; bind the signature to expected ITA and key identity.

A key is not authorized merely because its public key verifies the bundle signature.

### 3.3 Approver-root chain

1. Start from an explicitly pinned approver-root genesis or a root authorized by the active Root of Roots, as defined by the deployment profile.
2. Verify each transition using the existing dual-control primitive: required old-root threshold approval and new-root threshold acceptance.
3. Verify sequence, predecessor digest, policy identity, validity window, key uniqueness and no key-material reuse across versions.
4. Compare the final computed root digest and generation to the bundle values.
5. Apply revocations at the correct effective time; reject a signer revoked at or before the signed object's authorization time.

The SQLite ApproverRootStateStore is a local reference high-water adapter. Its presence does not prove independent custody or production durability.

### 3.4 Trust policy

1. Parse canonical policy bytes and recompute the domain-separated policy digest.
2. Verify policy identity, sequence and predecessor against independently supplied policy high-water.
3. Verify policy threshold signatures using the active approver root, with the verifier's minimum threshold taking precedence over any lower policy value.
4. Enforce policy validity, key lifecycle constraints, unique (log_id, key_id) identities and unique key material per log.
5. Compare the computed policy digest and sequence with the bundle.

### 3.5 Log-key registry

The verified registry must be reconstructed from the verified policy records. It is not accepted as an independent caller-provided mapping.

For every key, enforce exact log_id/key_id identity, 32-byte Ed25519 public key encoding, not-before/not-after/revocation timestamps, no duplicate identities or reused key material within a log, key validity at the publication receipt's signed issued_at, and policy-level/required-scope constraints.

The resulting immutable StaticTransparencyLogKeyRegistry is the only registry passed to the publication-receipt verifier.

### 3.6 ARCA manifest and external evidence

1. Parse the signed manifest from canonical bytes; recompute manifest_digest and compare with the bundle's ARCA manifest digest.
2. Verify manifest signature with an ARCA key whose identity and lifecycle are authorized by the verified trust chain/policy, not by the manifest itself.
3. Enforce ARCA identity, key id, epoch, policy id, scope, issue time and predecessor against the bundle and verifier-supplied high-water.
4. Verify the manifest's declared scope and entry count against supplied canonical snapshot entries using verify_manifest_entries; require exact scope equality, not subset inclusion.
5. Verify the external publication receipt with verify_publication_receipt, passing the reconstructed trusted log-key registry and exact expected manifest digest, log identity and epoch.
6. Verify external tree-head consistency against independently supplied previous tree-head state where the protocol requires growth evidence. An inclusion receipt alone does not establish append-only consistency with a previously trusted tree head.
7. Validate the publication/retention evidence object against its exact schema, signer, publication identity, manifest digest, receipt digest, retention policy and required durability claims. If no independently verifiable retention evidence is supplied, report external durability as unproven; do not infer WORM or retention from a signed receipt.
8. Compare final ARCA epoch/digest with external high-water inputs. F7E-B may validate supplied high-water but does not persist it; persistent acceptance is F7E-C.

The current verify_signed_manifest API accepts a trusted key mapping and verifies a manifest signature. The current verify_publication_receipt API verifies receipt signature, manifest/epoch binding and inclusion proof. Neither function alone proves external retention, independent administration, or a consistency link to a previous tree head.

## 4. Bundle binding and revocations

For each nested object, the verifier must require canonical raw bytes; parse with the object's strict parser; recompute the object's domain-separated digest from the parsed canonical payload; compare the computed digest with the bundle field; compare object identity, generation/sequence/epoch, predecessor, validity and scope with the bundle; and evaluate applicable revocations using trusted verification time and the object's signed issue time.

The bundle's revocation list is not authoritative by itself. It can only add restrictions after the bundle itself is authenticated; it cannot reinstate a revoked key or override a higher-level authority revocation.

A complete=false bundle scope must never satisfy a caller's requirement for complete/global coverage. Required scope must be a subset of an explicitly complete authorized scope, and all nested evidence must agree on the same tenant/stream set where the protocol defines exact equality.

## 5. Proposed reference API

The implementation will expose a narrow, typed entry point rather than partially trusted helper calls:

- RootOfRootsTrustAnchor: external genesis identity, key set, threshold and pinned digest.
- TrustChainInputs: canonical bytes/signatures for the bundle and every nested object, plus evidence and snapshot entries.
- TrustChainExpectations: expected identities, minimum thresholds, required scope, previous high-water values and trusted verification time.
- VerifiedTrustChain: frozen result containing computed digests, generations, verified signer identities, effective scope, validity interval and evidence classifications.
- verify_trust_chain(inputs, anchor=..., expectations=...) -> VerifiedTrustChain.

The function must not write to a state store, mutate inputs, fetch remote trust material, acquire its own clock, or silently substitute missing evidence. The caller owns secure acquisition of the anchor, high-water state and trusted time.

The precise nested-object schemas will reuse existing F7D/F7E modules wherever those schemas already exist. New schemas must be versioned and have fixed canonical/digest/signature vectors before implementation.

## 6. Failure model

Fail closed for absent/invalid external genesis; invalid Root-of-Roots transition or threshold downgrade; unauthorized, expired, not-yet-valid, revoked or mismatched ITA key; invalid bundle signature or generation/predecessor; approver-root sequence gap, rollback, fork, invalid dual-control signatures or key reuse; invalid policy signature, threshold, sequence or predecessor; registry digest mismatch, duplicate/reused keys or invalid lifecycle; ARCA manifest signature/digest/scope/epoch mismatch; invalid receipt signature, inclusion proof, consistency proof or evidence binding; unproven required retention/durability; incomplete or mismatched required scope; unknown fields, duplicate JSON keys, non-canonical bytes or unsupported algorithms; missing/malformed independently supplied high-water/time inputs.

Errors identify the failed stage without returning a partially verified chain. No state mutation occurs on any failure.

## 7. Test matrix

| Area | Positive cases | Adversarial cases |
|---|---|---|
| Bootstrap | pinned genesis and valid root transition chain | unpinned genesis, wrong key/digest, threshold downgrade, reused key |
| Root chain | contiguous multi-generation rotations | sequence gap, rollback, fork, bad predecessor, expired transition |
| ITA | authorized key and valid bundle signature | self-asserted key, wrong ITA/key id, revoked/expired key, altered bundle |
| Approver root | valid dual-control rotation | old threshold shortfall, new acceptance shortfall, key reuse, fork |
| Policy | valid threshold-signed policy chain | unknown signer, duplicate signer, threshold downgrade, sequence gap |
| Registry | policy-derived valid lifecycle registry | digest mismatch, duplicate identity/material, invalid validity/revocation |
| ARCA manifest | valid signature, digest, scope and entries root | altered bytes, unauthorized key, wrong epoch/policy/scope, entry mismatch |
| Publication | valid signed receipt and inclusion proof | wrong manifest/log/epoch, invalid signature/proof, unknown/revoked key |
| Consistency/retention | valid consistency and independently verifiable retention evidence | tree rollback/equivocation, invalid consistency, missing retention proof |
| Scope/revocation | complete matching scope and effective revocations | partial scope used as complete, cross-scope substitution, revoked signer |
| Atomicity | immutable verified result on success | no result and no state write on every failure |

Every positive fixture must have deterministic fixed vectors. Every cryptographic negative fixture must alter exactly one relevant input so the rejecting stage is unambiguous. CI is the validation authority; no local test result is implied by this design document.

## 8. Explicit non-claims and phase boundary

F7E-B is a reference verifier, not a production ITA, KMS/HSM deployment, trusted-time service, WORM storage service, independent administrative domain, or persistent verifier state service.

F7E-C remains responsible for durable, independently protected high-water acceptance and fork/rollback handling. A successful F7E-B verification without F7E-C does not prevent a later process from forgetting previously accepted state.

## 9. Implementation order

1. Add typed input/result models and canonical nested-object parsing.
2. Add Root-of-Roots bootstrap and transition-chain verification.
3. Add ITA key authorization and bind F7E-A bundle signature verification to it.
4. Reconstruct approver-root and trust-policy verification from verified predecessors.
5. Derive the log-key registry from the verified policy.
6. Bind ARCA manifest, publication receipt, consistency and retention evidence.
7. Add adversarial/fixed-vector tests per stage.
8. Run GitHub Actions on the feature branch; fix only evidence-backed failures.
9. Keep the PR draft and unmerged until the complete stack is reviewed.


## Implemented reference slice (PR #80, subject to CI/review)

The reference implementation now includes:
- externally pinned Root-of-Roots genesis snapshot;
- canonical, dual-threshold Root-of-Roots rotation records (old-root approval plus new-root acceptance), contiguous transition sequence and predecessor binding, minimum-threshold enforcement, and historical key-material non-reuse;
- ITA authority authorization by the reconstructed active Root of Roots;
- canonical ITA-signed bundle verification;
- approver-root genesis/rotation reconstruction and bundle binding;
- trust-policy verification against the reconstructed approver root, including policy high-water inputs and policy-derived log-key registry binding;
- ARCA key authorization, manifest/entry binding, signed publication receipt, and optional external tree-head consistency verification.

The integrated Root-of-Roots entry point is `verify_rotated_root_anchored_trust_chain(...)`. Its genesis anchor and previous high-water inputs remain caller-supplied; this function does not persist them. ARCA retention/WORM proof remains unimplemented and is explicitly returned as unproven. All implementations remain reference code pending independent security review and deployment.

CI status must be read from the latest GitHub Actions run for the exact PR head; this document does not assert that unverified changes have passed CI.
