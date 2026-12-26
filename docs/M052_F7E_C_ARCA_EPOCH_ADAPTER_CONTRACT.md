# M052 F7E-C: ARCA Epoch Domain Verifier Contract

## 1. Purpose

Define the transaction-bound verifier contract for the `arca_epoch` state
domain. The adapter must verify the ARCA authority, signed anti-rollback
Manifest, exact snapshot entries, ITA-authenticated trust bundle, publication
evidence, and the matching Transparency Tree Head before the unified state
transaction can commit.

This document is a protocol and implementation contract. It is not an ARCA
runtime adapter or a production deployment.

## 2. Existing primitives to reuse

The implementation must reuse, not reimplement:

- `verify_accepted_ita_authorization_context` /
  `verify_ita_authorization_candidate_context` for the verified ITA key and
  active Root-of-Roots anchor;
- `verify_trust_state_bundle` for ITA-signed bundle validation and bundle
  generation/predecessor checks;
- `verify_approver_root_chain` for the Approver Root transition history;
- `verify_transparency_policy_for_chain` for policy signature, sequence,
  policy digest and log-key-registry commitment validation;
- `verify_arca_evidence_for_policy` for ARCA key authorization, Manifest
  signature, Manifest digest, snapshot entry count/scope/Merkle root,
  Publication Receipt signature/inclusion proof, consistency proof,
  authenticated bundle revocations and optional retention attestation;
- `verify_transparency_tree_head_candidate` for the independently persisted
  Transparency Tree Head candidate and its policy-derived log-key validation.

Important compatibility constraint: the existing
`verify_root_anchored_trust_chain` bootstrap path calls the ITA authorization
verifier without v2 generation arguments. The ARCA adapter must not route the
transaction-bound v2 authorization through that legacy helper. It must use the
verified ITA context, verify the bundle with the resulting ITA public key, and
assemble the chain only from independently verified components.

## 3. Candidate identity and object schema

The canonical `arca_epoch` object uses the exact fields:

- `protocol`: `kee.verifier.arca.epoch.v1`
- `arca_id`
- `epoch`
- `previous_manifest_sha256`
- `manifest_sha256`
- `publication_evidence_sha256`
- `bundle_generation`
- `bundle_sha256`
- `policy_id`
- `policy_sequence`
- `policy_sha256`
- `scope_id`
- `log_id`
- `log_key_id`
- `tree_size`
- `tree_root_sha256`
- `tree_head_object_sha256`

The candidate subject is the out-of-band pinned `arca_id`; candidate sequence
equals signed Manifest epoch; candidate scope equals the authenticated bundle
scope; and candidate predecessor digest binds the exact previously accepted
ARCA epoch candidate object.

For epoch 1, both the candidate predecessor and Manifest predecessor must be
null. For later epochs, the candidate must extend the exact accepted prior
ARCA epoch record, and the signed Manifest's
`previous_manifest_sha256` must equal the prior verified Manifest digest.

## 4. Evidence schema

The canonical evidence envelope uses the exact fields:

- `protocol`: `kee.verifier.arca.epoch.evidence.v1`
- `trust_bundle`
- `trust_bundle_signature`
- `arca_authorization`
- `arca_authorization_signature`
- `signed_manifest`
- `snapshot_entries`
- `publication_evidence`

All structured payloads are canonical JSON objects or arrays. The adapter
re-encodes each payload with the repository canonical JSON encoder before
passing it to existing protocol verifiers. No caller-supplied public-key mapping
is accepted.

## 5. Verification flow

1. Validate the exact candidate/evidence schemas, identity pins, sequence,
   scope, and candidate predecessor.
2. Resolve the ITA authorization from either the exact same-batch ITA
   candidate or the current accepted ITA record. Use the matching verified
   ITA context helper and the accepted Root-of-Roots record.
3. Verify the ITA-signed trust bundle with the verified ITA public key.
   Derive bundle generation/predecessor from the prior accepted ARCA epoch
   record's embedded bundle; do not accept caller-supplied bundle high-water.
4. Reconstruct the Approver Root from the accepted Approver Root record's
   signed history and out-of-band genesis pins. Require its generation/digest
   to match the authenticated bundle.
5. Resolve the Trust Policy from either the exact same-batch policy candidate
   or the current accepted policy record. Verify its full signed history using
   the policy adapter. Then verify it against the reconstructed chain and
   authenticated bundle, including policy sequence/digest and log-key-registry
   digest commitments.
6. Verify ARCA authority authorization using the ITA key; verify the signed
   Manifest, its epoch/predecessor, authority/key/policy/scope binding, and
   exact snapshot entries.
7. Verify Publication Evidence, including receipt signature and inclusion
   proof, consistency proof against the previous accepted Tree Head, and any
   required independently pinned retention attestation.
8. Require exactly one matching same-batch `transparency_tree_head`
   candidate for the receipt's log. Invoke its verifier independently and
   require exact equality of receipt digest, log/key identity, tree size/root,
   policy digest, manifest digest/epoch, scope, and candidate object digest.
9. Return a `VerifiedDomainState` bound to the exact ARCA epoch candidate.
   Persist nothing in the callback; `UnifiedVerifierStateStore` commits both
   ARCA Epoch and Tree Head atomically.

## 6. Batch and dependency semantics

`VerifierValidationContext` exposes accepted records and the full batch, but
does not expose a shared verified-results map. Therefore:

- never treat a same-batch dependency as trusted merely because it appears in
  `context.batch`;
- independently verify same-batch ITA and Trust Policy candidates before use;
- the accepted Root-of-Roots and Approver Root records must be present in the
  accepted transaction snapshot;
- a same-batch Tree Head is independently verified by the ARCA callback and
  by its own registered callback;
- the ARCA candidate must not consume an unverified same-batch prior ARCA epoch
  candidate as a predecessor.

No callback ordering assumption is permitted.

## 7. Failure conditions

Fail closed on unknown or duplicate identities, wrong scope, invalid
signatures, malformed canonical JSON, untrusted/revoked/expired keys, bundle
generation gap or fork, Root-of-Roots/Approver Root mismatch, Trust Policy
history or digest mismatch, ARCA epoch rollback/gap/fork, Manifest predecessor
mismatch, snapshot entry mismatch, Publication Receipt mismatch, invalid
inclusion/consistency proof, missing/mismatched Tree Head, or invalid
retention attestation where v2 evidence is used.

## 8. Security boundaries

- ITA identity, Root-of-Roots genesis keys/threshold/generation, Approver Root
  genesis keys/threshold/generation, policy minimum threshold, ARCA identity,
  expected log identity, and any retention authority pins are out-of-band
  verifier inputs.
- Trust bundle bytes are candidate evidence, but the bundle is accepted only
  after its signature is verified by the independently authenticated ITA key.
- Bundle high-water is derived from the prior accepted ARCA epoch evidence and
  the unified store's accepted state; it is not accepted from the new bundle.
- The adapter verifies signed retention claims where configured; it does not
  prove that a storage operator actually enforces WORM controls.
- Timestamp validation is not a trusted time source.
- SQLite unified state is a local reference implementation, not independent
  production custody, remote quorum durability, KMS/HSM custody or deployment.
- This phase does not claim an independently operated ARCA service or
  Transparency Log.

## 9. Required security tests

At minimum: genesis acceptance; accepted ITA versus same-batch ITA; accepted
policy versus same-batch policy; bundle signature/key substitution; bundle
generation rollback/gap/fork; Root-of-Roots and Approver Root mismatch;
policy/log-key registry mismatch; ARCA authorization signature failure;
Manifest signature/digest/epoch/predecessor mismatch; altered snapshot entry,
scope, count or Merkle root; Publication Evidence digest mismatch; receipt
signature/inclusion/consistency failure; Tree Head omission or cross-binding
mismatch; retention key/signature/horizon failure; same-batch failure rollback;
exact retry; and restart reconstruction.
