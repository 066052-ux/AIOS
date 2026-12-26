# M052 F7E-C Root-of-Roots Adapter — Phase 3A

Status: first domain-specific cryptographic adapter implemented against the
transaction-bound verifier context. This is not a production trust service.

## Candidate protocol

- canonical_object: exact canonical Root-of-Roots rotation transition object.
- canonical_evidence: exact envelope with fields protocol, signatures, history.
- Evidence protocol: kee.trust.root_of_roots.evidence.v1.
- history: complete ordered prior transition/signature/accepted_at records,
  starting from sequence 1. The current transition is separately stored in
  canonical_object and its signatures in the envelope.
- Candidate subject_id is the externally pinned root_id; scope is fixed by
  out-of-band verifier configuration; candidate sequence equals transition
  sequence; predecessor is the unified state's prior candidate object digest.

## Verification

verify_root_of_roots_candidate:
1. Parses strict canonical transition and evidence bytes.
2. Requires out-of-band root identity, genesis keyset, threshold, generation,
   minimum threshold and scope.
3. Reconstructs the complete prior chain using verify_root_of_roots_chain,
   including historical key-material reuse checks. Each historical transition
   is checked at its recorded acceptance time, not the current time, so an
   expired historical authorization does not invalidate a previously accepted
   rotation.
4. Requires the embedded history tail to match the exact transaction-bound
   predecessor record.
5. Verifies the current dual-threshold transition using
   verify_root_of_roots_transition.
6. Returns VerifiedDomainState bound to the exact candidate bytes/digests.

The adapter is pure validation and does not call RootOfRootsStateStore or
perform a separate database commit. UnifiedVerifierStateStore remains the
single transaction coordinator.

## Boundaries

- The genesis pins and minimum threshold must be provisioned out of band.
- The verification timestamp is supplied by the caller; syntax validation is
  not proof of trusted time.
- Complete history is carried in the evidence envelope and cryptographically
  reconstructed on each advance/retry.
- This phase only wires the Root-of-Roots domain. It does not complete ITA,
  Approver Root, Trust Policy, ARCA or transparency-tree verification.
- SQLite remains a local reference adapter, not independent administrative
  custody, WORM storage, remote quorum durability or production deployment.

## Tests

Tests cover valid dual-threshold genesis rotation and rejection when the
candidate subject does not match the externally pinned root identity.
Full GitHub Actions results must be checked against the exact PR head SHA.
