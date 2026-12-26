# M052 F7E-C Approver Root Domain Verifier Adapter

## Scope

This phase wires the approver_root state domain to the existing dual-control
Approver Root rotation verifier. The rotation protocol requires threshold
approval by the current root and threshold acceptance by the proposed new
root. These are not ITA signatures and the adapter does not treat the ITA key
as an Approver Root signer.

## Candidate contract

- candidate.subject_id is the out-of-band pinned transparency policy_id.
- candidate.scope must match the out-of-band scope pin.
- Candidate sequence must equal the signed transition sequence.
- Candidate predecessor digest binds the exact prior accepted unified-state
  object digest.
- The signed transition previous_transition_sha256 independently links the
  prior signed rotation transition.
- Evidence uses kee.trust.approver_root.evidence.v1 with exact fields
  protocol, signatures, and history.
- Each history item contains the canonical transition, detached signatures,
  and the accepted transaction accepted_at timestamp.

## Historical verification

The adapter reconstructs the complete chain from externally provisioned
genesis approver keys, threshold and generation. For a non-genesis candidate,
the supplied history must exactly extend the previous accepted candidate
history and accepted transition. Historical transitions are checked at their
recorded acceptance times; the new candidate is checked at the current
caller-supplied verification time.

## Security boundary

This adapter verifies a domain candidate within the existing unified SQLite
transaction. It does not persist state independently, establish trusted time,
provide an external custody boundary, or deploy a production trust service.
The genesis pins and scope/policy identity are out-of-band inputs. SQLite
integrity checks and transaction atomicity are local reference protections,
not protection against an attacker able to rewrite the entire database.
