# M052 F7D Threshold-Signed Transparency Trust Policy

## Purpose

The verifier must not accept a log signing key merely because a receipt names
its key ID. A trust-policy snapshot binds log identities and key lifecycle
records to a separately pinned set of policy approvers.

## Signed policy envelope

Protocol: `kee.anchor.transparency.trust_policy.v1`.

The exact envelope contains policy identity, monotonically increasing sequence,
predecessor policy digest, issue/expiry timestamps, distinct-approver threshold,
and the complete log-key registry snapshot. Unknown fields are rejected.
Policy signatures are detached and sign a domain-separated canonical JSON
digest. The policy digest uses a separate domain.

## Approval

- Approver Ed25519 public keys are pinned outside this policy document.
- A policy is accepted only with at least the verifier-pinned minimum number
  of distinct valid approver signatures. The policy cannot lower this external
  minimum by changing its own `approver_threshold` field.
- Unknown approvers, duplicate signatures, reused pinned key material,
  malformed signatures, and insufficient threshold fail closed.
- The approver root set is not self-updated by a policy signed only by its own
  members. Root rotation requires a separate independently authenticated
  procedure.

## Policy chain

The first policy is sequence 1 with no predecessor. Every later policy must
have exactly the previous sequence plus one and bind the exact prior policy
digest. The caller supplies the previous high-water values from independently
protected verifier state. This module verifies the transition but does not
persist that high-water state.

Policies are valid only within their UTC validity interval. The caller must
supply a trusted verification time; local wall-clock time is not authenticated
by this module.

## Output and integration

A verified policy returns an immutable `StaticTransparencyLogKeyRegistry`
that can be passed to `verify_publication_receipt(trusted_key_registry=...)`.
The receipt cannot introduce or replace a log key.

## Security boundary

This is a verification library and reference policy format, not a deployed
policy authority. Production requires independently administered approver-key
custody, dual-control policy publication, protected verifier high-water state,
trusted time, audit retention, key backup/recovery, and rehearsed root-rotation
procedures. The module does not implement HSM/KMS custody or remote policy
distribution.
