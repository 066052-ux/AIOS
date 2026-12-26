# M052 F7K — Linearizable Fencing Token Authority Contract

## Scope

This change defines a provider protocol and immutable lease data contracts for
a production fencing-token authority. It does not implement the authority,
distributed consensus, durable storage, cryptographic signing, or failover.
The in-memory provider in the conformance tests is a single-process model.

## Contract invariants

1. Every operation is linearizable within one fencing scope:
   tenant + stream + fencing domain.
2. A newly acquired owner receives a fencing token strictly greater than
   every previously issued token in that scope.
3. Lease epoch and owner generation strictly increase on ownership transfer.
   Renewals preserve token, lease ID, lease epoch, and owner generation.
4. Only one unexpired, non-revoked owner lease may be current for a scope.
5. Acquisition, renewal, and revocation retries are idempotent by operation
   idempotency key. Reusing a key with different request content must be
   rejected by a conforming provider.
6. The authority uses its own trusted time for issue, expiry, renewal, and
   validation. A caller-supplied clock is never authoritative.
7. Validation must distinguish current, expired, revoked, and superseded
   grants. Provider outage or indeterminate state is an error, not proof
   that a lease expired.
8. Authority failover must not roll back token counters, lease epochs, owner
   generations, idempotency records, or revocation state.
9. Every grant and validation response is bound to exact tenant, stream,
   fencing domain, owner, region, drill, lease, and token scope.
10. A revocation operation may revoke only the exact lease supplied; it must
    never revoke a successor lease.

## Lease handoff sequence

1. Authenticate source-owner lease evidence and query the authority.
2. Establish that the previous lease is terminal: expired, explicitly
   revoked, or superseded. A source-region health report alone is not enough.
3. Acquire a successor lease for the target owner. Validate that the scope
   matches and fencing token, lease epoch, and owner generation all increase.
4. Propagate the successor token to the complete authoritative inventory of
   write-capable targets.
5. Require each writer to persist the new high-water token and reject all
   lower tokens immediately before every mutation.
6. Verify writer receipts against independently authenticated writer
   identities and the current inventory version.
7. Only after every required writer is fenced may the control plane enable
   target writes or announce ownership transfer.

## Important distinction: lease expiry versus writer fencing

A central authority declaring a lease expired does not by itself stop a
partitioned former primary from writing to a resource that has not observed
the newer token. Production safety therefore requires one of the following
at every write-capable resource: independent current-token validation against
the authority, or locally enforced lease expiry using a trusted clock with
conservative clock-skew bounds, together with monotonic token enforcement.
Every write path must enforce the rule; a control-plane callback or a
successful token allocation is not sufficient.

## Existing coordinator ownership ambiguity

The current F7K coordinator checks that target-region evidence reports
active_writer_regions as exactly the source region. In the context of a
source marked unavailable, this can only safely mean the last recorded owner
region; it must not be interpreted as proof that the source still has a live
lease or is currently able to write. The field alone does not prove lease
expiry, revocation, owner generation, or fencing epoch.

This PR deliberately does not silently reinterpret or bypass that check.
A follow-on coordinator integration must require authenticated lease evidence
including the prior owner identity/region, lease ID, lease epoch, owner
generation, expiry, and authority validation result. Unknown or unavailable
authority state must fail closed. A successor lease must not be acquired
until the old lease is proven terminal.

## API surface

- FencingTokenAuthority: acquire_lease, renew_lease, validate_lease,
  revoke_lease.
- LeaseRequest: exact scope, successor owner identity/region, drill, idempotency
  key, and requested TTL.
- LeaseGrant: opaque lease identity/proof plus token, lease epoch, owner
  generation, authority term, issue time, and expiry.
- LeaseValidation: authenticated current/terminal decision and authority
  time.
- LeaseRevocation: exact lease-bound revocation receipt.
- validate_lease_handoff: rejects live/unknown previous leases, scope
  changes, owner reuse, and non-monotonic successor generations.

## Conformance tests

The tests cover protocol shape, idempotent acquisition and renewal, exclusive
active ownership, expiry and successor handoff, stale-owner rejection,
scope isolation, revocation binding, malformed counters/TTLs, and concurrent
acquisition in the single-process reference model.

These tests do not prove distributed linearizability, quorum safety,
partition behavior, crash recovery, clock integrity, or cryptographic
authenticity. A production provider must additionally pass provider-specific
multi-process and multi-region fault-injection tests.

## Production boundary

No etcd, Consul, Spanner, ZooKeeper, cloud lease service, or other production
authority is connected or deployed by this change. The Protocol is an
implementation contract, not a running backend. Provider signatures, key
custody, IAM/RBAC, audit durability, cross-region quorum, and writer-side
enforcement remain deployment requirements.

Passing CI is software validation only, not production security certification.