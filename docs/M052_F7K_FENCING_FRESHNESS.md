# M052 F7K.1 — Evidence Freshness and Fencing Primitives

## Evidence freshness

`validate_fresh_region_evidence` validates integer `observed_at_epoch` and
`expires_at_epoch` fields after the caller has authenticated the provider
signature and bound the evidence to tenant, stream, region, and request.
It rejects malformed timestamps, future observations outside configured
clock skew, stale observations, expired evidence, and expiry preceding
observation. The caller supplies a trusted current time and explicit maximum
age; this module does not assume wall-clock trust.

## Monotonic fencing tokens

`SQLiteFencingTokenStore` allocates monotonically increasing tokens per
(tenant, stream) and can persist externally issued tokens only when they
strictly exceed the previously accepted token. A later token invalidates
older tokens according to `is_current`. Token claims bind drill ID and target
region and reject duplicate claims.

## Mandatory production composition

The primitives are not silently wired into F7K's existing coordinator.
A deployment adapter must, before failover:
1. Authenticate and scope-bind signed region/replica evidence.
2. Call `validate_fresh_region_evidence` for each relevant observation.
3. Obtain a fencing token from a linearizable, durable, cross-region authority.
4. Pass the token to the actual storage/writer fencing mechanism.
5. Require every write-capable target to reject tokens lower than the highest
   token it has independently accepted.
6. Revalidate the token immediately before and during state-changing actions.

A local SQLite token counter is only a reference/test implementation. It does
not establish distributed mutual exclusion, consensus, or fencing against a
partitioned former primary. The downstream writer must enforce fencing; merely
including a token in an executor request is insufficient.

## Failure policy

Clock uncertainty, stale evidence, token-store outage, token regression,
or inability to confirm downstream fencing must fail closed. Do not initiate
failover based on stale health observations. Do not automatically retry an
ambiguous fencing or failover result. Quarantine and operator reconciliation
remain deployment-level responsibilities.

## Security boundary

This addition supplies reusable validation and local monotonic persistence
primitives, not production-grade distributed fencing. Production still needs
independent region authorities, trusted time synchronization, authenticated
evidence, linearizable token issuance, writer-side enforcement, durable
replication, IAM/RBAC, KMS/HSM, and independently administered audit storage.
