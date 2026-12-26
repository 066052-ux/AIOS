# M052 F7J — Recovery Integrity & Disaster-Recovery Validation

## Purpose

F7J is a post-execution verification layer. It validates that a completed recovery
matches the externally committed checkpoint and that required replicas, shards,
and audit evidence agree. It does not restore data, mutate high-water state, or
perform automatic compensation.

## Verification gates

1. Verify the authority-signed manifest and its digest.
2. Require a complete manifest scope and exact external-entry count, scope, and Merkle root.
3. Require recovered entries to match the same committed scope, count, root, and canonical entries.
4. Verify each configured replica against the exact manifest digest and Merkle root; enforce a configured minimum quorum.
5. Require exact shard inventory coverage, presence, digest evidence, and provider verification.
6. Verify the recovery audit chain through an independently operated provider.
7. Bind the completed F7I receipt to the verified manifest digest.
8. Measure RTO and RPO against explicit targets.

A provider exception produces a pending result. Missing, stale, contradictory,
or invalid evidence fails closed. A replica or shard provider returning True is
a trust-provider assertion and must be backed by real cryptographic and
administrative controls in deployment.

## Disaster-recovery drill state machine

Allowed lifecycle:

- `prepared → executing → verifying → completed`
- `prepared → failed`
- `executing → failed | unknown`
- `verifying → failed | unknown | quarantined`
- `unknown → quarantined`
- `failed → quarantined`

An unknown outcome cannot be retried or marked completed automatically.
Only explicit operator-approved reconciliation may move `unknown → verifying`.
Integrity conflicts enter quarantine; quarantine is terminal in this version.

The transition helper is deterministic and side-effect-free. A production drill
controller must persist transitions with a durable unique drill ID, atomic
claim-once semantics, append-only audit, and operator identity/approval checks.

## RTO / RPO

- RTO (Recovery Time Objective): measured elapsed recovery time.
- RPO (Recovery Point Objective): measured tolerated data-loss interval.

Integrity verification and operational SLO status are reported separately.
An RTO/RPO breach does not rewrite a valid integrity result, but requires
operator review and is recorded as an operational SLO breach.

## Adversarial coverage

Tests cover manifest/Merkle mismatch, replica digest mismatch, replica coverage
gaps, provider outage, missing shards, shard inventory gaps, audit-chain failure,
RTO/RPO breaches, invalid metrics, receipt binding mismatch, ambiguous outcomes,
illegal state transitions, and quarantine behavior.

## Production boundary

This PR provides contracts and deterministic software validation only. It does
not deploy independent replica authorities, erasure-coded storage, WORM audit,
cloud IAM, KMS/HSM, a durable drill ledger, a recovery executor, or production
disaster-recovery infrastructure. CI is not a production security certification.
