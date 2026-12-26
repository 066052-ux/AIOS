# M052 F7G — Conflict Diagnosis and Recovery Policy

## Purpose
F7G consumes the read-only F7F recovery decision plus already-verified observations.
It produces an auditable diagnosis and a proposed action. It does not restore data,
replay an outbox, quarantine a node, rotate a key, mutate state, or contact providers.

## Input trust contract
- `recovery_decision` must use `kee.anchor.recovery.decision.v1` and attest
  `persistent_state_mutated=false`.
- External and recovered stream entries must have passed F7F validation.
- Peer observations must be cryptographically and policy verified upstream and
  explicitly carry `evidence_verified=true`; this boolean is a trusted-adapter
  assertion, not cryptographic verification performed by F7G.
- Key status and network observations must come from authenticated deployment
  adapters. Raw untrusted observations must never be passed directly.
- Observation timestamps must be timezone-aware ISO-8601. Freshness is evaluated
  against caller-supplied `now` and a positive age limit.

## Diagnosis rules
- Lower local anchor sequence than the verified external checkpoint: rollback.
- Higher local anchor sequence: unanchored progress, not rollback.
- Same peer sequence with different digest: fork/equivocation.
- Old or future-dated peer observation: stale observation; it is not evidence of rollback.
- Key states are distinguished as valid, unknown, revoked, and expired.
- Network partition is a separate finding and never independently proves data rollback.
- Outbox local_committed_unanchored/anchor_pending indicates replay candidate;
  anchor_conflict requires review.
- A non-consistent F7F classification is retained as a finding and cannot be
  overridden by apparently healthy peer/network observations.

## Policy
Possible proposed actions:
- `restore_from_external_checkpoint`
- `replay_unanchored_outbox`
- `quarantine_node`
- `rotate_or_revalidate_key`
- `wait_and_reconcile`
- `manual_review`

Every action other than `no_recovery_action` requires operator approval.
The output includes reason codes, evidence references, findings, confidence,
and `execution_performed=false`. Confidence is a coarse policy label, not a
statistical probability. Conflicting trusted sources require the deployment's
trust/quorum policy; F7G does not resolve them by majority vote.

## Limitations
This is a deterministic policy engine over supplied verified facts, not a
production trust system. It does not independently validate signatures,
publication proofs, key revocation status, network telemetry, or WORM retention.
No production recovery executor is included.
