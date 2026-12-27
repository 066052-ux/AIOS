# M052 F7E-D Retention Policy Engine

## Scope

This module calculates retention horizons and fixed UTC cutoffs from explicit deployment configuration. It does not execute cleanup, persist policy, schedule work, or choose production values.

## Required policy inputs

A policy is a complete versioned mapping:

| Field | Meaning |
|---|---|
| `version` | Operator-controlled policy revision identifier |
| `max_accepted_age_seconds` (`A`) | Maximum accepted message age |
| `max_future_skew_seconds` (`F`) | Maximum accepted future timestamp skew |
| `clock_error_bound_seconds` (`C`) | Deployment's defensible receiver clock-error bound |
| `retry_recovery_seconds` (`R`) | Maximum supported retry and recovery interval |
| `safety_margin_seconds` (`M`) | Additional deployment-selected safety allowance |

Every duration must be an explicit non-negative integer number of seconds. Booleans, floats, strings, missing fields, and unknown fields are rejected. There are deliberately no implicit production defaults. The freshness-validation defaults used by message receive APIs are not a retention policy.

## Horizon calculations

For terminal replay-inbox records:

`H = max(A + F + C + M, R + M)`

For pending outbound-request correlation records:

`G = R + M`

The host computes a single `now` value and obtains immutable UTC cutoffs:

- Inbox: `received_at < now - H`.
- Pending: `expires_at < now - G`, subject to the processing-reference and active-recovery protections in the replay retention contract.

The comparison remains strict. A record exactly on the cutoff is retained. The host must reuse the same calculated cutoff across every batch in one maintenance run; it must not recalculate `now` between batches.

## Operational requirements

- `C` must come from a defensible bound on receiver clock error. If clock error is unbounded, no finite retention horizon can guarantee replay-history coverage.
- `R` must cover the actual retry and crash-recovery behavior supported by the deployment.
- `M` is an explicit safety decision, not a guessed constant.
- Operators must review and increment `version` when policy inputs change.
- Policy configuration should be reviewed and deployed through the host's normal configuration-control process.
- The module accepts an aware UTC `datetime`; naive and non-UTC values are rejected.
- Cutoffs are calculated only. The caller remains responsible for passing them to the existing bounded cleanup APIs and preserving processing-state protections.

## Non-goals

This change does not add automatic cleanup, a scheduler, persistent policy storage, a policy registry, audit records, metrics exporters, distributed locks, cross-host coordination, or automatic policy selection. It does not claim that the illustrative values in tests are suitable for production.
