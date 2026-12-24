# M023 — Interval-aware evidence fusion and sensitivity

## API
`analyze_evidence_fusion(claims, evidence)` aggregates explicitly linked evidence by claim. It retains at most the strongest evidence item for each declared independence-group/stance pair, propagates caller-declared intervals for quality, directness and calibration weight, and reports support/refutation score intervals.

## Status semantics
- `support_dominant_within_declared_intervals`: the support lower bound exceeds the refutation upper bound.
- `refute_dominant_within_declared_intervals`: the refutation lower bound exceeds the support upper bound.
- `conflicted_or_overlapping_intervals`: both sides have positive lower bounds and their ranges overlap.
- `sensitivity_unstable`: the ranges do not establish dominance and do not meet the explicit conflict condition.
- `unknown`: no non-neutral weighted evidence contributes.

The module also performs leave-one-independence-group-out analysis and flags whether removing any declared group changes the status.

## Input contract
Each claim requires unique `claim_id` and non-empty `text`. Each evidence record requires unique `evidence_id`, a known `claim_id`, `source_id` and a stance in `supports/refutes/neutral`. Optional interval fields use `<field>_low` and `<field>_high`; absent bounds fall back to the scalar field, then to 1.0. Quality, directness and calibration-weight values must be finite and within [0,1].

## Safeguards
Intervals are caller-declared bounds, not probabilities or statistical confidence intervals. The independence group is caller-declared and must be curated; false independence assumptions can overstate evidence. Calibration weights are not automatically joined or inferred: the caller must supply defensible scoped values. The module does not resolve conflicts, infer causality, promote verified knowledge or mutate M013 lifecycle state.
