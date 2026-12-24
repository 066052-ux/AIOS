# M022 — Scoped evidence-weight calibration

## API
`calibrate_source_performance(adjudicated_records, min_samples=20, confidence_z=1.96)` groups independently adjudicated historical outcomes by the exact tuple `(source_id, domain, method)`. Each group reports sample count, observed accuracy, Wilson score interval and, only after the configured minimum sample count, a conservative weight equal to the interval's lower bound.

## Interpretation
The output is a scoped estimate of historical performance, not a universal authority score and not the probability that a current claim is true. Groups with insufficient data receive `conservative_weight: null`; they are not assigned an invented default. The Wilson interval is a frequentist uncertainty interval under its sampling assumptions, not a Bayesian posterior or an individual-claim confidence score.

## Data contract and safeguards
- Outcomes must be independently adjudicated as `correct` or `incorrect`.
- Every row requires unique `adjudication_id`, `source_id`, `domain` and `method`.
- Calibration groups do not transfer across domains or methods.
- The caller must keep calibration records independent of the evidence being assessed and account for selection bias, temporal drift and adjudicator disagreement.
- M022 does not automatically reweight claims, resolve conflicts, establish causality, promote verified knowledge or mutate M013 lifecycle state.

## Example
Pass a list of historical adjudications to `calibrate_source_performance`. Review group sample sizes and intervals before any downstream system elects to use a conservative weight. A missing or insufficiently sampled group must remain uncalibrated.
