# M018 — Repeated cross-validation and uncertainty diagnostics

## API

`evaluate_cross_validation(observations, folds=5, repeats=3, seed=42, ...)`

Runs deterministic repeated K-fold evaluation. Each fold fits the existing proportional/linear candidates on training rows only and scores the untouched fold through the M017 holdout evaluator.

## Outputs

- Per-model MAE, RMSE and R² distributions: mean, median, population standard deviation, P10/P90, min/max.
- Parameter stability distributions across training folds.
- Counterexample-bearing split counts and individual fold results.
- Input SHA-256 fingerprint, algorithm version and deterministic seed.

## Interpretation and safeguards

P10/P90 and standard deviation are empirical fold-to-fold variability summaries, **not confidence intervals** and not calibrated prediction intervals. Repeated folds overlap and are dependent. Random K-fold is inappropriate where time, customer/entity, household, geography or other group structure creates leakage; use time-ordered or group-aware splits for those cases. Small samples return `insufficient_data`. No result is promoted to verified knowledge.

Only proportional and linear models are supported. No causal inference, extrapolation guarantee, confounder adjustment or automatic tolerance calibration is performed.
