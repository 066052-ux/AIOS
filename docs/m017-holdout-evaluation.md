# M017 — Leakage-Resistant Holdout Evaluation

## Purpose
Evaluate supported numeric pattern candidates on observations that were not used to fit model parameters. M017 closes a major validation gap in M005.

## API
`evaluate_holdout(training, holdout, min_r_squared=0.8, counterexample_tolerance=0.05)`

- `training`: at least four explicit observations, used only by the existing proportional/linear fitting routines.
- `holdout`: one or more explicit observations, never passed to the fitting routine.
- Training and holdout IDs must be disjoint; holdout IDs must be unique.
- Metrics include holdout MAE, RMSE, R², tolerance and counterexample details.
- Candidate models remain individually visible; the primary report status follows the best training-fit candidate.

## Status
- `insufficient_training_variation`: no supported candidate could be fitted.
- `holdout_counterexample_found`: the best training-fit candidate violates at least one caller-tolerance check on holdout data.
- `holdout_passed_not_verified`: the best training-fit candidate passes supplied holdout checks; this is not proof.

## Leakage controls
The API requires explicit train/holdout lists and rejects overlapping observation IDs. The fit routine receives training observations only. Holdout observations are used only for prediction scoring after parameters have been fitted.

## Boundaries
- The caller must choose a representative, independent holdout set and prevent temporal/entity leakage.
- No random splitting, cross-validation, confidence intervals or uncertainty calibration is implemented.
- Tolerance is caller-supplied and scale-aware; it is not inferred from measurement uncertainty.
- Only proportional and linear candidates are supported.
- Passing holdout tests does not establish causality, scientific truth or future generalization.

## CLI
`kee "evaluate relationship" --evaluate-holdout '{"training":[...],"holdout":[...]}'`

## Pipeline
Supply `holdout_evaluation` with `training` and `holdout` arrays in the `--pipeline` JSON payload.
