# M005 — Pattern Discovery and Falsifiable Hypotheses

## Scope
M005 adds a small deterministic pattern-discovery primitive over user-supplied numeric observations. It tests two candidate structures: proportional (`y = k*x`) and affine-linear (`y = a*x + b`). It reports fit metrics and potential counterexamples.

It does not perform web research, infer semantic variables from prose, discover arbitrary equations, establish causality, or certify scientific laws.

## Input contract
Each observation contains a unique non-empty `observation_id` and finite numeric `x`, `y`. At least four observations are required. The caller is responsible for consistent units, sampling, measurement quality and variable meaning.

## Candidate generation
- Fit proportional and linear models using closed-form least squares.
- Rank candidates by R-squared, then mean absolute error.
- Mark a candidate `hypothesis` when R-squared meets the caller's threshold; otherwise `weak_candidate`.
- Flag observations whose absolute residual exceeds a scale-aware tolerance.
- If no model can be fitted because x has no variation, return `insufficient_variation`.

## Interpretation and safeguards
- R-squared is descriptive fit, not a probability of truth.
- A fitted relationship is not evidence of causality.
- Counterexamples are surfaced rather than silently removed.
- The current implementation has no train/test split, uncertainty intervals, confounder adjustment, robust regression or extrapolation validation.
- Candidate status never becomes `verified` in this module. Independent evidence and validation are required.

## Example
```python
from kee.discovery import Observation, discover_patterns

data = [
    Observation("o1", 1, 3),
    Observation("o2", 2, 5),
    Observation("o3", 3, 7),
    Observation("o4", 4, 9),
]
report = discover_patterns(data)
print(report.candidates[0].expression)  # y = a*x + b
print(report.candidates[0].status)      # hypothesis
```
