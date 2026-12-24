# M019 — Model applicability and failure-boundary checks

## API

`assess_model_applicability(model, inputs, observed_counterexamples=[])`

A deterministic contract check over caller-supplied model metadata:
- required numeric inputs;
- inclusive min/max bounds per input;
- explicit assumption states: `satisfied`, `violated`, or `unknown`;
- model lifecycle state;
- explicitly supplied counterexamples.

## Statuses

- `stop_use`: a declared boundary is violated, a counterexample is supplied, an assumption is violated, or model lifecycle blocks use.
- `insufficient_context`: required inputs or assumption evidence are missing/unknown.
- `within_declared_scope_not_verified`: all declared checks pass; this is not model verification.

## Safety boundary

M019 does not infer bounds, discover hidden assumptions, inspect equation semantics, estimate drift, establish causality, or prove predictive validity. A passing result means only that the supplied input contract has not been violated. Domain owners must define and review the bounds and assumptions. No knowledge status is promoted automatically.
