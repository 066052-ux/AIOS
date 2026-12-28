# AIOS Agent Harness H006 — Evaluator and Recovery

**Status:** Implemented as deterministic acceptance evaluation and recovery planning.  
**Depends on:** H001-H005 contracts, execution, gateway, approval, and KEE context boundaries.

## Delivered

- EvaluationProfile for output requirements, context/evidence requirements, citations, and tool outcome limits.
- EvaluationInput binds an ExecutionCheckpoint, output, scoped ContextEnvelope, tool observations, and source references.
- DeterministicEvaluator checks run/step completion, persisted execution budgets, output fields, context-plan binding, verified evidence minimums, epistemic-state requirements, citation provenance, and tool outcomes.
- EvaluationReport returns ACCEPT, REVIEW, or REJECT with typed findings and related references.
- RecoveryPlanner classifies safe next actions: bounded read-only retry, side-effect reconciliation, cooperative resume, human review, or no action.
- Unknown/partial side-effect outcomes take precedence over every retry/resume path.
- Paused runs may contain only succeeded, pending, or ready steps; a failed/unsafe step blocks automatic resume.
- Read-only retry is recommended only when every failed read-only observation is explicitly retryable and below its attempt ceiling.
- Hard evaluation failures block automatic retry and resume.
- No retry is recommended for side-effecting tools, even if a caller incorrectly flags them retryable.
- Tests cover acceptance, rejection, review, evidence, citations, budgets, and recovery ordering.

## Safety rules

1. ACCEPT requires a successful run, all steps succeeded, budget compliance, output contract compliance, and profile evidence/citation requirements.
2. A cooperatively PAUSED run may retain PENDING/READY steps; these are not treated as failed completion. Any failed/unsafe step in a paused run blocks automatic resume.
3. REVIEW is used for unresolved but potentially recoverable conditions, including UNKNOWN/PARTIAL side-effect outcomes and retryable read-only failures.
4. REJECT is used for hard contract failures such as missing required output, incomplete steps, budget overrun, context-plan mismatch, or missing required evidence.
5. UNKNOWN/PARTIAL side-effect outcomes always produce RECONCILE_SIDE_EFFECT before any retry or resume recommendation.
6. Only failed read-only operations explicitly marked retryable and below their attempt ceiling may produce RETRY_READ_ONLY.
7. RecoveryPlanner produces a recommendation only; it does not execute retries, reconciliation, resume, or cancellation.
8. Evaluation never upgrades KEE epistemic status. VERIFIED evidence requires provenance from H005.
9. No scheduler, daemon, distributed coordinator, automatic recovery loop, or external side effect is introduced.

## Validation

Run:

```bash
python -m pip install -e ".[dev]"
pytest -q tests/test_agent_harness_h001.py tests/test_agent_harness_h002.py tests/test_agent_harness_h003.py tests/test_agent_harness_h004.py tests/test_agent_harness_h005.py tests/test_agent_harness_h006.py
```

Full-repository GitHub Actions CI is required before acceptance.
