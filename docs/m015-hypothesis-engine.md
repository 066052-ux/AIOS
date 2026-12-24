# M015 — Hypothesis Generation and Falsification

## Purpose
Convert explicit cross-domain structural-analogy candidates into auditable hypotheses, then assess caller-supplied evidence and numeric prediction tests without inventing predictions or upgrading claims to verified knowledge.

## API
- `generate_hypotheses(relations)`: accepts explicit candidate relations from M014. Produces a review scaffold with source record IDs, domains, assumptions, evidence requirements and falsification conditions. Quantitative predictions remain empty until supplied by a domain reviewer.
- `assess_hypothesis(hypothesis, evidence=[], numeric_tests=[])`: checks the completeness of prediction/falsification/evidence specifications, compares explicit observed/predicted numeric values against caller-supplied tolerances, records counterexamples, and synthesizes explicit supporting/refuting evidence using M004.

## Status semantics
- `hypothesis`: no decisive evidence or counterexample.
- `provisional`: explicit support exists without a decisive conflict or counterexample.
- `conflicted`: both support and refutation are present.
- `rejected`: at least one explicit numeric test violates its declared tolerance.
- Never emits `verified`.

## Reproducibility
Each assessment includes SHA-256 over canonicalized hypothesis, evidence and numeric test inputs, plus algorithm version `0.15.0`. Numeric test IDs must be unique. Non-finite values and negative tolerances are rejected.

## Boundaries
The engine does not derive predictions, choose tolerances, infer causal transfer, fetch external evidence, estimate measurement uncertainty, split datasets, or authenticate source independence. A caller must justify units, tolerances, sampling, independence and test design. A passed test is not proof. The SHA-256 digest is an input fingerprint, not a digital signature or source-authenticity guarantee.
