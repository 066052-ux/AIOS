# M004 — Evidence Synthesis

## Scope
M004 adds a deterministic evidence aggregation layer. It consumes explicit claim-to-evidence links; it does not scrape sources, interpret arbitrary prose, or autonomously discover scientific laws.

## Contract
- A `Claim` has a stable `claim_id` and human-readable text.
- An `Evidence` item links to one claim and records a unique evidence ID, source ID, stance (`supports`, `refutes`, `neutral`), quality and directness weights in [0, 1], optional independence group, and evidence type.
- Unknown claim references and invalid weights are rejected.
- Duplicate evidence IDs are ignored after the first occurrence and reported.
- Evidence from the same independence group contributes only its strongest weight per stance. This reduces double counting but does not prove statistical independence.
- Weight = quality × directness. Scores are transparent summaries, not calibrated probabilities.

## Status semantics
- `unknown`: no usable support or refutation.
- `provisional`: evidence points in one direction but has not passed broader validation.
- `conflicted`: both supporting and refuting evidence exist; neither side is silently discarded.
- `verified` is intentionally not emitted by this module. Verification requires independent validation gates.

## Causality
Observational evidence alone cannot establish causality. The module preserves evidence type and emits a limitation warning; it does not infer causal direction from correlation.

## Python example
```python
from kee.synthesis import Claim, Evidence, synthesize

report = synthesize(
    [Claim("claim-1", "Higher price is associated with lower demand")],
    [Evidence("ev-1", "source-1", "claim-1", "supports",
              evidence_type="observational")]
)
print(report.assessments[0].status)  # provisional
```

## Known limitations
No source adapter, semantic claim extraction, calibrated confidence model, temporal decay, Bayesian update, or automated counterexample search is included. Those require separate data contracts and evaluation datasets.
