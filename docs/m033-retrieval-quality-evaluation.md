# M033 — Canonical Retrieval Quality Evaluation

Version: 0.33.0

Adds `evaluate_canonical_retrieval(records, cases, k=5, ...)`, evaluating the M030 canonical retrieval adapter against caller-supplied relevance labels.

Metrics: Precision@k, Recall@k, MRR, NDCG@k, hit rate, empty-result rate, and per-domain recall/MRR/hit rate. The report includes record-set and benchmark SHA-256 fingerprints for reproducibility.

Labels must reference existing records and at least one eligible relevant record under the selected status policy. Duplicate labels and unknown IDs fail closed.

This is a measurement layer only: no automatic ranking-weight tuning, probability calibration, evidence invention, or lifecycle mutation. Metrics are diagnostic unless the benchmark is representative, independently labeled, versioned, and kept separate from tuning data.
