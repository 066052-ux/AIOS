# M012 — Retrieval Quality Evaluation

## Purpose
Add offline, deterministic evaluation against explicitly labeled query-to-record relevance judgments.

## Metrics
- Precision@k
- Recall@k
- Mean reciprocal rank (MRR)
- Normalized discounted cumulative gain (NDCG@k)

## Inputs
Each case supplies a non-empty query, a non-empty list of relevant record IDs, and optional domain hints. No labels are inferred from the registry.

## Benchmark
`src/kee/data/retrieval_benchmark.json` contains five initial smoke cases. This is not a statistically representative benchmark and must not be treated as a production quality gate until expanded and independently reviewed.

## Limits
Metrics measure agreement with supplied labels, not scientific truth, causal validity or general semantic understanding. Precision@k uses k as the denominator even when fewer than k results are returned.
