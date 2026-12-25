# M034 — Knowledge Evolution Run Evaluation

Version: 0.34.0

evaluate_discovery_run(discovery_report, ...) evaluates a supplied M032 discovery artifact and optional M033 retrieval evaluation / specialist reports.

It reports retrieval count, declared graph edges, explicit conflicts, research gaps, trace-fingerprint presence, stage applicability, missing reports and failed stages. Missing stages are not_provided; failures remain distinct from missing data and qualified outcomes.

When explicitly supplied with a SQLiteKnowledgeStore, run_id and recorded_at, the evaluation report is appended to the existing M026/M027 hash-chained run ledger. Persistence is opt-in; no database is created implicitly.

The evaluator does not rerun pipeline stages, synthesize evidence, aggregate unlike metrics into a composite intelligence score, resolve conflicts, promote knowledge, or modify code. Hashes establish reproducibility/integrity checks, not truth or authorship.
