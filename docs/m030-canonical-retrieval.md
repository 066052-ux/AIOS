# M030 — Canonical record retrieval adapter

## Purpose
Connect M028/M029 canonical knowledge records to the existing M011 inverted-index registry without rebuilding retrieval infrastructure.

## API
`search_canonical_records(records, query, *, domains=(), types=("formula", "model"), limit=10, min_score=0.0, include_provisional=True, include_hypotheses=False)`

- Validates and normalizes every input through M028.
- Indexes only formula/model records with explicit `content.expression` or `content.formula` (or string content).
- Retains canonical IDs, status, provenance and SHA-256 record fingerprints in results.
- Excludes facts/laws/other types rather than coercing them into formulas.
- Excludes conflicted, unknown and deprecated records; hypotheses require explicit opt-in; provisional inclusion remains independently configurable.
- Reports every skipped record with a reason.

## Safety and limitations
Lexical/domain ranking reuses M011 and is not semantic embedding retrieval. Fingerprints identify content, not truth. Search scores are not probabilities. Retrieval does not prove equivalence, causality or applicability, and does not mutate stored snapshots or lifecycle state. Caller supplies records; this module does not connect to a database or fetch external sources.
