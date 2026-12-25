# M028 — Canonical knowledge contract

## Purpose
Provide one dependency-free, deterministic validation and normalization contract for knowledge records shared across KEE modules. This consolidates the existing schema intent into a runtime-usable boundary; it does not replace M013 lifecycle controls or M027 persistence.

## API
- `validate_record(record)`: return validation errors; never mutates input.
- `normalize_record(record)`: validate and return a detached canonical JSON copy; invalid input raises `ValueError`.
- `canonical_json(value)`: deterministic JSON serialization with NaN/Infinity rejected.
- `record_fingerprint(record)`: SHA-256 fingerprint of the canonical record.

## Contract
Required envelope: id, type, content, status, provenance, created_at, schema_version.
Types: fact, formula, model, law, hypothesis, inference, decision_rule, source.
Statuses: verified, provisional, hypothesis, conflicted, unknown, deprecated.
Schema version: 1.0.

## Safety boundaries
Validation checks structure and serialization, not factual truth. A valid schema does not promote a record to verified. Lifecycle transitions remain governed by M013. Provenance quality remains assessed by M020–M023. Fingerprints identify content; they do not prove authorship or correctness.
