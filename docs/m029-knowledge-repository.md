# M029 — Validated knowledge repository

## Purpose
Connect M028's canonical record contract to M027's durable SQLite snapshots through a narrow repository API.

## API
- `KnowledgeRepository(SQLiteKnowledgeStore)`
- `save_records(snapshot_id, records, recorded_at)`: validates and canonicalizes every record, rejects duplicate IDs, stores an immutable knowledge snapshot and per-record SHA-256 fingerprints.
- `load_records(snapshot_id)`: reloads, validates and recomputes fingerprints; returns snapshot and record integrity status.

## Boundaries
This repository only accepts records conforming to M028 schema version 1.0. Structural validity and hash integrity do not prove truth, authorship, source quality or scientific validity. It does not change lifecycle status, merge records, resolve conflicts or auto-promote hypotheses. M013 remains the authority for lifecycle transitions; M020–M023 govern evidence quality and synthesis.
