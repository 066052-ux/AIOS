# M027 — Durable storage foundation

## Scope
M027 adds a standard-library SQLite persistence adapter for inference run entries and immutable knowledge/evidence snapshots. It is a local durable foundation, not a configured PostgreSQL deployment.

## API
- `SQLiteKnowledgeStore(database)`: initialize schema and migration marker.
- `append_run(**run)`: acquire a SQLite write transaction, load and validate the current hash chain, append a new M026 ledger entry, then commit atomically.
- `list_runs()` / `verify_runs()`: read ordered run records and validate the full hash chain.
- `save_snapshot(...)` / `get_snapshot(...)`: persist immutable knowledge/evidence JSON snapshots with SHA-256 integrity checks.
- `counts()`: report persisted run and snapshot counts.

## Guarantees and boundaries
- SQLite uses WAL mode, FULL synchronous durability, foreign-key enforcement and a 30-second busy timeout for file-backed databases.
- `BEGIN IMMEDIATE` serializes append transactions; unique run IDs and snapshot IDs prevent duplicate inserts.
- Snapshot content is immutable through this API. Run history is append-only through this API.
- The database path, filesystem permissions, backup/restore, encryption at rest and operational retention remain host responsibilities.
- This module does not connect to PostgreSQL, Supabase, or a remote database. A future PostgreSQL adapter must preserve the same storage contract and run the same conformance tests.
- Hash-chain verification is tamper evidence, not identity proof or scientific validation.
- Existing in-memory `InferenceLedger` remains supported.

## Migration
Schema version 1 is initialized idempotently in `kee_schema_migrations`. Future schema changes require a new forward-only migration and backup/restore test.
