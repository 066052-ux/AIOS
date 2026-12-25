# M048 Runtime Audit Store Durability

Status: implementation candidate; initial Python matrix and wheel checks passed on commit `9e0b6753c704eac0676f50712e6a213560cb8bcd`; workflow action upgrade is undergoing a fresh CI run.

## Implemented controls

- Ordered schema migration metadata is added without replacing pre-M048 audit rows.
- Future schema versions fail closed.
- Appends verify SQLite integrity and the complete event hash chain inside the write transaction; a corrupt chain cannot be extended.
- Backup uses SQLite's online backup API and verifies the source and destination chain.
- Restore verifies the source before overwriting the target, then verifies the restored database.
- Same-path backup/restore is rejected.
- Existing destination backup files are overwritten; restore explicitly overwrites the target database.
- Runtime handler output is bounded to 64 KiB.
- Async cancellation records a non-success tool_cancelled event and propagates cancellation.
- Host authorization callback exceptions fail closed and do not expose exception details.

## Operational boundaries

- The audit database is local SQLite, not a remote immutable ledger.
- Hash chaining detects changes only when compared with a separately protected trusted head or backup. An administrator able to rewrite the whole database can recompute the chain.
- There is no automatic retention/deletion policy. Preserve backups according to host policy and export important events to an independently controlled sink where required.
- Restore overwrites the target database. Quiesce concurrent writers and protect the target and backup files.
- A cancelled or timed-out handler may already have committed an external side effect. The host handler remains responsible for idempotency, transactions and compensation.

## Validation

Automated tests cover legacy migration preservation, future-version rejection, backup/restore, duplicate idempotency preservation, same-path rejection, corrupt-chain append/backup/restore refusal, cancellation audit, oversized handler output and authorization callback failure. Initial CI run `51774681789` passed on Python 3.11, 3.12 and 3.13 with 299 tests per version; wheel build, clean virtual-environment install, pip check and installed-wheel smoke test also passed. A new run is required after upgrading checkout/setup-python actions to Node 24-compatible releases.