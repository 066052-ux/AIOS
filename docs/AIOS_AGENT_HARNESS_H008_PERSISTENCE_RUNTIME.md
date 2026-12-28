# H008 — Agent Harness Persistence Runtime

## Scope

H008 adds a durable SQLite implementation of the existing H002 `CheckpointStore`
protocol. It persists the complete typed execution checkpoint and appends a
checkpoint event in the same database transaction.

## Guarantees

- File-backed SQLite storage survives process restarts.
- `BEGIN IMMEDIATE` plus expected-version comparison provides transactional
  compare-and-set for checkpoint versions across concurrent writers.
- Checkpoint payload and its append-only event commit atomically.
- Database triggers reject UPDATE/DELETE against checkpoint audit events.
- Concurrent writers use SQLite write transactions and expected-version compare-and-set; exactly one writer can advance a given version.
- Payloads are canonical JSON with a SHA-256 integrity check.
- Deserialization reconstructs only explicitly declared H001/H002 dataclasses
  and enums. It never uses pickle or imports types named by stored data.
- Unsupported/non-JSON step outputs fail closed before any database write.
- Schema version is tracked with SQLite `user_version`; newer schemas are
  rejected rather than silently downgraded.
- Database checkpoint-version index must match the version embedded in the
  canonical payload; mismatches fail closed.
- WAL and FULL synchronous mode are enabled for file-backed databases.

## Usage

```python
from aios_harness.kernel import LocalExecutionKernel
from aios_harness.persistence import SQLiteCheckpointStore

with SQLiteCheckpointStore("var/aios-harness.sqlite3") as store:
    kernel = LocalExecutionKernel(checkpoint_store=store)
    # pass the kernel a validated plan and a trusted local runner
```

## Boundaries and limitations

- This is a durable checkpoint adapter, not yet a complete multi-tenant run
  database or distributed scheduler.
- SQLite is the local reference backend. A production PostgreSQL adapter,
  migrations framework, backup/restore drills, encryption/key management,
  retention enforcement, and operational SLOs remain separate work.
- The caller must treat outputs as data and keep secrets out of checkpoint
  payloads. Store access must be restricted at the filesystem/database layer.
- Durable checkpointing does not make external side effects exactly-once.
  H003/H006 reconciliation rules remain authoritative: UNKNOWN/PARTIAL
  side-effect outcomes must not be blindly replayed.
- SQLite persistence is local durability, not multi-host distributed
  coordination or exactly-once external execution.
- Use one store instance per process. SQLite coordinates writers across
  processes; application-level orchestration and recovery ownership are not
  provided by this adapter.
