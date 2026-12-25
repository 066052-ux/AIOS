# M044 Host-controlled Agent Runtime

Status: incremental implementation; not a V1.0 release.

## Trust boundaries

- KEE Runtime accepts actor identity only from the trusted host call boundary.
- Approval records are retrieved from a host-injected ApprovalStore; the MCP caller cannot submit an approval object.
- Authorization is a host-injected policy and defaults to deny when the host policy returns anything other than literal true.
- Tool handlers must be explicitly registered async callables. Unknown tools are denied.
- Tool capabilities are declared as read, write, network or destructive.
- Approval binds task SHA-256, approver, expiry and policy version. Policy is checked twice, including immediately before dispatch.

## Execution and audit

- Async handlers are bounded by asyncio.wait_for; synchronous handlers are rejected because their execution cannot be safely cancelled on timeout.
- Automatic retries are not performed.
- SQLiteRuntimeAuditStore writes append-only, hash-chained audit events, enforces unique idempotency keys, uses ordered schema migrations, and verifies the chain before append, backup and restore.
- Audit events store task fingerprints and metadata, not the task body or handler output.
- Handler exception messages are not returned to callers, reducing accidental secret disclosure.
- A timed-out coroutine is cancelled by asyncio; external side effects already initiated by a handler still require host-defined compensation.

## Limitations

- The host must authenticate actors, protect approval storage and supply trustworthy authorization policy.
- Hash chaining detects edits only while the stored chain is compared with a separately protected trusted head or backup; a local administrator who can rewrite the entire database can recompute the chain. It is not a signature or tamper-proof remote log.
- Runtime audit backup/restore uses SQLite's online backup API. Restore overwrites the target database after validating the source; operators must quiesce concurrent writers and protect backup files.
- The audit store has no automatic retention/deletion policy. Export to an independently controlled audit sink is required where compliance retention or stronger tamper resistance is needed.
- ApprovalStore authenticity and revocation semantics are host responsibilities.
- Tool input schema validation supports a deliberately small JSON Schema subset; it is not a full JSON Schema implementation.
- Host handlers must implement their own transactional boundaries and safe cancellation semantics.
- This module does not expose execution through MCP. The MCP adapter remains read/plan-oriented until a host explicitly integrates this runtime.


## Security hardening

The TaskLifecycleApprovalStore adapter fails closed unless the task lifecycle event chain verifies and the task remains in approved or running state. Terminal states and tampered event histories cannot yield an approval record. The lifecycle database and its trusted head remain host-protected; hash chaining is tamper-evident, not a digital signature or remote immutable log.
