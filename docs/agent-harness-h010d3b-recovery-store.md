# H010-D3-B: Authenticated Recovery Record Store

## Scope

This implementation slice adds the durable record primitive only. It does not connect the record store to H010 runtime execution, H003 prepared handles, or H004 approval consumption. Restart recovery remains disabled until the later D3-C/D/D-E slices are implemented and validated.

## Implemented contracts

- `PreparedCallRecoveryRecord`: immutable, versioned binding metadata for one prepared tool call.
- `PreparedCallState`: explicit lifecycle states from PREPARED through approval, execution claim, terminal result, and UNKNOWN/RECONCILED.
- `PreparedCallRecordProtector`: host-supplied authentication interface. Store construction fails without a protector.
- `HMACSHA256RecordProtector`: standard-library HMAC-SHA256 implementation requiring a host-supplied key of at least 32 bytes. The key is held in memory only and is never written to SQLite.
- `SQLitePreparedCallRecoveryStore`: transactional SQLite storage with expected-version compare-and-set transitions and append-only transition events.

## Security and lifecycle properties

1. Creation accepts only version-1 PREPARED records. Callers cannot create an APPROVED or EXECUTION_CLAIMED record to bypass the lifecycle.
2. The original `REQUIRE_APPROVAL` decision is preserved, and its request digest is recomputed against the persisted task/plan/step/actor/scope/tool/resource/argument binding during record construction.\n3. APPROVED and EXECUTION_CLAIMED transitions require an already persisted approval reference.
4. All state transitions are checked against the explicit state graph; terminal states cannot be reopened.
5. The record stores an argument SHA-256 digest, not raw arguments, credentials, access tokens, or adapter objects.
6. Each record payload is authenticated before it is decoded or returned. A wrong key or modified payload fails closed.
7. A transition and its audit event are committed in one SQLite transaction. Expected-version conflicts reject stale updates.
8. SQLite audit events have update/delete-blocking triggers. This is local database tamper resistance, not an externally witnessed or immutable audit system.

## Explicit limitations

- This store is not yet wired to H010-D2 or H003/H004.
- The HMAC key must be provisioned, rotated, backed up, and protected by the host. The repository does not provide a key-management service.
- HMAC authenticates record integrity but does not encrypt metadata. Do not put secrets or raw arguments in record fields.
- SQLite local transactions do not make a remote adapter side effect atomic.
- No execution claim is made by this store alone; no adapter is invoked.
- No restart replay, exactly-once side-effect guarantee, distributed coordination, daemon, or automatic approval is implemented.

## Tests

The new focused suite covers key requirements, explicit protector enforcement, create/read/transition, stale versions, illegal transitions, claim-before-terminal lifecycle, UNKNOWN reconciliation, record tampering, wrong-key rejection, absence of raw argument fields, append-only event history, and terminal-state closure.


## D3-C prerequisite discovered

The recovery record now persists the complete non-secret permission-decision fields needed to reconstruct the original H003 `PermissionDecision` without re-running the permission evaluator and silently changing its decision reference. D3-C will add the H003 capability restore/discard boundary; D3-D will only use it after loading and authenticating this record.
