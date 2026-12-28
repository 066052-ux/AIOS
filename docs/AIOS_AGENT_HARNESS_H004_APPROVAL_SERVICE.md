# AIOS Agent Harness H004 — Approval Service

**Status:** Implemented as a governed, action-scoped approval lifecycle with both in-memory and file-backed SQLite stores.  
**Depends on:** H001 contracts, H002 execution kernel, and H003 tool gateway.

## Delivered

- Approval records bound to the exact PermissionRequest, complete request digest, PermissionDecision reference, actor, project scope, task, plan ID/version, step, tool/version/action, resource, side-effect class, and argument digest.
- Explicit PENDING, APPROVED, REJECTED, REVOKED, EXPIRED, and CONSUMED states.
- Expiring approval requests with configurable default and maximum TTL.
- Approver authorization contract and default self-approval prohibition.
- Approve, reject, revoke, and verification lifecycle operations.
- Single-use, atomic verification/consumption so concurrent duplicate calls cannot both use one approval.
- Append-only audit events with actor, timestamp, reason code, record version, and binding digest.
- SQLiteApprovalStore with transactional compare-and-set transitions, WAL journaling, FULL synchronous commits, and atomic single-use consumption across independent connections.
- Database triggers prevent audit-event UPDATE and DELETE operations.
- ApprovalService implements the H003 ApprovalVerifier interface.

## Safety guarantees

1. Only REQUIRE_APPROVAL permission decisions can create approval requests.
2. The requester must match the authenticated task actor.
3. Approval is bound to the complete request digest, including plan version. A changed plan version, actor, scope, tool, action, resource, or arguments invalidates the approval.
4. Approvers must pass the injected authorizer. Self-approval is denied by default.
5. Approval expires at the exact expiry boundary; it cannot be approved or consumed at or after expires_at.
6. Verification consumes an approval atomically and exactly once. Replays and concurrent duplicate verification attempts fail.
7. Rejected, revoked, expired, consumed, missing, or mismatched approvals cannot authorize a tool call.
8. The service never interprets model confidence or user silence as approval.
9. Audit events are append-only within the store interface; no event deletion or rewriting API is exposed.
10. InMemoryApprovalStore is process-local and intended for tests or ephemeral use. SQLiteApprovalStore persists records and audit events across restarts when configured with a file path; SQLite transaction locking and compare-and-set updates serialize competing writers to that database.
11. SQLite audit events are append-only at the database layer through UPDATE/DELETE-blocking triggers. Protect the database file, WAL, and shared-memory files with deployment-appropriate filesystem permissions and backups.
12. SQLite is a single-database local persistence mechanism, not a distributed coordination service. No cross-host consensus or network database semantics are claimed.

## Integration

1. H003 evaluates permission and returns REQUIRE_APPROVAL.
2. ApprovalService.create_request stores the exact permission binding and returns approval_ref. Use SQLiteApprovalStore(file_path) when approvals must survive process restarts; InMemoryApprovalStore is for tests and ephemeral runs.
3. A separately authenticated approver approves or rejects the pending request.
4. The caller passes approval_ref in the matching ToolRequest.
5. H003 calls ApprovalService.verify immediately before adapter invocation; successful verification consumes the approval.
6. If the plan/action changes, the approval no longer matches and a new approval request is required.

## Validation

Run:

```bash
python -m pip install -e ".[dev]"
pytest -q tests/test_agent_harness_h001.py tests/test_agent_harness_h002.py tests/test_agent_harness_h003.py tests/test_agent_harness_h004.py
```

Full-repository GitHub Actions CI is required before acceptance. H004 acceptance includes SQLite restart persistence, independent-connection single-use race tests, and database-level append-only audit tests.
