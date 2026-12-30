# H010-D3-C: H003 Prepared-Call Restore Boundary

## Scope

This slice adds the H003 capability lifecycle APIs required by later H010 restart recovery. It does not connect the runtime to SQLite recovery records or H004 approvals; that integration remains D3-D.

## Implemented

- `PreparedCallRestoreAuthorizer`: required trust-boundary protocol for restoring a prepared call from an authenticated durable recovery record.
- `ToolGateway.restore_prepared()`: rebuilds an in-memory prepared capability without re-running the permission evaluator, but only after the configured authorizer approves the exact reconstructed request and original permission decision.
- `ToolGateway.discard_prepared()`: destroys an unused prepared capability without adapter invocation.
- Restore recomputes the canonical argument digest, reconstructs the `PermissionRequest`, validates the original `PermissionDecision` binding, resolves the exact registered tool name/version/action, and revalidates the current argument schema.
- Restore supplies the authorizer with a canonical ToolSpec digest and SHA-256 digest of the idempotency key (never the key itself), so D3-D can compare these against the authenticated recovery record.
- Restore is side-effect-only and requires the original `REQUIRE_APPROVAL` decision. The resulting capability remains single-use through the existing `invoke_prepared()` path.

## Trust and failure boundaries

- Restoration is disabled by default. Without an explicitly configured `PreparedCallRestoreAuthorizer`, restore fails closed.
- The authorizer must verify the recovery record's HMAC and every binding field before returning true. D3-D will implement the store-backed authorizer.
- The permission evaluator is not re-run because doing so could create a different decision reference and break the original H004 approval binding.
- The restore API never calls an adapter. Only the normal approval-verifying, single-use `invoke_prepared()` path can invoke it.
- A missing tool version, changed arguments, changed decision binding, denied authorizer, unavailable authorizer, or mismatched approval fails closed.
- The idempotency key itself is not persisted; only its digest is available for exact matching.
- No restart replay, crash-safe side-effect guarantee, exactly-once external effects, scheduler, daemon, or distributed coordination is claimed.

## Tests

The focused tests cover discard idempotency, restore disabled by default, exact decision reuse without re-evaluation, changed argument rejection, authorizer denial, approval-required enforcement, tool version resolution, and no adapter invocation before explicit approval.
