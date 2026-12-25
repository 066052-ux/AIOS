# M036 — Approval-Gated Task Execution

Version: 0.36.0

API: execute_approved_tasks(tasks, approvals, handlers, executor_id=..., executed_at=..., max_executions=10).

The executor dispatches only tasks in proposed/not_executed state when an explicit approval record is present, identifies an approver and approval time, and carries a SHA-256 fingerprint matching the exact task payload. Changed tasks invalidate prior approval. Only action names explicitly mapped to callable host handlers can run.

Missing approval, invalid approval metadata, fingerprint mismatch and missing handlers are blocked. Duplicate IDs are rejected within the call. Execution limits defer excess work. Handler exceptions are recorded and never automatically retried. Outputs must be JSON serializable.

Security boundary: the executor does not run task text, shell commands, dynamic code or arbitrary plugins. Host handlers may cause side effects, so host applications must implement least privilege, authorization, durable audit storage, cross-process idempotency, transaction/compensation and retry policy. Execution does not mutate task status or promote knowledge.
