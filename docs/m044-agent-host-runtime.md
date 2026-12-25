# M044 — Agent Host Runtime

## Scope

M044 adds a host-controlled coordination boundary over the existing M040
`KnowledgeEvolutionScheduler`. It does not create a second planner, task
store, approval ledger or inference pipeline.

## Runtime contract

- `AgentHostRuntime` requires a host-supplied `authorize(action, actor, task)`
  callback. Only an explicit boolean `True` permits a protected operation.
- Planning, approval, start and feedback are authorized before delegation.
- Approval and start retain M040's stored SHA-256 task fingerprint and
  compare-and-set lifecycle checks.
- Queue inspection and event-chain verification are read-only.
- Starting a task records the running state only. The host separately invokes
  an allowlisted handler under its own process, identity and resource controls.
- Feedback must be independently verified by the host before it is submitted.
- No automatic retry, resume, arbitrary tool call, shell, filesystem or network
  execution is introduced.

## Example

```python
from kee import AgentHostRuntime, KnowledgeEvolutionScheduler, TaskLifecycleStore

store = TaskLifecycleStore("kee-tasks.sqlite3")
scheduler = KnowledgeEvolutionScheduler(store)
runtime = AgentHostRuntime(
    scheduler,
    authorize=lambda action, actor, task: policy_check(action, actor, task),
)
queue = runtime.queue()
```

The host must provide and test `policy_check`; the example intentionally does
not invent an identity provider or grant permissions by default.

## Validation gates

- Authorization denial leaves task state unchanged.
- Approval/start preserve fingerprint-bound M040 semantics.
- State-changing operations require a host authorization callback.
- Read-only queue and integrity inspection do not mutate task state.
- Full repository tests and a host integration smoke test are required before
  M044 is considered accepted.

M044 is an incremental host adapter, not a V1.0 release.
