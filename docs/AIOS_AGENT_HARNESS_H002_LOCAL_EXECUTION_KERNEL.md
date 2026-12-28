# AIOS Agent Harness H002 — Local Execution Kernel

**Status:** Implemented as a deterministic, sequential, in-process execution kernel.  
**Depends on:** H001 contracts and state model.

## Delivered

- Sequential plan execution with stable topological dependency ordering.
- Explicit rejection of dependency cycles, empty plans, duplicate run IDs, and side-effecting steps.
- Run/step state transitions using H001 transition functions and optimistic versions.
- Checkpoint protocol plus an in-memory compare-and-set implementation.
- Cooperative pause, cancellation, and resume from the last completed step.
- Bounded step, model-turn, tool-call, retry, wall-clock, context-token, artifact-count, and artifact-byte budgets.
- Explicit retry only for a step runner raising RetryableStepError; UNKNOWN outcomes are terminal and never retried.
- Deterministic tests for ordering, checkpointing, resume, cancellation, retry bounds, budgets, and unsafe side-effect rejection.

## Critical boundaries

1. This is a local execution kernel, not a tool gateway. H002 rejects any PlanStep whose side_effect_class is not NONE.
2. The step runner is a trusted in-process callback. It must be pure/local and must not call external services, mutate business records, send messages, or perform other side effects.
3. Tool calls are not implemented. The tool-call budget is zero by default, and any runner result reporting tool calls is rejected. Tool adapters and permission checks belong to H003.
4. No model provider is invoked by this module. Model-turn usage can be accounted for if supplied by a trusted local runner, but H002 does not implement model orchestration.
5. InMemoryCheckpointStore is process-local and is lost on process exit. The CheckpointStore protocol is an interface only; no durable database backend is claimed.
6. Pause and cancellation are cooperative and observed between steps. They cannot interrupt a currently executing callback or guarantee rollback of work already performed.
7. Context-token usage reported by each step is accumulated across the run; artifact count and bytes are likewise cumulative.
8. Step and wall-clock limits are checked before execution and again when a callback returns. Python callbacks are not forcibly interrupted; a long-running callback can exceed the configured limit before control returns, after which the run is failed rather than reported as successful.
8. No scheduler, daemon, background worker, concurrency, remote execution, or distributed coordination is introduced. max_parallelism must equal 1.

## Usage

Create a Plan containing only side-effect-free PlanStep values. Supply a local StepRunner returning StepExecutionResult. Call execute() to start. If the result is paused, resume with resume(run_id, runner=...). A custom CheckpointStore may later provide durable persistence without changing the execution protocol.

## Validation

Run:

```bash
python -m pip install -e ".[dev]"
pytest -q tests/test_agent_harness_h001.py tests/test_agent_harness_h002.py
```

Full-repository GitHub Actions CI is required before acceptance.
