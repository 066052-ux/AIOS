# AIOS Agent Harness H009 — Model Provider Gateway

## Purpose

H009 adds a provider-neutral model invocation boundary. It standardizes request identity, prompt trust boundaries, provider registration, response validation, and H002 execution-budget preflight without coupling AIOS to a specific model vendor.

## Contracts

- `ModelMessage` labels each message with a role, source reference, and trust boundary.
- System/developer messages must be marked `trusted_instruction`; user, assistant, and KEE context messages must be marked `untrusted_data`.
- `ModelRequest` binds task/run/plan/step/actor/scope, provider/model, messages, context digest/references, response format, token estimates, output ceiling, and timeout.
- `ModelResponse` carries provider/model identity, request ID, output, finish reason, input/output token usage, provider-reported cost microunits, and optional structured JSON.
- `ModelProvider` is a narrow adapter protocol; `ModelRegistry` requires explicit provider/model registration.
- `ModelGatewayResult` preserves SUCCEEDED/PARTIAL/FAILED/UNKNOWN and marks all model output as `untrusted_model_output`.

## Execution and budget behavior

1. Before provider invocation, the gateway checks the H002 model-turn ceiling and reserves the request's estimated input plus maximum output tokens against the context-token ceiling.
2. After return, actual provider token usage is checked again against the H002 context-token ceiling and the request output-token ceiling.
3. JSON response mode requires structured output; length-truncated output is PARTIAL, not success.
4. Provider/model identity mismatch, malformed responses, and budget violations fail closed.
5. Provider exceptions and callbacks that return after their timeout are UNKNOWN. The gateway never retries automatically because the provider may have completed and incurred cost even when the response was lost.
6. The caller remains responsible for updating immutable H002 ExecutionUsage with actual usage and passing non-success outcomes to H006 evaluation/recovery.

## Trust and safety boundaries

- KEE context is converted by `context_messages()` into CONTEXT-role messages with `untrusted_data`; its content cannot be elevated into system/developer instructions by this adapter.
- User and assistant history are also untrusted data. Only application-owned system/developer prompts may use the trusted-instruction boundary.
- Model output is always untrusted. It cannot grant capabilities, approve actions, or bypass H003 ToolGateway/H004 ApprovalService.
- H009 responses do not contain executable tool-call instructions. Tool invocation remains a separate H003 path requiring policy and approval.
- No provider fallback, automatic retry, tool execution, scheduler, daemon, or background worker is introduced.
- Provider adapters must honor the supplied timeout and must not execute tools. H009 measures elapsed time after return but cannot forcibly interrupt an arbitrary provider callback.

## Known limitations

- This milestone defines the adapter contract and gateway only; it does not ship vendor-specific network adapters or credentials.
- Input-token estimates are supplied by the caller and should use the selected provider/model tokenizer. Actual usage is checked after response.
- Provider-reported cost is recorded in microunits but no cumulative cost ledger or per-run cost ceiling is implemented in H009.
- H002's ExecutionUsage remains the source of model-turn and context-token accounting; callers must apply the returned usage exactly once.

## Validation

The test suite uses fake providers only. It covers trust-boundary enforcement, KEE context binding, provider registration, preflight and actual token budgets, provider identity, JSON response requirements, partial output, timeout ambiguity, and no automatic retries.
