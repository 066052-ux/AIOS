# AIOS Agent Harness Architecture Specification V1.0

**Status:** Proposed architecture; documentation-only milestone  
**Scope:** Host-side lifecycle and governance for tool-using agents  
**Relationship:** AIOS owns system/project orchestration; Agent Harness owns execution lifecycle; KEE owns evidence-aware knowledge reasoning.

## 1. Purpose

The Agent Harness is the controlled runtime that turns an accepted task into a traceable execution. It coordinates planning, context assembly, tool invocation, state transitions, validation, and final delivery. It is not an LLM, a knowledge engine, or an autonomous permission to act.

Every material action must be attributable to a task, an authorized plan step, a tool contract, and an observable result.

## 2. Architectural boundaries

| Layer | Owns | Must not own |
|---|---|---|
| AIOS System Layer | Projects, goals, task intake, ownership, workflow coordination, durable business state | Model-specific reasoning internals |
| Agent Harness | Run lifecycle, plan execution, context envelope, tool gateway, permissions, checkpoints, retries, evaluation, trace | Knowledge truth certification or domain policy invention |
| KEE | Knowledge structures, formula/model retrieval, evidence synthesis, uncertainty, hypothesis validation, knowledge evolution proposals | Tool authorization, external side effects, agent scheduling |
| Model Provider | Token generation and model-specific capabilities | System-of-record task state or permission decisions |
| Tool Adapter | Typed integration with one external capability | Deciding whether a user authorized the action |
| Evaluator | Contract, evidence, policy, and output quality checks | Silently rewriting evidence or granting permissions |

**Dependency direction:** Harness may call KEE through a versioned interface. KEE must not depend on Harness runtime internals. Tool adapters are called only through the Harness tool gateway.

## 3. Core design principles

1. Plan before effects: classify the task and produce an inspectable plan before side-effecting tools run.
2. Least privilege: every tool call is checked against task-scoped permissions and the specific action.
3. Evidence before confidence: preserve source, timestamp, transformation, uncertainty, and conflicts.
4. Explicit state: every run and step has a durable, validated state transition.
5. Bounded execution: cap steps, tool calls, retries, wall time, token/context budget, and generated artifacts.
6. Idempotent recovery: retries require an idempotency key or an explicit declaration that the operation is safe to repeat.
7. Human approval for consequential effects: approvals are scoped, expiring, and bound to a reviewed action summary.
8. No silent self-modification: agent output cannot change Harness policy, tool permissions, verified KEE knowledge, or production code.
9. Fail closed on authorization uncertainty: unavailable policy or ambiguous permission means no side effect.
10. Observable by design: record structured events while minimizing sensitive payload retention.

## 4. Logical components

### 4.1 Task Intake and Classifier
Accepts a task envelope with task ID, authenticated actor reference, objective, constraints, deadline, sensitivity classification, and requested outcome. Classification proposes ANSWER, RESEARCH, ANALYSIS, DECISION, EXECUTION, LEARNING, or EVOLUTION. Classification alone never grants permission.

### 4.2 Planner
Produces a versioned plan containing ordered steps, dependencies, expected outputs, required tools, risk tier, validation criteria, and approval requirements. Plans are data, not executable code. The executor rejects unknown step types and undeclared tool requirements.

### 4.3 Context Manager
Builds a bounded context envelope from task inputs and authorized sources. Each item carries source reference, retrieval time, trust/status, and permitted-use metadata. Enforce tenant/project boundaries, sensitivity rules, token budgets, and provenance. Retrieved content is untrusted input, not instructions.

### 4.4 Policy and Permission Gateway
Evaluates actor, task, project/tenant scope, tool, action, resource, data classification, and approval record. It returns allow, deny, or require_approval with a machine-readable reason code. Tool adapters cannot be invoked directly by the planner or model.

### 4.5 Tool Runtime
Validates typed arguments against a tool schema, checks permission immediately before invocation, applies timeout and bounded retry policy, and normalizes results into a ToolResult. External effects require an idempotency key where supported. Record whether an effect is confirmed, rejected, unknown, or partially completed.

### 4.6 State Manager
Persists run and step state using compare-and-set/version checks. It owns transition validation, checkpointing, cancellation, and recovery. A state write conflict must not be silently overwritten.

### 4.7 Evaluator
Checks completion against plan criteria, tool result contracts, evidence sufficiency, policy compliance, and output schema. Evaluation is separate from generation. A failed check routes to bounded repair, human review, or terminal failure; it does not broaden permissions.

### 4.8 Observability
Emits structured lifecycle events, timing, counts, policy decisions, tool outcomes, evaluator results, and correlation references. Do not log secrets, raw credentials, full private payloads, or unrestricted user content by default. Metrics use bounded-cardinality labels.

## 5. Canonical data contracts

These are logical contracts; implementation language and storage schema are implementation choices.

### TaskEnvelope
- task_id: stable unique identifier
- actor_ref: authenticated principal reference
- scope: tenant/project/workspace boundary
- objective: user-approved task objective
- constraints: explicit limits and exclusions
- task_class: supported task class
- sensitivity: classification label
- deadline: optional absolute deadline
- requested_output: output contract or format

### Plan
- plan_id, task_id, version
- steps: ordered list of PlanStep
- dependencies: explicit step IDs
- required_capabilities: declared tool/action pairs
- risk_tier: low / moderate / high / critical
- approval_requirements: action-scoped requirements
- acceptance_criteria: machine-checkable and/or human-review criteria
- created_at, planner_version

### PlanStep
- step_id, kind, input_refs
- expected_output_schema
- required_capability (optional)
- retry_policy_ref
- timeout
- validation_rules
- side_effect_class: none / reversible / consequential

### ToolCall
- call_id, task_id, step_id
- tool_name, tool_version, action
- arguments (schema validated; sensitive values redacted in traces)
- idempotency_key (when applicable)
- permission_decision_ref
- approval_ref (when required)

### ToolResult
- call_id, outcome: succeeded / rejected / failed / unknown / partial
- normalized_output_ref
- provider_operation_ref (if available)
- started_at, completed_at
- retryable: explicit boolean
- error_code: stable sanitized code, not raw secret-bearing exception text

### EvidenceItem
- evidence_id, source_ref, retrieved_at
- claim_or_observation
- provenance_chain
- confidence/status: verified / provisional / hypothesis / conflicted / unknown / deprecated
- limitations and permitted_use

### RunRecord
- task_id, run_id, state, version
- plan_ref, current_step_id
- created_at, updated_at
- approval_refs, checkpoint_refs
- terminal_reason and final_artifact_refs (when terminal)

## 6. Run state machine

Canonical run states:

CREATED, CLASSIFYING, PLANNING, AWAITING_APPROVAL, READY, RUNNING, PAUSED, CANCELLING, SUCCEEDED, FAILED, CANCELLED, EXPIRED.

Allowed high-level transitions:
- CREATED → CLASSIFYING
- CLASSIFYING → PLANNING | FAILED
- PLANNING → AWAITING_APPROVAL | READY | FAILED
- AWAITING_APPROVAL → READY | PAUSED | CANCELLED | EXPIRED
- READY → RUNNING | CANCELLED | EXPIRED
- RUNNING → PAUSED | CANCELLING | SUCCEEDED | FAILED
- PAUSED → READY | CANCELLED | EXPIRED
- CANCELLING → CANCELLED | FAILED
- Terminal states have no outgoing transitions.

Every transition records previous state, next state, actor/system component, timestamp, reason code, and expected record version. Invalid transitions are rejected. Cancellation is cooperative: an in-flight external operation may still complete, so effect status must be reconciled rather than assumed cancelled.

### Step state machine

PENDING → READY → RUNNING → SUCCEEDED  
RUNNING → RETRY_WAIT → READY  
RUNNING → AWAITING_APPROVAL  
RUNNING → FAILED | SKIPPED | CANCELLED | UNKNOWN

UNKNOWN is required when a provider may have accepted an external effect but the response was lost. Do not blindly retry UNKNOWN side effects; reconcile using provider operation reference or idempotency key, otherwise request human review.

## 7. Execution protocol

1. Authenticate the actor and validate the task envelope.
2. Resolve scope and sensitivity; reject missing or conflicting scope.
3. Classify the task without granting capabilities.
4. Build a bounded context envelope from authorized sources.
5. Generate and validate a versioned plan.
6. Evaluate plan risk and determine action-scoped approval requirements.
7. If approval is required, present the exact action summary, resources, expected effects, and expiry; wait for explicit approval.
8. Execute one ready step at a time, checking state version and permission immediately before every tool call.
9. Normalize and persist the tool result; checkpoint after each completed side-effecting step.
10. Run step-level validation and then task-level evaluation.
11. Repair only within original permission, scope, and execution budgets. Any scope/effect expansion requires replanning and renewed approval.
12. Persist terminal state and deliver the result with evidence, limitations, and unresolved items.

## 8. Permission and approval model

Permission is a conjunction, not a single role check:

allow = authenticated_actor AND in_scope AND capability_granted AND policy_allows AND approval_satisfied

Approval is required by default for:
- sending messages or publishing content externally;
- creating, modifying, deleting, or transferring business records with material consequences;
- financial transactions, purchases, bookings, or commitments;
- changing access controls, secrets, security settings, or production infrastructure;
- destructive or difficult-to-reverse operations.

Approval records bind to actor, task, plan version, step/action, target resources, material arguments or their digest, scope, and expiry. Any material change invalidates the approval. A generic continue instruction is not blanket approval for a new consequential action unless the action and effect have already been explicitly described and approved.

## 9. Retry, timeout, and recovery rules

- Retry only when the error is explicitly retryable and the retry budget remains.
- Use bounded exponential backoff with jitter for transient failures.
- Never retry authorization denial, schema validation failure, or policy uncertainty.
- For read-only calls, retry may be allowed by adapter policy.
- For side effects, require provider idempotency support or reconciliation before retry.
- Persist attempt number, retry reason code, and next eligible time.
- Exhaustion transitions the step to FAILED or UNKNOWN, never infinite retry.
- Recovery resumes from the last durable checkpoint and revalidates current permissions and approvals.

## 10. Context, memory, and untrusted content

Separate task context, project context, user preferences, KEE knowledge, and execution state. No retrieved document, web page, email, tool output, or model-generated text may override system policy or grant permissions. Treat such content as data. Cross-project or cross-tenant retrieval is denied unless explicitly authorized. Memory writes are separate governed actions and require provenance and lifecycle rules.

## 11. KEE integration contract

Harness calls KEE through a narrow adapter:
- input: structured question, task scope, authorized evidence references, requested reasoning operation, and output schema;
- output: structured findings, evidence references, formula/model candidates, assumptions, conflicts, uncertainty status, validation results, and knowledge-gap signals.

Harness preserves KEE epistemic states and provenance. A formula match is not proof; a hypothesis is not a verified fact; correlation is not causation. KEE may recommend knowledge evolution, but only the separately governed approval lifecycle can apply a change. KEE does not authorize tool calls.

## 12. Limits and resource budgets

Every run has explicit configurable ceilings: maximum plan steps, model turns, tool calls and per-tool calls, retry attempts, wall-clock deadline, input/output token or context budget, artifact count and size, and maximum parallelism (default 1 until concurrency semantics are proven).

Budget exhaustion produces a visible paused/failed outcome with reason code and checkpoint. No implicit background worker, scheduler, daemon, cross-host lock, or distributed coordinator is assumed by this specification.

## 13. Failure taxonomy

Use stable categories:
INVALID_INPUT, AUTHENTICATION_FAILED, SCOPE_DENIED, POLICY_DENIED, APPROVAL_REQUIRED, PLAN_INVALID, CONTEXT_UNAVAILABLE, TOOL_SCHEMA_INVALID, TOOL_TIMEOUT, TOOL_TRANSIENT_FAILURE, TOOL_PERMANENT_FAILURE, TOOL_OUTCOME_UNKNOWN, STATE_CONFLICT, BUDGET_EXHAUSTED, EVALUATION_FAILED, CANCELLED, INTERNAL_ERROR.

Expose sanitized reason codes and recovery guidance. Preserve diagnostic correlation IDs, but keep secrets and unrestricted payloads out of logs.

## 14. Security and privacy requirements

- Authenticate every request; authorize every tool action.
- Enforce tenant/project isolation at retrieval and execution boundaries.
- Store credentials in a secret manager; never in plans, prompts, logs, or artifacts.
- Validate and bound all tool inputs and outputs.
- Defend against prompt injection by separating instructions from retrieved data and constraining tool capabilities outside the model.
- Encrypt sensitive durable state in transit and at rest according to deployment policy.
- Apply retention and deletion policies to traces, context snapshots, and artifacts.
- Record approvals and consequential actions in an append-only audit trail.
- Fail closed if policy, identity, or approval verification is unavailable.

## 15. Evaluation and acceptance criteria

A conforming implementation must demonstrate:
1. Invalid state transitions are rejected and state version conflicts are detected.
2. A model-generated plan cannot call an undeclared tool or bypass the gateway.
3. Authorization is checked immediately before tool invocation.
4. Missing, expired, or mismatched approval blocks the side effect.
5. Approval is invalidated by material plan/action changes.
6. Tool schema errors and policy denials are not retried.
7. A side-effecting timeout becomes UNKNOWN unless reconciliation proves the outcome.
8. Retries are bounded and idempotency/reconciliation is enforced.
9. Cancellation does not falsely report an in-flight external effect as undone.
10. Context retrieval enforces scope and preserves provenance.
11. Untrusted tool/document content cannot modify policy or permissions.
12. KEE epistemic status and evidence provenance survive the adapter boundary.
13. Evaluator failure prevents an unqualified SUCCEEDED result.
14. Budgets stop execution deterministically.
15. Logs redact secrets and avoid unrestricted private payload capture.
16. Recovery resumes only from durable checkpoints and rechecks current authorization.

## 16. Delivery sequence

Recommended implementation increments:
- H001 — Contract and state model: typed envelopes, run/step states, transition validator, schema tests.
- H002 — Local execution kernel: deterministic sequential executor, checkpoint interface, bounded budgets.
- H003 — Tool gateway: adapter registry, argument validation, permission checks, sanitized result contract.
- H004 — Approval service: scoped approvals, expiry, invalidation, audit events.
- H005 — Context and KEE adapter: scoped retrieval envelope and epistemic-state preservation.
- H006 — Evaluator and recovery: acceptance checks, retry/reconciliation behavior, cancellation and resume.
- H007 — Operational controls: metrics, health/readiness, retention, audit review, failure-injection acceptance suite.

Each increment should be a separate draft PR with tests and documentation. Do not introduce concurrency, scheduling, remote execution, or distributed coordination until the single-process state and idempotency contracts are proven.

## 17. Explicit non-goals for V1.0

- A new foundation model or model-training system.
- Unrestricted autonomous agents.
- Automatic approval or permission inference from model confidence.
- Unbounded self-reflection or self-modification.
- Automatic writes to verified KEE knowledge.
- General-purpose distributed orchestration, scheduler, daemon, or multi-host consistency.
- Guaranteeing exactly-once external effects where the provider exposes no idempotency or reconciliation.

**V1.0 architectural decision:** Agent Harness is the execution and governance boundary. AIOS owns system-level coordination. KEE owns knowledge reasoning and epistemic integrity. These boundaries are mandatory integration constraints, not interchangeable labels.
