# KEE Architecture Contract

## 1. System boundary

AIOS is the host application and integration surface. KEE is a domain engine inside AIOS. Specialist capabilities are modules, not independent competing orchestrators.

## 2. Processing pipeline

1. **Intake** — normalize the request and assign one task class.
2. **Problem structure** — identify domain, entities, variables, units, constraints, time horizon, and requested output.
3. **Retrieval plan** — select sources, formulas, laws, models, and prior knowledge based on the structured problem.
4. **Candidate matching** — rank candidates by domain fit, assumptions, input availability, validity range, and evidence quality.
5. **Synthesis** — combine compatible evidence and models; preserve conflicts instead of averaging them away.
6. **Discovery** — derive candidate patterns or hypotheses only when evidence supports exploration.
7. **Validation** — check dimensional consistency, assumptions, boundary conditions, counterexamples, reproducibility, and source provenance.
8. **Response** — return conclusions, confidence, limitations, and traceable evidence.
9. **Learning** — record feedback and evaluation outcomes; propose updates without silently changing trusted knowledge.

## 3. Logical modules

| Module | Responsibility | Required output |
|---|---|---|
| Orchestrator | Route task and coordinate modules | Task plan |
| Problem Structurer | Convert natural language into explicit structure | Problem representation |
| Formula Discovery | Retrieve and match equations/laws | Candidate model set |
| Research Orchestrator | Retrieve and assess evidence | Source set with provenance |
| Knowledge Synthesis | Integrate compatible findings | Structured synthesis |
| Scientific Validation | Test claims, assumptions, units, and counterexamples | Validation report |
| Evolution Manager | Evaluate feedback and propose revisions | Versioned change proposal |

Modules must communicate through stable structured contracts. They must not duplicate orchestration or maintain competing copies of canonical knowledge.

## 4. Knowledge object types

- Fact: externally supported observation or statement.
- Formula: mathematical relationship with symbols, units, assumptions, and domain.
- Model: simplified representation of a system with scope and limitations.
- Law: well-established invariant or regularity within a stated domain.
- Hypothesis: testable but not yet established proposition.
- Inference: conclusion derived from identified premises and rules.
- DecisionRule: conditional rule with objective, constraints, and context.
- Source: provenance record for evidence.

## 5. Formula and model matching

A candidate is eligible only when its domain and assumptions fit the problem. Ranking should consider:
- semantic/domain match;
- variable and unit compatibility;
- assumption compatibility;
- validity range and boundary conditions;
- evidence quality and recency where relevant;
- explanatory or predictive performance on available data.

A high semantic similarity score alone is never sufficient.

## 6. Validation gates

A conclusion may be marked VERIFIED only if the applicable checks pass:
- source traceability;
- logical consistency;
- dimensional/unit consistency for quantitative claims;
- assumptions and scope stated;
- counterexample or alternative explanation review;
- reproducibility where computation is involved.

Otherwise use PROVISIONAL, HYPOTHESIS, CONFLICTED, or UNKNOWN.

## 7. Confidence and uncertainty

Do not collapse different uncertainty types into one unexplained score. Record separately:
- evidence strength;
- model fit;
- data completeness;
- assumption sensitivity;
- disagreement between sources or models.

If numeric confidence is used, document its calibration method. Never invent a probability.

## 8. Evolution safety

The engine may generate improvement proposals, but it must not silently rewrite its own trusted rules, schemas, or evaluation criteria. Changes require:
1. proposal with rationale;
2. regression tests;
3. comparison against a fixed evaluation set;
4. versioned approval;
5. rollback path.

## 9. Performance principles

- Route only to modules required by the task.
- Cache deterministic retrieval and parsing results with source/version keys.
- Deduplicate by canonical identifiers and content hashes.
- Use staged retrieval: cheap filters first, expensive reasoning only for shortlisted candidates.
- Keep provenance and validation metadata compact but lossless.
- Measure latency, retrieval precision, validation pass rate, and cost before claiming speed improvements.


## 10. Runtime integration boundaries (M041–M047)

The implemented integration path is deliberately layered:

`Host → MCP Adapter → Versioned Public API → KEE specialist modules`

The host-controlled Agent Runtime is a separate execution boundary. It is not invoked by the MCP adapter and does not become an implicit privilege escalation path.

- **M041 Public API**: `kee.api.execute_request` provides a versioned request/response envelope and delegates to the existing orchestrator.
- **M042 MCP Adapter**: optional `kee-engine[mcp]` extra and `kee-mcp` stdio entrypoint. It exposes bounded local run/search/plan tools. Task reads are registered only when the trusted host supplies both a task store and an authorization callback.
- **M043 Persistence**: inference/snapshot storage and task lifecycle storage remain separate SQLite stores. Both have ordered migrations and integrity checks; backup/restore semantics are explicit.
- **M044 Agent Runtime**: host injects authenticated actor context, approval store, authorization policy, and allowlisted async handlers. Default is deny. Approval binds to task fingerprint, expiry, policy version and idempotency key. The runtime rechecks policy before dispatch and writes hash-chained audit events.
- **M045 Lifecycle integration**: `TaskLifecycleApprovalStore` reconstructs approval from durable task events only when the event chain verifies and the task remains approved/running. Feedback requires independently supplied verification bound to task/result fingerprints.
- **M046 Packaging**: CI tests Python 3.11–3.13, builds a wheel, installs it outside the source tree and smoke-tests CLI/API/MCP/data resources.
- **M047 Security hardening**: task reads fail closed without host authorization; tampered approval event chains and terminal task states cannot produce usable approval records.

### Trust and deployment limitations

- The MCP adapter does not expose Agent Runtime execution.
- MCP SDK in-memory handshake tests do not establish a live ChatGPT plugin connection.
- The host must authenticate actors, protect approval and audit databases, implement authorization policy, manage credentials and constrain external handlers.
- SQLite hash chains are tamper-evident only while the database/trusted head is protected; they are not digital signatures or a remote immutable log.
- Async timeout cancellation cannot reverse an external side effect already performed; compensation remains a host-handler responsibility.
- The core does not perform live web research or LLM reasoning unless a separately implemented and verified host adapter is provided.
