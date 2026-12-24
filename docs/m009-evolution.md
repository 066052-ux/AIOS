# M009 — Feedback Learning and Controlled Evolution

## Scope
M009 adds an auditable feedback ledger and a gated improvement-proposal lifecycle. It does not permit autonomous source-code mutation.

## Data model
- Events: feedback, outcome, evaluation; each requires unique ID, explicit timestamp, summary and optional result/task/artifact/metrics.
- Proposals: problem, proposed change, evidence event references, risk, required tests, status and rollback reference.
- Only recorded failure events can generate failure-driven proposals.

## State machine
`pending → approved | rejected`
`approved → implemented` only with explicit reviewer and passing regression gate.
`implemented → rolled_back` only with explicit reviewer and concrete rollback reference.

No automatic transition occurs. The ledger records claims of test success and rollback references; the host CI/release system must independently verify them.

## CLI
```bash
kee "review feedback" --evolution '{"action":"report","events":[],"proposals":[]}'
```

## Safety and limitations
The ledger does not write files, change trusted registry entries, execute arbitrary patches, authenticate timestamps, or restore external artifacts. Durable persistence, cryptographic audit, CI attestation and actual rollback orchestration remain future integration work.
