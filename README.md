# AIOS — Knowledge Evolution Engine

AIOS is the host project for the Knowledge Evolution Engine (KEE).

## Mission

Turn questions into structured, evidence-backed knowledge through a repeatable loop:

`Question → Structure → Retrieve → Match → Synthesize → Discover → Hypothesize → Validate → Answer → Learn`

KEE is designed to make knowledge searchable, composable, executable, verifiable, and continuously improvable.

## Core principles

1. Evidence before confidence: distinguish verified facts, assumptions, hypotheses, and unknowns.
2. Models before prose: represent problems with variables, constraints, equations, causal structures, and explicit relationships where useful.
3. Validation is mandatory: test units, assumptions, boundary conditions, counterexamples, and source quality.
4. No silent self-modification: proposed changes are evaluated and versioned; production rules change only through tests and review.
5. Minimal core, extensible skills: keep orchestration and contracts small; load specialist capabilities only when needed.
6. Traceability: every material conclusion should be traceable to evidence, transformations, and validation results.

## Repository status

The architecture contract and roadmap are established. M001 now adds a runnable Python minimum-core implementation, CLI, example, tests, and CI workflow. The implementation has been committed, but automated test execution has not yet been independently confirmed. M002 adds a provenance-aware seed catalog and deterministic local formula/model retrieval with CLI access. GitHub Actions passed all 10 tests on the latest verified code commit; retrieval quality evaluation on a labeled benchmark set remains pending. External source adapters, semantic retrieval, synthesis, scientific validation, persistence, and controlled evolution remain future milestones.

## Architecture

See:
- [Architecture](docs/architecture.md)
- [Knowledge schema](schemas/knowledge.schema.json)
- [Roadmap](docs/roadmap.md)

## Initial task classes

- ANSWER
- RESEARCH
- ANALYSIS
- DECISION
- EXECUTION
- LEARNING
- EVOLUTION

## Non-goals

- Claiming autonomous scientific discovery without reproducible evidence.
- Treating generated formulas or model matches as validated facts.
- Replacing domain experts or authoritative sources in high-stakes decisions.
