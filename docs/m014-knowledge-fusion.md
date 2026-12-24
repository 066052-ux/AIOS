# M014 — Cross-domain Knowledge Fusion

## Purpose

Generate auditable candidate analogies between equations from different domains. The module is designed to discover shared mathematical structure without confusing structural similarity with scientific equivalence.

## Inputs

Each record must include:
- unique `id`;
- `type` of `formula` or `model`;
- at least one explicit `domain`;
- one equation with exactly one equals sign;
- explicit symbol metadata containing `symbol`, `meaning`, and either compatible `dimension` or exact comparable `unit` values for a candidate symbol match.

Optional metadata includes assumptions and provenance source IDs.

## Candidate gates

A pair is considered only when:
1. both records parse under the restricted arithmetic grammar;
2. their domain sets are disjoint;
3. normalized equation structure or operator-multiset similarity meets the configured threshold;
4. at least one symbol pair has sufficient meaning-token similarity and matching dimensions or exact unit labels.

The normalized structure replaces variable names with generic variable nodes and preserves arithmetic operators and equation-side structure. This is syntactic shape comparison, not algebraic theorem proving.

## Outputs

Each candidate includes:
- record IDs and domains;
- structural similarity and exact-shape flag;
- matched symbol pairs and similarity;
- source references and combined assumptions;
- review questions designed to test meaning, units, boundaries, transfer and counterexamples.

Candidate relations can be converted to graph edges with `relations_to_graph_edges`; these are emitted as `structurally_analogous` with status `candidate`, keeping analogy distinct from equivalence. The caller must provide graph nodes before inserting such edges into a graph.

## Safety and limitations

- No automatic record merge, variable merge or knowledge-status promotion.
- No causal inference.
- No unit conversion; dimension vectors or exact unit strings are required.
- No inference of parameter identifiability, boundary-condition equivalence or empirical transfer.
- Unsupported notation and missing symbol metadata are reported as rejected inputs.
- Structural analogy is a hypothesis requiring independent domain review and empirical/theoretical validation.

## Verification

Automated tests cover cross-domain candidate generation, unit/meaning gates, same-domain exclusion, unsupported notation, duplicate IDs, threshold validation, graph-edge export and orchestrator integration.
