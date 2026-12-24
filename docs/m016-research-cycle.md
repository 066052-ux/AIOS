# M016 — Bounded Research Cycle

## Purpose
M016 composes existing KEE capabilities into one bounded, auditable research cycle over the local knowledge catalog and explicitly supplied records.

## Workflow
1. Search the versioned local registry using the user's query and optional domain hints.
2. Convert retrieved catalog entries into the explicit formula/model record contract.
3. Run conservative cross-domain structural fusion.
4. Generate falsifiable hypothesis scaffolds from eligible candidate relations.
5. Optionally assess only the hypotheses for which the caller supplies explicit evidence and numeric tests.
6. Return research gaps, next actions, catalog trace, algorithm version and canonical input SHA-256.

## API
`run_research_cycle(query, domains=[], registry=None, supplemental_records=[], limit=10, min_structure_similarity=0.75, min_semantic_similarity=0.25, assessments={})`

- `registry`: optional `KnowledgeRegistry`; defaults to the bundled local catalog.
- `supplemental_records`: explicit formula/model records, each with ID, domain, expression, symbol metadata and provenance.
- `assessments`: mapping from generated hypothesis ID to optional `record`, `evidence` and `numeric_tests`.
- `limit`: bounded retrieval limit, 1–50.
- Similarity thresholds are passed to the existing M014 fusion engine.

## Status
- `insufficient_local_knowledge`: query yielded no catalog candidates.
- `knowledge_retrieved_no_hypothesis`: records were found but no relation passed fusion gates.
- `hypotheses_ready`: one or more candidate hypotheses were generated, but no assessments were supplied.
- `assessments_completed`: explicit assessments were run without decisive conflict or numeric counterexample.
- `evidence_conflicted`: explicit supporting and refuting evidence conflict.
- `counterexample_found`: at least one supplied numeric test violates its declared tolerance.

## Safety and boundaries
- The cycle is bounded and deterministic; it is not an autonomous agent, LLM, web crawler or external search client.
- It searches only the local registry and caller-supplied supplemental records.
- It does not invent missing records, evidence, observations, units, source provenance, predictions or tolerances.
- Structural similarity is not mathematical equivalence or causal transfer.
- Passing tests do not prove a hypothesis; a supplied counterexample can reject the tested hypothesis.
- No output is promoted to `verified`.
- Input SHA-256 is a reproducibility fingerprint, not a digital signature or source authenticity check.
- Human review and independent domain validation remain mandatory.

## CLI
`kee "force mass acceleration" --research-cycle '{"limit":10}'`

## Pipeline
Supply `research_cycle` in the `--pipeline` JSON payload. The stage runs only when explicitly requested.
