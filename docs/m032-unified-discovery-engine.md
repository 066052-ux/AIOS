# M032 — Unified Knowledge Discovery Engine

Version: 0.32.0

`discover_knowledge(query, records, ...)` is the canonical-record end-to-end entry point. It structures the question through the existing KEE core, searches canonical formula/model records through M030, and inspects explicit canonical graph declarations through M031.

## Output
- Structured task/problem and next actions.
- Retrieval candidates with canonical IDs, statuses, provenance and fingerprints.
- Graph counts, edges related to retrieved records, and declared conflicts/refutations.
- Research gaps, algorithm version and deterministic input trace.

## Safety and scope
Offline and stateless; uses only caller-supplied records. No inferred graph edges, external retrieval, arbitrary expression execution, fabricated evidence, automatic conflict resolution, lifecycle mutation or promotion to verified. Retrieval ranking is lexical/domain ranking, not a probability. A missing graph edge is not evidence that no relationship exists. Persist snapshots separately through M029/M027 when required.

## Example
```python
from kee.discovery_engine import discover_knowledge

report = discover_knowledge(
    "Newton force acceleration",
    records=canonical_records,
    domains=["physics"],
)
```
