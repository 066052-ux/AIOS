# M001 — Runnable Minimum Core

## Included

- Python 3.11+ package with zero runtime dependencies.
- Seven task classes and deterministic baseline classification.
- Explicit task override for callers that already know the task type.
- Problem normalization for domain hints and constraints.
- Minimal knowledge-record validation aligned with the canonical schema.
- Deterministic task routing plan.
- CLI entry point and a runnable example.
- Pytest suite and GitHub Actions CI workflow.

## Run locally

```bash
python -m pip install -e ".[dev]"
pytest -q
kee "分析企业知识库的检索效率" --domains AI 信息检索
```

## Contract

The current engine returns `status=structured`. This is intentional: M001 structures and routes work but does not claim that retrieval, synthesis, validation, or autonomous discovery have already happened.

## Acceptance criteria

- Empty requests are rejected.
- Explicit task classes override heuristic classification.
- Classification is deterministic.
- Duplicate domain hints are removed while preserving order.
- Invalid knowledge types/statuses and missing provenance are reported.
- CLI output is machine-readable JSON.
- CI installs the package and runs the tests.

## Deferred to M002+

- External source adapters and retrieval.
- Formula/model registry and ranking.
- Persistent storage, vector search, and caching.
- Dimensional analysis and scientific validation.
- Feedback capture and controlled evolution.
