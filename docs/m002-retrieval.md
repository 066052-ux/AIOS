# M002 — Formula and Model Retrieval

## Delivered

- Versioned JSON knowledge catalog with formula and model records.
- Each record carries expression, domain, keywords, symbols/units, assumptions, validity boundaries, status, and source provenance.
- Lightweight deterministic retrieval using domain overlap and lexical/phrase matching.
- Candidate filters by knowledge type and provisional status.
- Stable ranking and bounded result count.
- CLI access through `--search-knowledge`.
- Local retrieval micro-benchmark harness.

## Current catalog

The initial catalog contains five formula records and two model records:
- Newton's second law;
- Ohm's law;
- compound interest;
- break-even quantity;
- linear relationship;
- supply-demand equilibrium model;
- exponential growth model.

The catalog is a seed set, not an exhaustive scientific corpus. Provisional records remain explicitly marked and can be excluded from search.

## Run

```bash
python -m pip install -e ".[dev]"
kee "欧姆定律 电压 电流 电阻" --domains 物理 --search-knowledge
kee "盈亏平衡 固定成本 售价" --domains 商业 --search-knowledge --type formula
python benchmarks/registry_benchmark.py --iterations 500
pytest -q
```

## Ranking contract

- Exact domain hints contribute 55% when domain hints are supplied.
- Lexical and phrase overlap contribute 45%.
- Without domain hints, lexical/phrase overlap is the complete candidate score.
- Deprecated, conflicted, and unknown records are excluded.
- Provisional records are included by default but can be excluded.
- Ranking is a retrieval heuristic, not a probability or validation verdict.

## Known limitations

- Catalog is small and manually curated.
- No semantic embeddings, external source adapters, persistent index, or cross-query cache yet.
- Chinese retrieval currently uses phrase matching and contiguous character spans; it is intentionally dependency-free.
- Candidate score is not confidence.
- Formula dimensional validation and numerical evaluation belong to M003/M004 and are not implied by retrieval.
